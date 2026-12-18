package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Readers probe services; a writer changes the global VPN connection.
var vpnTrafficMu sync.RWMutex
var vpnHealthWake = make(chan struct{}, 1)
var vpnHealthCancelMu sync.Mutex
var activeVPNHealthCancel context.CancelFunc

func cancelVPNHealth() {
	vpnHealthCancelMu.Lock()
	defer vpnHealthCancelMu.Unlock()
	if activeVPNHealthCancel != nil {
		activeVPNHealthCancel()
	}
}

func vpnHealthDefaults() M {
	return M{"enabled": true, "scheduled": false, "until_success": false, "check_interval": 30, "timeout_seconds": 6, "failure_threshold": 2, "confirmation_checks": 2, "quorum": 2, "max_locations": 5, "cycle_timeout": 180, "cooldown_seconds": 300, "quarantine_seconds": 900,
		"probe_urls":    "https://cp.cloudflare.com/generate_204 https://www.gstatic.com/generate_204 https://example.com/",
		"internet_urls": "https://1.1.1.1/cdn-cgi/trace https://1.0.0.1/cdn-cgi/trace"}
}

func validateVPNHealth(c M) error {
	m := section(c, "vpn_health")
	if _, ok := m["until_success"].(bool); !ok {
		return fmt.Errorf("vpn_health.until_success must be boolean")
	}
	if _, ok := m["scheduled"].(bool); !ok {
		return fmt.Errorf("vpn_health.scheduled must be boolean")
	}
	if _, ok := m["enabled"].(bool); !ok {
		return fmt.Errorf("vpn_health.enabled must be boolean")
	}
	for key, bounds := range map[string][2]int{"check_interval": {10, 3600}, "timeout_seconds": {1, 30}, "failure_threshold": {2, 10}, "confirmation_checks": {2, 5}, "quorum": {1, 8}, "max_locations": {1, 10}, "cycle_timeout": {30, 600}, "cooldown_seconds": {60, 86400}, "quarantine_seconds": {60, 86400}} {
		n, err := strconv.Atoi(fmt.Sprint(m[key]))
		if err != nil || n < bounds[0] || n > bounds[1] {
			return fmt.Errorf("vpn_health.%s must be an integer from %d to %d", key, bounds[0], bounds[1])
		}
		m[key] = n
	}
	for _, key := range []string{"probe_urls", "internet_urls"} {
		urls := strings.Fields(str(c, "vpn_health", key))
		if len(urls) < 2 || len(urls) > 8 {
			return fmt.Errorf("vpn_health.%s requires 2–8 URLs", key)
		}
		hosts := map[string]bool{}
		for _, target := range urls {
			u, err := url.Parse(target)
			if err != nil || u.Scheme != "https" || u.User != nil || privateHost(u.Hostname()) {
				return fmt.Errorf("Invalid VPN health URL: %s", target)
			}
			if key == "internet_urls" && net.ParseIP(u.Hostname()) == nil {
				return fmt.Errorf("ISP control URLs must use public IP literals")
			}
			hosts[u.Hostname()] = true
		}
		if len(hosts) < 2 {
			return fmt.Errorf("VPN health endpoints must have different hosts")
		}
		if key == "probe_urls" && integer(c, "vpn_health", "quorum") > len(hosts) {
			return fmt.Errorf("VPN health quorum exceeds endpoint count")
		}
	}
	return nil
}

type vpnHealthReport struct {
	Success bool `json:"success"`
	Passed  int  `json:"passed"`
	Total   int  `json:"total"`
	Checks  []M  `json:"checks"`
}

// SOCKS and ISP checks never fall back to the default route.
// ISP controls bind to the physical WAN and use IP URLs to avoid VPN-dependent DNS.
func probeVPNHealth(ctx context.Context, c M, viaVPN bool) vpnHealthReport {
	return probePath(ctx, c, viaVPN, str(c, "monitoring", "isp_interface"), 0)
}

func probePath(ctx context.Context, c M, viaVPN bool, device string, mark int) vpnHealthReport {
	key, quorum := "internet_urls", 1
	if viaVPN {
		key, quorum = "probe_urls", integer(c, "vpn_health", "quorum")
	}
	targets := strings.Fields(str(c, "vpn_health", key))
	report := vpnHealthReport{Total: len(targets), Checks: make([]M, len(targets))}
	var wg sync.WaitGroup
	for i, target := range targets {
		wg.Add(1)
		go func(i int, target string) {
			defer wg.Done()
			timeout := time.Duration(integer(c, "vpn_health", "timeout_seconds")) * time.Second
			probeCtx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			dialer := &net.Dialer{Timeout: timeout}
			tr := &http.Transport{DisableKeepAlives: true, TLSHandshakeTimeout: timeout, ResponseHeaderTimeout: timeout}
			if viaVPN {
				tr.DialContext = socksDialer(net.JoinHostPort(str(c, "transparent_proxy", "proxy_host"), strconv.Itoa(integer(c, "transparent_proxy", "proxy_port"))), dialer)
			} else {
				dialer.Control = boundControl(device, mark)
				tr.DialContext = func(ctx context.Context, _ string, address string) (net.Conn, error) {
					return dialer.DialContext(ctx, "tcp4", address)
				}
			}
			defer tr.CloseIdleConnections()
			client := &http.Client{Transport: tr, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
			start := time.Now()
			item := M{"url": target, "success": false}
			req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, target, nil)
			if err == nil {
				req.Header.Set("User-Agent", "Keenetic-VPN-Panel/health")
				var resp *http.Response
				resp, err = client.Do(req)
				if err == nil {
					_, err = io.Copy(io.Discard, io.LimitReader(resp.Body, 65536))
					resp.Body.Close()
					item["status_code"] = resp.StatusCode
					item["success"] = err == nil && resp.StatusCode >= 200 && resp.StatusCode < 400
				}
			}
			if err != nil {
				item["error"] = err.Error()
			}
			item["duration_ms"] = time.Since(start).Milliseconds()
			report.Checks[i] = item
		}(i, target)
	}
	wg.Wait()
	for _, item := range report.Checks {
		if item["success"] == true {
			report.Passed++
		}
	}
	report.Success = report.Passed >= quorum && ctx.Err() == nil
	return report
}

type vpnRecoveryState struct {
	Cursor      int    `json:"cursor,omitempty"`
	StoppedMode string `json:"stopped_mode,omitempty"`
	FailureKey  string `json:"failure_key,omitempty"`

	Failures    int                  `json:"failures"`
	Paused      bool                 `json:"paused"`
	LastGood    string               `json:"last_good_location"`
	NextAttempt time.Time            `json:"next_attempt_at"`
	Quarantine  map[string]time.Time `json:"quarantine"`
}

// Accessed under actionMu. Cache preserves cooldown/pause if disk writes fail.
var vpnRecoveryCache = map[string]vpnRecoveryState{}

func vpnHealthStatePath() string { return filepath.Join(baseDir, "generated", "vpn-health.json") }
func loadVPNRecoveryState() vpnRecoveryState {
	p := vpnHealthStatePath()
	s, ok := vpnRecoveryCache[p]
	if !ok {
		b, _ := os.ReadFile(p)
		_ = json.Unmarshal(b, &s)
	}
	if s.Quarantine == nil {
		s.Quarantine = map[string]time.Time{}
	}
	return s
}
func saveVPNRecoveryState(s vpnRecoveryState) error {
	p := vpnHealthStatePath()
	vpnRecoveryCache[p] = s
	if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	if previous, err := os.ReadFile(p); err == nil && bytes.Equal(previous, b) {
		return nil
	}
	if err = os.WriteFile(p+".tmp", b, 0600); err != nil {
		return err
	}
	return os.Rename(p+".tmp", p)
}

type vpnRecoveryDeps struct {
	Preferred string
	Inspect   func(context.Context) recoveryCheck
	Repair    func(context.Context) M
	Prepare   func(context.Context) error

	Probe             func(context.Context, bool) vpnHealthReport
	Status            func(context.Context) (bool, string)
	Connect           func(context.Context, string) bool
	ConnectionDetails func() M
	Locations         func(context.Context) []string
	Wait              func(context.Context, time.Duration) bool
}

func healthWait(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
func liveVPNRecoveryDeps(c M) vpnRecoveryDeps {
	var connection M
	return vpnRecoveryDeps{
		Inspect: func(ctx context.Context) recoveryCheck { return inspectMode(ctx, c) },
		Repair:  func(ctx context.Context) M { return repairRouting(ctx, c) },
		Prepare: func(ctx context.Context) error {
			if str(c, "transparent_proxy", "mode") != "tun-policy" {
				return nil
			}
			check := inspectMode(ctx, c)
			if check.target == "TUN" {
				if repairRouting(ctx, c)["success"] != true {
					return fmt.Errorf("Не удалось восстановить правила TUN после подключения.")
				}
				check = inspectMode(ctx, c)
			}
			if check.blocked || check.target == "TUN" {
				return fmt.Errorf("%s", check.message)
			}
			return nil
		},
		Probe: func(ctx context.Context, vpn bool) vpnHealthReport {
			if vpn && str(c, "transparent_proxy", "mode") == "tun-policy" {
				device, err := activeTunnel(c)
				if err != nil {
					return vpnHealthReport{}
				}
				return probeTunnel(ctx, c, device)
			}
			return probeVPNHealth(ctx, c, vpn)
		},
		Status: func(ctx context.Context) (bool, string) {
			s := vpnStatusContext(ctx, c)
			return s["connected"] == true, stringValue(s, "location", "")
		},
		Connect: func(ctx context.Context, loc string) (ok bool) {
			connection = M{"requested_location": loc}
			defer func() {
				connection["success"] = ok
				if ctx.Err() != nil {
					connection["error"] = ctx.Err().Error()
				}
			}()
			if ctx.Err() != nil {
				return false
			}
			before := vpnStatusContext(ctx, c)
			connection["before_status"] = before
			if before["connected"] == true {
				disconnect := runCLIContext(ctx, c, "disconnect")
				connection["disconnect"] = disconnect
				if disconnect["success"] != true {
					return false
				}
			}
			if !healthWait(ctx, time.Second) {
				return false
			}
			connect := runCLIContext(ctx, c, "connect", "-l", loc)
			connection["connect"] = connect
			if connect["success"] != true {
				return false
			}
			if !healthWait(ctx, time.Duration(integer(c, "vpn", "switch_delay"))*time.Second) {
				return false
			}
			s := vpnStatusContext(ctx, c)
			connection["after_status"] = s
			if s["connected"] != true || !locationMatches(stringValue(s, "location", ""), loc) {
				return false
			}
			return ctx.Err() == nil
		},
		ConnectionDetails: func() M { return connection },
		Locations: func(ctx context.Context) []string {
			r := vpnLocationsContext(ctx, c)
			out := []string{}
			if r["command_success"] != true {
				return out
			}
			items, _ := r["items"].([]any)
			for _, v := range items {
				if m, ok := v.(M); ok {
					out = append(out, stringValue(m, "city", ""))
				}
			}
			return out
		}, Wait: healthWait,
	}
}
func locationMatches(actual, wanted string) bool {
	a, w := strings.ToLower(strings.TrimSpace(actual)), strings.ToLower(strings.TrimSpace(wanted))
	return w != "" && (a == w || strings.HasPrefix(a, w+",") || strings.HasPrefix(a, w+" ("))
}

// Called only after a confirmed failure, with exclusive VPN traffic access.
func recoverVPN(ctx context.Context, c M, s *vpnRecoveryState, d vpnRecoveryDeps) M {
	_, current := d.Status(ctx)
	lastGood := s.LastGood
	attempts := []M{}
	var localErr error
	abort := func() M { return M{"success": false, "message": localErr.Error(), "attempts": attempts} }
	try := func(loc, kind string) bool {
		if ctx.Err() != nil || loc == "" {
			return false
		}
		a := M{"location": loc, "kind": kind, "success": false}
		connected := d.Connect(ctx, loc)
		a["connected"] = connected
		if d.ConnectionDetails != nil {
			a["connection"] = d.ConnectionDetails()
		}
		if connected {
			if d.Prepare != nil {
				if localErr = d.Prepare(ctx); localErr != nil {
					a["error"] = localErr.Error()
					attempts = append(attempts, a)
					return false
				}
			}
			checks := []vpnHealthReport{}
			for n := 0; n < integer(c, "vpn_health", "confirmation_checks"); n++ {
				check := d.Probe(ctx, true)
				checks = append(checks, check)
				if !check.Success {
					break
				}
				if n+1 < integer(c, "vpn_health", "confirmation_checks") && !d.Wait(ctx, time.Second) {
					break
				}
			}
			a["checks"] = checks
			if len(checks) == integer(c, "vpn_health", "confirmation_checks") && checks[len(checks)-1].Success && ctx.Err() == nil {
				s.LastGood = loc
				s.Cursor = 0
				s.Failures = 0
				delete(s.Quarantine, strings.ToLower(loc))
				a["success"] = true
				attempts = append(attempts, a)
				return true
			}
		}
		if ctx.Err() != nil {
			return false
		}
		s.Quarantine[strings.ToLower(loc)] = time.Now().Add(time.Duration(integer(c, "vpn_health", "quarantine_seconds")) * time.Second)
		attempts = append(attempts, a)
		return false
	}
	// Reserve a separate, bounded rollback budget even when the candidate budget expires.
	budget := time.Duration(integer(c, "vpn_health", "cycle_timeout")) * time.Second
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < budget {
		budget = time.Until(deadline)
	}
	rollbackBudget := budget / 4
	candidateCtx, cancel := context.WithTimeout(ctx, budget-rollbackBudget)
	outer := ctx
	ctx = candidateCtx
	defer cancel()
	seen := map[string]bool{}
	if d.Preferred == "" && current != "" {
		seen[strings.ToLower(current)] = true
		if try(current, "reconnect") {
			return M{"success": true, "message": "VPN восстановлен переподключением.", "attempts": attempts}
		}
		if localErr != nil {
			return abort()
		}
	}
	candidates := []string{}
	if d.Preferred != "" {
		candidates = append(candidates, d.Preferred)
	} else {
		if lastGood != "" && !locationMatches(current, lastGood) {
			candidates = append(candidates, lastGood)
		}
		candidates = append(candidates, d.Locations(ctx)...)
	}
	continuous := boolean(c, "vpn_health", "until_success") && d.Preferred == ""
	start := 0
	if continuous && len(candidates) > 0 && s.Cursor > 0 {
		start = s.Cursor % len(candidates)
	}
	n := 0
	for i := range candidates {
		index := (start + i) % len(candidates)
		loc := candidates[index]
		key := strings.ToLower(strings.TrimSpace(loc))
		duplicate := seen[key]
		for used := range seen {
			if locationMatches(used, loc) || locationMatches(loc, used) {
				duplicate = true
			}
		}
		if key == "" || duplicate || (d.Preferred == "" && time.Now().Before(s.Quarantine[key])) {
			continue
		}
		if (!continuous && n >= integer(c, "vpn_health", "max_locations")) || ctx.Err() != nil {
			break
		}
		if !d.Probe(ctx, false).Success {
			return M{"success": false, "message": "Связь с ISP потеряна во время восстановления; дальнейшие переключения остановлены.", "attempts": attempts}
		}
		seen[key] = true
		if continuous {
			s.Cursor = (index + 1) % len(candidates)
		}
		n++
		if try(loc, "alternative") {
			return M{"success": true, "message": "VPN восстановлен через " + loc + ".", "attempts": attempts}
		}
		if localErr != nil {
			return abort()
		}
	}
	cancel()
	ctx = outer
	rollback := lastGood
	if rollback == "" || d.Preferred != "" {
		rollback = current
	}
	rollbackAttempted := false
	if rollback != "" && ctx.Err() == nil {
		rollbackCtx, stop := context.WithTimeout(ctx, rollbackBudget)
		defer stop()
		ctx = rollbackCtx
		rollbackAttempted = true
		if try(rollback, "rollback") {
			return M{"success": true, "message": "VPN восстановлен возвратом к предыдущей локации.", "attempts": attempts}
		}
		if localErr != nil {
			return abort()
		}
	}
	return M{"success": false, "message": "Рабочая VPN-локация не найдена; восстановление не подтверждено.", "attempts": attempts, "rollback_attempted": rollbackAttempted}
}

func vpnHealthCycle(c M, manual bool, trigger string) (r M) {
	if c["trial"] == true || (str(c, "transparent_proxy", "mode") == "tun-policy" && !boolean(c, "transparent_proxy", "enabled")) {
		return result(false, "Восстановление отключено для этой конфигурации.")
	}
	return vpnHealthCycleWithDeps(c, manual, trigger, liveVPNRecoveryDeps(c))
}

func vpnHealthCycleWithDeps(c M, manual bool, trigger string, d vpnRecoveryDeps) (r M) {
	s := loadVPNRecoveryState()
	r = M{"success": false, "trigger": trigger, "checked_at": now()}
	defer func() {
		r["mode"] = str(c, "transparent_proxy", "mode")
		r["failures"] = s.Failures
		r["paused"] = s.Paused || r["paused"] == true
		r["next_attempt_at"] = s.NextAttempt
		r["last_good_location"] = s.LastGood
		if err := saveVPNRecoveryState(s); err != nil {
			r["persistence_error"] = err.Error()
		}
		debugEvent(c, "vpn_health", M{"success": r["success"], "mode": r["mode"], "failures": r["failures"], "recovery_attempted": r["recovery_attempted"] == true})
		setState("vpn_health", r)
		if s.LastGood != "" {
			setState("last_good_location", s.LastGood)
		}
		if r["recovery_attempted"] == true {
			if r["component"] == "VPN" {
				setState("last_rotation", r)
			}
			writeVPNRecoveryLog(r)
			logRecovery(r)
		}
	}()
	if !manual && s.StoppedMode == str(c, "transparent_proxy", "mode") {
		r["paused"] = true
		r["message"] = "Маршрутизация остановлена вручную. Для возобновления нажмите «Синхронизировать»."
		return
	}
	if s.Paused && !manual {
		r["message"] = "Автовосстановление приостановлено ручным отключением VPN."
		return
	}
	if manual {
		s.Paused = false
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(integer(c, "vpn_health", "cycle_timeout"))*time.Second)
	defer cancel()
	vpnHealthCancelMu.Lock()
	activeVPNHealthCancel = cancel
	vpnHealthCancelMu.Unlock()
	defer func() { vpnHealthCancelMu.Lock(); activeVPNHealthCancel = nil; vpnHealthCancelMu.Unlock() }()
	check := d.inspect(ctx)
	r["vpn_check"] = check.report
	r["message"] = check.message
	key := str(c, "transparent_proxy", "mode") + ":" + check.target
	if s.FailureKey != key && check.target != "" {
		s.Failures = 0
		s.FailureKey = key
	}
	if check.blocked || ctx.Err() != nil {
		s.Failures = 0
		return
	}
	if check.target == "" {
		if !manual && boolean(c, "vpn_health", "until_success") && s.Failures > 0 && check.report.Success {
			for n := 1; n < integer(c, "vpn_health", "confirmation_checks"); n++ {
				if !d.Wait(ctx, time.Second) || !d.Probe(ctx, true).Success {
					r["message"] = "Ожидаем стабильного подключения VPN."
					return
				}
			}
		}
		s.Failures = 0
		if check.report.Success {
			if connected, loc := d.Status(ctx); connected && loc != "" {
				s.LastGood = loc
			}
		}
		r["success"] = true
		return
	}
	r["component"] = check.target
	if !manual && !boolean(c, "vpn_health", "enabled") {
		s.Failures = 0
		r["message"] = check.message + " Автовосстановление выключено."
		return
	}
	wan := d.Probe(ctx, false)
	r["internet_check"] = wan
	if !wan.Success || ctx.Err() != nil {
		s.Failures = 0
		r["message"] = "Нет подтверждённой связи через ISP. Восстановление пропущено."
		return
	}
	if s.Failures < integer(c, "vpn_health", "failure_threshold") {
		s.Failures++
	}
	if !manual && s.Failures < integer(c, "vpn_health", "failure_threshold") {
		r["message"] = check.message + " Ожидается повторная проверка."
		return
	}
	if !manual && time.Now().Before(s.NextAttempt) {
		r["message"] = "Действует пауза между попытками восстановления VPN."
		return
	}
	cancelResourceChecks()
	setState("vpn_recovery_running", true)
	defer setState("vpn_recovery_running", false)
	vpnTrafficMu.Lock()
	defer vpnTrafficMu.Unlock()
	// A changed fault must be confirmed in its own right.
	confirmed := d.inspect(ctx)
	if confirmed.blocked || confirmed.target != check.target || ctx.Err() != nil {
		s.Failures = 0
		r["success"] = !confirmed.blocked && confirmed.target == "" && ctx.Err() == nil
		r["message"] = confirmed.message
		return
	}
	if !d.Probe(ctx, false).Success || ctx.Err() != nil {
		s.Failures = 0
		r["message"] = "Связь с провайдером не подтверждена повторно."
		return
	}
	if check.target == "VPN" {
		r = recoverVPN(ctx, c, &s, d)
		if r["success"] == true && str(c, "transparent_proxy", "mode") == "transparent-redsocks" {
			post := d.inspect(ctx)
			if post.blocked || post.target != "" {
				r["message"] = fmt.Sprint(r["message"]) + " " + post.message
			}
		}
	} else {
		r = repairComponent(ctx, check.target, d, time.Second)
		s.Failures = 0
	}
	r["component"] = check.target
	r["trigger"] = trigger
	r["executed_at"] = now()
	r["recovery_attempted"] = true
	r["initial_check"] = check.report
	r["internet_check"] = wan
	s.NextAttempt = time.Now().Add(time.Duration(integer(c, "vpn_health", "cooldown_seconds")) * time.Second)
	return
}

func vpnRecoveryLogPath() string {
	return filepath.Join(baseDir, "generated", "vpn-recovery.jsonl")
}

func writeVPNRecoveryLog(r M) {
	p := vpnRecoveryLogPath()
	if info, err := os.Stat(p); err == nil && info.Size() > 262144 {
		_ = os.Remove(p + ".1")
		_ = os.Rename(p, p+".1")
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err == nil {
		_ = json.NewEncoder(f).Encode(r)
		_ = f.Close()
	}
}

// The CLI stops its VPN service on disconnect. Reuse the recovery sequence
// for one location without changing the manual pause or rotating servers.
func restartCLI(c M) M { return restartCLIWithOptions(c, false) }
func restartCLIWithOptions(c M, recoverUnresponsive bool) M {
	if c["trial"] == true {
		return result(false, "В тестовом режиме перезапуск CLI отключён.")
	}
	if !actionMu.TryLock() {
		return result(false, "Другая операция с VPN уже выполняется.")
	}
	defer actionMu.Unlock()
	cancelResourceChecks()
	vpnTrafficMu.Lock()
	defer vpnTrafficMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(5*integer(c, "adguardvpn", "command_timeout")+integer(c, "vpn", "switch_delay")+5)*time.Second)
	defer cancel()
	var r M
	if recoverUnresponsive && vpnStatusContext(ctx, c)["timed_out"] == true {
		r = restartUnresponsive(func(args ...string) M { return runCLIContext(ctx, c, args...) }, func() M { return vpnStatusContext(ctx, c) })
	} else {
		r = restartCurrentCLI(ctx, liveVPNRecoveryDeps(c))
	}
	if r["success"] == true && boolean(c, "transparent_proxy", "enabled") && str(c, "transparent_proxy", "mode") == "tun-policy" && loadVPNRecoveryState().StoppedMode != "tun-policy" {
		if proxy := reconcileProxy(c, vpnStatus(c), "cli-restart"); proxy["success"] != true {
			r = result(false, "CLI перезапущен, но не удалось обновить маршруты TUN.")
		}
	}
	setState("last_cli_action", r)
	record(observation{Kind: "manual", Name: "AdGuard VPN CLI", OK: r["success"] == true, Detail: fmt.Sprint(r["message"])})
	return r
}

func restartCurrentCLI(ctx context.Context, d vpnRecoveryDeps) M {
	connected, location := d.Status(ctx)
	if !connected || location == "" || ctx.Err() != nil {
		return result(false, "Нет подтверждённого подключения с известной локацией. Перезапуск отменён.")
	}
	if !d.Connect(ctx, location) {
		return result(false, "Не удалось подтвердить перезапуск CLI. Проверьте подключение к "+location+".")
	}
	return result(true, "AdGuard VPN CLI перезапущен. Локация сохранена — "+location+".")
}

func manualVPNAction(c M, location string, disconnect bool) (out M) {
	if !actionMu.TryLock() {
		return result(false, "Другая операция с VPN уже выполняется; повторите после её завершения.")
	}
	defer actionMu.Unlock()
	s := loadVPNRecoveryState()
	defer func() {
		action := "Подключение"
		if disconnect {
			action = "Отключение"
		}
		record(observation{Kind: "manual", Name: "VPN", OK: out["success"] == true, Detail: action + " " + location})
	}()
	s.Paused = disconnect
	s.Failures = 0
	if err := saveVPNRecoveryState(s); err != nil {
		return result(false, "Не удалось сохранить состояние автовосстановления: "+err.Error())
	}
	cancelResourceChecks()
	vpnTrafficMu.Lock()
	defer vpnTrafficMu.Unlock()
	if disconnect {
		return disconnectVPN(c)
	}
	return connectVPN(c, location)
}

func vpnHealthAutomation() {
	for {
		c, err := loadConfig()
		delay := 30 * time.Second
		if err == nil {
			delay = time.Duration(integer(c, "vpn_health", "check_interval")) * time.Second
			if boolean(c, "vpn_health", "scheduled") && !wizardRunning() && actionMu.TryLock() {
				if fresh, e := loadConfig(); e == nil && len(changedFields(c, fresh)) == 0 {
					out := vpnHealthCycle(c, false, "vpn-health")
					issue := ""
					if out["success"] != true {
						issue = stringValue(out, "message", "Проверка VPN не выполнена.")
					}
					sampleAutomation("vpn", issue, out["paused"] == true)
					if out["recovery_attempted"] == true || out["success"] == true {
						sampleAutomation("repair", issue, false)
					}
				}
				actionMu.Unlock()
			}
		}
		if delay < 10*time.Second {
			delay = 10 * time.Second
		}
		select {
		case <-time.After(delay):
		case <-vpnHealthWake:
		}
	}
}

func boundControl(device string, mark int) func(string, string, syscall.RawConn) error {
	return func(network, address string, conn syscall.RawConn) error {
		if device == "" {
			return fmt.Errorf("не задан интерфейс")
		}
		if err := ispSocketControl(device)(network, address, conn); err != nil {
			return err
		}
		if mark != 0 {
			return probeSocketControl(mark)(network, address, conn)
		}
		return nil
	}
}
