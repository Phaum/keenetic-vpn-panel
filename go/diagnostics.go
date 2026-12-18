package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

func diagnosticsDefaults() M {
	return M{"enabled": false, "interval": 300, "repair_proxy": false, "proxy_failure_threshold": 2, "proxy_cooldown_seconds": 900, "proxy_until_success": false, "domain": "example.com", "resolvers": "127.0.0.1"}
}
func validateDiagnostics(c M) error {
	m := section(c, "diagnostics")
	for _, k := range []string{"enabled", "repair_proxy", "proxy_until_success"} {
		if _, ok := m[k].(bool); !ok {
			return fmt.Errorf("diagnostics.%s: требуется переключатель", k)
		}
	}
	n, e := strconv.Atoi(fmt.Sprint(m["interval"]))
	if e != nil || n < 60 || n > 86400 {
		return fmt.Errorf("интервал диагностики от 60 до 86400 секунд")
	}
	for _, limit := range []struct {
		key       string
		low, high int
	}{{"proxy_failure_threshold", 1, 10}, {"proxy_cooldown_seconds", 60, 86400}} {
		value, err := strconv.Atoi(fmt.Sprint(m[limit.key]))
		if err != nil || value < limit.low || value > limit.high {
			return fmt.Errorf("diagnostics.%s: требуется целое число от %d до %d", limit.key, limit.low, limit.high)
		}
		m[limit.key] = value
	}
	domain := str(c, "diagnostics", "domain")
	normal, err := normalizeDomains(domain, "domain")
	if err != nil || normal == "" || strings.Contains(normal, ",") || strings.Contains(domain, "*") {
		return fmt.Errorf("укажите один домен для проверки DNS")
	}
	m["domain"] = normal
	ips := csv(m["resolvers"])
	if len(ips) < 1 || len(ips) > 6 {
		return fmt.Errorf("укажите от 1 до 6 DNS-серверов")
	}
	for _, ip := range ips {
		if net.ParseIP(ip) == nil {
			return fmt.Errorf("для DNS нужен IP-адрес")
		}
	}
	return nil
}

func dnsQuery(ctx context.Context, ip, domain string) observation {
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	r := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(ip, "53"))
	}}
	addresses, e := r.LookupIP(ctx, "ip4", domain+".")
	item := observation{Kind: "dns", Name: ip, Path: domain, MS: time.Since(start).Milliseconds(), OK: e == nil && len(addresses) > 0}
	if e != nil {
		item.Detail = "Нет ответа"
		if de, ok := e.(*net.DNSError); ok {
			switch {
			case de.IsNotFound:
				item.Detail = "Нет A-записи"
			case de.IsTimeout:
				item.Detail = "Таймаут"
			default:
				item.Detail = de.Err
			}
		}
	} else {
		var names []string
		for _, addr := range addresses {
			names = append(names, addr.String())
		}
		item.Detail = strings.Join(names, ", ")
	}
	return item
}

func readNeighbors(r io.Reader) []M {
	out := []M{}
	s := bufio.NewScanner(r)
	for s.Scan() && len(out) < 256 {
		row := strings.Fields(s.Text())
		if len(row) < 6 || net.ParseIP(row[0]) == nil {
			continue
		}
		flags, _ := strconv.ParseUint(row[2], 0, 32)
		out = append(out, M{"ip": row[0], "mac": row[3], "interface": row[5], "resolved": flags&2 != 0})
	}
	return out
}
func neighbors() M {
	f, err := os.Open("/proc/net/arp")
	if err != nil {
		return M{"available": false, "items": []M{}}
	}
	defer f.Close()
	return M{"available": true, "items": readNeighbors(f)}
}

type networkReport struct {
	Target      string `json:"target,omitempty"`
	Mode        string `json:"mode,omitempty"`
	Component   string `json:"component,omitempty"`
	ComponentOK bool   `json:"component_ok"`
	ModeMessage string `json:"mode_message,omitempty"`

	Location string          `json:"location,omitempty"`
	At       string          `json:"at"`
	WAN      vpnHealthReport `json:"wan"`
	SOCKS    vpnHealthReport `json:"socks"`
	Tunnel   vpnHealthReport `json:"tunnel"`
	Device   string          `json:"device"`
	DNS      []observation   `json:"dns"`
	Summary  string          `json:"summary"`
}

func (r networkReport) proxyFault() bool {
	return r.Mode != "tun-policy" && r.Mode != "nfqueue" && r.WAN.Success && r.SOCKS.Success && !r.Tunnel.Success && (r.Component == "" || r.ComponentOK)
}
func (r networkReport) diagnosis() string {
	switch {
	case !r.WAN.Success:
		return "Нет подтверждения связи через WAN. Проверьте интерфейс провайдера и контрольные адреса."
	case r.ModeMessage != "" && !r.ComponentOK:
		return r.ModeMessage
	case r.Mode == "tun-policy" && !r.Tunnel.Success:
		return "Проверьте интерфейс и правила TUN."
	case r.Mode != "nfqueue" && r.Mode != "tun-policy" && !r.SOCKS.Success:
		return "WAN отвечает. Проверьте VPN и адрес SOCKS5."
	case r.Mode != "tun-policy" && r.Device != "" && !r.Tunnel.Success:
		return "SOCKS работает, но запросы через " + r.Device + " не проходят. Проверьте привязку Proxy0."
	}
	for _, d := range r.DNS {
		if !d.OK {
			return "Сетевые пути отвечают. Есть ошибки разрешения контрольного домена."
		}
	}
	return "Контрольные запросы прошли по всем проверенным путям."
}
func inspectNetwork(ctx context.Context, c M) networkReport {
	r := networkReport{Mode: str(c, "transparent_proxy", "mode"), At: now(), Device: str(c, "monitoring", "vpn_interface")}
	switch r.Mode {
	case "tun-policy":
		r.Device, _ = activeTunnel(c)
	case "nfqueue":
		r.Device = ""
	default:
		if _, err := net.InterfaceByName(r.Device); err != nil && !boolean(c, "diagnostics", "repair_proxy") {
			r.Device = ""
		}
	}
	ips := csv(section(c, "diagnostics")["resolvers"])
	r.DNS = make([]observation, len(ips))
	var wg sync.WaitGroup
	wg.Add(4 + len(ips))
	go func() {
		defer wg.Done()
		v := vpnStatusContext(ctx, c)
		if v["connected"] == true {
			r.Location = stringValue(v, "location", "")
		}
	}()
	go func() { defer wg.Done(); r.WAN = probeVPNHealth(ctx, c, false) }()
	go func() {
		defer wg.Done()
		check := inspectMode(ctx, c)
		r.ModeMessage = check.message
		if !check.blocked {
			r.Target = check.target
		}
		r.ComponentOK = !check.blocked && check.target == ""
		switch r.Mode {
		case "tun-policy":
			r.Tunnel = check.report
			r.Component = "TUN"
		case "nfqueue":
			r.Component = "NFQUEUE"
		case "transparent-redsocks":
			r.SOCKS = check.report
			r.Component = "redsocks"
		default:
			r.SOCKS = check.report
		}
	}()
	go func() {
		defer wg.Done()
		if r.Mode != "tun-policy" && r.Device != "" {
			r.Tunnel = probePath(ctx, c, false, r.Device, 0)
		}
	}()
	for i, ip := range ips {
		go func(i int, ip string) { defer wg.Done(); r.DNS[i] = dnsQuery(ctx, ip, str(c, "diagnostics", "domain")) }(i, ip)
	}
	wg.Wait()
	r.Summary = r.diagnosis()
	return r
}
func saveReport(c M, r networkReport) {
	setState("network_report", r)
	paths := map[string]vpnHealthReport{"WAN": r.WAN}
	quality := "SOCKS5"
	if r.Mode == "tun-policy" {
		paths["TUN"] = r.Tunnel
		quality = "TUN"
	} else {
		if r.Mode != "nfqueue" {
			paths["SOCKS5"] = r.SOCKS
		}
		if r.Device != "" || r.Mode == "" {
			paths["Proxy0"] = r.Tunnel
		}
	}
	if r.Component != "" && r.Mode != "tun-policy" {
		record(observation{Kind: "network", Name: r.Component, OK: r.ComponentOK, Detail: r.ModeMessage})
	}
	for name, part := range paths {
		var ms int64
		var count int64
		for _, v := range part.Checks {
			if v["success"] == true {
				duration, _ := v["duration_ms"].(int64)
				ms += duration
				count++
			}
		}
		if count > 0 {
			ms /= count
		}
		if name == quality && r.Location != "" {
			record(observation{Kind: "quality", Name: r.Location, OK: part.Success, MS: ms, Detail: fmt.Sprintf("%d / %d", part.Passed, part.Total)})
		}
		record(observation{Kind: "network", Name: name, OK: part.Success, MS: ms, Detail: fmt.Sprintf("%d / %d", part.Passed, part.Total)})
	}
	for _, item := range r.DNS {
		record(item)
	}
	disk := storageInfo(c)
	if disk["available"] == true {
		record(observation{Kind: "storage", Name: "Диск", OK: disk["warning"] != true, Detail: fmt.Sprint(disk["used_percent"]) + "%"})
	}
}

var diagMu sync.Mutex

type proxyRecoveryState struct {
	failures    int
	retry       bool
	lastAttempt time.Time
}

var proxyRecovery proxyRecoveryState // guarded by diagMu
var diagWake = make(chan struct{}, 1)

func proxyCooldown(c M) time.Duration {
	return time.Duration(integer(c, "diagnostics", "proxy_cooldown_seconds")) * time.Second
}
func (s *proxyRecoveryState) reset() {
	s.failures = 0
	s.retry = false
}
func (s *proxyRecoveryState) observe(c M, r networkReport) {
	if !boolean(c, "diagnostics", "repair_proxy") || !r.proxyFault() {
		s.reset()
		return
	}
	if !boolean(c, "diagnostics", "proxy_until_success") {
		s.retry = false
	}
	if s.failures < integer(c, "diagnostics", "proxy_failure_threshold") {
		s.failures++
	}
}
func (s *proxyRecoveryState) nextDelay(c M, normal time.Duration, now time.Time) time.Duration {
	if s.retry && boolean(c, "diagnostics", "proxy_until_success") {
		remaining := s.lastAttempt.Add(proxyCooldown(c)).Sub(now)
		if remaining > 0 && remaining < normal {
			return remaining
		}
	}
	return normal
}
func (s *proxyRecoveryState) ready(c M, r networkReport, now time.Time) bool {
	failures := s.failures
	if s.retry && boolean(c, "diagnostics", "proxy_until_success") {
		failures = integer(c, "diagnostics", "proxy_failure_threshold")
	}
	return mayRepair(c, r, failures, now.Sub(s.lastAttempt))
}
func mayRepair(c M, r networkReport, failures int, elapsed time.Duration) bool {
	mode := str(c, "transparent_proxy", "mode")
	return c["trial"] != true && boolean(c, "diagnostics", "repair_proxy") && boolean(c, "diagnostics", "enabled") &&
		(mode == "router-only" || mode == "transparent-redsocks") && r.proxyFault() &&
		failures >= integer(c, "diagnostics", "proxy_failure_threshold") && elapsed >= proxyCooldown(c) &&
		r.Device != "" && r.Device != str(c, "monitoring", "isp_interface") && r.Device != str(c, "monitoring", "lan_interface")
}
func networkCycle(c M, scheduled bool) (networkReport, error) {
	if runtime.GOOS != "linux" {
		return networkReport{}, fmt.Errorf("проверка интерфейсов доступна на Linux")
	}
	if !diagMu.TryLock() {
		return networkReport{}, fmt.Errorf("диагностика уже идёт")
	}
	defer diagMu.Unlock()
	if !vpnTrafficMu.TryRLock() {
		return networkReport{}, fmt.Errorf("идёт переключение VPN")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	r := inspectNetwork(ctx, c)
	vpnTrafficMu.RUnlock()
	saveReport(c, r)
	if !scheduled {
		return r, nil
	}
	proxyRecovery.observe(c, r)
	if !proxyRecovery.ready(c, r, time.Now()) || !actionMu.TryLock() {
		return r, nil
	}
	defer actionMu.Unlock()
	recovery := loadVPNRecoveryState()
	if recovery.Paused || recovery.StoppedMode == r.Mode || !vpnTrafficMu.TryLock() {
		return r, nil
	}
	defer vpnTrafficMu.Unlock()
	if _, err := net.InterfaceByName(r.Device); err != nil {
		return r, nil
	}
	fresh, err := loadConfig()
	if err != nil || len(changedFields(c, fresh)) != 0 {
		return r, nil
	}
	confirmation := inspectNetwork(ctx, c)
	if ctx.Err() != nil {
		return r, nil
	}
	if !confirmation.proxyFault() {
		proxyRecovery.reset()
		saveReport(c, confirmation)
		return confirmation, nil
	}
	// A user may disable automatic repair while the confirmation probe is running.
	fresh, err = loadConfig()
	if err != nil || len(changedFields(c, fresh)) != 0 {
		return r, nil
	}
	r, _ = restartConfirmedProxy(c, r)
	proxyRecovery.retry = boolean(c, "diagnostics", "proxy_until_success") && r.proxyFault()
	return r, nil
}

// Caller holds diagMu, actionMu and exclusive VPN traffic access.
func restartConfirmedProxy(c M, r networkReport) (networkReport, M) {
	proxyRecovery.lastAttempt = time.Now()
	proxyRecovery.reset()
	verify, stop := context.WithTimeout(context.Background(), 60*time.Second)
	defer stop()
	deps := vpnRecoveryDeps{
		Repair: func(context.Context) M {
			down := runCommand(c, []string{"ndmc", "-c", "interface Proxy0 down"}, 8)
			// Always attempt up, including when down timed out.
			up := runCommand(c, []string{"ndmc", "-c", "interface Proxy0 up"}, 8)
			return result(down["success"] == true && up["success"] == true, fmt.Sprintf("down %v · up %v", down["success"], up["success"]))
		},
		Wait: healthWait,
		Inspect: func(ctx context.Context) recoveryCheck {
			r = inspectNetwork(ctx, c)
			saveReport(c, r)
			return recoveryCheck{message: r.Summary, blocked: !r.WAN.Success || !r.SOCKS.Success || !r.Tunnel.Success}
		},
	}
	outcome := repairComponent(verify, "Proxy0", deps, 4*time.Second)
	setState("proxy_recovery", outcome)
	logRecovery(outcome)
	return r, outcome
}
func networkAutomation() {
	for {
		c, e := loadConfig()
		delay := time.Hour
		if e == nil && validateDiagnostics(c) == nil && boolean(c, "diagnostics", "enabled") {
			delay = time.Duration(integer(c, "diagnostics", "interval")) * time.Second
			report, err := networkCycle(c, true)
			if err == nil {
				diagMu.Lock()
				delay = proxyRecovery.nextDelay(c, delay, time.Now())
				diagMu.Unlock()
			}
			sampleAutomation("network", networkIssue(report, err), false)
			if err == nil && boolean(c, "diagnostics", "repair_proxy") {
				issue := ""
				if report.proxyFault() {
					issue = "Связь через Proxy0 не подтверждена. Проверьте привязку интерфейса."
				}
				sampleAutomation("proxy", issue, false)
			}
			if err != nil {
				setState("diagnostic_error", err.Error())
			} else {
				setState("diagnostic_error", nil)
			}
		} else {
			diagMu.Lock()
			proxyRecovery.reset()
			diagMu.Unlock()
		}
		select {
		case <-time.After(delay):
		case <-diagWake:
		}
	}
}

// Measure connection reuse, not WebSocket application semantics.
func continuity(ctx context.Context, tr *http.Transport, target string, delay time.Duration) observation {
	start := time.Now()
	defer tr.CloseIdleConnections()
	client := http.Client{Transport: tr, Timeout: 6 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	item := observation{Kind: "connection", Name: "HTTPS keep-alive", Path: "SOCKS5"}
	for i := 0; i < 4; i++ {
		if i > 0 && !healthWait(ctx, delay) {
			item.Detail = "Время проверки истекло"
			return item
		}
		reused := false
		trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { reused = info.Reused }}
		req, e := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), "GET", target, nil)
		if e != nil {
			item.Detail = "Некорректный контрольный URL"
			return item
		}
		resp, e := client.Do(req)
		if e != nil {
			item.Detail = e.Error()
			return item
		}
		_, e = io.Copy(io.Discard, io.LimitReader(resp.Body, 65536))
		resp.Body.Close()
		item.MS = time.Since(start).Milliseconds()
		if e != nil || resp.StatusCode >= 400 {
			item.Detail = resp.Status
			return item
		}
		if i > 0 && !reused {
			item.Detail = fmt.Sprintf("Запрос %d открыл новое соединение. Возможен таймаут сервера.", i+1)
			return item
		}
	}
	item.OK = true
	item.Detail = "4 запроса по одному соединению"
	return item
}
