package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type monitoredService struct {
	Audit    bool     `json:"-"`
	Timeout  int      `json:"timeout_seconds,omitempty"`
	Attempts int      `json:"attempts,omitempty"`
	Delay    int      `json:"retry_delay,omitempty"`
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Domains  []string `json:"domains"`
	URLs     []string `json:"urls"`
	Policy   string   `json:"policy"`
	Expected string   `json:"expected_text"`
	Local    bool     `json:"local"`
}
type pathCheck struct {
	Stages      *nfStages `json:"stages,omitempty"`
	CanStage    bool      `json:"-"`
	Attempts    int       `json:"attempts,omitempty"`
	Path        string    `json:"path"`
	Available   bool      `json:"available"`
	Success     bool      `json:"success"`
	DurationMS  int64     `json:"duration_ms"`
	Bytes       int64     `json:"bytes"`
	Error       string    `json:"error,omitempty"`
	StatusCodes []int     `json:"status_codes"`
}
type serviceRoute struct {
	RetryAt           time.Time      `json:"retry_at"`
	NFCheckAt         time.Time      `json:"nf_check_at"`
	NFRetry           time.Time      `json:"nf_retry"`
	NFMiss            int            `json:"nf_miss,omitempty"`
	DirectMiss        int            `json:"direct_miss,omitempty"`
	DiscoveryFailures int            `json:"discovery_failures,omitempty"`
	Path              string         `json:"path"`
	ChangedAt         time.Time      `json:"changed_at"`
	Failures          int            `json:"failures"`
	Successes         map[string]int `json:"successes"`
	Fingerprint       string         `json:"fingerprint"`
}
type serviceReport struct {
	Service   monitoredService `json:"service"`
	Paths     []pathCheck      `json:"paths"`
	Route     serviceRoute     `json:"route"`
	Action    string           `json:"action,omitempty"`
	CheckedAt string           `json:"checked_at"`
}

var monitorMu sync.Mutex
var monitorRouteMu sync.Mutex
var monitorCancelMu sync.Mutex
var activeMonitorCancel context.CancelFunc

func cancelResourceChecks() {
	monitorCancelMu.Lock()
	defer monitorCancelMu.Unlock()
	if activeMonitorCancel != nil {
		activeMonitorCancel()
	}
}

func monitorDefaults() M {
	return M{"nfqws_auto": false, "nfqws_audit": false, "nfqws_detail": false, "auto_return": true, "repeat_routes": false, "fallback_order": "direct,nfqws,vpn", "nfqws_wait": 30, "manage_routes": false, "auto_add": false, "auto_add_threshold": 3, "discovery_enabled": false, "excluded_domains": "", "querylog_path": "/opt/etc/AdGuardHome/data/querylog.json", "adguard_config": "/opt/etc/AdGuardHome/AdGuardHome.yaml", "adguard_init": "/opt/etc/init.d/S99adguardhome", "isp_interface": "ppp0", "vpn_interface": "t2s0", "lan_interface": "br0", "nfqws_hostlist": "/opt/etc/nfqws2/lists/user.list", "failure_threshold": 3, "recovery_threshold": 3, "hold_seconds": 300, "timeout_seconds": 12, "max_services": 32}
}
func stringValue(m M, key, fallback string) string {
	v, ok := m[key]
	if !ok || v == nil {
		return fallback
	}
	return strings.TrimSpace(fmt.Sprint(v))
}
func serviceID(url string) string { h := sha256.Sum256([]byte(url)); return hex.EncodeToString(h[:6]) }
func privateHost(h string) bool {
	ip := net.ParseIP(h)
	return h == "localhost" || !strings.Contains(h, ".") || strings.HasSuffix(h, ".local") || strings.HasSuffix(h, ".lan") || ip != nil && (ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified())
}
func monitoringServices(c M) []monitoredService {
	out := []monitoredService{}
	links, _ := section(c, "monitoring")["services"].([]any)
	for _, v := range links {
		m, ok := v.(M)
		if !ok || m["monitor"] == false {
			continue
		}
		u, e := url.Parse(stringValue(m, "url", ""))
		if e != nil || u.Hostname() == "" {
			continue
		}
		domains := csv(stringValue(m, "domains", u.Hostname()))
		if len(domains) == 0 {
			domains = []string{u.Hostname()}
		}
		urls := []string{u.String()}
		for _, p := range strings.Fields(stringValue(m, "check_urls", "")) {
			if p != u.String() {
				urls = append(urls, p)
			}
		}
		opts := M{"row": m}
		out = append(out, monitoredService{Timeout: integer(opts, "row", "timeout_seconds"), Attempts: integer(opts, "row", "attempts"), Delay: integer(opts, "row", "retry_delay"), ID: serviceID(u.String()), Name: stringValue(m, "name", u.Hostname()), Domains: domains, URLs: urls, Policy: stringValue(m, "policy", "monitor"), Expected: stringValue(m, "expected_text", ""), Local: privateHost(u.Hostname())})
	}
	return out
}
func validateMonitoring(c M) error {
	if err := validateDevicePolicies(c); err != nil {
		return err
	}
	services, ok := section(c, "monitoring")["services"].([]any)
	if !ok {
		return fmt.Errorf("monitoring.services must be an array")
	}
	for i, v := range services {
		m, ok := v.(M)
		u, err := url.Parse(stringValue(m, "url", ""))
		if !ok || err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
			return fmt.Errorf("Укажите корректный URL для сервиса №%d", i+1)
		}
		if err := validateProbeOptions(m); err != nil {
			return fmt.Errorf("Сервис №%d: %w", i+1, err)
		}
	}
	m := section(c, "monitoring")
	for _, key := range []string{"nfqws_auto", "auto_return", "repeat_routes", "nfqws_audit", "nfqws_detail"} {
		if _, ok := m[key].(bool); !ok {
			return fmt.Errorf("monitoring.%s must be boolean", key)
		}
	}
	order := routeOrder(str(c, "monitoring", "fallback_order"))
	if order == nil {
		return fmt.Errorf("Некорректный порядок маршрутов")
	}
	m["fallback_order"] = strings.Join(order, ",")
	wait, err := strconv.Atoi(fmt.Sprint(m["nfqws_wait"]))
	if err != nil || wait < 5 || wait > 3600 {
		return fmt.Errorf("Пауза NFQWS2 от 5 до 3600 секунд")
	}
	m["nfqws_wait"] = wait
	if m["nfqws_auto"] == true && m["nfqws_hostlist"] != nfList {
		return fmt.Errorf("Автозапись поддерживается только для " + nfList)
	}
	if _, ok := m["auto_add"].(bool); !ok {
		return fmt.Errorf("monitoring.auto_add must be boolean")
	}
	threshold, e := strconv.Atoi(fmt.Sprint(m["auto_add_threshold"]))
	if e != nil || threshold < 1 || threshold > 100 {
		return fmt.Errorf("Укажите от 1 до 100 сбоев для автодобавления")
	}
	m["auto_add_threshold"] = threshold
	if raw, exists := m["excluded_domains"]; exists {
		value, ok := raw.(string)
		if !ok {
			return fmt.Errorf("monitoring.excluded_domains must be a string")
		}
		clean, err := normalizeDomains(value, "monitoring.excluded_domains")
		if err != nil {
			return err
		}
		m["excluded_domains"] = clean
	}
	for _, k := range []string{"failure_threshold", "recovery_threshold", "hold_seconds", "timeout_seconds", "max_services"} {
		n, err := strconv.Atoi(fmt.Sprint(m[k]))
		if err != nil || n < 1 || n > 86400 {
			return fmt.Errorf("monitoring.%s must be an integer from 1 to 86400", k)
		}
		m[k] = n
	}
	if integer(c, "monitoring", "max_services") > 128 {
		return fmt.Errorf("monitoring.max_services must not exceed 128")
	}
	if integer(c, "monitoring", "timeout_seconds") > 60 {
		return fmt.Errorf("monitoring.timeout_seconds must not exceed 60")
	}
	for _, k := range []string{"isp_interface", "vpn_interface", "lan_interface"} {
		if !interfaceRE.MatchString(str(c, "monitoring", k)) {
			return fmt.Errorf("Invalid monitoring.%s", k)
		}
	}
	if integer(c, "automation", "check_interval") > 86400 {
		return fmt.Errorf("Check interval must not exceed 86400 seconds")
	}
	seen := map[string]bool{}
	domains := map[string]string{}
	for _, s := range monitoringServices(c) {
		if seen[s.ID] {
			return fmt.Errorf("Duplicate monitored URL: %s", s.URLs[0])
		}
		seen[s.ID] = true
		if s.Policy != "monitor" && s.Policy != "auto" && s.Policy != "direct" && s.Policy != "nfqws" && s.Policy != "vpn" {
			return fmt.Errorf("Invalid resource policy: %s", s.Policy)
		}
		if s.Local && s.Policy != "monitor" {
			return fmt.Errorf("Local resources support monitoring only: %s", s.Name)
		}
		if len(s.URLs) > 8 {
			return fmt.Errorf("At most 8 probe URLs per service")
		}
		if len(s.Domains) > 32 {
			return fmt.Errorf("At most 32 domains per service")
		}
		for _, p := range s.URLs {
			u, e := url.Parse(p)
			if e != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
				return fmt.Errorf("Invalid probe URL: %s", p)
			}
			if !s.Local && privateHost(u.Hostname()) {
				return fmt.Errorf("Public services cannot contain local probe URLs")
			}
			if s.Policy != "monitor" && u.Port() != "" && u.Port() != "80" && u.Port() != "443" {
				return fmt.Errorf("Managed services support HTTP/HTTPS ports 80 and 443")
			}
			if s.Policy != "monitor" && !serviceOwnsHost(s, u.Hostname()) {
				return fmt.Errorf("Probe host %s must be included in resource.domains", u.Hostname())
			}
		}
		for _, d := range s.Domains {
			normal, e := normalizeDomains(d, "resource.domains")
			if e != nil || normal != d {
				return fmt.Errorf("Invalid domain: %s", d)
			}
			if s.Policy != "monitor" {
				for old, id := range domains {
					if id != s.ID && (old == d || strings.HasSuffix(old, "."+d) || strings.HasSuffix(d, "."+old)) {
						return fmt.Errorf("Overlapping service domains: %s and %s", old, d)
					}
				}
				domains[d] = s.ID
			}
		}
	}
	return nil
}
func nfqwsCovers(c M, s monitoredService) bool {
	queues, err := os.ReadFile("/proc/net/netfilter/nfnetlink_queue")
	if err != nil || len(strings.TrimSpace(string(queues))) == 0 {
		return false
	}
	b, e := os.ReadFile(str(c, "monitoring", "nfqws_hostlist"))
	if e != nil {
		return false
	}
	if str(c, "monitoring", "nfqws_hostlist") == nfList {
		excluded, e := os.ReadFile(filepath.Join(filepath.Dir(nfList), "exclude.list"))
		if e != nil || !eligibleNF(s, nfNames(string(excluded))) {
			return false
		}
	}
	known := map[string]bool{}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(strings.SplitN(line, "#", 2)[0])
		known[line] = true
	}
	for _, p := range s.URLs {
		u, _ := url.Parse(p)
		h := u.Hostname()
		found := false
		for h != "" {
			if known[h] {
				found = true
				break
			}
			i := strings.IndexByte(h, '.')
			if i < 0 {
				break
			}
			h = h[i+1:]
		}
		if !found {
			return false
		}
	}
	return true
}
func probeOnce(ctx context.Context, c M, s monitoredService, path string) pathCheck {
	timeout := s.Timeout
	if timeout <= 0 {
		timeout = integer(c, "monitoring", "timeout_seconds")
	}
	r := pathCheck{Path: path, Available: true, StatusCodes: []int{}}
	if path == "nfqws" && !nfqwsCovers(c, s) {
		r.CanStage = s.Policy == "auto" && canStageNF(c, s)
		r.Available = false
		r.Error = "Домены проверок не включены в список nfqws"
		return r
	}
	transport := &http.Transport{DisableKeepAlives: true, ResponseHeaderTimeout: time.Duration(timeout) * time.Second}
	defer transport.CloseIdleConnections()
	dialer := &net.Dialer{Timeout: time.Duration(integer(c, "vpn", "connect_timeout")) * time.Second}
	switch path {
	case "direct", "nfqws":
		if !routingPrepared(c) {
			r.Available = false
			r.Error = "Изолированные пути ещё не подготовлены"
			return r
		}
		if s.Audit {
			dialer.ControlContext = func(ctx context.Context, network, address string, conn syscall.RawConn) error {
				host, _, err := net.SplitHostPort(address)
				ip := net.ParseIP(host)
				if err != nil || ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() {
					return fmt.Errorf("Пропущен локальный адрес")
				}
				return dialer.Control(network, address, conn)
			}
		}
		mark := directProbeMark
		if path == "nfqws" {
			mark = nfqwsProbeMark
		}
		dialer.Control = probeSocketControl(mark)
		dialer.Resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "udp", "127.0.0.1:53")
		}}
		transport.DialContext = func(ctx context.Context, _, address string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp4", address)
		}
	case "vpn":
		if str(c, "transparent_proxy", "mode") == "tun-policy" {
			device, err := activeTunnel(c)
			if err != nil {
				r.Available = false
				r.Error = err.Error()
				return r
			}
			dialer.Control = boundControl(device, integer(c, "transparent_proxy", "tun_fwmark"))
			transport.DialContext = func(ctx context.Context, _ string, address string) (net.Conn, error) {
				return dialer.DialContext(ctx, "tcp4", address)
			}
		} else {
			transport.DialContext = socksDialer(net.JoinHostPort(str(c, "transparent_proxy", "proxy_host"), fmt.Sprint(integer(c, "transparent_proxy", "proxy_port"))), dialer)
		}
	default:
		transport.DialContext = dialer.DialContext
	}
	var stages func() *nfStages
	if s.Audit {
		ctx, stages = traceNF(transport, ctx)
	}
	client := &http.Client{Transport: transport, Timeout: time.Duration(timeout) * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if s.Audit && (req.URL.Scheme != "https" || req.URL.Port() != "" && req.URL.Port() != "443") {
			return http.ErrUseLastResponse
		}
		if len(via) >= 5 {
			return fmt.Errorf("Too many redirects")
		}
		if !s.Local && privateHost(req.URL.Hostname()) {
			return fmt.Errorf("Redirect to local resource")
		}
		if (s.Audit || s.Policy != "monitor") && !serviceOwnsHost(s, req.URL.Hostname()) {
			return fmt.Errorf("Редирект на %s вне доменов сервиса", req.URL.Hostname())
		}
		return nil
	}}
	start := time.Now()
	for i, target := range s.URLs {
		req, e := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if e != nil {
			r.Error = e.Error()
			break
		}
		req.Header.Set("User-Agent", "Keenetic-VPN-Panel/monitor")
		req.Header.Set("Range", "bytes=0-1048575")
		if s.Audit {
			req.Header.Set("Range", "bytes=0-4095")
		}
		resp, e := client.Do(req)
		if stages != nil {
			r.Stages = stages()
			if resp != nil {
				r.Stages.Destination = resp.Request.URL.Hostname()
				if e != nil || resp.StatusCode >= 300 && resp.StatusCode < 400 {
					r.StatusCodes = append(r.StatusCodes, resp.StatusCode)
					if loc, err := resp.Location(); err == nil {
						r.Stages.Destination = loc.Hostname()
					}
					if e == nil {
						resp.Body.Close()
						e = fmt.Errorf("Выход за пределы HTTPS сервиса")
					}
				}
			}
			if e != nil {
				r.Error = e.Error()
				if ue, ok := e.(*url.Error); ok {
					r.Error = ue.Err.Error()
				}
				break
			}
		}
		if e != nil {
			r.Error = e.Error()
			break
		}
		size := int64(1048577)
		if s.Audit {
			size = 4096
		}
		data, e := io.ReadAll(io.LimitReader(resp.Body, size))
		resp.Body.Close()
		r.Bytes += int64(len(data))
		r.StatusCodes = append(r.StatusCodes, resp.StatusCode)
		if e != nil {
			r.Error = e.Error()
			break
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 400 {
			r.Error = fmt.Sprintf("HTTP %d: %s", resp.StatusCode, target)
			break
		}
		if i == 0 && !strings.Contains(string(data), s.Expected) {
			r.Error = "Ожидаемый текст не найден"
			break
		}
	}
	r.DurationMS = time.Since(start).Milliseconds()
	r.Success = r.Error == "" && len(r.StatusCodes) == len(s.URLs)
	return r
}

func serviceOwnsHost(s monitoredService, host string) bool {
	for _, d := range s.Domains {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}
func chooseServiceRoute(c M, s monitoredService, old serviceRoute, checks []pathCheck, at time.Time) (serviceRoute, string) {
	fingerprint := routeFingerprint(s)
	if old.Fingerprint != fingerprint {
		old = serviceRoute{Fingerprint: fingerprint, Successes: map[string]int{}}
	}
	if old.Successes == nil {
		old.Successes = map[string]int{}
	}
	ok := map[string]bool{}
	for _, r := range checks {
		ok[r.Path] = r.Available && r.Success
		if ok[r.Path] {
			old.Successes[r.Path]++
		} else {
			old.Successes[r.Path] = 0
		}
	}
	if s.Policy == "monitor" || s.Local {
		return old, ""
	}
	target := s.Policy
	if target == "auto" {
		var action string
		target, action = autoPath(c, s, &old, checks, ok, at)
		if target == "" {
			return old, action
		}
	}
	if target == old.Path {
		return old, ""
	}
	previous := old.Path
	old.Path = target
	old.ChangedAt = at
	old.Failures = 0
	return old, fmt.Sprintf("%s → %s", previous, target)
}
func loadServiceRoutes() map[string]serviceRoute {
	out := map[string]serviceRoute{}
	b, _ := os.ReadFile(filepath.Join(baseDir, "generated", "service-routes.json"))
	_ = json.Unmarshal(b, &out)
	return out
}

// Resolve IDs only against the current saved services and DNS discoveries.
func selectServices(services []monitoredService, ids map[string]bool) []monitoredService {
	selected := []monitoredService{}
	for _, s := range services {
		if ids[s.ID] {
			selected = append(selected, s)
		}
	}
	return selected
}

func startServiceCheck(w http.ResponseWriter, c, b M) {
	raw, ok := b["ids"].([]any)
	audit := b["nf_audit"] == true
	var selected []string
	if rawNames, exists := b["nf_domains"]; exists {
		values, ok := rawNames.([]any)
		if !audit || !ok || len(values) == 0 || len(values) > 512 {
			jsonOut(w, 400, M{"error": "Выберите от 1 до 512 доменов user.list."})
			return
		}
		for _, v := range values {
			d, _ := v.(string)
			selected = append(selected, d)
		}
	}
	if b["configured"] == true || audit {
		raw = []any{}
		ok = true
		for _, s := range monitoringServices(c) {
			raw = append(raw, s.ID)
		}
	}
	if !audit && (!ok || len(raw) == 0) {
		jsonOut(w, 400, M{"error": "Не выбраны сервисы."})
		return
	}
	ids := map[string]bool{}
	for _, v := range raw {
		id, _ := v.(string)
		if _, err := hex.DecodeString(id); len(id) != 12 || err != nil {
			jsonOut(w, 400, M{"error": "Некорректный ID сервиса."})
			return
		}
		ids[id] = true
	}
	apply := b["apply"] == true
	if apply && (c["trial"] == true || !boolean(c, "monitoring", "manage_routes")) {
		jsonOut(w, 403, M{"error": "Управление маршрутами отключено."})
		return
	}
	if !monitorMu.TryLock() {
		jsonOut(w, 409, M{"error": "Уже идёт проверка сервисов. Повторите после её завершения."})
		return
	}
	job := now()
	setState("service_job", M{"id": job, "running": true})
	go func() {
		defer monitorMu.Unlock()
		var out M
		if audit {
			out = auditNF(c, true, selected)
		} else {
			out = resourceCycle(c, ids, apply)
		}
		setState("service_job", M{"id": job, "running": false, "success": out["success"], "message": out["message"]})
	}()
	jsonOut(w, 202, M{"id": job})
}

func runResourceChecks(c M) M {
	if !monitorMu.TryLock() {
		return result(false, "Проверка ресурсов уже выполняется.")
	}
	defer monitorMu.Unlock()
	out := resourceCycle(c, nil, true)
	if boolean(c, "monitoring", "nfqws_audit") && out["success"] == true {
		auditNF(c, false, nil)
	}
	return out
}

// Caller holds monitorMu. Targeted probes never advance the scheduler cursor.
func resourceCycle(c M, ids map[string]bool, apply bool) M {
	vpnTrafficMu.RLock()
	defer vpnTrafficMu.RUnlock()
	setState("resource_checks_running", true)
	defer setState("resource_checks_running", false)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	monitorCancelMu.Lock()
	activeMonitorCancel = cancel
	monitorCancelMu.Unlock()
	defer func() { monitorCancelMu.Lock(); activeMonitorCancel = nil; monitorCancelMu.Unlock() }()
	if _, err := os.Stat(filepath.Join(baseDir, "generated", "monitoring-prepared")); err == nil && apply && !routingPrepared(c) {
		prepareMonitoring(c)
	}
	services := monitoringServices(c)
	configured := len(services)
	discovered := map[string]discoveredResource{}
	if boolean(c, "monitoring", "discovery_enabled") {
		discovery := discoverResources(c)
		if items, ok := discovery["items"].([]discoveredResource); ok {
			for _, item := range items {
				target := "https://" + item.Domain + "/"
				duplicate := false
				for _, s := range services {
					for _, d := range s.Domains {
						if item.Domain == d || strings.HasSuffix(item.Domain, "."+d) {
							duplicate = true
						}
					}
				}
				if !duplicate {
					discovered[serviceID(target)] = item
					services = append(services, monitoredService{ID: serviceID(target), Name: item.Domain, Domains: []string{item.Domain}, URLs: []string{target}, Policy: "monitor"})
				}
			}
		}
	}
	old := loadServiceRoutes()
	total := len(services)
	validIDs := map[string]bool{}
	for _, s := range services {
		validIDs[s.ID] = true
	}
	limit := integer(c, "monitoring", "max_services")
	if ids != nil {
		services = selectServices(services, ids)
		if len(services) != len(ids) {
			return result(false, "Список сервисов изменился. Обновите результаты проверок.")
		}
	} else if total > limit {
		// Round-robin, including explicitly configured resources: no tail of the list starves.
		cursor := 0
		if n, ok := snapshot()["resource_check_cursor"].(float64); ok {
			cursor = int(n)
		}
		batch := make([]monitoredService, 0, limit)
		seen := map[string]bool{}
		for _, s := range services[:configured] {
			if len(batch) >= (limit+1)/2 {
				break
			}
			r := old[s.ID]
			if manageNF(c) && s.Policy == "auto" && !r.NFCheckAt.IsZero() && !time.Now().Before(r.NFCheckAt) {
				batch = append(batch, s)
				seen[s.ID] = true
			}
		}
		for len(batch) < limit {
			s := services[cursor%total]
			cursor++
			if !seen[s.ID] {
				batch = append(batch, s)
			}
		}
		setState("resource_check_cursor", cursor%total)
		services = batch
	}
	next := map[string]serviceRoute{}
	for id, r := range old {
		if validIDs[id] {
			next[id] = r
		}
	}
	reports := make([]serviceReport, len(services))
	jobs := make(chan int)
	var wg sync.WaitGroup
	for n := 0; n < 4; n++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				s := services[i]
				paths := []string{"direct", "nfqws", "vpn"}
				if s.Policy == "auto" {
					paths = routeOrder(str(c, "monitoring", "fallback_order"))
				}
				if s.Local {
					paths = []string{"current"}
				}
				checks := []pathCheck{}
				for _, p := range paths {
					probe := s
					if _, ok := discovered[s.ID]; ok && boolean(c, "monitoring", "auto_add") {
						// Apply the same redirect constraints as the future managed service.
						probe.Policy = "auto"
					}
					checks = append(checks, probeService(ctx, c, probe, p))
				}
				route, action := old[s.ID], ""
				if apply {
					route, action = chooseServiceRoute(c, s, route, checks, time.Now())
				}
				reports[i] = serviceReport{Service: s, Paths: checks, Route: route, Action: action, CheckedAt: now()}
			}
		}()
	}
	for i := range services {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	autoMessage := ""
	if ids == nil && ctx.Err() == nil && len(discovered) > 0 {
		var added int
		c, added, autoMessage = promoteDiscovered(ctx, c, discovered, reports, func() bool { return probeVPNHealth(ctx, c, false).Success })
		configured += added
	}
	for _, r := range reports {
		next[r.Service.ID] = r.Route
	}
	routing := M{"success": true, "message": "Только наблюдение; управление маршрутами выключено."}
	if ctx.Err() != nil {
		routing = result(false, "Проверка отменена или превышено время цикла.")
	}
	if apply && ctx.Err() == nil && boolean(c, "monitoring", "manage_routes") {
		// Include all configured services, even when the current batch checks only a subset.
		all := append([]serviceReport(nil), reports...)
		checked := map[string]bool{}
		for _, r := range reports {
			checked[r.Service.ID] = true
		}
		for _, s := range monitoringServices(c) {
			if !checked[s.ID] {
				all = append(all, serviceReport{Service: s, Route: old[s.ID]})
				next[s.ID] = old[s.ID]
			}
		}
		routing = applyServiceRoutes(c, all)
		if routing["success"] == true {
			for i := range reports {
				r := &reports[i]
				if !r.Route.NFCheckAt.IsZero() && old[r.Service.ID].NFCheckAt.IsZero() {
					r.Route.NFCheckAt = time.Now().Add(time.Duration(integer(c, "monitoring", "nfqws_wait")) * time.Second)
					next[r.Service.ID] = r.Route
				}
			}
		}
		if routing["success"] != true {
			for i := range reports {
				reports[i].Action = "Маршрут не применён"
				reports[i].Route = old[reports[i].Service.ID]
			}
			next = old
		}
	}
	if !boolean(c, "monitoring", "manage_routes") {
		for i := range reports {
			if reports[i].Action != "" && reports[i].Route.Path != "" {
				reports[i].Action = "Рекомендация: " + reports[i].Route.Path
			}
			reports[i].Route.Path = old[reports[i].Service.ID].Path
			reports[i].Route.ChangedAt = old[reports[i].Service.ID].ChangedAt
			next[reports[i].Service.ID] = reports[i].Route
		}
	}
	if apply && ctx.Err() == nil && routing["success"] == true {
		if e := writeServiceRoutes(next); e != nil {
			routing = result(false, e.Error())
		} else if boolean(c, "monitoring", "repeat_routes") {
			select {
			case routeRetryWake <- struct{}{}:
			default:
			}
		}
		if boolean(c, "monitoring", "manage_routes") {
			for _, report := range reports {
				if report.Action != "" && report.Action != "Маршрут не применён" {
					appendServiceEvent(c, report)
				}
			}
		}
	}
	cached := map[string]serviceReport{}
	if previous, ok := snapshot()["last_resource_checks"].(M); ok {
		var previousReports []serviceReport
		b, _ := json.Marshal(previous["services"])
		_ = json.Unmarshal(b, &previousReports)
		for _, report := range previousReports {
			if validIDs[report.Service.ID] {
				cached[report.Service.ID] = report
			}
		}
	}
	for _, report := range reports {
		cached[report.Service.ID] = report
	}
	allReports := []serviceReport{}
	for _, report := range cached {
		allReports = append(allReports, report)
	}
	sort.Slice(allReports, func(i, j int) bool { return allReports[i].Service.Name < allReports[j].Service.Name })
	r := M{"success": ctx.Err() == nil && routing["success"] == true, "message": fmt.Sprintf("Проверено за цикл: %d из %d; результаты остальных сохраняются", len(reports), total), "checked_at": now(), "services": allReports, "checked_in_cycle": len(reports), "routing": routing, "discovery": discoverResources(c), "total_configured": configured, "total_discovered_and_configured": total, "managed": boolean(c, "monitoring", "manage_routes")}
	if ids != nil && r["success"] != true {
		return result(false, stringValue(routing, "message", "Проверка не завершена."))
	}
	if ctx.Err() == nil {
		if autoMessage != "" {
			r["message"] = fmt.Sprint(r["message"]) + " · " + autoMessage
		}
		logServiceChecks(reports)
	}
	if ids == nil && ctx.Err() == nil {
		discoveryIssue, routeIssue, autoIssue := "", "", ""
		if d, ok := r["discovery"].(M); ok && d["available"] == false {
			discoveryIssue = stringValue(d, "message", "Не удалось прочитать журнал DNS.")
		}
		if routing["success"] == false {
			routeIssue = stringValue(routing, "message", "Ошибка применения маршрутов.")
		}
		if autoMessage != "" && !strings.HasPrefix(autoMessage, "Добавлено сервисов") {
			autoIssue = autoMessage
		}
		sampleAutomation("discovery", discoveryIssue, false)
		sampleAutomation("routes", routeIssue, false)
		sampleAutomation("auto", autoIssue, false)
	}
	debugEvent(c, "service_checks", M{"success": r["success"], "checked": len(reports), "total": total, "targeted": ids != nil})
	setState("last_resource_checks", r)
	return r
}
func writeServiceRoutes(routes map[string]serviceRoute) error {
	path := filepath.Join(baseDir, "generated", "service-routes.json")
	if e := os.MkdirAll(filepath.Dir(path), 0755); e != nil {
		return e
	}
	b, e := json.MarshalIndent(routes, "", "  ")
	if e != nil {
		return e
	}
	if e = os.WriteFile(path+".tmp", b, 0600); e != nil {
		return e
	}
	return os.Rename(path+".tmp", path)
}
func sortedServices(reports []serviceReport) []serviceReport {
	out := append([]serviceReport(nil), reports...)
	sort.Slice(out, func(i, j int) bool { return out[i].Service.ID < out[j].Service.ID })
	return out
}

func appendServiceEvent(c M, report serviceReport) {
	path := str(c, "paths", "log_file")
	if os.MkdirAll(filepath.Dir(path), 0755) != nil {
		return
	}
	if info, e := os.Stat(path); e == nil && info.Size() > 262144 {
		_ = os.Rename(path, path+".1")
	}
	file, e := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if e != nil {
		return
	}
	defer file.Close()
	_ = json.NewEncoder(file).Encode(M{"event": "service_route_changed", "executed_at": now(), "service": report.Service.Name, "action": report.Action, "domains": report.Service.Domains, "path": report.Route.Path})
}
