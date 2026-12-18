package main

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func serviceFixture() monitoredService {
	return monitoredService{ID: "abcdef012345", Name: "Video", Domains: []string{"video.example", "video-cdn.example"}, URLs: []string{"https://video.example/health", "https://video-cdn.example/sample"}, Policy: "auto"}
}
func checksFixture(direct, nfqws, vpn bool) []pathCheck {
	return []pathCheck{{Path: "direct", Available: true, Success: direct}, {Path: "nfqws", Available: true, Success: nfqws}, {Path: "vpn", Available: true, Success: vpn}}
}

func TestMonitorRouteHysteresis(t *testing.T) {
	c := defaultConfig()
	s := serviceFixture()
	at := time.Now()
	r := serviceRoute{}
	for i := 0; i < 2; i++ {
		var action string
		r, action = chooseServiceRoute(c, s, r, checksFixture(false, false, true), at)
		if action != "" || r.Path != "" {
			t.Fatal("switched before recovery threshold")
		}
	}
	r, action := chooseServiceRoute(c, s, r, checksFixture(false, false, true), at)
	if action == "" || r.Path != "vpn" {
		t.Fatal("working VPN was not selected")
	}
	for i := 0; i < 4; i++ {
		r, _ = chooseServiceRoute(c, s, r, checksFixture(true, true, true), at.Add(time.Second))
	}
	if r.Path != "vpn" {
		t.Fatal("hold-down ignored")
	}
	r, action = chooseServiceRoute(c, s, r, checksFixture(true, true, true), at.Add(301*time.Second))
	if r.Path != "direct" || action == "" {
		t.Fatal("recovery did not return to direct")
	}
	// Isolated failures must not switch an already established path.
	for i := 0; i < 2; i++ {
		r, _ = chooseServiceRoute(c, s, r, checksFixture(false, true, true), at.Add(602*time.Second))
		if r.Path != "direct" {
			t.Fatal("switched before failure threshold")
		}
	}
	r, _ = chooseServiceRoute(c, s, r, checksFixture(false, true, true), at.Add(602*time.Second))
	if r.Path != "nfqws" {
		t.Fatal("nfqws fallback not selected")
	}
}
func TestMonitorPinnedVPNNeverLeaksToDirect(t *testing.T) {
	c := defaultConfig()
	s := serviceFixture()
	s.Policy = "vpn"
	r, _ := chooseServiceRoute(c, s, serviceRoute{}, checksFixture(true, true, false), time.Now())
	if r.Path != "vpn" {
		t.Fatal("pinned VPN fell back")
	}
	s.Policy = "monitor"
	r, action := chooseServiceRoute(c, s, r, checksFixture(true, true, true), time.Now())
	if action != "" || r.Path != "" {
		t.Fatal("monitor-only resource changed routes")
	}
}
func TestMonitorUnavailablePathDoesNotRecover(t *testing.T) {
	c := defaultConfig()
	s := serviceFixture()
	r := serviceRoute{}
	checks := checksFixture(true, false, true)
	checks[0].Available = false
	for i := 0; i < 5; i++ {
		r, _ = chooseServiceRoute(c, s, r, checks, time.Now())
	}
	if r.Path != "vpn" {
		t.Fatal("unavailable probe path was treated as healthy")
	}
}
func TestMonitorConfigValidation(t *testing.T) {
	for _, bad := range []any{0, -1, 1.5, 86401, "oops"} {
		c := defaultConfig()
		section(c, "automation")["check_interval"] = bad
		if _, e := validateConfig(c); e == nil {
			t.Fatalf("accepted interval %v", bad)
		}
	}
	c := defaultConfig()
	section(c, "monitoring")["services"] = []any{M{"url": "https://video.example/", "domains": "video.example", "policy": "auto"}, M{"url": "https://cdn.video.example/", "domains": "cdn.video.example", "policy": "vpn"}}
	if _, e := validateConfig(c); e == nil {
		t.Fatal("overlapping managed domain groups accepted")
	}
	c = defaultConfig()
	section(c, "monitoring")["services"] = []any{M{"url": "http://192.168.1.1/", "policy": "auto"}}
	if _, e := validateConfig(c); e == nil {
		t.Fatal("local URL accepted for automatic VPN routing")
	}
	c = defaultConfig()
	section(c, "monitoring")["isp_interface"] = "ppp0;reboot"
	if _, e := validateConfig(c); e == nil {
		t.Fatal("shell injection accepted")
	}
	c = defaultConfig()
	section(c, "monitoring")["failure_threshold"] = 1.5
	if _, e := validateConfig(c); e == nil {
		t.Fatal("fractional threshold accepted")
	}
}
func TestMonitorDNSBlockPreservesExistingMappings(t *testing.T) {
	original := "dns:\n  ipset:\n    - existing.example/existing_set\n  ipset_file: \"\"\n  upstream_timeout: 10s\n"
	reports := []serviceReport{{Service: serviceFixture(), Route: serviceRoute{Path: "vpn"}}}
	updated, e := managedDNSConfig(original, reports)
	if e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(updated, "existing.example/existing_set") || !strings.Contains(updated, "video.example,video-cdn.example/KPR_abcdef012345") {
		t.Fatal(updated)
	}
	again, e := managedDNSConfig(updated, reports)
	if e != nil || again != updated {
		t.Fatal("DNS updates are not idempotent")
	}
	removed, e := managedDNSConfig(updated, nil)
	if e != nil || removed != original {
		t.Fatal("cleanup changed pre-existing DNS configuration")
	}
	if _, e := managedDNSConfig("dns:\n  ipset_file: external.txt\n", reports); e == nil {
		t.Fatal("external ipset configuration overwritten")
	}
}
func TestMonitorFirewallKeepsMarksAndGroups(t *testing.T) {
	c := defaultConfig()
	r := []serviceReport{{Service: serviceFixture(), Route: serviceRoute{Path: "vpn"}}}
	body := renderServiceFirewall(c, r)
	for _, fragment := range []string{"--dports 80,443", "--match-set KPR_abcdef012345", "0xd182/0xffffffff", "CONNMARK --save-mark", "icmp-port-unreachable"} {
		if !strings.Contains(body, fragment) {
			t.Fatal("missing " + fragment)
		}
	}
	r[0].Route.Path = "direct"
	if !strings.Contains(renderServiceFirewall(c, r), "0x4000d180/0xffffffff") {
		t.Fatal("direct path does not bypass nfqws")
	}
	if strings.Contains(body, "-F PREROUTING") || strings.Contains(body, "-F FORWARD") {
		t.Fatal("flushes unrelated router rules")
	}
	prep := renderMonitorPrepare(c)
	if strings.Index(prep, "check_rule 1080") > strings.Index(prep, "ip route replace") {
		t.Fatal("mutates routes before checking priority conflicts")
	}
}
func TestMonitorHTTPRequiresAllEndpointsAndBody(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/bad" {
			w.WriteHeader(503)
			return
		}
		io.WriteString(w, "expected healthy body")
	}))
	defer server.Close()
	c := defaultConfig()
	s := serviceFixture()
	s.Local = true
	s.URLs = []string{server.URL + "/ok", server.URL + "/bad"}
	s.Expected = "expected"
	r := probeService(context.Background(), c, s, "current")
	if r.Success || len(r.StatusCodes) != 2 {
		t.Fatalf("ignored failed endpoint: %#v", r)
	}
	s.URLs = s.URLs[:1]
	r = probeService(context.Background(), c, s, "current")
	if !r.Success || r.Bytes == 0 {
		t.Fatalf("healthy resource failed: %#v", r)
	}
	s.Expected = "missing"
	if probeService(context.Background(), c, s, "current").Success {
		t.Fatal("missing expected body was ignored")
	}
}
func TestMonitorSOCKSResolvesAtProxy(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "never-resolve-this.invalid" {
			t.Errorf("host=%s", r.Host)
		}
		io.WriteString(w, "healthy")
	}))
	defer upstream.Close()
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer listener.Close()
	seen := make(chan string, 1)
	go func() {
		conn, e := listener.Accept()
		if e != nil {
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		greeting := make([]byte, 3)
		if _, e = io.ReadFull(conn, greeting); e != nil {
			return
		}
		conn.Write([]byte{5, 0})
		header := make([]byte, 5)
		if _, e = io.ReadFull(conn, header); e != nil {
			return
		}
		if header[3] != 3 {
			return
		}
		host := make([]byte, int(header[4])+2)
		if _, e = io.ReadFull(conn, host); e != nil {
			return
		}
		seen <- string(host[:len(host)-2])
		target, e := net.Dial("tcp", strings.TrimPrefix(upstream.URL, "http://"))
		if e != nil {
			return
		}
		defer target.Close()
		conn.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0})
		go io.Copy(target, conn)
		io.Copy(conn, target)
	}()
	host, port, _ := net.SplitHostPort(listener.Addr().String())
	c := defaultConfig()
	section(c, "transparent_proxy")["proxy_host"] = host
	section(c, "transparent_proxy")["proxy_port"] = port
	s := serviceFixture()
	s.URLs = []string{"http://never-resolve-this.invalid/"}
	s.Expected = "healthy"
	check := probeService(context.Background(), c, s, "vpn")
	if !check.Success {
		t.Fatalf("SOCKS probe failed: %#v", check)
	}
	select {
	case h := <-seen:
		if h != "never-resolve-this.invalid" {
			t.Fatal(h)
		}
	case <-time.After(time.Second):
		t.Fatal("proxy did not receive domain")
	}
}
func dnsAnswerFixture() string {
	b := make([]byte, 12)
	binary.BigEndian.PutUint16(b[6:8], 1)
	b = append(b, 0, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 8, 8, 4, 4)
	return base64.StdEncoding.EncodeToString(b)
}
func TestMonitorDiscoveryFiltersAndDecodes(t *testing.T) {
	answer := dnsAnswerFixture()
	ips := dnsIPv4(answer)
	if len(ips) != 1 || ips[0] != "8.8.4.4" {
		t.Fatal(ips)
	}
	for _, bad := range []string{"invalid", base64.StdEncoding.EncodeToString([]byte{0, 1, 2}), answer[:len(answer)/2]} {
		if len(dnsIPv4(bad)) != 0 {
			t.Fatal("accepted corrupt DNS")
		}
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "querylog.json")
	var data strings.Builder
	for _, row := range []M{{"QH": "external.example", "T": now(), "Answer": answer}, {"QH": "blocked.example", "T": now(), "Answer": answer, "Result": M{"IsFiltered": true}}, {"QH": "localhost", "T": now(), "Answer": answer}, {"QH": "stale.example", "T": time.Now().Add(-25 * time.Hour).Format(time.RFC3339Nano), "Answer": answer}} {
		b, _ := json.Marshal(row)
		data.Write(b)
		data.WriteByte('\n')
	}
	os.WriteFile(path, []byte(data.String()), 0600)
	c := defaultConfig()
	section(c, "monitoring")["querylog_path"] = path
	found, e := recentDNS(c)
	if e != nil || len(found) != 1 || found[0].Domain != "external.example" {
		t.Fatalf("%#v %v", found, e)
	}
	m := section(c, "monitoring")
	m["discovery_enabled"] = true
	checkCount := func(want int) {
		t.Helper()
		if got := len(discoverResources(c)["items"].([]discoveredResource)); got != want {
			t.Fatalf("got %d domains, want %d", got, want)
		}
	}
	checkCount(1)
	m["excluded_domains"] = "EXTERNAL.example."
	checkCount(0)
	m["excluded_domains"] = "example"
	checkCount(1)
	m["excluded_domains"] = ""
	checkCount(1)
	m["services"] = []any{M{"url": "https://other.example", "check_urls": "https://external.example/api"}}
	checkCount(0)
	m["excluded_domains"] = "other.example"
	if len(monitoringServices(c)) != 1 {
		t.Fatal("blocked configured service")
	}
	m["excluded_domains"] = "bad domain"
	if validateMonitoring(c) == nil {
		t.Fatal("invalid exclusion")
	}
}
func TestMonitorBatchCyclesWithoutStarvation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
	defer server.Close()
	previousBase, previousState := baseDir, state
	baseDir = t.TempDir()
	state = M{}
	defer func() { baseDir = previousBase; state = previousState }()
	c := defaultConfig()
	section(c, "monitoring")["discovery_enabled"] = false
	section(c, "monitoring")["max_services"] = 1
	section(c, "monitoring")["services"] = []any{M{"url": server.URL + "/one"}, M{"url": server.URL + "/two"}}
	first := runResourceChecks(c)
	second := runResourceChecks(c)
	if first["success"] != true || second["success"] != true {
		t.Fatal(first, second)
	}
	a := first["services"].([]serviceReport)
	b := second["services"].([]serviceReport)
	if len(a) != 1 || len(b) != 2 || first["checked_in_cycle"] != 1 || second["checked_in_cycle"] != 1 {
		t.Fatal("batch cursor or cumulative results lost resources")
	}
}
func TestMonitorScheduleSaveAndFailures(t *testing.T) {
	previousBase, previousConfig := baseDir, configPath
	baseDir = t.TempDir()
	configPath = filepath.Join(baseDir, "config.json")
	defer func() { baseDir = previousBase; configPath = previousConfig }()
	c := defaultConfig()
	r := updateAutomation(c, M{"check_interval": float64(75), "enabled": true})
	if r["success"] != true {
		t.Fatal(r)
	}
	saved, e := loadConfig()
	if e != nil || integer(saved, "automation", "check_interval") != 75 {
		t.Fatal(saved, e)
	}
	for _, bad := range []any{0, -1, 3.5, 86401} {
		r = updateAutomation(saved, M{"check_interval": bad})
		if r["success"] == true {
			t.Fatalf("accepted %v", bad)
		}
	}
	configPath = filepath.Join(baseDir, "missing", "config.json")
	if updateAutomation(saved, M{"check_interval": 30})["success"] == true {
		t.Fatal("save failure reported as success")
	}
}

func TestMonitoringUpgradeAndLogs(t *testing.T) {
	c := healthFixture(t)
	oldPath := configPath
	configPath = filepath.Join(baseDir, "config.json")
	t.Cleanup(func() { configPath = oldPath })
	// Existing panels may not yet have monitoring or health sections.
	delete(c, "monitoring")
	delete(c, "vpn_health")
	section(c, "paths")["log_file"] = filepath.Join(baseDir, "main.log")
	section(c, "logging")["debug_log_file"] = filepath.Join(baseDir, "debug.log")
	if err := saveConfig(c); err != nil {
		t.Fatal(err)
	}
	c, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = validateConfig(c); err != nil {
		t.Fatal(err)
	}
	if boolean(c, "monitoring", "manage_routes") || boolean(c, "monitoring", "discovery_enabled") || integer(c, "vpn_health", "check_interval") != 30 {
		t.Fatal("unexpected monitoring defaults")
	}
	if err = os.WriteFile(str(c, "paths", "log_file"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err = saveVPNRecoveryState(vpnRecoveryState{Paused: true}); err != nil {
		t.Fatal(err)
	}
	writeVPNRecoveryLog(M{"message": "restored", "success": true})
	rec := httptest.NewRecorder()
	handler(rec, httptest.NewRequest("GET", "/api/logs", nil))
	var logs M
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &logs) != nil {
		t.Fatal(rec.Body.String())
	}
	if logs["exists"] != true || section(logs, "debug")["exists"] != false || !boolean(logs, "recovery", "exists") || !strings.Contains(str(logs, "recovery", "content"), "restored") {
		t.Fatal(logs)
	}
	clearLogs(c)
	if !fileExists(vpnRecoveryLogPath()) || !loadVPNRecoveryState().Paused {
		t.Fatal("log cleanup reset recovery state")
	}
}

func TestTUNSkipsSOCKSRecovery(t *testing.T) {
	c := healthFixture(t)
	section(c, "transparent_proxy")["mode"] = "tun-policy"
	if r := vpnHealthCycle(c, false, "test"); r["success"] != false || r["vpn_check"] != nil || fileExists(vpnHealthStatePath()) {
		t.Fatal(r)
	}
}

func TestPanelBundleIncludesMonitoring(t *testing.T) {
	rec := httptest.NewRecorder()
	handler(rec, httptest.NewRequest("GET", "/app.js", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "function renderMonitoringResults") || !strings.Contains(rec.Body.String(), "setup-overlay") {
		t.Fatal("incomplete JS bundle")
	}
}

func TestSeparateServices(t *testing.T) {
	legacy := M{"resources": M{"links": []any{
		M{"name": "Router", "url": "http://192.168.1.1", "monitor": true, "group": "LAN", "expected_text": "OK", "check_urls": "http://192.168.1.1/health"},
		M{"name": "Off", "url": "https://off.example", "monitor": false},
		M{"name": "Default", "url": "https://default.example"},
	}}}
	c := configWithDefaults(legacy)
	links := section(c, "resources")["links"].([]any)
	services := monitoringServices(c)
	if len(links) != 3 || links[0].(M)["group"] != "LAN" || links[0].(M)["monitor"] != nil || len(services) != 2 || services[0].Expected != "OK" || len(services[0].URLs) != 2 {
		t.Fatal("legacy migration failed", links, services)
	}
	if len(section(c, "monitoring")["services"].([]any)) != 3 {
		t.Fatal("disabled service lost")
	}
	section(c, "resources")["links"] = []any{M{"url": "http://192.168.1.2"}}
	if got := monitoringServices(configWithDefaults(c)); len(got) != 2 || got[0].Name != "Router" {
		t.Fatal("sidebar changes affected monitoring")
	}
	section(c, "monitoring")["services"] = []any{}
	if len(monitoringServices(configWithDefaults(c))) != 0 {
		t.Fatal("removed checks restored")
	}
	section(c, "monitoring")["services"] = []any{M{"url": "invalid"}}
	if _, err := validateConfig(c); err == nil {
		t.Fatal("invalid service accepted")
	}
}
