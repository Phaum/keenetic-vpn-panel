package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func opsFixture(t *testing.T) M {
	t.Helper()
	c := healthFixture(t)
	old := configPath
	configPath = filepath.Join(baseDir, "config.json")
	t.Cleanup(func() { configPath = old })
	t.Setenv("KVPN_WEBHOOK", "")
	if err := saveConfig(c); err != nil {
		t.Fatal(err)
	}
	return c
}
func apiTest(t *testing.T, path string, b M, want int) M {
	t.Helper()
	method := "GET"
	if b != nil {
		method = "POST"
	}
	payload, _ := json.Marshal(b)
	r := httptest.NewRecorder()
	handler(r, httptest.NewRequest(method, path, strings.NewReader(string(payload))))
	if r.Code != want {
		t.Fatalf("%s: %d %s", path, r.Code, r.Body.String())
	}
	var v M
	if err := json.Unmarshal(r.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	return v
}
func TestNetworkAPIAndRestore(t *testing.T) {
	c := opsFixture(t)
	r := apiTest(t, "/api/network", nil, 200)
	if section(r, "settings")["enabled"] != false {
		t.Fatal(r)
	}
	backup := apiTest(t, "/api/network/backup", M{}, 200)
	settings := section(c, "diagnostics")
	settings["domain"] = "example.org"
	apiTest(t, "/api/network/settings", settings, 200)
	compare := apiTest(t, "/api/network/compare", backup, 200)
	if !strings.Contains(string(mustJSON(compare)), "diagnostics.domain") {
		t.Fatal(compare)
	}
	apiTest(t, "/api/backups/restore", backup, 200)
	restored, err := loadConfig()
	if err != nil || str(restored, "diagnostics", "domain") != "example.com" {
		t.Fatal(err)
	}
	apiTest(t, "/api/backups/restore", M{"name": "missing"}, 400)
}
func mustJSON(m M) []byte { b, _ := json.Marshal(m); return b }
func TestBackupRetention(t *testing.T) {
	c := opsFixture(t)
	for i := 1; i < 9; i++ {
		section(c, "automation")["check_interval"] = i
		if err := saveConfig(c); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Millisecond)
	}
	names := backupNames()
	if len(names) != 5 {
		t.Fatal(names)
	}
	n, e := readBackup(names[0])
	if e != nil || integer(n, "automation", "check_interval") != 7 {
		t.Fatal(e)
	}
}
func TestBadSettingsLeaveConfigUntouched(t *testing.T) {
	c := opsFixture(t)
	for k, v := range (M{"interval": 59, "repair_proxy": "true", "domain": "a,b", "resolvers": "invalid"}) {
		d := clone(c["diagnostics"]).(M)
		d[k] = v
		apiTest(t, "/api/network/settings", d, 400)
	}
	if len(backupNames()) != 0 {
		t.Fatal("invalid configuration written")
	}
}
func TestNetworkDecision(t *testing.T) {
	c := defaultConfig()
	d := section(c, "diagnostics")
	r := networkReport{Device: "t2s0", WAN: vpnHealthReport{Success: true}, SOCKS: vpnHealthReport{Success: true}}
	if mayRepair(c, r, 3, time.Hour) {
		t.Fatal("must opt in")
	}
	d["enabled"] = true
	d["repair_proxy"] = true
	if !mayRepair(c, r, 2, time.Hour) || mayRepair(c, r, 1, time.Hour) || mayRepair(c, r, 2, time.Minute) {
		t.Fatal("threshold or cooldown")
	}
	r.WAN.Success = false
	if mayRepair(c, r, 3, time.Hour) {
		t.Fatal("WAN outage")
	}
	r.WAN.Success = true
	r.SOCKS.Success = false
	if mayRepair(c, r, 3, time.Hour) {
		t.Fatal("SOCKS outage")
	}
	r.SOCKS.Success = true
	r.Tunnel.Success = true
	if mayRepair(c, r, 3, time.Hour) {
		t.Fatal("healthy tunnel")
	}
}
func TestAlertTransitions(t *testing.T) {
	s := incident{}
	want := []bool{false, true, false, true, false}
	for i, ok := range []bool{false, false, false, true, true} {
		var alert bool
		s, alert = transition(s, ok)
		if alert != want[i] {
			t.Fatal(i)
		}
	}
}
func TestJournalRetention(t *testing.T) {
	opsFixture(t)
	for i := 0; i < 220; i++ {
		record(observation{Kind: "test", Name: "sample", Detail: strings.Repeat("x", 6000)})
	}
	for _, p := range []string{journalPath(), journalPath() + ".1"} {
		st, e := os.Stat(p)
		if e != nil || st.Size() > journalLimit {
			t.Fatal(e)
		}
	}
	n := len(observations())
	if n == 0 || n >= 220 {
		t.Fatal(n)
	}
}
func TestARPAndClientSummary(t *testing.T) {
	rows := readNeighbors(strings.NewReader("IP address HW type Flags HW address Mask Device\n192.0.2.1 0x1 0x2 00:11:22:33:44:55 * br0\n192.0.2.2 0x1 0x0 00:00:00:00:00:00 * br0"))
	if len(rows) != 2 || rows[0]["resolved"] != true || rows[1]["resolved"] != false {
		t.Fatal(rows)
	}
	q := M{"IP": "192.0.2.1", "T": now(), "Result": M{"IsFiltered": true}, "QH": "hidden.example"}
	attachClientDNS(strings.NewReader(string(mustJSON(q))), rows)
	if rows[0]["dns"].(*clientDNS).Filtered != 1 || rows[1]["dns"] != nil {
		t.Fatal(rows)
	}
}
func TestConnectionReuse(t *testing.T) {
	for _, closeConn := range []bool{false, true} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if closeConn {
				w.Header().Set("Connection", "close")
			}
			w.WriteHeader(204)
		}))
		r := continuity(context.Background(), &http.Transport{}, s.URL, time.Millisecond)
		s.Close()
		if r.OK == closeConn {
			t.Fatal(r)
		}
	}
}
func TestNetworkPageAndScript(t *testing.T) {
	source := baseDir
	opsFixture(t)
	missing := httptest.NewRecorder()
	handler(missing, httptest.NewRequest("GET", "/app.js", nil))
	if missing.Code != 500 || strings.Contains(missing.Body.String(), "function loadConfig") {
		t.Fatal("partially served bundle")
	}
	if err := os.MkdirAll(filepath.Join(baseDir, "web"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"styles.css", "ui.js"} {
		b, err := os.ReadFile(filepath.Join(source, "web", name))
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(baseDir, "web", name), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for path, match := range map[string]string{"/network.html": "net-options", "/app.js": "net-summary", "/styles.css": "net-series", "/api/network/history": "[]"} {
		rec := httptest.NewRecorder()
		handler(rec, httptest.NewRequest("GET", path, nil))
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), match) {
			t.Fatal(path, rec.Code)
		}
	}
}

func TestApplyFailureRollsBackConfig(t *testing.T) {
	c := opsFixture(t)
	bad := clone(c).(M)
	// A regular file in place of a directory forces artifact generation to fail.
	section(bad, "panel")["generated_script"] = "config.json/not-a-script"
	apiTest(t, "/api/config", bad, 500)
	got, err := loadConfig()
	if err != nil || str(got, "panel", "generated_script") != str(c, "panel", "generated_script") {
		t.Fatalf("config not restored: %v", err)
	}
	if len(observations()) == 0 {
		t.Fatal("missing failure event")
	}
}
func TestNetworkHistoryAttribution(t *testing.T) {
	c := opsFixture(t)
	r := networkReport{Location: "Example", SOCKS: vpnHealthReport{Success: true, Total: 2, Passed: 2, Checks: []M{{"success": true, "duration_ms": int64(10)}, {"success": true, "duration_ms": int64(20)}}}}
	saveReport(c, r)
	for _, x := range observations() {
		if x.Kind == "quality" && x.Name == "Example" && x.MS == 15 {
			return
		}
	}
	t.Fatal("missing location quality")
}
func TestPersistentDiagnosticOptions(t *testing.T) {
	c := opsFixture(t)
	d := diagnosticsDefaults()
	d["interval"] = 120
	apiTest(t, "/api/network/settings", d, 200)
	apiTest(t, "/api/config", c, 200)
	got, e := loadConfig()
	if e != nil || integer(got, "diagnostics", "interval") != 120 {
		t.Fatal("stale form overwrote diagnostics")
	}
}
func TestTailBounded(t *testing.T) {
	p := filepath.Join(t.TempDir(), "example.log")
	if e := os.WriteFile(p, []byte(strings.Repeat("x", 280000)+"\na\nb\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if s := tail(p, 10); s != "b\na" {
		t.Fatal(len(s))
	}
}
