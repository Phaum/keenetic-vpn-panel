package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func healthFixture(t *testing.T) M {
	t.Helper()
	previousBase, previousState := baseDir, state
	baseDir = t.TempDir()
	state = M{}
	t.Cleanup(func() { delete(vpnRecoveryCache, vpnHealthStatePath()); baseDir = previousBase; state = previousState })
	return defaultConfig()
}
func recoveryFixture() (*vpnRecoveryDeps, *[]string) {
	selected := "A"
	calls := []string{}
	d := &vpnRecoveryDeps{
		Probe: func(_ context.Context, vpn bool) vpnHealthReport {
			return vpnHealthReport{Success: !vpn || selected == "B"}
		},
		Status:    func(context.Context) (bool, string) { return true, selected },
		Connect:   func(_ context.Context, loc string) bool { calls = append(calls, loc); selected = loc; return true },
		Locations: func(context.Context) []string { return []string{"A", "B", "C"} },
		Wait:      func(ctx context.Context, _ time.Duration) bool { return ctx.Err() == nil },
	}
	return d, &calls
}
func TestVPNHealthConfirmedFailureRecovers(t *testing.T) {
	c := healthFixture(t)
	d, calls := recoveryFixture()
	first := vpnHealthCycleWithDeps(c, false, "test", *d)
	if first["success"] == true || len(*calls) != 0 {
		t.Fatal("switched on a single failed check", first, *calls)
	}
	second := vpnHealthCycleWithDeps(c, false, "test", *d)
	if second["success"] != true || strings.Join(*calls, ",") != "A,B" {
		t.Fatal(second, *calls)
	}
	s := loadVPNRecoveryState()
	if s.LastGood != "B" || s.Failures != 0 || s.NextAttempt.IsZero() {
		t.Fatal(s)
	}
	if _, err := os.Stat(filepath.Join(baseDir, "generated", "vpn-recovery.jsonl")); err != nil {
		t.Fatal(err)
	}
}
func TestVPNHealthWANOutageDoesNotRotate(t *testing.T) {
	c := healthFixture(t)
	d, calls := recoveryFixture()
	d.Probe = func(context.Context, bool) vpnHealthReport { return vpnHealthReport{} }
	for i := 0; i < 4; i++ {
		r := vpnHealthCycleWithDeps(c, false, "test", *d)
		if r["recovery_attempted"] == true {
			t.Fatal(r)
		}
	}
	if len(*calls) != 0 || loadVPNRecoveryState().Failures != 0 {
		t.Fatal("rotated during WAN outage", *calls)
	}
}
func TestVPNHealthPauseAndCooldownSurviveRestart(t *testing.T) {
	c := healthFixture(t)
	d, calls := recoveryFixture()
	s := vpnRecoveryState{Paused: true, Quarantine: map[string]time.Time{}}
	if err := saveVPNRecoveryState(s); err != nil {
		t.Fatal(err)
	}
	delete(vpnRecoveryCache, vpnHealthStatePath())
	probes := 0
	d.Probe = func(_ context.Context, vpn bool) vpnHealthReport { probes++; return vpnHealthReport{Success: !vpn} }
	vpnHealthCycleWithDeps(c, false, "test", *d)
	if probes != 0 {
		t.Fatal("manual disconnect did not pause automation")
	}
	s.Paused = false
	s.Failures = 3
	s.NextAttempt = time.Now().Add(time.Hour)
	if err := saveVPNRecoveryState(s); err != nil {
		t.Fatal(err)
	}
	delete(vpnRecoveryCache, vpnHealthStatePath())
	vpnHealthCycleWithDeps(c, false, "test", *d)
	if len(*calls) != 0 {
		t.Fatal("cooldown lost after restart")
	}
}
func TestVPNRecoveryQuarantineAndConfirmation(t *testing.T) {
	c := healthFixture(t)
	d, calls := recoveryFixture()
	s := vpnRecoveryState{Quarantine: map[string]time.Time{"b": time.Now().Add(time.Hour)}}
	selected := "A"
	d.Connect = func(_ context.Context, loc string) bool { *calls = append(*calls, loc); selected = loc; return true }
	d.Probe = func(_ context.Context, vpn bool) vpnHealthReport {
		return vpnHealthReport{Success: !vpn || selected == "C"}
	}
	r := recoverVPN(context.Background(), c, &s, *d)
	if r["success"] != true || strings.Join(*calls, ",") != "A,C" {
		t.Fatal(r, *calls)
	}
	// A candidate that passes once and fails confirmation must not be selected.
	*calls = nil
	selected = "A"
	s = vpnRecoveryState{Quarantine: map[string]time.Time{}}
	bChecks := 0
	d.Probe = func(_ context.Context, vpn bool) vpnHealthReport {
		if !vpn {
			return vpnHealthReport{Success: true}
		}
		if selected == "B" {
			bChecks++
			return vpnHealthReport{Success: bChecks == 1}
		}
		return vpnHealthReport{Success: selected == "C"}
	}
	r = recoverVPN(context.Background(), c, &s, *d)
	if r["success"] != true || s.LastGood != "C" || strings.Join(*calls, ",") != "A,B,C" {
		t.Fatal(r, *calls, s)
	}
}
func TestVPNRecoveryFailedCLIAndRollback(t *testing.T) {
	c := healthFixture(t)
	d, calls := recoveryFixture()
	section(c, "vpn_health")["max_locations"] = 1
	d.Connect = func(_ context.Context, loc string) bool { *calls = append(*calls, loc); return false }
	probes := 0
	d.Probe = func(_ context.Context, vpn bool) vpnHealthReport {
		if vpn {
			probes++
		}
		return vpnHealthReport{Success: true}
	}
	s := vpnRecoveryState{LastGood: "A", Quarantine: map[string]time.Time{}}
	r := recoverVPN(context.Background(), c, &s, *d)
	if r["success"] == true || strings.Join(*calls, ",") != "A,B,A" || probes != 0 {
		t.Fatal("false restoration or missing rollback", r, *calls, probes)
	}
	a := r["attempts"].([]M)
	if a[len(a)-1]["kind"] != "rollback" {
		t.Fatal(a)
	}
}
func TestVPNRecoveryCancelledDoesNotSwitch(t *testing.T) {
	c := healthFixture(t)
	d, calls := recoveryFixture()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := vpnRecoveryState{Quarantine: map[string]time.Time{}}
	r := recoverVPN(ctx, c, &s, *d)
	if r["success"] == true || len(*calls) != 0 {
		t.Fatal(r, *calls)
	}
}
func TestVPNHealthValidation(t *testing.T) {
	for _, mutation := range []func(M){
		func(c M) { section(c, "vpn_health")["quorum"] = 4 },
		func(c M) { section(c, "vpn_health")["failure_threshold"] = 1 },
		func(c M) { section(c, "vpn_health")["check_interval"] = 0 },
		func(c M) { section(c, "vpn_health")["internet_urls"] = "https://example.com/ https://example.org/" },
		func(c M) { section(c, "vpn_health")["probe_urls"] = "https://localhost/ https://example.com/" },
		func(c M) { section(c, "vpn_health")["confirmation_checks"] = 2.5 },
	} {
		c := defaultConfig()
		mutation(c)
		if validateVPNHealth(c) == nil {
			t.Fatal("accepted invalid health configuration", c["vpn_health"])
		}
	}
}
func TestVPNHealthHealthyDoesNotSwitch(t *testing.T) {
	c := healthFixture(t)
	d, calls := recoveryFixture()
	d.Probe = func(context.Context, bool) vpnHealthReport { return vpnHealthReport{Success: true} }
	r := vpnHealthCycleWithDeps(c, false, "test", *d)
	if r["success"] != true || len(*calls) != 0 || loadVPNRecoveryState().LastGood != "A" {
		t.Fatal(r, *calls)
	}
}
func TestVPNHealthProbeUsesSOCKSWithoutFallback(t *testing.T) {
	c := healthFixture(t)
	// A working target must still fail if the configured SOCKS proxy is unreachable.
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	defer server.Close()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	section(c, "transparent_proxy")["proxy_port"] = port
	section(c, "vpn_health")["probe_urls"] = server.URL
	section(c, "vpn_health")["quorum"] = 1
	r := probeVPNHealth(context.Background(), c, true)
	if r.Success || r.Passed != 0 || len(r.Checks) != 1 {
		t.Fatal("VPN probe escaped SOCKS", r)
	}
}

func TestVPNHealthQuorumThroughSOCKS(t *testing.T) {
	c := healthFixture(t)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/fail") {
			w.WriteHeader(503)
		} else {
			w.WriteHeader(204)
		}
	}))
	defer upstream.Close()
	proxy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	go func() {
		for {
			conn, err := proxy.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				greeting := make([]byte, 3)
				if _, err := io.ReadFull(conn, greeting); err != nil {
					return
				}
				_, _ = conn.Write([]byte{5, 0})
				header := make([]byte, 5)
				if _, err := io.ReadFull(conn, header); err != nil || header[3] != 3 {
					return
				}
				host := make([]byte, int(header[4])+2)
				if _, err := io.ReadFull(conn, host); err != nil {
					return
				}
				target, err := net.Dial("tcp", strings.TrimPrefix(upstream.URL, "http://"))
				if err != nil {
					return
				}
				defer target.Close()
				_, _ = conn.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0})
				go io.Copy(target, conn)
				_, _ = io.Copy(conn, target)
			}()
		}
	}()
	section(c, "transparent_proxy")["proxy_port"] = proxy.Addr().(*net.TCPAddr).Port
	section(c, "vpn_health")["probe_urls"] = "http://one.invalid/ok http://two.invalid/fail http://three.invalid/ok"
	r := probeVPNHealth(context.Background(), c, true)
	if !r.Success || r.Passed != 2 || r.Total != 3 {
		t.Fatal(r)
	}
	section(c, "vpn_health")["probe_urls"] = "http://one.invalid/ok http://two.invalid/fail http://three.invalid/fail"
	r = probeVPNHealth(context.Background(), c, true)
	if r.Success || r.Passed != 1 {
		t.Fatal(r)
	}
}

func TestVPNISPProbeBindsDeviceWithoutFallback(t *testing.T) {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		t.Skip("Linux root socket binding test")
	}
	c := healthFixture(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	defer server.Close()
	section(c, "vpn_health")["internet_urls"] = server.URL
	section(c, "monitoring")["isp_interface"] = "lo"
	if r := probeVPNHealth(context.Background(), c, false); !r.Success {
		t.Fatal(r)
	}
	section(c, "monitoring")["isp_interface"] = "no-such-wan"
	if r := probeVPNHealth(context.Background(), c, false); r.Success {
		t.Fatal("ISP probe escaped device binding", r)
	}
}

func TestVPNLiveDriverRequiresExpectedLocation(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX CLI fixture")
	}
	c := healthFixture(t)
	fixture := filepath.Join(baseDir, "fake-vpn")
	script := "#!/bin/sh\ncase \"$1\" in\nstatus) echo 'Connected to Wrong in SOCKS mode, listening on 127.0.0.1:1080';;\ndisconnect|connect) exit 0;;\nesac\n"
	if err := os.WriteFile(fixture, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	section(c, "adguardvpn")["cli_command"] = fixture
	section(c, "vpn")["switch_delay"] = 0
	d := liveVPNRecoveryDeps(c)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if d.Connect(ctx, "Expected") {
		t.Fatal("accepted wrong connected location after successful CLI exit")
	}
}

func TestVPNManualActionBusyDoesNotQueue(t *testing.T) {
	c := healthFixture(t)
	actionMu.Lock()
	defer actionMu.Unlock()
	if r := manualVPNAction(c, "", true); r["success"] == true {
		t.Fatal(r)
	}
	if loadVPNRecoveryState().Paused {
		t.Fatal("busy action altered persisted pause")
	}
}

func TestVPNRecoveryReservesRollbackTime(t *testing.T) {
	c := healthFixture(t)
	d, calls := recoveryFixture()
	d.Connect = func(ctx context.Context, loc string) bool { *calls = append(*calls, loc); <-ctx.Done(); return false }
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	s := vpnRecoveryState{LastGood: "A", Quarantine: map[string]time.Time{}}
	start := time.Now()
	r := recoverVPN(ctx, c, &s, *d)
	if r["success"] == true || strings.Join(*calls, ",") != "A,A" || time.Since(start) > 2*time.Second {
		t.Fatal("missing bounded rollback after candidate timeout", r, *calls, time.Since(start))
	}
}
