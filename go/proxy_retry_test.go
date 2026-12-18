package main

import (
	"testing"
	"time"
)

func TestProxyRetry(t *testing.T) {
	c := defaultConfig()
	d := section(c, "diagnostics")
	d["enabled"] = true
	d["repair_proxy"] = true
	d["proxy_failure_threshold"] = 3
	d["proxy_cooldown_seconds"] = 90
	d["proxy_until_success"] = true
	r := networkReport{Mode: "router-only", Device: "t2s0", WAN: vpnHealthReport{Success: true}, SOCKS: vpnHealthReport{Success: true}}
	var s proxyRecoveryState
	now := time.Now()
	for i := 1; i <= 3; i++ {
		s.observe(c, r)
		if s.ready(c, r, now) != (i == 3) {
			t.Fatalf("threshold on cycle %d", i)
		}
	}
	s.lastAttempt = now
	s.reset()
	s.retry = true
	s.observe(c, r)
	if s.nextDelay(c, 300*time.Second, now.Add(10*time.Second)) != 80*time.Second || s.nextDelay(c, time.Minute, now) != time.Minute {
		t.Fatal("wrong wake time")
	}
	if s.ready(c, r, now.Add(89*time.Second)) || !s.ready(c, r, now.Add(90*time.Second)) {
		t.Fatal("retry cooldown")
	}
	for _, reason := range []string{"restored", "wan", "socks", "disabled", "toggle"} {
		probe, state := r, s
		switch reason {
		case "restored":
			probe.Tunnel.Success = true
		case "wan":
			probe.WAN.Success = false
		case "socks":
			probe.SOCKS.Success = false
		case "disabled":
			d["repair_proxy"] = false
		case "toggle":
			d["proxy_until_success"] = false
		}
		state.observe(c, probe)
		if state.retry || state.ready(c, probe, now.Add(time.Hour)) {
			t.Fatal(reason)
		}
		d["repair_proxy"] = true
		d["proxy_until_success"] = true
	}
	d["proxy_failure_threshold"] = 1
	if !mayRepair(c, r, 1, 90*time.Second) {
		t.Fatal("single failure")
	}
	c["trial"] = true
	if s.ready(c, r, now.Add(time.Hour)) {
		t.Fatal("trial must not restart Proxy0")
	}
}
func TestProxySettings(t *testing.T) {
	c := opsFixture(t)
	for _, patch := range []M{{"proxy_failure_threshold": 0}, {"proxy_failure_threshold": 11}, {"proxy_failure_threshold": 1.5}, {"proxy_cooldown_seconds": 59}, {"proxy_cooldown_seconds": 86401}, {"proxy_until_success": "true"}} {
		c["diagnostics_update"] = patch
		apiTest(t, "/api/config", c, 400)
	}
	c["diagnostics_update"] = M{"proxy_failure_threshold": 1, "proxy_cooldown_seconds": 60, "proxy_until_success": true}
	apiTest(t, "/api/config", c, 200)
	apiTest(t, "/api/network/settings", M{"domain": "example.org", "resolvers": "127.0.0.1"}, 200)
	got, err := loadConfig()
	if err != nil || integer(got, "diagnostics", "proxy_failure_threshold") != 1 || integer(got, "diagnostics", "proxy_cooldown_seconds") != 60 || !boolean(got, "diagnostics", "proxy_until_success") {
		t.Fatal("settings lost", err)
	}
}
