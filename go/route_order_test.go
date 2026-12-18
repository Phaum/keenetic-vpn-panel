package main

import (
	"strings"
	"testing"
	"time"
)

func TestRouteOrders(t *testing.T) {
	c := defaultConfig()
	m := section(c, "monitoring")
	m["recovery_threshold"] = 1
	m["failure_threshold"] = 1
	s := serviceFixture()
	at := time.Now()
	for _, raw := range []string{"direct,nfqws,vpn", "direct,vpn,nfqws", "vpn,nfqws,direct", "vpn,direct,nfqws", "nfqws,direct,vpn", "nfqws,vpn,direct"} {
		m["fallback_order"] = raw
		expected := strings.Split(raw, ",")
		checks := checksFixture(true, true, true)
		for _, want := range expected {
			r, _ := chooseServiceRoute(c, s, serviceRoute{}, checks, at)
			if r.Path != want {
				t.Fatalf("%s: got %s want %s", raw, r.Path, want)
			}
			for i := range checks {
				if checks[i].Path == want {
					checks[i].Success = false
				}
			}
		}
	}
	for _, raw := range []string{"vpn,vpn,direct", "vpn,direct", "direct,nfqws,other", ""} {
		m["fallback_order"] = raw
		if validateMonitoring(c) == nil {
			t.Fatalf("accepted %q", raw)
		}
	}
	for old, want := range map[string]string{"vpn-first": "direct,vpn,nfqws", "nfqws-first": "direct,nfqws,vpn"} {
		m["fallback_order"] = old
		if err := validateMonitoring(c); err != nil || m["fallback_order"] != want {
			t.Fatal(old, err)
		}
	}
}
func TestRouteRepeat(t *testing.T) {
	c := defaultConfig()
	m := section(c, "monitoring")
	m["manage_routes"] = true
	m["fallback_order"] = "vpn,nfqws,direct"
	m["hold_seconds"] = 45
	m["recovery_threshold"] = 2
	m["failure_threshold"] = 1
	m["services"] = []any{M{"url": "https://video.example/", "policy": "auto", "monitor": true}}
	s := monitoringServices(c)[0]
	at := time.Now()
	fail := checksFixture(false, false, false)
	r, _ := chooseServiceRoute(c, s, serviceRoute{}, fail, at)
	if !r.RetryAt.IsZero() {
		t.Fatal("unexpected repeat")
	}
	m["repeat_routes"] = true
	r.Path = "direct"
	r, _ = chooseServiceRoute(c, s, r, fail, at)
	next, due := nextRouteRetry(c, map[string]serviceRoute{s.ID: r}, at)
	if !next.Equal(at.Add(45*time.Second)) || len(due) != 0 {
		t.Fatal(next, due)
	}
	_, due = nextRouteRetry(c, map[string]serviceRoute{s.ID: r}, next)
	if !due[s.ID] {
		t.Fatal("not scheduled")
	}
	r, _ = chooseServiceRoute(c, s, r, checksFixture(true, true, true), next)
	if r.RetryAt.IsZero() {
		t.Fatal("no confirmation")
	}
	r, _ = chooseServiceRoute(c, s, r, checksFixture(true, true, true), r.RetryAt)
	if r.Path != "vpn" || !r.RetryAt.IsZero() {
		t.Fatal(r)
	}
	c["trial"] = true
	r, _ = chooseServiceRoute(c, s, serviceRoute{}, fail, at)
	if !r.RetryAt.IsZero() {
		t.Fatal("trial retry")
	}
}
