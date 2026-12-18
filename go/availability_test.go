package main

import (
	"net"
	"path/filepath"
	"testing"
	"time"
)

func TestAvailabilityChecks(t *testing.T) {
	start := time.Now()
	c := M{"diagnostics": M{"enabled": true, "interval": 300}, "monitoring": M{"discovery_enabled": true, "querylog_path": filepath.Join(t.TempDir(), "missing"), "auto_add": true}, "vpn_health": M{"scheduled": true}, "transparent_proxy": M{"mode": "nfqueue"}}
	c["diagnostics"] = diagnosticsDefaults()
	section(c, "diagnostics")["enabled"] = true
	section(c, "transparent_proxy")["enabled"] = true
	samples := map[string]availabilitySample{"vpn": {at: start, paused: true, issue: "Пауза"}}
	check := func(elapsed time.Duration, key, want string) {
		t.Helper()
		for _, v := range automationChecks(c, samples, start, start.Add(elapsed), func() bool { return false }) {
			if v.Key == key {
				if v.Status != want || v.Detail == "" {
					t.Fatalf("%+v want %s", v, want)
				}
				return
			}
		}
		t.Fatal(key)
	}
	check(0, "network", "pending")
	check(0, "services", "error")
	check(0, "vpn", "paused")
	check(0, "discovery", "error")
	check(0, "auto", "error")
	check(3*time.Minute, "network", "error")
	samples["network"] = availabilitySample{at: start}
	check(4*time.Minute, "network", "ok")
	check(9*time.Minute, "network", "error")
	if networkIssue(networkReport{}, nil) == "" {
		t.Fatal("empty report")
	}
	r := M{"success": true, "services": []serviceReport{{Paths: []pathCheck{{Available: true}}}}}
	if serviceIssue(r) == "" {
		t.Fatal("unreachable service")
	}
	r["services"] = []serviceReport{{Paths: []pathCheck{{Available: true, Success: true}}}}
	if serviceIssue(r) != "" {
		t.Fatal("reachable service")
	}
}
func TestAvailabilityAlerts(t *testing.T) {
	bad := []automationCheck{{Enabled: true, Key: "vpn", Status: "error", Detail: "CLI"}}
	ok := []automationCheck{{Enabled: true, Key: "vpn", Status: "ok"}}
	if a := availabilityChanges(nil, bad); len(a) != 1 || !a[0].Alert || a[0].OK {
		t.Fatal(a)
	}
	if a := availabilityChanges(bad, bad); len(a) != 0 {
		t.Fatal(a)
	}
	if a := availabilityChanges(bad, ok); len(a) != 1 || !a[0].Alert || !a[0].OK {
		t.Fatal(a)
	}
	for _, s := range []string{"paused", "pending", "off"} {
		if a := availabilityChanges(nil, []automationCheck{{Enabled: true, Key: "vpn", Status: s}}); len(a) != 0 {
			t.Fatal(a)
		}
	}
}

func TestDisabledReadiness(t *testing.T) {
	c := defaultConfig()
	section(c, "vpn_health")["enabled"] = false
	section(c, "monitoring")["isp_interface"] = "lo"
	section(c, "monitoring")["querylog_path"] = filepath.Join(t.TempDir(), "missing")
	section(c, "adguardvpn")["cli_command"] = "no-such-cli-8047812"
	got := automationChecks(c, nil, time.Now(), time.Now(), func() bool { return false })
	if len(got) != 9 || len(availabilityChanges(nil, got)) != 0 {
		t.Fatal(got)
	}
	for _, item := range got {
		if item.Enabled || item.Status == "off" {
			t.Fatal(item)
		}
		switch item.Key {
		case "vpn", "routes", "discovery", "auto":
			if item.Status != "error" {
				t.Fatal(item)
			}
		case "network":
			if _, err := net.InterfaceByName("lo"); err == nil && item.Status != "ok" {
				t.Fatal(item)
			}
		}
		on := item
		on.Enabled = true
		if item.Status == "error" && len(availabilityChanges(got, []automationCheck{on})) != 1 {
			t.Fatal("missing alert", item)
		}
		if len(availabilityChanges([]automationCheck{on}, []automationCheck{item})) != 0 {
			t.Fatal("false recovery", item)
		}
	}
}
