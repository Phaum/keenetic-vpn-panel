package main

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestModeComponentRepair(t *testing.T) {
	for _, tc := range []struct{ mode, target string }{{"nfqueue", "NFQUEUE"}, {"transparent-redsocks", "redsocks"}, {"tun-policy", "TUN"}} {
		t.Run(tc.mode, func(t *testing.T) {
			c := healthFixture(t)
			section(c, "transparent_proxy")["mode"] = tc.mode
			d, connections := recoveryFixture()
			repairs := 0
			d.Inspect = func(context.Context) recoveryCheck {
				return routingCheck(tc.mode, M{"available": true, "running": repairs > 0, "rules_installed": repairs > 0})
			}
			d.Repair = func(context.Context) M { repairs++; return result(true, "ok") }
			run := func() M { return vpnHealthCycleWithDeps(c, false, "test", *d) }
			if run()["recovery_attempted"] == true || repairs != 0 {
				t.Fatal("single failure")
			}
			r := run()
			if r["component"] != tc.target || r["success"] != true || repairs != 1 || len(*connections) != 0 || snapshot()["last_rotation"] != nil {
				t.Fatal(r, repairs, *connections)
			}
			if run()["success"] != true || repairs != 1 {
				t.Fatal("repeated repair")
			}
		})
	}
}
func TestModeFailureConfirmation(t *testing.T) {
	c := healthFixture(t)
	d, connections := recoveryFixture()
	target := "VPN"
	d.Inspect = func(context.Context) recoveryCheck { return recoveryCheck{target: target} }
	d.Repair = func(context.Context) M { t.Fatal("unexpected repair"); return nil }
	run := func() M { return vpnHealthCycleWithDeps(c, false, "test", *d) }
	run()
	target = "redsocks"
	if run()["failures"] != 1 {
		t.Fatal("different faults combined")
	}
	n := 0
	d.Inspect = func(context.Context) recoveryCheck {
		n++
		if n == 2 {
			return recoveryCheck{}
		}
		return recoveryCheck{target: "redsocks"}
	}
	if run()["success"] != true || n != 2 || len(*connections) != 0 {
		t.Fatal("transient failure")
	}
	d.Inspect = func(context.Context) recoveryCheck { return recoveryCheck{target: "redsocks"} }
	d.Probe = func(context.Context, bool) vpnHealthReport { return vpnHealthReport{} }
	if run()["failures"] != 0 {
		t.Fatal("WAN outage counted")
	}
}
func TestModeTunnelPolicy(t *testing.T) {
	c := defaultConfig()
	tp := section(c, "transparent_proxy")
	tp["tun_interface"] = "auto"
	if _, err := resolveTunnel(c, []string{"tun0", "wg0"}); err == nil {
		t.Fatal("ambiguous device")
	}
	if _, err := resolveTunnel(c, nil); err == nil {
		t.Fatal("no device")
	}
	if dev, err := resolveTunnel(c, []string{"adg0"}); dev != "adg0" || err != nil {
		t.Fatal(dev, err)
	}
	tp["tun_interface"] = str(c, "monitoring", "isp_interface")
	if _, err := resolveTunnel(c, nil); err == nil {
		t.Fatal("WAN accepted as TUN")
	}
	tp["tun_interface"] = "adg0"
	route := fmt.Sprintf("default dev adg0 table %v scope link", tp["tun_route_table"])
	rule := fmt.Sprintf("%v: from all fwmark 0x%x lookup %v", tp["tun_rule_priority"], integer(c, "transparent_proxy", "tun_fwmark"), tp["tun_route_table"])
	if ok, err := tunnelPolicy(c, "adg0", route, rule); !ok || err != nil {
		t.Fatal(err)
	}
	if ok, err := tunnelPolicy(c, "adg0", "", rule); ok || err != nil {
		t.Fatal("missing route", err)
	}
	if _, err := tunnelPolicy(c, "adg0", route, strings.Replace(rule, "fwmark", "other", 1)); err == nil {
		t.Fatal("priority collision")
	}
	if _, err := tunnelPolicy(c, "adg0", strings.Replace(route, "adg0", "wan0", 1), rule); err == nil {
		t.Fatal("foreign route")
	}
}
func TestModeTunnelRotation(t *testing.T) {
	c := healthFixture(t)
	section(c, "transparent_proxy")["mode"] = "tun-policy"
	d, calls := recoveryFixture()
	d.Inspect = func(ctx context.Context) recoveryCheck {
		if d.Probe(ctx, true).Success {
			return recoveryCheck{}
		}
		return recoveryCheck{target: "VPN"}
	}
	prepared := 0
	d.Prepare = func(context.Context) error { prepared++; return nil }
	vpnHealthCycleWithDeps(c, false, "test", *d)
	r := vpnHealthCycleWithDeps(c, false, "test", *d)
	if r["success"] != true || prepared != 2 || strings.Join(*calls, ",") != "A,B" {
		t.Fatal(r, prepared, *calls)
	}
	*calls = nil
	d.Prepare = func(context.Context) error { return fmt.Errorf("unknown interface") }
	d.Inspect = func(context.Context) recoveryCheck { return recoveryCheck{target: "VPN"} }
	r = vpnHealthCycleWithDeps(c, true, "test", *d)
	if r["success"] != false || len(*calls) != 1 {
		t.Fatal("local error triggered more rotations", r)
	}
}
func TestModeNetworkReport(t *testing.T) {
	c := defaultConfig()
	section(c, "diagnostics")["enabled"] = true
	section(c, "diagnostics")["repair_proxy"] = true
	r := networkReport{Mode: "tun-policy", Device: "adg0", WAN: vpnHealthReport{Success: true}, Tunnel: vpnHealthReport{Success: true}}
	if strings.Contains(r.diagnosis(), "SOCKS") {
		t.Fatal(r.diagnosis())
	}
	r.Tunnel.Success = false
	r.SOCKS.Success = true
	for _, mode := range []string{"tun-policy", "nfqueue"} {
		r.Mode = mode
		if mayRepair(c, r, 4, time.Hour) {
			t.Fatal(mode)
		}
	}
	r.Mode = "router-only"
	c["trial"] = true
	if mayRepair(c, r, 4, time.Hour) {
		t.Fatal("trial restart")
	}
	if vpnHealthCycle(c, true, "test")["success"] != false {
		t.Fatal("trial recovery")
	}
}
func TestModeRepairRequiresVerification(t *testing.T) {
	d, _ := recoveryFixture()
	d.Repair = func(context.Context) M { return result(true, "ok") }
	d.Inspect = func(context.Context) recoveryCheck { return recoveryCheck{target: "Proxy0"} }
	if repairComponent(context.Background(), "Proxy0", *d, 0)["success"] != false {
		t.Fatal("unverified success")
	}
	if routingCheck("transparent-redsocks", M{"available": true, "running": true, "mode_status": M{"udp_rules_installed": false}}).target != "redsocks" {
		t.Fatal("missing UDP rule")
	}
}
