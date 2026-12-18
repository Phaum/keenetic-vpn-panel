package main

import (
	"context"
	"testing"
	"time"
)

func TestWizardPlan(t *testing.T) {
	c := defaultConfig()
	items := []any{M{"city": "B"}}
	for _, b := range []M{{"location": "other"}, {"max_locations": 11}, {"confirmation_checks": 1}} {
		if _, err := wizardOptions(c, b, items); err == nil {
			t.Fatal("invalid options accepted", b)
		}
	}
	c = defaultConfig()
	opts, err := wizardOptions(c, M{"location": "B", "confirmation_checks": 2, "max_locations": 2}, items)
	if err != nil {
		t.Fatal(err)
	}
	d, calls := recoveryFixture()
	d.Preferred = opts.Preferred
	state := vpnRecoveryState{Quarantine: map[string]time.Time{}}
	out := recoverVPN(context.Background(), c, &state, *d)
	if out["success"] != true || len(*calls) != 1 || (*calls)[0] != "B" {
		t.Fatal(out, *calls)
	}
	r := networkReport{Target: "VPN"}
	if confirmedTarget(r) != "" {
		t.Fatal("WAN unavailable")
	}
	r.WAN.Success = true
	if confirmedTarget(r) != "VPN" {
		t.Fatal("VPN")
	}
	r.Target = ""
	r.Device = "test"
	r.SOCKS.Success = true
	if confirmedTarget(r) != "Proxy0" {
		t.Fatal("Proxy0")
	}
	r.Tunnel.Success = true
	if confirmedTarget(r) != "" {
		t.Fatal("healthy network")
	}
	c["trial"] = true
	if executeRecovery(c, M{"target": "VPN", "mode": "router-only"}, "test")["success"] != false {
		t.Fatal("trial")
	}
}
