package main

import (
	"context"
	"testing"
	"time"
)

func TestContinuousLocations(t *testing.T) {
	for _, continuous := range []bool{false, true} {
		c := defaultConfig()
		section(c, "vpn_health")["until_success"] = continuous
		section(c, "vpn_health")["max_locations"] = 1
		d, calls := recoveryFixture()
		d.Locations = func(context.Context) []string { return []string{"C", "B"} }
		s := vpnRecoveryState{Quarantine: map[string]time.Time{}}
		out := recoverVPN(context.Background(), c, &s, *d)
		if out["success"] != continuous {
			t.Fatal(continuous, *calls)
		}
	}
	c := defaultConfig()
	section(c, "vpn_health")["until_success"] = "true"
	if validateVPNHealth(c) == nil {
		t.Fatal("non-boolean")
	}
}

func TestContinuousStop(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	wizardControl.Lock()
	wizardControl.id = "test"
	wizardControl.cancel = cancel
	wizardControl.Unlock()
	defer func() { wizardControl.Lock(); wizardControl.cancel = nil; wizardControl.Unlock(); cancel() }()
	if stopWizard("wrong") || !stopWizard("test") || healthWait(ctx, time.Minute) {
		t.Fatal("cancel")
	}
}
