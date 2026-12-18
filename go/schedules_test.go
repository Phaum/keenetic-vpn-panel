package main

import "testing"

func TestNewScheduleMigration(t *testing.T) {
	for _, service := range []bool{false, true} {
		for _, repair := range []bool{false, true} {
			old := M{"automation": M{"enabled": service}, "vpn_health": M{"enabled": repair}}
			migrated := configWithDefaults(old)
			if boolean(migrated, "vpn_health", "scheduled") != (service && repair) {
				t.Fatal("legacy schedule changed")
			}
			section(migrated, "vpn_health")["scheduled"] = !service
			if boolean(configWithDefaults(migrated), "vpn_health", "scheduled") == service {
				t.Fatal("explicit schedule lost")
			}
		}
	}
}

func TestVPNObservationOnly(t *testing.T) {
	c := healthFixture(t)
	section(c, "vpn_health")["enabled"] = false
	section(c, "vpn_health")["scheduled"] = true
	d, calls := recoveryFixture()
	for i := 0; i < 3; i++ {
		result := vpnHealthCycleWithDeps(c, false, "vpn-health", *d)
		if result["vpn_check"] == nil || result["recovery_attempted"] == true || len(*calls) > 0 {
			t.Fatal(result, *calls)
		}
	}
}

func TestIndependentSchedules(t *testing.T) {
	c := opsFixture(t)
	apiTest(t, "/api/automation/update", M{"enabled": false, "check_interval": 600, "vpn_health": M{"scheduled": true, "check_interval": 41, "enabled": false}, "diagnostics": M{"enabled": true, "interval": 190, "repair_proxy": true}}, 200)
	apiTest(t, "/api/network/settings", M{"domain": "example.org", "resolvers": "127.0.0.1"}, 200)
	apiTest(t, "/api/automation/update", M{"enabled": true, "vpn_health": M{"scheduled": false}, "diagnostics": M{"interval": 59}}, 400)
	apiTest(t, "/api/automation/update", M{"vpn_health": M{"scheduled": "true"}}, 400)
	apiTest(t, "/api/automation/update", M{"vpn_health": M{"check_interval": 9}}, 400)
	got, err := loadConfig()
	if err != nil || boolean(got, "automation", "enabled") || !boolean(got, "vpn_health", "scheduled") || !boolean(got, "vpn_health", "enabled") || integer(got, "vpn_health", "check_interval") != 41 || !boolean(got, "diagnostics", "enabled") || integer(got, "diagnostics", "interval") != 190 || boolean(got, "diagnostics", "repair_proxy") {
		t.Fatal("schedules lost or permission overwritten", err)
	}
	c["diagnostics_update"] = M{"repair_proxy": true}
	apiTest(t, "/api/config", c, 200)
	got, err = loadConfig()
	if err != nil || !boolean(got, "diagnostics", "repair_proxy") || str(got, "diagnostics", "domain") != "example.org" || integer(got, "diagnostics", "interval") != 190 {
		t.Fatal("DNS or schedule overwritten", err)
	}
}
