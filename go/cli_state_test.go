package main

import "testing"

func TestCLIStates(t *testing.T) {
	for _, tc := range []struct {
		status M
		want   string
	}{
		{M{"missing": true}, "missing"},
		{M{"available": false}, "unavailable"},
		{M{"available": true, "timed_out": true}, "timeout"},
		{M{"available": true, "connected": true, "command_success": true}, "connected"},
		{M{"available": true, "stderr": "Please log in"}, "login"},
		{M{"available": true, "returncode": 0, "clean_raw": "VPN is not connected"}, "offline"},
		{M{"available": true, "returncode": 1, "stderr": "connection refused"}, "error"},
	} {
		if got := classifyCLI(tc.status, func() M { return M{} }); got != tc.want {
			t.Fatal(got, tc.want)
		}
	}
	if classifyCLI(M{"available": true, "returncode": 0, "clean_raw": "Disconnected"}, func() M { return M{"stderr": "not logged in"} }) != "login" {
		t.Fatal("license")
	}
	c := defaultConfig()
	section(c, "adguardvpn")["cli_command"] = "nonexistent-adguardvpn-test-6354"
	if panelVPNStatus(c)["cli_state"] != "missing" {
		t.Fatal("missing binary")
	}
}
func TestCLIUnresponsive(t *testing.T) {
	for _, ok := range []bool{false, true} {
		calls := 0
		r := restartUnresponsive(func(args ...string) M {
			calls++
			if args[0] != []string{"disconnect", "connect"}[calls-1] {
				t.Fatal(args)
			}
			return M{"success": ok}
		}, func() M { return M{"command_success": true, "connected": true} })
		if r["success"] != ok || (calls == 2) != ok {
			t.Fatal(r, calls)
		}
	}
}
