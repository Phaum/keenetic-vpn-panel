package main

import (
	"testing"
	"time"
)

func TestRestartStatus(t *testing.T) {
	opsFixture(t)
	s := apiTest(t, "/api/restart/status", nil, 200)
	if s["instance"] != panelInstance || panelInstance == "" {
		t.Fatal(s)
	}
	// Simulate a busy VPN so no real CLI commands run.
	actionMu.Lock()
	defer actionMu.Unlock()
	job := apiTest(t, "/api/adguardvpn/restart", M{"async": true}, 202)
	if job["id"] == nil || job["instance"] != panelInstance {
		t.Fatal(job)
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		s = apiTest(t, "/api/restart/status", nil, 200)
		j := section(s, "cli")
		if j["id"] != job["id"] {
			t.Fatal(s)
		}
		if j["running"] == false {
			if j["success"] != false || j["message"] == nil {
				t.Fatal(j)
			}
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("missing restart result")
}
