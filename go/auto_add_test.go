package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestAutoAddService(t *testing.T) {
	c := opsFixture(t)
	m := section(c, "monitoring")
	m["auto_add"] = true
	m["auto_add_threshold"] = 2
	m["discovery_enabled"] = true
	m["recovery_threshold"] = 2
	if err := saveConfig(c); err != nil {
		t.Fatal(err)
	}
	c, loadErr := loadConfig()
	if loadErr != nil {
		t.Fatal(loadErr)
	}
	stale := clone(c).(M)
	stale["services_base"] = section(stale, "monitoring")["services"]
	name := "video.example"
	url := "https://" + name + "/"
	s := monitoredService{ID: serviceID(url), Name: name, Domains: []string{name}, URLs: []string{url}, Policy: "monitor"}
	discovered := map[string]discoveredResource{s.ID: {Domain: name, Addresses: []string{"8.8.8.8"}}}
	var route serviceRoute
	cycle := func(direct, wan bool, want int) serviceReport {
		t.Helper()
		checks := checksFixture(direct, false, true)
		route, _ = chooseServiceRoute(c, s, route, checks, time.Now())
		reports := []serviceReport{{Service: s, Route: route, Paths: checks}}
		updated, added, msg := promoteDiscovered(context.Background(), c, discovered, reports, func() bool { return wan })
		if added != want {
			t.Fatal(added, msg)
		}
		c = updated
		route = reports[0].Route
		return reports[0]
	}
	cycle(false, true, 0)
	cycle(true, true, 0)
	cycle(false, true, 0)
	cycle(false, false, 0)
	cycle(false, true, 0)
	got := cycle(false, true, 1)
	if got.Route.Path != "vpn" || got.Service.Policy != "auto" {
		t.Fatal(got)
	}
	saved, err := loadConfig()
	if err != nil || len(monitoringServices(saved)) != 1 {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	handler(w, httptest.NewRequest(http.MethodPost, "/api/config", bytes.NewReader(mustJSON(stale))))
	if w.Code != 409 {
		t.Fatal("stale config accepted", w.Code)
	}
}
func TestAutoAddGuards(t *testing.T) {
	c := defaultConfig()
	for _, v := range []any{0, 1.2, 101} {
		section(c, "monitoring")["auto_add_threshold"] = v
		if validateMonitoring(c) == nil {
			t.Fatal(v)
		}
	}
	section(c, "monitoring")["excluded_domains"] = "skip.example"
	if eligibleDomain(c, discoveredResource{Domain: "skip.example", Addresses: []string{"8.8.8.8"}}) || eligibleDomain(c, discoveredResource{Domain: "lan.example", Addresses: []string{"192.168.1.1"}}) {
		t.Fatal("unsafe domain")
	}
	for _, p := range []pathCheck{{Available: false}, {Available: true, StatusCodes: []int{404}}, {Available: true, Error: "x509: certificate"}} {
		p.Path = "direct"
		if directFailure([]pathCheck{p}) {
			t.Fatal(p)
		}
	}
}
