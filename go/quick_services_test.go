package main

import (
	"net/http/httptest"
	"testing"
)

func TestQuickSelection(t *testing.T) {
	a, b := monitoredService{ID: serviceID("https://a.example")}, monitoredService{ID: serviceID("https://b.example")}
	got := selectServices([]monitoredService{a, b}, map[string]bool{b.ID: true})
	if len(got) != 1 || got[0].ID != b.ID {
		t.Fatal(got)
	}
	c := defaultConfig()
	c["trial"] = true
	section(c, "monitoring")["manage_routes"] = true
	for _, req := range []M{{"ids": []any{}}, {"ids": []any{"http://example.org"}}, {"ids": []any{a.ID}, "apply": true}} {
		w := httptest.NewRecorder()
		startServiceCheck(w, c, req)
		if w.Code != 400 && w.Code != 403 {
			t.Fatal(w.Code)
		}
	}
}
func TestQuickSettings(t *testing.T) {
	c := opsFixture(t)
	m := section(c, "monitoring")
	patch := M{"services_base": m["services"], "excluded_base": m["excluded_domains"], "managed_base": m["manage_routes"], "excluded_domains": "skip.example"}
	apiTest(t, "/api/resources/settings", patch, 200)
	apiTest(t, "/api/resources/settings", patch, 409)
}
