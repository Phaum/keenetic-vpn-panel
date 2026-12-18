package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestManualMigration(t *testing.T) {
	c := defaultConfig()
	v := section(c, "vpn")
	v["test_url"] = "https://example.org/k/"
	v["expected_text"] = "text"
	v["check_retries"] = 3
	v["timeout"] = 15
	v["check_retry_delay"] = 5
	c = configWithDefaults(configWithDefaults(c))
	rows := section(c, "monitoring")["services"].([]any)
	if len(rows) != 1 || len(monitoringServices(c)) != 0 {
		t.Fatal(rows)
	}
	s, paths, e := manualService(c, M{"saved_url": "https://example.org/k/", "path": "all"})
	if e != nil || len(paths) != 4 || s.Timeout != 15 || s.Attempts != 3 || s.Delay != 5 || s.Expected != "text" {
		t.Fatal(e, s, paths)
	}
	section(c, "monitoring")["services"] = []any{}
	if len(section(configWithDefaults(c), "monitoring")["services"].([]any)) != 0 {
		t.Fatal("deleted service returned")
	}
}
func TestManualRetry(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(503)
			return
		}
		w.Write([]byte("ready"))
	}))
	defer server.Close()
	c := defaultConfig()
	s, p, err := manualService(c, M{"url": server.URL, "attempts": 3, "expected_text": "ready", "path": "all"})
	if err != nil || len(p) != 1 || p[0] != "current" {
		t.Fatal(err)
	}
	r := probeService(context.Background(), c, s, p[0])
	if !r.Success || r.Attempts != 2 || calls.Load() != 2 {
		t.Fatal(r)
	}
	for _, request := range []M{{"url": server.URL, "path": "vpn"}, {"url": server.URL, "attempts": 0}, {"url": "file:///tmp/test"}, {"url": server.URL, "retry_delay": -1}, {"url": server.URL, "timeout_seconds": 61}} {
		if _, _, e := manualService(c, request); e == nil {
			t.Fatal(request)
		}
	}
}
