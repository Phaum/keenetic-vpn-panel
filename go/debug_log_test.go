package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDebugWriter(t *testing.T) {
	c := defaultConfig()
	path := filepath.Join(t.TempDir(), "trial-debug.log")
	m := section(c, "logging")
	m["debug_log_file"] = path
	debugCLI(c, []string{"connect", "private"}, M{"stdout": "private"}, 12)
	if fileExists(path) {
		t.Fatal("disabled")
	}
	m["debug_enabled"] = true
	debugCLI(c, []string{"connect", "private"}, M{"stdout": "private"}, 12)
	if s := tail(path, 5); strings.Contains(s, "private") || !strings.Contains(s, "connect") {
		t.Fatal(s)
	}
	m["debug_max_bytes"] = 1
	for i := 0; i < 4; i++ {
		if err := debugEvent(c, "test", M{}); err != nil {
			t.Fatal(err)
		}
	}
	if !fileExists(path+".2") || fileExists(path+".3") {
		t.Fatal("rotation")
	}
}
func TestDebugToggle(t *testing.T) {
	c := opsFixture(t)
	path := filepath.Join(baseDir, "test.log")
	section(c, "logging")["debug_log_file"] = path
	if err := saveConfig(c); err != nil {
		t.Fatal(err)
	}
	apiTest(t, "/api/logs/debug", M{"enabled": true, "other": true}, 400)
	apiTest(t, "/api/logs/debug", M{"enabled": true}, 200)
	data, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(data), "debug_enabled") {
		t.Fatal(err)
	}
	apiTest(t, "/api/logs/debug", M{"enabled": false}, 200)
	got, e := loadConfig()
	if e != nil || boolean(got, "logging", "debug_enabled") {
		t.Fatal(e)
	}
}
