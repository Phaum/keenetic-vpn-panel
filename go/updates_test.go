package main

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReleaseSelection(t *testing.T) {
	for _, tc := range []struct {
		component, local, tag string
		known, newer          bool
	}{
		{"panel", "trial-v2.0.3", "v2.0.3", true, false},
		{"panel", "trial-ec7e94", "v2.0.3", false, false},
		{"panel", "v2.0.3", "v2.0.10", true, true},
		{"panel", "v2.0.10", "v2.0.3", true, false},
		{"cli", "AdGuard VPN CLI v1.9.30", "v1.9.3", true, false},
		{"cli", "AdGuard VPN CLI v1.9.3", "v1.9.30-release", true, true},
		{"cli", "unknown", "v1.9.30", false, false},
	} {
		r := githubRelease{TagName: tc.tag}
		info, args := releaseInfo(tc.component, tc.local, r)
		if (info["comparison_available"] == true) != tc.known || (info["update_available"] == true) != tc.newer || args != nil {
			t.Fatalf("%+v: %v", tc, info)
		}
		for _, name := range updateAssets(tc.component, info["latest_version"].(string)) {
			r.Assets = append(r.Assets, releaseAsset{Name: name, Digest: "sha256:" + strings.Repeat("a", 64)})
		}
		_, args = releaseInfo(tc.component, tc.local, r)
		if (len(args) > 0) != tc.newer {
			t.Fatal(tc, args)
		}
	}
	if _, args := releaseInfo("panel", "v2.0.3", githubRelease{TagName: "v3.0.0/other"}); args != nil {
		t.Fatal("invalid tag")
	}
}
func TestUpdateTrial(t *testing.T) {
	for _, action := range []string{"update-project", "update-cli"} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "/api/actions/"+action, nil)
		r.RemoteAddr = "192.168.1.2:1234"
		r.Header.Set("X-Panel-Update", "confirm")
		trialHandler(w, r)
		if w.Code != 403 {
			t.Fatal(w.Code)
		}
	}
}
func TestUpdateState(t *testing.T) {
	old := projectDir
	defer func() { projectDir = old }()
	projectDir = t.TempDir()
	if updateStatus()["state"] != "idle" {
		t.Fatal("expected idle")
	}
	for _, line := range []string{"0 cli v1.0.0 running", "1 panel v99.0.0 done"} {
		if err := os.WriteFile(filepath.Join(projectDir, ".update-status"), []byte(line), 0600); err != nil {
			t.Fatal(err)
		}
		if updateStatus()["state"] != "failed" {
			t.Fatal(line)
		}
	}
}
