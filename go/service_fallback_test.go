package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNFFallback(t *testing.T) {
	c := defaultConfig()
	m := section(c, "monitoring")
	m["manage_routes"] = true
	m["nfqws_auto"] = true
	m["failure_threshold"] = 2
	m["recovery_threshold"] = 2
	m["hold_seconds"] = 30
	m["nfqws_wait"] = 10
	at := time.Now()
	s := serviceFixture()
	p := checksFixture(false, false, true)
	p[1].Available = false
	p[1].CanStage = true
	var r serviceRoute
	step := func(sec int, checks []pathCheck) {
		r, _ = chooseServiceRoute(c, s, r, checks, at.Add(time.Duration(sec)*time.Second))
	}
	step(0, p)
	if !r.NFCheckAt.IsZero() {
		t.Fatal("early addition")
	}
	step(1, p)
	if r.NFCheckAt.IsZero() || r.Path != "" {
		t.Fatal(r)
	}
	step(8, p)
	if r.NFMiss != 0 {
		t.Fatal("early evaluation")
	}
	step(12, checksFixture(false, false, true))
	if r.Path != "" {
		t.Fatal("early VPN")
	}
	step(13, checksFixture(false, false, true))
	if r.Path != "vpn" || !r.NFCheckAt.IsZero() {
		t.Fatal(r)
	}
	m["auto_return"] = false
	step(50, checksFixture(true, true, true))
	step(51, checksFixture(true, true, true))
	if r.Path != "vpn" {
		t.Fatal(r)
	}
	m["auto_return"] = true
	step(52, checksFixture(true, true, true))
	if r.Path != "direct" {
		t.Fatal(r)
	}
	r = serviceRoute{}
	step(0, p)
	step(1, p)
	step(12, checksFixture(false, true, true))
	step(13, checksFixture(false, true, true))
	if r.Path != "nfqws" || !r.NFCheckAt.IsZero() {
		t.Fatal(r)
	}
	m["fallback_order"] = "vpn-first"
	r = serviceRoute{}
	step(0, p)
	step(1, p)
	if r.Path != "vpn" {
		t.Fatal(r)
	}
	c["trial"] = true
	if manageNF(c) {
		t.Fatal("trial write")
	}
	s.Policy = "vpn"
	step(60, checksFixture(true, true, true))
	if r.Path != "vpn" {
		t.Fatal("fixed route")
	}
}
func TestNFBlock(t *testing.T) {
	file := filepath.Join(t.TempDir(), "list")
	raw := "# personal\nvideo.example\n"
	if e := os.WriteFile(file, []byte(raw), 0640); e != nil {
		t.Fatal(e)
	}
	s := serviceFixture()
	reports := []serviceReport{{Service: s, Route: serviceRoute{Fingerprint: routeFingerprint(s), NFCheckAt: time.Now()}}}
	for i := 0; i < 2; i++ {
		if e := replaceNFBlock(file, reports); e != nil {
			t.Fatal(e)
		}
	}
	b, _ := os.ReadFile(file)
	if string(b) != raw+nfStart+"\nvideo-cdn.example\n"+nfEnd+"\n" {
		t.Fatal(string(b))
	}
	if e := replaceNFBlock(file, nil); e != nil {
		t.Fatal(e)
	}
	b, _ = os.ReadFile(file)
	if string(b) != raw {
		t.Fatal("manual edit lost")
	}
	if _, e := nfBlock(raw+nfStart, nil); e == nil {
		t.Fatal("broken markers")
	}
	names := auditNames(raw+"VIDEO.EXAMPLE # manual\n"+nfStart+"\ncdn.video.example\nother.example\n"+nfEnd+"\n127.0.0.1\nfoo.lan\n", "cdn.video.example")
	if strings.Join(names, ",") != "other.example,video.example" {
		t.Fatal(names)
	}
}
