package main

import (
	"encoding/base64"
	"net/http/httptest"
	"strings"
	"testing"
)

const clientMAC = "02:11:22:33:44:55"

func TestClientIdentity(t *testing.T) {
	records := []M{{"ip": "192.168.1.5", "mac": clientMAC, "resolved": true}}
	age := int64(45)
	clients := mergeClients(records, []keenHost{{MAC: clientMAC, IP: "192.168.1.5", Name: "TV", Active: true, Seen: &age}, {MAC: "02:11:22:33:44:66", IP: "192.168.1.5", Name: "old"}}, M{})
	if len(clients) != 1 || clients[0]["name"] != "TV" || clients[0]["seen"] == nil {
		t.Fatal(clients)
	}
	connectionRoutes(strings.NewReader("ipv4 2 tcp src=192.168.1.5 dst=1.1.1.1 src=1.1.1.1 dst=10.1.1.1 mark=0\nipv4 2 tcp src=192.168.1.5 dst=8.8.8.8 src=8.8.8.8 dst=10.1.1.2 mark=0\nipv4 2 tcp src=192.168.1.5 dst=192.168.1.1 mark=0"), clients, map[string]string{"10.1.1.1": "vpn", "10.1.1.2": "direct"})
	routes := clients[0]["connections"].(map[string]int)
	if len(routes) != 2 || routes["vpn"] != 1 || routes["direct"] != 1 {
		t.Fatal(routes)
	}
	for _, ip := range []string{"127.0.0.1", "8.8.8.8", "--help", "192.168.1.5;sh"} {
		if _, e := localClient(ip, clientMAC); e == nil {
			t.Fatal(ip)
		}
	}
}
func TestClientQueries(t *testing.T) {
	ip := "192.168.1.5"
	raw := []byte{0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0}
	row := M{"IP": ip, "T": now(), "QH": "video.example", "QT": "A", "Answer": base64.StdEncoding.EncodeToString(raw)}
	log := string(mustJSON(row)) + "\n"
	row["Result"] = M{"IsFiltered": true, "Rules": []M{{"Text": "||video.example^", "FilterListID": 42}}}
	log += string(mustJSON(row)) + "\n"
	row["IP"] = "192.168.1.8"
	log += string(mustJSON(row))
	items := []M{{"ip": ip}}
	q := readClientDNS(strings.NewReader(log), items, ip)
	if len(q) != 2 || !strings.Contains(q[0].Reason, "NXDOMAIN") || !strings.Contains(q[1].Reason, "42") || items[0]["dns"].(*clientDNS).Errors != 1 || strings.Contains(string(mustJSON(items[0])), "video.example") {
		t.Fatal(q, items)
	}
}
func TestDeviceRule(t *testing.T) {
	c := defaultConfig()
	m := section(c, "monitoring")
	m["manage_routes"] = true
	for _, policy := range []string{"vpn", "direct", "nfqws", "exclude"} {
		m["device_routes"] = M{clientMAC: policy}
		text := renderServiceFirewall(c, nil)
		if !strings.Contains(text, "--mac-source "+clientMAC) || !strings.Contains(text, "192.168.0.0/16 -j RETURN") || strings.Index(text, "--mac-source") > strings.Index(text, "CONNMARK") {
			t.Fatal(text)
		}
		if policy == "exclude" && !strings.Contains(text, "--mark 0xd182/0xffff -j MARK") {
			t.Fatal(text)
		}
	}
	m["device_routes"] = M{"invalid": "vpn"}
	if validateDevicePolicies(c) == nil || deviceFirewall(c, false) != "" {
		t.Fatal("invalid mac")
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/api/network/device/route", nil)
	r.RemoteAddr = "192.168.1.5:1234"
	trialHandler(w, r)
	if w.Code != 403 {
		t.Fatal("trial must reject route changes")
	}
}
