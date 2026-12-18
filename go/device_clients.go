package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

type keenHost struct {
	MAC, IP, Name, Hostname, Policy string
	Active                          bool
	Seen                            *int64 `json:"last-seen"`
	Interface                       struct{ Name string }
}

// Use the router's local read-only host list. No redirects, proxies or credentials.
func keenHosts() ([]keenHost, bool) {
	client := http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 2500 * time.Millisecond, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Get("http://127.0.0.1:79/rci/show/ip/hotspot")
	if err != nil {
		return nil, false
	}
	defer res.Body.Close()
	var data struct{ Host []keenHost }
	if res.StatusCode != 200 || json.NewDecoder(io.LimitReader(res.Body, 2<<20)).Decode(&data) != nil {
		return nil, false
	}
	return data.Host, data.Host != nil
}

func validClientMAC(s string) bool {
	hw, e := net.ParseMAC(s)
	return e == nil && len(hw) == 6 && hw[0]&1 == 0 && hw.String() == s && s != "00:00:00:00:00:00"
}

func mergeClients(items []M, hosts []keenHost, policies M) []M {
	byIP, byMAC := map[string]M{}, map[string]M{}
	for _, d := range items {
		mac := strings.ToLower(fmt.Sprint(d["mac"]))
		d["mac"] = mac
		byIP[fmt.Sprint(d["ip"])] = d
		if validClientMAC(mac) {
			byMAC[mac] = d
		}
	}
	for _, h := range hosts {
		mac := strings.ToLower(h.MAC)
		if !validClientMAC(mac) || net.ParseIP(h.IP).To4() == nil || !net.ParseIP(h.IP).IsPrivate() {
			continue
		}
		d := byIP[h.IP]
		if d != nil && d["mac"] != mac && d["resolved"] == true {
			continue
		}
		if d == nil {
			if !h.Active && byMAC[mac] != nil {
				continue
			}
			d = M{"ip": h.IP, "interface": h.Interface.Name, "resolved": false}
			items = append(items, d)
			byIP[h.IP] = d
		}
		if d["active"] == true && !h.Active {
			continue
		}
		d["mac"] = mac
		byMAC[mac] = d
		d["name"] = h.Name
		if strings.TrimSpace(h.Name) == "" {
			d["name"] = h.Hostname
		}
		d["active"] = h.Active
		d["keen_policy"] = h.Policy
		if h.Seen != nil && *h.Seen >= 0 && *h.Seen < 315360000 {
			d["seen"] = time.Now().Add(-time.Duration(*h.Seen) * time.Second).UTC().Format(time.RFC3339)
		}
	}
	for mac := range policies {
		if byMAC[mac] == nil {
			items = append(items, M{"ip": "", "mac": mac, "name": "Сохранённое правило", "resolved": false})
		}
	}
	for _, d := range items {
		d["policy"] = policies[fmt.Sprint(d["mac"])]
	}
	sort.SliceStable(items, func(i, j int) bool {
		a, b := items[i], items[j]
		if (a["active"] == true) != (b["active"] == true) {
			return a["active"] == true
		}
		return fmt.Sprint(a["ip"]) < fmt.Sprint(b["ip"])
	})
	return items
}

func connectionRoutes(r io.Reader, items []M, interfaces map[string]string) {
	routes := map[string]map[string]int{}
	for _, item := range items {
		ip := fmt.Sprint(item["ip"])
		if ip != "" && (item["resolved"] == true || item["active"] == true) {
			routes[ip] = map[string]int{}
			item["connections"] = routes[ip]
		}
	}
	scanner := bufio.NewScanner(io.LimitReader(r, 4<<20))
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "ipv4") || strings.Contains(line, "[UNREPLIED]") {
			continue
		}
		var src, dst, reply, mac string
		var mark uint64
		for _, part := range strings.Fields(line) {
			k, v, _ := strings.Cut(part, "=")
			switch k {
			case "src":
				if src == "" {
					src = v
				}
			case "dst":
				if dst == "" {
					dst = v
				} else {
					reply = v
				}
			case "mark":
				mark, _ = strconv.ParseUint(v, 0, 32)
			case "mac":
				mac = strings.ToLower(v)
			}
		}
		ip := net.ParseIP(dst)
		if routes[src] == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() {
			continue
		}
		if validClientMAC(mac) && !matchesMAC(items, src, mac) {
			continue
		}
		path := interfaces[reply]
		switch mark {
		case directProbeMark:
			if path == "" {
				path = "direct"
			}
		case nfqwsProbeMark:
			if path != "vpn" {
				path = "nfqws"
			}
		case vpnServiceMark:
			if path == "" {
				path = "vpn"
			}
		}
		if path == "" {
			path = "unknown"
		}
		routes[src][path]++
	}
}

func matchesMAC(items []M, ip, mac string) bool {
	for _, d := range items {
		if d["ip"] == ip && d["mac"] == mac {
			return true
		}
	}
	return false
}

func clientReport(c M) M {
	result := neighbors()
	items, _ := result["items"].([]M)
	hosts, ok := keenHosts()
	policies, _ := section(c, "monitoring")["device_routes"].(M)
	items = mergeClients(items, hosts, policies)
	result["items"] = items
	result["keenetic"] = ok
	result["available"] = ok || result["available"] == true
	result["trial"] = c["trial"] == true
	result["routing"] = deviceRouteBlock(c)
	result["lan"] = str(c, "monitoring", "lan_interface")
	if f, e := os.Open("/proc/net/nf_conntrack"); e == nil {
		defer f.Close()
		ips := map[string]string{}
		for key, kind := range map[string]string{"isp_interface": "direct", "vpn_interface": "vpn"} {
			iface, err := net.InterfaceByName(str(c, "monitoring", key))
			if err != nil {
				continue
			}
			addrs, _ := iface.Addrs()
			for _, a := range addrs {
				ip, _, _ := net.ParseCIDR(a.String())
				if ip.To4() != nil {
					ips[ip.String()] = kind
				}
			}
		}
		connectionRoutes(f, items, ips)
	}
	return deviceDNS(c, result, items, "")
}

func localClient(ip, mac string) (M, error) {
	addr := net.ParseIP(ip)
	if addr.To4() != nil && addr.IsPrivate() && addr.String() == ip && validClientMAC(mac) {
		rows, _ := neighbors()["items"].([]M)
		for _, d := range rows {
			if d["ip"] == ip && strings.EqualFold(fmt.Sprint(d["mac"]), mac) && d["resolved"] == true {
				return d, nil
			}
		}
	}
	return nil, fmt.Errorf("Адрес устройства не подтверждён в ARP. Обновите список.")
}

func pingClient(ctx context.Context, c M, ip, mac string) M {
	if _, err := localClient(ip, mac); err != nil {
		return result(false, err.Error())
	}
	start := time.Now()
	r := runCommandContext(ctx, c, []string{"ping", "-c", "1", "-W", "2", ip}, 4)
	if r["available"] == false {
		return result(false, "Команда ping недоступна на роутере.")
	}
	if r["success"] != true {
		return result(false, "Ответа нет. Устройство может блокировать ICMP или находиться в режиме сна.")
	}
	return result(true, fmt.Sprintf("Устройство ответило. Проверка заняла %d мс.", time.Since(start).Milliseconds()))
}
