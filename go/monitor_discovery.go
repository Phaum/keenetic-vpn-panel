package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type discoveredResource struct {
	Domain    string   `json:"domain"`
	Queries   int      `json:"queries"`
	LastSeen  string   `json:"last_seen"`
	Addresses []string `json:"addresses"`
}

func skipDNSName(b []byte, i int) (int, error) {
	for steps := 0; steps < 128; steps++ {
		if i >= len(b) {
			break
		}
		n := int(b[i])
		if n == 0 {
			return i + 1, nil
		}
		if n&192 == 192 {
			if i+1 < len(b) {
				return i + 2, nil
			}
			break
		}
		if n > 63 {
			break
		}
		i += n + 1
	}
	return 0, fmt.Errorf("Invalid DNS name")
}
func dnsIPv4(encoded string) []string {
	b, e := base64.StdEncoding.DecodeString(encoded)
	if e != nil || len(b) < 12 {
		return nil
	}
	q := int(binary.BigEndian.Uint16(b[4:6]))
	a := int(binary.BigEndian.Uint16(b[6:8]))
	if q > 64 || a > 4096 {
		return nil
	}
	i := 12
	out := []string{}
	for n := 0; n < q; n++ {
		i, e = skipDNSName(b, i)
		if e != nil || i+4 > len(b) {
			return nil
		}
		i += 4
	}
	for n := 0; n < a; n++ {
		i, e = skipDNSName(b, i)
		if e != nil || i+10 > len(b) {
			return out
		}
		kind := binary.BigEndian.Uint16(b[i : i+2])
		size := int(binary.BigEndian.Uint16(b[i+8 : i+10]))
		i += 10
		if i+size > len(b) {
			return out
		}
		if kind == 1 && size == 4 {
			ip := net.IP(b[i : i+4])
			if ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsUnspecified() {
				out = append(out, ip.String())
			}
		}
		i += size
	}
	return out
}
func recentDNS(c M) ([]discoveredResource, error) {
	file, e := os.Open(str(c, "monitoring", "querylog_path"))
	if e != nil {
		return nil, e
	}
	defer file.Close()
	info, e := file.Stat()
	if e != nil {
		return nil, e
	}
	offset := info.Size() - 2*1024*1024
	if offset < 0 {
		offset = 0
	}
	if _, e = file.Seek(offset, io.SeekStart); e != nil {
		return nil, e
	}
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	if offset > 0 {
		scanner.Scan()
	}
	records := map[string]*discoveredResource{}
	addresses := map[string]map[string]bool{}
	for scanner.Scan() {
		var row struct {
			QH, Answer, T string
			Result        struct{ IsFiltered bool }
		}
		if json.Unmarshal(scanner.Bytes(), &row) != nil || row.Result.IsFiltered || privateHost(row.QH) {
			continue
		}
		t, e := time.Parse(time.RFC3339Nano, row.T)
		if e != nil || time.Since(t) > 24*time.Hour {
			continue
		}
		normal, e := normalizeDomains(row.QH, "domain")
		if e != nil || normal != row.QH {
			continue
		}
		ips := dnsIPv4(row.Answer)
		if len(ips) == 0 {
			continue
		}
		if records[row.QH] == nil {
			records[row.QH] = &discoveredResource{Domain: row.QH}
			addresses[row.QH] = map[string]bool{}
		}
		r := records[row.QH]
		r.Queries++
		if row.T > r.LastSeen {
			r.LastSeen = row.T
		}
		for _, ip := range ips {
			addresses[row.QH][ip] = true
		}
	}
	if e := scanner.Err(); e != nil {
		return nil, e
	}
	out := []discoveredResource{}
	for d, r := range records {
		for ip := range addresses[d] {
			r.Addresses = append(r.Addresses, ip)
		}
		sort.Strings(r.Addresses)
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastSeen > out[j].LastSeen })
	return out, nil
}
func discoverResources(c M) M {
	if !boolean(c, "monitoring", "discovery_enabled") {
		return M{"enabled": false, "items": []discoveredResource{}}
	}
	records, e := recentDNS(c)
	if e != nil {
		return M{"enabled": true, "available": false, "message": e.Error(), "items": []discoveredResource{}}
	}
	known := []string{}
	links, _ := section(c, "monitoring")["services"].([]any)
	for _, v := range links {
		m, ok := v.(M)
		if !ok {
			continue
		}
		for _, d := range csv(stringValue(m, "domains", "")) {
			known = append(known, strings.TrimSuffix(strings.ToLower(d), "."))
		}
		urls := append([]string{stringValue(m, "url", "")}, strings.Fields(stringValue(m, "check_urls", ""))...)
		for _, raw := range urls {
			if u, e := url.Parse(raw); e == nil && u.Hostname() != "" {
				known = append(known, strings.TrimSuffix(strings.ToLower(u.Hostname()), "."))
			}
		}
	}
	// Exclusions only affect automatically discovered hosts, never configured services.
	excluded := map[string]bool{}
	for _, name := range csv(stringValue(section(c, "monitoring"), "excluded_domains", "")) {
		excluded[strings.TrimSuffix(strings.ToLower(name), ".")] = true
	}
	items := []discoveredResource{}
	for _, r := range records {
		if excluded[r.Domain] {
			continue
		}
		found := false
		for _, d := range known {
			if r.Domain == d || strings.HasSuffix(r.Domain, "."+d) {
				found = true
				break
			}
		}
		if !found {
			items = append(items, r)
		}
		if len(items) >= 128 {
			break
		}
	}
	return M{"enabled": true, "available": true, "items": items, "message": "Недавние незаблокированные IPv4 DNS-ответы; URL приложений и принадлежность общих CDN требуют настройки."}
}
func populateServiceSets(c M, reports []serviceReport) error {
	records, _ := recentDNS(c)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "udp", "127.0.0.1:53")
	}}
	var batch strings.Builder
	for _, r := range reports {
		if r.Service.Policy == "monitor" || r.Service.Local {
			continue
		}
		ips := map[string]bool{}
		for _, record := range records {
			for _, d := range r.Service.Domains {
				if record.Domain == d || strings.HasSuffix(record.Domain, "."+d) {
					for _, ip := range record.Addresses {
						ips[ip] = true
					}
				}
			}
		}
		// Resolve the same names through AdGuard Home and use a bounded shared deadline.
		var wg sync.WaitGroup
		var mu sync.Mutex
		for _, d := range r.Service.Domains {
			if ctx.Err() != nil {
				break
			}
			wg.Add(1)
			go func(domain string) {
				defer wg.Done()
				found, e := resolver.LookupIPAddr(ctx, domain)
				if e == nil {
					mu.Lock()
					defer mu.Unlock()
					for _, found := range found {
						ip := found.IP
						if ip.To4() != nil && ip.IsGlobalUnicast() && !ip.IsPrivate() {
							ips[ip.String()] = true
						}
					}
				}
			}(d)
		}
		wg.Wait()
		count := 0
		for ip := range ips {
			fmt.Fprintf(&batch, "add %s %s timeout 1800\n", resourceSet(r.Service.ID), ip)
			count++
			if count >= 128 {
				break
			}
		}
	}
	path := filepath.Join(baseDir, "generated", "seed-service-sets.restore")
	if e := os.WriteFile(path, []byte(batch.String()), 0600); e != nil {
		return e
	}
	r := runCommand(c, []string{"sh", "-c", "ipset restore -exist < " + shellQuote(path)}, 15)
	if r["success"] != true {
		return fmt.Errorf("Cannot seed service address sets: %v", r["stderr"])
	}
	return nil
}
