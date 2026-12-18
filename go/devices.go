package main

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"
)

// DNS details are computed on demand, never persisted or included in the global report.
type clientDNS struct {
	Queries  int       `json:"queries"`
	Filtered int       `json:"filtered"`
	Errors   int       `json:"errors"`
	Last     time.Time `json:"last"`
}

type deviceQuery struct {
	At     time.Time `json:"at"`
	Domain string    `json:"domain"`
	Type   string    `json:"type"`
	State  string    `json:"state"`
	Reason string    `json:"reason"`
}

func attachClientDNS(r io.Reader, devices []M) { readClientDNS(r, devices, "") }
func readClientDNS(r io.Reader, devices []M, target string) []deviceQuery {
	queries := []deviceQuery{}
	clients := map[string]*clientDNS{}
	for _, d := range devices {
		clients[d["ip"].(string)] = &clientDNS{}
	}
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 4096), 256<<10)
	cutoff := time.Now().Add(-time.Hour)
	for scanner.Scan() {
		var row struct {
			IP, T, Answer, QH, QT string
			Result                struct {
				IsFiltered bool
				Reason     any
				Rules      []struct {
					Text         string
					FilterListID int64
				}
			}
		}
		if json.Unmarshal(scanner.Bytes(), &row) != nil {
			continue
		}
		client := clients[row.IP]
		if client == nil {
			continue
		}
		stamp, err := time.Parse(time.RFC3339Nano, row.T)
		if err != nil || stamp.Before(cutoff) || stamp.After(time.Now()) {
			continue
		}
		client.Queries++
		if stamp.After(client.Last) {
			client.Last = stamp
		}
		q := deviceQuery{At: stamp, Domain: strings.TrimSuffix(row.QH, "."), Type: row.QT, State: "ok"}
		if row.Result.IsFiltered {
			client.Filtered++
			q.State = "filtered"
			if len(row.Result.Rules) > 0 {
				rule := row.Result.Rules[0]
				q.Reason = fmt.Sprintf("Фильтр %d · %s", rule.FilterListID, rule.Text)
			} else if row.Result.Reason != nil {
				q.Reason = fmt.Sprint("Причина AdGuard Home · ", row.Result.Reason)
			} else {
				q.Reason = "Правило не указано"
			}
		} else if data, err := base64.StdEncoding.DecodeString(row.Answer); err == nil && len(data) >= 12 {
			if code := data[3] & 15; code != 0 {
				client.Errors++
				q.State = "error"
				q.Reason = map[byte]string{1: "FORMERR · формат запроса", 2: "SERVFAIL · сбой сервера", 3: "NXDOMAIN · имя не найдено", 4: "NOTIMP · не поддерживается", 5: "REFUSED · запрос отклонён"}[code]
				if q.Reason == "" {
					q.Reason = fmt.Sprintf("DNS RCODE %d", code)
				}
			}
		} else {
			q.State = "unknown"
			q.Reason = "Ответ не записан"
		}
		if target != "" && target == row.IP {
			queries = append(queries, q)
		}
	}
	for _, d := range devices {
		if c := clients[d["ip"].(string)]; c.Queries > 0 {
			d["dns"] = c
		}
	}
	sort.SliceStable(queries, func(i, j int) bool { return queries[i].At.After(queries[j].At) })
	return queries
}
func deviceReport(c M) M {
	result := neighbors()
	items, _ := result["items"].([]M)
	return deviceDNS(c, result, items, "")
}
func deviceDNS(c M, result M, items []M, target string) M {
	if !boolean(c, "monitoring", "discovery_enabled") || len(items) == 0 {
		return result
	}
	f, e := os.Open(str(c, "monitoring", "querylog_path"))
	if e != nil {
		return result
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil {
		return result
	}
	const window = 512 << 10
	start := st.Size() - window
	if start < 0 {
		start = 0
	}
	rows := readClientDNS(io.NewSectionReader(f, start, window), items, target)
	if target != "" {
		result["queries"] = rows
	}
	result["partial"] = start > 0
	result["adguard"] = true
	return result
}
