package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// A bounded journal of observations, not full CLI responses or DNS queries.
type observation struct {
	At     string `json:"at"`
	Kind   string `json:"kind"`
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
	MS     int64  `json:"ms,omitempty"`
	Path   string `json:"path,omitempty"`
	Alert  bool   `json:"alert,omitempty"`
}

const journalLimit = 512 << 10

var journalMu sync.Mutex

type incident struct {
	Bad  int
	Open bool
}

var incidents = map[string]incident{}
var delivery = make(chan observation, 16)

func transition(s incident, ok bool) (incident, bool) {
	if ok {
		return incident{}, s.Open
	}
	s.Bad++
	if s.Bad >= 2 && !s.Open {
		s.Open = true
		return s, true
	}
	return s, false
}
func journalPath() string { return filepath.Join(baseDir, "generated", "events.jsonl") }

func record(e observation) {
	journalMu.Lock()
	defer journalMu.Unlock()
	p := journalPath()
	e.At = now()
	if e.Kind == "network" || e.Kind == "service" || e.Kind == "storage" || e.Kind == "dns" {
		key := p + "|" + e.Kind + "|" + e.Name + "|" + e.Path
		if len(incidents) > 1024 {
			incidents = map[string]incident{}
		}
		incidents[key], e.Alert = transition(incidents[key], e.OK)
	}
	if e.Alert && os.Getenv("KVPN_WEBHOOK") != "" {
		select {
		case delivery <- e:
		default:
			setState("delivery_error", "Очередь уведомлений заполнена")
		}
	}
	if err := appendObservation(p, e); err != nil {
		setState("journal_error", err.Error())
	} else {
		setState("journal_error", nil)
	}
}

func appendObservation(p string, e observation) error {
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		return err
	}
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if len(b) > 8192 {
		return fmt.Errorf("запись журнала превышает 8 КиБ")
	}
	if st, err := os.Stat(p); err == nil && st.Size()+int64(len(b))+1 > journalLimit {
		if err = os.Rename(p, p+".1"); err != nil {
			return err
		}
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(append(b, '\n'))
	closeErr := f.Close()
	if err != nil {
		return err
	}
	return closeErr
}

func observations() []observation {
	journalMu.Lock()
	defer journalMu.Unlock()
	out := []observation{}
	p := journalPath()
	for _, path := range []string{p + ".1", p} {
		f, err := os.Open(path)
		if err != nil {
			continue
		}
		scanner := bufio.NewScanner(io.LimitReader(f, journalLimit))
		for scanner.Scan() {
			var e observation
			if json.Unmarshal(scanner.Bytes(), &e) == nil && e.At != "" {
				out = append(out, e)
			}
		}
		f.Close()
	}
	return out
}

func deliverEvents() {
	endpoint := os.Getenv("KVPN_WEBHOOK")
	if endpoint == "" {
		return
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		setState("delivery_error", "Требуется HTTPS webhook")
		return
	}
	client := http.Client{Timeout: 6 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for e := range delivery {
		// Avoid forwarding transport errors, hostnames from redirects or local paths.
		payload := M{"at": e.At, "kind": e.Kind, "name": e.Name, "ok": e.OK}
		b, _ := json.Marshal(payload)
		r, err := client.Post(endpoint, "application/json", bytes.NewReader(b))
		if err != nil {
			setState("delivery_error", "Webhook недоступен")
			continue
		}
		r.Body.Close()
		if r.StatusCode/100 != 2 {
			setState("delivery_error", r.Status)
		} else {
			setState("delivery_error", nil)
		}
	}
}

func logServiceChecks(reports []serviceReport) {
	for _, r := range reports {
		for _, p := range r.Paths {
			if !p.Available {
				continue
			}
			detail := strings.TrimSpace(fmt.Sprint(p.StatusCodes) + " " + p.Error)
			record(observation{Kind: "service", Name: r.Service.Name, OK: p.Success, Path: p.Path, MS: p.DurationMS, Detail: detail})
		}
		if r.Action != "" {
			record(observation{Kind: "route", Name: r.Service.Name, Path: r.Route.Path, OK: r.Action != "Маршрут не применён", Detail: r.Action})
		}
	}
}

func logRecovery(r M) {
	if attempts, ok := r["attempts"].([]M); ok {
		for _, a := range attempts {
			record(observation{Kind: "location", Name: fmt.Sprint(a["location"]), OK: a["success"] == true, Detail: fmt.Sprint(a["kind"])})
		}
	}
	record(observation{Kind: "recovery", Name: stringValue(r, "component", "VPN"), OK: r["success"] == true, Detail: fmt.Sprint(r["message"]), Alert: true})
}

func storageInfo(c M) M {
	path := baseDir
	if c["trial"] == true {
		path = "/opt"
	}
	total, free, err := diskSpace(path)
	r := M{"available": err == nil, "total": total, "free": free, "path": path}
	if total > 0 {
		r["used_percent"] = 100 - int(free*100/total)
		r["warning"] = free*100 <= total*10 || free < 8<<20
	}
	files := []M{}
	for _, p := range []string{journalPath(), vpnRecoveryLogPath(), str(c, "paths", "log_file"), str(c, "logging", "debug_log_file"), str(c, "monitoring", "querylog_path")} {
		if info, err := os.Stat(p); err == nil {
			files = append(files, M{"name": filepath.Base(p), "bytes": info.Size()})
		}
	}
	r["files"] = files
	queryLog := str(c, "monitoring", "querylog_path")
	r["query_log"] = M{"found": false}
	if info, e := os.Stat(queryLog); e == nil && info.Mode().IsRegular() {
		r["query_log"] = M{"found": true, "modified": info.ModTime(), "bytes": info.Size()}
	}
	return r
}
