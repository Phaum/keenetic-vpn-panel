package main

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"
)

// Import once. Removing the old keys prevents a deleted service reappearing.
func migrateControlURL(c M) {
	v := section(c, "vpn")
	raw := stringValue(v, "test_url", "")
	if raw == "" {
		return
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || (u.Scheme != "https" && u.Scheme != "http") {
		return
	}
	m := section(c, "monitoring")
	services, ok := m["services"].([]any)
	if !ok {
		return
	}
	var row M
	for _, item := range services {
		entry, _ := item.(M)
		if stringValue(entry, "url", "") == raw {
			row = entry
			break
		}
	}
	existing := row != nil
	if row == nil {
		row = M{"name": u.Hostname(), "url": raw, "domains": u.Hostname(), "policy": "monitor", "monitor": false}
		m["services"] = append(services, row)
	}
	for old, key := range map[string]string{"expected_text": "expected_text", "timeout": "timeout_seconds", "check_retries": "attempts", "check_retry_delay": "retry_delay"} {
		if val, exists := v[old]; exists {
			if _, set := row[key]; !set && !existing {
				row[key] = val
			}
		}
		delete(v, old)
	}
	delete(v, "test_url")
}
func validateProbeOptions(m M) error {
	for _, opt := range []struct {
		name     string
		min, max int
	}{{"timeout_seconds", 1, 60}, {"attempts", 1, 10}, {"retry_delay", 0, 60}} {
		raw, ok := m[opt.name]
		if !ok {
			continue
		}
		n, err := strconv.Atoi(fmt.Sprint(raw))
		if err != nil || n < opt.min || n > opt.max {
			return fmt.Errorf("%s: нужно целое число от %d до %d", opt.name, opt.min, opt.max)
		}
		m[opt.name] = n
	}
	return nil
}
func probeService(ctx context.Context, c M, s monitoredService, path string) pathCheck {
	start := time.Now()
	var r pathCheck
	for i := 1; ; i++ {
		if ctx.Err() != nil {
			r.Error = "Проверка прервана или истекло время цикла"
			break
		}
		r = probeOnce(ctx, c, s, path)
		r.Attempts = i
		if !r.Available || r.Success || i >= s.Attempts {
			break
		}
		if !healthWait(ctx, time.Duration(s.Delay)*time.Second) {
			r.Error = "Проверка прервана или истекло время цикла"
			break
		}
	}
	r.DurationMS = time.Since(start).Milliseconds()
	return r
}

var manualProbeMu sync.Mutex

func manualService(c, b M) (monitoredService, []string, error) {
	var empty monitoredService
	m := M{"monitor": true, "policy": "monitor"}
	copySettings(m, b, "url", "expected_text", "timeout_seconds", "attempts", "retry_delay")
	if saved := stringValue(b, "saved_url", ""); saved != "" {
		found := false
		rows, _ := section(c, "monitoring")["services"].([]any)
		for _, row := range rows {
			entry, _ := row.(M)
			if stringValue(entry, "url", "") == saved {
				copySettings(m, entry, "name", "url", "domains", "check_urls", "expected_text", "timeout_seconds", "attempts", "retry_delay")
				copySettings(m, b, "expected_text", "timeout_seconds", "attempts", "retry_delay")
				found = true
				break
			}
		}
		if !found {
			return empty, nil, fmt.Errorf("Сервис изменился. Обновите список.")
		}
	}
	u, err := url.Parse(stringValue(m, "url", ""))
	if err != nil || u.Hostname() == "" || u.User != nil || u.Scheme != "https" && u.Scheme != "http" {
		return empty, nil, fmt.Errorf("Укажите URL с http:// или https:// без данных авторизации.")
	}
	if err := validateProbeOptions(m); err != nil {
		return empty, nil, err
	}
	cfg := clone(c).(M)
	section(cfg, "monitoring")["services"] = []any{m}
	if err := validateMonitoring(cfg); err != nil {
		return empty, nil, err
	}
	s := monitoringServices(cfg)[0]
	path := stringValue(b, "path", "current")
	switch path {
	case "all":
		if s.Local {
			return s, []string{"current"}, nil
		}
		return s, []string{"current", "direct", "nfqws", "vpn"}, nil
	case "current":
	case "direct", "vpn", "nfqws":
		if s.Local {
			return empty, nil, fmt.Errorf("Для локального адреса доступен только текущий путь.")
		}
	default:
		return empty, nil, fmt.Errorf("Неизвестный маршрут.")
	}
	return s, []string{path}, nil
}

func startManualProbe(w http.ResponseWriter, c, b M) {
	s, paths, err := manualService(c, b)
	if err != nil {
		jsonOut(w, 400, M{"error": err.Error()})
		return
	}
	if !manualProbeMu.TryLock() {
		jsonOut(w, 409, M{"error": "Уже идёт ручная проверка."})
		return
	}
	id := now()
	setState("manual_probe", M{"id": id, "running": true})
	go func() {
		defer manualProbeMu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		results := make([]pathCheck, len(paths))
		var wg sync.WaitGroup
		for i, path := range paths {
			wg.Add(1)
			go func(i int, path string) { defer wg.Done(); results[i] = probeService(ctx, c, s, path) }(i, path)
		}
		wg.Wait()
		ok := false
		for _, p := range results {
			ok = ok || p.Success
		}
		debugEvent(c, "manual_check", M{"success": ok, "checked": len(paths), "total": len(paths)})
		setState("manual_probe", M{"id": id, "running": false, "paths": results, "checked_at": now()})
	}()
	jsonOut(w, 202, M{"id": id})
}
