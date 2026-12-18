package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const nfList = "/opt/etc/nfqws2/lists/user.list"
const nfStart = "# BEGIN keenetic-vpn-panel auto"
const nfEnd = "# END keenetic-vpn-panel auto"

func manageNF(c M) bool {
	return c["trial"] != true && boolean(c, "monitoring", "manage_routes") && boolean(c, "monitoring", "nfqws_auto") && str(c, "monitoring", "nfqws_hostlist") == nfList
}

func nfListActive() bool {
	files, _ := filepath.Glob("/proc/[0-9]*/comm")
	for _, file := range files {
		name, e := os.ReadFile(file)
		if e != nil || strings.TrimSpace(string(name)) != "nfqws2" {
			continue
		}
		args, _ := os.ReadFile(filepath.Join(filepath.Dir(file), "cmdline"))
		for _, arg := range strings.Split(string(args), "\x00") {
			if arg == "--hostlist="+nfList {
				return true
			}
		}
	}
	return false
}
func nfNames(text string) map[string]bool {
	names := map[string]bool{}
	for _, line := range strings.Split(text, "\n") {
		name := strings.ToLower(strings.TrimSpace(strings.SplitN(line, "#", 2)[0]))
		if name != "" {
			names[name] = true
		}
	}
	return names
}
func matchesNF(names map[string]bool, d string) bool {
	d = strings.ToLower(d)
	for {
		if names[d] {
			return true
		}
		i := strings.IndexByte(d, '.')
		if i < 0 {
			return false
		}
		d = d[i+1:]
	}
}
func eligibleNF(s monitoredService, exclude map[string]bool) bool {
	if s.Local || len(s.Domains) == 0 {
		return false
	}
	for _, d := range s.Domains {
		if privateHost(d) || net.ParseIP(d) != nil || !domainRE.MatchString(d) || matchesNF(exclude, d) {
			return false
		}
	}
	return true
}
func canStageNF(c M, s monitoredService) bool {
	if !manageNF(c) || !nfListActive() {
		return false
	}
	excluded, e := os.ReadFile(filepath.Join(filepath.Dir(nfList), "exclude.list"))
	if e != nil || !eligibleNF(s, nfNames(string(excluded))) {
		return false
	}
	st, e := os.Lstat(nfList)
	return e == nil && st.Mode().IsRegular()
}

// Preserve all user-owned lines, including entries covered by a parent domain.
func nfBlock(text string, reports []serviceReport) (string, error) {
	if strings.Contains(text, nfStart) || strings.Contains(text, nfEnd) {
		a, b := strings.Index(text, nfStart), strings.Index(text, nfEnd)
		if a < 0 || b <= a || strings.Count(text, nfStart) != 1 || strings.Count(text, nfEnd) != 1 || a > 0 && text[a-1] != '\n' || !strings.HasPrefix(text[a:], nfStart+"\n") || !strings.HasPrefix(text[b:], nfEnd+"\n") {
			return "", fmt.Errorf("Повреждены границы блока NFQWS2")
		}
		text = text[:a] + text[b+len(nfEnd)+1:]
	}
	known := nfNames(text)
	wanted := map[string]bool{}
	for _, r := range reports {
		if r.Service.Policy != "auto" || r.Service.Local || r.Route.Fingerprint != routeFingerprint(r.Service) || r.Route.Path != "nfqws" && r.Route.NFCheckAt.IsZero() {
			continue
		}
		if !eligibleNF(r.Service, nil) {
			continue
		}
		for _, d := range r.Service.Domains {
			if !matchesNF(known, d) {
				wanted[d] = true
			}
		}
	}
	if len(wanted) == 0 {
		return text, nil
	}
	names := []string{}
	for d := range wanted {
		names = append(names, d)
	}
	sort.Strings(names)
	if text != "" && !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	return text + nfStart + "\n" + strings.Join(names, "\n") + "\n" + nfEnd + "\n", nil
}
func syncNFList(c M, reports []serviceReport) error {
	if !manageNF(c) {
		return nil
	}
	return replaceNFBlock(nfList, reports)
}
func replaceNFBlock(path string, reports []serviceReport) error {
	st, e := os.Lstat(path)
	if os.IsNotExist(e) {
		for _, r := range reports {
			if !r.Route.NFCheckAt.IsZero() {
				return e
			}
		}
		return nil
	}
	if e != nil {
		return e
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("Требуется обычный файл списка NFQWS2")
	}
	raw, e := os.ReadFile(path)
	if e != nil {
		return e
	}
	next, e := nfBlock(string(raw), reports)
	if e != nil || next == string(raw) {
		return e
	}
	f, e := os.CreateTemp(filepath.Dir(path), ".kvpn-nfq-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if e = preserveNFSource(f, st); e != nil {
		return e
	}
	if e = f.Chmod(st.Mode().Perm()); e != nil {
		return e
	}
	if _, e = f.WriteString(next); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	current, e := os.ReadFile(path)
	if e != nil || string(current) != string(raw) {
		return fmt.Errorf("Список NFQWS2 изменён параллельно")
	}
	return os.Rename(f.Name(), path)
}

// The order is also the wire format of the drag-and-drop control.
func routeOrder(raw string) []string {
	switch raw {
	case "nfqws-first":
		raw = "direct,nfqws,vpn"
	case "vpn-first":
		raw = "direct,vpn,nfqws"
	}
	parts := strings.Split(raw, ",")
	if len(parts) != 3 {
		return nil
	}
	remaining := map[string]bool{"direct": true, "nfqws": true, "vpn": true}
	for _, p := range parts {
		if !remaining[p] {
			return nil
		}
		delete(remaining, p)
	}
	return parts
}

func autoPath(c M, s monitoredService, r *serviceRoute, checks []pathCheck, ok map[string]bool, at time.Time) (string, string) {
	m := func(key string) int { return integer(c, "monitoring", key) }
	order := routeOrder(str(c, "monitoring", "fallback_order"))
	if len(order) != 3 {
		return "", "Некорректный порядок маршрутов"
	}
	pause := time.Duration(m("hold_seconds")) * time.Second
	retrying := !r.RetryAt.IsZero()
	r.RetryAt = time.Time{}
	if ok[r.Path] || r.Path == "" {
		r.Failures = 0
	} else {
		r.Failures++
	}
	if directFailure(checks) {
		r.DirectMiss++
	} else {
		r.DirectMiss = 0
	}
	clearNF := func() { r.NFCheckAt = time.Time{}; r.NFMiss = 0 }
	if !manageNF(c) {
		clearNF()
	}
	if !r.ChangedAt.IsZero() && at.Sub(r.ChangedAt) < pause {
		return "", ""
	}
	if r.Path != "" && r.NFCheckAt.IsZero() {
		if !ok[r.Path] && r.Failures < m("failure_threshold") {
			return "", ""
		}
		if ok[r.Path] && !boolean(c, "monitoring", "auto_return") {
			return "", ""
		}
	}
	directPassed := false
	for _, p := range order {
		if p == "nfqws" && !r.NFCheckAt.IsZero() {
			if at.Before(r.NFCheckAt) {
				r.Successes[p] = 0
				return "", "Ожидаем проверку NFQWS2"
			}
			if ok[p] {
				r.NFMiss = 0
			} else {
				r.NFMiss++
				if r.NFMiss < m("failure_threshold") {
					return "", fmt.Sprintf("Сбои NFQWS2 · %d из %d", r.NFMiss, m("failure_threshold"))
				}
				clearNF()
				r.NFRetry = at.Add(pause)
				continue
			}
		}
		if ok[p] {
			if r.Successes[p] >= m("recovery_threshold") {
				clearNF()
				return p, ""
			}
			// A successful candidate still needs consecutive confirmation.
			if retrying && boolean(c, "monitoring", "repeat_routes") {
				r.RetryAt = at.Add(pause)
			}
			return "", ""
		}
		if p == "direct" {
			directPassed = true
		}
		if p == "nfqws" && manageNF(c) && r.Path != p && !at.Before(r.NFRetry) && (directFailure(checks) || !directPassed && ok["direct"]) {
			for _, check := range checks {
				if check.Path != p || check.Available || !check.CanStage {
					continue
				}
				if !ok["direct"] && r.DirectMiss < m("failure_threshold") {
					return "", "Подтверждаем сбой прямого пути"
				}
				r.NFCheckAt = at.Add(time.Duration(m("nfqws_wait")) * time.Second)
				r.Successes[p] = 0
				return "", "Пробное добавление в NFQWS2. Ждём новый замер"
			}
		}
	}
	if boolean(c, "monitoring", "repeat_routes") && boolean(c, "monitoring", "manage_routes") && c["trial"] != true {
		r.RetryAt = at.Add(pause)
		return "", fmt.Sprintf("Все маршруты недоступны. Повтор с первого через %d сек.", m("hold_seconds"))
	}
	return "", ""
}

var routeRetryWake = make(chan struct{}, 1)

// Extra attempts run between regular service cycles, never moving their cursor.
func nextRouteRetry(c M, routes map[string]serviceRoute, at time.Time) (time.Time, map[string]bool) {
	var next time.Time
	due := map[string]bool{}
	for _, s := range monitoringServices(c) {
		r := routes[s.ID]
		if s.Local || s.Policy != "auto" || r.Fingerprint != routeFingerprint(s) || r.RetryAt.IsZero() {
			continue
		}
		if next.IsZero() || r.RetryAt.Before(next) {
			next = r.RetryAt
		}
		if !at.Before(r.RetryAt) && len(due) < integer(c, "monitoring", "max_services") {
			due[s.ID] = true
		}
	}
	return next, due
}

func waitForServiceCycle(c M, deadline time.Time) {
	for {
		select {
		case <-routeRetryWake:
		default:
		}
		if fresh, e := loadConfig(); e == nil {
			c = fresh
		}
		var next time.Time
		var due map[string]bool
		if c["trial"] != true && boolean(c, "automation", "enabled") && boolean(c, "monitoring", "repeat_routes") && boolean(c, "monitoring", "manage_routes") {
			next, due = nextRouteRetry(c, loadServiceRoutes(), time.Now())
		}
		if next.IsZero() || !next.Before(deadline) {
			select {
			case <-routeRetryWake:
				continue
			case <-wake:
			case <-time.After(time.Until(deadline)):
			}
			return
		}
		if !time.Now().Before(deadline) {
			return
		}
		if len(due) == 0 {
			select {
			case <-wake:
				return
			case <-routeRetryWake:
				continue
			case <-time.After(time.Until(next)):
			}
			continue
		}
		select {
		case <-wake:
			return
		default:
		}
		if monitorMu.TryLock() {
			out := resourceCycle(c, due, true)
			monitorMu.Unlock()
			setState("last_automation_action", out)
			if out["success"] == true {
				continue
			}
		}
		// Avoid a tight loop on a busy monitor or an unavailable routing adapter.
		select {
		case <-wake:
			return
		case <-time.After(min(10*time.Second, time.Until(deadline))):
		}
	}
}
