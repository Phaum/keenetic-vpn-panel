package main

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"
)

func routeFingerprint(s monitoredService) string {
	return serviceID(strings.Join(s.Domains, ",") + strings.Join(s.URLs, ",") + s.Policy + s.Expected)
}

func directFailure(paths []pathCheck) bool {
	for _, p := range paths {
		if p.Path != "direct" {
			continue
		}
		if !p.Available || p.Success {
			return false
		}
		// A missing page, authentication challenge or server outage does not
		// establish a routing problem.
		if len(p.StatusCodes) > 0 {
			code := p.StatusCodes[len(p.StatusCodes)-1]
			return code == 403 || code == 451
		}
		msg := strings.ToLower(p.Error)
		for _, part := range []string{"certificate", "x509", "redirect", "редирект", "context canceled"} {
			if strings.Contains(msg, part) {
				return false
			}
		}
		return true
	}
	return false
}

func eligibleDomain(c M, item discoveredResource) bool {
	host := item.Domain
	if privateHost(host) || net.ParseIP(host) != nil || len(item.Addresses) == 0 {
		return false
	}
	for _, a := range item.Addresses {
		ip := net.ParseIP(a)
		if ip.To4() == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() {
			return false
		}
	}
	for _, d := range csv(section(c, "monitoring")["excluded_domains"]) {
		if host == d || strings.HasSuffix(d, "."+host) {
			return false
		}
	}
	links, _ := section(c, "monitoring")["services"].([]any)
	for _, raw := range links {
		m, _ := raw.(M)
		for _, d := range csv(stringValue(m, "domains", "")) {
			if d == host || strings.HasSuffix(d, "."+host) || strings.HasSuffix(host, "."+d) {
				return false
			}
		}
	}
	return true
}

// Only the automatically discovered part of a completed batch is eligible.
// Preserve streaks of services skipped by round-robin batching.
func promoteDiscovered(ctx context.Context, c M, discovered map[string]discoveredResource, reports []serviceReport, wan func() bool) (M, int, string) {
	threshold := integer(c, "monitoring", "auto_add_threshold")
	enabled := c["trial"] != true && boolean(c, "monitoring", "auto_add") && boolean(c, "monitoring", "discovery_enabled")
	checkedWAN, online := false, false
	candidates := []int{}
	for i := range reports {
		r := &reports[i]
		item, ok := discovered[r.Service.ID]
		if !ok {
			continue
		}
		if !enabled || !directFailure(r.Paths) || !eligibleDomain(c, item) {
			r.Route.DiscoveryFailures = 0
			continue
		}
		if !checkedWAN {
			online = wan()
			checkedWAN = true
		}
		if !online || ctx.Err() != nil {
			r.Route.DiscoveryFailures = 0
			continue
		}
		if r.Route.DiscoveryFailures < threshold {
			r.Route.DiscoveryFailures++
		}
		r.Action = fmt.Sprintf("Сбои напрямую · %d из %d", r.Route.DiscoveryFailures, threshold)
		if r.Route.DiscoveryFailures >= threshold {
			candidates = append(candidates, i)
		}
	}
	if len(candidates) == 0 {
		if checkedWAN && !online {
			return c, 0, "Автодобавление приостановлено · нет подтверждения WAN"
		}
		return c, 0, ""
	}
	// A settings request may be waiting for vpnTrafficMu, held by this cycle.
	if !configActionMu.TryLock() {
		return c, 0, "Автодобавление отложено до следующей проверки"
	}
	defer configActionMu.Unlock()
	fresh, err := loadConfig()
	if err != nil || len(changedFields(c, fresh)) != 0 || ctx.Err() != nil {
		return c, 0, "Настройки изменились, автодобавление отложено"
	}
	m := section(fresh, "monitoring")
	services, ok := m["services"].([]any)
	if !ok {
		return c, 0, "Список сервисов недоступен"
	}
	selected := []int{}
	for _, i := range candidates {
		s := reports[i].Service
		if !eligibleDomain(fresh, discovered[s.ID]) {
			continue
		}
		services = append(services, M{"name": s.Name, "url": s.URLs[0], "domains": s.Name, "monitor": true, "policy": "auto", "auto_added": true})
		m["services"] = services
		selected = append(selected, i)
	}
	if len(selected) == 0 {
		return c, 0, ""
	}
	validated, err := validateConfig(fresh)
	if err == nil && ctx.Err() == nil {
		err = saveConfig(validated)
	} else if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		return c, 0, "Не удалось добавить сервисы: " + err.Error()
	}
	for _, i := range selected {
		r := &reports[i]
		r.Service.Policy = "auto"
		// Keep the observed alternative streak without counting this batch twice.
		prev := serviceRoute{DirectMiss: threshold - 1, Fingerprint: routeFingerprint(r.Service), Successes: map[string]int{}}
		for path, n := range r.Route.Successes {
			if n > 0 {
				prev.Successes[path] = n - 1
			}
		}
		r.Route, r.Action = chooseServiceRoute(validated, r.Service, prev, r.Paths, time.Now())
		if r.Route.Path == "" && r.Action == "" {
			r.Action = "Добавлен автоматически · ждём подтверждения пути"
		}
		record(observation{Kind: "config", Name: r.Service.Name, OK: true, Detail: fmt.Sprintf("Сервис добавлен автоматически после %d сбоев напрямую", threshold)})
	}
	return validated, len(selected), fmt.Sprintf("Добавлено сервисов · %d", len(selected))
}
