package main

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"time"
)

// Scheduled samples are separate from manual diagnostics. A successful
// manual probe must not hide a stalled scheduler.
type availabilitySample struct {
	at     time.Time
	issue  string
	paused bool
}
type automationCheck struct {
	Enabled bool   `json:"enabled"`
	Key     string `json:"key"`
	Name    string `json:"name"`
	Status  string `json:"status"`
	Detail  string `json:"detail"`
	Link    string `json:"link"`
}

var scheduledSamples = map[string]availabilitySample{}
var availabilityWake = make(chan struct{}, 1)

func refreshAvailability() {
	select {
	case availabilityWake <- struct{}{}:
	default:
	}
}
func sampleAutomation(key, issue string, paused bool) {
	stateMu.Lock()
	scheduledSamples[key] = availabilitySample{time.Now(), issue, paused}
	stateMu.Unlock()
	refreshAvailability()
}

func serviceIssue(r M) string {
	if r["success"] != true {
		if route, ok := r["routing"].(M); ok && route["success"] == false {
			return stringValue(route, "message", "Ошибка маршрутизации")
		}
		return stringValue(r, "message", "Не удалось проверить сервисы.")
	}
	reports, _ := r["services"].([]serviceReport)
	if len(reports) == 0 {
		return "Нет ресурсов для проверки. Добавьте сервис или проверьте обнаружение доменов."
	}
	bad := []string{}
	for _, s := range reports {
		ok := false
		for _, p := range s.Paths {
			if p.Available && p.Success && (s.Route.Path == "" || r["managed"] != true || s.Route.Path == p.Path) {
				ok = true
				break
			}
		}
		if !ok {
			bad = append(bad, s.Service.Name)
		}
	}
	if len(bad) > 0 {
		n := len(bad)
		if n > 3 {
			bad = bad[:3]
		}
		return fmt.Sprintf("Нет подтверждения доступа для %d сервисов · %s. Проверьте результаты по маршрутам.", n, strings.Join(bad, ", "))
	}
	return ""
}

func networkIssue(r networkReport, err error) string {
	if err != nil {
		return err.Error()
	}
	if len(r.DNS) == 0 {
		return "Нет результатов DNS. Проверьте домен и серверы DNS."
	}
	if r.Summary == "" {
		r.Summary = "Сетевая проверка не пройдена. Откройте диагностику сети."
	}
	if !r.WAN.Success || !r.ComponentOK || r.Device != "" && !r.Tunnel.Success {
		return r.Summary
	}
	for _, d := range r.DNS {
		if !d.OK {
			return r.Summary
		}
	}
	return ""
}

func checkFile(path string) bool {
	info, e := os.Stat(path)
	if e != nil || !info.Mode().IsRegular() {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	st, err := f.Stat()
	return err == nil && st.Mode().IsRegular()
}

func automationChecks(c M, samples map[string]availabilitySample, started, at time.Time, pathsReady func() bool) []automationCheck {
	checks := []automationCheck{}
	add := func(key, name, link string, enabled bool, problem string) {
		item := automationCheck{enabled, key, name, "ok", "Доступно", link}
		if problem != "" {
			item.Status = "error"
			item.Detail = problem
		}
		checks = append(checks, item)
	}
	schedule := func(key, name, link string, enabled bool, interval, budget int, issue string) {
		sample := samples[key]
		add(key, name, link, enabled, issue)
		item := &checks[len(checks)-1]
		if !enabled || issue != "" {
			return
		}
		last := sample.at
		if last.IsZero() {
			last = started
			if t := samples[key+"_enabled"].at; t.After(last) {
				last = t
			}
			interval = 0
		}
		switch {
		case at.Sub(last) > time.Duration(interval+budget+60)*time.Second:
			item.Status = "error"
			item.Detail = "Нет свежего результата. Проверьте расписание и журнал событий."
		case sample.at.IsZero():
			item.Status = "pending"
			item.Detail = "Ожидаем первую проверку"
		case sample.paused:
			item.Status = "paused"
			item.Detail = sample.issue
		case sample.issue != "":
			item.Status = "error"
			item.Detail = sample.issue
		}
	}
	network := boolean(c, "diagnostics", "enabled")
	services := boolean(c, "automation", "enabled")
	vpn := boolean(c, "vpn_health", "scheduled")
	mode := str(c, "transparent_proxy", "mode")
	monitor := "/settings.html#monitoring-config"
	recovery := "/settings.html#vpn-health-config"
	networkProblem := ""
	if err := validateDiagnostics(M{"diagnostics": clone(section(c, "diagnostics"))}); err != nil {
		networkProblem = err.Error()
	} else if device := str(c, "monitoring", "isp_interface"); device != "" && device != "<nil>" {
		if nic, err := net.InterfaceByName(device); err != nil || nic.Flags&net.FlagUp == 0 {
			networkProblem = "Интерфейс провайдера недоступен. Проверьте его имя и подключение."
		}
	}
	schedule("network", "Состояние сети", "/network.html#overview", network, integer(c, "diagnostics", "interval"), 100, networkProblem)
	ready := pathsReady()
	discovery := boolean(c, "monitoring", "discovery_enabled")
	serviceProblem := ""
	if !discovery && len(monitoringServices(c)) == 0 {
		serviceProblem = "Добавьте сервис или включите обнаружение доменов."
	} else if !ready && (discovery || hasExternalService(c)) {
		serviceProblem = "Прямой путь недоступен. Подготовьте пути в мониторинге сервисов."
	}
	schedule("services", "Доступность сервисов", monitor, services, integer(c, "automation", "check_interval"), 150, serviceProblem)
	issue := ""
	if mode == "nfqueue" && !boolean(c, "transparent_proxy", "enabled") {
		issue = "Включите управление NFQUEUE в настройках маршрутизации."
	} else if mode != "nfqueue" {
		cmd := strings.Fields(str(c, "adguardvpn", "cli_command"))
		if len(cmd) == 0 {
			issue = "Не задана команда AdGuard VPN CLI."
		} else if _, err := exec.LookPath(cmd[0]); err != nil {
			issue = "CLI недоступен. Проверьте установку и путь к программе."
		}
	}
	schedule("vpn", "Состояние VPN", recovery, vpn, integer(c, "vpn_health", "check_interval"), integer(c, "vpn_health", "cycle_timeout"), issue)
	repair := boolean(c, "vpn_health", "enabled")
	if issue == "" && mode != "router-only" && !boolean(c, "transparent_proxy", "enabled") {
		issue = "Управление выбранным режимом маршрутизации выключено."
	}
	if issue == "" && !vpn {
		issue = "Включите расписание «Состояние VPN»."
	}
	if s := samples["vpn"]; s.paused && repair && vpn {
		issue = s.issue
	}
	if repair && issue == "" {
		issue = samples["repair"].issue
	}
	add("repair", "Восстановление VPN", recovery, repair, issue)
	if repair && vpn && samples["vpn"].paused {
		checks[len(checks)-1].Status = "paused"
	}
	proxy := boolean(c, "diagnostics", "repair_proxy")
	issue = ""
	{
		device := str(c, "monitoring", "vpn_interface")
		if mode == "tun-policy" || mode == "nfqueue" {
			issue = "Режим не поддерживает перезапуск Proxy0."
		} else if _, err := net.InterfaceByName(device); err != nil || device == str(c, "monitoring", "isp_interface") || device == str(c, "monitoring", "lan_interface") {
			issue = "Проверьте привязку VPN-интерфейса к Proxy0."
		} else if _, err := exec.LookPath("ndmc"); err != nil {
			issue = "Команда ndmc для управления Proxy0 недоступна."
		} else if !network {
			issue = "Включите расписание «Состояние сети»."
		} else if proxy {
			issue = samples["proxy"].issue
		}
	}
	add("proxy", "Перезапуск Proxy0", recovery, proxy, issue)

	routes := boolean(c, "monitoring", "manage_routes")
	auto := boolean(c, "monitoring", "auto_add")
	issue = ""
	if !checkFile(str(c, "monitoring", "querylog_path")) {
		issue = "Журнал DNS AdGuard Home недоступен. Проверьте путь и права чтения."
	} else if discovery {
		issue = samples["discovery"].issue
	}
	add("discovery", "Обнаружение доменов", monitor, discovery, issue)

	switch {
	case !services:
		issue = "Для фонового добавления включите расписание «Доступность сервисов»."
	case !discovery:
		issue = "Включите обнаружение доменов через AdGuard Home."
	case issue != "":
	case !ready:
		issue = "Для проверки прямого доступа нажмите «Подготовить пути»."
	case auto:
		issue = samples["auto"].issue
	}
	add("auto", "Автодобавление сервисов", monitor, auto, issue)
	issue = ""
	if routes {
		issue = samples["routes"].issue
	}
	if !ready {
		issue = "Изолированные пути недоступны. Нажмите «Подготовить пути»."
	} else if !checkFile(str(c, "monitoring", "adguard_config")) {
		issue = "Конфигурация AdGuard Home недоступна."
	}
	add("routes", "Маршрутизация сервисов", monitor, routes, issue)
	issue = ""
	startup := boolean(c, "autostart", "enabled")
	{
		for _, p := range []string{str(c, "autostart", "init_script_path"), str(c, "autostart", "start_script_path"), binaryPath(c)} {
			if _, err := exec.LookPath(p); err != nil {
				issue = "Проверьте исполняемые файлы и установку автозапуска."
				break
			}
		}
	}
	add("startup", "Автозапуск", "/settings.html#autostart-config", startup, issue)
	return checks
}

func hasExternalService(c M) bool {
	for _, s := range monitoringServices(c) {
		if !s.Local {
			return true
		}
	}
	return false
}

func availabilityChanges(previous, next []automationCheck) []observation {
	old := map[string]automationCheck{}
	for _, v := range previous {
		old[v.Key] = v
	}
	events := []observation{}
	for _, v := range next {
		before := old[v.Key]
		if !v.Enabled {
			continue
		}
		if v.Status == "error" && (!before.Enabled || before.Status != "error") {
			events = append(events, observation{Kind: "automation", Name: v.Name, Detail: v.Detail, Alert: true})
		} else if v.Status == "ok" && before.Enabled && before.Status == "error" {
			events = append(events, observation{Kind: "automation", Name: v.Name, OK: true, Detail: "Доступность восстановлена.", Alert: true})
		}
	}
	return events
}

func watchAvailability() {
	started := time.Now()
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	var previous []automationCheck
	enabledSince := map[string]time.Time{}
	for {
		c, err := loadConfig()
		checks := []automationCheck{{true, "config", "Настройки панели", "error", "Панель не может прочитать конфигурацию.", "/settings.html#panel-config"}}
		if err == nil {
			samples := map[string]availabilitySample{}
			stateMu.Lock()
			for key, on := range map[string]bool{"network": boolean(c, "diagnostics", "enabled"), "services": boolean(c, "automation", "enabled"), "vpn": boolean(c, "vpn_health", "scheduled")} {
				if !on {
					delete(enabledSince, key)
					delete(scheduledSamples, key)
					continue
				}
				if enabledSince[key].IsZero() {
					enabledSince[key] = time.Now()
				}
				samples[key+"_enabled"] = availabilitySample{at: enabledSince[key]}
			}
			for k, v := range scheduledSamples {
				samples[k] = v
			}
			stateMu.Unlock()
			checks = automationChecks(c, samples, started, time.Now(), func() bool { return routingPrepared(c) })
		}
		setState("availability", M{"items": checks, "checked_at": now()})
		for _, event := range availabilityChanges(previous, checks) {
			record(event)
		}
		previous = checks
		select {
		case <-tick.C:
		case <-availabilityWake:
			time.Sleep(250 * time.Millisecond)
		}
	}
}
