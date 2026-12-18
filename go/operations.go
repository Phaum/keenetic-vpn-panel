package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"
)

var keepaliveMu sync.Mutex

func operations(w http.ResponseWriter, r *http.Request, c, b M) {
	fail := func(err error) { jsonOut(w, 400, M{"error": err.Error()}) }
	if r.Method == "GET" {
		switch r.URL.Path {
		case "/api/network/recovery":
			w.Header().Set("Cache-Control", "no-store")
			stateMu.RLock()
			job := state["recovery_job"]
			stateMu.RUnlock()
			jsonOut(w, 200, job)
		case "/api/network":
			s := snapshot()
			jsonOut(w, 200, M{"mode": str(c, "transparent_proxy", "mode"), "report": s["network_report"], "disk": storageInfo(c), "devices": deviceReport(c), "settings": c["diagnostics"], "backups": backupNames(), "services": s["last_resource_checks"], "health": s["vpn_health"], "vpn": s["last_vpn_status"], "webhook": os.Getenv("KVPN_WEBHOOK") != "", "delivery_error": s["delivery_error"], "journal_error": s["journal_error"], "diagnostic_error": s["diagnostic_error"]})
		case "/api/network/devices":
			w.Header().Set("Cache-Control", "no-store")
			jsonOut(w, 200, clientReport(c))
		case "/api/network/device/queries":
			w.Header().Set("Cache-Control", "no-store")
			q := r.URL.Query()
			d, err := localClient(q.Get("ip"), q.Get("mac"))
			if err != nil {
				fail(err)
				return
			}
			jsonOut(w, 200, deviceDNS(c, M{}, []M{d}, q.Get("ip")))
		case "/api/network/history":
			jsonOut(w, 200, observations())
		default:
			http.NotFound(w, r)
		}
		return
	}
	switch r.URL.Path {
	case "/api/network/device/ping", "/api/network/device/route":
		if r.Header.Get("X-Panel-Device") != "confirm" {
			jsonOut(w, 403, M{"error": "Используйте карточку устройства."})
			return
		}
		ip, mac := stringValue(b, "ip", ""), stringValue(b, "mac", "")
		if r.URL.Path == "/api/network/device/ping" {
			jsonOut(w, 200, pingClient(r.Context(), c, ip, mac))
			return
		}
		if err := setDeviceRoute(c, ip, mac, stringValue(b, "policy", "")); err != nil {
			fail(err)
			return
		}
		jsonOut(w, 200, result(true, "Правило для новых соединений сохранено."))
	case "/api/network/recovery":
		if c["trial"] == true || r.Header.Get("X-Panel-Recovery") != "confirm" {
			jsonOut(w, 403, M{"error": "Используйте мастер восстановления в основной панели."})
			return
		}
		if b["stop"] == true {
			if !stopWizard(stringValue(b, "id", "")) {
				jsonOut(w, 409, M{"error": "Поиск уже завершён."})
				return
			}
			jsonOut(w, 200, result(true, "Останавливаем поиск…"))
			return
		}
		id := strconv.FormatInt(time.Now().UnixNano(), 10)
		if !startWizard(c, b, id) {
			jsonOut(w, 409, M{"error": "Уже выполняется операция VPN."})
			return
		}
		jsonOut(w, 202, M{"id": id})
	case "/api/network/check":
		report, err := networkCycle(c, false)
		if err != nil {
			fail(err)
			return
		}
		jsonOut(w, 200, report)
	case "/api/network/dns":
		n := clone(c).(M)
		section(n, "diagnostics")["domain"] = b["domain"]
		if value, ok := b["resolvers"]; ok {
			section(n, "diagnostics")["resolvers"] = value
		}
		if e := validateDiagnostics(n); e != nil {
			fail(e)
			return
		}
		ips := csv(section(n, "diagnostics")["resolvers"])
		items := make([]observation, len(ips))
		var wg sync.WaitGroup
		for i, ip := range ips {
			wg.Add(1)
			go func(i int, ip string) {
				defer wg.Done()
				items[i] = dnsQuery(r.Context(), ip, str(n, "diagnostics", "domain"))
			}(i, ip)
		}
		wg.Wait()
		jsonOut(w, 200, items)
	case "/api/network/settings":
		// Full legacy requests also included the network schedule.
		copySettings(section(c, "diagnostics"), b, "domain", "resolvers", "enabled", "interval", "repair_proxy", "proxy_failure_threshold", "proxy_cooldown_seconds", "proxy_until_success")
		n, err := validateConfig(c)
		if err != nil {
			fail(err)
			return
		}
		if err = saveConfig(n); err != nil {
			fail(err)
			return
		}
		select {
		case diagWake <- struct{}{}:
		default:
		}
		record(observation{Kind: "config", Name: "Диагностика", OK: true, Detail: "Настройки сохранены"})
		jsonOut(w, 200, n["diagnostics"])
	case "/api/network/connection":
		if !keepaliveMu.TryLock() {
			fail(fmt.Errorf("проверка уже запущена"))
			return
		}
		defer keepaliveMu.Unlock()
		targets := strings.Fields(str(c, "vpn_health", "probe_urls"))
		if len(targets) == 0 {
			fail(fmt.Errorf("нет контрольного адреса"))
			return
		}
		proxy := net.JoinHostPort(str(c, "transparent_proxy", "proxy_host"), strconv.Itoa(integer(c, "transparent_proxy", "proxy_port")))
		ctx, cancel := context.WithTimeout(r.Context(), 48*time.Second)
		defer cancel()
		tr := &http.Transport{DialContext: socksDialer(proxy, &net.Dialer{Timeout: 5 * time.Second})}
		item := continuity(ctx, tr, targets[0], 10*time.Second)
		record(item)
		jsonOut(w, 200, item)
	case "/api/network/backup":
		name, e := snapshotConfig()
		if e != nil {
			fail(e)
			return
		}
		record(observation{Kind: "config", Name: "Копия", Detail: name, OK: true})
		jsonOut(w, 200, M{"name": name})
	case "/api/network/compare":
		n, e := readBackup(fmt.Sprint(b["name"]))
		if e != nil {
			fail(e)
			return
		}
		jsonOut(w, 200, M{"fields": changedFields(c, n)})
	default:
		http.NotFound(w, r)
	}
}

func copySettings(dst, src M, keys ...string) {
	for _, key := range keys {
		if value, ok := src[key]; ok {
			dst[key] = value
		}
	}
}

func applyPanelConfig(w http.ResponseWriter, c, b M, restore bool) {
	if !restore {
		if base, ok := b["services_base"]; ok {
			delete(b, "services_base")
			if !reflect.DeepEqual(base, section(c, "monitoring")["services"]) {
				jsonOut(w, 409, M{"error": "Список сервисов изменился. Обновите настройки перед сохранением, чтобы сохранить новые сервисы."})
				return
			}
		}
		// DNS belongs to Network. The schedule and Proxy0 permission belong to Settings.
		// Old forms echoed a stale diagnostics snapshot. Only apply explicit edits.
		patch, _ := b["diagnostics_update"].(M)
		delete(b, "diagnostics_update")
		copySettings(section(c, "diagnostics"), patch, "enabled", "interval", "repair_proxy", "proxy_failure_threshold", "proxy_cooldown_seconds", "proxy_until_success")
		if _, ok := section(b, "vpn_health")["scheduled"]; !ok {
			section(b, "vpn_health")["scheduled"] = boolean(c, "vpn_health", "scheduled")
		}
		b["diagnostics"] = c["diagnostics"]
		b["setup"] = c["setup"]
		if rules := devicePolicies(c); rules != nil {
			section(b, "monitoring")["device_routes"] = rules
		} else {
			delete(section(b, "monitoring"), "device_routes")
		}
		if _, ok := section(b, "monitoring")["services"]; !ok {
			section(b, "monitoring")["services"] = section(c, "monitoring")["services"]
		}
	}
	n, e := validateConfig(b)
	if e != nil {
		jsonOut(w, 400, M{"error": e.Error()})
		return
	}
	if !actionMu.TryLock() {
		jsonOut(w, 409, M{"error": "Дождитесь завершения операции VPN"})
		return
	}
	defer actionMu.Unlock()
	cancelResourceChecks()
	vpnTrafficMu.Lock()
	defer vpnTrafficMu.Unlock()
	if e = saveConfig(n); e != nil {
		jsonOut(w, 500, M{"error": e.Error()})
		return
	}
	var old, cleanup M
	if str(c, "transparent_proxy", "mode") != str(n, "transparent_proxy", "mode") && boolean(c, "transparent_proxy", "enabled") {
		old = stopProxy(c, "mode-change")
	}
	g := generateArtifacts(n)
	proxy := result(true, "Управление транспортом отключено")
	if boolean(n, "transparent_proxy", "enabled") && g["success"] == true {
		proxy = reconcileProxy(n, vpnStatus(n), "config-save")
	}
	if boolean(c, "monitoring", "manage_routes") && !boolean(n, "monitoring", "manage_routes") {
		cleanup = stopServiceRouting(c)
	} else if manageNF(c) && !manageNF(n) {
		monitorRouteMu.Lock()
		if e := syncNFList(c, nil); e != nil {
			cleanup = result(false, e.Error())
		}
		monitorRouteMu.Unlock()
	}
	name := "Настройки"
	if restore {
		name = "Откат"
	}
	if g["success"] != true || proxy["success"] != true || old != nil && old["success"] != true || cleanup != nil && cleanup["success"] != true {
		message := "Ошибка применения. Возвращены прежние настройки."
		if err := saveConfig(c); err != nil {
			message = "Не удалось записать прежние настройки: " + err.Error()
		} else {
			if boolean(n, "transparent_proxy", "enabled") {
				stopProxy(n, "rollback")
			}
			gen := generateArtifacts(c)
			if gen["success"] != true || boolean(c, "transparent_proxy", "enabled") && reconcileProxy(c, vpnStatus(c), "rollback")["success"] != true {
				message += " Проверьте транспорт вручную."
			}
		}
		record(observation{Kind: "config", Name: name, Detail: message, Alert: true})
		jsonOut(w, 500, M{"error": message})
		return
	}
	notify()
	record(observation{Kind: "config", Name: name, OK: true, Detail: strings.Join(changedFields(c, n), ", ")})
	jsonOut(w, 200, M{"config": n, "generation": g, "previous_mode_cleanup": old, "monitoring_cleanup": cleanup, "transparent_proxy": proxy})
}

// Preserve unrelated edits and reject stale service plans.
func applyServiceSettings(w http.ResponseWriter, c, b M) {
	m := section(c, "monitoring")
	if c["trial"] == true {
		jsonOut(w, 403, M{"error": "В тестовом режиме сохранение отключено."})
		return
	}
	if !reflect.DeepEqual(b["services_base"], m["services"]) || b["excluded_base"] != m["excluded_domains"] || b["managed_base"] != m["manage_routes"] {
		jsonOut(w, 409, M{"error": "Настройки мониторинга изменились. Откройте план заново."})
		return
	}
	next := clone(c).(M)
	copySettings(section(next, "monitoring"), b, "services", "excluded_domains")
	applyPanelConfig(w, c, next, false)
}
