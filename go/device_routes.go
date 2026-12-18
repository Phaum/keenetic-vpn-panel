package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

func devicePolicies(c M) M {
	rules, _ := section(c, "monitoring")["device_routes"].(M)
	return rules
}

func validateDevicePolicies(c M) error {
	v, ok := section(c, "monitoring")["device_routes"]
	if !ok {
		return nil
	}
	rules, ok := v.(M)
	if !ok || len(rules) > 256 {
		return fmt.Errorf("Некорректный список маршрутов устройств")
	}
	for mac, kind := range rules {
		if !validClientMAC(mac) {
			return fmt.Errorf("Некорректный MAC устройства")
		}
		switch kind {
		case "vpn", "direct", "nfqws", "exclude":
		default:
			return fmt.Errorf("Неизвестный маршрут устройства")
		}
	}
	if len(rules) > 0 && boolean(c, "monitoring", "manage_routes") && str(c, "transparent_proxy", "mode") != "router-only" {
		return fmt.Errorf("Сначала сбросьте маршруты устройств или отключите управление маршрутами")
	}
	return nil
}

func deviceRouteBlock(c M) string {
	if c["trial"] == true {
		return "В тестовой версии изменение маршрутов отключено."
	}
	if str(c, "transparent_proxy", "mode") != "router-only" {
		return "Маршруты устройств поддерживаются в режиме Router only."
	}
	if !boolean(c, "monitoring", "manage_routes") {
		return "Управление маршрутами отключено в настройках мониторинга."
	}
	if _, err := os.Stat(filepath.Join(baseDir, "generated", "monitoring-prepared")); err != nil || !routingPrepared(c) {
		return "Подготовьте пути в настройках мониторинга."
	}
	return ""
}

// Service marks are assigned first. Per-client overrides apply before CONNMARK.
func deviceFirewall(c M, quic bool) string {
	rules := devicePolicies(c)
	if len(rules) == 0 || !boolean(c, "monitoring", "manage_routes") || str(c, "transparent_proxy", "mode") != "router-only" || c["trial"] == true || validateDevicePolicies(c) != nil {
		return ""
	}
	keys := []string{}
	for mac := range rules {
		keys = append(keys, mac)
	}
	sort.Strings(keys)
	var out strings.Builder
	if !quic {
		for _, cidr := range []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4"} {
			fmt.Fprintf(&out, "-A KPR_SERVICES -d %s -j RETURN\n", cidr)
		}
		out.WriteString("-A KPR_SERVICES -m addrtype --dst-type LOCAL -j RETURN\n")
	}
	for _, mac := range keys {
		policy := rules[mac]
		if quic {
			if policy == "direct" || policy == "vpn" {
				fmt.Fprintf(&out, "-A KPR_QUIC -m mac --mac-source %s -j RETURN\n", mac)
			}
			if policy == "nfqws" {
				fmt.Fprintf(&out, "-A KPR_QUIC -m mac --mac-source %s -m mark --mark 0x%x -j REJECT --reject-with icmp-port-unreachable\n", mac, nfqwsProbeMark)
			}
			continue
		}
		mark, match := directProbeMark, ""
		switch policy {
		case "vpn":
			mark = vpnServiceMark
		case "nfqws":
			mark = nfqwsProbeMark
		case "exclude":
			match = fmt.Sprintf(" -m mark --mark 0x%x/0xffff", vpnServiceMark)
		}
		fmt.Fprintf(&out, "-A KPR_SERVICES -m mac --mac-source %s%s -j MARK --set-xmark 0x%x/0xffffffff\n", mac, match, mark)
	}
	return out.String()
}

func savedServiceReports(c M) []serviceReport {
	routes := loadServiceRoutes()
	reports := []serviceReport{}
	for _, service := range monitoringServices(c) {
		reports = append(reports, serviceReport{Service: service, Route: routes[service.ID]})
	}
	return reports
}

func setDeviceRoute(c M, ip, mac, policy string) error {
	if !validClientMAC(mac) {
		return fmt.Errorf("Неверный MAC")
	}
	if reason := deviceRouteBlock(c); reason != "" {
		return fmt.Errorf("%s", reason)
	}
	if !actionMu.TryLock() {
		return fmt.Errorf("Выполняется другая операция VPN")
	}
	defer actionMu.Unlock()
	cancelResourceChecks()
	vpnTrafficMu.Lock()
	defer vpnTrafficMu.Unlock()
	next := clone(c).(M)
	rules := section(section(next, "monitoring"), "device_routes")
	if policy == "default" {
		if rules[mac] == nil {
			return fmt.Errorf("Для устройства нет правила")
		}
		delete(rules, mac)
	} else {
		d, err := localClient(ip, mac)
		if err != nil {
			return err
		}
		if d["interface"] != str(c, "monitoring", "lan_interface") {
			return fmt.Errorf("Устройство вне управляемого LAN")
		}
		rules[mac] = policy
	}
	if err := validateDevicePolicies(next); err != nil {
		return err
	}
	if err := saveConfig(next); err != nil {
		return err
	}
	applied := applyServiceRoutes(next, savedServiceReports(next))
	if applied["success"] == true {
		return nil
	}
	if err := saveConfig(c); err != nil {
		return fmt.Errorf("Сбой применения и восстановления настроек: %w", err)
	}
	if applied["rollback_success"] == false {
		return fmt.Errorf("Не удалось восстановить правила. Проверьте маршруты на роутере")
	}
	return fmt.Errorf("Правило не применено. %s", stringValue(applied, "message", "Проверьте доступность путей"))
}
