package main

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// A blocked inspection is inconclusive, never an instruction to rotate.
type recoveryCheck struct {
	target  string
	message string
	report  vpnHealthReport
	blocked bool
}

func (d vpnRecoveryDeps) inspect(ctx context.Context) recoveryCheck {
	if d.Inspect != nil {
		return d.Inspect(ctx)
	}
	return socksCheck(d.Probe(ctx, true))
}

func socksCheck(report vpnHealthReport) recoveryCheck {
	if report.Success {
		return recoveryCheck{report: report, message: "VPN доступен через SOCKS5."}
	}
	return recoveryCheck{target: "VPN", report: report, message: "Нет подтверждения связи через SOCKS5."}
}

func skipRecovery(message string) recoveryCheck {
	return recoveryCheck{blocked: true, message: message}
}

func resolveTunnel(c M, candidates []string) (string, error) {
	device := strings.TrimSpace(str(c, "transparent_proxy", "tun_interface"))
	if device == "" || device == "auto" {
		if len(candidates) != 1 {
			return "", fmt.Errorf("Для проверки TUN нужен один активный интерфейс. Найдено %d. Укажите интерфейс в параметрах маршрутизации.", len(candidates))
		}
		device = candidates[0]
	}
	if device == "" || device == "lo" || device == str(c, "monitoring", "isp_interface") || device == str(c, "monitoring", "lan_interface") {
		return "", fmt.Errorf("Интерфейс TUN совпадает с WAN, LAN или loopback. Проверьте настройки.")
	}
	return device, nil
}

func activeTunnel(c M) (string, error) {
	candidates, _ := tunDiagnostics(c)["candidate_interfaces"].([]string)
	name, err := resolveTunnel(c, candidates)
	if err != nil {
		return "", err
	}
	dev, err := net.InterfaceByName(name)
	if err != nil || dev.Flags&net.FlagUp == 0 || dev.Flags&net.FlagLoopback != 0 {
		return "", fmt.Errorf("Интерфейс TUN %s недоступен.", name)
	}
	return name, nil
}

func tunnelPolicy(c M, device, routes, rules string) (bool, error) {
	table := strconv.Itoa(integer(c, "transparent_proxy", "tun_route_table"))
	priority := strconv.Itoa(integer(c, "transparent_proxy", "tun_rule_priority")) + ":"
	mark := integer(c, "transparent_proxy", "tun_fwmark")
	route, rule := false, false
	for _, line := range strings.Split(routes, "\n") {
		f := strings.Fields(line)
		if len(f) < 3 || f[0] != "default" {
			continue
		}
		for i := 1; i+1 < len(f); i++ {
			if f[i] == "table" && f[i+1] == table {
				if f[1] != "dev" || f[2] != device {
					return false, fmt.Errorf("Таблица TUN занята другим маршрутом.")
				}
				route = true
			}
		}
	}
	for _, line := range strings.Split(rules, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] != priority {
			continue
		}
		var gotMark, gotTable string
		for i := 1; i+1 < len(f); i++ {
			switch f[i] {
			case "fwmark":
				gotMark = strings.TrimSuffix(f[i+1], "/0xffffffff")
			case "lookup", "table":
				gotTable = f[i+1]
			}
		}
		n, e := strconv.ParseUint(gotMark, 0, 32)
		if e != nil || int(n) != mark || gotTable != table {
			return false, fmt.Errorf("Приоритет правила TUN занят. Проверьте маршрутизацию.")
		}
		rule = true
	}
	return rule && route, nil
}

func checkTunnelPolicy(ctx context.Context, c M, device string) (bool, error) {
	ip := str(c, "transparent_proxy", "ip_path")
	routes := runCommandContext(ctx, c, []string{ip, "-4", "route", "show", "table", "all"}, 4)
	rules := runCommandContext(ctx, c, []string{ip, "-4", "rule", "show"}, 4)
	if routes["success"] != true || rules["success"] != true {
		return false, fmt.Errorf("Не удалось прочитать правила TUN.")
	}
	return tunnelPolicy(c, device, fmt.Sprint(routes["stdout"]), fmt.Sprint(rules["stdout"]))
}

func routingCheck(mode string, status M) recoveryCheck {
	if status["available"] != true {
		return skipRecovery("Нет необходимых компонентов для " + mode + ". Проверьте установку.")
	}
	extra, _ := status["mode_status"].(M)
	switch mode {
	case "nfqueue":
		if status["running"] != true {
			return recoveryCheck{target: "NFQUEUE", message: "Не работает nfqws панели или отсутствует правило NFQUEUE."}
		}
		return recoveryCheck{message: "Процесс nfqws панели и правило NFQUEUE активны."}
	case "transparent-redsocks":
		if status["running"] != true || extra["udp_rules_installed"] == false || extra["dns_rules_installed"] == false {
			return recoveryCheck{target: "redsocks", message: "SOCKS5 отвечает, требуется восстановить redsocks или правила перенаправления."}
		}
		return recoveryCheck{message: "SOCKS5, redsocks и правила перенаправления работают."}
	case "tun-policy":
		if status["rules_installed"] != true {
			return recoveryCheck{target: "TUN", message: "Отсутствуют правила TUN."}
		}
		return recoveryCheck{message: "Правила TUN активны."}
	}
	return skipRecovery("Неизвестный режим маршрутизации.")
}

func inspectMode(ctx context.Context, c M) recoveryCheck {
	mode := str(c, "transparent_proxy", "mode")
	switch mode {
	case "nfqueue":
		status := proxyStatus(c, nil)
		if section(status, "mode_status")["existing_service"] == true && !boolean(c, "nfqueue", "allow_existing_service") {
			return skipRecovery("Обнаружен сторонний nfqws. Управление его службой отключено.")
		}
		check := routingCheck(mode, status)
		if check.target == "" && !check.blocked {
			stateMu.RLock()
			last, _ := state["last_resource_checks"].(M)
			reports, _ := last["services"].([]serviceReport)
			stateMu.RUnlock()
			passed, total := 0, 0
			for _, report := range reports {
				for _, path := range report.Paths {
					if path.Path == "nfqws" && path.Available {
						total++
						if path.Success {
							passed++
						}
					}
				}
			}
			if total > 0 {
				check.message += fmt.Sprintf(" Последние проверки сервисов через nfqws: %d из %d.", passed, total)
			}
		}
		return check
	case "tun-policy":
		v := vpnStatusContext(ctx, c)
		if v["command_success"] != true {
			return skipRecovery("Не удалось подтвердить состояние VPN через CLI.")
		}
		if v["connected"] != true {
			return recoveryCheck{target: "VPN", message: "VPN отключён в режиме TUN."}
		}
		if strings.EqualFold(stringValue(v, "mode", ""), "SOCKS") || strings.EqualFold(stringValue(v, "mode", ""), "SOCKS5") {
			return skipRecovery("Выбран TUN, но CLI сообщает SOCKS. Проверьте режим VPN.")
		}
		device, err := activeTunnel(c)
		if err != nil {
			return skipRecovery(err.Error())
		}
		policy, err := checkTunnelPolicy(ctx, c, device)
		if err != nil {
			return skipRecovery(err.Error())
		}
		check := routingCheck(mode, proxyStatus(c, v))
		if check.blocked || check.target != "" {
			return check
		}
		if !policy {
			return recoveryCheck{target: "TUN", message: "Отсутствует маршрут или правило TUN."}
		}
		report := probeTunnel(ctx, c, device)
		if !report.Success {
			return recoveryCheck{target: "VPN", message: "Нет подтверждения связи через " + device + ".", report: report}
		}
		return recoveryCheck{message: "VPN доступен через " + device + ".", report: report}
	case "router-only", "transparent-redsocks":
		if mode == "transparent-redsocks" && str(c, "transparent_proxy", "proxy_type") == "http-connect" {
			return skipRecovery("HTTP CONNECT не поддерживает проверку SOCKS5. Смена локации отключена.")
		}
		check := socksCheck(probeVPNHealth(ctx, c, true))
		if mode == "transparent-redsocks" && check.report.Success {
			local := routingCheck(mode, proxyStatus(c, nil))
			local.report = check.report
			return local
		}
		return check
	}
	return skipRecovery("Неизвестный режим маршрутизации.")
}

// Reapply only the panel's own component. Never switch CLI mode or run
// the optional DNS restart command as part of automatic route repair.
func repairRouting(ctx context.Context, c M) M {
	if ctx.Err() != nil || c["trial"] == true {
		return result(false, "Восстановление отменено.")
	}
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < 8*time.Second {
		return result(false, "Недостаточно времени для восстановления правил.")
	}
	mode := str(c, "transparent_proxy", "mode")
	status := proxyStatus(c, nil)
	extra, _ := status["mode_status"].(M)
	if mode == "nfqueue" && extra["existing_service"] == true && !boolean(c, "nfqueue", "allow_existing_service") {
		return result(false, "Сторонний nfqws не изменён.")
	}
	rulesOnly := mode == "nfqueue" && extra["running"] == true || mode == "transparent-redsocks" && extra["redsocks_running"] == true
	g := generateProxyArtifacts(c)
	if g["success"] != true {
		return result(false, "Не удалось подготовить файлы маршрутизации.")
	}
	args := []string{"sh", fmt.Sprint(g["rules_script_path"])}
	if rulesOnly {
		args = append(args, "rules-only")
	}
	r := runCommandContext(ctx, c, args, 30)
	r["mode"] = str(c, "transparent_proxy", "mode")
	r["reason"] = "health"
	setState("last_transparent_proxy_action", r)
	return r
}

func probeTunnel(ctx context.Context, c M, device string) vpnHealthReport {
	if device == "" {
		return vpnHealthReport{}
	}
	return probePath(ctx, c, false, device, integer(c, "transparent_proxy", "tun_fwmark"))
}

// The caller confirms the fault and holds actionMu and the traffic writer lock.
func repairComponent(ctx context.Context, target string, d vpnRecoveryDeps, delay time.Duration) M {
	r := result(false, "Восстановление отменено.")
	r["component"] = target
	if ctx.Err() != nil {
		return r
	}
	action := d.Repair(ctx)
	r["repair"] = action
	if !d.Wait(ctx, delay) {
		return r
	}
	verify := d.inspect(ctx)
	r["success"] = action["success"] == true && !verify.blocked && verify.target == "" && ctx.Err() == nil
	r["message"] = verify.message
	if action["success"] != true {
		r["message"] = "Ошибка восстановления " + target + ". " + stringValue(action, "message", "") + " " + verify.message
	}
	return r
}
