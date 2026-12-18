package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

const directProbeMark = 0x4000d180
const nfqwsProbeMark = 0xd181
const vpnServiceMark = 0xd182

var interfaceRE = regexp.MustCompile(`^[a-zA-Z0-9_.:-]{1,15}$`)

func routingPrepared(c M) bool {
	if runtime.GOOS != "linux" {
		return false
	}
	r := runCommand(c, []string{"ip", "rule", "show"}, 3)
	text := fmt.Sprint(r["stdout"])
	return r["success"] == true && strings.Contains(text, "0xd180/0xffff") && strings.Contains(text, "0xd181/0xffff") && strings.Contains(text, "0xd182/0xffff") && strings.Contains(text, "fwmark 0x40000000 lookup 180")
}
func renderMonitorPrepare(c M) string {
	return fmt.Sprintf(`#!/opt/bin/sh
set -eu
export PATH=/opt/bin:/opt/sbin:/usr/sbin:/usr/bin:/sbin:/bin
ISP=%s
VPN=%s
OWNERSHIP=%s
ip link show "$ISP" >/dev/null
ip link show "$VPN" >/dev/null
check_rule() {
 current=$(ip rule show | grep "^$1:" || true)
 [ -z "$current" ] || [ -f "$OWNERSHIP" ] || { echo 'Routing priority is already in use' >&2; exit 1; }
 pattern="fwmark $2/$4 lookup $3"
 [ "$4" != 0xffffffff ] || pattern="fwmark $2 lookup $3"
 [ -z "$current" ] || echo "$current" | grep -F "$pattern" >/dev/null || { echo 'Routing priority conflict' >&2; exit 1; }
}
check_rule 1080 0xd180 180 0xffff
check_rule 1081 0xd181 180 0xffff
check_rule 1082 0xd182 181 0xffff
check_rule 1083 0x40000000 180 0xffffffff
check_table() {
 current=$(ip route show table "$1" | sed 's/  */ /g;s/ *$//')
 [ -z "$current" ] || [ -f "$OWNERSHIP" ] || { echo 'Routing table is already in use' >&2; exit 1; }
 [ -z "$current" ] || [ "$current" = "default dev $2 scope link" ] || { echo 'Routing table conflict' >&2; exit 1; }
}
check_table 180 "$ISP"
check_table 181 "$VPN"
ip route replace default dev "$ISP" table 180
ip route replace default dev "$VPN" table 181
ensure_rule() {
 ip rule show | grep "^$1:" >/dev/null || ip rule add priority "$1" fwmark "$2/$4" lookup "$3"
}
ensure_rule 1080 0xd180 180 0xffff
ensure_rule 1081 0xd181 180 0xffff
ensure_rule 1082 0xd182 181 0xffff
# nfqws-generated fake packets must follow the ISP path too, even for VPN-routed destinations.
ensure_rule 1083 0x40000000 180 0xffffffff
`, shellQuote(str(c, "monitoring", "isp_interface")), shellQuote(str(c, "monitoring", "vpn_interface")), shellQuote(filepath.Join(baseDir, "generated", "monitoring-prepared")))
}
func prepareMonitoring(c M) M {
	monitorRouteMu.Lock()
	defer monitorRouteMu.Unlock()
	if runtime.GOOS != "linux" {
		return result(false, "Подготовка маршрутов выполняется на Linux-роутере.")
	}
	path := filepath.Join(baseDir, "generated", "prepare-monitoring.sh")
	if e := writeExecutable(path, renderMonitorPrepare(c)); e != nil {
		return result(false, e.Error())
	}
	r := runCommand(c, []string{"sh", path}, 15)
	if r["success"] == true {
		if e := os.WriteFile(filepath.Join(baseDir, "generated", "monitoring-prepared"), []byte("1\n"), 0600); e != nil {
			return result(false, e.Error())
		}
	}
	return r
}
func resourceSet(id string) string { return "KPR_" + id }
func renderServiceFirewall(c M, reports []serviceReport) string {
	var m strings.Builder
	m.WriteString("*mangle\n:KPR_SERVICES - [0:0]\n-F KPR_SERVICES\n")
	for _, r := range sortedServices(reports) {
		if r.Service.Policy == "monitor" || r.Route.Path == "" || r.Service.Local {
			continue
		}
		mark := directProbeMark
		switch r.Route.Path {
		case "nfqws":
			mark = nfqwsProbeMark
		case "vpn":
			mark = vpnServiceMark
		}
		fmt.Fprintf(&m, "-A KPR_SERVICES -p tcp -m multiport --dports 80,443 -m set --match-set %s dst -j MARK --set-xmark 0x%x/0xffffffff\n", resourceSet(r.Service.ID), mark)
	}
	m.WriteString(deviceFirewall(c, false))
	for _, mark := range []int{directProbeMark, nfqwsProbeMark, vpnServiceMark} {
		fmt.Fprintf(&m, "-A KPR_SERVICES -m mark --mark 0x%x -j CONNMARK --save-mark\n", mark)
	}
	m.WriteString("COMMIT\n*filter\n:KPR_QUIC - [0:0]\n-F KPR_QUIC\n")
	m.WriteString(deviceFirewall(c, true))
	for _, r := range sortedServices(reports) {
		if r.Service.Policy != "monitor" && r.Route.Path != "" && !r.Service.Local {
			fmt.Fprintf(&m, "-A KPR_QUIC -m set --match-set %s dst -j REJECT --reject-with icmp-port-unreachable\n", resourceSet(r.Service.ID))
		}
	}
	m.WriteString("COMMIT\n")
	return m.String()
}
func managedDNSConfig(original string, reports []serviceReport) (string, error) {
	if !strings.Contains(original, "  ipset_file: \"\"") {
		return "", fmt.Errorf("AdGuard Home must use inline dns.ipset with empty ipset_file")
	}
	start := "    # keenetic-vpn-panel managed services begin\n"
	end := "    # keenetic-vpn-panel managed services end\n"
	if i := strings.Index(original, start); i >= 0 {
		j := strings.Index(original[i:], end)
		if j < 0 {
			return "", fmt.Errorf("Incomplete managed DNS block")
		}
		original = original[:i] + original[i+j+len(end):]
	}
	var b strings.Builder
	for _, r := range sortedServices(reports) {
		if r.Service.Policy != "monitor" && !r.Service.Local {
			fmt.Fprintf(&b, "    - %s/%s\n", strings.Join(r.Service.Domains, ","), resourceSet(r.Service.ID))
		}
	}
	if b.Len() == 0 {
		return original, nil
	}
	if strings.Contains(original, "  ipset: []\n") {
		original = strings.Replace(original, "  ipset: []\n", "  ipset:\n", 1)
	}
	if !strings.Contains(original, "  ipset:\n") {
		return "", fmt.Errorf("dns.ipset section not found")
	}
	return strings.Replace(original, "  ipset_file: \"\"", start+b.String()+end+"  ipset_file: \"\"", 1), nil
}
func syncMonitoringDNS(c M, reports []serviceReport) error {
	path := str(c, "monitoring", "adguard_config")
	b, e := os.ReadFile(path)
	if e != nil {
		return e
	}
	updated, e := managedDNSConfig(string(b), reports)
	if e != nil {
		return e
	}
	if updated == string(b) {
		return nil
	}
	init := str(c, "monitoring", "adguard_init")
	if r := runCommand(c, []string{init, "stop"}, 20); r["success"] != true {
		return fmt.Errorf("Cannot stop AdGuard Home")
	}
	// Reload after stop: AdGuard Home writes its final configuration on shutdown.
	b, e = os.ReadFile(path)
	if e == nil {
		updated, e = managedDNSConfig(string(b), reports)
	}
	if e == nil {
		e = os.WriteFile(path+".before-kpr", b, 0600)
	}
	if e == nil {
		e = os.WriteFile(path, []byte(updated), 0600)
	}
	if e == nil {
		if r := runCommand(c, []string{"AdGuardHome", "--check-config", "-c", path}, 10); r["success"] != true {
			e = fmt.Errorf("AdGuard Home rejected managed domains")
		}
	}
	if e != nil {
		_ = os.WriteFile(path, b, 0600)
	}
	if r := runCommand(c, []string{init, "start"}, 20); r["success"] != true {
		_ = os.WriteFile(path, b, 0600)
		runCommand(c, []string{init, "start"}, 20)
		return fmt.Errorf("AdGuard Home restart failed; original configuration restored; backup: %s.before-kpr", path)
	}
	return e
}
func applyServiceRoutes(c M, reports []serviceReport) M {
	monitorRouteMu.Lock()
	defer monitorRouteMu.Unlock()
	latest, e := loadConfig()
	if e != nil {
		return result(false, e.Error())
	}
	if fmt.Sprint(section(latest, "monitoring")) != fmt.Sprint(section(c, "monitoring")) || !boolean(latest, "monitoring", "manage_routes") {
		return result(false, "Настройки изменились во время проверки; результаты маршрутизации отброшены.")
	}
	if !routingPrepared(c) {
		return result(false, "Сначала подготовьте изолированные маршруты.")
	}
	ipv6 := runCommand(c, []string{"ip", "-6", "addr", "show", "dev", str(c, "monitoring", "lan_interface"), "scope", "global"}, 5)
	if strings.Contains(fmt.Sprint(ipv6["stdout"]), "inet6 ") {
		return result(false, "У LAN есть глобальный IPv6. Адаптер IPv4 не может обеспечить единый маршрут приложения; настройте IPv6 отдельно.")
	}
	for _, r := range reports {
		if r.Service.Policy == "monitor" || r.Service.Local {
			continue
		}
		if a := runCommand(c, []string{"ipset", "create", resourceSet(r.Service.ID), "hash:ip", "family", "inet", "timeout", "86400", "maxelem", "65536", "-exist"}, 5); a["success"] != true {
			return result(false, "Не удалось создать ipset сервиса")
		}
	}
	if e := syncMonitoringDNS(c, reports); e != nil {
		return result(false, e.Error())
	}
	// Seed addresses already cached by LAN clients from recent DNS answers.
	if e := populateServiceSets(c, reports); e != nil {
		return result(false, e.Error())
	}
	owners := map[string]serviceReport{}
	for _, report := range reports {
		if report.Service.Policy == "monitor" || report.Route.Path == "" || report.Service.Local {
			continue
		}
		saved := runCommand(c, []string{"ipset", "save", resourceSet(report.Service.ID)}, 5)
		if saved["success"] != true {
			return result(false, "Не удалось проверить пересечения адресов сервисов")
		}
		for _, line := range strings.Split(fmt.Sprint(saved["stdout"]), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 3 || fields[0] != "add" {
				continue
			}
			ip := fields[2]
			if other, exists := owners[ip]; exists && other.Route.Path != report.Route.Path {
				return result(false, fmt.Sprintf("Общий IP %s у сервисов %s и %s с разными маршрутами. Объедините их или назначьте одинаковый путь.", ip, other.Service.Name, report.Service.Name))
			}
			owners[ip] = report
		}
	}
	path := filepath.Join(baseDir, "generated", "service-rules.restore")
	previous := filepath.Join(baseDir, "generated", "service-rules.previous.restore")
	var backup strings.Builder
	for _, table := range []struct{ table, chain string }{{"mangle", "KPR_SERVICES"}, {"filter", "KPR_QUIC"}} {
		fmt.Fprintf(&backup, "*%s\n:%s - [0:0]\n-F %s\n", table.table, table.chain, table.chain)
		saved := runCommand(c, []string{"iptables", "-t", table.table, "-S", table.chain}, 5)
		for _, line := range strings.Split(fmt.Sprint(saved["stdout"]), "\n") {
			if strings.HasPrefix(line, "-A "+table.chain+" ") {
				backup.WriteString(line + "\n")
			}
		}
		backup.WriteString("COMMIT\n")
	}
	if e := os.WriteFile(previous, []byte(backup.String()), 0600); e != nil {
		return result(false, e.Error())
	}
	if e := os.WriteFile(path, []byte(renderServiceFirewall(c, reports)), 0600); e != nil {
		return result(false, e.Error())
	}
	cmd := "iptables-restore --noflush < " + shellQuote(path)
	r := runCommand(c, []string{"sh", "-c", cmd}, 15)
	rollback := func(failed M) M {
		restored := runCommand(c, []string{"sh", "-c", "iptables-restore --noflush < " + shellQuote(previous)}, 15)
		failed["rollback_success"] = restored["success"]
		return failed
	}
	if r["success"] != true {
		return rollback(r)
	}
	lan := str(c, "monitoring", "lan_interface")
	// Append after pre-existing rules, so the per-service policy has final precedence.
	for _, a := range [][]string{{"iptables", "-t", "mangle", "-C", "PREROUTING", "-i", lan, "-j", "KPR_SERVICES"}, {"iptables", "-C", "FORWARD", "-i", lan, "-p", "udp", "--dport", "443", "-j", "KPR_QUIC"}} {
		if check := runCommand(c, a, 5); check["success"] != true {
			for i, v := range a {
				if v == "-C" {
					a[i] = "-A"
					if a[1] != "-t" {
						a[i] = "-I"
					}
				}
			}
			if add := runCommand(c, a, 5); add["success"] != true {
				return rollback(add)
			}
		}
	}
	if err := syncNFList(c, reports); err != nil {
		return rollback(result(false, "NFQWS2: "+err.Error()))
	}
	return result(true, "Маршруты сервисов применены; метка сохраняется для всего соединения.")
}

func stopServiceRouting(c M) M {
	monitorRouteMu.Lock()
	defer monitorRouteMu.Unlock()
	if runtime.GOOS != "linux" {
		return result(true, "Управление маршрутами выключено.")
	}
	lan := str(c, "monitoring", "lan_interface")
	for _, rule := range [][]string{{"iptables", "-t", "mangle", "-D", "PREROUTING", "-i", lan, "-j", "KPR_SERVICES"}, {"iptables", "-D", "FORWARD", "-i", lan, "-p", "udp", "--dport", "443", "-j", "KPR_QUIC"}} {
		for n := 0; n < 10; n++ {
			r := runCommand(c, rule, 5)
			if r["success"] != true {
				break
			}
		}
	}
	for _, check := range [][]string{{"iptables", "-t", "mangle", "-S", "PREROUTING"}, {"iptables", "-S", "FORWARD"}} {
		r := runCommand(c, check, 5)
		if r["success"] != true || strings.Contains(fmt.Sprint(r["stdout"]), "-j KPR_SERVICES") || strings.Contains(fmt.Sprint(r["stdout"]), "-j KPR_QUIC") {
			return result(false, "Не удалось подтвердить отключение правил сервисов.")
		}
	}
	if _, e := os.Stat(str(c, "monitoring", "adguard_config")); e == nil {
		if e := syncMonitoringDNS(c, nil); e != nil {
			return result(false, e.Error())
		}
	}
	routes := loadServiceRoutes()
	for id, r := range routes {
		r.Path = ""
		r.ChangedAt = time.Time{}
		routes[id] = r
	}
	if e := writeServiceRoutes(routes); e != nil {
		return result(false, e.Error())
	}
	if e := syncNFList(c, nil); e != nil {
		return result(false, e.Error())
	}
	return result(true, "Правила сервисов отключены; изолированные пути оставлены для проверок.")
}

func removeMonitoringPaths(c M) M {
	monitorRouteMu.Lock()
	defer monitorRouteMu.Unlock()
	if _, e := os.Stat(filepath.Join(baseDir, "generated", "monitoring-prepared")); os.IsNotExist(e) {
		return result(true, "Подготовленных этой панелью путей нет.")
	}
	if runtime.GOOS != "linux" {
		return result(true, "На этой платформе нет изолированных Linux-путей.")
	}
	for _, r := range []struct{ priority, mark, table string }{{"1080", "0xd180/0xffff", "180"}, {"1081", "0xd181/0xffff", "180"}, {"1082", "0xd182/0xffff", "181"}, {"1083", "0x40000000/0xffffffff", "180"}} {
		runCommand(c, []string{"ip", "rule", "del", "priority", r.priority, "fwmark", r.mark, "lookup", r.table}, 5)
	}
	remaining := runCommand(c, []string{"ip", "rule", "show"}, 5)
	if remaining["success"] != true {
		return result(false, "Не удалось проверить удаление подготовленных маршрутов.")
	}
	for _, mark := range []string{"fwmark 0xd180/0xffff lookup 180", "fwmark 0xd181/0xffff lookup 180", "fwmark 0xd182/0xffff lookup 181", "fwmark 0x40000000 lookup 180"} {
		if strings.Contains(fmt.Sprint(remaining["stdout"]), mark) {
			return result(false, "Остались подготовленные правила маршрутизации; удаление прервано.")
		}
	}
	runCommand(c, []string{"ip", "route", "del", "default", "dev", str(c, "monitoring", "isp_interface"), "table", "180"}, 5)
	runCommand(c, []string{"ip", "route", "del", "default", "dev", str(c, "monitoring", "vpn_interface"), "table", "181"}, 5)
	_ = os.Remove(filepath.Join(baseDir, "generated", "monitoring-prepared"))
	return result(true, "Правила сервисов и подготовленные пути отключены.")
}
