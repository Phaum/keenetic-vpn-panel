package main

import "strings"

// Classify only the dashboard request. Health probes should not run license checks.
func panelVPNStatus(c M) M {
	s := vpnStatus(c)
	s["cli_state"] = classifyCLI(s, func() M { return runCLI(c, "license") })
	return s
}

func classifyCLI(s M, license func() M) string {
	switch {
	case s["missing"] == true:
		return "missing"
	case s["available"] != true:
		return "unavailable"
	case s["timed_out"] == true:
		return "timeout"
	case loginRequired(stringValue(s, "stdout", "") + " " + stringValue(s, "stderr", "")):
		return "login"
	case s["connected"] == true && s["command_success"] == true:
		return "connected"
	}
	if s["returncode"] == nil {
		return "unavailable"
	}
	account := license()
	if loginRequired(stringValue(account, "stdout", "") + " " + stringValue(account, "stderr", "")) {
		return "login"
	}
	raw := strings.ToLower(stringValue(s, "clean_raw", ""))
	if strings.Contains(raw, "not connected") || strings.Contains(raw, "disconnected") || strings.Contains(raw, "service is not running") || strings.Contains(raw, "vpn is off") {
		return "offline"
	}
	return "error"
}

// Explicit opt-in only. Do not kill processes or start a second service
// when the existing service cannot confirm its shutdown.
func restartUnresponsive(run func(...string) M, status func() M) M {
	if run("disconnect")["success"] != true {
		return result(false, "CLI не подтвердил остановку. Проверьте службу на роутере.")
	}
	if run("connect")["success"] != true {
		return result(false, "CLI остановлен, но автоматическое подключение не удалось.")
	}
	s := status()
	if s["command_success"] != true || s["connected"] != true {
		return result(false, "CLI не подтвердил подключение после перезапуска.")
	}
	return result(true, "Подключение VPN восстановлено.")
}
