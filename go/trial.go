package main

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
)

// trial runs in a separate application directory. No init script, route
// preparation, background recovery or production configuration changes.
func serveTrial(c M, address string) error {
	if filepath.Dir(filepath.Dir(baseDir)) != "/tmp" {
		return fmt.Errorf("trial requires /tmp/<trial>/go")
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsPrivate() || port == fmt.Sprint(section(c, "panel")["port"]) {
		return fmt.Errorf("trial requires a private IP and a distinct port")
	}
	if _, err = os.Stat(filepath.Join(baseDir, "generated", "monitoring-prepared")); !os.IsNotExist(err) {
		return fmt.Errorf("expected a fresh trial directory")
	}
	next := defaultConfig()
	for _, key := range []string{"vpn", "vpn_health", "monitoring", "adguardvpn", "resources", "logging", "paths"} {
		next[key] = c[key]
	}
	for _, key := range []string{"proxy_host", "proxy_port"} {
		section(next, "transparent_proxy")[key] = section(c, "transparent_proxy")[key]
	}
	section(next, "panel")["host"] = host
	section(next, "panel")["port"] = port
	section(next, "vpn_health")["enabled"] = false
	section(next, "vpn_health")["scheduled"] = false
	section(next, "monitoring")["manage_routes"] = false
	section(next, "monitoring")["nfqws_auto"] = false
	section(next, "monitoring")["auto_add"] = false
	section(next, "monitoring")["max_services"] = 4
	next["setup"] = M{"completed": true}
	next["trial"] = true
	section(next, "logging")["debug_log_file"] = filepath.Join(baseDir, "trial-debug.log")
	section(next, "logging")["debug_enabled"] = false
	validated, err := validateConfig(next)
	if err != nil {
		return err
	}
	if err = saveConfig(validated); err != nil {
		return err
	}
	return servePanel(address, trialHandler)
}

func trialHandler(w http.ResponseWriter, r *http.Request) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || !net.ParseIP(host).IsPrivate() {
		http.Error(w, "LAN only", 403)
		return
	}
	if r.Method != http.MethodGet {
		switch r.URL.Path {
		case "/api/actions/check", "/api/logs/debug", "/api/network/device/ping", "/api/network/check", "/api/network/dns", "/api/network/connection", "/api/network/backup", "/api/network/compare", "/api/resources/check":
		default:
			jsonOut(w, http.StatusForbidden, M{"error": "Тестовый режим. Изменения отключены."})
			return
		}
	}
	handler(w, r)
}
