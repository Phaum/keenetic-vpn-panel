package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	panelInstance = now()
	cliRestartMu  sync.Mutex
	baseDir, _    = filepath.Abs(".")
	projectDir, _ = filepath.Abs("..")
	configPath    = filepath.Join(baseDir, "config.json")
	stateMu       sync.RWMutex
	actionMu      sync.Mutex
	cliMu         sync.Mutex
	state         = M{"automation_runtime": M{"thread_alive": true, "loop_running": false}}
	wake          = make(chan struct{}, 1)
	ansiRE        = regexp.MustCompile(`\x1b\[[0-9;]*m`)
)

func now() string                  { return time.Now().UTC().Format(time.RFC3339Nano) }
func setState(k string, v any)     { stateMu.Lock(); state[k] = v; stateMu.Unlock() }
func snapshot() M                  { stateMu.RLock(); defer stateMu.RUnlock(); return clone(state).(M) }
func result(ok bool, msg string) M { return M{"success": ok, "message": msg, "executed_at": now()} }
func commandEnv() []string {
	env := append(os.Environ(), "PATH=/opt/bin:/opt/sbin:/usr/sbin:/usr/bin:/sbin:/bin")
	if os.Geteuid() == 0 {
		env = append(env, "SSL_CERT_FILE=/opt/etc/ssl/certs/ca-certificates.crt", "HOME=/opt/home/admin")
	}
	return env
}

func runCommand(c M, argv []string, timeout int) M {
	return runCommandContext(context.Background(), c, argv, timeout)
}
func runCommandContext(parent context.Context, c M, argv []string, timeout int) M {
	r := result(false, "Команда завершилась с ошибкой.")
	r["command"] = argv
	r["stdout"] = ""
	r["stderr"] = ""
	r["returncode"] = nil
	if len(argv) == 0 {
		r["message"] = "Команда не настроена."
		r["available"] = false
		return r
	}
	if _, e := exec.LookPath(argv[0]); e != nil {
		r["missing"] = errors.Is(e, os.ErrNotExist) || errors.Is(e, exec.ErrNotFound)
		r["message"] = fmt.Sprintf("Команда '%s' не найдена в PATH.", argv[0])
		r["available"] = false
		return r
	}
	ctx, cancel := context.WithTimeout(parent, time.Duration(timeout)*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.WaitDelay = time.Second
	cmd.Dir = baseDir
	cmd.Env = commandEnv()
	var out, er bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &er
	e := cmd.Run()
	r["stdout"] = out.String()
	r["stderr"] = er.String()
	r["available"] = true
	if ctx.Err() == context.DeadlineExceeded {
		r["timed_out"] = true
		r["message"] = "Команда превысила таймаут."
		return r
	}
	if e == nil {
		r["success"] = true
		r["message"] = "Команда выполнена."
		r["returncode"] = 0
	} else if x, ok := e.(*exec.ExitError); ok {
		r["returncode"] = x.ExitCode()
	}
	return r
}
func runCLI(c M, args ...string) M {
	return runCLIContext(context.Background(), c, args...)
}
func runCLIContext(ctx context.Context, c M, args ...string) M {
	parts := strings.Fields(str(c, "adguardvpn", "cli_command"))
	cliMu.Lock()
	defer cliMu.Unlock()
	start := time.Now()
	r := runCommandContext(ctx, c, append(parts, args...), integer(c, "adguardvpn", "command_timeout"))
	debugCLI(c, args, r, time.Since(start).Milliseconds())
	return r
}

func stripANSI(s string) string { return ansiRE.ReplaceAllString(strings.ReplaceAll(s, "\r", ""), "") }
func vpnStatus(c M) M {
	return vpnStatusContext(context.Background(), c)
}
func vpnStatusContext(ctx context.Context, c M) M {
	r := runCLIContext(ctx, c, "status")
	raw := fmt.Sprint(r["stdout"])
	clean := stripANSI(raw)
	p := M{}
	for _, line := range strings.Split(clean, "\n") {
		x := strings.SplitN(line, ":", 2)
		if len(x) == 2 {
			p[strings.ToLower(strings.TrimSpace(x[0]))] = strings.TrimSpace(x[1])
		}
	}
	location := fmt.Sprint(p["location"])
	if location == "<nil>" {
		location = ""
	}
	mode, listener := "", ""
	re := regexp.MustCompile(`(?i)^Connected to\s+(.+?)\s+in\s+(.+?)\s+mode(?:,\s+listening on\s+(.+))?$`)
	lines := strings.Split(clean, "\n")
	if len(lines) > 0 {
		if m := re.FindStringSubmatch(strings.TrimSpace(lines[0])); m != nil {
			location, mode, listener = m[1], m[2], m[3]
		}
	}
	low := strings.ToLower(clean)
	connected := (location != "" || strings.Contains(low, "connected")) && !strings.Contains(low, "not connected") && !strings.Contains(low, "disconnected")
	r["command_success"] = r["success"]
	r["success"] = r["success"].(bool) || strings.TrimSpace(clean) != ""
	r["connected"] = connected
	r["location"] = nil
	if location != "" {
		r["location"] = location
	}
	if mode == "" {
		mode = stringValue(p, "mode", "")
	}
	r["mode"] = nil
	if mode != "" {
		r["mode"] = mode
	}
	r["listener"] = nil
	if listener != "" {
		r["listener"] = listener
	}
	r["account"] = p["account"]
	r["device"] = p["device"]
	r["raw"] = raw
	r["clean_raw"] = clean
	r["parsed"] = p
	setState("last_vpn_status", r)
	return r
}
func vpnLocations(c M) M {
	return vpnLocationsContext(context.Background(), c)
}
func vpnLocationsContext(ctx context.Context, c M) M {
	r := runCLIContext(ctx, c, "list-locations")
	clean := stripANSI(fmt.Sprint(r["stdout"]))
	items := []any{}
	header := false
	for _, line := range strings.Split(clean, "\n") {
		s := strings.TrimSpace(line)
		if regexp.MustCompile(`(?i)^ISO\s+COUNTRY`).MatchString(s) {
			header = true
			continue
		}
		if strings.HasPrefix(strings.ToLower(s), "you can connect") {
			break
		}
		if !header || s == "" {
			continue
		}
		cols := regexp.MustCompile(`\s{2,}`).Split(s, -1)
		if len(cols) >= 4 {
			items = append(items, M{"code": cols[0], "country": cols[1], "city": cols[2], "score": cols[3], "raw": s})
		}
	}
	limit := integer(c, "adguardvpn", "locations_limit")
	if len(items) > limit {
		items = items[:limit]
	}
	r["items"] = items
	r["raw"] = fmt.Sprint(r["stdout"])
	r["clean_raw"] = clean
	r["command_success"] = r["success"]
	if len(items) > 0 {
		r["success"] = true
		r["message"] = fmt.Sprintf("Найдено локаций: %d", len(items))
	}
	setState("last_vpn_locations", r)
	return r
}

func connectVPN(c M, location string) M {
	args := []string{"connect"}
	if location != "" {
		args = append(args, "-l", location)
	}
	r := runCLI(c, args...)
	s := vpnStatus(c)
	r["location"] = location
	r["status"] = s
	r["transparent_proxy"] = reconcileProxy(c, s, "connect")
	setState("last_cli_action", r)
	return r
}
func disconnectVPN(c M) M {
	r := runCLI(c, "disconnect")
	s := vpnStatus(c)
	r["status"] = s
	r["transparent_proxy"] = reconcileProxy(c, s, "disconnect")
	setState("last_cli_action", r)
	return r
}
func rotate(c M, trigger string) M {
	actionMu.Lock()
	defer actionMu.Unlock()
	return vpnHealthCycle(c, true, trigger)
}

func tail(path string, n int) string {
	f, e := os.Open(path)
	if e != nil {
		return ""
	}
	defer f.Close()
	const maxTail = 256 << 10
	offset := int64(0)
	if st, e := f.Stat(); e == nil && st.Size() > maxTail {
		offset = st.Size() - maxTail
	}
	b, _ := io.ReadAll(io.NewSectionReader(f, offset, maxTail))
	if offset > 0 {
		if i := bytes.IndexByte(b, '\n'); i >= 0 {
			b = b[i+1:]
		}
	}
	x := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(x) > n {
		x = x[len(x)-n:]
	}
	for i, j := 0, len(x)-1; i < j; i, j = i+1, j-1 {
		x[i], x[j] = x[j], x[i]
	}
	return strings.Join(x, "\n")
}
func collectState(c M) M {
	s := snapshot()
	generated := localPath(str(c, "panel", "generated_script"))
	r := M{"config_path": configPath, "panel_url": fmt.Sprintf("http://%s:%d", str(c, "panel", "host"), integer(c, "panel", "port")), "generated_script": fileInfo(generated), "source_script": fileInfo(localPath(str(c, "panel", "source_script"))), "log_file": fileInfo(str(c, "paths", "log_file")), "debug_log_file": fileInfo(str(c, "logging", "debug_log_file")), "logging": section(c, "logging"), "automation": automationStatus(c), "transparent_proxy": proxyStatus(c, nil)}
	if links, ok := section(c, "resources")["links"].([]any); ok {
		r["resource_count"] = len(links)
	}
	for k, v := range s {
		if k != "automation_runtime" {
			r[k] = v
		}
	}
	return r
}
func fileInfo(path string) M {
	i, e := os.Stat(path)
	return M{"path": path, "exists": e == nil, "size": func() int64 {
		if e == nil {
			return i.Size()
		}
		return 0
	}()}
}

func jsonOut(w http.ResponseWriter, status int, v any) {
	b, _ := json.Marshal(v)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}
func readBody(r *http.Request) (M, error) {
	if r.Body == nil {
		return M{}, nil
	}
	defer r.Body.Close()
	var m M
	e := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&m)
	if e == io.EOF {
		return M{}, nil
	}
	return m, e
}

var configActionMu sync.Mutex

func handler(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		switch r.URL.Path {
		case "/api/network/device/route", "/api/network/settings", "/api/backups/restore", "/api/config", "/api/setup/complete", "/api/automation/update", "/api/resources/settings", "/api/logs/debug":
			configActionMu.Lock()
			defer configActionMu.Unlock()
		}
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	defer func() {
		if x := recover(); x != nil {
			jsonOut(w, 500, M{"error": fmt.Sprint(x)})
		}
	}()
	c, e := loadConfig()
	if e != nil {
		jsonOut(w, 500, M{"error": e.Error()})
		return
	}
	if r.Method == http.MethodGet {
		if strings.HasPrefix(r.URL.Path, "/api/network") {
			operations(w, r, c, nil)
			return
		}
		switch r.URL.Path {
		case "/api/config":
			jsonOut(w, 200, c)
			return
		case "/api/setup/status":
			jsonOut(w, 200, setupStatus(c))
			return
		case "/api/restart/status":
			w.Header().Set("Cache-Control", "no-store")
			stateMu.RLock()
			job := state["cli_restart"]
			stateMu.RUnlock()
			jsonOut(w, 200, M{"instance": panelInstance, "cli": job})
			return
		case "/api/updates/status":
			w.Header().Set("Cache-Control", "no-store")
			jsonOut(w, 200, updateStatus())
			return
		case "/api/updates/check":
			w.Header().Set("Cache-Control", "no-store")
			jsonOut(w, 200, checkUpdates(c))
			return
		case "/api/adguardvpn/login/status":
			jsonOut(w, 200, currentLoginStatus())
			return
		case "/api/adguardvpn/install/status":
			jsonOut(w, 200, cliInstallationStatus(c))
			return
		case "/api/state":
			jsonOut(w, 200, collectState(c))
			return
		case "/api/adguardvpn/status":
			jsonOut(w, 200, panelVPNStatus(c))
			return
		case "/api/adguardvpn/locations":
			jsonOut(w, 200, vpnLocations(c))
			return
		case "/api/actions/check":
			stateMu.RLock()
			job := state["manual_probe"]
			stateMu.RUnlock()
			jsonOut(w, 200, job)
			return
		case "/api/automation/availability":
			w.Header().Set("Cache-Control", "no-store")
			stateMu.RLock()
			status := state["availability"]
			stateMu.RUnlock()
			jsonOut(w, 200, status)
			return
		case "/api/automation/status":
			jsonOut(w, 200, automationStatus(c))
			return
		case "/api/resources/nf-history":
			jsonOut(w, 200, nfDetailHistory(r.URL.Query().Get("domain")))
			return
		case "/api/resources/nf-audit":
			jsonOut(w, 200, nfSnapshot())
			return
		case "/api/resources/status":
			s := snapshot()
			jsonOut(w, 200, M{"job": s["service_job"], "running": s["resource_checks_running"], "last_result": s["last_resource_checks"]})
			return
		case "/api/resources/discovery":
			jsonOut(w, 200, discoverResources(c))
			return
		case "/api/autostart/status":
			jsonOut(w, 200, autostartStatus(c))
			return
		case "/api/transparent-proxy/status":
			jsonOut(w, 200, proxyStatus(c, vpnStatus(c)))
			return
		case "/api/transparent-proxy/diagnostics":
			jsonOut(w, 200, tunDiagnostics(c))
			return
		case "/api/nfqueue/status":
			jsonOut(w, 200, nfqueueStatus(c))
			return
		case "/api/script":
			b, _ := os.ReadFile(localPath(str(c, "panel", "generated_script")))
			jsonOut(w, 200, M{"content": string(b)})
			return
		case "/api/logs":
			kind := r.URL.Query().Get("kind")
			if kind == "debug" {
				p := str(c, "logging", "debug_log_file")
				jsonOut(w, 200, M{"content": tail(p, 200), "path": p, "exists": fileExists(p), "kind": "debug", "debug_enabled": boolean(c, "logging", "debug_enabled")})
			} else {
				p := str(c, "paths", "log_file")
				dp := str(c, "logging", "debug_log_file")
				rp := vpnRecoveryLogPath()
				stateMu.RLock()
				debugErr := state["debug_log_error"]
				stateMu.RUnlock()
				jsonOut(w, 200, M{"debug_error": debugErr, "trial": c["trial"] == true,
					"content": tail(p, 200), "path": p, "exists": fileExists(p), "kind": "main",
					"debug":    M{"content": tail(dp, 200), "path": dp, "exists": fileExists(dp), "enabled": boolean(c, "logging", "debug_enabled")},
					"recovery": M{"content": tail(rp, 200), "path": rp, "exists": fileExists(rp)},
				})
			}
			return
		}
	}
	if r.Method == http.MethodPost {
		b, e := readBody(r)
		if e != nil {
			jsonOut(w, 400, M{"error": e.Error()})
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/network") {
			operations(w, r, c, b)
			return
		}
		switch r.URL.Path {
		case "/api/backups/restore":
			b, e = readBackup(fmt.Sprint(b["name"]))
			if e != nil {
				jsonOut(w, 400, M{"error": e.Error()})
				return
			}
			fallthrough
		case "/api/config":
			applyPanelConfig(w, c, b, r.URL.Path == "/api/backups/restore")
			return
		case "/api/setup/complete":
			result, err := completeSetup(c, b)
			if err != nil {
				jsonOut(w, 400, M{"error": err.Error()})
				return
			}
			jsonOut(w, 200, result)
			return
		case "/api/adguardvpn/login/start":
			jsonOut(w, 200, startLogin(c))
			return
		case "/api/adguardvpn/install":
			result := installCLI(c)
			status := 200
			if result["success"] != true {
				status = 500
			}
			jsonOut(w, status, result)
			return
		case "/api/actions/generate-script":
			jsonOut(w, 200, generateArtifacts(c))
			return
		case "/api/actions/check":
			startManualProbe(w, c, b)
			return
		case "/api/resources/check":
			if _, present := b["ids"]; present || b["configured"] == true || b["nf_audit"] == true {
				startServiceCheck(w, c, b)
				return
			}
			go runResourceChecks(c)
			jsonOut(w, 202, result(true, "Проверка сервисов запущена."))
			return
		case "/api/logs/debug":
			debugToggle(w, c, b)
			return
		case "/api/resources/settings":
			applyServiceSettings(w, c, b)
			return
		case "/api/resources/prepare":
			jsonOut(w, 200, prepareMonitoring(c))
			return
		case "/api/actions/rotate":
			if !actionMu.TryLock() {
				jsonOut(w, 409, M{"error": "Другая операция с VPN уже выполняется."})
				return
			}
			setState("vpn_recovery_running", true)
			go func() {
				defer actionMu.Unlock()
				defer setState("vpn_recovery_running", false)
				vpnHealthCycle(c, true, "manual")
			}()
			jsonOut(w, 202, result(true, "Проверка и восстановление VPN запущены. Результат появится в статусе ротации."))
			return
		case "/api/actions/clear-logs":
			jsonOut(w, 200, clearLogs(c))
			return
		case "/api/automation/update":
			updated := updateAutomation(c, b)
			status := 200
			if updated["success"] != true {
				status = 400
			}
			jsonOut(w, status, updated)
			return
		case "/api/adguardvpn/restart":
			if b["async"] == true {
				if !cliRestartMu.TryLock() {
					jsonOut(w, 409, M{"error": "Перезагрузка CLI уже выполняется."})
					return
				}
				id := now()
				setState("cli_restart", M{"id": id, "running": true})
				go func() {
					defer cliRestartMu.Unlock()
					out := restartCLIWithOptions(c, b["recover_unresponsive"] == true)
					setState("cli_restart", M{"id": id, "running": false, "success": out["success"], "message": out["message"]})
				}()
				jsonOut(w, 202, M{"id": id, "instance": panelInstance})
				return
			}
			jsonOut(w, 200, restartCLI(c))
			return
		case "/api/adguardvpn/connect":
			jsonOut(w, 200, manualVPNAction(c, strings.TrimSpace(fmt.Sprint(b["location"])), false))
			return
		case "/api/adguardvpn/disconnect":
			jsonOut(w, 200, manualVPNAction(c, "", true))
			return
		case "/api/transparent-proxy/sync", "/api/transparent-proxy/stop":
			if !actionMu.TryLock() {
				jsonOut(w, 409, M{"error": "Выполняется восстановление или изменение VPN."})
				return
			}
			defer actionMu.Unlock()
			cancelResourceChecks()
			vpnTrafficMu.Lock()
			defer vpnTrafficMu.Unlock()
			s := loadVPNRecoveryState()
			var action M
			if r.URL.Path == "/api/transparent-proxy/stop" {
				action = stopProxy(c, "api")
				if action["success"] == true {
					s.StoppedMode = str(c, "transparent_proxy", "mode")
				}
			} else {
				action = syncProxy(c, vpnStatus(c), "api")
				if action["success"] == true {
					s.StoppedMode = ""
				}
			}
			s.Failures = 0
			if err := saveVPNRecoveryState(s); err != nil {
				action["persistence_error"] = err.Error()
			}
			jsonOut(w, 200, action)
			return
		case "/api/autostart/apply":
			jsonOut(w, 200, applyAutostart(c, b["start_now"] == true))
			return
		case "/api/autostart/remove":
			jsonOut(w, 200, removeAutostart(c, b["stop_now"] != false))
			return
		case "/api/actions/update-project", "/api/actions/update-cli":
			if r.Header.Get("X-Panel-Update") != "confirm" {
				jsonOut(w, 403, M{"error": "Подтвердите установку в окне обновлений."})
				return
			}
			component := "panel"
			if r.URL.Path == "/api/actions/update-cli" {
				component = "cli"
			}
			startUpdate(w, c, component, fmt.Sprint(b["version"]))
			return
		case "/api/actions/restart-panel":
			out := scheduleRestart(c)
			out["instance"] = panelInstance
			jsonOut(w, 200, out)
			return
		}
	}
	if r.Method == http.MethodGet {
		path := r.URL.Path
		if path == "/" {
			path = "/index.html"
		}
		if path == "/styles.css" {
			w.Header().Set("Cache-Control", "no-store")
			http.ServeFile(w, r, filepath.Join(baseDir, "web", "styles.css"))
			return
		}
		if path == "/app.js" {
			w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			var bundle bytes.Buffer
			for _, asset := range []string{
				filepath.Join(projectDir, "web", "app.js"),
				filepath.Join(baseDir, "web", "ui.js"),
				filepath.Join(projectDir, "web", "monitor.js"),
				filepath.Join(projectDir, "web", "network.js"),
			} {
				content, err := os.ReadFile(asset)
				if err != nil {
					http.Error(w, err.Error(), http.StatusInternalServerError)
					return
				}
				bundle.Write(content)
				bundle.WriteByte('\n')
			}
			_, _ = bundle.WriteTo(w)
			return
		}
		root := filepath.Join(projectDir, "web")
		if path == "/assets/logo.ico" {
			root = projectDir
		}
		clean := filepath.Clean(strings.TrimPrefix(path, "/"))
		if strings.Contains(clean, "..") {
			http.NotFound(w, r)
			return
		}
		http.ServeFile(w, r, filepath.Join(root, clean))
		return
	}
	http.NotFound(w, r)
}

func notify() {
	refreshAvailability()
	select {
	case diagWake <- struct{}{}:
	default:
	}
	cancelResourceChecks()
	cancelVPNHealth()
	select {
	case vpnHealthWake <- struct{}{}:
	default:
	}
	select {
	case wake <- struct{}{}:
	default:
	}
}
func automationStatus(c M) M {
	s := snapshot()
	rt := section(s, "automation_runtime")
	return M{"enabled": boolean(c, "automation", "enabled"), "check_interval": integer(c, "automation", "check_interval"), "thread_alive": true, "loop_running": rt["loop_running"], "last_started_at": rt["last_started_at"], "last_completed_at": rt["last_completed_at"], "next_check_at": rt["next_check_at"], "last_error": rt["last_error"], "last_result": rt["last_result"], "last_action": s["last_automation_action"]}
}
func automation() {
	for {
		c, e := loadConfig()
		if e != nil {
			time.Sleep(time.Minute)
			continue
		}
		d := time.Duration(integer(c, "automation", "check_interval")) * time.Second
		if !boolean(c, "automation", "enabled") {
			d = time.Hour
		} else {
			stateMu.Lock()
			rt := section(state, "automation_runtime")
			rt["loop_running"] = true
			rt["last_started_at"] = now()
			stateMu.Unlock()
			r := runResourceChecks(c)
			setState("last_automation_action", r)
			sampleAutomation("services", serviceIssue(r), false)
			stateMu.Lock()
			rt = section(state, "automation_runtime")
			rt["loop_running"] = false
			rt["last_completed_at"] = now()
			rt["last_result"] = r
			rt["next_check_at"] = time.Now().Add(d).UTC().Format(time.RFC3339Nano)
			stateMu.Unlock()
		}
		waitForServiceCycle(c, time.Now().Add(d))
	}
}
func updateAutomation(current, b M) M {
	c := clone(current).(M)
	a := section(c, "automation")
	copySettings(a, b, "enabled")
	for name, keys := range map[string][]string{"monitoring": {"auto_add", "auto_add_threshold"}, "diagnostics": {"enabled", "interval"}, "vpn_health": {"scheduled", "check_interval"}} {
		if raw, present := b[name]; present {
			values, ok := raw.(M)
			if !ok {
				return M{"success": false, "error": "Некорректное расписание " + name}
			}
			copySettings(section(c, name), values, keys...)
		}
	}
	if v := b["check_interval"]; v != nil {
		n, _ := strconv.Atoi(fmt.Sprint(v))
		if f, ok := v.(float64); ok && f == float64(int(f)) {
			n = int(f)
		}
		if n <= 0 || n > 86400 {
			return M{"success": false, "error": "Интервал должен быть целым числом от 1 до 86400 секунд."}
		}
		a["check_interval"] = n
	}
	validated, err := validateConfig(c)
	if err != nil {
		return M{"success": false, "error": err.Error()}
	}
	if err := saveConfig(validated); err != nil {
		return M{"success": false, "error": err.Error()}
	}
	refreshAvailability()
	// Only restart timers whose schedule changed.
	for _, timer := range []struct {
		name, flag, interval string
		wakeup               chan struct{}
	}{
		{"automation", "enabled", "check_interval", wake},
		{"diagnostics", "enabled", "interval", diagWake},
		{"vpn_health", "scheduled", "check_interval", vpnHealthWake},
	} {
		if boolean(current, timer.name, timer.flag) == boolean(validated, timer.name, timer.flag) &&
			integer(current, timer.name, timer.interval) == integer(validated, timer.name, timer.interval) {
			continue
		}
		switch timer.name {
		case "automation":
			cancelResourceChecks()
		case "vpn_health":
			cancelVPNHealth()
		}
		select {
		case timer.wakeup <- struct{}{}:
		default:
		}
	}
	return M{"success": true, "message": "Расписания проверок сохранены.", "config": a, "status": automationStatus(c), "automation": automationStatus(c), "updated_at": now()}
}
func clearLogs(c M) M {
	debugMu.Lock()
	defer debugMu.Unlock()
	cleared := []string{}
	for _, p := range []string{str(c, "paths", "log_file"), str(c, "logging", "debug_log_file")} {
		_ = os.MkdirAll(filepath.Dir(p), 0755)
		if os.WriteFile(p, nil, 0644) == nil {
			cleared = append(cleared, p)
		}
		matches, _ := filepath.Glob(p + ".*")
		for _, x := range matches {
			_ = os.Remove(x)
		}
	}
	setState("last_check", nil)
	return M{"success": true, "message": "Логи очищены.", "executed_at": now(), "cleared": cleared}
}
func scheduleRestart(c M) M {
	delay := 2
	initPath := str(c, "autostart", "init_script_path")
	method := "self-reexec"
	var cmd *exec.Cmd
	if info, err := os.Stat(initPath); err == nil && !info.IsDir() && info.Mode().Perm()&0111 != 0 {
		method = "entware-init"
		cmd = exec.Command("sh", "-c", `sleep "$1"; exec "$2" restart`, "restart-helper", strconv.Itoa(delay), initPath)
	} else {
		executable, err := os.Executable()
		if err != nil {
			return M{"success": false, "message": "Не удалось определить исполняемый файл панели: " + err.Error(), "executed_at": now()}
		}
		// A detached helper waits until the HTTP response has been sent, stops the
		// current process, waits for the listening socket to close and execs a new
		// copy in the same working directory. This also makes local development
		// restartable when no Entware init script exists.
		cmd = exec.Command("sh", "-c", `sleep "$1"; kill -TERM "$2" 2>/dev/null || true; COUNT=0; while kill -0 "$2" 2>/dev/null && [ "$COUNT" -lt 50 ]; do sleep 0.1; COUNT=$((COUNT+1)); done; cd "$3" || exit 1; exec "$4"`, "restart-helper", strconv.Itoa(delay), strconv.Itoa(os.Getpid()), baseDir, executable)
	}
	cmd.Dir = baseDir
	cmd.Env = commandEnv()
	cmd.SysProcAttr = detachedAttributes()
	if err := cmd.Start(); err != nil {
		return M{"success": false, "message": "Не удалось запустить helper перезапуска: " + err.Error(), "executed_at": now(), "restart_method": method}
	}
	_ = cmd.Process.Release()
	return M{"success": true, "message": "Перезапуск панели запланирован через 2 сек.", "executed_at": now(), "restart_scheduled": true, "restart_method": method, "restart_delay_seconds": delay}
}

func main() {
	if exe, e := os.Executable(); e == nil {
		candidate := filepath.Dir(exe)
		if _, e = os.Stat(filepath.Join(candidate, "go.mod")); e == nil {
			baseDir = candidate
			projectDir = filepath.Dir(candidate)
			configPath = filepath.Join(baseDir, "config.json")
		}
	}
	if len(os.Args) == 3 && os.Args[1] == "migrate-config" {
		r, err := migrateConfig(os.Args[2])
		if err != nil {
			_ = json.NewEncoder(os.Stdout).Encode(M{"success": false, "error": err.Error()})
			os.Exit(1)
		}
		_ = json.NewEncoder(os.Stdout).Encode(r)
		return
	}
	c, e := loadConfig()
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	if len(os.Args) == 3 && os.Args[1] == "trial" {
		if e = serveTrial(c, os.Args[2]); e != nil {
			fmt.Fprintln(os.Stderr, e)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 {
		var r M
		switch os.Args[1] {
		case "rotate":
			r = rotate(c, "cli")
		case "sync-transparent-proxy":
			r = syncProxy(c, vpnStatus(c), "cli")
		case "stop-transparent-proxy":
			r = stopProxy(c, "cli")
		case "check-resources":
			r = runResourceChecks(c)
		case "check-vpn-health":
			check := inspectMode(context.Background(), c)
			isp := probeVPNHealth(context.Background(), c, false)
			r = M{"success": !check.blocked && check.target == "", "vpn": check.report, "isp": isp, "component": check.target, "message": check.message}
		case "prepare-resource-checks":
			r = prepareMonitoring(c)
		case "stop-resource-routing":
			r = stopServiceRouting(c)
			if r["success"] == true {
				r = removeMonitoringPaths(c)
			}
		case "migrate-config":
			fmt.Fprintln(os.Stderr, "usage: keenetic-vpn-panel migrate-config SOURCE_CONFIG")
			os.Exit(2)
		default:
			fmt.Fprintln(os.Stderr, "unknown command")
			os.Exit(2)
		}
		_ = json.NewEncoder(os.Stdout).Encode(r)
		if r["success"] != true {
			os.Exit(1)
		}
		return
	}
	generateArtifacts(c)
	if _, err := os.Stat(filepath.Join(baseDir, "generated", "monitoring-prepared")); err == nil {
		prepareMonitoring(c)
		if boolean(c, "monitoring", "manage_routes") {
			setState("monitoring_restore", applyServiceRoutes(c, savedServiceReports(c)))
		}
	}
	go automation()
	go vpnHealthAutomation()
	go deliverEvents()
	go networkAutomation()
	addr := fmt.Sprintf("%s:%d", str(c, "panel", "host"), integer(c, "panel", "port"))
	if e = servePanel(addr, handler); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
func servePanel(addr string, h http.HandlerFunc) error {
	go watchAvailability()
	fmt.Printf("VPN panel running on http://%s\n", addr)
	s := &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	if err := s.ListenAndServe(); err != http.ErrServerClosed {
		return err
	}
	return nil
}
