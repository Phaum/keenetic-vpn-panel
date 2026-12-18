package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	panelRepoAPI     = "https://api.github.com/repos/Phaum/keenetic-vpn-panel/releases/latest"
	cliReleaseAPI    = "https://api.github.com/repos/AdguardTeam/AdGuardVPNCLI/releases/latest"
	pinnedCLIVersion = "1.7.12"
)

var panelVersion = "dev"

type githubRelease struct {
	TagName     string         `json:"tag_name"`
	PublishedAt string         `json:"published_at"`
	Assets      []releaseAsset `json:"assets"`
}

func githubJSON(url string, target any) error {
	client := &http.Client{Timeout: 12 * time.Second}
	req, e := http.NewRequest(http.MethodGet, url, nil)
	if e != nil {
		return e
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "keenetic-vpn-panel/"+panelVersion)
	resp, e := client.Do(req)
	if e != nil {
		return e
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GitHub API: HTTP %d", resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(target)
}

func localRevision() string {
	b, e := os.ReadFile(filepath.Join(projectDir, ".git", "HEAD"))
	if e != nil {
		if panelVersion != "" && panelVersion != "dev" {
			return panelVersion
		}
		return "unknown"
	}
	head := strings.TrimSpace(string(b))
	if strings.HasPrefix(head, "ref: ") {
		b, e = os.ReadFile(filepath.Join(projectDir, ".git", strings.TrimPrefix(head, "ref: ")))
		if e != nil {
			return "unknown"
		}
		head = strings.TrimSpace(string(b))
	}
	return head
}
func shortRevision(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}
func cliVersion(c M) M {
	r := runCLI(c, "--version")
	raw := strings.TrimSpace(fmt.Sprint(r["stdout"]))
	if raw == "" {
		raw = strings.TrimSpace(fmt.Sprint(r["stderr"]))
	}
	return M{"available": r["available"], "success": r["success"], "version": raw, "command": r["command"]}
}

func supportedCLIArchitecture() bool {
	switch runtime.GOARCH {
	case "amd64", "arm64", "arm", "mips", "mipsle":
		return true
	}
	return false
}

type releaseAsset struct {
	Name   string `json:"name"`
	Digest string `json:"digest"`
}

var stableTag = regexp.MustCompile(`^v([0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6})(-release)?$`)
var cliNumber = regexp.MustCompile(`(?i)^(?:adguard vpn cli\s+)?v?([0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6})$`)
var validDigest = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)

func newerVersion(local, remote string) bool {
	a, b := strings.Split(local, "."), strings.Split(remote, ".")
	for i := range a {
		x, _ := strconv.Atoi(a[i])
		y, _ := strconv.Atoi(b[i])
		if x != y {
			return y > x
		}
	}
	return false
}

func updateAssets(component, version string) []string {
	arch := runtime.GOARCH
	if component == "cli" {
		arch = map[string]string{"amd64": "x86_64", "arm64": "aarch64", "arm": "armv7", "mipsle": "mipsel", "mips": "mips"}[arch]
		return []string{"adguardvpn-cli-" + version + "-linux-" + arch + ".tar.gz"}
	}
	if arch == "arm" {
		arch = "armv7"
	}
	return []string{"keenetic-vpn-panel-source.tar.gz", "keenetic-vpn-panel-linux-" + arch}
}

func releaseInfo(component, local string, release githubRelease) (M, []string) {
	info := M{"current_version": local, "latest_tag": release.TagName}
	remote := stableTag.FindStringSubmatch(release.TagName)
	if remote == nil {
		info["error"] = "Некорректная версия релиза."
		return info, nil
	}
	info["latest_version"] = remote[1]
	current := stableTag.FindStringSubmatch(strings.TrimPrefix(local, "trial-"))
	if component == "cli" {
		current = cliNumber.FindStringSubmatch(stripANSI(strings.TrimSpace(local)))
	}
	info["comparison_available"] = current != nil
	if current == nil {
		return info, nil
	}
	info["update_available"] = newerVersion(current[1], remote[1])
	if info["update_available"] != true {
		return info, nil
	}
	var args []string
	for _, name := range updateAssets(component, remote[1]) {
		digest := ""
		for _, asset := range release.Assets {
			if asset.Name == name && validDigest.MatchString(asset.Digest) {
				digest = strings.TrimPrefix(asset.Digest, "sha256:")
			}
		}
		if digest == "" {
			info["blocked"] = "Нет сборки с SHA-256 для этой архитектуры."
			return info, nil
		}
		args = append(args, name, digest)
	}
	return info, args
}

func updateInfo(c M, component string) (M, []string) {
	url, local := panelRepoAPI, panelVersion
	if component == "cli" {
		url = cliReleaseAPI
		v := cliVersion(c)
		local = ""
		if v["success"] == true {
			local = fmt.Sprint(v["version"])
		}
	} else if local == "dev" {
		local = shortRevision(localRevision())
	}
	var release githubRelease
	if err := githubJSON(url, &release); err != nil {
		return M{"current_version": local, "error": err.Error()}, nil
	}
	info, args := releaseInfo(component, local, release)
	if args == nil {
		return info, nil
	}
	switch {
	case c["trial"] == true:
		info["blocked"] = "Тестовый режим."
	case runtime.GOOS != "linux" || !supportedCLIArchitecture():
		info["blocked"] = "Архитектура не поддерживается."
	case component == "panel":
		if baseDir != "/opt/share/keenetic-vpn-panel/go" || !runningService() {
			info["blocked"] = "Требуется штатная установка с запущенной службой Entware."
		} else if _, free, err := diskSpace(baseDir); err != nil || free < 32<<20 {
			info["blocked"] = "Для обновления нужно не менее 32 МиБ свободного места на /opt."
		}
	case component == "cli":
		path, _ := exec.LookPath(str(c, "adguardvpn", "cli_command"))
		real, _ := filepath.EvalSymlinks(path)
		if real != "/opt/adguardvpn_cli/adguardvpn-cli" {
			info["blocked"] = "CLI установлен вне штатного каталога панели."
		}
	}
	return info, args
}

func runningService() bool {
	b, err := os.ReadFile("/opt/var/run/keenetic-vpn-panel.pid")
	return err == nil && strings.TrimSpace(string(b)) == strconv.Itoa(os.Getpid())
}

func checkUpdates(c M) M {
	panel, _ := updateInfo(c, "panel")
	cli, _ := updateInfo(c, "cli")
	cli["supported_architecture"] = supportedCLIArchitecture()
	return M{"checked_at": now(), "architecture": runtime.GOARCH, "trial": c["trial"] == true, "panel": panel, "adguardvpn_cli": cli, "job": updateStatus()}
}

// The installer outlives the HTTP server. Keep its progress outside the replaced go directory.
var updateMu sync.Mutex

func updateStatus() M {
	data, _ := os.ReadFile(filepath.Join(projectDir, ".update-status"))
	fields := strings.Fields(string(data))
	if len(fields) != 4 {
		return M{"state": "idle"}
	}
	pid, _ := strconv.Atoi(fields[0])
	phase := fields[3]
	if phase == "running" && !processAlive(pid) {
		phase = "failed"
	}
	if phase == "done" && fields[1] == "panel" && fields[2] != panelVersion {
		phase = "failed"
	}
	return M{"id": fields[0], "component": fields[1], "version": fields[2], "state": phase}
}

func startUpdate(w http.ResponseWriter, c M, component, version string) {
	if c["trial"] == true {
		jsonOut(w, 403, M{"error": "В тестовом режиме установка отключена."})
		return
	}
	if !updateMu.TryLock() {
		jsonOut(w, 409, M{"error": "Уже выполняется обновление."})
		return
	}
	defer updateMu.Unlock()
	if updateStatus()["state"] == "running" {
		jsonOut(w, 409, M{"error": "Уже выполняется обновление."})
		return
	}
	info, args := updateInfo(c, component)
	if reason, ok := info["blocked"]; ok {
		jsonOut(w, 409, M{"error": reason})
		return
	}
	if len(args) == 0 || info["latest_tag"] != version {
		jsonOut(w, 409, M{"error": "Релиз недоступен или изменился. Проверьте версии повторно."})
		return
	}
	if component == "cli" {
		s := vpnStatus(c)
		if s["connected"] != false || s["command_success"] != true {
			jsonOut(w, 409, M{"error": "Сначала отключите VPN и проверьте состояние CLI."})
			return
		}
	}
	script := filepath.Join(baseDir, "install", "apply-release.sh")
	if _, err := os.Stat(script); err != nil {
		jsonOut(w, 500, M{"error": "Установщик отсутствует."})
		return
	}
	cmd := exec.Command("/bin/sh", append([]string{script, component, version}, args...)...)
	cmd.Dir = projectDir
	cmd.Env = commandEnv()
	cmd.SysProcAttr = detachedAttributes()
	if err := cmd.Start(); err != nil {
		jsonOut(w, 500, M{"error": err.Error()})
		return
	}
	id := strconv.Itoa(cmd.Process.Pid)
	go cmd.Wait()
	// Wait for the worker to publish its PID before allowing another request.
	for i := 0; i < 50; i++ {
		if job := updateStatus(); job["id"] == id {
			jsonOut(w, 202, job)
			return
		}
		time.Sleep(40 * time.Millisecond)
	}
	jsonOut(w, 500, M{"error": "Не удалось подтвердить запуск установщика."})
}
