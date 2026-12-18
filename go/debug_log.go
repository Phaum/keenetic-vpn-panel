package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sync"
)

var debugMu sync.Mutex

// Limit debug data to operational metadata. Never include command arguments,
// CLI output, DNS queries or configuration contents.
func debugEvent(c M, event string, data M) error {
	if !boolean(c, "logging", "debug_enabled") {
		return nil
	}
	debugMu.Lock()
	defer debugMu.Unlock()
	err := appendDebug(c, event, data)
	if err != nil {
		setState("debug_log_error", err.Error())
	} else {
		setState("debug_log_error", nil)
	}
	return err
}
func appendDebug(c M, event string, data M) error {
	path := str(c, "logging", "debug_log_file")
	limit := integer(c, "logging", "debug_max_bytes")
	count := integer(c, "logging", "debug_backup_count")
	if limit < 1 || count < 1 || count > 100 {
		return fmt.Errorf("Проверьте размер Debug-лога и число копий (1–100).")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	line, err := json.Marshal(M{"ts": now(), "event": event, "data": data})
	if err != nil {
		return err
	}
	line = append(line, '\n')
	if st, e := os.Lstat(path); e == nil {
		if !st.Mode().IsRegular() {
			return fmt.Errorf("Нужен обычный файл Debug-лога.")
		}
		if st.Size() > 0 && st.Size()+int64(len(line)) > int64(limit) {
			for i := count; i > 0; i-- {
				src := path
				if i > 1 {
					src = fmt.Sprintf("%s.%d", path, i-1)
				}
				if err := os.Rename(src, fmt.Sprintf("%s.%d", path, i)); err != nil && !os.IsNotExist(err) {
					return err
				}
			}
		}
	} else if !os.IsNotExist(e) {
		return e
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(line)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	return err
}
func debugToggle(w http.ResponseWriter, c, b M) {
	enabled, ok := b["enabled"].(bool)
	if !ok || len(b) != 1 {
		jsonOut(w, 400, M{"error": "Укажите только состояние Debug-лога."})
		return
	}
	section(c, "logging")["debug_enabled"] = enabled
	if enabled {
		if err := debugEvent(c, "debug_enabled", M{}); err != nil {
			jsonOut(w, 500, M{"error": "Запись Debug-лога недоступна. " + err.Error()})
			return
		}
	}
	if err := saveConfig(c); err != nil {
		jsonOut(w, 500, M{"error": err.Error()})
		return
	}
	setState("debug_log_error", nil)
	jsonOut(w, 200, M{"enabled": enabled})
}
func debugCLI(c M, args []string, r M, ms int64) {
	command := "cli"
	if len(args) > 0 {
		switch args[0] {
		case "status", "list-locations", "connect", "disconnect", "version", "config", "get-config", "set-config":
			command = args[0]
		}
	}
	debugEvent(c, "cli_call", M{"operation": command, "success": r["success"], "returncode": r["returncode"], "duration_ms": ms, "timeout": r["timed_out"] == true})
}
