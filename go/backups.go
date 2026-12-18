package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

func backupDir() string { return filepath.Join(filepath.Dir(configPath), "generated", "backups") }
func backupNames() []string {
	files, _ := os.ReadDir(backupDir())
	out := []string{}
	for _, f := range files {
		if f.Type().IsRegular() && strings.HasPrefix(f.Name(), "config-") && strings.HasSuffix(f.Name(), ".json") {
			out = append(out, f.Name())
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(out)))
	return out
}

// Called with monitorRouteMu held. Never overwrite the active config if snapshotting fails.
func backupConfig(old []byte) (string, error) {
	var obj M
	if err := json.Unmarshal(old, &obj); err != nil || obj == nil {
		return "", fmt.Errorf("текущий конфиг повреждён")
	}
	if err := os.MkdirAll(backupDir(), 0700); err != nil {
		return "", err
	}
	name := "config-" + time.Now().UTC().Format("20060102-150405.000000000") + ".json"
	p := filepath.Join(backupDir(), name)
	if err := os.WriteFile(p+".tmp", old, 0600); err != nil {
		return "", err
	}
	if err := os.Rename(p+".tmp", p); err != nil {
		return "", err
	}
	for i, n := range backupNames() {
		if i >= 5 {
			if err := os.Remove(filepath.Join(backupDir(), n)); err != nil {
				return "", err
			}
		}
	}
	return name, nil
}
func snapshotConfig() (string, error) {
	monitorRouteMu.Lock()
	defer monitorRouteMu.Unlock()
	b, e := os.ReadFile(configPath)
	if e != nil {
		return "", e
	}
	return backupConfig(b)
}
func readBackup(name string) (M, error) {
	for _, n := range backupNames() {
		if name == n {
			b, e := os.ReadFile(filepath.Join(backupDir(), n))
			if e != nil {
				return nil, e
			}
			var c M
			if e = json.Unmarshal(b, &c); e != nil {
				return nil, e
			}
			return validateConfig(configWithDefaults(c))
		}
	}
	return nil, fmt.Errorf("копия не найдена")
}
func replaceConfig(b []byte) error {
	old, e := os.ReadFile(configPath)
	if e == nil {
		if bytes.Equal(old, b) {
			return nil
		}
		if _, e = backupConfig(old); e != nil {
			return e
		}
	} else if !os.IsNotExist(e) {
		return e
	}
	tmp := configPath + ".tmp"
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, configPath)
}
func changedFields(c, n M) []string {
	out := []string{}
	for s, v := range n {
		current, _ := c[s].(M)
		next, _ := v.(M)
		for key, val := range next {
			a, _ := json.Marshal(current[key])
			b, _ := json.Marshal(val)
			if !bytes.Equal(a, b) {
				out = append(out, s+"."+key)
			}
		}
		for key := range current {
			if _, ok := next[key]; !ok {
				out = append(out, s+"."+key)
			}
		}
	}
	sort.Strings(out)
	return out
}
