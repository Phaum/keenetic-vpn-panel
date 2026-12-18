package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Published snapshots are immutable. Keep the list out of frequent state clones.
var nfReport struct {
	sync.RWMutex
	value  M
	cursor int
	cache  map[string]M
}

var nfInit sync.Once

func nfCachePath() string { return filepath.Join(baseDir, "generated", "nf-audit.json") }
func loadNFAudit() {
	nfInit.Do(func() {
		f, e := os.Open(nfCachePath())
		if e != nil {
			return
		}
		defer f.Close()
		var data struct {
			Rows []M `json:"rows"`
		}
		if json.NewDecoder(io.LimitReader(f, 4<<20)).Decode(&data) != nil {
			return
		}
		cache := map[string]M{}
		for _, row := range data.Rows {
			if d, ok := row["domain"].(string); ok {
				cache[d] = row
			}
		}
		nfReport.cache = cache
		nfReport.value = M{"rows": data.Rows, "message": fmt.Sprintf("Последний отчёт · %d доменов", len(cache))}
	})
}
func saveNFAudit(rows []M) error {
	path := nfCachePath()
	data, e := json.Marshal(M{"rows": rows})
	if e != nil {
		return e
	}
	if len(data) > 4<<20 {
		return fmt.Errorf("Отчёт больше 4 МиБ")
	}
	if e = os.MkdirAll(filepath.Dir(path), 0700); e != nil {
		return e
	}
	f, e := os.CreateTemp(filepath.Dir(path), ".nf-report-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	_, e = f.Write(data)
	ce := f.Close()
	if e != nil {
		return e
	}
	if ce != nil {
		return ce
	}
	return os.Rename(f.Name(), path)
}
func nfSnapshot() M { loadNFAudit(); nfReport.RLock(); defer nfReport.RUnlock(); return nfReport.value }
func nfSelection(names, selected []string) ([]string, error) {
	if selected == nil {
		return names, nil
	}
	wanted := map[string]bool{}
	for _, d := range selected {
		wanted[d] = true
	}
	var chosen []string
	for _, d := range names {
		if wanted[d] {
			chosen = append(chosen, d)
			delete(wanted, d)
		}
	}
	if len(wanted) != 0 || len(chosen) == 0 {
		return nil, fmt.Errorf("Список NFQWS изменился. Обновите результаты.")
	}
	return chosen, nil
}

func auditNames(raw, excluded string) []string {
	skip := nfNames(excluded)
	var names []string
	for d := range nfNames(raw) {
		if eligibleNF(monitoredService{Domains: []string{d}}, skip) && len(d) <= 253 && !strings.Contains(d, "..") {
			names = append(names, d)
		}
	}
	sort.Strings(names)
	return names
}
func nfVerdict(d, n pathCheck) string {
	if !d.Available || !n.Available {
		return "Нет сравнения"
	}
	if d.Success {
		return "Доступен напрямую"
	}
	if n.Success && directFailure([]pathCheck{d}) {
		return "Помогает NFQWS"
	}
	return "Нужна проверка URL"
}

// Caller holds monitorMu. This audit never assigns a route or promotes a domain.
func auditNF(c M, manual bool, selected []string) (out M) {
	loadNFAudit()
	previous := nfSnapshot()
	defer func() {
		if out["rows"] == nil && previous != nil {
			out["rows"] = previous["rows"]
		}
		nfReport.Lock()
		nfReport.value = out
		nfReport.Unlock()
	}()
	if str(c, "monitoring", "nfqws_hostlist") != nfList || !nfListActive() {
		return result(false, "Активный список NFQWS2 user.list не найден.")
	}
	raw, e := os.ReadFile(nfList)
	if e != nil {
		return result(false, e.Error())
	}
	skip, e := os.ReadFile(filepath.Join(filepath.Dir(nfList), "exclude.list"))
	if e != nil {
		return result(false, e.Error())
	}
	names := auditNames(string(raw), string(skip))
	if len(names) == 0 {
		return result(true, "В user.list нет подходящих доменов.")
	}
	if !routingPrepared(c) {
		return result(false, fmt.Sprintf("Доменов в user.list · %d. Для сравнения нужны изолированные маршруты.", len(names)))
	}
	targets, e := nfSelection(names, selected)
	if e != nil {
		return result(false, e.Error())
	}
	detailed := selected != nil || !manual && boolean(c, "monitoring", "nfqws_detail")
	cursor := nfReport.cursor
	if selected != nil {
		cursor = 0
	}
	vpnTrafficMu.RLock()
	defer vpnTrafficMu.RUnlock()
	budget := 110 * time.Second
	if manual {
		budget = time.Duration((len(targets)+3)/4) * time.Duration(3*integer(c, "monitoring", "timeout_seconds")+15) * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	monitorCancelMu.Lock()
	activeMonitorCancel = cancel
	monitorCancelMu.Unlock()
	defer func() { monitorCancelMu.Lock(); activeMonitorCancel = nil; monitorCancelMu.Unlock() }()
	limit := integer(c, "monitoring", "max_services")
	if manual || limit > len(targets) {
		limit = len(targets)
	}
	cache := map[string]M{}
	for _, d := range names {
		if row := nfReport.cache[d]; row != nil {
			cache[d] = row
		}
	}
	var clients map[string]nfUse
	vpn := false
	if detailed {
		clients = nfClients(c, targets)
		vpn = vpnStatusContext(ctx, c)["connected"] == true
	}
	done := 0
	publish := func() {
		rows := []M{}
		for _, d := range names {
			if row := cache[d]; row != nil {
				rows = append(rows, row)
			}
		}
		nfReport.Lock()
		nfReport.value = M{"running": true, "message": fmt.Sprintf("Проверяем NFQWS2 · %d из %d", done, limit), "rows": rows}
		nfReport.Unlock()
	}
	publish()
	for done < limit && ctx.Err() == nil {
		count := limit - done
		if count > 4 {
			count = 4
		}
		batch := make([]M, count)
		var wg sync.WaitGroup
		for i := range batch {
			d := targets[(cursor+i)%len(targets)]
			wg.Add(1)
			go func(i int, d string) {
				defer wg.Done()
				s := monitoredService{ID: serviceID("https://" + d + "/"), Name: d, Domains: []string{d}, URLs: []string{"https://" + d + "/"}, Policy: "monitor", Audit: true}
				if detailed {
					batch[i] = nfDetailed(ctx, c, s, clients, vpn)
					return
				}
				direct := probeService(ctx, c, s, "direct")
				nf := probeService(ctx, c, s, "nfqws")
				batch[i] = M{"domain": d, "direct": direct, "nfqws": nf, "verdict": nfVerdict(direct, nf), "at": now()}
			}(i, d)
		}
		wg.Wait()
		if ctx.Err() != nil {
			break
		}
		for _, row := range batch {
			d := row["domain"].(string)
			cache[d] = row
			kind, detail := "nfqws", row["verdict"].(string)
			ok := row["direct"].(pathCheck).Success || row["nfqws"].(pathCheck).Success
			if detailed {
				kind = "nf_detail"
				detail = nfSummary(row)
				ok = ok || row["vpn"].(pathCheck).Success
			}
			record(observation{Kind: kind, Name: d, OK: ok, Detail: detail})
		}
		cursor = (cursor + count) % len(targets)
		if selected == nil {
			nfReport.cursor = cursor
		}
		done += count
		publish()
	}
	nfReport.cache = cache
	rows := []M{}
	for _, d := range names {
		if row := cache[d]; row != nil {
			rows = append(rows, row)
		}
	}
	msg := fmt.Sprintf("NFQWS2 · проверено сейчас %d, с результатом %d из %d", done, len(rows), len(names))
	if done < limit {
		msg += ". Проверка прервана. Следующий запуск продолжит обход."
	}
	if e := saveNFAudit(rows); e != nil {
		msg += ". Не удалось сохранить отчёт: " + e.Error()
	}
	return M{"success": done == limit, "message": msg, "rows": rows}
}
