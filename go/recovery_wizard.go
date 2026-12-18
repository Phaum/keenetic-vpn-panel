package main

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"
)

func publishRecovery(id, message string, out M) {
	setState("recovery_job", M{"id": id, "message": message, "running": out == nil, "success": out["success"] == true})
}

func confirmedTarget(r networkReport) string {
	if !r.WAN.Success {
		return ""
	}
	if r.Target != "" {
		return r.Target
	}
	if r.Device != "" && r.proxyFault() {
		return "Proxy0"
	}
	return ""
}

func wizardOptions(c, b M, items []any) (vpnRecoveryDeps, error) {
	d := liveVPNRecoveryDeps(c)
	location := stringValue(b, "location", "")
	if location != "" {
		for _, item := range items {
			if row, ok := item.(M); ok && stringValue(row, "city", "") == location {
				d.Preferred = location
				break
			}
		}
		if d.Preferred == "" {
			return d, fmt.Errorf("Выбранная локация недоступна. Обновите план.")
		}
	}
	copySettings(section(c, "vpn_health"), b, "max_locations", "confirmation_checks", "until_success")
	if err := validateVPNHealth(c); err != nil {
		return d, err
	}
	return d, nil
}

// The wizard never saves its overrides. A plan authorizes only the fault
// shown to the user, and only while it can still be reproduced.
func executeRecovery(c, b M, id string) M {
	return wizardAttempt(context.Background(), c, b, id)
}
func wizardAttempt(parent context.Context, c, b M, id string) M {
	target := stringValue(b, "target", "")
	if c["trial"] == true || target == "" || stringValue(b, "mode", "") != str(c, "transparent_proxy", "mode") {
		return result(false, "Режим изменился или действие недоступно. Обновите план.")
	}
	s := loadVPNRecoveryState()
	if s.Paused || s.StoppedMode == str(c, "transparent_proxy", "mode") {
		return result(false, "VPN или маршрутизация остановлены вручную. Возобновите работу в панели.")
	}
	if !diagMu.TryLock() {
		return M{"retry": true, "success": false, "message": "Диагностика ещё выполняется."}
	}
	defer diagMu.Unlock()
	cancelResourceChecks()
	vpnTrafficMu.Lock()
	defer vpnTrafficMu.Unlock()
	ctx, cancel := context.WithTimeout(parent, time.Duration(integer(c, "vpn_health", "cycle_timeout"))*time.Second)
	defer cancel()
	var report networkReport
	for i := 0; i < 2; i++ {
		report = inspectNetwork(ctx, c)
		saveReport(c, report)
		if b["until_success"] == true && target == "VPN" && ctx.Err() == nil {
			if !report.WAN.Success {
				return M{"retry": true, "message": "Нет связи с провайдером. Ждём восстановления WAN."}
			}
			if report.ComponentOK {
				n := integer(c, "vpn_health", "confirmation_checks")
				if v, ok := b["confirmation_checks"].(float64); ok && v >= 2 && v <= 5 {
					n = int(v)
				}
				for j := 1; j < n; j++ {
					if !healthWait(ctx, time.Second) {
						return result(false, "Проверка остановлена.")
					}
					check := inspectMode(ctx, c)
					if check.blocked || check.target != "" {
						return M{"retry": true, "message": "VPN пока нестабилен."}
					}
				}
				return result(true, "Доступ через VPN подтверждён.")
			}
		}
		if ctx.Err() != nil || confirmedTarget(report) != target {
			return result(false, "Сбой не подтверждён повторно. Изменения не применены. "+report.Summary)
		}
	}
	fresh, e := loadConfig()
	if e != nil || len(changedFields(c, fresh)) != 0 {
		return result(false, "Настройки изменились. Обновите план.")
	}
	if target == "Proxy0" {
		if _, err := net.InterfaceByName(report.Device); err != nil || report.Device == str(c, "monitoring", "lan_interface") || report.Device == str(c, "monitoring", "isp_interface") || time.Since(proxyRecovery.lastAttempt) < proxyCooldown(c) {
			return result(false, fmt.Sprintf("Проверьте привязку Proxy0 и паузу между попытками (%d сек).", integer(c, "diagnostics", "proxy_cooldown_seconds")))
		}
		publishRecovery(id, "Перезапускаем Proxy0 и проверяем туннель…", nil)
		_, out := restartConfirmedProxy(c, report)
		return out
	}
	if str(c, "transparent_proxy", "mode") != "router-only" && !boolean(c, "transparent_proxy", "enabled") {
		return result(false, "Управление выбранным режимом отключено.")
	}
	if target != "VPN" {
		publishRecovery(id, "Восстанавливаем "+target+" и проверяем результат…", nil)
		return repairComponent(ctx, target, liveVPNRecoveryDeps(c), time.Second)
	}
	var items []any
	if stringValue(b, "location", "") != "" {
		items, _ = vpnLocationsContext(ctx, c)["items"].([]any)
	}
	d, err := wizardOptions(c, b, items)
	if err != nil {
		return result(false, err.Error())
	}
	connect := d.Connect
	d.Connect = func(ctx context.Context, loc string) bool {
		if ctx.Err() != nil {
			return false
		}
		publishRecovery(id, "Подключение и проверка · "+loc, nil)
		// Finish an in-flight disconnect/connect pair even when Stop is pressed.
		deadline, _ := ctx.Deadline()
		pair, stop := context.WithDeadline(context.Background(), deadline)
		defer stop()
		return connect(pair, loc)
	}
	out := recoverVPN(ctx, c, &s, d)
	if out["success"] != true {
		out["retry"] = true
	}
	s.NextAttempt = time.Now().Add(time.Duration(integer(c, "vpn_health", "cooldown_seconds")) * time.Second)
	if err := saveVPNRecoveryState(s); err != nil {
		out["retry"] = false
		out["message"] = fmt.Sprint(out["message"]) + " Не удалось сохранить историю восстановления."
	}
	out["trigger"] = "wizard"
	out["executed_at"] = now()
	setState("last_rotation", out)
	writeVPNRecoveryLog(out)
	return out
}

var wizardControl struct {
	sync.Mutex
	id     string
	cancel context.CancelFunc
}

func wizardRunning() bool {
	wizardControl.Lock()
	defer wizardControl.Unlock()
	return wizardControl.cancel != nil
}

func stopWizard(id string) bool {
	wizardControl.Lock()
	defer wizardControl.Unlock()
	if wizardControl.cancel == nil || wizardControl.id != id {
		return false
	}
	wizardControl.cancel()
	return true
}

func startWizard(c, b M, id string) bool {
	wizardControl.Lock()
	defer wizardControl.Unlock()
	if wizardControl.cancel != nil || !actionMu.TryLock() {
		return false
	}
	ctx, cancel := context.WithCancel(context.Background())
	wizardControl.id = id
	wizardControl.cancel = cancel
	publishRecovery(id, "Подтверждаем причину сбоя…", nil)
	go func() {
		defer cancel()
		out := repeatWizard(ctx, c, b, id)
		record(observation{Kind: "manual", Name: "Мастер восстановления", OK: out["success"] == true, Detail: fmt.Sprint(out["message"])})
		wizardControl.Lock()
		publishRecovery(id, fmt.Sprint(out["message"]), out)
		wizardControl.cancel = nil
		wizardControl.Unlock()
	}()
	return true
}

// Starts with actionMu held. Release it during every cooldown so manual
// disconnect, settings changes and unrelated diagnostics remain available.
func repeatWizard(ctx context.Context, c, b M, id string) M {
	continuous := b["until_success"] == true && b["target"] == "VPN"
	pause := time.Duration(integer(c, "vpn_health", "cooldown_seconds")) * time.Second
	for round := 1; ; round++ {
		out := wizardAttempt(ctx, clone(c).(M), b, id)
		actionMu.Unlock()
		if ctx.Err() != nil {
			break
		}
		if !continuous || out["success"] == true || out["retry"] != true {
			return out
		}
		publishRecovery(id, fmt.Sprintf("Цикл %d · %v Повтор через %d сек.", round, out["message"], int(pause.Seconds())), nil)
		if !healthWait(ctx, pause) {
			break
		}
		for !actionMu.TryLock() {
			if !healthWait(ctx, time.Second) {
				return result(false, "Поиск остановлен.")
			}
		}
		fresh, err := loadConfig()
		if err != nil || len(changedFields(c, fresh)) != 0 || ctx.Err() != nil {
			actionMu.Unlock()
			if ctx.Err() != nil {
				break
			}
			return result(false, "Настройки изменились. Обновите план.")
		}
	}
	return result(false, "Поиск остановлен пользователем.")
}
