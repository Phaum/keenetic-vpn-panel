package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"strings"
	"sync"
	"time"
)

// Capture the actual service request, including the SOCKS handshake, without
// opening a second connection or weakening certificate validation.
type nfStages struct {
	TCP         string `json:"tcp"`
	TLS         string `json:"tls"`
	Certificate string `json:"certificate,omitempty"`
	Destination string `json:"destination,omitempty"`
}

func traceNF(transport *http.Transport, ctx context.Context) (context.Context, func() *nfStages) {
	var mu sync.Mutex
	state := nfStages{TCP: "—", TLS: "—"}
	dial := transport.DialContext
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := dial(ctx, network, address)
		mu.Lock()
		state.TCP = "Ошибка"
		if err == nil {
			state.TCP = "OK"
		} else if strings.Contains(err.Error(), "lookup ") {
			state.TCP = "—"
		}
		mu.Unlock()
		return conn, err
	}
	trace := &httptrace.ClientTrace{
		TLSHandshakeStart: func() { mu.Lock(); state.TLS = "Нет ответа"; mu.Unlock() },
		TLSHandshakeDone: func(cs tls.ConnectionState, err error) {
			mu.Lock()
			defer mu.Unlock()
			state.TLS = "Ошибка"
			if err == nil && len(cs.VerifiedChains) > 0 && len(cs.PeerCertificates) > 0 {
				state.TLS = "OK"
				state.Certificate = cs.PeerCertificates[0].NotAfter.UTC().Format("2006-01-02")
			}
		},
	}
	return httptrace.WithClientTrace(ctx, trace), func() *nfStages { mu.Lock(); defer mu.Unlock(); copy := state; return &copy }
}

type nfUse struct {
	Last  string `json:"last,omitempty"`
	Count int    `json:"count"`
}

func nfActivity(r io.Reader, names map[string]bool) map[string]nfUse {
	out := map[string]nfUse{}
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	now := time.Now()
	for scanner.Scan() {
		var row struct{ IP, QH, T string }
		if json.Unmarshal(scanner.Bytes(), &row) != nil {
			continue
		}
		ip := net.ParseIP(row.IP)
		if ip == nil || !ip.IsPrivate() || ip.IsLoopback() {
			continue
		}
		at, e := time.Parse(time.RFC3339Nano, row.T)
		if e != nil || at.After(now) {
			continue
		}
		host := strings.ToLower(strings.TrimSuffix(row.QH, "."))
		for strings.Contains(host, ".") {
			if names[host] {
				use := out[host]
				use.Count++
				last, _ := time.Parse(time.RFC3339Nano, use.Last)
				if at.After(last) {
					use.Last = at.UTC().Format(time.RFC3339Nano)
				}
				out[host] = use
			}
			host = strings.SplitN(host, ".", 2)[1]
		}
	}
	if scanner.Err() != nil {
		return nil
	}
	return out
}
func nfClients(c M, names []string) map[string]nfUse {
	if !boolean(c, "monitoring", "discovery_enabled") {
		return nil
	}
	f, e := os.Open(str(c, "monitoring", "querylog_path"))
	if e != nil {
		return nil
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil {
		return nil
	}
	if _, e = f.Seek(max(0, st.Size()-(2<<20)), io.SeekStart); e != nil {
		return nil
	}
	set := map[string]bool{}
	for _, d := range names {
		set[d] = true
	}
	return nfActivity(io.LimitReader(f, 2<<20), set)
}
func nfDNS(ctx context.Context, c M, domain string) []observation {
	servers := []string{"127.0.0.1"}
	for _, ip := range csv(section(c, "diagnostics")["resolvers"]) {
		if ip != "127.0.0.1" {
			servers = append(servers, ip)
		}
	}
	checks := make([]observation, len(servers))
	var wg sync.WaitGroup
	for i, ip := range servers {
		wg.Add(1)
		go func() { defer wg.Done(); checks[i] = dnsQuery(ctx, ip, domain) }()
	}
	wg.Wait()
	return checks
}
func nfAdvice(paths []pathCheck) (string, string) {
	if len(paths) != 3 {
		return "Недостаточно данных", "Повторите проверку позже."
	}
	d, n, v := paths[0], paths[1], paths[2]
	if d.Success {
		return "Доступен напрямую", "Проверьте функции приложения перед ручным исключением из NFQWS."
	}
	if !d.Available {
		return "Недостаточно данных", "Проверьте доступность прямого маршрута."
	}
	if n.Success {
		return "Работает через NFQWS", "Оставьте домен в NFQWS. Сравните результат при повторном замере."
	}
	if !n.Available {
		return "Недостаточно данных", "Проверка NFQWS недоступна."
	}
	if v.Success {
		return "Только через VPN", "Проверьте приложение через VPN. Для постоянного контроля добавьте сервис в мониторинг."
	}
	for _, p := range paths {
		if p.Stages != nil && p.Stages.TLS == "OK" && len(p.StatusCodes) > 0 {
			return "Возможен служебный домен", "Сервер ответил по HTTPS. Уточните URL, код ответа или адрес перенаправления."
		}
	}
	if !v.Available {
		return "Недостаточно данных", "VPN недоступен. Повторите сравнение после подключения."
	}
	if !directFailure(paths) || strings.Contains(d.Error, "lookup ") || strings.Contains(d.Error, "Пропущен локальный") {
		return "Недостаточно данных", "Проверьте сертификат и адрес запроса."
	}
	return "Нет доступа по трём путям", "Проверьте DNS и адрес сервиса. Сохраните запись для повторной диагностики."
}
func nfDetailed(ctx context.Context, c M, s monitoredService, clients map[string]nfUse, vpn bool) M {
	d := s.Name
	dns := nfDNS(ctx, c, d)
	paths := []pathCheck{}
	for _, p := range []string{"direct", "nfqws", "vpn"} {
		if p == "vpn" && !vpn {
			paths = append(paths, pathCheck{Path: p, Error: "VPN не подключён"})
			continue
		}
		paths = append(paths, probeService(ctx, c, s, p))
	}
	status, advice := nfAdvice(paths)
	use := clients[d]
	if stamp, e := time.Parse(time.RFC3339Nano, use.Last); e == nil && time.Since(stamp) > 30*24*time.Hour {
		advice += " Последний запрос в выборке старше 30 дней. Проверьте использование перед ручным удалением."
	}
	return M{"domain": d, "direct": paths[0], "nfqws": paths[1], "vpn": paths[2], "verdict": nfVerdict(paths[0], paths[1]), "at": now(), "diagnosis": status, "advice": advice, "dns": dns, "activity": use, "log_available": clients != nil}
}
func nfDetailHistory(domain string) []observation {
	events := observations()
	result := []observation{}
	for i := len(events) - 1; i >= 0 && len(result) < 30; i-- {
		e := events[i]
		if e.Name == domain && (e.Kind == "nfqws" || e.Kind == "nf_detail") {
			result = append(result, e)
		}
	}
	return result
}
func nfSummary(row M) string {
	text := fmt.Sprint(row["diagnosis"])
	for _, key := range []string{"direct", "nfqws", "vpn"} {
		p := row[key].(pathCheck)
		label := "—"
		if p.Available {
			label = "сбой"
		}
		if len(p.StatusCodes) > 0 {
			label = fmt.Sprint(p.StatusCodes[len(p.StatusCodes)-1])
		} else if p.Stages != nil {
			label = "TCP " + p.Stages.TCP + ", TLS " + p.Stages.TLS
		}
		text += " · " + key + " " + label
	}
	return text
}
