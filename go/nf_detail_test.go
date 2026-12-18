package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestNFDetails(t *testing.T) {
	for _, tc := range []struct {
		d, n, v, offline bool
		want             string
	}{
		{true, true, true, false, "Доступен напрямую"},
		{false, true, true, false, "Работает через NFQWS"},
		{false, false, true, false, "Только через VPN"},
		{false, false, false, false, "Нет доступа по трём путям"},
		{false, false, false, true, "Недостаточно данных"},
	} {
		checks := checksFixture(tc.d, tc.n, tc.v)
		checks[2].Available = !tc.offline
		if got, _ := nfAdvice(checks); got != tc.want {
			t.Fatal(got)
		}
	}
	checks := checksFixture(false, false, false)
	checks[0].Stages = &nfStages{TLS: "OK"}
	checks[0].StatusCodes = []int{404}
	if got, _ := nfAdvice(checks); got != "Возможен служебный домен" {
		t.Fatal(got)
	}
	names := []string{"one.example", "two.example"}
	if _, err := nfSelection(names, []string{"unknown.example"}); err == nil {
		t.Fatal("unlisted domain")
	}
	chosen, err := nfSelection(names, []string{"two.example", "two.example"})
	if err != nil || len(chosen) != 1 || chosen[0] != names[1] {
		t.Fatal(chosen)
	}
	if got := nfClients(defaultConfig(), names); got != nil {
		t.Fatal("unavailable log")
	}
}
func TestNFActivity(t *testing.T) {
	raw := ""
	for _, ip := range []string{"127.0.0.1", "192.168.1.15", "::1"} {
		raw += fmt.Sprintf("{\"IP\":%q,\"QH\":\"a.site.example.\",\"T\":%q}\n", ip, time.Now().UTC().Format(time.RFC3339Nano))
	}
	use := nfActivity(strings.NewReader(raw), map[string]bool{"site.example": true})
	if use["site.example"].Count != 1 || use["site.example"].Last == "" {
		t.Fatal(use)
	}
}
func TestNFTrace(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	defer server.Close()
	tr := server.Client().Transport.(*http.Transport).Clone()
	tr.DialContext = (&net.Dialer{}).DialContext
	ctx, snapshot := traceNF(tr, context.Background())
	req, _ := http.NewRequestWithContext(ctx, "GET", server.URL, nil)
	res, e := tr.RoundTrip(req)
	if e != nil {
		t.Fatal(e)
	}
	res.Body.Close()
	tr.CloseIdleConnections()
	state := snapshot()
	if state.TCP != "OK" || state.TLS != "OK" || state.Certificate == "" || res.StatusCode != 404 {
		t.Fatal(state)
	}
}
