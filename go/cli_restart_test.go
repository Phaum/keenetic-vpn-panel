package main

import (
	"context"
	"testing"
)

func TestCLIRestart(t *testing.T) {
	for _, tc := range []struct {
		connected   bool
		location    string
		ok, attempt bool
	}{
		{true, "Stockholm", true, true}, {true, "Riga", false, true}, {false, "", false, false}, {true, "", false, false},
	} {
		calls := 0
		d := vpnRecoveryDeps{
			Status: func(context.Context) (bool, string) { return tc.connected, tc.location },
			Connect: func(_ context.Context, loc string) bool {
				calls++
				if loc != tc.location {
					t.Fatal(loc)
				}
				return tc.ok
			},
		}
		r := restartCurrentCLI(context.Background(), d)
		if r["success"] != tc.ok || (calls == 1) != tc.attempt || calls > 1 {
			t.Fatal(tc, r, calls)
		}
	}
	if restartCLI(M{"trial": true})["success"] != false {
		t.Fatal("trial restart permitted")
	}
}
