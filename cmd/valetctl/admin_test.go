package main

import (
	"encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPasskeyCommands(t *testing.T) {
	const code = "TESTONLYCODE22222222222222"
	var calls []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.Method+" "+r.URL.Path)
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		_ = json.MarshalWrite(w, map[string]string{"code": code, "expires_at": "2026-01-02T03:04:05Z", "url": "https://app.example.com"})
	}))
	t.Cleanup(srv.Close)
	f := newFixture(t)
	f.url = srv.URL

	got, stdout, stderr := f.run("", "admin", "passkey-enroll")
	if got != 0 || stdout != code+"\n" || !strings.Contains(stderr, "https://app.example.com") {
		t.Errorf("enroll: %d %q %q", got, stdout, stderr)
	}
	for _, answer := range []string{"", "n\n", "nope\n"} {
		if got, _, stderr := f.run(answer, "admin", "passkey-reset"); got != 1 || !strings.Contains(stderr, "nothing removed") {
			t.Errorf("reset with the answer %q: %d %q", answer, got, stderr)
		}
	}
	if len(calls) != 1 {
		t.Fatalf("calls = %q, want no reset without a yes", calls)
	}
	if got, _, _ := f.run("y\n", "admin", "passkey-reset"); got != 0 {
		t.Errorf("reset: %d", got)
	}
	if got, _, _ := f.run("", "admin", "passkey-reset", "--yes"); got != 0 {
		t.Errorf("reset --yes: %d", got)
	}
	if want := "POST /cli/admin/passkeys/code,DELETE /cli/admin/passkeys,DELETE /cli/admin/passkeys"; strings.Join(calls, ",") != want {
		t.Errorf("calls = %q", calls)
	}

	for _, args := range [][]string{{"admin"}, {"admin", "nope"}, {"admin", "passkey-enroll", "x"}, {"admin", "passkey-reset", "x"}, {"admin", "passkey-reset", "--nope"}} {
		if got, _, _ := f.run("", args...); got != 2 {
			t.Errorf("%q: exit code %d, want 2", args, got)
		}
	}
}
