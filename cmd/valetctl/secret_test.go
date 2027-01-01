package main

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Priyadharshan0903/valet/internal/admin"
	"github.com/Priyadharshan0903/valet/internal/audit"
	"github.com/Priyadharshan0903/valet/internal/clients"
	"github.com/Priyadharshan0903/valet/internal/table"
	"github.com/Priyadharshan0903/valet/internal/vault"
)

const fakeValue = "ghp_TESTONLY000000000000000000000000000"

// fixture runs commands against the real admin API.
type fixture struct {
	t    *testing.T
	url  string
	logs bytes.Buffer
	all  bytes.Buffer // everything any command printed

	clients *clients.Registry
	audit   *audit.Log
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	keys, err := vault.NewEphemeralLocalKeyProvider()
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{
		t:       t,
		clients: clients.NewRegistry(table.New[clients.Client](nil, clients.Table), time.Now),
		audit:   audit.New(nil, audit.Table, time.Now),
	}
	log := slog.New(slog.NewJSONHandler(&f.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	api := admin.New(log, vault.NewSecrets(keys, vault.NewMemStore(), time.Now), f.clients, f.audit)
	srv := httptest.NewServer(admin.LocalOnly(http.StripPrefix("/cli/admin", api.Handler(admin.NoStepUp))))
	t.Cleanup(srv.Close)
	f.url = srv.URL
	return f
}

// run executes one command with stdin piped, as in a script.
func (f *fixture) run(stdin string, args ...string) (code int, stdout, stderr string) {
	f.t.Helper()
	var out, errOut bytes.Buffer
	c := &cli{
		stdin: strings.NewReader(stdin), stdout: &out, stderr: &errOut,
		getenv: func(k string) string { return map[string]string{"VALET_URL": f.url}[k] },
	}
	code = c.run(context.Background(), args)
	f.all.Write(out.Bytes())
	f.all.Write(errOut.Bytes())
	return code, out.String(), errOut.String()
}

func (f *fixture) mustRun(stdin string, args ...string) string {
	f.t.Helper()
	code, stdout, stderr := f.run(stdin, args...)
	if code != 0 {
		f.t.Fatalf("valetctl %s: exit %d: %s", strings.Join(args, " "), code, stderr)
	}
	return stdout
}

func wantContains(t *testing.T, got string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(got, w) {
			t.Errorf("output lacks %q:\n%s", w, got)
		}
	}
}

func TestSecretCommands(t *testing.T) {
	f := newFixture(t)

	wantContains(t, f.mustRun("", "secret", "list"), "No secrets yet")
	out := f.mustRun(fakeValue+"\n", "secret", "set", "GITHUB_TOKEN", "--host", "api.github.com", "--route", "GET /user/repos", "--route", "GET /user")
	wantContains(t, out, "GITHUB_TOKEN stored (version 1")
	wantContains(t, f.mustRun("", "secret", "list"), "GITHUB_TOKEN", "0000", "api.github.com")

	// Rotating keeps the policy, and naming a host keeps the routes.
	wantContains(t, f.mustRun("ghp_TESTONLY1234", "secret", "set", "GITHUB_TOKEN"), "rotated (version 2")
	f.mustRun("ghp_TESTONLY5678", "secret", "set", "GITHUB_TOKEN", "--host", "uploads.github.com")
	wantContains(t, f.mustRun("", "secret", "policy", "GITHUB_TOKEN"), "uploads.github.com", "GET /user/repos, GET /user")

	wantContains(t, f.mustRun("", "secret", "policy", "GITHUB_TOKEN", "--approval-route", "DELETE /repos/*/*"),
		"GET /user/repos, GET /user", "DELETE /repos/*/*")
	wantContains(t, f.mustRun("", "secret", "policy", "GITHUB_TOKEN", "--all-routes", "--no-approvals"), "every route", "never")

	if code, _, _ := f.run("n\n", "secret", "delete", "GITHUB_TOKEN"); code != 1 {
		t.Errorf("answering n: exit %d, want 1", code)
	}
	if code, _, _ := f.run("", "secret", "delete", "GITHUB_TOKEN"); code != 1 {
		t.Errorf("no answer: exit %d, want 1", code)
	}
	wantContains(t, f.mustRun("", "secret", "list"), "GITHUB_TOKEN")
	f.mustRun("y\n", "secret", "delete", "GITHUB_TOKEN")
	wantContains(t, f.mustRun("", "secret", "list"), "No secrets yet")
}

// The prompt can stay open for minutes. A stricter policy that is saved meanwhile
// must not be undone by the value that comes after it.
func TestSecretSetKeepsANewerPolicy(t *testing.T) {
	f := newFixture(t)
	f.mustRun(fakeValue, "secret", "set", "GITHUB_TOKEN", "--host", "api.github.com")
	var stderr bytes.Buffer
	c := &cli{
		stdout: &stderr, stderr: &stderr,
		getenv: func(k string) string { return map[string]string{"VALET_URL": f.url}[k] },
		readHidden: func(context.Context) ([]byte, error) {
			f.mustRun("", "secret", "policy", "GITHUB_TOKEN", "--route", "GET /user")
			return []byte(fakeValue), nil
		},
	}
	if code := c.run(t.Context(), []string{"secret", "set", "GITHUB_TOKEN", "--host", "api.github.com"}); code != 1 {
		t.Errorf("exit %d, want 1: %s", code, stderr.String())
	}
	wantContains(t, stderr.String(), "changed since")
	wantContains(t, f.mustRun("", "secret", "policy", "GITHUB_TOKEN"), "GET /user")
}

// S1 and S4: no command, good or bad, prints the value, and none accepts it as
// an argument.
func TestValueNeverAppears(t *testing.T) {
	f := newFixture(t)
	f.mustRun(fakeValue+"\n", "secret", "set", "GITHUB_TOKEN", "--host", "api.github.com")

	tests := []struct {
		name     string
		stdin    string
		args     []string
		wantCode int
		wantErr  string
	}{
		{"value as an argument", "", []string{"secret", "set", "GITHUB_TOKEN", fakeValue}, 2, "shell history"},
		{"value after flags", "", []string{"secret", "set", "GITHUB_TOKEN", "--host", "api.github.com", fakeValue}, 2, "shell history"},
		{"value as a flag", "", []string{"secret", "set", "GITHUB_TOKEN", "-" + fakeValue}, 2, "unknown or incomplete flag"},
		{"value as the name", "", []string{"secret", "set", fakeValue}, 2, "a secret name uses"},
		{"value as a command", "", []string{fakeValue}, 2, "unknown command"},
		{"no host", fakeValue, []string{"secret", "set", "NEW"}, 1, "invalid_policy"},
		{"bad host", fakeValue, []string{"secret", "set", "NEW", "--host", "10.0.0.1"}, 1, "invalid_policy"},
		{"reserved name", fakeValue, []string{"secret", "set", "VALET_X", "--host", "api.github.com"}, 1, "reserved_name"},
		{"not UTF-8", fakeValue + "\xff", []string{"secret", "set", "NEW", "--host", "api.github.com"}, 1, "UTF-8"},
		{"empty value", "\n", []string{"secret", "set", "NEW", "--host", "api.github.com"}, 1, "empty"},
		{"too large", fakeValue + strings.Repeat("a", vault.MaxValueSize), []string{"secret", "set", "NEW", "--host", "api.github.com"}, 1, "at most 64 KB"},
		{"missing secret", "", []string{"secret", "policy", "NEW"}, 1, "no secret named NEW"},
		{"delete a missing secret", "", []string{"secret", "delete", "NEW", "--yes"}, 1, "secret_not_found"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, _, stderr := f.run(tt.stdin, tt.args...)
			if code != tt.wantCode || !strings.Contains(stderr, tt.wantErr) {
				t.Fatalf("exit %d, stderr %q; want exit %d with %q", code, stderr, tt.wantCode, tt.wantErr)
			}
		})
	}
	f.mustRun("", "secret", "list")
	f.mustRun("", "secret", "policy", "GITHUB_TOKEN")

	for what, buf := range map[string]*bytes.Buffer{"command output": &f.all, "server logs": &f.logs} {
		if strings.Contains(buf.String(), fakeValue) {
			t.Errorf("the secret value appears in the %s", what)
		}
	}
}

func TestReadValue(t *testing.T) {
	tests := []struct{ name, stdin, want string }{
		{"no newline", "abc", "abc"},
		{"one newline is trimmed", "abc\n", "abc"},
		{"Windows newline is trimmed", "abc\r\n", "abc"},
		{"only one newline is trimmed", "abc\n\n", "abc\n"},
		{"spaces are kept", " abc ", " abc "},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := (&cli{stdin: strings.NewReader(tt.stdin)}).readValue(t.Context(), "A")
			if err != nil || string(got) != tt.want {
				t.Fatalf("got %q, err %v; want %q", got, err, tt.want)
			}
		})
	}

	// On a terminal, the hidden prompt is used and stdin is left alone.
	var prompt bytes.Buffer
	c := &cli{
		stdin: strings.NewReader("wrong"), stderr: &prompt,
		readHidden: func(context.Context) ([]byte, error) { return []byte(fakeValue), nil },
	}
	got, err := c.readValue(t.Context(), "GITHUB_TOKEN")
	if err != nil || string(got) != fakeValue {
		t.Fatalf("got %q, err %v", got, err)
	}
	if strings.Contains(prompt.String(), fakeValue) || !strings.Contains(prompt.String(), "GITHUB_TOKEN (hidden)") {
		t.Fatalf("prompt = %q", prompt.String())
	}
}

func TestValetURL(t *testing.T) {
	for url, ok := range map[string]bool{
		"":                        true,
		"https://api.example.com": true,
		"http://api.example.com":  false,
	} {
		_, err := (&cli{getenv: func(string) string { return url }}).admin()
		if (err == nil) != ok {
			t.Errorf("VALET_URL=%q: err = %v, want ok = %v", url, err, ok)
		}
	}
}

// A redirect must not carry the value to another place.
func TestRedirectIsNotFollowed(t *testing.T) {
	reached := false
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	defer target.Close()
	srv := httptest.NewServer(http.RedirectHandler(target.URL, http.StatusTemporaryRedirect))
	defer srv.Close()

	f := &fixture{t: t, url: srv.URL}
	if code, _, _ := f.run(fakeValue, "secret", "set", "GITHUB_TOKEN"); code != 1 || reached {
		t.Fatalf("exit %d, redirect target reached: %v", code, reached)
	}
}
