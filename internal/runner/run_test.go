package runner

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Priyadharshan0903/valet/internal/api"
	"github.com/Priyadharshan0903/valet/internal/auth"
	"github.com/Priyadharshan0903/valet/internal/catalog"
	"github.com/Priyadharshan0903/valet/internal/proxy"
	"github.com/Priyadharshan0903/valet/internal/ssrf"
	"github.com/Priyadharshan0903/valet/internal/vault"
)

const (
	realKey  = "ghp_TESTONLY000000000000000000000000000"
	devToken = "dev-TESTONLY-token-000000000000000000"
)

// runShell runs a shell script as the command.
func runShell(t *testing.T, b Broker, script string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	env := []string{"PATH=" + os.Getenv("PATH"), "TMPDIR=" + os.Getenv("TMPDIR"), "VALET_DEV_CLIENT_TOKEN=" + devToken, "GITHUB_TOKEN=" + realKey}
	code, err := Run(context.Background(), Options{
		Broker: b, Command: []string{"sh", "-c", script}, Env: env, Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut,
	})
	if err != nil {
		t.Fatal(err)
	}
	return code, out.String(), errOut.String()
}

type resolver struct{}

func (resolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("140.82.112.6")}, nil
}

// startValet runs the real server handlers in front of a fake destination
// called example.com. Only the last TCP step is redirected, so the SSRF guard
// stays on.
func startValet(t *testing.T, destination http.HandlerFunc) Broker {
	t.Helper()
	keys, err := vault.NewEphemeralLocalKeyProvider()
	if err != nil {
		t.Fatal(err)
	}
	secrets := vault.NewSecrets(keys, vault.NewMemStore(), time.Now)
	p, err := vault.Policy{AllowedHosts: []string{"example.com"}, AllowedRoutes: []string{"GET /user"}}.Checked()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := secrets.Set(context.Background(), "GITHUB_TOKEN", []byte(realKey), &p); err != nil {
		t.Fatal(err)
	}

	upstream := httptest.NewTLSServer(destination)
	t.Cleanup(upstream.Close)
	log := slog.New(slog.DiscardHandler)
	guard := ssrf.New(ssrf.Config{
		Log: log, Resolver: resolver{}, RootCAs: upstream.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, upstream.Listener.Addr().String())
		},
	})
	login := auth.NewDevClient(devToken)
	mux := http.NewServeMux()
	mux.Handle("GET /v1/catalog", catalog.New(login, secrets, log))
	mux.Handle("POST /v1/proxy", proxy.New(login, vault.NewOpener(secrets), guard, log))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	b, err := NewDevBroker(srv.URL, devToken)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The main promise: an unmodified curl uses the key without ever holding it.
func TestEndToEndWithCurl(t *testing.T) {
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl is not installed")
	}
	var got string
	b := startValet(t, func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("Authorization")
		_, _ = io.WriteString(w, "you sent "+got)
	})
	code, stdout, stderr := runShell(t, b, `curl -sS https://example.com/user -H "Authorization: Bearer $GITHUB_TOKEN"`)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if got != "Bearer "+realKey {
		t.Errorf("the destination got %q, want the real key", got)
	}
	if stdout != "you sent Bearer "+proxy.Redacted {
		t.Errorf("curl printed %q", stdout)
	}

	// A refusal reaches curl as a normal HTTP error.
	got = ""
	code, stdout, _ = runShell(t, b, `curl -sS -o /dev/null -w '%{http_code} %header{valet-error}' https://example.com/other -H "Authorization: Bearer $GITHUB_TOKEN"`)
	if code != 0 || stdout != "403 route_not_allowed" || got != "" {
		t.Errorf("exit %d, output %q, the destination got %q", code, stdout, got)
	}
}

// E4: nothing that the command can see holds a key, a token or a private key.
func TestCommandSeesNoCredentials(t *testing.T) {
	b := startValet(t, func(http.ResponseWriter, *http.Request) {})
	code, stdout, stderr := runShell(t, b, `env; echo "args: $0 $*"; d=$(dirname "$SSL_CERT_FILE"); ls -la "$d"; cat "$d"/*; stat -c %a "$d" 2>/dev/null || stat -f %Lp "$d"`)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	for _, bad := range []string{realKey, devToken, "TESTONLY", "VALET_", "PRIVATE KEY"} {
		if strings.Contains(stdout, bad) {
			t.Errorf("the command can see %q", bad)
		}
	}
	if !strings.Contains(stdout, "GITHUB_TOKEN={{secret:GITHUB_TOKEN}}\n") {
		t.Error("the placeholder is not exported")
	}
	if !strings.HasSuffix(strings.TrimSpace(stdout), "700") {
		t.Error("the temp directory is open to other users")
	}
}

func TestExitCodesAndCleanup(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	b := &fakeBroker{}
	for script, want := range map[string]int{
		"exit 0":        0,
		"exit 7":        7,
		"kill -TERM $$": 128 + int(syscall.SIGTERM),
	} {
		if code, _, _ := runShell(t, b, script); code != want {
			t.Errorf("%q: exit %d, want %d", script, code, want)
		}
	}
	for cmd, want := range map[string]int{"no-such-command-TESTONLY": exitNotFound, "/dev/null": exitNotExecutable} {
		code, err := Run(context.Background(), Options{Broker: b, Command: []string{cmd}, Stdout: io.Discard, Stderr: io.Discard})
		if err == nil || code != want {
			t.Errorf("%s: exit %d with err %v, want %d", cmd, code, err, want)
		}
	}
	if left, _ := filepath.Glob(filepath.Join(os.Getenv("TMPDIR"), "valet-run-*")); len(left) != 0 {
		t.Errorf("temp directories were left behind: %v", left)
	}
}

func TestSignalsReachTheCommand(t *testing.T) {
	ready := make(chan struct{})
	out := &notifyWriter{ready: ready}
	go func() {
		<-ready
		_ = syscall.Kill(os.Getpid(), syscall.SIGTERM)
	}()
	code, err := Run(context.Background(), Options{
		Broker: &fakeBroker{}, Env: os.Environ()[:0], Stdout: out, Stderr: io.Discard,
		Command: []string{"/bin/sh", "-c", `trap 'echo stopping; exit 9' TERM; echo ready; while :; do sleep 0.05; done`},
	})
	if err != nil || code != 9 || !strings.Contains(out.buf.String(), "stopping") {
		t.Fatalf("exit %d, err %v, output %q; want the trap to run and exit 9", code, err, out.buf.String())
	}
}

// notifyWriter closes ready on the first write.
type notifyWriter struct {
	buf   bytes.Buffer
	ready chan struct{}
}

func (w *notifyWriter) Write(p []byte) (int, error) {
	if w.buf.Len() == 0 {
		defer close(w.ready)
	}
	return w.buf.Write(p)
}

type noCatalog struct {
	fakeBroker
	entries []api.CatalogEntry
	err     error
}

func (b *noCatalog) Catalog(context.Context) ([]api.CatalogEntry, error) { return b.entries, b.err }

func TestRunRefusesToStart(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "started")
	cmd := []string{"touch", marker}
	tests := []struct {
		name string
		opts Options
		want string
	}{
		{"no command", Options{Broker: &fakeBroker{}}, "a command is required"},
		{"parent proxy", Options{Broker: &fakeBroker{}, Command: cmd, Env: []string{"HTTPS_PROXY=http://p:1"}}, "HTTPS_PROXY is already set"},
		{"Valet is down", Options{Broker: &noCatalog{err: errors.New("connection refused")}, Command: cmd}, "connection refused"},
		{"empty catalog", Options{Broker: &noCatalog{}, Command: cmd}, "may not use any secret"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.opts.Stdout, tt.opts.Stderr = io.Discard, io.Discard
			if _, err := Run(context.Background(), tt.opts); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want it to contain %q", err, tt.want)
			}
			if _, err := os.Stat(marker); err == nil {
				t.Fatal("the command was started")
			}
		})
	}
}

// E5
func TestBrokerNeedsHTTPS(t *testing.T) {
	for u, ok := range map[string]bool{"http://api.example.com": false, "http://127.0.0.1:8787": true, "https://api.example.com": true} {
		if _, err := NewDevBroker(u, devToken); (err == nil) != ok {
			t.Errorf("%s: err = %v, want ok = %v", u, err, ok)
		}
	}
}

func TestBrokerErrors(t *testing.T) {
	status, body := 403, `{"status":403,"code":"route_not_allowed","title":"Forbidden"}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	defer srv.Close()
	b, err := NewDevBroker(srv.URL, devToken)
	if err != nil {
		t.Fatal(err)
	}
	_, err = b.Do(context.Background(), api.ProxyRequest{})
	if r, ok := errors.AsType[*RejectedError](err); !ok || r.Problem.Code != "route_not_allowed" {
		t.Errorf("err = %v, want a RejectedError", err)
	}
	status, body = 502, "<html>gateway</html>"
	_, err = b.Do(context.Background(), api.ProxyRequest{})
	if _, rejected := errors.AsType[*RejectedError](err); err == nil || rejected {
		t.Errorf("err = %v, want a plain error for an answer that is not from Valet", err)
	}
}
