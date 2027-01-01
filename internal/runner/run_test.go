package runner

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/Priyadharshan0903/valet/internal/api"
	"github.com/Priyadharshan0903/valet/internal/proxy"
	"github.com/Priyadharshan0903/valet/internal/valettest"
	"github.com/Priyadharshan0903/valet/internal/vault"
	valet "github.com/Priyadharshan0903/valet/sdk/go"
)

// runShell runs a shell script as the command.
func runShell(t *testing.T, b Broker, script string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	env := []string{"PATH=" + os.Getenv("PATH"), "TMPDIR=" + os.Getenv("TMPDIR"), "VALET_URL=http://127.0.0.1:8787", "GITHUB_TOKEN=" + valettest.RealKey}
	code, err := Run(context.Background(), Options{
		Broker: b, Command: []string{"sh", "-c", script}, Env: env, Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errOut,
	})
	if err != nil {
		t.Fatal(err)
	}
	return code, out.String(), errOut.String()
}

// startValet runs the real server and returns an SDK client for it.
func startValet(t *testing.T, destination http.HandlerFunc) (*valettest.Server, *valet.Client) {
	t.Helper()
	key, err := valet.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return startValetFor(t, key, destination)
}

func startValetFor(t *testing.T, key *valet.Key, destination http.HandlerFunc) (*valettest.Server, *valet.Client) {
	t.Helper()
	srv := valettest.Start(t, destination)
	srv.Register(t, "laptop", key.Public())
	c, err := valet.New(srv.URL, key)
	if err != nil {
		t.Fatal(err)
	}
	return srv, c
}

// The main promise: an unmodified curl uses the key without ever holding it.
func TestEndToEndWithCurl(t *testing.T) {
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl is not installed")
	}
	var got string
	_, b := startValet(t, func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("Authorization")
		_, _ = io.WriteString(w, "you sent "+got)
	})
	code, stdout, stderr := runShell(t, b, `curl -sS https://example.com/user -H "Authorization: Bearer $GITHUB_TOKEN"`)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if got != "Bearer "+valettest.RealKey {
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

// A risky call waits inside curl until the owner has decided, and runs once.
func TestCurlWaitsForApproval(t *testing.T) {
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl is not installed")
	}
	var calls atomic.Int32
	srv, b := startValet(t, func(w http.ResponseWriter, _ *http.Request) { calls.Add(1); w.WriteHeader(http.StatusNoContent) })
	srv.SetSecret(t, "GITHUB_TOKEN", valettest.RealKey, vault.Policy{AllowedHosts: []string{"example.com"}, ApprovalRoutes: []string{"DELETE /repos/*"}})
	const curl = `curl -sS -o /dev/null -w '%{http_code} %header{valet-error}' -X DELETE https://example.com/repos/app -H "Authorization: Bearer $GITHUB_TOKEN"`

	go srv.Decide(t, true)
	if code, stdout, stderr := runShell(t, b, curl); code != 0 || stdout != "204 " || calls.Load() != 1 {
		t.Errorf("approved: exit %d, output %q, %s, %d calls", code, stdout, stderr, calls.Load())
	}
	go srv.Decide(t, false)
	if _, stdout, _ := runShell(t, b, curl); stdout != "403 approval_denied" {
		t.Errorf("denied: output %q", stdout)
	}
	b.ApprovalWait = 50 * time.Millisecond
	if _, stdout, _ := runShell(t, b, strings.Replace(curl, "-o /dev/null", "", 1)); !strings.Contains(stdout, "approval apr_") || !strings.HasSuffix(stdout, "403 approval_timeout") {
		t.Errorf("no answer: output %q", stdout)
	}
	if calls.Load() != 1 {
		t.Errorf("%d calls reached the destination, want 1", calls.Load())
	}
}

// E4: nothing that the command can see holds a key, a token or a private key.
// privatePart is the "d" of the client's key, as it stands in its file.
func privatePart(t *testing.T, key *valet.Key) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "k.key")
	if err := key.Save(path); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		D string `json:"d"`
	}
	if err := json.Unmarshal(raw, &file); err != nil || len(file.D) < 40 {
		t.Fatalf("no private part in the key file (err %v)", err)
	}
	return file.D
}

func TestCommandSeesNoCredentials(t *testing.T) {
	key, err := valet.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	srv, b := startValetFor(t, key, func(http.ResponseWriter, *http.Request) {})
	code, stdout, stderr := runShell(t, b, `env; echo "args: $0 $*"; d=$(dirname "$SSL_CERT_FILE"); ls -la "$d"; cat "$d"/*; stat -c %a "$d" 2>/dev/null || stat -f %Lp "$d"`)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	secrets := []string{valettest.RealKey, "TESTONLY", "VALET_", "PRIVATE KEY", privatePart(t, key)}
	for _, r := range srv.Requests() {
		if token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "DPoP "); ok {
			secrets = append(secrets, token)
		}
	}
	if len(secrets) < 6 {
		t.Fatal("no request with an access token was seen")
	}
	for _, bad := range secrets {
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
