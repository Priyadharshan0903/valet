package main

import (
	"bytes"
	"context"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Priyadharshan0903/valet/internal/problem"
	valet "github.com/Priyadharshan0903/valet/sdk/go"
)

// clientFixture is a fixture with its own home directory.
type clientFixture struct {
	*fixture
	home string
}

func (f *clientFixture) run(args ...string) (int, string, string) {
	f.t.Helper()
	var out, errOut bytes.Buffer
	c := &cli{
		stdin: strings.NewReader(""), stdout: &out, stderr: &errOut,
		getenv: func(k string) string { return map[string]string{"VALET_URL": f.url, "HOME": f.home}[k] },
	}
	code := c.run(context.Background(), args)
	return code, out.String(), errOut.String()
}

func TestClientCommands(t *testing.T) {
	f := &clientFixture{fixture: newFixture(t), home: t.TempDir()}
	keyFile := filepath.Join(f.home, ".config", "valet", "laptop.key")

	code, out, errOut := f.run("client", "create", "laptop", "--secrets", "GITHUB_TOKEN, STRIPE_KEY", "--routes", "GET /user", "--rate-limit", "30")
	if code != 0 {
		t.Fatalf("create: exit %d: %s", code, errOut)
	}
	wantContains(t, out, "laptop created (cli_", keyFile, "GITHUB_TOKEN, STRIPE_KEY")

	for path, want := range map[string]fs.FileMode{keyFile: 0o600, filepath.Dir(keyFile): 0o700} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != want {
			t.Errorf("%s has mode %v (err %v), want %v", path, info.Mode().Perm(), err, want)
		}
	}
	key, err := valet.LoadKey(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	_, out, _ = f.run("client", "list")
	wantContains(t, out, "laptop", "active", "GITHUB_TOKEN,STRIPE_KEY", "GET /user", "30", key.ClientID())

	// The key file is never overwritten, not even after a revoke.
	before, _ := os.ReadFile(keyFile)
	if code, _, errOut := f.run("client", "create", "laptop", "--secrets", "A"); code != 1 || !strings.Contains(errOut, "never overwrites") {
		t.Errorf("exit %d, %s", code, errOut)
	}
	if code, out, _ := f.run("client", "revoke", "laptop"); code != 0 || !strings.Contains(out, "revoked") {
		t.Errorf("revoke: exit %d, %s", code, out)
	}
	if code, _, _ := f.run("client", "revoke", "laptop"); code != 1 {
		t.Errorf("revoking twice: exit %d, want 1", code)
	}
	if after, _ := os.ReadFile(keyFile); !bytes.Equal(before, after) {
		t.Error("the key file changed")
	}
	if strings.Contains(f.logs.String(), string(before)) {
		t.Error("the private key reached the server logs")
	}
}

func TestClientCreateFailures(t *testing.T) {
	f := &clientFixture{fixture: newFixture(t), home: t.TempDir()}
	for _, tt := range []struct {
		name string
		args []string
		code int
		want string
	}{
		{"path as a name", []string{"client", "create", "../evil", "--secrets", "A"}, 1, "lowercase letters"},
		{"no secrets", []string{"client", "create", "laptop"}, 2, "needs --secrets"},
		{"no name", []string{"client", "create", "--secrets", "A"}, 2, "needs a name"},
		{"refused by the server", []string{"client", "create", "laptop", "--secrets", "lower"}, 1, "invalid_scope"},
	} {
		if code, _, errOut := f.run(tt.args...); code != tt.code || !strings.Contains(errOut, tt.want) {
			t.Errorf("%s: exit %d, %q; want exit %d with %q", tt.name, code, errOut, tt.code, tt.want)
		}
	}
	// A key that was not registered is not left behind.
	if left, _ := filepath.Glob(filepath.Join(f.home, ".config", "valet", "*")); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

// The key goes only if Valet has certainly not registered it. Otherwise a lost
// answer would leave a client that nobody has the key for.
func TestClientCreateKeepsTheKeyIfUnsure(t *testing.T) {
	for _, tt := range []struct {
		name string
		h    http.HandlerFunc
		want int // key files
	}{
		{"the answer is cut off", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "100")
			_, _ = io.WriteString(w, "{")
		}, 1},
		{"Valet failed", func(w http.ResponseWriter, _ *http.Request) {
			problem.Write(w, problem.New(http.StatusInternalServerError, "internal", "Something broke."))
		}, 1},
		{"Valet said no", func(w http.ResponseWriter, _ *http.Request) {
			problem.Write(w, problem.New(http.StatusConflict, "client_exists", "Taken."))
		}, 0},
		{"Valet is not running", nil, 0},
	} {
		srv := httptest.NewServer(tt.h)
		if tt.h == nil {
			srv.Close()
		}
		defer srv.Close()
		f := &clientFixture{fixture: &fixture{t: t, url: srv.URL}, home: t.TempDir()}
		code, _, errOut := f.run("client", "create", "laptop", "--secrets", "A")
		left, _ := filepath.Glob(filepath.Join(f.home, ".config", "valet", "*"))
		if code != 1 || len(left) != tt.want || (tt.want == 1) != strings.Contains(errOut, "client list") {
			t.Errorf("%s: exit %d, %d keys left, %q", tt.name, code, len(left), errOut)
		}
	}
}

func TestRevokeMeansEveryClientWithTheName(t *testing.T) {
	var revoked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			_, _ = io.WriteString(w, `[{"client_id":"cli_1","name":"laptop","status":"active"},{"client_id":"cli_2","name":"laptop","status":"active"},
				{"client_id":"cli_3","name":"laptop","status":"disabled"},{"client_id":"cli_4","name":"phone","status":"active"}]`)
			return
		}
		revoked = append(revoked, r.URL.Path)
		_, _ = io.WriteString(w, "{}")
	}))
	defer srv.Close()
	f := &clientFixture{fixture: &fixture{t: t, url: srv.URL}, home: t.TempDir()}
	want := []string{"/cli/admin/clients/cli_1/revoke", "/cli/admin/clients/cli_2/revoke"}
	if code, _, errOut := f.run("client", "revoke", "laptop"); code != 0 || !slices.Equal(revoked, want) {
		t.Errorf("exit %d, %q, revoked %v, want %v", code, errOut, revoked, want)
	}
}
