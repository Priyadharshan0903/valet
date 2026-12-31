package main

import (
	"bytes"
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
