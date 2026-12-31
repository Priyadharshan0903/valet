package main

import (
	"bytes"
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Priyadharshan0903/valet/internal/valettest"
	valet "github.com/Priyadharshan0903/valet/sdk/go"
)

func TestRunCommand(t *testing.T) {
	srv := valettest.Start(t, func(http.ResponseWriter, *http.Request) {})
	home := t.TempDir()
	addKey := func(name string, register bool) {
		t.Helper()
		key, err := valet.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		if err := key.Save(filepath.Join(home, ".config", "valet", name+".key")); err != nil {
			t.Fatal(err)
		}
		if register {
			srv.Register(t, name, key.Public())
		}
	}
	run := func(args ...string) (int, string, string) {
		var out, errOut bytes.Buffer
		env := map[string]string{"VALET_URL": srv.URL, "HOME": home, "PATH": os.Getenv("PATH")}
		c := &cli{stdin: strings.NewReader(""), stdout: &out, stderr: &errOut, getenv: func(k string) string { return env[k] }}
		for k, v := range env {
			c.env = append(c.env, k+"="+v)
		}
		code := c.run(context.Background(), append([]string{"run"}, args...))
		return code, out.String(), errOut.String()
	}
	check := func(name string, wantCode int, wantErr string, args ...string) {
		t.Helper()
		if code, _, errOut := run(args...); code != wantCode || !strings.Contains(errOut, wantErr) {
			t.Errorf("%s: exit %d, stderr %q; want exit %d with %q", name, code, errOut, wantCode, wantErr)
		}
	}

	check("no command", 2, "needs a command")
	check("no key", 1, "valetctl client create", "--", "true")

	addKey("laptop", true)
	code, out, errOut := run("--", "sh", "-c", "env; exit 5")
	if code != 5 || !strings.Contains(out, "GITHUB_TOKEN={{secret:GITHUB_TOKEN}}") || strings.Contains(out, "VALET_") {
		t.Errorf("exit %d, output %s, stderr %s; want exit 5 and only placeholders", code, out, errOut)
	}
	check("command not found", 127, "cannot start", "--", "no-such-command-TESTONLY")

	addKey("stranger", false)
	check("several keys", 1, "--client: laptop, stranger", "--", "true")
	check("a named client", 0, "", "--client", "laptop", "--", "true")
	check("not registered", 1, "invalid_client", "--client", "stranger", "--", "true")
	check("no such key", 1, "there is no key", "--client", "missing", "--", "true")
	check("a path as the name", 1, "a client name uses", "--client", "../laptop", "--", "true")
}
