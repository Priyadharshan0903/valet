package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestRunCommand(t *testing.T) {
	const token = "dev-TESTONLY-token-000000000000000000"
	valet := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"status":401,"code":"invalid_token","title":"Unauthorized","detail":"A valid access token is required."}`))
			return
		}
		_, _ = w.Write([]byte(`[{"name":"GITHUB_TOKEN","placeholder":"{{secret:GITHUB_TOKEN}}","allowed_hosts":["api.github.com"],"allowed_routes":[],"allowed_in":["headers"],"example":""}]`))
	}))
	defer valet.Close()

	run := func(token string, args ...string) (int, string, string) {
		var out, errOut bytes.Buffer
		env := map[string]string{"VALET_URL": valet.URL, "VALET_DEV_CLIENT_TOKEN": token, "PATH": os.Getenv("PATH")}
		c := &cli{stdin: strings.NewReader(""), stdout: &out, stderr: &errOut, getenv: func(k string) string { return env[k] }}
		for k, v := range env {
			c.env = append(c.env, k+"="+v)
		}
		code := c.run(context.Background(), append([]string{"run"}, args...))
		return code, out.String(), errOut.String()
	}

	code, out, errOut := run(token, "--", "sh", "-c", "env; exit 5")
	if code != 5 || !strings.Contains(out, "GITHUB_TOKEN={{secret:GITHUB_TOKEN}}") || strings.Contains(out, "VALET_") {
		t.Errorf("exit %d, output %s, stderr %s; want exit 5 and only placeholders", code, out, errOut)
	}
	if code, _, _ := run(token, "--", "sh", "-c", "exit 0"); code != 0 {
		t.Errorf("exit %d, want 0", code)
	}
	for _, tt := range []struct {
		name, token string
		args        []string
		wantCode    int
		wantErr     string
	}{
		{"no command", token, nil, 2, "needs a command"},
		{"no token", "", []string{"--", "true"}, 1, "VALET_DEV_CLIENT_TOKEN"},
		{"wrong token", "wrong", []string{"--", "true"}, 1, "invalid_token"},
		{"command not found", token, []string{"--", "no-such-command-TESTONLY"}, 127, "cannot start"},
	} {
		if code, _, errOut := run(tt.token, tt.args...); code != tt.wantCode || !strings.Contains(errOut, tt.wantErr) {
			t.Errorf("%s: exit %d, stderr %q; want exit %d with %q", tt.name, code, errOut, tt.wantCode, tt.wantErr)
		}
	}
}
