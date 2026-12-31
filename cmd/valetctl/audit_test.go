package main

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Priyadharshan0903/valet/internal/audit"
	"github.com/Priyadharshan0903/valet/internal/clients"
)

func (f *fixture) entry(id, client string, age time.Duration, decision string, status int, latency int64) {
	f.t.Helper()
	err := f.audit.Write(context.Background(), audit.Entry{
		ID: id, Time: time.Now().Add(-age), ClientID: client, ClientName: "laptop", SecretNames: []string{"GITHUB_TOKEN"},
		Method: "GET", Host: "api.github.com", Path: "/" + id, Decision: decision, UpstreamStatus: status, LatencyMS: latency,
	})
	if err != nil {
		f.t.Fatal(err)
	}
}

func TestAuditTail(t *testing.T) {
	f := newFixture(t)
	if _, _, stderr := f.run("", "audit", "tail"); !strings.Contains(stderr, "No requests yet") {
		t.Errorf("an empty log prints %q", stderr)
	}
	pub, _, _ := ed25519.GenerateKey(nil)
	c, err := f.clients.Create(context.Background(), "laptop", pub, clients.Scope{})
	if err != nil {
		t.Fatal(err)
	}
	f.entry("one", c.ID, 3*time.Minute, audit.Allowed, 200, 5)
	f.entry("two", "cli_other", 2*time.Minute, audit.Denied("route_not_allowed"), 0, 5)
	f.entry("three", c.ID, time.Minute, audit.Allowed, 0, 5)

	lines := strings.Split(strings.TrimSpace(f.mustRun("", "audit", "tail")), "\n")
	if len(lines) != 3 {
		t.Fatalf("got %q, want 3 lines", lines)
	}
	wantContains(t, lines[0], "laptop", "allowed: 200", "GET api.github.com/one", "[GITHUB_TOKEN]")
	wantContains(t, lines[1], "denied: route_not_allowed", "/two")
	wantContains(t, lines[2], "allowed: no answer", "/three")

	if out := f.mustRun("", "audit", "tail", "--client", "laptop"); strings.Contains(out, "/two") || strings.Count(out, "\n") != 2 {
		t.Errorf("--client laptop prints %q", out)
	}
	if out := f.mustRun("", "audit", "tail", "--lines", "1"); strings.Count(out, "\n") != 1 || !strings.Contains(out, "/three") {
		t.Errorf("--lines 1 prints %q", out)
	}
	for _, tt := range []struct {
		args []string
		code int
	}{{[]string{"audit"}, 2}, {[]string{"audit", "tail", "extra"}, 2}, {[]string{"audit", "tail", "--lines", "201"}, 2}, {[]string{"audit", "tail", "--client", "nobody"}, 1}} {
		if code, _, _ := f.run("", tt.args...); code != tt.code {
			t.Errorf("%v: exit %d, want %d", tt.args, code, tt.code)
		}
	}
}

// Following prints each request once, in order, even if more than one page
// arrives between two looks.
func TestAuditFollow(t *testing.T) {
	f := newFixture(t)
	f.entry("old", "cli_a", time.Hour, audit.Allowed, 200, 5)
	r, w := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	c := &cli{stdout: w, stderr: io.Discard, poll: 5 * time.Millisecond, getenv: func(k string) string { return map[string]string{"VALET_URL": f.url}[k] }}
	var wg sync.WaitGroup
	wg.Go(func() {
		if code := c.run(ctx, []string{"audit", "tail", "--follow"}); code != 0 {
			t.Errorf("exit %d, want 0", code)
		}
		_ = w.Close()
	})
	next := func(want string) {
		t.Helper()
		line := make([]byte, 0, 200)
		for b := make([]byte, 1); ; {
			if _, err := r.Read(b); err != nil {
				t.Fatal(err)
			}
			if b[0] == '\n' {
				break
			}
			line = append(line, b[0])
		}
		if !strings.Contains(string(line), want) {
			t.Fatalf("got %q, want %q", line, want)
		}
	}
	next("/old")
	f.entry("running", "cli_a", 0, audit.Allowed, 0, 0) // not shown before it has a result
	f.entry("new", "cli_a", -time.Millisecond, audit.Allowed, 201, 5)
	next("/new")
	for i := range auditPageSize + 50 {
		f.entry(fmt.Sprintf("burst%03d", i), "cli_a", -time.Second-time.Duration(i)*time.Millisecond, audit.Allowed, 200, 5)
	}
	for i := range auditPageSize + 50 {
		next(fmt.Sprintf("/burst%03d", i))
	}
	cancel()
	go func() { _, _ = io.Copy(io.Discard, r) }()
	wg.Wait()
}
