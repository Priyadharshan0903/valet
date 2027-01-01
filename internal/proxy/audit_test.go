package proxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Priyadharshan0903/valet/internal/audit"
	"github.com/Priyadharshan0903/valet/internal/dynamo/dynamotest"
	"github.com/Priyadharshan0903/valet/internal/ssrf"
	"github.com/Priyadharshan0903/valet/internal/ssrf/ssrftest"
)

func (f *fixture) entries() []audit.Entry {
	f.t.Helper()
	p, err := f.audit.List(context.Background(), audit.Filter{}, "", 200)
	if err != nil {
		f.t.Fatal(err)
	}
	return p.Entries
}

// entryOf sends a request, checks that it left exactly one entry and returns it.
func (f *fixture) entryOf(c request) audit.Entry {
	f.t.Helper()
	id := f.send(c).Header().Get("Valet-Request-Id")
	found := slices.DeleteFunc(f.entries(), func(e audit.Entry) bool { return e.ID != id })
	if len(found) != 1 {
		f.t.Fatalf("the request wrote %d entries, want 1", len(found))
	}
	return found[0]
}

func TestEveryDecisionIsRecordedOnce(t *testing.T) {
	f := newFixture(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusCreated) })
	get := func(url string) request {
		return request{Method: "GET", URL: url, Headers: bearer("GITHUB_TOKEN")}
	}
	github := []string{"GITHUB_TOKEN"}
	tests := []struct {
		name string
		req  request
		want audit.Entry
	}{
		{"allowed", get("https://example.com/user?token=TESTONLY-query#x"), audit.Entry{Method: "GET", Host: "example.com", Path: "/user", SecretNames: github, Decision: audit.Allowed, UpstreamStatus: 201}},
		{"route", get("https://example.com/admin"), audit.Entry{Method: "GET", Host: "example.com", Path: "/admin", SecretNames: github, Decision: "denied:route_not_allowed"}},
		{"host", get("https://other.example/user"), audit.Entry{Method: "GET", Host: "other.example", Path: "/user", SecretNames: github, Decision: "denied:host_not_allowed"}},
		{"approval", request{Method: "DELETE", URL: "https://example.com/repos/app", Headers: bearer("GITHUB_TOKEN")}, audit.Entry{Method: "DELETE", Host: "example.com", Path: "/repos/app", SecretNames: github, Decision: "denied:approval_required"}},
		{"unknown secret", request{Method: "GET", URL: "https://example.com", Headers: bearer("NOPE")}, audit.Entry{Method: "GET", Host: "example.com", Path: "/", SecretNames: []string{"NOPE"}, Decision: "denied:secret_not_permitted"}},
		{"no placeholder", request{Method: "GET", URL: "https://example.com/user"}, audit.Entry{Method: "GET", Host: "example.com", Path: "/user", SecretNames: []string{}, Decision: "denied:no_placeholder"}},
		{"placeholder in the host", get("https://{{secret:GITHUB_TOKEN}}.example.com/"), audit.Entry{Method: "GET", SecretNames: []string{}, Decision: "denied:placeholder_location_denied"}},
		{"a key in the path", get("https://example.com/x/%67" + githubKey[1:]), audit.Entry{Method: "GET", Host: "example.com", Path: "/x/" + Redacted, SecretNames: github, Decision: "denied:route_not_allowed"}},
		{"bad method", request{Method: "TRACE TESTONLY", URL: "https://example.com/user"}, audit.Entry{Host: "example.com", Path: "/user", SecretNames: []string{}, Decision: "denied:invalid_request"}},
		{"huge URL", get("https://example.com/" + strings.Repeat("a", maxURL)), audit.Entry{SecretNames: []string{}, Decision: "denied:invalid_request"}},
		{"IP address", get("https://169.254.169.254/latest"), audit.Entry{Method: "GET", Host: "169.254.169.254", Path: "/latest", SecretNames: github, Decision: "denied:destination_not_allowed"}},
		{"a real key in the path", request{Method: "GET", URL: "https://example.com/bot" + githubKey + "/x", Headers: bearer("OPEN_KEY")}, audit.Entry{Method: "GET", Host: "example.com", Path: "/bot" + Redacted + "/x", SecretNames: []string{"OPEN_KEY"}, Decision: audit.Allowed, UpstreamStatus: 201}},
	}
	for _, tt := range tests {
		got := f.entryOf(tt.req)
		if got.ID == "" || time.Since(got.Time) > time.Minute || got.LatencyMS < 1 {
			t.Errorf("%s: ID %q, time %v, latency %d", tt.name, got.ID, got.Time, got.LatencyMS)
		}
		tt.want.ClientID, tt.want.ClientName, tt.want.SourceIP = "cli_test", "laptop", "192.0.2.1"
		got.ID, got.Time, got.LatencyMS = "", time.Time{}, 0
		if !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%s:\ngot  %+v\nwant %+v", tt.name, got, tt.want)
		}
	}
	for _, want := range []string{"request_id=", "client_id=cli_test", "decision=allowed", "decision=denied:route_not_allowed", "latency_ms="} {
		if !strings.Contains(f.logs.String(), want) {
			t.Errorf("the log has no %s", want)
		}
	}
	if strings.Contains(f.logs.String(), "TESTONLY") {
		t.Errorf("the log holds a secret: %s", f.logs)
	}
}

func TestDestinationFailuresAreRecorded(t *testing.T) {
	f := newFixture(t, func(w http.ResponseWriter, _ *http.Request) { w.Header().Set("Content-Encoding", "br") })
	req := request{Method: "GET", URL: "https://example.com/user", Headers: bearer("GITHUB_TOKEN")}
	if e := f.entryOf(req); e.Decision != audit.Allowed || e.UpstreamStatus != 0 {
		t.Errorf("an answer that cannot be scanned: %+v", e)
	}
	// The guard learns the address only after the request was let through.
	f.h.transport = ssrf.New(ssrf.Config{Log: f.h.Log, Resolver: ssrftest.Resolver("10.0.0.1")})
	if e := f.entryOf(req); e.Decision != "denied:destination_not_allowed" {
		t.Errorf("a host with an internal address: %+v", e)
	}
}

func TestNoRecordMeansNoRequest(t *testing.T) {
	f := newFixture(t, hello)
	f.h.Audit = audit.New(dynamotest.Down(), audit.Table, time.Now)
	rec := f.send(request{Method: "GET", URL: "https://example.com/user", Headers: bearer("GITHUB_TOKEN")})
	if rec.Code != http.StatusInternalServerError || f.calls.Load() != 0 {
		t.Fatalf("status %d and %d calls to the destination, want 500 and none", rec.Code, f.calls.Load())
	}
}

func TestStrangersAreOnlyLogged(t *testing.T) {
	f := newFixture(t, hello)
	r := httptest.NewRequest("POST", "/v1/proxy", strings.NewReader("{}"))
	r.Header.Set("X-Forwarded-For", "198.51.100.9")
	f.h.ServeHTTP(httptest.NewRecorder(), r)
	if n := len(f.entries()); n != 0 {
		t.Errorf("a stranger wrote %d audit entries", n)
	}
	if out := f.logs.String(); !strings.Contains(out, "decision=denied:invalid_token") || !strings.Contains(out, "source_ip=192.0.2.1") || strings.Contains(out, "198.51.100.9") {
		t.Errorf("log = %s", out)
	}
}

func TestBurstIsLimited(t *testing.T) {
	f := newFixture(t, hello)
	const burst = rateLimit + 30
	var limited atomic.Int32
	var wg sync.WaitGroup
	slots := make(chan struct{}, 20)
	for range burst {
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			rec := f.send(request{Method: "GET", URL: "https://example.com/user", Headers: bearer("GITHUB_TOKEN")})
			if rec.Code == http.StatusTooManyRequests && rec.Header().Get("Retry-After") != "" {
				limited.Add(1)
			}
		})
	}
	wg.Wait()
	if n := limited.Load(); n != burst-rateLimit || n+f.calls.Load() != burst {
		t.Errorf("%d limited and %d forwarded, of %d", n, f.calls.Load(), burst)
	}
	denied := slices.DeleteFunc(f.entries(), func(e audit.Entry) bool { return e.Decision != "denied:rate_limited" })
	if len(denied) != int(limited.Load()) {
		t.Errorf("%d entries for %d limited requests", len(denied), limited.Load())
	}
}
