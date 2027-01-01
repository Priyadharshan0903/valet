package proxy

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Priyadharshan0903/valet/internal/api"
	"github.com/Priyadharshan0903/valet/internal/approval"
	"github.com/Priyadharshan0903/valet/internal/table"
	"github.com/Priyadharshan0903/valet/internal/vault"
)

func withApprovals(t *testing.T, upstream http.HandlerFunc) (*fixture, *approval.Store) {
	t.Helper()
	f := newFixture(t, upstream)
	f.h.Approvals = approval.New(table.New[approval.Approval](nil, approval.Table), table.New[approval.Open](nil, approval.Table), time.Now)
	return f, f.h.Approvals
}

func (f *fixture) sendWith(c request, ids ...string) *httptest.ResponseRecorder {
	f.t.Helper()
	body, err := json.Marshal(c)
	if err != nil {
		f.t.Fatal(err)
	}
	r := httptest.NewRequest("POST", "/v1/proxy", bytes.NewReader(body))
	r.Header.Set("Authorization", "DPoP "+testToken)
	for _, id := range ids {
		r.Header.Add(api.ApprovalHeader, id)
	}
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, r)
	return rec
}

// ask sends a request that has to wait and returns the approval's ID.
func (f *fixture) ask(c request) string {
	f.t.Helper()
	rec := f.sendWith(c)
	var out api.ApprovalPending
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != http.StatusAccepted || out.StatusURL != "/v1/approvals/"+out.ApprovalID {
		f.t.Fatalf("got %d %s, want 202 with an approval", rec.Code, rec.Body)
	}
	return out.ApprovalID
}

func risky() request {
	return request{
		Method: "DELETE", URL: "https://example.com/repos/app?force=1",
		Headers: map[string]string{"Authorization": "Bearer {{secret:GITHUB_TOKEN}}", "X-Reason": "cleanup"}, Body: `{"why":"ghp_TESTONLY1111111111111111"}`,
	}
}

func decide(t *testing.T, s *approval.Store, id string, yes bool) {
	t.Helper()
	if _, err := s.Decide(context.Background(), id, yes); err != nil {
		t.Fatal(err)
	}
}

func TestApprovedRequestRunsOnce(t *testing.T) {
	var auth atomic.Value
	f, store := withApprovals(t, func(w http.ResponseWriter, r *http.Request) {
		auth.Store(r.Header.Get("Authorization"))
		if r.Header.Get(api.ApprovalHeader) != "" {
			t.Error("the destination can see the approval")
		}
		w.WriteHeader(http.StatusNoContent)
	})
	var told []string
	f.h.Waiting = func(_ context.Context, client, method, host string) error {
		told = append(told, client+" "+method+" "+host)
		return errors.New("ntfy is down") // the request must still wait
	}
	id := f.ask(risky())
	if f.calls.Load() != 0 || len(told) != 1 || told[0] != "laptop DELETE example.com" {
		t.Fatalf("calls = %d, told = %q", f.calls.Load(), told)
	}
	if e := f.entries(); len(e) != 1 || e[0].Decision != "pending_approval" {
		t.Errorf("audit = %+v", e)
	}
	all, err := store.List(context.Background())
	if err != nil || len(all) != 1 {
		t.Fatal(all, err)
	}
	if a := all[0]; a.Query != "force=1" || a.Path != "/repos/app" || a.Body.Text != `{"why":"`+Redacted+`"}` ||
		a.Headers.Text != "Authorization: Bearer {{secret:GITHUB_TOKEN}}\nX-Reason: cleanup\n" || a.SecretNames[0] != "GITHUB_TOKEN" {
		t.Errorf("the owner sees %+v", a)
	}

	if rec := f.sendWith(risky(), id); !strings.Contains(rec.Body.String(), "approval_pending") {
		t.Errorf("before the decision: %d %s", rec.Code, rec.Body)
	}
	decide(t, store, id, true)

	// Two identical requests at the same moment, and one goes through.
	var ok atomic.Int32
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			if rec := f.sendWith(risky(), id); rec.Code == http.StatusOK {
				ok.Add(1)
			} else if !strings.Contains(rec.Body.String(), "approval_used") {
				t.Errorf("got %d %s", rec.Code, rec.Body)
			}
		})
	}
	wg.Wait()
	if ok.Load() != 1 || f.calls.Load() != 1 || auth.Load() != "Bearer "+githubKey {
		t.Errorf("%d went through, %d calls, key %q", ok.Load(), f.calls.Load(), auth.Load())
	}
	if strings.Contains(f.logs.String(), "TESTONLY") {
		t.Error("the log holds a part of the body")
	}
}

// A client can write something that looks like the start of a key. It must not hide
// the rest of the request from the owner without a word.
func TestOwnerIsToldWhatIsHidden(t *testing.T) {
	const fake = "-----BEGIN PRIVATE KEY-----"
	f, store := withApprovals(t, hello)
	c := risky()
	c.URL = "https://example.com/repos/app?note=" + fake + "&force=1"
	c.Headers = map[string]string{"Authorization": "Bearer {{secret:GITHUB_TOKEN}}", "A-Note": fake, "X-Account": "someone-else"}
	c.Body = `{"note":"` + fake + `","permission":"admin"}`
	f.ask(c)
	all, err := store.List(context.Background())
	if err != nil || len(all) != 1 {
		t.Fatal(all, err)
	}
	a := all[0]
	if !a.Body.Cut || a.Body.Size != len(c.Body) {
		t.Errorf("the body hides a part and does not say so: %+v", a.Body)
	}
	if !a.Headers.Cut || !strings.Contains(a.Headers.Text, "X-Account: someone-else") {
		t.Errorf("one header hides another: %+v", a.Headers)
	}
	if a.Query != "note="+Redacted+"&force=1" {
		t.Errorf("one parameter hides another: %q", a.Query)
	}
}

func TestPathThatTheOwnerSees(t *testing.T) {
	mask := newRedactor(nil).string
	for path, want := range map[string]string{
		"/repos/app":               "/repos/app",
		"/repos/a%E2%80%AEb%3Fc=1": "/repos/a%E2%80%AEb%3Fc=1", // as it is sent: neither turned around nor a query
		"/a%E2%80%AEb%3Fc/ghp_TESTONLY1111111111111111/d":     "/a%E2%80%AEb%3Fc/" + Redacted + "/d",
		"/x%E2%80%AEghp_TESTONLY11111111%31111111%3Fa/d":      "/" + Redacted + "/d",
		"/-----BEGIN%20PRIVATE%20KEY-----/repos/someone-else": "/" + Redacted + "/repos/someone-else",
	} {
		if got := approval.PreviewPath(path, Redacted, mask); got != want {
			t.Errorf("%s: the owner sees %q, want %q", path, got, want)
		}
	}
}

func TestAnyChangeAfterApprovalIsRefused(t *testing.T) {
	f, store := withApprovals(t, hello)
	id := f.ask(risky())
	decide(t, store, id, true)
	for name, change := range map[string]func(*request){
		"path":         func(r *request) { r.URL = "https://example.com/repos/other?force=1" },
		"query":        func(r *request) { r.URL = "https://example.com/repos/app?force=2" },
		"header value": func(r *request) { r.Headers["X-Reason"] = "x" },
		"new header":   func(r *request) { r.Headers["X-Other"] = "" },
		"body":         func(r *request) { r.Body += " " },
		"method":       func(r *request) { r.Method, r.URL = "GET", "https://example.com/user" },
	} {
		c := risky()
		c.Headers = maps.Clone(c.Headers)
		change(&c)
		if rec := f.sendWith(c, id); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "approval_mismatch") {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
	if rec := f.sendWith(risky(), id, id); rec.Code != http.StatusBadRequest {
		t.Errorf("two approvals: %d", rec.Code)
	}
	if rec := f.sendWith(risky(), "apr_MADEUP"); rec.Code != http.StatusNotFound {
		t.Errorf("a made up approval: %d", rec.Code)
	}
	if f.calls.Load() != 0 {
		t.Fatalf("%d requests went out", f.calls.Load())
	}
	if rec := f.sendWith(risky(), id); rec.Code != http.StatusOK {
		t.Errorf("the approved request itself: %d %s", rec.Code, rec.Body)
	}
}

// Everything is checked again on the second try, and a refusal there does not
// spend the approval.
func TestPolicyIsCheckedAgain(t *testing.T) {
	f, store := withApprovals(t, hello)
	id := f.ask(risky())
	decide(t, store, id, true)
	f.set("GITHUB_TOKEN", githubKey, vault.Policy{AllowedHosts: []string{"example.com"}, AllowedRoutes: []string{"GET /user"}})
	if rec := f.sendWith(risky(), id); !strings.Contains(rec.Body.String(), "route_not_allowed") || f.calls.Load() != 0 {
		t.Errorf("after the owner closed the route: %d %s", rec.Code, rec.Body)
	}
}

func TestApprovalIsSpentEvenIfTheDestinationFails(t *testing.T) {
	f, store := withApprovals(t, func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) })
	id := f.ask(risky())
	decide(t, store, id, true)
	if rec := f.sendWith(risky(), id); rec.Code != http.StatusBadGateway {
		t.Errorf("the destination hung up: %d %s", rec.Code, rec.Body)
	}
	if rec := f.sendWith(risky(), id); !strings.Contains(rec.Body.String(), "approval_used") {
		t.Errorf("a second try: %d %s", rec.Code, rec.Body)
	}
}
