package server_test

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/cookiejar"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Priyadharshan0903/valet/internal/approval"
	"github.com/Priyadharshan0903/valet/internal/audit"
	"github.com/Priyadharshan0903/valet/internal/login/logintest"
	"github.com/Priyadharshan0903/valet/internal/valettest"
)

// The dashboard's calls, recorded from web/src/api/http.ts by "npm run contract".
type recorded struct {
	Name  string
	Calls []struct {
		Method, Path string
		Body         jsontext.Value
		Answer       any
	}
}

// oldRevision is that of an existing secret, 0 is for a new one.
var oldRevision = regexp.MustCompile(`"revision": *[1-9][0-9]*`)

// Every call of the dashboard must work on the real API, and every answer must
// have the fields that the dashboard's types promise, no more and no less.
func TestDashboardContract(t *testing.T) {
	raw, err := os.ReadFile("../../web/contract.json")
	if err != nil {
		t.Fatal(err)
	}
	var examples []recorded
	if err := json.Unmarshal(raw, &examples, json.MatchCaseInsensitiveNames(true)); err != nil {
		t.Fatal(err)
	}

	const dashboard = "http://localhost:5173"
	srv := valettest.StartDashboard(t, "127.0.0.1:0", dashboard)
	b := signIn(t, srv, dashboard)
	key := logintest.NewKey(t, "localhost", dashboard)
	now := time.Now()
	today := now.In(time.FixedZone("Asia/Kolkata", 5*3600+1800)).Format(time.DateOnly)
	err = srv.Audit.Write(context.Background(), audit.Entry{
		ID: "req_1", Time: now, ClientID: "cli_kPrK_qmxVWaYVA9w", ClientName: "laptop", SecretNames: []string{"GITHUB_TOKEN"},
		Method: "GET", Host: "api.github.com", Path: "/user", Decision: "allowed", UpstreamStatus: 200, LatencyMS: 12, SourceIP: "192.0.2.1",
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, e := range examples {
		var last []byte // the answer to the call before, for passkey prompts
		for _, c := range e.Calls {
			body := string(c.Body)
			switch {
			case strings.Contains(body, `"CREDENTIAL"`) && e.Name == "addPasskey":
				body = strings.Replace(body, `"CREDENTIAL"`, string(key.Create(t, last)), 1)
			case strings.Contains(body, `"CREDENTIAL"`):
				body = strings.Replace(body, `"CREDENTIAL"`, string(key.Get(t, last)), 1)
			case strings.Contains(body, `"CODE"`):
				body = strings.Replace(body, "CODE", enrollCode(t, srv), 1)
			}
			if oldRevision.MatchString(body) {
				list, err := srv.Secrets.List(context.Background())
				if err != nil || len(list) != 1 {
					t.Fatalf("%d secrets, want 1 (err %v)", len(list), err)
				}
				body = oldRevision.ReplaceAllString(body, fmt.Sprintf(`"revision": %d`, list[0].Revision))
			}
			path := strings.Replace(c.Path, "2026-01-02", today, 1)
			if strings.Contains(path, "APPROVAL") {
				a, err := srv.Approvals.Create(context.Background(), approval.Approval{ClientID: "cli_a", SecretNames: []string{"A"}})
				if err != nil {
					t.Fatal(err)
				}
				path = strings.Replace(path, "APPROVAL", a.ID, 1)
			}
			status, got := b.do(c.Method, path, body)
			if status < 200 || status > 299 {
				t.Fatalf("%s: %s %s answered %d %s", e.Name, c.Method, c.Path, status, got)
			}
			if bytes.Contains(got, []byte("ghp_TESTONLY")) {
				t.Errorf("%s: the answer has the secret value: %s", e.Name, got)
			}
			last = got
			if c.Answer == "ANY" {
				continue
			}
			var answer any
			if len(got) > 0 {
				if err := json.Unmarshal(got, &answer); err != nil {
					t.Fatal(err)
				}
			} else if c.Answer != nil {
				t.Errorf("%s: the answer is empty, the dashboard expects %v", e.Name, c.Answer)
			}
			for _, difference := range compare(c.Answer, answer, "$") {
				t.Errorf("%s: %s", e.Name, difference)
			}
		}
	}
	if len(examples) < 15 {
		t.Errorf("only %d calls were recorded", len(examples))
	}
}

// compare returns how got differs in shape from want. A null in want fits
// everything, because an example shows only one of the possible values.
func compare(want, got any, at string) []string {
	if want == nil {
		return nil
	}
	if a, b := fmt.Sprintf("%T", want), fmt.Sprintf("%T", got); a != b {
		return []string{fmt.Sprintf("%s is %s in the API, but the dashboard expects %s", at, b, a)}
	}
	var out []string
	switch want := want.(type) {
	case map[string]any:
		got := got.(map[string]any)
		for _, k := range slices.Sorted(maps.Keys(want)) {
			if _, ok := got[k]; !ok {
				out = append(out, fmt.Sprintf("%s.%s is missing in the API", at, k))
			}
			out = append(out, compare(want[k], got[k], at+"."+k)...)
		}
		for _, k := range slices.Sorted(maps.Keys(got)) {
			if _, ok := want[k]; !ok {
				out = append(out, fmt.Sprintf("%s.%s is not in the dashboard's types", at, k))
			}
		}
	case []any:
		got := got.([]any)
		if len(want) > 0 && len(got) == 0 {
			return []string{at + " is empty, so it was not compared"}
		}
		for i := range got {
			if len(want) > 0 {
				out = append(out, compare(want[0], got[i], fmt.Sprintf("%s[%d]", at, i))...)
			}
		}
	}
	return out
}

func TestCompareFindsDrift(t *testing.T) {
	for _, tt := range []struct {
		want, got string
		differs   bool
	}{
		{`{"a":1,"b":null}`, `{"a":2,"b":"x"}`, false},
		{`{"a":1}`, `{"b":1}`, true},
		{`{"a":1}`, `{"a":1,"b":1}`, true},
		{`{"a":1}`, `{"a":"1"}`, true},
		{`[{"a":1}]`, `[{"a":1},{"a":true}]`, true},
		{`[1]`, `[]`, true},
		{`{"a":1}`, `{"a":null}`, true},
		{`{"a":{"b":1}}`, `null`, true},
		{`[1]`, `[null]`, true},
	} {
		var want, got any
		if json.Unmarshal([]byte(tt.want), &want) != nil || json.Unmarshal([]byte(tt.got), &got) != nil {
			t.Fatal("bad test")
		}
		if d := compare(want, got, "$"); (len(d) > 0) != tt.differs {
			t.Errorf("%s and %s: %q", tt.want, tt.got, d)
		}
	}
}

// browser is a signed-in dashboard, without the page.
type browser struct {
	t      *testing.T
	base   string
	origin string
	csrf   string
	http   *http.Client
}

func signIn(t *testing.T, srv *valettest.Server, dashboard string) *browser {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	b := &browser{t: t, base: srv.URL, origin: dashboard, http: &http.Client{Jar: jar, CheckRedirect: func(r *http.Request, _ []*http.Request) error {
		if strings.HasPrefix(r.URL.String(), dashboard) {
			return http.ErrUseLastResponse // nothing listens there in this test
		}
		return nil
	}}}
	if status, _ := b.do("GET", "/auth/github/login", ""); status != http.StatusFound {
		t.Fatalf("signing in answered %d", status)
	}
	var session struct {
		CSRF string `json:"csrf_token"`
	}
	if status, raw := b.do("GET", "/admin/session", ""); status != http.StatusOK || json.Unmarshal(raw, &session) != nil {
		t.Fatalf("the session answered %d %s", status, raw)
	}
	b.csrf = session.CSRF
	return b
}

func (b *browser) do(method, path, body string) (int, []byte) {
	b.t.Helper()
	r, err := http.NewRequest(method, b.base+path, strings.NewReader(body))
	if err != nil {
		b.t.Fatal(err)
	}
	if b.origin != "" { // valetctl sends neither
		r.Header.Set("Origin", b.origin)
		r.Header.Set("X-CSRF-Token", b.csrf)
	}
	resp, err := b.http.Do(r)
	if err != nil {
		b.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		b.t.Fatal(err)
	}
	return resp.StatusCode, raw
}

// enrollCode does what valetctl admin passkey-enroll does.
func enrollCode(t *testing.T, srv *valettest.Server) string {
	t.Helper()
	resp, err := http.Post(srv.URL+"/cli/admin/passkeys/code", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out struct {
		Code string `json:"code"`
	}
	if err := json.UnmarshalRead(resp.Body, &out); err != nil || out.Code == "" {
		t.Fatalf("no enrolment code: %d %v", resp.StatusCode, err)
	}
	return out.Code
}
