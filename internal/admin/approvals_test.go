package admin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Priyadharshan0903/valet/internal/approval"
	"github.com/Priyadharshan0903/valet/internal/table"
)

func TestApprovals(t *testing.T) {
	x := newHarness(t)
	store := approval.New(table.New[approval.Approval](nil, approval.Table), table.New[approval.Open](nil, approval.Table), time.Now)
	ask := func() string {
		t.Helper()
		a, err := store.Create(context.Background(), approval.Approval{
			ClientID: "cli_a", ClientName: "laptop", RequestHash: "HASH", SecretNames: []string{"A"}, Method: "DELETE",
			Host: "example.com", Path: "/x", Query: "q=1",
			Headers: approval.Preview{Text: "Stripe-Account: acct_1\n"}, Body: approval.Preview{Text: "hello", Size: 9000, Cut: true},
		})
		if err != nil {
			t.Fatal(err)
		}
		return a.ID
	}
	id := ask()

	// valetctl has no approvals at all, because it cannot check a passkey (H2).
	for _, route := range []string{"GET /approvals", "POST /approvals/" + id + "/approve", "POST /approvals/" + id + "/deny"} {
		method, path, _ := strings.Cut(route, " ")
		if rec := x.do(method, path, ""); rec.Code != http.StatusNotFound {
			t.Errorf("%s for valetctl: %d", route, rec.Code)
		}
	}

	x.h = x.api.Dashboard(noPasskey, store)
	rec := x.do("GET", "/approvals", "")
	for _, want := range []string{`"approval_id":"` + id, `"query":"q=1"`, `"headers":"Stripe-Account: acct_1\n","headers_cut":false`, `"body":"hello","body_size":9000,"body_cut":true`, `"status":"pending"`} {
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), want) {
			t.Errorf("list: %d %s, want %s", rec.Code, rec.Body, want)
		}
	}
	if strings.Contains(rec.Body.String(), "HASH") {
		t.Error("the list shows the hash")
	}
	want := func(rec *httptest.ResponseRecorder, status int, part string) {
		t.Helper()
		if rec.Code != status || !strings.Contains(rec.Body.String(), part) {
			t.Errorf("got %d %s, want %d %s", rec.Code, rec.Body, status, part)
		}
	}
	want(x.do("POST", "/approvals/"+id+"/approve", ""), http.StatusForbidden, "passkey_required")
	want(x.do("POST", "/approvals/"+id+"/deny", ""), http.StatusOK, `"status":"denied"`)

	x.h = x.api.Dashboard(NoStepUp, store)
	want(x.do("POST", "/approvals/"+id+"/approve", ""), http.StatusConflict, "approval_over")
	want(x.do("POST", "/approvals/apr_x/approve", ""), http.StatusNotFound, "approval_not_found")
	want(x.do("POST", "/approvals/"+ask()+"/approve", ""), http.StatusOK, `"status":"approved"`)
	want(x.do("GET", "/secrets", ""), http.StatusOK, "[") // the rest is still there
}
