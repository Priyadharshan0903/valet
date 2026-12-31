package admin

import (
	"net/http"
	"strings"
	"testing"
)

const (
	publicX    = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo" // RFC 8037, appendix A
	clientBody = `{"name":"laptop","public_jwk":{"kty":"OKP","crv":"Ed25519","x":"` + publicX + `"},"scope":{"secrets":["GITHUB_TOKEN"],"routes":[],"rate_limit_per_min":30}}`
	clientID   = "cli_kPrK_qmxVWaYVA9w"
)

func TestClientLifecycle(t *testing.T) {
	x := newHarness(t)
	rec := x.do("POST", "/clients", clientBody)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	for _, want := range []string{
		`"client_id":"` + clientID + `"`, `"jkt":"kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"`, `"status":"active"`, `"token_version":1`,
		`"scope":{"secrets":["GITHUB_TOKEN"],"routes":[],"rate_limit_per_min":30}`, `"last_seen_at":null`,
	} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("create response lacks %s: %s", want, rec.Body)
		}
	}
	rec = x.do("PATCH", "/clients/"+clientID+"/scope", `{"secrets":["STRIPE_KEY"],"routes":["GET /v1/charges"],"rate_limit_per_min":5}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "GET /v1/charges") {
		t.Fatalf("scope: %d %s", rec.Code, rec.Body)
	}
	rec = x.do("POST", "/clients/"+clientID+"/revoke", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"disabled","token_version":2`) {
		t.Fatalf("revoke: %d %s", rec.Code, rec.Body)
	}
	if rec = x.do("GET", "/clients", ""); rec.Code != http.StatusOK || !strings.HasPrefix(rec.Body.String(), "[{") {
		t.Fatalf("list: %d %s", rec.Code, rec.Body)
	}
}

func TestClientErrors(t *testing.T) {
	x := newHarness(t)
	if rec := x.do("POST", "/clients", clientBody); rec.Code != http.StatusCreated {
		t.Fatal(rec.Body)
	}
	replace := func(old, new string) string { return strings.Replace(clientBody, old, new, 1) }
	tests := []struct {
		name, method, path, body string
		status                   int
		code                     string
	}{
		{"same client again", "POST", "/clients", clientBody, 409, "client_exists"},
		{"name that is a path", "POST", "/clients", replace("laptop", "../x"), 400, "invalid_name"},
		{"private key", "POST", "/clients", replace(`"x":`, `"d":"TESTONLY","x":`), 400, "private_key_sent"},
		{"short key", "POST", "/clients", replace(publicX, "AAAA"), 400, "invalid_public_jwk"},
		{"another key type", "POST", "/clients", replace("Ed25519", "X25519"), 400, "invalid_public_jwk"},
		{"bad route", "POST", "/clients", replace(`"routes":[]`, `"routes":["/x"]`), 400, "invalid_scope"},
		{"reserved secret", "POST", "/clients", replace("GITHUB_TOKEN", "VALET_SIGNING_KEY"), 400, "invalid_scope"},
		{"scope of a missing client", "PATCH", "/clients/cli_x/scope", `{"secrets":[],"routes":[],"rate_limit_per_min":1}`, 404, "client_not_found"},
		{"revoke a missing client", "POST", "/clients/cli_x/revoke", "", 404, "client_not_found"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := x.do(tt.method, tt.path, tt.body)
			if rec.Code != tt.status || !strings.Contains(rec.Body.String(), `"code":"`+tt.code+`"`) || strings.Contains(rec.Body.String(), "TESTONLY") {
				t.Fatalf("got %d %s, want %d %s", rec.Code, rec.Body, tt.status, tt.code)
			}
		})
	}
}
