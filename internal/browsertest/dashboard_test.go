// Package browsertest runs the built dashboard in a real browser against a real
// Valet, with a passkey device in software and a fake GitHub.
package browsertest

import (
	"context"
	"encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Priyadharshan0903/valet/internal/approval"
	"github.com/Priyadharshan0903/valet/internal/audit"
	"github.com/Priyadharshan0903/valet/internal/valettest"
)

const (
	// "make test-browser" builds the dashboard with this address of the API.
	apiAddr = "127.0.0.1:18787"
	dist    = "../../web/dist"

	value1 = "ghp_TESTONLY-first-value-0000000000"
	value2 = "ghp_TESTONLY-second-value-000000000"

	publicJWK = `{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}` // RFC 8037, appendix A

	evilName = `<img src=x onerror="document.title='run'">`
)

func TestDashboard(t *testing.T) {
	driver := chromedriver(t)
	if _, err := os.Stat(dist + "/index.html"); err != nil {
		t.Fatal("web/dist is missing: use make test-browser")
	}
	files := httptest.NewServer(http.FileServer(http.Dir(dist)))
	t.Cleanup(files.Close)
	dashboard := strings.Replace(files.URL, "127.0.0.1", "localhost", 1)
	srv := valettest.StartDashboard(t, apiAddr, dashboard)

	p := openPage(t, driver)
	p.open(dashboard)
	p.addAuthenticator()

	// Sign in.
	p.click(`//button[contains(., "GitHub")]`)
	p.waitFor(`//h1[contains(., "Welcome back")]`)

	// The first change asks for a passkey, and there is none yet.
	p.click(`//nav//a[normalize-space()="Secrets"]`)
	p.click(button("New secret"))
	p.fill("Name", "GITHUB_TOKEN")
	p.fill("Secret value", value1)
	p.fill("Allowed hosts", "api.github.com")
	p.click(inDialog("Create secret"))
	p.click(inDialog("Use passkey"))
	p.fill("Code", enrollCode(t))
	p.fill("Passkey name", evilName)
	p.click(inDialog("Add passkey"))
	p.waitFor(`//*[contains(text(), "Your passkey is added")]`)
	p.click(inDialog("Use passkey"))
	p.waitFor(`//td//*[normalize-space()="GITHUB_TOKEN"]`)
	noTraceOf(p, value1)

	// The check still counts, so there is no second prompt.
	p.click(button("Rotate"))
	p.fill("Secret value", value2)
	p.click(inDialog("Rotate"))
	p.until("the new version is stored", func() bool {
		all, err := srv.Secrets.List(context.Background())
		return err == nil && len(all) == 1 && all[0].Version == 2
	})
	p.until("the dialog is closed", func() bool { return !p.sees(`//*[@role="dialog"]`) })
	noTraceOf(p, value2)

	// Create a client and cut it off.
	p.click(`//nav//a[normalize-space()="Clients"]`)
	p.click(button("Register client"))
	p.fill("Name", "laptop")
	p.fill("Public key (JWK)", publicJWK)
	p.click(`//*[@role="dialog"]//label[normalize-space()="GITHUB_TOKEN"]`)
	p.click(inDialog("Register"))
	p.click(button("Revoke"))
	p.waitFor(`//td[normalize-space()="Revoked"]`)

	// Approve a request that waits, with the passkey check from before.
	waiting, err := srv.Approvals.Create(context.Background(), approval.Approval{
		ClientID: "cli_x", ClientName: "laptop", SecretNames: []string{"GITHUB_TOKEN"}, Method: "DELETE",
		Host: "api.github.com", Path: "/repos/me/app", Query: "force=1",
		Headers: approval.Preview{Text: "X-Reason: cleanup\n"}, Body: approval.Preview{Text: evilName, Size: 9000, Cut: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	p.click(`//nav//a[starts-with(normalize-space(), "Approvals")]`)
	p.waitFor(`//td[contains(., "api.github.com/repos/me/app?force=1")]//pre[contains(., "<img src=x")]`)
	p.waitFor(`//td//pre[contains(., "X-Reason: cleanup")]`)
	p.waitFor(`//*[@role="note"][contains(., "9,000 bytes")]`)
	p.click(button("Approve"))
	p.until("the approval is stored", func() bool {
		a, err := srv.Approvals.Get(context.Background(), "cli_x", waiting.ID)
		return err == nil && a.Status == approval.Approved
	})

	// Names are shown as text, never as HTML (D6).
	err = srv.Audit.Write(context.Background(), audit.Entry{
		ID: "req_1", Time: time.Now(), ClientID: "cli_x", ClientName: evilName, Method: "GET",
		Host: "api.github.com", Path: "/" + evilName, Decision: "allowed",
	})
	if err != nil {
		t.Fatal(err)
	}
	p.click(`//nav//a[normalize-space()="Audit log"]`)
	p.waitFor(`//td[contains(., "<img src=x")]`)
	p.click(`//button[@aria-haspopup="menu"]`)
	p.click(`//button[@role="menuitem"][normalize-space()="Passkeys"]`)
	p.waitFor(`//*[@role="dialog"]//td[contains(., "<img src=x")]`)
	if p.sees(`//img[@src="x"]`) {
		t.Error("a name became HTML")
	}

	// The strict CSP is there and nothing on these screens needed more.
	log := p.log()
	if !p.sees(`//meta[@http-equiv="Content-Security-Policy"]`) || contains(log, "content security policy") {
		t.Errorf("CSP: %q", log)
	}
	var blocked bool
	p.script(`const s = document.createElement("script"); s.textContent = "window.injected = true"; document.head.append(s); return !window.injected`, &blocked)
	if !blocked {
		t.Error("the CSP let an inline script run")
	}

	for _, r := range srv.Requests() {
		if strings.Contains(r.Path, "TESTONLY") {
			t.Errorf("a secret value is in a URL: %s", r.Path)
		}
	}
}

// noTraceOf fails if the page still holds a secret value anywhere we can look.
func noTraceOf(p *page, value string) {
	p.t.Helper()
	var all string
	p.script(`return [document.documentElement.outerHTML, ...[...document.querySelectorAll("input,textarea")].map((e) => e.value),
		JSON.stringify(localStorage), JSON.stringify(sessionStorage), document.cookie, location.href].join("\n")`, &all)
	if len(all) < 1000 || strings.Contains(all, value) {
		p.t.Error("the secret value is still in the page after saving")
	}
}

// enrollCode does what valetctl admin passkey-enroll does.
func enrollCode(t *testing.T) string {
	t.Helper()
	resp, err := http.Post("http://"+apiAddr+"/cli/admin/passkeys/code", "", nil)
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
