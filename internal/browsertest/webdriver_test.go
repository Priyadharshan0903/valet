package browsertest

import (
	"bytes"
	"encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// page drives a real Chrome over the WebDriver protocol, which is plain HTTP and
// JSON, so it needs no library.
type page struct {
	t       *testing.T
	session string // URL of the session
}

const wait = 10 * time.Second

// openPage starts chromedriver, which starts Chrome. Both end with the test.
func openPage(t *testing.T, chromedriver string) *page {
	t.Helper()
	const addr = "http://127.0.0.1:19515"
	cmd := exec.Command(chromedriver, "--port=19515")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })

	p := &page{t: t, session: addr}
	p.until("chromedriver is ready", func() bool {
		resp, err := http.Get(addr + "/status")
		if err != nil {
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	})
	var started struct {
		SessionID string `json:"sessionId"`
	}
	p.post("/session", m{"capabilities": m{"alwaysMatch": m{
		"browserName":        "chrome",
		"goog:chromeOptions": m{"args": []string{"--headless=new", "--window-size=1400,1000"}},
		"goog:loggingPrefs":  m{"browser": "ALL"},
	}}}, &started)
	p.session = addr + "/session/" + started.SessionID
	t.Cleanup(func() {
		if t.Failed() {
			p.describe()
		}
		r, _ := http.NewRequest(http.MethodDelete, p.session, nil)
		if resp, err := http.DefaultClient.Do(r); err == nil {
			resp.Body.Close()
		}
	})
	return p
}

type m = map[string]any

func (p *page) try(path string, body, value any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	resp, err := http.Post(p.session+path, "application/json", bytes.NewReader(raw))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	answer, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s answered %d %s", path, resp.StatusCode, answer)
	}
	if value == nil {
		return nil
	}
	return json.Unmarshal(answer, &struct {
		Value any `json:"value"`
	}{value})
}

func (p *page) post(path string, body, value any) {
	p.t.Helper()
	if err := p.try(path, body, value); err != nil {
		p.t.Fatal(err)
	}
}

func (p *page) until(what string, ok func() bool) {
	p.t.Helper()
	for end := time.Now().Add(wait); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if ok() {
			return
		}
	}
	p.t.Fatalf("waited too long: %s", what)
}

func (p *page) open(url string) {
	p.t.Helper()
	p.post("/url", m{"url": url}, nil)
}

// addAuthenticator gives Chrome a passkey device that always agrees.
func (p *page) addAuthenticator() {
	p.t.Helper()
	p.post("/webauthn/authenticator", m{
		"protocol": "ctap2", "transport": "internal", "hasResidentKey": true,
		"hasUserVerification": true, "isUserVerified": true, "isUserConsenting": true,
	}, nil)
}

func (p *page) find(xpath string) (string, error) {
	var element map[string]string // one key, with a fixed name from the standard
	if err := p.try("/element", m{"using": "xpath", "value": xpath}, &element); err != nil {
		return "", err
	}
	for _, id := range element {
		return id, nil
	}
	return "", fmt.Errorf("no element for %s", xpath)
}

func (p *page) sees(xpath string) bool { _, err := p.find(xpath); return err == nil }

// on does something with an element as soon as that works, because the page
// changes while it loads.
func (p *page) on(xpath, action string, body any) {
	p.t.Helper()
	var last error
	defer func() {
		if p.t.Failed() {
			p.t.Logf("last error: %v", last)
		}
	}()
	p.until(action+" "+xpath, func() bool {
		id, err := p.find(xpath)
		if err == nil {
			err = p.try("/element/"+id+"/"+action, body, nil)
		}
		last = err
		return err == nil
	})
}

func (p *page) click(xpath string) { p.t.Helper(); p.on(xpath, "click", m{}) }

func button(name string) string { return fmt.Sprintf(`//button[normalize-space()=%q]`, name) }

// inDialog is a button of the dialog on top.
func inDialog(name string) string {
	return fmt.Sprintf(`(//*[@role="dialog"])[last()]//button[normalize-space()=%q]`, name)
}

func (p *page) fill(label, text string) {
	p.t.Helper()
	p.on(fmt.Sprintf(`(//*[@role="dialog"])[last()]//label[normalize-space()=%q]/following-sibling::*[self::input or self::textarea]`, label), "value", m{"text": text})
}

func (p *page) waitFor(xpath string) {
	p.t.Helper()
	p.until("see "+xpath, func() bool { return p.sees(xpath) })
}

func (p *page) script(code string, value any) {
	p.t.Helper()
	p.post("/execute/sync", m{"script": code, "args": []any{}}, value)
}

// log returns what the page wrote to the console since the last call.
func (p *page) log() []string {
	p.t.Helper()
	var entries []struct {
		Message string `json:"message"`
	}
	p.post("/se/log", m{"type": "browser"}, &entries)
	out := make([]string, len(entries))
	for i, e := range entries {
		out[i] = e.Message
	}
	return out
}

// describe prints the visible text, which is enough to see what went wrong.
func (p *page) describe() {
	var text string
	if err := p.try("/execute/sync", m{"script": "return document.body.innerText", "args": []any{}}, &text); err != nil {
		text = err.Error()
	}
	p.t.Logf("the page shows:\n%s", text)
}

// chromedriver returns the driver's path. Only "make test-browser" gets that far.
func chromedriver(t *testing.T) string {
	t.Helper()
	if os.Getenv("VALET_TEST_BROWSER") == "" {
		t.Skip("use make test-browser")
	}
	dir := os.Getenv("CHROMEWEBDRIVER") // GitHub's machines always set it
	if dir == "" {
		t.Fatal("set CHROMEWEBDRIVER to the directory of chromedriver")
	}
	return filepath.Join(dir, "chromedriver")
}

func contains(list []string, part string) bool {
	return strings.Contains(strings.ToLower(strings.Join(list, "\n")), strings.ToLower(part))
}
