package notify

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/Priyadharshan0903/valet/internal/ssrf/ssrftest"
)

func TestWaiting(t *testing.T) {
	const topic = "TESTONLY-topic"
	status := http.StatusOK
	var got string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got = strings.Join([]string{r.Method, r.URL.Path, r.Header.Get("Title"), r.Header.Get("Click"), string(body)}, "\n")
		w.WriteHeader(status)
	}))
	t.Cleanup(srv.Close)
	app, _ := url.Parse("https://app.example.com")
	address := "https://example.com/" + topic
	n := &Ntfy{
		Topic: func(context.Context) (string, error) { return address, nil }, Dashboard: app,
		Transport: ssrftest.Transport(srv, slog.New(slog.DiscardHandler)),
	}
	send := func() error { return n.Waiting(context.Background(), "laptop", "DELETE", "api.github.com") }
	if err := send(); err != nil {
		t.Fatal(err)
	}
	want := "POST\n/" + topic + "\nValet: a request needs your approval\nhttps://app.example.com/#/approvals\nlaptop wants to send DELETE to api.github.com."
	if got != want {
		t.Errorf("ntfy got %q, want %q", got, want)
	}

	// The topic works like a password, so no error may repeat it.
	status = http.StatusTooManyRequests
	if err := send(); err == nil || strings.Contains(err.Error(), topic) {
		t.Errorf("a refusal: %v", err)
	}
	for _, address = range []string{"http://example.com/" + topic, "https://127.0.0.1/" + topic, "https://example.com/%zz" + topic} {
		if err := send(); err == nil || strings.Contains(err.Error(), topic) {
			t.Errorf("%.12s: %v", address, err)
		}
	}
	srv.Close()
	address = "https://example.com/" + topic
	if err := send(); err == nil || strings.Contains(err.Error(), topic) {
		t.Errorf("ntfy is down: %v", err)
	}
}
