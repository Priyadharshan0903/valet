package runner

import (
	"slices"
	"strings"
	"testing"

	valet "github.com/Priyadharshan0903/valet/sdk/go"
)

func entries(names ...string) []valet.CatalogEntry {
	var out []valet.CatalogEntry
	for _, n := range names {
		out = append(out, valet.CatalogEntry{Name: n, Placeholder: "{{secret:" + n + "}}", AllowedHosts: []string{"example.com"}})
	}
	return out
}

func TestChildEnv(t *testing.T) {
	parent := []string{
		"PATH=/bin", "HOME=/home/me", "EDITOR=vi",
		"GITHUB_TOKEN=ghp_TESTONLY-real-key-in-the-shell",
		"VALET_LOCAL_MASTER_KEY=TESTONLY-token", "VALET_URL=http://127.0.0.1:8787",
		"SSL_CERT_FILE=/old.pem", "NO_PROXY=example.com", "LD_API_TOKEN=TESTONLY-real-key", "LD_LIBRARY_PATH=/lib",
	}
	env, warnings := childEnv(parent, "http://valet:pw@127.0.0.1:1", "/tmp/bundle.pem",
		entries("GITHUB_TOKEN", "PATH", "SSL_CERT_FILE", "HTTPS_PROXY", "LD_API_TOKEN", "NO_PROXY"))

	want := []string{
		"CURL_CA_BUNDLE=/tmp/bundle.pem", "EDITOR=vi", "GITHUB_TOKEN={{secret:GITHUB_TOKEN}}", "GIT_SSL_CAINFO=/tmp/bundle.pem",
		"HOME=/home/me", "HTTPS_PROXY=http://valet:pw@127.0.0.1:1", "LD_LIBRARY_PATH=/lib", "NODE_EXTRA_CA_CERTS=/tmp/bundle.pem", "NODE_USE_ENV_PROXY=1",
		"PATH=/bin", "REQUESTS_CA_BUNDLE=/tmp/bundle.pem", "SSL_CERT_FILE=/tmp/bundle.pem", "https_proxy=http://valet:pw@127.0.0.1:1",
	}
	if !slices.Equal(env, want) {
		t.Errorf("env = %q\nwant  %q", env, want)
	}
	if len(warnings) != 7 {
		t.Errorf("%d warnings, want one for each of the 5 names that are kept and for the 2 real keys: %q", len(warnings), warnings)
	}
	if strings.Contains(strings.Join(env, " "), "TESTONLY") {
		t.Error("a real key or token reached the command (E4)")
	}
}

// The command can look into the process that started it, so the owner has to know.
func TestChildEnvWarnsAboutKeysInTheShell(t *testing.T) {
	const warning = "is also set in your shell"
	for _, tt := range []struct {
		name, kv string
		want     bool
	}{
		{"GITHUB_TOKEN", "GITHUB_TOKEN=ghp_TESTONLY-real", true},
		{"LD_API_TOKEN", "LD_API_TOKEN=TESTONLY-real", true},
		{"GITHUB_TOKEN", "GITHUB_TOKEN={{secret:GITHUB_TOKEN}}", false}, // a run inside a run
		{"GITHUB_TOKEN", "GITHUB_TOKEN=", false},
		{"GITHUB_TOKEN", "OTHER=1", false},
		{"PATH", "PATH=/bin", false},
		{"SSL_CERT_FILE", "SSL_CERT_FILE=/old.pem", false},
	} {
		_, warnings := childEnv([]string{tt.kv}, "http://p", "/b", entries(tt.name))
		all := strings.Join(warnings, "\n")
		if got := strings.Contains(all, tt.name+" "+warning); got != tt.want {
			t.Errorf("%s: warned = %v, want %v: %q", tt.kv, got, tt.want, warnings)
		}
		if strings.Contains(all, "TESTONLY") {
			t.Errorf("the warning shows the key: %q", warnings)
		}
	}
}

func TestParentProxy(t *testing.T) {
	for _, name := range []string{"HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"} {
		if got := parentProxy([]string{"A=1", name + "=http://proxy:1"}); got != name {
			t.Errorf("%s was not noticed", name)
		}
	}
	if got := parentProxy([]string{"HTTPS_PROXY=", "HTTP_PROXY=http://proxy:1"}); got != "" {
		t.Errorf("found %q, want none", got)
	}
}
