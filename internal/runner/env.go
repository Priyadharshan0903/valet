package runner

import (
	"fmt"
	"slices"
	"strings"

	valet "github.com/Priyadharshan0903/valet/sdk/go"
)

// caVars all point at the certificate bundle. Each one is read by other tools.
var caVars = []string{"CURL_CA_BUNDLE", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "GIT_SSL_CAINFO", "NODE_EXTRA_CA_CERTS"}

// proxyVars would send a request around the helper, or through a second proxy.
var proxyVars = []string{"HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy"}

// keepVars can never be replaced by a placeholder, because the command would
// not start or would behave strangely.
var keepVars = []string{
	"PATH", "HOME", "SHELL", "USER", "LOGNAME", "PWD", "TERM", "LANG", "TMPDIR",
	"HTTP_PROXY", "NODE_USE_ENV_PROXY", "NODE_OPTIONS", "BASH_ENV", "ENV", "IFS",
}

// parentProxy returns the name of a proxy variable that is already set. Proxy
// chaining is out of scope for v1.
func parentProxy(env []string) string {
	for _, kv := range env {
		name, value, _ := strings.Cut(kv, "=")
		if value != "" && slices.Contains([]string{"HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"}, name) {
			return name
		}
	}
	return ""
}

func lookupEnv(env []string, name string) string {
	for _, kv := range env {
		if v, ok := strings.CutPrefix(kv, name+"="); ok {
			return v
		}
	}
	return ""
}

// childEnv builds the command's environment: the parent's, without anything
// that belongs to Valet (E4), plus the helper's settings and one placeholder per
// secret. It also returns warnings for the names it could not export, and for real
// keys that the command could read from the parent.
func childEnv(parent []string, proxyURL, bundlePath string, catalog []valet.CatalogEntry) (env, warnings []string) {
	set := map[string]string{"HTTPS_PROXY": proxyURL, "https_proxy": proxyURL, "NODE_USE_ENV_PROXY": "1"}
	for _, v := range caVars {
		set[v] = bundlePath
	}
	drop := map[string]bool{} // real keys that get no placeholder in their place
	for _, s := range catalog {
		_, ours := set[s.Name]
		kept := ours || slices.Contains(keepVars, s.Name) || slices.Contains(proxyVars, s.Name)
		// Programs of one user can read each other's environment, so removing the key
		// from the command's own is not enough.
		if v := lookupEnv(parent, s.Name); !kept && v != "" && v != s.Placeholder {
			warnings = append(warnings, fmt.Sprintf("%s is also set in your shell. The command does not get that value, but it could read it from there. Run \"unset %s\" first.", s.Name, s.Name))
		}
		if kept || strings.HasPrefix(s.Name, "LD_") || strings.HasPrefix(s.Name, "DYLD_") {
			warnings = append(warnings, fmt.Sprintf("%s is not exported, because the command needs that variable. Use %s in the request yourself.", s.Name, s.Placeholder))
			drop[s.Name] = !slices.Contains(keepVars, s.Name)
			continue
		}
		set[s.Name] = s.Placeholder
	}

	for _, kv := range parent {
		name, _, _ := strings.Cut(kv, "=")
		if _, replaced := set[name]; replaced || drop[name] || strings.HasPrefix(name, "VALET_") || slices.Contains(proxyVars, name) {
			continue
		}
		env = append(env, kv)
	}
	for name, value := range set {
		env = append(env, name+"="+value)
	}
	slices.Sort(env)
	return env, warnings
}
