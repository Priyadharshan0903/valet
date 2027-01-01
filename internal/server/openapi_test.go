package server_test

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Priyadharshan0903/valet/internal/api"
	"github.com/Priyadharshan0903/valet/internal/approval"
	"github.com/Priyadharshan0903/valet/internal/config"
	"github.com/Priyadharshan0903/valet/internal/valettest"
	"github.com/Priyadharshan0903/valet/internal/vault"
)

// operation is one method of one path in docs/openapi.yaml.
type operation struct {
	method, path string
	passkey      bool // every way in needs a passkey check
}

func (o operation) String() string { return o.method + " " + o.path }

func openAPI(t *testing.T) (map[string]any, []operation) {
	t.Helper()
	raw, err := os.ReadFile("../../docs/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	doc, ok := parseYAML(string(raw)).(map[string]any)
	if !ok {
		t.Fatal("docs/openapi.yaml could not be read")
	}
	var ops []operation
	for path, item := range doc["paths"].(map[string]any) {
		for method, op := range item.(map[string]any) {
			if method == "parameters" {
				continue
			}
			ways, _ := op.(map[string]any)["security"].([]any)
			withPasskey := 0
			for _, w := range ways {
				if _, ok := w.(map[string]any)["passkey"]; ok {
					withPasskey++
				}
			}
			ops = append(ops, operation{strings.ToUpper(method), path, withPasskey > 0 && withPasskey == len(ways)})
		}
	}
	slices.SortFunc(ops, func(a, b operation) int { return strings.Compare(a.String(), b.String()) })
	return doc, ops
}

var pattern = regexp.MustCompile(`"((?:GET|POST|PUT|PATCH|DELETE) /[^"]*)"`)

// routesInCode finds every route pattern in the source, because http.ServeMux
// cannot list them.
func routesInCode(t *testing.T) []string {
	t.Helper()
	found := []string{"GET " + config.CallbackPath} // the only one that is not a plain string
	for _, dir := range []string{"../admin", "../login", "."} {
		files, err := filepath.Glob(dir + "/*.go")
		if err != nil {
			t.Fatal(err)
		}
		for _, file := range files {
			if strings.HasSuffix(file, "_test.go") {
				continue
			}
			src, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range pattern.FindAllStringSubmatch(string(src), -1) {
				method, path, _ := strings.Cut(m[1], " ")
				switch {
				case dir == "../admin":
					path = "/admin" + path
				case strings.HasPrefix(path, "/passkeys"):
					path = "/cli/admin" + path
				}
				found = append(found, method+" "+path)
			}
		}
	}
	slices.Sort(found)
	return slices.Compact(found)
}

func TestOpenAPIHasEveryRoute(t *testing.T) {
	_, ops := openAPI(t)
	documented := make([]string, len(ops))
	for i, o := range ops {
		documented[i] = o.String()
	}
	code := routesInCode(t)
	for _, r := range code {
		if !slices.Contains(documented, r) {
			t.Errorf("%s is not in docs/openapi.yaml", r)
		}
	}
	for _, r := range documented {
		if !slices.Contains(code, r) {
			t.Errorf("%s is documented, but there is no such route", r)
		}
	}
	if len(code) < 25 {
		t.Errorf("found only %d routes in the code", len(code))
	}
}

const origin = "http://localhost:5173"

var param = strings.NewReplacer("{name}", "GITHUB_TOKEN", "{id}", "unknown")

func codeOf(body []byte) string {
	var p struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(body, &p)
	return p.Code
}

// Every documented operation must exist on the real server, and need a passkey
// exactly where the document says so (D4).
func TestOpenAPIMatchesTheServer(t *testing.T) {
	_, ops := openAPI(t)
	srv := valettest.StartDashboard(t, "127.0.0.1:0", origin)
	exists := func(status int, body []byte) bool {
		c := codeOf(body)
		return c != "not_found" && status != http.StatusMethodNotAllowed && (status != http.StatusNotFound || c != "")
	}
	for _, o := range ops {
		b := signIn(t, srv, origin) // a new one each time, because one operation signs out
		path := param.Replace(o.path)
		fromCLI, isCLI := strings.CutPrefix(path, "/cli/admin")
		if isCLI {
			b = &browser{t: t, base: srv.URL, http: &http.Client{}}
		}
		status, body := b.do(o.method, path, "{}")
		if !exists(status, body) {
			t.Errorf("%s: the server answers %d %s", o, status, body)
		}
		if needs := codeOf(body) == "passkey_required"; needs != o.passkey {
			t.Errorf("%s: documented as passkey = %v, but the server answers %d %s", o, o.passkey, status, body)
		}
		if isCLI { // a dashboard session must not reach these
			if status, body := signIn(t, srv, origin).do(o.method, "/admin"+fromCLI, ""); o.path != "/cli/admin/passkeys" && exists(status, body) {
				t.Errorf("%s also works for the dashboard: %d %s", o, status, body)
			}
			continue
		}

		// valetctl gets the same operations, but no approvals and no passkeys.
		rest, ok := strings.CutPrefix(path, "/admin/")
		if !ok || strings.HasPrefix(rest, "session") || strings.HasPrefix(rest, "passkeys") {
			continue
		}
		cli := &browser{t: t, base: srv.URL, http: &http.Client{}}
		status, body = cli.do(o.method, "/cli/admin/"+rest, "{}")
		if want := !strings.HasPrefix(rest, "approvals"); exists(status, body) != want {
			t.Errorf("%s for valetctl: exists = %v, want %v (%d %s)", o, !want, want, status, body)
		}
	}
}

// D3: a GET changes nothing, so a link or an image cannot do any harm.
func TestReadsChangeNothing(t *testing.T) {
	_, ops := openAPI(t)
	srv := valettest.StartDashboard(t, "127.0.0.1:0", origin)
	srv.SetSecret(t, "GITHUB_TOKEN", valettest.RealKey, vault.Policy{AllowedHosts: []string{"example.com"}})
	c := srv.Register(t, "laptop", make([]byte, 32))
	ctx := context.Background()
	a, err := srv.Approvals.Create(ctx, approval.Approval{ClientID: c.ID})
	if err != nil {
		t.Fatal(err)
	}
	state := func() string {
		secrets, err1 := srv.Secrets.List(ctx)
		clients, err2 := srv.Clients.List(ctx)
		approvals, err3 := srv.Approvals.List(ctx)
		if err1 != nil || err2 != nil || err3 != nil {
			t.Fatal(err1, err2, err3)
		}
		return fmt.Sprintf("%+v %+v %+v", secrets, clients, approvals)
	}
	before, b := state(), signIn(t, srv, origin)
	for _, o := range ops {
		// GET must not work as a stand-in for another method either.
		for _, id := range []string{c.ID, a.ID} {
			b.do("GET", strings.NewReplacer("{name}", "GITHUB_TOKEN", "{id}", id).Replace(o.path), "")
		}
	}
	if after := state(); after != before {
		t.Errorf("a GET changed something:\n%s\n%s", before, after)
	}
}

// The schemas must have the fields that Valet really sends. The client API is
// compared with its Go types, and the owner's API with web/contract.json, which
// TestDashboardContract compares with the server.
func TestOpenAPISchemas(t *testing.T) {
	doc, _ := openAPI(t)
	schemas := doc["components"].(map[string]any)["schemas"].(map[string]any)
	fields := map[string][]string{}
	for name, v := range map[string]any{
		"Problem": api.Problem{}, "TokenRequest": api.TokenRequest{}, "TokenResponse": api.TokenResponse{}, "CatalogEntry": api.CatalogEntry{},
		"ProxyRequest": api.ProxyRequest{}, "ProxyResponse": api.ProxyResponse{}, "ApprovalPending": api.ApprovalPending{}, "ApprovalStatus": api.ApprovalStatus{},
	} {
		typ := reflect.TypeOf(v)
		for i := range typ.NumField() {
			if tag, _, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ","); tag != "-" {
				fields[name] = append(fields[name], tag)
			}
		}
	}

	raw, err := os.ReadFile("../../web/contract.json")
	if err != nil {
		t.Fatal(err)
	}
	var examples []recorded
	if err := json.Unmarshal(raw, &examples, json.MatchCaseInsensitiveNames(true)); err != nil {
		t.Fatal(err)
	}
	var add func(name string, example any)
	add = func(name string, example any) {
		if list, ok := example.([]any); ok {
			example = list[0]
		}
		object := example.(map[string]any)
		fields[name] = slices.Collect(maps.Keys(object))
		for key, schema := range map[string]string{"policy": "Policy", "scope": "Scope", "items": "AuditEntry", "days": "DayCount", "hours": "HourCount"} {
			if inner, ok := object[key]; ok {
				add(schema, inner)
			}
		}
	}
	for _, e := range examples {
		if name, ok := map[string]string{
			"getSession": "Session", "listPasskeys": "Passkey", "addPasskey": "NewPasskey", "listSecrets": "Secret", "listClients": "Client",
			"listApprovals": "Approval", "listAudit": "AuditPage", "auditSummary": "AuditSummary",
		}[e.Name]; ok {
			add(name, e.Calls[len(e.Calls)-1].Answer)
		}
	}

	for name, want := range fields {
		schema, ok := schemas[name].(map[string]any)
		if !ok {
			t.Errorf("there is no schema %s", name)
			continue
		}
		got := slices.Sorted(maps.Keys(schema["properties"].(map[string]any)))
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s has %v, but Valet sends %v", name, got, want)
		}
	}
	for name := range schemas {
		if _, ok := fields[name]; !ok && !slices.Contains([]string{"Health", "EnrollCode", "PublicJwk", "Revision"}, name) {
			t.Errorf("the schema %s is not checked", name)
		}
	}
}

// parseYAML reads the part of YAML that docs/openapi.yaml uses: block maps and
// lists. A value on the same line as its key stays a string, whatever is in it.
func parseYAML(text string) any {
	type line struct {
		indent int
		text   string
	}
	var lines []line
	for _, l := range strings.Split(text, "\n") {
		trimmed := strings.TrimLeft(l, " ")
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		lines = append(lines, line{len(l) - len(trimmed), trimmed})
	}
	key := regexp.MustCompile(`^("[^"]*"|[^\s:"{][^\s:"]*):(?: (.*))?$`)

	var block func(indent int) any
	block = func(indent int) any {
		if strings.HasPrefix(lines[0].text, "- ") {
			list := []any{}
			for len(lines) > 0 && lines[0].indent == indent && strings.HasPrefix(lines[0].text, "- ") {
				// "- a: b" starts a block that is two columns further in.
				lines[0] = line{indent + 2, lines[0].text[2:]}
				list = append(list, block(indent+2))
			}
			return list
		}
		m := key.FindStringSubmatch(lines[0].text)
		if m == nil {
			value := lines[0].text
			lines = lines[1:]
			return value
		}
		out := map[string]any{}
		for len(lines) > 0 && lines[0].indent == indent {
			m := key.FindStringSubmatch(lines[0].text)
			if m == nil {
				panic("openapi.yaml: cannot read " + lines[0].text)
			}
			name := strings.Trim(m[1], `"`)
			if _, twice := out[name]; twice {
				panic("openapi.yaml: " + name + " is there twice")
			}
			lines = lines[1:]
			switch {
			case m[2] == "|": // a text over several lines
				for len(lines) > 0 && lines[0].indent > indent {
					lines = lines[1:]
				}
				out[name] = ""
			case m[2] != "":
				out[name] = m[2]
			case len(lines) > 0 && lines[0].indent > indent:
				out[name] = block(lines[0].indent)
			default:
				out[name] = nil
			}
		}
		return out
	}
	return block(0)
}
