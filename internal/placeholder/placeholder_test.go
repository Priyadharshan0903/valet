package placeholder

import (
	"bytes"
	"errors"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/Priyadharshan0903/valet/internal/vault"
)

const (
	gh     = "{{secret:GITHUB_TOKEN}}"
	stripe = "{{secret:STRIPE_KEY}}"
)

func TestFind(t *testing.T) {
	tests := []struct {
		name string
		req  Request
		want []Use
	}{
		{"nothing", Request{URL: "https://api.github.com/user"}, []Use{}},
		{"header", Request{Headers: map[string]string{"Authorization": "Bearer " + gh}}, []Use{{"GITHUB_TOKEN", "headers"}}},
		{"query", Request{URL: "https://x.com/?key=" + gh}, []Use{{"GITHUB_TOKEN", "query"}}},
		{"encoded query", Request{URL: "https://x.com/?key=%7B%7Bsecret%3AGITHUB_TOKEN%7D%7D"}, []Use{{"GITHUB_TOKEN", "query"}}},
		{"partly encoded query", Request{URL: "https://x.com/?key=%7b%7bsecret:GITHUB_TOKEN%7D%7d"}, []Use{{"GITHUB_TOKEN", "query"}}},
		{"body", Request{Body: []byte(`{"k":"` + gh + `"}`)}, []Use{{"GITHUB_TOKEN", "body"}}},
		{
			"several, each reported once",
			Request{
				URL:     "https://x.com/?a=" + stripe,
				Headers: map[string]string{"A": gh + gh, "B": gh + stripe},
				Body:    []byte(gh),
			},
			[]Use{{"GITHUB_TOKEN", "headers"}, {"STRIPE_KEY", "headers"}, {"STRIPE_KEY", "query"}, {"GITHUB_TOKEN", "body"}},
		},
		{"three braces", Request{Headers: map[string]string{"A": "{" + gh + "}"}}, []Use{{"GITHUB_TOKEN", "headers"}}},

		// P1: only the exact form counts.
		{"bare word", Request{Headers: map[string]string{"A": "GITHUB_TOKEN"}}, []Use{}},
		{"lower case name", Request{Headers: map[string]string{"A": "{{secret:github_token}}"}}, []Use{}},
		{"empty name", Request{Headers: map[string]string{"A": "{{secret:}}"}}, []Use{}},
		{"name starts with a digit", Request{Headers: map[string]string{"A": "{{secret:1A}}"}}, []Use{}},
		{"spaces", Request{Headers: map[string]string{"A": "{{ secret:A }}"}}, []Use{}},
		{"single braces", Request{Headers: map[string]string{"A": "{secret:A}"}}, []Use{}},
		{"longest name", Request{Headers: map[string]string{"A": "{{secret:" + strings.Repeat("A", 64) + "}}"}}, []Use{{strings.Repeat("A", 64), "headers"}}},
		{"name too long", Request{Headers: map[string]string{"A": "{{secret:" + strings.Repeat("A", 65) + "}}"}}, []Use{}},
		{"encoded in a header is plain text", Request{Headers: map[string]string{"A": "%7B%7Bsecret%3AA%7D%7D"}}, []Use{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Find(tt.req)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("Find = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestFindRefusesForbiddenPlaces(t *testing.T) {
	const enc = "%7B%7Bsecret%3AA%7D%7D"
	tests := []struct {
		name  string
		req   Request
		place string
	}{
		{"scheme", Request{URL: "{{secret:A}}://x.com/"}, "URL scheme"},
		{"host", Request{URL: "https://{{secret:A}}.evil.example/"}, "host"},
		{"user info", Request{URL: "https://{{secret:A}}@x.com/"}, "host"},
		{"path", Request{URL: "https://x.com/{{secret:A}}"}, "path"},
		{"encoded path", Request{URL: "https://x.com/" + enc + "?q=1"}, "path"},
		{"fragment", Request{URL: "https://x.com/#{{secret:A}}"}, "URL fragment"},
		{"header name", Request{Headers: map[string]string{"X-{{secret:A}}": "1"}}, "header name"},
		{"encoded header name", Request{Headers: map[string]string{"X-" + enc: "1"}}, "header name"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Find(tt.req)
			pe, ok := errors.AsType[*PlaceError](err)
			if !ok || pe.Place != tt.place {
				t.Fatalf("err = %v, want a PlaceError for the %s", err, tt.place)
			}
			if _, err := Fill(tt.req, map[string][]byte{"A": []byte("v")}); err == nil {
				t.Fatal("Fill accepted the same request")
			}
		})
	}
}

func TestFill(t *testing.T) {
	values := map[string][]byte{
		"GITHUB_TOKEN": []byte("ghp_TESTONLY+/=&"),
		"STRIPE_KEY":   []byte("sk_TESTONLY " + gh), // looks like a placeholder itself
	}
	req := Request{
		URL:     "https://x.com/a%20b?u=1&k=%7B%7Bsecret%3AGITHUB_TOKEN%7D%7D&s=" + stripe + "#top",
		Headers: map[string]string{"Authorization": "Bearer " + gh, "X-Other": "a" + stripe + "b", "Accept": "*/*"},
		Body:    []byte("1" + stripe + "2" + gh + "3 {{secret:nope}}"),
	}
	got, err := Fill(req, values)
	if err != nil {
		t.Fatal(err)
	}
	want := Request{
		URL:     "https://x.com/a%20b?u=1&k=ghp_TESTONLY%2B%2F%3D%26&s=sk_TESTONLY%20%7B%7Bsecret%3AGITHUB_TOKEN%7D%7D",
		Headers: map[string]string{"Authorization": "Bearer ghp_TESTONLY+/=&", "X-Other": "ask_TESTONLY " + gh + "b", "Accept": "*/*"},
		Body:    []byte("1sk_TESTONLY " + gh + "2ghp_TESTONLY+/=&3 {{secret:nope}}"),
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Fill = %+v\nwant   %+v", got, want)
	}
}

func TestFillRefusesUnsafeHeaderValues(t *testing.T) {
	for _, bad := range []string{"TESTONLY\r\nX-Evil: 1", "TESTONLY\n", "TESTONLY\x00"} {
		values := map[string][]byte{"A": []byte(bad)}
		_, err := Fill(Request{Headers: map[string]string{"H": "{{secret:A}}"}}, values)
		if _, ok := errors.AsType[*UnsafeValueError](err); !ok {
			t.Fatalf("value %q: err = %v, want UnsafeValueError", bad, err)
		}
		if strings.Contains(err.Error(), "TESTONLY") {
			t.Fatalf("the error holds the value: %v", err)
		}
		// The same value is fine in a body.
		if _, err := Fill(Request{Body: []byte("{{secret:A}}")}, values); err != nil {
			t.Fatalf("body: %v", err)
		}
	}
}

func TestFillLimitsTheSize(t *testing.T) {
	big := map[string][]byte{"A": bytes.Repeat([]byte("a"), vault.MaxValueSize)}
	for name, r := range map[string]Request{
		"body":   {Body: []byte(strings.Repeat("{{secret:A}}", 65))},
		"header": {Headers: map[string]string{"X": strings.Repeat("{{secret:A}}", 65)}},
		"query":  {URL: "https://x.com/?k=" + strings.Repeat("{{secret:A}}", 22)}, // three bytes for one
	} {
		if _, err := Fill(r, big); !errors.Is(err, ErrTooLarge) {
			t.Errorf("%s: err = %v, want ErrTooLarge", name, err)
		}
	}
	if _, err := Fill(Request{Body: []byte(strings.Repeat("{{secret:A}}", 63))}, big); err != nil {
		t.Errorf("under the limit: %v", err)
	}
}

func TestFillNeedsEveryValue(t *testing.T) {
	if _, err := Fill(Request{Body: []byte(gh)}, nil); err == nil {
		t.Fatal("Fill sent a request with a missing value")
	}
}

// FuzzFill checks what must hold for any input. Its seeds also run in a normal
// "go test".
func FuzzFill(f *testing.F) {
	f.Add("https://x.com/?a="+gh, gh, gh, "value")
	f.Add("https://x.com/%7B%7Bsecret%3AA%7D%7D?a=1", "", "{{secret:A}}{{secret:A}}", "{{secret:A}}")
	f.Add("%", "{{{{secret:A}}}}", "{{secret:{{secret:A}}}}", "&b=2#%00\r\n")
	f.Add("?%7b{secret%3aA}%7D", "{{secret:a}}", "}}{{secret:", "")

	f.Fuzz(func(t *testing.T, rawURL, header, body, value string) {
		req := Request{URL: rawURL, Headers: map[string]string{"H": header}, Body: []byte(body)}
		uses, err := Find(req)
		if err != nil {
			return
		}
		values := map[string][]byte{}
		for _, u := range uses {
			if !vault.ValidName(u.Secret) {
				t.Fatalf("found an invalid name %q", u.Secret)
			}
			values[u.Secret] = []byte(value)
		}
		got, err := Fill(req, values)
		if _, unsafe := errors.AsType[*UnsafeValueError](err); unsafe {
			return
		}
		if err != nil {
			t.Fatal(err)
		}

		// One pass: an independent ReplaceAll with a function gives the same body.
		want := plain.ReplaceAllFunc([]byte(body), func([]byte) []byte { return []byte(value) })
		if !bytes.Equal(got.Body, want) {
			t.Fatalf("body = %q, want %q", got.Body, want)
		}
		if len(uses) == 0 {
			noFragment, _, _ := strings.Cut(rawURL, "#")
			if got.URL != noFragment || got.Headers["H"] != header || !bytes.Equal(got.Body, []byte(body)) {
				t.Fatalf("a request with no placeholder changed: %+v", got)
			}
		}
		// A value can never add a parameter or change the part before the query.
		before, q := splitQuery(rawURL)
		gotBefore, gotQ := splitQuery(got.URL)
		if gotBefore != before || strings.Count(gotQ, "&") != strings.Count(q, "&") {
			t.Fatalf("the value changed the shape of the URL: %q became %q", rawURL, got.URL)
		}
		if value != "" && len(uses) > 0 {
			if back, err := url.QueryUnescape(string(escapeQuery([]byte(value)))); err != nil || back != value {
				t.Fatalf("escapeQuery(%q) does not round trip: %q, %v", value, back, err)
			}
		}
	})
}
