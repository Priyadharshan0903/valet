package proxy

import (
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"strings"
	"testing"
)

func TestRedactEveryFormOfAUsedSecret(t *testing.T) {
	values := []string{
		"TESTONLY-plain-value-1234",
		"TESTONLY+/=&?% \"quoted\"/slash",
		"p4ss!",
	}
	for _, v := range values {
		r := newRedactor(map[string][]byte{"A": []byte(v)})
		tests := map[string]string{
			"plain":                 v,
			"query escaped":         url.QueryEscape(v),
			"path escaped":          url.PathEscape(v),
			"lower case escapes":    lowerEscapes(url.QueryEscape(v)),
			"base64":                base64.StdEncoding.EncodeToString([]byte(v)),
			"base64 for URLs":       base64.URLEncoding.EncodeToString([]byte(v)),
			"base64 of user:key":    base64.StdEncoding.EncodeToString([]byte("me:" + v)),
			"base64 of a header":    base64.StdEncoding.EncodeToString([]byte("Bearer " + v + "\r\n")),
			"base64 of token=key&x": base64.RawURLEncoding.EncodeToString([]byte("t=" + v + "&x")),
			"hex":                   hex.EncodeToString([]byte(v)),
			"JSON escaped":          strings.ReplaceAll(strings.ReplaceAll(v, `"`, `\"`), "/", `\/`),
			"JSON escaped for HTML": strings.ReplaceAll(strings.ReplaceAll(v, `"`, `\"`), "&", `\u0026`),
		}
		for name, text := range tests {
			got := r.string("before " + text + " after")
			if !strings.Contains(got, Redacted) || strings.Contains(got, v) {
				t.Errorf("%s of %q came back as %q", name, v, got)
			}
			if !strings.HasPrefix(got, "before ") || !strings.HasSuffix(got, " after") {
				t.Errorf("%s: text around the secret changed: %q", name, got)
			}
			// Nothing decodable is left of the longer values.
			if len(v) > 8 {
				for _, word := range strings.Fields(got) {
					if raw, err := base64.StdEncoding.DecodeString(word); err == nil && strings.Contains(string(raw), "TESTONLY") {
						t.Errorf("%s: %q still decodes to %q", name, word, raw)
					}
				}
			}
		}
	}
}

func TestRedactKnownTokenPatterns(t *testing.T) {
	r := newRedactor(nil)
	secret := []string{
		"ghp_TESTONLY000000000000000000000000000", "gho_TESTONLY00000000000", "ghu_TESTONLY00000000000", "ghs_TESTONLY00000000000",
		"github_pat_TESTONLY_0000000000000", "sk-TESTONLY0000000000", "sk-proj-TESTONLY_000-000000", "sk_live_TESTONLY0000", "rk_live_TESTONLY0000",
		"xoxb-TESTONLY-0000", "xoxp-TESTONLY-0000", "AKIATESTONLY00000000",
		"-----BEGIN RSA PRIVATE KEY-----\nTESTONLY\n-----END RSA PRIVATE KEY-----",
		`-----BEGIN PRIVATE KEY-----\nTESTONLY\n-----END PRIVATE KEY-----`,
		"-----BEGIN EC PRIVATE KEY-----\nTESTONLY cut off",
	}
	for _, s := range secret {
		if got := r.string(`{"k":"` + s); strings.Contains(got, "TESTONLY") || !strings.HasPrefix(got, `{"k":"`+Redacted) {
			t.Errorf("%q came back as %q", s, got)
		}
	}
	for _, s := range []string{"sk-learn", "task-management-for-everyone", "ghp_ tokens", "the AKIA prefix", "-----BEGIN CERTIFICATE-----"} {
		if got := r.string(s); got != s {
			t.Errorf("ordinary text %q became %q", s, got)
		}
	}
}

func BenchmarkRedact(b *testing.B) {
	r := newRedactor(map[string][]byte{"A": []byte("ghp_TESTONLY000000000000000000000000000")})
	body := []byte(strings.Repeat(`{"id":12345,"name":"some repository","private":false},`, (4<<20)/54))
	b.SetBytes(int64(len(body)))
	for b.Loop() {
		r.bytes(body)
	}
}
