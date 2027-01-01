package proxy

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

func TestRedactEveryFormOfAUsedSecret(t *testing.T) {
	values := []string{
		"TESTONLY-plain-value-1234",
		"TESTONLY+/=&?% \"quoted\"/slash",
		"p4ss!",
		`TESTONLY%25\u0041\\100%`,
		"TESTONLY-é-\U0001F511-\t",
	}
	for _, v := range values {
		r := newRedactor(map[string][]byte{"A": []byte(v)})
		tests := map[string]string{
			"plain":                 v,
			"query escaped":         url.QueryEscape(v),
			"path escaped":          url.PathEscape(v),
			"mixed case escapes":    strings.NewReplacer("%2B", "%2b", "%3D", "%3d", "%22", "%22").Replace(url.QueryEscape(v)),
			"every byte escaped":    everyByte(v),
			"spaces as plus":        strings.ReplaceAll(url.QueryEscape(v), "%20", "+"),
			"base64":                base64.StdEncoding.EncodeToString([]byte(v)),
			"base64 for URLs":       base64.URLEncoding.EncodeToString([]byte(v)),
			"base64 of user:key":    base64.StdEncoding.EncodeToString([]byte("me:" + v)),
			"base64 of a header":    base64.StdEncoding.EncodeToString([]byte("Bearer " + v + "\r\n")),
			"base64 of token=key&x": base64.RawURLEncoding.EncodeToString([]byte("t=" + v + "&x")),
			"hex":                   hex.EncodeToString([]byte(v)),
			"JSON escaped":          strings.ReplaceAll(strings.ReplaceAll(v, `"`, `\"`), "/", `\/`),
			"base64 in JSON":        strings.ReplaceAll(base64.StdEncoding.EncodeToString([]byte(v)), "/", `\/`),
			"base64 in a URL":       url.QueryEscape(base64.StdEncoding.EncodeToString([]byte(v))),
			"all JSON escapes":      strings.NewReplacer(`"`, `\"`, "/", `\/`, "&", `\u0026`, "=", `\u003D`).Replace(v),
			"every rune escaped":    everyRune(v),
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

func everyByte(s string) string {
	var out strings.Builder
	for i := range len(s) {
		fmt.Fprintf(&out, "%%%02x", s[i])
	}
	return out.String()
}

func everyRune(s string) string {
	var out strings.Builder
	for _, unit := range utf16.Encode([]rune(s)) {
		fmt.Fprintf(&out, `\u%04X`, unit)
	}
	return out.String()
}

// Text that only looks like the start of an escape or of a secret stays as it is.
func TestRedactLeavesOtherTextAlone(t *testing.T) {
	r := newRedactor(map[string][]byte{"A": []byte("a%b\\c"), "B": []byte("\U0001F511 key")})
	for _, s := range []string{"%", "a%", "a%2", "a%zz", `\`, `\u`, `\u12`, `\ud83d`, `\ud83d\u0041`, `\ud83d\udd11`, "+", `a\u0025b\`, "100%+"} {
		if got := r.string(s); got != s {
			t.Errorf("%q became %q", s, got)
		}
	}
}

// Different escapes in one value, as after encoding it twice.
func TestRedactMixedEscapes(t *testing.T) {
	r := newRedactor(map[string][]byte{"A": []byte("TESTONLY+/=")})
	for _, s := range []string{`\u0054ESTONLY%2B%2f=`, `TESTONL\u0059%2b\/%3D`, `%54ESTONLY+\u002f\u003d`} {
		if got := r.string("before " + s + " after"); got != "before "+Redacted+" after" {
			t.Errorf("%q became %q", s, got)
		}
	}
}

// A value with many readings must not take forever, and must not come back either.
func TestRedactManyReadings(t *testing.T) {
	for _, tt := range []struct{ secret, text string }{
		{strings.Repeat(`\`, 60) + "x", strings.Repeat(`\`, 2000)},
		{strings.Repeat("a", 512) + "!", strings.Repeat("a", 512<<10) + "%21"},
		{strings.Repeat("a", 64<<10), "%" + strings.Repeat("a", 1<<20)},
	} {
		r := newRedactor(map[string][]byte{"A": []byte(tt.secret)})
		start := time.Now()
		got := r.string(tt.text)
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("%d bytes of secret: it took %v", len(tt.secret), d)
		}
		if strings.HasSuffix(got, "a%21") || strings.Contains(got, tt.secret) {
			t.Errorf("%d bytes of secret: it is still there", len(tt.secret))
		}
	}
}

func FuzzRedact(f *testing.F) {
	f.Add("TESTONLY+/=", `before \u0054ESTONLY%2B%2f=`)
	f.Add("a%25b", "a%2525b a%25b")
	f.Fuzz(func(t *testing.T, secret, text string) {
		if len(secret) < 5 || strings.Contains(Redacted, secret) {
			return
		}
		r := newRedactor(map[string][]byte{"A": []byte(secret)})
		if got := r.string("\x00" + everyByte(secret) + "\x00"); strings.Contains(got, everyByte(secret)) {
			t.Errorf("%q is still in %q with escapes", secret, got)
		}
		for _, s := range []string{text, text + everyByte(secret) + text, text + secret} {
			if got := r.string(s); strings.Contains(got, secret) && !strings.Contains(strings.ReplaceAll(got, Redacted, "\x00"), secret) {
				t.Skip() // made by the marker itself
			} else if strings.Contains(got, secret) {
				t.Errorf("%q is still in %q", secret, got)
			}
		}
	})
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

// The slowest text is one that is full of escapes.
func BenchmarkRedactEscapes(b *testing.B) {
	r := newRedactor(map[string][]byte{"A": []byte("ghp_TESTONLY000000000000000000000000000")})
	body := []byte(strings.Repeat(`line\n\u003cbr\u003e%20a+b\"`, (4<<20)/29))
	b.SetBytes(int64(len(body)))
	for b.Loop() {
		r.bytes(body)
	}
}
