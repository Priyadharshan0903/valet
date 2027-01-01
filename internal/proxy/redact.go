package proxy

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/jsontext"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// Redacted replaces every secret found in a response.
const Redacted = "[REDACTED:VALET]"

// tokenPattern is a well-known key format (R2). An upstream could return a key
// that Valet never sent, for example from a "create API key" endpoint.
type tokenPattern struct {
	hints []string // the pattern is only tried if one of these is present, for speed
	re    *regexp.Regexp
}

// The minimum lengths keep ordinary words such as "sk-learn" intact.
var tokenPatterns = []tokenPattern{
	{[]string{"gho_", "ghp_", "ghr_", "ghs_", "ghu_"}, regexp.MustCompile(`gh[oprsu]_[A-Za-z0-9]{16,}`)},
	{[]string{"github_pat_"}, regexp.MustCompile(`github_pat_[A-Za-z0-9_]{16,}`)},
	{[]string{"sk-"}, regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{16,}`)},
	{[]string{"k_live_"}, regexp.MustCompile(`[sr]k_live_[A-Za-z0-9]{10,}`)},
	{[]string{"xox"}, regexp.MustCompile(`xox[abprs]-[A-Za-z0-9-]{10,}`)},
	{[]string{"AKIA"}, regexp.MustCompile(`AKIA[0-9A-Z]{16}`)},
	// The whole block goes, or everything after it when the end is missing.
	{[]string{"-----BEGIN"}, regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\z)`)},
}

// redactor removes the secrets used in one request from its response.
type redactor struct {
	forms [][]byte // longest first
}

// newRedactor precomputes each form in which a value could come back (R1).
func newRedactor(values map[string][]byte) *redactor {
	r := &redactor{}
	for _, v := range values {
		r.forms = append(r.forms, forms(v)...)
	}
	slices.SortFunc(r.forms, func(a, b []byte) int { return len(b) - len(a) })
	return r
}

// htmlEscapes is how many JSON encoders write these three characters.
var htmlEscapes = strings.NewReplacer("&", `\u0026`, "<", `\u003c`, ">", `\u003e`)

func forms(v []byte) [][]byte {
	s := string(v)
	out := [][]byte{[]byte(s)} // a copy, because the caller zeroes v before the response is here
	add := func(form string) {
		if form != s && !slices.ContainsFunc(out, func(f []byte) bool { return string(f) == form }) {
			out = append(out, []byte(form))
		}
	}
	if quoted, err := jsontext.AppendQuote(nil, v); err == nil {
		q := string(quoted[1 : len(quoted)-1])
		add(q)
		add(strings.ReplaceAll(q, "/", `\/`))
		add(htmlEscapes.Replace(q))
	}
	for _, e := range []string{url.QueryEscape(s), url.PathEscape(s), strings.ReplaceAll(url.QueryEscape(s), "+", "%20")} {
		add(e)
		add(lowerEscapes(e))
	}
	add(hex.EncodeToString(v))
	add(strings.ToUpper(hex.EncodeToString(v)))
	for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
		for shift := range 3 {
			if f := base64Core(enc, v, shift); shift == 0 || len(f) >= 5 {
				add(f)
			}
		}
	}
	return out
}

// base64Core is the part of a base64 text that depends on v alone when v starts
// shift bytes into a 3 byte group. This also finds a key that was encoded
// together with other text, such as base64("user:KEY").
func base64Core(enc *base64.Encoding, v []byte, shift int) string {
	full := enc.EncodeToString(append(make([]byte, shift), v...))
	start := (shift*8 + 5) / 6
	end := (shift + len(v)) * 8 / 6
	if shift == 0 && end == 0 || start > end {
		return full
	}
	return full[start:end]
}

var percentEscape = regexp.MustCompile(`%[0-9A-F]{2}`)

func lowerEscapes(s string) string { return percentEscape.ReplaceAllStringFunc(s, strings.ToLower) }

func (r *redactor) bytes(b []byte) []byte {
	for _, f := range r.forms {
		b = bytes.ReplaceAll(b, f, []byte(Redacted))
	}
	for _, p := range tokenPatterns {
		if slices.ContainsFunc(p.hints, func(h string) bool { return bytes.Contains(b, []byte(h)) }) {
			b = p.re.ReplaceAllLiteral(b, []byte(Redacted))
		}
	}
	return b
}

func (r *redactor) string(s string) string { return string(r.bytes([]byte(s))) }
