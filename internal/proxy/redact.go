package proxy

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"html"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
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
	hexes [][]byte // in lower case, to find hex in mixed case
}

// newRedactor precomputes each form in which a value could come back (R1).
func newRedactor(values map[string][]byte) *redactor {
	r := &redactor{}
	for _, v := range values {
		r.forms = append(r.forms, forms(v)...)
		r.hexes = append(r.hexes, []byte(hex.EncodeToString(v)))
	}
	slices.SortFunc(r.forms, func(a, b []byte) int { return len(b) - len(a) })
	return r
}

// forms are the ways to write a value that change it as a whole. Escapes in JSON,
// URLs and HTML change single characters, and findEscaped reads those in every form.
func forms(v []byte) [][]byte {
	s := string(v)
	out := [][]byte{[]byte(s)} // a copy, because the caller zeroes v before the response is here
	add := func(form string) {
		if !slices.ContainsFunc(out, func(f []byte) bool { return string(f) == form }) {
			out = append(out, []byte(form))
		}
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

// maxEscape is the longest escape: a JSON character that takes two of them.
const maxEscape = 12

// maxReadings is how many readings per byte a long text may have on average.
const maxReadings = 8

// maxLayers is how many encodings around an escaped text are removed. JSON inside
// JSON inside JSON needs two.
const maxLayers = 2

// span is the part b[start:end] of a text b.
type span struct{ start, end int }

// escape is a character of a text that is written as an escape.
type escape struct {
	at, size int // where it is, and how long
	char     []byte
}

// escapes lists every escape in b, also those that overlap.
func escapes(b []byte) []escape {
	var out []escape
	for i := 0; i < len(b); i++ {
		if c := b[i]; c == '%' || c == '\\' || c == '&' || c == '+' {
			if char, size := unescape(b[i:]); size > 0 {
				out = append(out, escape{i, size, char})
			}
		}
	}
	return out
}

// findEscaped adds the places where form is in b with some characters escaped. An
// encoder may escape any character, in upper or lower case, so listing the usual
// ways to escape a value would miss some.
//
// A "%" can be a character of its own or start an escape. So this follows every
// reading at the same time, in one pass over b. Ordinary text has hardly any
// readings, but a secret that repeats itself can have thousands at each place. When
// that takes too long, all of b goes.
func findEscaped(spans []span, b, form []byte, escs []escape) []span {
	type reading struct{ start, done int } // the first done bytes of form are b[start:here]
	var next [maxEscape + 1][]reading      // the readings that go on at a later place in b
	seen := make([]int, len(form))         // where each done was handled last, plus one
	budget := maxReadings*len(b) + 1<<16

	for i := 0; i < len(b); i++ {
		var char []byte
		size := 0
		for len(escs) > 0 && escs[0].at < i {
			escs = escs[1:]
		}
		if len(escs) > 0 && escs[0].at == i {
			char, size = escs[0].char, escs[0].size
		}
		here := &next[i%len(next)]
		if len(*here) == 0 && b[i] != form[0] && (size == 0 || char[0] != form[0]) {
			continue
		}
		readings := append(*here, reading{start: i})
		if budget -= len(readings); budget < 0 {
			return append(spans, span{0, len(b)})
		}
		*here = readings[:0]

		end := 0
		for _, r := range readings {
			if seen[r.done] == i+1 {
				continue
			}
			seen[r.done] = i + 1
			step := func(char []byte, size int) {
				if end > 0 || size == 0 || !bytes.HasPrefix(form[r.done:], char) {
					return
				}
				if r.done+len(char) == len(form) {
					end = i + size
					spans = append(spans, span{r.start, end})
					return
				}
				to := &next[(i+size)%len(next)]
				*to = append(*to, reading{r.start, r.done + len(char)})
			}
			step(b[i:i+1], 1)
			step(char, size)
		}
		if end > 0 {
			i = end - 1
			for j := range next {
				next[j] = next[j][:0]
			}
		}
	}
	return spans
}

// find returns where the secrets are in b, also when it was encoded several times,
// such as JSON inside JSON. It removes one encoding at a time and looks again.
func (r *redactor) find(b []byte, layers int) []span {
	escs := escapes(b)
	if len(escs) == 0 {
		return nil // without escapes, the layer above has found everything
	}
	var spans []span
	for _, f := range r.forms {
		spans = findEscaped(spans, b, f, escs)
	}
	if layers == 0 {
		return spans
	}
	for _, kind := range []byte(`\%&`) {
		inner, at := removeLayer(b, kind, escs)
		if inner == nil {
			continue
		}
		for _, s := range r.find(inner, layers-1) {
			spans = append(spans, span{int(at[s.start]), int(at[s.end])})
		}
	}
	return spans
}

// removeLayer undoes the escapes that start with kind. at[i] is where inner[i] was
// in b. inner is nil if no escape stands for the start of another one: then
// findEscaped has seen everything already.
func removeLayer(b []byte, kind byte, escs []escape) (inner []byte, at []int32) {
	if !slices.ContainsFunc(escs, func(e escape) bool { return b[e.at] == kind && bytes.ContainsAny(e.char, `\%&+`) }) {
		return nil, nil
	}
	inner, at = make([]byte, 0, len(b)), make([]int32, 0, len(b)+1)
	i := 0
	for _, e := range escs {
		if b[e.at] != kind || e.at < i {
			continue
		}
		for ; i < e.at; i++ {
			inner, at = append(inner, b[i]), append(at, int32(i))
		}
		for _, c := range e.char {
			inner, at = append(inner, c), append(at, int32(i))
		}
		i += e.size
	}
	for ; i < len(b); i++ {
		inner, at = append(inner, b[i]), append(at, int32(i))
	}
	return inner, append(at, int32(len(b)))
}

// replaceSpans puts the marker in the place of each span. Spans may overlap.
func replaceSpans(b []byte, spans []span) []byte {
	if len(spans) == 0 {
		return b
	}
	slices.SortFunc(spans, func(a, b span) int { return a.start - b.start })
	var out []byte
	last := 0
	for i, s := range spans {
		if i == 0 || s.start >= last {
			out = append(append(out, b[last:s.start]...), Redacted...)
		}
		last = max(last, s.end)
	}
	return append(out, b[last:]...)
}

// replaceHex replaces lower, a text in lower case, whatever case it has in b.
func replaceHex(b, lower []byte) []byte {
	folded := bytes.Clone(b)
	for i, c := range folded {
		if 'A' <= c && c <= 'F' {
			folded[i] = c + 'a' - 'A'
		}
	}
	var spans []span
	for from := 0; ; {
		i := bytes.Index(folded[from:], lower)
		if i < 0 {
			return replaceSpans(b, spans)
		}
		spans = append(spans, span{from + i, from + i + len(lower)})
		from += i + len(lower)
	}
}

// unescape reads the URL, JSON or HTML escape that b starts with. size is 0 if there is
// none.
func unescape(b []byte) (char []byte, size int) {
	switch {
	case b[0] == '+':
		return []byte(" "), 1
	case b[0] == '%' && len(b) >= 3:
		if n, err := strconv.ParseUint(string(b[1:3]), 16, 8); err == nil {
			return []byte{byte(n)}, 3
		}
	case b[0] == '&':
		if end := bytes.IndexByte(b[:min(len(b), maxEscape)], ';'); end > 0 {
			if c := html.UnescapeString(string(b[:end+1])); utf8.RuneCountInString(c) == 1 {
				return []byte(c), end + 1
			}
		}
	case b[0] == '\\' && len(b) >= 2:
		if i := strings.IndexByte(`"\/bfnrt`, b[1]); i >= 0 {
			return []byte{"\"\\/\b\f\n\r\t"[i]}, 2
		}
		unit := func(b []byte) (rune, bool) {
			if len(b) < 6 || b[0] != '\\' || b[1] != 'u' {
				return 0, false
			}
			n, err := strconv.ParseUint(string(b[2:6]), 16, 16)
			return rune(n), err == nil
		}
		r, ok := unit(b)
		if !ok {
			return nil, 0
		}
		if utf16.IsSurrogate(r) { // a character that takes two escapes
			low, _ := unit(b[6:])
			if r = utf16.DecodeRune(r, low); r == utf8.RuneError {
				return nil, 0
			}
			return utf8.AppendRune(nil, r), 12
		}
		return utf8.AppendRune(nil, r), 6
	}
	return nil, 0
}

func (r *redactor) bytes(b []byte) []byte {
	for _, f := range r.forms {
		b = bytes.ReplaceAll(b, f, []byte(Redacted))
	}
	for _, h := range r.hexes {
		b = replaceHex(b, h)
	}
	if bytes.ContainsAny(b, `%\&+`) {
		b = replaceSpans(b, r.find(b, maxLayers))
	}
	for _, p := range tokenPatterns {
		if slices.ContainsFunc(p.hints, func(h string) bool { return bytes.Contains(b, []byte(h)) }) {
			b = p.re.ReplaceAllLiteral(b, []byte(Redacted))
		}
	}
	return b
}

func (r *redactor) string(s string) string { return string(r.bytes([]byte(s))) }

// inName reports whether a header's name holds a secret. Go changes the case of
// names, so the case is ignored.
func (r *redactor) inName(name string) bool {
	lower := strings.ToLower(name)
	return r.string(name) != name || slices.ContainsFunc(r.forms, func(f []byte) bool {
		return strings.Contains(lower, strings.ToLower(string(f)))
	})
}
