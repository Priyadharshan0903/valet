// Package placeholder finds {{secret:NAME}} in a request and swaps in the real
// values. It decides nothing about who may use a secret: that is package policy.
package placeholder

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/Priyadharshan0903/valet/internal/vault"
)

// NAME follows vault.ValidName. Anything else, such as {{secret:lower}} or a
// bare TOKEN, is ordinary text and passes through untouched (P1).
const name = `([A-Z][A-Z0-9_]{0,63})`

var (
	plain = regexp.MustCompile(`\{\{secret:` + name + `\}\}`)

	// HTTP clients often encode "{", "}" and ":" in a query, or only some of them.
	encoded = regexp.MustCompile(`(?:\{|%7[Bb]){2}secret(?::|%3[Aa])` + name + `(?:\}|%7[Dd]){2}`)
)

// Use is one secret in one location: vault.InHeaders, InQuery or InBody.
type Use struct {
	Secret string
	In     string
}

// PlaceError means a placeholder is somewhere it can never be, such as the path.
type PlaceError struct{ Place string }

func (e *PlaceError) Error() string {
	return "a placeholder is not allowed in the " + e.Place
}

// UnsafeValueError means a value would break out of its header.
type UnsafeValueError struct{ Secret string }

func (e *UnsafeValueError) Error() string {
	return fmt.Sprintf("the value of %s has a line break or a NUL, so it cannot go in a header", e.Secret)
}

// MaxFilled is how large a request may get. A small request can name a large secret
// thousands of times.
const MaxFilled = 4 << 20

var ErrTooLarge = errors.New("the request is larger than 4 MB with the secrets in it")

// Request is the part of an HTTP request that can hold placeholders.
type Request struct {
	URL     string
	Headers map[string]string
	Body    []byte
}

// Find lists each secret and location once, in a fixed order: headers, query,
// then body.
func Find(r Request) ([]Use, error) {
	if err := checkPlaces(r); err != nil {
		return nil, err
	}
	seen := map[Use]bool{}
	add := func(re *regexp.Regexp, text []byte, in string) {
		for _, m := range re.FindAllSubmatch(text, -1) {
			seen[Use{Secret: string(m[1]), In: in}] = true
		}
	}
	for _, v := range r.Headers {
		add(plain, []byte(v), vault.InHeaders)
	}
	_, query := splitQuery(r.URL)
	add(encoded, []byte(query), vault.InQuery)
	add(plain, r.Body, vault.InBody)

	order := []string{vault.InHeaders, vault.InQuery, vault.InBody}
	uses := make([]Use, 0, len(seen))
	for u := range seen {
		uses = append(uses, u)
	}
	slices.SortFunc(uses, func(a, b Use) int {
		if d := slices.Index(order, a.In) - slices.Index(order, b.In); d != 0 {
			return d
		}
		return strings.Compare(a.Secret, b.Secret)
	})
	return uses, nil
}

// Fill returns a copy of r with every placeholder replaced. Each part is
// scanned once, so a value that itself contains placeholder text is never
// expanded. values must hold every secret that Find reports.
func Fill(r Request, values map[string][]byte) (Request, error) {
	uses, err := Find(r)
	if err != nil {
		return Request{}, err
	}
	for _, u := range uses {
		value, ok := values[u.Secret]
		if !ok {
			return Request{}, errors.New("placeholder: no value for " + u.Secret)
		}
		if u.In == vault.InHeaders && bytes.ContainsAny(value, "\r\n\x00") {
			return Request{}, &UnsafeValueError{Secret: u.Secret}
		}
	}

	if filledSize(r, values) > MaxFilled {
		return Request{}, ErrTooLarge
	}

	asIs := func(v []byte) []byte { return v }
	out := Request{Headers: make(map[string]string, len(r.Headers)), Body: replace(plain, r.Body, values, asIs)}
	for k, v := range r.Headers {
		b := replace(plain, []byte(v), values, asIs)
		out.Headers[k] = string(b)
		vault.Zero(b)
	}
	before, query := splitQuery(r.URL)
	q := replace(encoded, []byte(query), values, escapeQuery)
	out.URL = before + string(q)
	vault.Zero(q)
	return out, nil
}

// filledSize is the most bytes that the secrets can take up.
func filledSize(r Request, values map[string][]byte) int {
	size := 0
	count := func(re *regexp.Regexp, text []byte, factor int) {
		for _, m := range re.FindAllSubmatchIndex(text, -1) {
			size += factor * len(values[string(text[m[2]:m[3]])])
		}
	}
	for _, v := range r.Headers {
		count(plain, []byte(v), 1)
	}
	count(plain, r.Body, 1)
	_, query := splitQuery(r.URL)
	count(encoded, []byte(query), 3) // "%XX" for one byte
	return size
}

// replace always returns fresh memory, so callers may zero the result.
func replace(re *regexp.Regexp, text []byte, values map[string][]byte, escape func([]byte) []byte) []byte {
	var out []byte
	last := 0
	for _, m := range re.FindAllSubmatchIndex(text, -1) {
		out = append(out, text[last:m[0]]...)
		out = append(out, escape(values[string(text[m[2]:m[3]])])...)
		last = m[1]
	}
	return append(out, text[last:]...)
}

// checkPlaces refuses placeholders in the scheme, host, path, fragment and
// header names, in plain or percent-encoded form.
func checkPlaces(r Request) error {
	before, _ := splitQuery(r.URL)
	if encoded.MatchString(before) {
		return &PlaceError{Place: placeInURL(before)}
	}
	if _, fragment, _ := strings.Cut(r.URL, "#"); encoded.MatchString(fragment) {
		return &PlaceError{Place: "URL fragment"}
	}
	for k := range r.Headers {
		if encoded.MatchString(k) {
			return &PlaceError{Place: "header name"}
		}
	}
	return nil
}

func placeInURL(before string) string {
	scheme, rest, ok := strings.Cut(before, "://")
	if !ok || encoded.MatchString(scheme) {
		return "URL scheme"
	}
	if host, _, _ := strings.Cut(rest, "/"); encoded.MatchString(host) {
		return "host"
	}
	return "path"
}

// splitQuery cuts a URL after its "?". It works on the raw text, because a
// parsed URL would already have changed the encoding. The fragment is dropped:
// it is never sent.
func splitQuery(raw string) (before, query string) {
	raw, _, _ = strings.Cut(raw, "#")
	i := strings.IndexByte(raw, '?')
	if i < 0 {
		return raw, ""
	}
	return raw[:i+1], raw[i+1:]
}

// escapeQuery escapes everything that could end the value or start a new one.
func escapeQuery(value []byte) []byte {
	const hex = "0123456789ABCDEF"
	out := make([]byte, 0, 3*len(value))
	for _, c := range value {
		if 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || strings.IndexByte("-._~", c) >= 0 {
			out = append(out, c)
		} else {
			out = append(out, '%', hex[c>>4], hex[c&15])
		}
	}
	return out
}
