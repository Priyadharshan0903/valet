package approval

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const maxPreview = 2 << 10

// NewPreview shortens a text and makes it safe to read. mask hides anything that
// looks like a real key.
func NewPreview(body []byte, mask func(string) string) Preview {
	p := Preview{Size: len(body)}
	if !utf8.Valid(body) {
		p.Text, p.Cut = "(not text)", true
		return p
	}
	// Masked first: a key that the cut splits in two would not be recognised.
	text := Visible(mask(string(body)))
	if len(text) > maxPreview {
		cut := maxPreview
		for !utf8.RuneStart(text[cut]) {
			cut--
		}
		text, p.Cut = text[:cut], true
	}
	p.Text = text
	return p
}

// NewHeaderPreview lists every header, because one can change what a request does,
// such as the account that it is for.
func NewHeaderPreview(headers map[string]string, mask func(string) string) Preview {
	var b strings.Builder
	for _, name := range slices.Sorted(maps.Keys(headers)) {
		fmt.Fprintf(&b, "%s: %s\n", name, headers[name])
	}
	return NewPreview([]byte(b.String()), mask)
}

// Visible writes out characters that do not show, such as the ones that reverse
// the reading order. Otherwise a request could look like another one.
func Visible(s string) string {
	var b strings.Builder
	for _, c := range s {
		if c == '\n' || c == '\t' || c == ' ' || unicode.IsPrint(c) {
			b.WriteRune(c)
		} else {
			fmt.Fprintf(&b, `\u{%X}`, c)
		}
	}
	return b.String()
}
