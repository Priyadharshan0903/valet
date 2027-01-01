package approval

import (
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const maxPreview = 2 << 10

// NewPreview shortens a text and makes it safe to read. mask hides anything that
// looks like a real key. What it hides counts as cut: a client can write something
// that only looks like a key, to hide what comes after it.
func NewPreview(body []byte, mask func(string) string) Preview {
	if !utf8.Valid(body) {
		return Preview{Text: "(not text)", Size: len(body), Cut: true}
	}
	// Masked first: a key that the cut splits in two would not be recognised.
	masked := mask(string(body))
	return shorten(masked, len(body), masked != string(body))
}

func shorten(masked string, size int, hidden bool) Preview {
	p := Preview{Size: size, Cut: hidden}
	text := Visible(masked)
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
// such as the account that it is for. Each is masked alone, so that none can hide
// the next one.
func NewHeaderPreview(headers map[string]string, mask func(string) string) Preview {
	var b strings.Builder
	size, hidden := 0, false
	for _, name := range slices.Sorted(maps.Keys(headers)) {
		line := name + ": " + headers[name]
		masked := mask(line)
		size, hidden = size+len(line)+1, hidden || masked != line
		b.WriteString(masked + "\n")
	}
	return shorten(b.String(), size, hidden)
}

// PreviewPath shows an escaped URL path. A segment that holds a key, escaped or
// not, is hidden as a whole. The others stay as they are sent, with their escapes.
func PreviewPath(path, hidden string, mask func(string) string) string {
	return eachPart(path, "/", func(segment string) string {
		decoded, err := url.PathUnescape(segment)
		if err != nil || mask(segment) != segment || mask(decoded) != decoded {
			return hidden
		}
		return Visible(segment)
	})
}

// PreviewQuery masks each parameter alone, so that none can hide the next one.
func PreviewQuery(query string, mask func(string) string) string {
	return eachPart(query, "&", func(param string) string { return Visible(mask(param)) })
}

func eachPart(s, sep string, show func(string) string) string {
	parts := strings.Split(s, sep)
	for i := range parts {
		parts[i] = show(parts[i])
	}
	return strings.Join(parts, sep)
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
