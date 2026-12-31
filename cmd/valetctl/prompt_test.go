package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/Priyadharshan0903/valet/internal/vault"
)

// testGap is long enough for a slow test machine and short enough to wait for.
const testGap = 50 * time.Millisecond

func TestReadPaste(t *testing.T) {
	const pem = "-----BEGIN TEST KEY-----\rTESTONLY\r-----END TEST KEY-----\r"
	tests := []struct {
		name  string
		typed []string // one entry for each read
		want  string
		err   error
	}{
		{"one line", []string{"abc\r"}, "abc", nil},
		{"one line with an extra line end", []string{"abc\r\n\r"}, "abc", nil},
		{"typed", []string{"a", "b", "c", "\r"}, "abc", nil},
		{"a line over the terminal's own limit", []string{strings.Repeat("a", 5000) + "\r"}, strings.Repeat("a", 5000), nil},
		{"backspace", []string{"abx\x7fc\x7f\x7fé\x7fd\r"}, "ad", nil},
		{"backspace on nothing", []string{"\x7fa\r"}, "a", nil},
		{"Ctrl-U", []string{"wrong\x15right\r"}, "right", nil},
		{"Ctrl-C", []string{"abc", "\x03"}, "", errInterrupted},
		{"a pasted PEM key", []string{pem}, "", errManyLines},
		{"a pasted PEM key in pieces", []string{pem[:30], pem[30:]}, "", errManyLines},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, w := io.Pipe()
			defer r.Close()
			taken := make(chan bool, 1)
			go func() {
				for _, s := range tt.typed {
					if _, err := io.WriteString(w, s); err != nil {
						taken <- false
						return
					}
				}
				taken <- true
			}()
			got, err := readPaste(t.Context(), r, testGap)
			if string(got) != tt.want || !errors.Is(err, tt.err) {
				t.Fatalf("got %q, err %v; want %q, %v", got, err, tt.want, tt.err)
			}
			if !<-taken { // what is left would go to the shell
				t.Error("part of the input was not read")
			}
		})
	}
}

func TestReadPasteLimitsTheSize(t *testing.T) {
	c := &cli{stderr: io.Discard, readHidden: func(ctx context.Context) ([]byte, error) {
		return readPaste(ctx, strings.NewReader(strings.Repeat("a", 2*vault.MaxValueSize)+"\r"), testGap)
	}}
	if _, err := c.readValue(t.Context(), "A"); err == nil || !strings.Contains(err.Error(), "at most 64 KB") {
		t.Fatalf("err = %v", err)
	}
}

// Ctrl-C ends every question, also when nothing is typed.
func TestQuestionsCanBeInterrupted(t *testing.T) {
	stdin, w := io.Pipe()
	defer w.Close()
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(testGap, cancel)

	var stderr bytes.Buffer
	if (&cli{stdin: stdin, stderr: &stderr}).confirm(ctx, "Delete A?") {
		t.Error("an interrupted question counts as yes")
	}
	if _, err := readPaste(ctx, stdin, testGap); !errors.Is(err, errInterrupted) {
		t.Errorf("readPaste: err = %v", err)
	}
}
