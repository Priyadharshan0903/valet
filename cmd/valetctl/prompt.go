package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/term"

	"github.com/Priyadharshan0903/valet/internal/vault"
)

// pasteGap is how long the prompt waits for the rest of a paste after a line end,
// in a terminal that does not mark where a paste ends.
const pasteGap = 200 * time.Millisecond

// Nearly every terminal can put these marks around a paste ("bracketed paste").
// Then a slow connection cannot make half a paste look like all of it.
const (
	pasteMarksOn  = "\x1b[?2004h"
	pasteMarksOff = "\x1b[?2004l"
	pasteStart    = "\x1b[200~"
	pasteEnd      = "\x1b[201~"
)

var (
	errInterrupted = errors.New("interrupted")
	errManyLines   = errors.New("the value has more than one line, and nothing was stored. Send it from a file instead: valetctl secret set NAME < key.pem")
)

// readHidden reads a value from the terminal without showing it. It does not use
// term.ReadPassword, which stops at the first line end: the rest of a pasted key
// would then go to the shell, which shows it and keeps it in its history.
func readHidden(ctx context.Context, tty *os.File) ([]byte, error) {
	fd := int(tty.Fd())
	old, err := term.MakeRaw(fd)
	if err != nil {
		return nil, err
	}
	defer func() { _ = term.Restore(fd, old) }()
	// A terminal that cannot do this ignores it.
	_, _ = io.WriteString(tty, pasteMarksOn)
	defer func() { _, _ = io.WriteString(tty, pasteMarksOff) }()
	return readPaste(ctx, tty, pasteGap)
}

// readPaste reads one line from a terminal in raw mode, where keys such as Ctrl-C
// arrive as bytes. It takes everything that was pasted, also what it refuses.
func readPaste(ctx context.Context, r io.Reader, gap time.Duration) ([]byte, error) {
	chunks := make(chan []byte)
	stop := make(chan struct{})
	defer close(stop)
	var readErr error
	go func() {
		defer close(chunks)
		for {
			b := make([]byte, 4096)
			n, err := r.Read(b)
			if n > 0 {
				select {
				case chunks <- b[:n]:
				case <-stop:
					vault.Zero(b)
					return
				}
			}
			if err != nil {
				readErr = err
				return
			}
		}
	}()

	// The size never grows, so no copy of the value is left behind (S5). One byte
	// more than allowed is enough for the caller to see that it is too large.
	value := make([]byte, 0, vault.MaxValueSize+1)
	fail := func(err error) ([]byte, error) { vault.Zero(value[:cap(value)]); return nil, err }
	var ended, more, pasting, interrupted bool
	var mark []byte // what has arrived of pasteStart or pasteEnd
	var quiet <-chan time.Time
	add := func(b byte) {
		switch {
		case b == 0x03: // Ctrl-C
			interrupted = true
		case b == '\r' || b == '\n' || b == 0x04: // Enter, Ctrl-D
			ended = true
		case ended:
			more = true
		case b == 0x7f || b == 0x08: // Backspace
			_, size := utf8.DecodeLastRune(value)
			value = value[:len(value)-size]
		case b == 0x15: // Ctrl-U
			value = value[:0]
		case len(value) < cap(value):
			value = append(value, b)
		}
	}
	for {
		select {
		case <-ctx.Done():
			return fail(errInterrupted)
		case <-quiet:
			if more {
				return fail(errManyLines)
			}
			return value, nil
		case chunk, ok := <-chunks:
			if !ok {
				if more {
					return fail(errManyLines)
				}
				if ended || errors.Is(readErr, io.EOF) {
					return value, nil
				}
				return fail(readErr)
			}
			for _, b := range chunk {
				if len(mark) == 0 && b != pasteStart[0] {
					add(b)
					continue
				}
				mark = append(mark, b)
				switch m := string(mark); {
				case m == pasteStart || m == pasteEnd:
					pasting = m == pasteStart
					mark = mark[:0]
				case !strings.HasPrefix(pasteStart, m) && !strings.HasPrefix(pasteEnd, m):
					// Not a mark after all. The last byte may start the next one.
					keep := 0
					if b == pasteStart[0] && len(mark) > 1 {
						keep = 1
					}
					for _, b := range mark[:len(mark)-keep] {
						add(b)
					}
					mark = append(mark[:0], mark[len(mark)-keep:]...)
				}
			}
			vault.Zero(chunk)
			switch {
			case interrupted:
				return fail(errInterrupted)
			case pasting:
				quiet = nil // the end of the paste will say so
			case ended:
				quiet = time.After(gap)
			}
		}
	}
}

// confirm asks a yes or no question. Anything but yes is a no, Ctrl-C too.
func (c *cli) confirm(ctx context.Context, question string) bool {
	fmt.Fprintf(c.stderr, "%s [y/N] ", question)
	answer := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(c.stdin).ReadString('\n')
		answer <- line
	}()
	select {
	case <-ctx.Done():
		fmt.Fprintln(c.stderr)
		return false
	case a := <-answer:
		a = strings.ToLower(strings.TrimSpace(a))
		return a == "y" || a == "yes"
	}
}

// readValue reads a secret from a hidden prompt, or from stdin when piped (S4).
func (c *cli) readValue(ctx context.Context, name string) ([]byte, error) {
	var value []byte
	var err error
	if c.readHidden != nil {
		fmt.Fprintf(c.stderr, "Value for %s (hidden): ", name)
		value, err = c.readHidden(ctx)
		fmt.Fprintln(c.stderr)
	} else {
		value, err = io.ReadAll(io.LimitReader(c.stdin, vault.MaxValueSize+3))
	}
	if err != nil {
		return value, fmt.Errorf("read the value: %w", err)
	}
	value = bytes.TrimSuffix(bytes.TrimSuffix(value, []byte("\n")), []byte("\r"))
	switch {
	case len(value) == 0:
		return value, errors.New("the value is empty")
	case len(value) > vault.MaxValueSize:
		return value, errors.New("the value must be at most 64 KB")
	}
	return value, nil
}
