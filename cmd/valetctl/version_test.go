package main

import (
	"strings"
	"testing"
)

func TestVersion(t *testing.T) {
	f := newFixture(t)
	for _, arg := range []string{"version", "--version"} {
		if code, out, _ := f.run("", arg); code != 0 || len(strings.Fields(out)) != 2 {
			t.Errorf("%s: exit %d, %q", arg, code, out)
		}
	}
}
