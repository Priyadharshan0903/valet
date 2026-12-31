package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
)

// flags returns a quiet FlagSet. Its own errors would repeat the argument, which
// could be a secret value.
func (c *cli) flags(name, synopsis string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {
		fmt.Fprintf(c.stdout, "Usage: valetctl %s\n", synopsis)
		fs.SetOutput(c.stdout)
		fs.PrintDefaults()
		fs.SetOutput(io.Discard)
	}
	return fs
}

// parseName parses "NAME [flags]" and returns NAME. The flag package alone would
// stop at the first argument that is not a flag.
func (c *cli) parseName(fs *flag.FlagSet, args []string) (string, error) {
	name := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		name, args = args[0], args[1:]
	}
	if err := c.parse(fs, args); err != nil {
		return "", err
	}
	if name == "" {
		return "", c.usageError(fs.Name() + " needs a name first")
	}
	return name, nil
}

func (c *cli) parse(fs *flag.FlagSet, args []string) error {
	help := fs.Usage
	fs.Usage = func() {} // the flag package also calls it for a wrong flag
	err := fs.Parse(args)
	if errors.Is(err, flag.ErrHelp) {
		help()
		return err
	}
	if err != nil {
		return c.usageError("unknown or incomplete flag for " + fs.Name())
	}
	return nil
}
