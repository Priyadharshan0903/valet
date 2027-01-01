// Command valetctl is the owner's command line for Valet.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"golang.org/x/term"
)

const usage = `Usage: valetctl <command>

Secrets:
  secret set NAME --host HOST [flags]   store a new secret, or rotate it
  secret list                           list secrets, never their values
  secret policy NAME [flags]            change where a secret may be used
  secret delete NAME [--yes]            delete a secret

VALET_URL is the address of Valet (default http://127.0.0.1:8787).
Run "valetctl secret set -h" to see the flags of a command.
`

// cli holds everything a command touches, so tests can replace it.
type cli struct {
	stdin  io.Reader
	stdout io.Writer
	stderr io.Writer
	getenv func(string) string

	// readHidden reads a line without showing it. It is nil when stdin is not a
	// terminal.
	readHidden func() ([]byte, error)
}

// errUsage means the command line was wrong and the reason is already printed.
var errUsage = errors.New("usage")

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	c := &cli{stdin: os.Stdin, stdout: os.Stdout, stderr: os.Stderr, getenv: os.Getenv}
	if fd := int(os.Stdin.Fd()); term.IsTerminal(fd) {
		c.readHidden = func() ([]byte, error) { return term.ReadPassword(fd) }
	}
	code := c.run(ctx, os.Args[1:])
	stop()
	os.Exit(code)
}

// run returns the exit code: 0 for success, 1 for a failure, 2 for a wrong
// command line.
func (c *cli) run(ctx context.Context, args []string) int {
	err := c.dispatch(ctx, args)
	switch {
	case err == nil, errors.Is(err, flag.ErrHelp):
		return 0
	case errors.Is(err, errUsage):
		return 2
	default:
		fmt.Fprintln(c.stderr, "valetctl:", err)
		return 1
	}
}

func (c *cli) dispatch(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return c.usageError("a command is required")
	}
	switch args[0] {
	case "secret":
		return c.secret(ctx, args[1:])
	case "help", "-h", "-help", "--help":
		fmt.Fprint(c.stdout, usage)
		return nil
	}
	return c.usageError("unknown command")
}

func (c *cli) usageError(msg string) error {
	fmt.Fprintf(c.stderr, "valetctl: %s\n\n%s", msg, usage)
	return errUsage
}
