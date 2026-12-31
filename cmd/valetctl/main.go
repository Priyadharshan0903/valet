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
	"time"

	"golang.org/x/term"
)

const usage = `Usage: valetctl <command>

Use secrets:
  run [--client NAME] -- COMMAND [ARGS]
                                        run a command whose API calls go through Valet

Secrets:
  secret set NAME --host HOST [flags]   store a new secret, or rotate it
  secret list                           list secrets, never their values
  secret policy NAME [flags]            change where a secret may be used
  secret delete NAME [--yes]            delete a secret

Clients:
  client create NAME --secrets A,B      make a key pair here and register the public key
  client list                           list clients and what they may use
  client revoke NAME                    cut a client off at once

Audit log:
  audit tail [--client NAME] [--follow] show the latest requests, and new ones as they come

Dashboard:
  admin passkey-enroll                  print a code for your first passkey
  admin passkey-reset [--yes]           remove every passkey, if you lost yours

Other:
  version                               print the version

VALET_URL is the address of Valet (default http://127.0.0.1:8787).
Run "valetctl secret set -h" to see the flags of a command.
`

// cli holds everything a command touches, so tests can replace it.
type cli struct {
	stdin  io.Reader
	stdout io.Writer
	stderr io.Writer
	getenv func(string) string
	env    []string // the whole environment, for "run"

	// readHidden reads a line without showing it. It is nil when stdin is not a
	// terminal.
	readHidden func(context.Context) ([]byte, error)

	poll time.Duration // how often "audit tail --follow" looks, 0 for the default
}

// errUsage means the command line was wrong and the reason is already printed.
var errUsage = errors.New("usage")

// exitCode ends valetctl with the exit code of the command that "run" started.
type exitCode int

func (c exitCode) Error() string { return fmt.Sprintf("exit status %d", int(c)) }

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	c := &cli{stdin: os.Stdin, stdout: os.Stdout, stderr: os.Stderr, getenv: os.Getenv, env: os.Environ()}
	if term.IsTerminal(int(os.Stdin.Fd())) {
		c.readHidden = func(ctx context.Context) ([]byte, error) { return readHidden(ctx, os.Stdin) }
	}
	code := c.run(ctx, os.Args[1:])
	stop()
	os.Exit(code)
}

// run returns the exit code: 0 for success, 1 for a failure, 2 for a wrong
// command line, or whatever the command started by "run" returned.
func (c *cli) run(ctx context.Context, args []string) int {
	err := c.dispatch(ctx, args)
	if code, ok := errors.AsType[exitCode](err); ok {
		return int(code)
	}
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
	case "run":
		return c.runCommand(ctx, args[1:])
	case "admin":
		return c.adminCommand(ctx, args[1:])
	case "audit":
		return c.audit(ctx, args[1:])
	case "client":
		return c.client(ctx, args[1:])
	case "secret":
		return c.secret(ctx, args[1:])
	case "version", "--version":
		return c.version()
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
