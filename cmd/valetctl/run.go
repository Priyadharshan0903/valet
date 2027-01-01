package main

import (
	"context"
	"errors"
	"flag"
	"fmt"

	"github.com/Priyadharshan0903/valet/internal/runner"
)

const runUsage = `Usage: valetctl run -- COMMAND [ARGS]

Starts COMMAND with one variable per secret that this client may use, such as
GITHUB_TOKEN={{secret:GITHUB_TOKEN}}. Valet swaps in the real key when COMMAND
sends it to an allowed host. COMMAND itself never sees the key.
`

func (c *cli) runCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(c.stderr)
	fs.Usage = func() { fmt.Fprint(c.stdout, runUsage) }
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		return err
	} else if err != nil {
		return errUsage
	}
	if fs.NArg() == 0 {
		return c.usageError("run needs a command after --")
	}

	broker, err := c.broker()
	if err != nil {
		return err
	}
	code, err := runner.Run(ctx, runner.Options{
		Broker: broker, Command: fs.Args(), Env: c.env,
		Stdin: c.stdin, Stdout: c.stdout, Stderr: c.stderr,
		Interactive: c.readHidden != nil,
	})
	if err != nil {
		fmt.Fprintln(c.stderr, "valetctl:", err)
		return exitCode(max(code, 1))
	}
	if code != 0 {
		return exitCode(code)
	}
	return nil
}

// broker logs in with the temporary dev token until phase 5b.
func (c *cli) broker() (runner.Broker, error) {
	token := c.getenv("VALET_DEV_CLIENT_TOKEN")
	if token == "" {
		return nil, errors.New("set VALET_DEV_CLIENT_TOKEN to the same token that Valet was started with")
	}
	b, err := runner.NewDevBroker(c.url(), token)
	if err != nil {
		return nil, fmt.Errorf("VALET_URL: %w", err)
	}
	return b, nil
}
