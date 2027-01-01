package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"

	"github.com/Priyadharshan0903/valet/internal/runner"
	valet "github.com/Priyadharshan0903/valet/sdk/go"
)

const runUsage = `Usage: valetctl run [--client NAME] -- COMMAND [ARGS]

Starts COMMAND with one variable per secret that this client may use, such as
GITHUB_TOKEN={{secret:GITHUB_TOKEN}}. Valet swaps in the real key when COMMAND
sends it to an allowed host. COMMAND itself never sees the key.

  --client NAME   the client to run as, made by "valetctl client create". It is
                  only needed if this machine has keys for several clients.
`

func (c *cli) runCommand(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(c.stderr)
	fs.Usage = func() { fmt.Fprint(c.stdout, runUsage) }
	name := fs.String("client", "", "")
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		return err
	} else if err != nil {
		return errUsage
	}
	if fs.NArg() == 0 {
		return c.usageError("run needs a command after --")
	}

	broker, err := c.sdkClient(*name)
	if err != nil {
		return err
	}
	broker.OnApproval = func(id string, req valet.ProxyRequest) {
		host := ""
		if u, err := url.Parse(req.URL); err == nil {
			host = u.Host
		}
		fmt.Fprintf(c.stderr, "valetctl: %s %s waits for your approval in the dashboard, for up to %.0f minutes (%s)\n",
			req.Method, host, broker.ApprovalWait.Minutes(), id)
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

// sdkClient loads the key of a client. With no name, it takes the only key there
// is.
func (c *cli) sdkClient(name string) (*valet.Client, error) {
	if name == "" {
		dir, err := c.keyDir()
		if err != nil {
			return nil, err
		}
		keys, err := filepath.Glob(filepath.Join(dir, "*.key"))
		if err != nil {
			return nil, err
		}
		switch len(keys) {
		case 0:
			return nil, fmt.Errorf("there is no client key in %s: make one with valetctl client create", dir)
		case 1:
			name = keyName(keys[0])
		default:
			names := make([]string, len(keys))
			for i, k := range keys {
				names[i] = keyName(k)
			}
			return nil, fmt.Errorf("pick a client with --client: %s", strings.Join(names, ", "))
		}
	}
	path, err := c.keyPath(name)
	if err != nil {
		return nil, err
	}
	key, err := valet.LoadKey(path)
	if err != nil {
		return nil, err
	}
	return valet.New(c.url(), key)
}

func keyName(path string) string { return strings.TrimSuffix(filepath.Base(path), ".key") }
