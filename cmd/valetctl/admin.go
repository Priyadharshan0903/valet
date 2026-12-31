package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

func (c *cli) adminCommand(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return c.usageError("admin needs a command: passkey-enroll or passkey-reset")
	}
	switch args[0] {
	case "passkey-enroll":
		return c.passkeyEnroll(ctx, args[1:])
	case "passkey-reset":
		return c.passkeyReset(ctx, args[1:])
	}
	return c.usageError("unknown admin command")
}

// passkeyEnroll prints the code that allows the first passkey. It comes from
// here and not from the dashboard, so that a stolen session cannot ask for it.
func (c *cli) passkeyEnroll(ctx context.Context, args []string) error {
	if len(args) > 0 {
		return c.usageError("admin passkey-enroll takes no arguments")
	}
	client, err := c.admin()
	if err != nil {
		return err
	}
	var out struct {
		Code      string    `json:"code"`
		ExpiresAt time.Time `json:"expires_at"`
		URL       string    `json:"url"`
	}
	if err := client.call(ctx, "POST", "/passkeys/code", nil, &out); err != nil {
		return err
	}
	fmt.Fprintf(c.stdout, "%s\n", out.Code)
	fmt.Fprintf(c.stderr, "Works once, until %s. Paste it in the dashboard (%s) when it asks for your first passkey.\n",
		out.ExpiresAt.Local().Format("15:04"), out.URL)
	return nil
}

func (c *cli) passkeyReset(ctx context.Context, args []string) error {
	fs := c.flags("admin passkey-reset", "admin passkey-reset [--yes]")
	yes := fs.Bool("yes", false, "do not ask for confirmation")
	if err := c.parse(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return c.usageError("admin passkey-reset takes no arguments")
	}
	client, err := c.admin()
	if err != nil {
		return err
	}
	if !*yes && !c.confirm("Remove every passkey? You will need a new code to add one.") {
		return errors.New("nothing removed")
	}
	if err := client.call(ctx, "DELETE", "/passkeys", nil, nil); err != nil {
		return err
	}
	fmt.Fprintln(c.stdout, "All passkeys are removed. Add a new one with: valetctl admin passkey-enroll")
	return nil
}

// confirm asks on stderr and takes anything but a clear yes as no.
func (c *cli) confirm(question string) bool {
	fmt.Fprintf(c.stderr, "%s [y/N] ", question)
	answer, _ := bufio.NewReader(c.stdin).ReadString('\n')
	a := strings.ToLower(strings.TrimSpace(answer))
	return a == "y" || a == "yes"
}
