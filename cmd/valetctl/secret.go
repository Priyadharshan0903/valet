package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Priyadharshan0903/valet/internal/vault"
)

type secretPolicy struct {
	AllowedHosts   []string `json:"allowed_hosts"`
	AllowedRoutes  []string `json:"allowed_routes"`
	AllowedIn      []string `json:"allowed_in"`
	ApprovalRoutes []string `json:"approval_routes"`
}

type secretMeta struct {
	Name        string       `json:"name"`
	Fingerprint string       `json:"fingerprint"`
	Version     int          `json:"version"`
	Policy      secretPolicy `json:"policy"`
	CreatedAt   time.Time    `json:"created_at"`
	RotatedAt   *time.Time   `json:"rotated_at"`
	LastUsedAt  *time.Time   `json:"last_used_at"`
}

func (c *cli) secret(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return c.usageError("secret needs a command: set, list, policy or delete")
	}
	switch args[0] {
	case "set":
		return c.secretSet(ctx, args[1:])
	case "list":
		return c.secretList(ctx, args[1:])
	case "policy":
		return c.secretPolicy(ctx, args[1:])
	case "delete":
		return c.secretDelete(ctx, args[1:])
	}
	return c.usageError("unknown secret command")
}

// listFlag is a flag that can be given more than once.
type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ", ") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

// policyFlags are shared by "secret set" and "secret policy".
type policyFlags struct {
	hosts, routes, in, approvals listFlag
	allRoutes, noApprovals       bool
}

func (p *policyFlags) register(fs *flag.FlagSet) {
	fs.Var(&p.hosts, "host", "allowed host, such as api.github.com (repeatable)")
	fs.Var(&p.routes, "route", `allowed route, such as "GET /user/repos" (repeatable, none means every route)`)
	fs.Var(&p.in, "in", "where the placeholder may appear: headers, query or body (repeatable, default headers)")
	fs.Var(&p.approvals, "approval-route", `route that needs your approval, such as "DELETE /repos/*/*" (repeatable)`)
}

func (p *policyFlags) given() bool {
	return len(p.hosts)+len(p.routes)+len(p.in)+len(p.approvals) > 0 || p.allRoutes || p.noApprovals
}

// apply replaces only the parts that were given, so changing the hosts cannot
// drop a route rule by accident.
func (p *policyFlags) apply(old secretPolicy) secretPolicy {
	replace := func(dst *[]string, given listFlag) {
		if len(given) > 0 {
			*dst = given
		}
	}
	replace(&old.AllowedHosts, p.hosts)
	replace(&old.AllowedRoutes, p.routes)
	replace(&old.AllowedIn, p.in)
	replace(&old.ApprovalRoutes, p.approvals)
	if p.allRoutes {
		old.AllowedRoutes = nil
	}
	if p.noApprovals {
		old.ApprovalRoutes = nil
	}
	return old
}

// parseNamed parses "NAME [flags]" and checks the name.
func (c *cli) parseNamed(fs *flag.FlagSet, synopsis string, args []string) (string, error) {
	fs.SetOutput(io.Discard) // flag errors quote the argument, which could be a value
	fs.Usage = func() {}
	help := func() error {
		fmt.Fprintf(c.stdout, "Usage: valetctl %s\n", synopsis)
		fs.SetOutput(c.stdout)
		fs.PrintDefaults()
		return flag.ErrHelp
	}
	name := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		name, args = args[0], args[1:]
	}
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		return "", help()
	} else if err != nil {
		return "", c.usageError("unknown or incomplete flag for " + fs.Name())
	}
	if name == "" {
		return "", c.usageError(fs.Name() + " needs a secret name first")
	}
	if !vault.ValidName(name) {
		return "", c.usageError("a secret name uses A-Z, 0-9 and _, starts with a letter and has at most 64 characters")
	}
	return name, nil
}

func (c *cli) secretSet(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("secret set", flag.ContinueOnError)
	var pf policyFlags
	pf.register(fs)
	name, err := c.parseNamed(fs, "secret set NAME [flags]", args)
	if err != nil {
		return err
	}
	if fs.NArg() > 0 {
		// S4. The argument is not repeated here, because it may be the real key.
		return c.usageError("secret set never takes the value as an argument, because it would stay in your shell history. " +
			"Run it without the value and paste it at the prompt. If that was a real key, rotate it")
	}
	client, err := c.admin()
	if err != nil {
		return err
	}
	// Rotating with flags changes only the parts that were named, like
	// "secret policy". Otherwise "--host" alone would drop the route rules.
	var policy *secretPolicy
	if pf.given() {
		old, _, err := c.findSecret(ctx, name)
		if err != nil {
			return err
		}
		p := pf.apply(old.Policy)
		policy = &p
	}
	value, err := c.readValue(name)
	defer func() { vault.Zero(value) }()
	if err != nil {
		return err
	}

	body, err := setBody(value, policy)
	defer func() { vault.Zero(body) }()
	if err != nil {
		return err
	}
	var meta secretMeta
	if err := client.call(ctx, "PUT", "/secrets/"+name, body, &meta); err != nil {
		return err
	}
	verb := "stored"
	if meta.Version > 1 {
		verb = "rotated"
	}
	fmt.Fprintf(c.stdout, "%s %s (version %d, hosts %s)\n", name, verb, meta.Version, strings.Join(meta.Policy.AllowedHosts, ", "))
	return nil
}

// setBody builds the JSON by hand, so the value never becomes a Go string,
// which could not be zeroed (S5).
func setBody(value []byte, policy *secretPolicy) ([]byte, error) {
	body, err := jsontext.AppendQuote(append(make([]byte, 0, 6*len(value)+1024), `{"value":`...), value)
	if err != nil {
		return body, errors.New("the value is not valid UTF-8 text")
	}
	if policy != nil {
		p, err := json.Marshal(policy)
		if err != nil {
			return body, err
		}
		body = append(append(body, `,"policy":`...), p...)
	}
	return append(body, '}'), nil
}

// readValue reads a secret from a hidden prompt, or from stdin when piped (S4).
func (c *cli) readValue(name string) ([]byte, error) {
	var value []byte
	var err error
	if c.readHidden != nil {
		fmt.Fprintf(c.stderr, "Value for %s (hidden): ", name)
		value, err = c.readHidden()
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

func (c *cli) secretList(ctx context.Context, args []string) error {
	if len(args) > 0 {
		return c.usageError("secret list takes no arguments")
	}
	metas, err := c.listSecrets(ctx)
	if err != nil {
		return err
	}
	if len(metas) == 0 {
		fmt.Fprintln(c.stdout, "No secrets yet. Add one with: valetctl secret set NAME --host api.example.com")
		return nil
	}
	tw := tabwriter.NewWriter(c.stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tVERSION\tENDS IN\tHOSTS\tCREATED\tROTATED\tLAST USED")
	for _, m := range metas {
		fmt.Fprintf(tw, "%s\t%d\t%s\t%s\t%s\t%s\t%s\n", m.Name, m.Version, orDash(m.Fingerprint),
			strings.Join(m.Policy.AllowedHosts, ","), day(&m.CreatedAt), day(m.RotatedAt), day(m.LastUsedAt))
	}
	return tw.Flush()
}

func (c *cli) secretPolicy(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("secret policy", flag.ContinueOnError)
	var pf policyFlags
	pf.register(fs)
	fs.BoolVar(&pf.allRoutes, "all-routes", false, "remove the route rules, so every route on the allowed hosts is allowed")
	fs.BoolVar(&pf.noApprovals, "no-approvals", false, "remove the approval routes")
	name, err := c.parseNamed(fs, "secret policy NAME [flags]\n\nOnly the parts you name change. With no flags, it prints the policy.", args)
	if err != nil {
		return err
	}
	switch {
	case fs.NArg() > 0:
		return c.usageError("secret policy takes one name and flags")
	case pf.allRoutes && len(pf.routes) > 0:
		return c.usageError("use --route or --all-routes, not both")
	case pf.noApprovals && len(pf.approvals) > 0:
		return c.usageError("use --approval-route or --no-approvals, not both")
	}
	m, found, err := c.findSecret(ctx, name)
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("there is no secret named %s", name)
	}
	if pf.given() {
		body, err := json.Marshal(pf.apply(m.Policy))
		if err != nil {
			return err
		}
		client, err := c.admin()
		if err != nil {
			return err
		}
		if err := client.call(ctx, "PATCH", "/secrets/"+name+"/policy", body, &m); err != nil {
			return err
		}
	}
	c.printPolicy(m)
	return nil
}

func (c *cli) printPolicy(m secretMeta) {
	orAll := func(routes []string, empty string) string {
		if len(routes) == 0 {
			return empty
		}
		return strings.Join(routes, ", ")
	}
	fmt.Fprintf(c.stdout, "%s\n  hosts:      %s\n  routes:     %s\n  allowed in: %s\n  approval:   %s\n", m.Name,
		strings.Join(m.Policy.AllowedHosts, ", "), orAll(m.Policy.AllowedRoutes, "every route"),
		strings.Join(m.Policy.AllowedIn, ", "), orAll(m.Policy.ApprovalRoutes, "never"))
}

func (c *cli) secretDelete(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("secret delete", flag.ContinueOnError)
	yes := fs.Bool("yes", false, "do not ask for confirmation")
	name, err := c.parseNamed(fs, "secret delete NAME [--yes]", args)
	if err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return c.usageError("secret delete takes one name")
	}
	client, err := c.admin()
	if err != nil {
		return err
	}
	if !*yes {
		fmt.Fprintf(c.stderr, "Delete %s? This cannot be undone. [y/N] ", name)
		answer, _ := bufio.NewReader(c.stdin).ReadString('\n')
		if a := strings.ToLower(strings.TrimSpace(answer)); a != "y" && a != "yes" {
			return errors.New("not deleted")
		}
	}
	if err := client.call(ctx, "DELETE", "/secrets/"+name, nil, nil); err != nil {
		return err
	}
	fmt.Fprintf(c.stdout, "%s deleted\n", name)
	return nil
}

func (c *cli) listSecrets(ctx context.Context) ([]secretMeta, error) {
	client, err := c.admin()
	if err != nil {
		return nil, err
	}
	var metas []secretMeta
	err = client.call(ctx, "GET", "/secrets", nil, &metas)
	return metas, err
}

func (c *cli) findSecret(ctx context.Context, name string) (secretMeta, bool, error) {
	metas, err := c.listSecrets(ctx)
	if err != nil {
		return secretMeta{}, false, err
	}
	for _, m := range metas {
		if m.Name == name {
			return m, true, nil
		}
	}
	return secretMeta{}, false, nil
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func day(t *time.Time) string {
	if t == nil {
		return "-"
	}
	return t.Local().Format("2006-01-02 15:04")
}
