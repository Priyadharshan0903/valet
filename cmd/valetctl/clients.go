package main

import (
	"context"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"text/tabwriter"
	"time"

	valet "github.com/Priyadharshan0903/valet/sdk/go"
)

type clientScope struct {
	Secrets         []string `json:"secrets"`
	Routes          []string `json:"routes"`
	RateLimitPerMin int      `json:"rate_limit_per_min"`
}

type clientInfo struct {
	ClientID     string      `json:"client_id"`
	Name         string      `json:"name"`
	JKT          string      `json:"jkt"`
	Scope        clientScope `json:"scope"`
	Status       string      `json:"status"`
	TokenVersion int         `json:"token_version"`
	CreatedAt    time.Time   `json:"created_at"`
	LastSeenAt   *time.Time  `json:"last_seen_at"`
}

func (c *cli) client(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return c.usageError("client needs a command: create, list or revoke")
	}
	switch args[0] {
	case "create":
		return c.clientCreate(ctx, args[1:])
	case "list":
		return c.clientList(ctx, args[1:])
	case "revoke":
		return c.clientRevoke(ctx, args[1:])
	}
	return c.usageError("unknown client command")
}

// clientNameRE is the server's rule too. It matters most here, because the name
// becomes a file name.
var clientNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)

// keyDir is where private keys live, one file per client.
func (c *cli) keyDir() (string, error) {
	home := c.getenv("HOME")
	if home == "" {
		return "", errors.New("HOME is not set")
	}
	return filepath.Join(home, ".config", "valet"), nil
}

func (c *cli) keyPath(name string) (string, error) {
	if !clientNameRE.MatchString(name) {
		return "", errors.New("a client name uses lowercase letters, digits and dashes, and has 2 to 63 characters")
	}
	dir, err := c.keyDir()
	return filepath.Join(dir, name+".key"), err
}

func (c *cli) clientCreate(ctx context.Context, args []string) error {
	fs := c.flags("client create", "client create NAME --secrets A,B [flags]")
	secrets := fs.String("secrets", "", "secrets this client may use, separated by commas")
	var routes listFlag
	fs.Var(&routes, "routes", `extra limit on routes, such as "GET /user" (repeatable, none means no extra limit)`)
	rate := fs.Int("rate-limit", 60, "requests per minute")
	name, err := c.parseName(fs, args)
	if err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return c.usageError("client create takes one name and flags")
	}
	if *secrets == "" {
		return c.usageError("client create needs --secrets, such as --secrets GITHUB_TOKEN")
	}
	path, err := c.keyPath(name)
	if err != nil {
		return err
	}
	admin, err := c.admin()
	if err != nil {
		return err
	}

	// The key file comes first. If it cannot be written, nothing is registered.
	key, err := valet.GenerateKey()
	if err != nil {
		return err
	}
	if err := key.Save(path); errors.Is(err, os.ErrExist) {
		return fmt.Errorf("%s already exists, and valetctl never overwrites a key: pick another name, or move that file away", path)
	} else if err != nil {
		return fmt.Errorf("save the private key: %w", err)
	}

	body, err := json.Marshal(map[string]any{
		"name":       name,
		"public_jwk": map[string]string{"kty": "OKP", "crv": "Ed25519", "x": base64.RawURLEncoding.EncodeToString(key.Public())},
		"scope":      clientScope{Secrets: strings.Split(strings.ReplaceAll(*secrets, " ", ""), ","), Routes: routes, RateLimitPerMin: *rate},
	})
	if err != nil {
		return err
	}
	var info clientInfo
	if err := admin.call(ctx, "POST", "/clients", body, &info); err != nil {
		if _, ok := errors.AsType[notDone](err); ok {
			_ = os.Remove(path) // the key was never registered, so it is useless
			return err
		}
		return fmt.Errorf("%w\nThe client may exist all the same, so its key stays in %s. Look with \"valetctl client list\". "+
			"If it is not there, delete that file and try again", err, path)
	}
	fmt.Fprintf(c.stdout, "%s created (%s)\nprivate key: %s\nmay use:     %s\n", name, info.ClientID, path, strings.Join(info.Scope.Secrets, ", "))
	return nil
}

func (c *cli) clientList(ctx context.Context, args []string) error {
	if len(args) > 0 {
		return c.usageError("client list takes no arguments")
	}
	all, err := c.listClients(ctx)
	if err != nil {
		return err
	}
	if len(all) == 0 {
		fmt.Fprintln(c.stdout, "No clients yet. Add one with: valetctl client create NAME --secrets GITHUB_TOKEN")
		return nil
	}
	tw := tabwriter.NewWriter(c.stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tSTATUS\tSECRETS\tROUTES\tPER MINUTE\tLAST SEEN\tID")
	for _, i := range all {
		routes := "every route"
		if len(i.Scope.Routes) > 0 {
			routes = strings.Join(i.Scope.Routes, ", ")
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%s\t%s\n", i.Name, i.Status, strings.Join(i.Scope.Secrets, ","), routes,
			i.Scope.RateLimitPerMin, day(i.LastSeenAt), i.ClientID)
	}
	return tw.Flush()
}

func (c *cli) clientRevoke(ctx context.Context, args []string) error {
	fs := c.flags("client revoke", "client revoke NAME")
	name, err := c.parseName(fs, args)
	if err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return c.usageError("client revoke takes one name")
	}
	all, err := c.listClients(ctx)
	if err != nil {
		return err
	}
	// Two clients can have the same name if they were created at the same moment.
	// Then both are meant.
	revoked := false
	for _, i := range all {
		if i.Name != name || i.Status != "active" {
			continue
		}
		admin, err := c.admin()
		if err != nil {
			return err
		}
		if err := admin.call(ctx, "POST", "/clients/"+i.ClientID+"/revoke", nil, nil); err != nil {
			return err
		}
		revoked = true
	}
	if !revoked {
		return fmt.Errorf("there is no active client named %s", name)
	}
	fmt.Fprintf(c.stdout, "%s revoked. Its live tokens stop working on their next request.\n", name)
	return nil
}

func (c *cli) listClients(ctx context.Context) ([]clientInfo, error) {
	admin, err := c.admin()
	if err != nil {
		return nil, err
	}
	var all []clientInfo
	err = admin.call(ctx, "GET", "/clients", nil, &all)
	return all, err
}
