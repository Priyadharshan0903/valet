package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

const auditPageSize = 200 // the most that Valet returns at once

type auditEntry struct {
	ID             string    `json:"id"`
	Time           time.Time `json:"ts"`
	ClientID       string    `json:"client_id"`
	ClientName     string    `json:"client_name"`
	SecretNames    []string  `json:"secret_names"`
	Method         string    `json:"method"`
	Host           string    `json:"host"`
	Path           string    `json:"path"`
	Decision       string    `json:"decision"`
	UpstreamStatus *int      `json:"upstream_status"`
	LatencyMS      int64     `json:"latency_ms"`
	SourceIP       string    `json:"source_ip"`
}

type auditPage struct {
	Items      []auditEntry `json:"items"`
	NextCursor *string      `json:"next_cursor"`
	Total      int          `json:"total"`
}

func (c *cli) audit(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] != "tail" {
		return c.usageError("audit needs a command: tail")
	}
	fs := c.flags("audit tail", "audit tail [--client NAME] [--follow]")
	client := fs.String("client", "", "only this client")
	follow := fs.Bool("follow", false, "keep printing new requests until you press Ctrl+C")
	lines := fs.Int("lines", 20, "how many past requests to show")
	help := fs.Usage
	fs.Usage = func() {}
	if err := fs.Parse(args[1:]); errors.Is(err, flag.ErrHelp) {
		help()
		return err
	} else if err != nil || fs.NArg() > 0 {
		return c.usageError("unknown or incomplete flag for audit tail")
	}
	if *lines < 0 || *lines > auditPageSize {
		return c.usageError("--lines must be from 0 to 200")
	}

	t := &tail{ctl: c, seen: map[string]bool{}}
	if *client != "" {
		var err error
		if t.clientID, err = c.clientID(ctx, *client); err != nil {
			return err
		}
	}
	entries, err := t.fresh(ctx)
	if err != nil {
		return err
	}
	c.printEntries(entries[max(0, len(entries)-*lines):])
	if !*follow {
		if len(entries) == 0 {
			fmt.Fprintln(c.stderr, "No requests yet.")
		}
		return nil
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(cmp.Or(c.poll, 2*time.Second)):
		}
		entries, err := t.fresh(ctx)
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			fmt.Fprintln(c.stderr, "valetctl:", err) // Valet may come back
			continue
		}
		c.printEntries(entries)
	}
}

// clientID finds a client by name. A revoked client still has a history.
func (c *cli) clientID(ctx context.Context, name string) (string, error) {
	all, err := c.listClients(ctx)
	if err != nil {
		return "", err
	}
	i := slices.IndexFunc(all, func(i clientInfo) bool { return i.Name == name })
	if i < 0 {
		return "", fmt.Errorf("there is no client named %s", name)
	}
	return all[i].ClientID, nil
}

// tail remembers which entries it has returned.
type tail struct {
	ctl      *cli
	clientID string
	seen     map[string]bool
	started  bool
}

// fresh returns the entries that were not returned before, oldest first. The
// first call reads one page.
func (t *tail) fresh(ctx context.Context) ([]auditEntry, error) {
	admin, err := t.ctl.admin()
	if err != nil {
		return nil, err
	}
	var out []auditEntry
	q := url.Values{"limit": {strconv.Itoa(auditPageSize)}, "client_id": {t.clientID}}
	for {
		var page auditPage
		if err := admin.call(ctx, "GET", "/audit?"+q.Encode(), nil, &page); err != nil {
			return nil, err
		}
		reachedSeen := false
		for _, e := range page.Items {
			switch {
			case t.seen[e.ID]:
				reachedSeen = true
			case !e.running():
				out = append(out, e)
			}
		}
		if !t.started || reachedSeen || page.NextCursor == nil {
			break
		}
		q.Set("cursor", *page.NextCursor)
	}
	t.started = true
	for _, e := range out {
		t.seen[e.ID] = true
	}
	slices.Reverse(out)
	return out, nil
}

// running is true while Valet waits for the destination. The entry gets its
// result in a moment. One that stays like this was cut off, so it is shown.
func (e auditEntry) running() bool {
	return e.Decision == "allowed" && e.LatencyMS == 0 && time.Since(e.Time) < 30*time.Second
}

func (c *cli) printEntries(entries []auditEntry) {
	for _, e := range entries {
		printEntry(c.stdout, e)
	}
}

func printEntry(w io.Writer, e auditEntry) {
	result := strings.ReplaceAll(e.Decision, "denied:", "denied: ")
	switch {
	case e.Decision == "allowed" && e.UpstreamStatus != nil:
		result = fmt.Sprintf("allowed: %d", *e.UpstreamStatus)
	case e.Decision == "allowed":
		result = "allowed: no answer"
	}
	fmt.Fprintf(w, "%s  %-12s %-36s %5d ms  %s %s%s  [%s]\n", e.Time.Local().Format(time.DateTime), e.ClientName, result,
		e.LatencyMS, cmp.Or(e.Method, "-"), cmp.Or(e.Host, "-"), e.Path, strings.Join(e.SecretNames, ","))
}
