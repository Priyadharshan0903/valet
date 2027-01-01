// Package notify tells the owner that a request waits for approval, through ntfy
// (https://ntfy.sh).
package notify

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// timeout keeps a slow ntfy from holding up the request.
const timeout = 3 * time.Second

// Ntfy publishes to one topic. Anyone who knows the topic can read it, so the
// topic is treated like a secret, and the message says no more than it must.
type Ntfy struct {
	// Topic returns the address of the topic, such as https://ntfy.sh/<topic>.
	Topic     func(context.Context) (string, error)
	Dashboard *url.URL
	Transport http.RoundTripper
}

// Waiting sends a message about one request. It has the client, method and host,
// and a link to the dashboard. There is no link that approves.
func (n *Ntfy) Waiting(ctx context.Context, client, method, host string) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	topic, err := n.Topic(ctx)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, topic, strings.NewReader(fmt.Sprintf("%s wants to send %s to %s.", client, method, host)))
	if err != nil {
		return errors.New("the ntfy address is not a valid URL") // err would quote it
	}
	req.Header.Set("Title", "Valet: a request needs your approval")
	req.Header.Set("Click", n.Dashboard.String()+"/#/approvals")
	resp, err := n.Transport.RoundTrip(req)
	if err != nil {
		return fmt.Errorf("could not reach ntfy: %w", withoutURL(err))
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("ntfy answered with status %d", resp.StatusCode)
	}
	return nil
}

func withoutURL(err error) error {
	if u, ok := errors.AsType[*url.Error](err); ok {
		return u.Err
	}
	return err
}
