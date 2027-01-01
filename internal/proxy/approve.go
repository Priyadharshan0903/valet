package proxy

import (
	"context"
	"net/http"
	"net/url"
	"time"

	"github.com/Priyadharshan0903/valet/internal/api"
	"github.com/Priyadharshan0903/valet/internal/approval"
	"github.com/Priyadharshan0903/valet/internal/problem"
)

// approve returns true if the owner has approved this exact request. The approval
// is then spent, before anything is decrypted or sent (H1). Without an approval it
// makes one that waits, and returns false.
//
// By now the request has passed every policy check, on the second try as well, so
// a secret or a client that changed in between is refused.
func (h *Handler) approve(ctx context.Context, c *call, out *outbound, ids []string) (bool, error) {
	if h.Approvals == nil {
		return false, problem.New(http.StatusForbidden, "approval_required",
			"This route needs the owner's approval, and this Valet has no dashboard to give it in.")
	}
	req := approval.Request{
		ClientID: c.client.ID, Method: out.method, URL: out.URL, Headers: out.Headers, Body: out.Body, SecretNames: out.secretNames(),
	}
	switch len(ids) {
	case 0:
	case 1:
		if err := h.Approvals.Use(ctx, c.client.ID, ids[0], req.Hash()); err != nil {
			return false, err
		}
		c.log.Info("approval used", "approval_id", ids[0])
		return true, nil
	default:
		return false, problem.New(http.StatusBadRequest, "invalid_request", "The header "+api.ApprovalHeader+" is set twice.")
	}

	mask := newRedactor(nil).string
	query := ""
	if u, err := url.Parse(out.URL); err == nil {
		query = approval.PreviewQuery(u.RawQuery, mask)
	}
	a, err := h.Approvals.Create(ctx, approval.Approval{
		ClientID: c.client.ID, ClientName: c.client.Name, RequestHash: req.Hash(), SecretNames: req.SecretNames,
		Method: out.method, Host: out.host, Path: approval.PreviewPath(out.path, Redacted, mask), Query: query,
		Headers: approval.NewHeaderPreview(out.Headers, mask), Body: approval.NewPreview(out.Body, mask),
	})
	if err != nil {
		return false, err
	}
	c.pending = &api.ApprovalPending{ApprovalID: a.ID, StatusURL: "/v1/approvals/" + a.ID, ExpiresAt: time.Unix(a.ExpiresAt, 0).UTC()}
	if h.Waiting != nil {
		if err := h.Waiting(ctx, a.ClientName, a.Method, a.Host); err != nil {
			c.log.Warn("could not tell the owner about a waiting request", "error", err)
		}
	}
	return false, nil
}
