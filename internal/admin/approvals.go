package admin

import (
	"net/http"
	"time"

	"github.com/Priyadharshan0903/valet/internal/approval"
	"github.com/Priyadharshan0903/valet/internal/httpjson"
	"github.com/Priyadharshan0903/valet/internal/problem"
)

// approvalJSON mirrors Approval in web/src/api/types.ts. The hash stays inside.
type approvalJSON struct {
	ApprovalID  string    `json:"approval_id"`
	ClientID    string    `json:"client_id"`
	ClientName  string    `json:"client_name"`
	SecretNames []string  `json:"secret_names"`
	Method      string    `json:"method"`
	Host        string    `json:"host"`
	Path        string    `json:"path"`
	Query       string    `json:"query"`
	Headers     string    `json:"headers"`
	HeadersCut  bool      `json:"headers_cut"`
	Body        string    `json:"body"`
	BodySize    int       `json:"body_size"`
	BodyCut     bool      `json:"body_cut"`
	Status      string    `json:"status"`
	CreatedAt   time.Time `json:"created_at"`
	ExpiresAt   time.Time `json:"expires_at"`
}

func toApprovalJSON(a approval.Approval) approvalJSON {
	return approvalJSON{
		ApprovalID: a.ID, ClientID: a.ClientID, ClientName: a.ClientName, SecretNames: a.SecretNames,
		Method: a.Method, Host: a.Host, Path: a.Path, Query: a.Query,
		Headers: a.Headers.Text, HeadersCut: a.Headers.Cut, Body: a.Body.Text, BodySize: a.Body.Size, BodyCut: a.Body.Cut,
		Status: string(a.Status), CreatedAt: a.CreatedAt, ExpiresAt: time.Unix(a.ExpiresAt, 0).UTC(),
	}
}

func (a *API) listApprovals(w http.ResponseWriter, r *http.Request) error {
	all, err := a.approvals.List(r.Context())
	if err != nil {
		return err
	}
	out := make([]approvalJSON, len(all))
	for i, one := range all {
		out[i] = toApprovalJSON(one)
	}
	return httpjson.Write(w, http.StatusOK, out)
}

func (a *API) decide(approve bool) problem.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) error {
		one, err := a.approvals.Decide(r.Context(), r.PathValue("id"), approve)
		if err != nil {
			return err
		}
		a.log.Info("the owner decided", "approval_id", one.ID, "client_id", one.ClientID, "decision", string(one.Status))
		return httpjson.Write(w, http.StatusOK, toApprovalJSON(one))
	}
}
