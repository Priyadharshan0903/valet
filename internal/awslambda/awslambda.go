// Package awslambda serves an http.Handler behind an API Gateway HTTP API
// (payload format 2.0).
package awslambda

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/aws/aws-lambda-go/events"
	"github.com/aws/aws-lambda-go/lambda"
	"github.com/awslabs/aws-lambda-go-api-proxy/core"
	"github.com/awslabs/aws-lambda-go-api-proxy/httpadapter"

	"github.com/Priyadharshan0903/valet/internal/problem"
)

// maxResponse is Lambda's limit for a whole answer, 6 MB, with some room.
const maxResponse = 6<<20 - 4<<10

// Start serves h until Lambda stops the process.
func Start(h http.Handler, log *slog.Logger) { lambda.Start(NewHandler(h, log)) }

// Handler turns gateway events into HTTP requests. It does its own JSON, because
// the default encoder writes "<" as six characters, and an answer near the limit
// would outgrow it.
type Handler struct {
	adapter *httpadapter.HandlerAdapterV2
	log     *slog.Logger
}

var _ lambda.Handler = (*Handler)(nil)

func NewHandler(h http.Handler, log *slog.Logger) *Handler {
	return &Handler{adapter: httpadapter.NewV2(h), log: log}
}

// Invoke handles one event. Errors never quote the event, which can hold a secret
// value.
func (h *Handler) Invoke(ctx context.Context, payload []byte) ([]byte, error) {
	var event events.APIGatewayV2HTTPRequest
	if err := json.Unmarshal(payload, &event); err != nil {
		return nil, errors.New("awslambda: the event is not from an HTTP API")
	}
	resp, err := h.adapter.ProxyWithContext(ctx, event)
	if err != nil {
		return nil, errors.New("awslambda: the event could not be handled")
	}
	out, err := json.Marshal(resp)
	if err != nil {
		return nil, fmt.Errorf("awslambda: encode the response: %w", err)
	}
	if len(out) > maxResponse {
		h.log.Warn("the answer is too large for Lambda", "bytes", len(out))
		p, err := json.Marshal(problem.New(http.StatusBadGateway, "response_too_large", "The response is too large to send back."))
		if err != nil {
			return nil, err
		}
		return json.Marshal(events.APIGatewayV2HTTPResponse{
			StatusCode: http.StatusBadGateway, Body: string(p),
			Headers: map[string]string{"Content-Type": problem.ContentType, "Cache-Control": "no-store"},
		})
	}
	return out, nil
}

// RequireIAM lets a request through only if API Gateway checked the caller's AWS
// identity. The gateway already does this for the route. Checking again means
// that a mistake in the routes cannot open the owner's API.
func RequireIAM(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The context comes from the event. A client cannot set it with a header.
		gw, ok := core.GetAPIGatewayV2ContextFromContext(r.Context())
		if !ok || gw.Authorizer == nil || gw.Authorizer.IAM == nil || gw.Authorizer.IAM.UserARN == "" {
			problem.Write(w, problem.New(http.StatusForbidden, "iam_required", "This API needs an AWS identity. Use valetctl with the owner's AWS profile."))
			return
		}
		next.ServeHTTP(w, r)
	})
}
