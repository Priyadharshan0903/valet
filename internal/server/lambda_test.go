package server

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"log/slog"
	"net/http"
	"testing"

	"github.com/aws/aws-lambda-go/events"

	"github.com/Priyadharshan0903/valet/internal/awslambda"
	"github.com/Priyadharshan0903/valet/internal/config"
)

// The real routes, called the way API Gateway calls them.
func TestLambdaRoutes(t *testing.T) {
	h := awslambda.NewHandler(testServer(t, config.Config{Env: config.EnvProd}), slog.New(slog.DiscardHandler))
	const iam = `,"authorizer":{"iam":{"userArn":"arn:aws:iam::123456789012:user/owner"}}`
	for _, tt := range []struct {
		method, path, authorizer string
		want                     int
	}{
		{"GET", "/healthz", "", http.StatusOK},
		{"GET", "/cli/admin/secrets", iam, http.StatusOK},
		{"GET", "/cli/admin/secrets", "", http.StatusForbidden},
		{"GET", "/v1/../cli/admin/secrets", "", http.StatusTemporaryRedirect}, // the clean path goes through the gateway again
		{"GET", "//cli/admin/secrets", "", http.StatusTemporaryRedirect},
		{"POST", "/v1/proxy", iam, http.StatusUnauthorized}, // an AWS identity is no Valet client
		{"GET", "/nope", iam, http.StatusNotFound},
	} {
		event := fmt.Sprintf(`{"version":"2.0","rawPath":%q,"requestContext":{"domainName":"api.example.com","http":{"method":%q,"sourceIp":"203.0.113.7"}%s}}`,
			tt.path, tt.method, tt.authorizer)
		raw, err := h.Invoke(context.Background(), []byte(event))
		if err != nil {
			t.Fatal(err)
		}
		var resp events.APIGatewayV2HTTPResponse
		if err := json.Unmarshal(raw, &resp); err != nil || resp.StatusCode != tt.want {
			t.Errorf("%s %s: status %d (%v), want %d", tt.method, tt.path, resp.StatusCode, err, tt.want)
		}
	}
}
