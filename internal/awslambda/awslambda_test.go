package awslambda

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json/v2"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aws/aws-lambda-go/events"

	"github.com/Priyadharshan0903/valet/internal/api"
	"github.com/Priyadharshan0903/valet/internal/httpjson"
	"github.com/Priyadharshan0903/valet/internal/proxy"
)

// event is what API Gateway sends for one request, cut down to what is used.
const event = `{
  "version": "2.0", "routeKey": "ANY /v1/{proxy+}", "rawPath": "/v1/proxy", "rawQueryString": "a=1&b=%2F",
  "headers": {"content-type": "application/json", "dpop": "proof", "x-forwarded-for": "198.51.100.9"},
  "requestContext": {
    "accountId": "123456789012", "domainName": "api.example.com", "stage": "$default",
    "http": {"method": "POST", "path": "/v1/proxy", "protocol": "HTTP/1.1", "sourceIp": "203.0.113.7", "userAgent": "x"}
    AUTHORIZER
  },
  "body": "BODY", "isBase64Encoded": true
}`

func invoke(t *testing.T, h http.Handler, authorizer string, body []byte) (events.APIGatewayV2HTTPResponse, []byte) {
	t.Helper()
	payload := strings.NewReplacer("AUTHORIZER", authorizer, "BODY", base64.StdEncoding.EncodeToString(body)).Replace(event)
	raw, err := NewHandler(h, slog.New(slog.DiscardHandler)).Invoke(context.Background(), []byte(payload))
	if err != nil {
		t.Fatal(err)
	}
	var resp events.APIGatewayV2HTTPResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		t.Fatal(err)
	}
	return resp, raw
}

func TestEventBecomesARequest(t *testing.T) {
	body := []byte{0, 1, 0xff, '<'}
	resp, _ := invoke(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ := io.ReadAll(r.Body)
		if r.Method != "POST" || r.URL.Path != "/v1/proxy" || r.URL.RawQuery != "a=1&b=%2F" || r.Host != "api.example.com" {
			t.Errorf("request = %s %s on %s", r.Method, r.URL, r.Host)
		}
		if r.RemoteAddr != "203.0.113.7" || r.Header.Get("DPoP") != "proof" || !bytes.Equal(got, body) {
			t.Errorf("remote %s, DPoP %q, body %v", r.RemoteAddr, r.Header.Get("DPoP"), got)
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Add("Set-Cookie", "a=1")
		w.Header().Add("Set-Cookie", "b=2")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write(body)
	}), "", body)
	got, err := base64.StdEncoding.DecodeString(resp.Body)
	if err != nil || !resp.IsBase64Encoded || !bytes.Equal(got, body) || resp.StatusCode != http.StatusCreated || len(resp.Cookies) != 2 {
		t.Errorf("response = %+v, %v", resp, err)
	}
}

func TestRequireIAM(t *testing.T) {
	const iam = `,"authorizer": {"iam": {"accountId": "123456789012", "userArn": "arn:aws:iam::123456789012:user/owner"}}`
	h := RequireIAM(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	for name, tt := range map[string]struct {
		authorizer string
		want       int
	}{
		"an IAM identity":  {iam, http.StatusOK},
		"no authorizer":    {"", http.StatusForbidden},
		"another kind":     {`,"authorizer": {"jwt": {"claims": {"sub": "x"}}}`, http.StatusForbidden},
		"an empty IAM one": {`,"authorizer": {"iam": {}}`, http.StatusForbidden},
	} {
		if resp, _ := invoke(t, h, tt.authorizer, nil); resp.StatusCode != tt.want {
			t.Errorf("%s: status %d, want %d", name, resp.StatusCode, tt.want)
		}
	}

	// Outside Lambda there is no gateway, and a header does not make one.
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("X-GoLambdaProxy-ApiGw-Context", `{"authorizer":{"iam":{"userArn":"arn:aws:iam::123456789012:user/owner"}}}`)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != http.StatusForbidden {
		t.Error("a header was taken for the gateway's word")
	}
}

// answer sends an upstream body the way internal/proxy does.
func answer(body, encoding string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = httpjson.Write(w, http.StatusOK, api.ProxyResponse{Status: 200, Body: body, BodyEncoding: encoding})
	})
}

func TestLargestAnswerFits(t *testing.T) {
	binary := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xff}, proxy.MaxResponseBody))
	for name, h := range map[string]http.Handler{
		"4 MB, binary":   answer(binary, api.EncodingBase64),
		"1 MB of HTML":   answer(strings.Repeat("<", 1<<20), api.EncodingUTF8),
		"1 MB of quotes": answer(strings.Repeat(`"`, 1<<20), api.EncodingUTF8),
	} {
		resp, raw := invoke(t, h, "", nil)
		if resp.StatusCode != http.StatusOK || len(raw) > 6<<20 {
			t.Errorf("%s: status %d, %d bytes", name, resp.StatusCode, len(raw))
		}
	}
	resp, raw := invoke(t, answer(strings.Repeat("a", 7<<20), api.EncodingUTF8), "", nil)
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(resp.Body, "response_too_large") || len(raw) > 1000 {
		t.Errorf("an answer that cannot fit: status %d, %d bytes", resp.StatusCode, len(raw))
	}
}

func TestErrorsDoNotQuoteTheEvent(t *testing.T) {
	_, err := NewHandler(http.NotFoundHandler(), slog.New(slog.DiscardHandler)).Invoke(context.Background(), []byte(`{"body": "TESTONLY-value"`))
	if err == nil || strings.Contains(err.Error(), "TESTONLY") {
		t.Errorf("err = %v", err)
	}
}
