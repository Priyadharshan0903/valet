package proxy

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/Priyadharshan0903/valet/internal/placeholder"
	"github.com/Priyadharshan0903/valet/internal/problem"
	"github.com/Priyadharshan0903/valet/internal/vault"
)

// response is the answer of /v1/proxy. A header can repeat, so each one holds a
// list.
type response struct {
	Status       int                 `json:"status"`
	Headers      map[string][]string `json:"headers"`
	Body         string              `json:"body"`
	BodyEncoding string              `json:"body_encoding"`
	RequestID    string              `json:"request_id"`
}

// maxTextBody is the largest body sent as text. JSON escapes could make a larger
// one outgrow Lambda's limit, while base64 grows by a third at most.
const maxTextBody = 1 << 20

// forward sends a filled request once and returns the scrubbed answer.
func (h *Handler) forward(ctx context.Context, log *slog.Logger, method string, filled placeholder.Request, scrub *redactor) (*response, error) {
	req, err := http.NewRequestWithContext(ctx, method, filled.URL, nil)
	if err != nil {
		vault.Zero(filled.Body)
		return nil, errors.New("proxy: build the outbound request") // err quotes the URL, which may hold a key
	}
	if len(filled.Body) > 0 {
		req.Body = &zeroingBody{r: bytes.NewReader(filled.Body), buf: filled.Body}
		req.ContentLength = int64(len(filled.Body))
	}
	for k, v := range filled.Headers {
		req.Header.Set(k, v)
	}
	req.Header.Set("Accept-Encoding", "identity") // R3; also stops Go from asking for gzip

	resp, err := h.transport.RoundTrip(req)
	if err != nil {
		return nil, upstreamError(ctx, log, scrub, err)
	}
	defer resp.Body.Close()

	for _, enc := range resp.Header.Values("Content-Encoding") {
		if enc != "" && !strings.EqualFold(enc, "identity") {
			return nil, problem.New(http.StatusBadGateway, "response_encoded",
				"The destination sent a compressed response, which Valet cannot scan for secrets.")
		}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBody+1))
	if err != nil {
		return nil, upstreamError(ctx, log, scrub, err)
	}
	if len(body) > MaxResponseBody {
		return nil, problem.New(http.StatusBadGateway, "response_too_large", "The response is larger than 4 MB.")
	}

	out := &response{Status: resp.StatusCode, Headers: scrubHeaders(resp.Header, scrub)}
	body = scrub.bytes(body)
	if len(body) <= maxTextBody && utf8.Valid(body) {
		out.Body, out.BodyEncoding = string(body), encodingUTF8
	} else {
		out.Body, out.BodyEncoding = base64.StdEncoding.EncodeToString(body), encodingBase64
	}
	return out, nil
}

// scrubHeaders redacts every value and drops the headers that describe the
// connection between Valet and the destination. Content-Length goes too,
// because redaction changes the length.
func scrubHeaders(in http.Header, scrub *redactor) map[string][]string {
	drop := map[string]bool{
		"Connection": true, "Keep-Alive": true, "Te": true, "Trailer": true,
		"Transfer-Encoding": true, "Upgrade": true, "Content-Length": true,
	}
	for _, v := range in.Values("Connection") {
		for _, name := range strings.Split(v, ",") {
			drop[http.CanonicalHeaderKey(strings.TrimSpace(name))] = true
		}
	}
	out := make(map[string][]string, len(in))
	for k, vs := range in {
		if drop[k] || strings.HasPrefix(k, "Proxy-") {
			continue
		}
		for _, v := range vs {
			out[k] = append(out[k], scrub.string(v))
		}
	}
	return out
}

// upstreamError hides the reason from the caller and logs a scrubbed copy.
func upstreamError(ctx context.Context, log *slog.Logger, scrub *redactor, err error) error {
	if p, ok := errors.AsType[*problem.Problem](err); ok {
		return p
	}
	log.Warn("upstream call failed", "error", scrub.string(err.Error()))
	if ne, ok := errors.AsType[net.Error](err); errors.Is(ctx.Err(), context.DeadlineExceeded) || (ok && ne.Timeout()) {
		return problem.New(http.StatusGatewayTimeout, "upstream_timeout", "The destination took too long to answer.")
	}
	return problem.New(http.StatusBadGateway, "upstream_failed", "The destination could not be reached.")
}

// zeroingBody clears a filled body when the transport is done with it. The
// transport may still read after RoundTrip has returned, so zeroing it anywhere
// else would be a race.
type zeroingBody struct {
	mu  sync.Mutex
	r   *bytes.Reader
	buf []byte
}

func (b *zeroingBody) Read(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.buf == nil {
		return 0, io.ErrClosedPipe
	}
	return b.r.Read(p)
}

func (b *zeroingBody) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	vault.Zero(b.buf)
	b.buf = nil
	return nil
}
