package runner

import (
	"bytes"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httputil"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Priyadharshan0903/valet/internal/api"
	"github.com/Priyadharshan0903/valet/internal/placeholder"
	"github.com/Priyadharshan0903/valet/internal/problem"
	valet "github.com/Priyadharshan0903/valet/sdk/go"
)

const maxBody = 1 << 20 // the limit of /v1/proxy

// serveCatalogHost handles one decrypted request to a catalog host. With a
// placeholder it goes to Valet, without one it goes to the host directly.
func (h *helper) serveCatalogHost(w http.ResponseWriter, r *http.Request) {
	host := r.RemoteAddr // see catalogConn
	if !strings.HasPrefix(r.RequestURI, "/") {
		refuse(w, http.StatusBadRequest, "invalid_request", "The request target must be a path.")
		return
	}
	if !strings.EqualFold(strings.TrimSuffix(r.Host, ":443"), host) {
		refuse(w, http.StatusMisdirectedRequest, "wrong_host", "The Host header does not match the host of this connection.")
		return
	}
	if r.Header.Get("Upgrade") != "" {
		refuse(w, http.StatusNotImplemented, "upgrade_not_supported", "valetctl run does not support WebSockets or other upgrades on "+host+".")
		return
	}
	if hiddenInBasic(r.Header) {
		refuse(w, http.StatusBadRequest, "placeholder_encoded",
			"The placeholder is inside an Authorization: Basic header, where Valet cannot swap it. Send it as a Bearer token instead.")
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil {
		refuse(w, http.StatusBadRequest, "invalid_request", "The request body could not be read.")
		return
	}
	req := placeholder.Request{URL: "https://" + host + r.RequestURI, Headers: outboundHeaders(r.Header), Body: body}
	uses, err := placeholder.Find(req)
	if err == nil && len(uses) == 0 { // an error means a placeholder in a forbidden place
		r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(body), r.Body))
		h.sendDirect(w, r, host)
		return
	}
	if len(body) > maxBody {
		refuse(w, http.StatusRequestEntityTooLarge, "request_too_large", "A request with a placeholder can have a body of at most 1 MB.")
		return
	}
	h.sendToValet(w, r, req)
}

// sendToValet never falls back to the destination: if Valet says no or is down,
// the command gets an error (E6).
func (h *helper) sendToValet(w http.ResponseWriter, r *http.Request, req placeholder.Request) {
	in := api.ProxyRequest{Method: r.Method, URL: req.URL, Headers: req.Headers, Body: string(req.Body), BodyEncoding: api.EncodingUTF8}
	if !utf8.Valid(req.Body) {
		in.Body, in.BodyEncoding = base64.StdEncoding.EncodeToString(req.Body), api.EncodingBase64
	}
	resp, err := h.broker.Proxy(r.Context(), in)
	if rejected, ok := errors.AsType[*valet.Error](err); ok {
		if rejected.RetryAfter > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(int(rejected.RetryAfter.Seconds())))
		}
		refuse(w, max(rejected.Status, http.StatusBadRequest), rejected.Code, rejected.Detail) // never looks like a success
		return
	}
	if err != nil {
		refuse(w, http.StatusBadGateway, "valet_unreachable", "Valet did not answer. The request may have reached the destination, so check there before you send it again.")
		return
	}
	body := []byte(resp.Body)
	if resp.BodyEncoding == api.EncodingBase64 {
		if body, err = base64.StdEncoding.DecodeString(resp.Body); err != nil {
			refuse(w, http.StatusBadGateway, "valet_unreachable", "Valet sent an answer that could not be read.")
			return
		}
	}
	maps.Copy(w.Header(), resp.Headers)
	w.Header().Del("Valet-Error") // only the helper may set it
	w.Header().Set("Valet-Request-Id", resp.RequestID)
	if len(body) > 0 {
		w.Header().Set("Content-Length", fmt.Sprint(len(body)))
	}
	w.WriteHeader(resp.Status)
	_, _ = w.Write(body)
}

// sendDirect passes a request without a placeholder on, as if the helper were
// not there. Valet is not an open relay (P7).
func (h *helper) sendDirect(w http.ResponseWriter, r *http.Request, host string) {
	(&httputil.ReverseProxy{
		Transport:     h.direct,
		FlushInterval: -1,
		Rewrite: func(p *httputil.ProxyRequest) {
			p.Out.URL = &url.URL{Scheme: "https", Host: host, Path: p.In.URL.Path, RawPath: p.In.URL.RawPath, RawQuery: p.In.URL.RawQuery, ForceQuery: p.In.URL.ForceQuery}
			p.Out.Host = p.In.Host
		},
		ModifyResponse: func(r *http.Response) error {
			r.Header.Del("Valet-Error") // only the helper may set it
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			refuse(w, http.StatusBadGateway, "upstream_failed", "Could not reach "+host+".")
		},
	}).ServeHTTP(w, r)
}

// outboundHeaders turns the command's headers into the form of /v1/proxy, and
// drops those that belong to this connection or that Valet sets itself.
func outboundHeaders(in http.Header) map[string]string {
	drop := []string{
		"Connection", "Keep-Alive", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
		"Content-Length", "Accept-Encoding", "Expect", "Host",
	}
	for _, v := range in.Values("Connection") {
		for _, name := range strings.Split(v, ",") {
			drop = append(drop, http.CanonicalHeaderKey(strings.TrimSpace(name)))
		}
	}
	out := make(map[string]string, len(in))
	for k, vs := range in {
		if slices.Contains(drop, k) || strings.HasPrefix(k, "Proxy-") {
			continue
		}
		sep := ", "
		if k == "Cookie" {
			sep = "; "
		}
		out[k] = strings.Join(vs, sep)
	}
	return out
}

func hiddenInBasic(h http.Header) bool {
	for _, v := range h.Values("Authorization") {
		scheme, encoded, _ := strings.Cut(v, " ")
		if !strings.EqualFold(scheme, "Basic") {
			continue
		}
		plain, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
		if err == nil && bytes.Contains(plain, []byte("{{secret:")) {
			return true
		}
	}
	return false
}

// refuse answers the command itself. The Valet-Error header tells it apart from
// an answer of the destination.
func refuse(w http.ResponseWriter, status int, code, detail string) {
	w.Header().Set("Valet-Error", code)
	w.Header().Set("Content-Type", problem.ContentType)
	w.WriteHeader(status)
	_ = json.MarshalWrite(w, problem.New(status, code, detail))
}
