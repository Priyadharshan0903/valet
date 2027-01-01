package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
)

const awsSecret = "TESTONLYsecretaccesskey"

// fakeProfile points the AWS SDK at a profile with fake keys and nothing else.
func fakeProfile(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	creds := filepath.Join(dir, "credentials")
	if err := os.WriteFile(creds, []byte("[owner]\naws_access_key_id = AKIATESTONLY\naws_secret_access_key = "+awsSecret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{
		"AWS_SHARED_CREDENTIALS_FILE": creds, "AWS_CONFIG_FILE": filepath.Join(dir, "none"), "AWS_PROFILE": "owner",
		"AWS_EC2_METADATA_DISABLED": "true", "AWS_ACCESS_KEY_ID": "", "AWS_SECRET_ACCESS_KEY": "", "AWS_SESSION_TOKEN": "",
	} {
		t.Setenv(k, v)
	}
}

func TestRemoteCallsAreSigned(t *testing.T) {
	fakeProfile(t)
	var got *http.Request
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got = r.Clone(context.Background())
		got.Body = io.NopCloser(bytes.NewReader(body))
		if r.URL.Path == "/cli/admin/forbidden" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"message":"Forbidden"}`)
			return
		}
		_, _ = io.WriteString(w, "{}")
	}))
	defer srv.Close()
	transport := srv.Client().Transport.(*http.Transport).Clone()
	transport.DialContext = dialTo(srv.Listener.Addr().String())

	c := &cli{getenv: func(k string) string { return map[string]string{"VALET_URL": "https://example.com"}[k] }}
	admin, err := c.admin()
	if err != nil {
		t.Fatal(err)
	}
	admin.http.Transport = transport
	body := `{"value":"TESTONLY"}`
	if err := admin.call(context.Background(), "PUT", "/secrets/A?x=1", []byte(body), nil); err != nil {
		t.Fatal(err)
	}

	// Sign the received request again, as AWS does, and compare.
	date, err := time.Parse("20060102T150405Z", got.Header.Get("X-Amz-Date"))
	if err != nil || time.Since(date) > time.Minute {
		t.Fatalf("X-Amz-Date = %q", got.Header.Get("X-Amz-Date"))
	}
	again, _ := http.NewRequest(got.Method, "https://example.com"+got.RequestURI, strings.NewReader(body))
	again.Header.Set("Content-Type", got.Header.Get("Content-Type"))
	creds := aws.Credentials{AccessKeyID: "AKIATESTONLY", SecretAccessKey: awsSecret}
	if err := signRequest(context.Background(), again, []byte(body), creds, defaultRegion, date); err != nil {
		t.Fatal(err)
	}
	auth := got.Header.Get("Authorization")
	if auth != again.Header.Get("Authorization") || !strings.Contains(auth, "/ap-south-1/execute-api/aws4_request") {
		t.Errorf("Authorization = %q, want %q", auth, again.Header.Get("Authorization"))
	}

	err = admin.call(context.Background(), "GET", "/forbidden", nil, nil)
	if err == nil || !strings.Contains(err.Error(), "AWS_PROFILE") {
		t.Errorf("err = %v, want a hint about the profile", err)
	}
}

// A local Valet needs no AWS account, so valetctl must not look for one.
func TestLocalCallsAreNotSigned(t *testing.T) {
	for raw, signed := range map[string]bool{"http://127.0.0.1:8787": false, "http://localhost:8787": false, "https://api.example.com": true} {
		c := &cli{getenv: func(string) string { return raw }}
		admin, err := c.admin()
		if err != nil {
			t.Fatal(err)
		}
		if (admin.sign != nil) != signed {
			t.Errorf("%s: signed = %v, want %v", raw, admin.sign != nil, signed)
		}
	}
}

func TestNoCredentials(t *testing.T) {
	fakeProfile(t)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(t.TempDir(), "none"))
	t.Setenv("AWS_PROFILE", "")
	req := &http.Request{Method: "GET", URL: &url.URL{Scheme: "https", Host: "api.example.com"}, Header: http.Header{}}
	err := sigV4(defaultRegion)(context.Background(), req, nil)
	if err == nil || !strings.Contains(err.Error(), "no AWS credentials") {
		t.Errorf("err = %v", err)
	}
}

func dialTo(addr string) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
}
