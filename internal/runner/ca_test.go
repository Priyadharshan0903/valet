package runner

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func newTestAuthority(t *testing.T) *authority {
	t.Helper()
	a, err := newAuthority([]string{"api.github.com", "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func (a *authority) pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(a.cert)
	return p
}

func TestLeafOnlyForCatalogHosts(t *testing.T) {
	a := newTestAuthority(t)
	c, err := a.leaf("api.github.com")
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: "api.github.com", Roots: a.pool()}); err != nil {
		t.Fatalf("the certificate is not trusted for its own host: %v", err)
	}
	if again, _ := a.leaf("api.github.com"); again != c {
		t.Error("a second connection got a new certificate")
	}
	for _, host := range []string{"evil.example", "sub.api.github.com", "github.com", "127.0.0.1", ""} {
		if _, err := a.leaf(host); err == nil {
			t.Errorf("made a certificate for %q", host)
		}
	}
	if left := time.Until(a.cert.NotAfter); left > caLifetime {
		t.Errorf("the CA is valid for %v, want at most %v", left, caLifetime)
	}
}

// E2: even someone who stole the CA key could not use it for another host.
func TestCAIsLimitedToCatalogHosts(t *testing.T) {
	a := newTestAuthority(t)
	forge := func(tmpl *x509.Certificate) *x509.Certificate {
		key, err := ecdsa.GenerateKey(a.key.Curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl.SerialNumber = big.NewInt(1)
		tmpl.Subject = pkix.Name{CommonName: "forged"}
		tmpl.NotBefore, tmpl.NotAfter = a.cert.NotBefore, a.cert.NotAfter
		der, err := x509.CreateCertificate(rand.Reader, tmpl, a.cert, key.Public(), a.key)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	for name, c := range map[string]*x509.Certificate{
		"evil.example": forge(&x509.Certificate{DNSNames: []string{"evil.example"}}),
		"10.0.0.1":     forge(&x509.Certificate{IPAddresses: []net.IP{net.ParseIP("10.0.0.1")}}),
	} {
		if _, err := c.Verify(x509.VerifyOptions{DNSName: name, Roots: a.pool()}); err == nil {
			t.Errorf("a forged certificate for %s is trusted", name)
		}
	}
}

func TestBundle(t *testing.T) {
	a := newTestAuthority(t)
	file := filepath.Join(t.TempDir(), "roots.pem")
	if err := os.WriteFile(file, []byte("PARENT ROOTS"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := a.bundle(file)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(got, []byte("PARENT ROOTS\n-----BEGIN CERTIFICATE-----")) {
		t.Fatalf("bundle = %.60q", got)
	}
	if bytes.Contains(got, []byte("PRIVATE KEY")) {
		t.Fatal("the bundle holds a private key")
	}
	if _, err := a.bundle(file + ".missing"); err == nil {
		t.Error("a missing SSL_CERT_FILE was ignored")
	}

	old := bundlePaths
	t.Cleanup(func() { bundlePaths = old })
	bundlePaths = []string{file + ".missing", file}
	if got, err := a.bundle(""); err != nil || !bytes.HasPrefix(got, []byte("PARENT ROOTS")) {
		t.Errorf("the second system path was not used: %v", err)
	}
	bundlePaths = []string{file + ".missing"}
	if _, err := a.bundle(""); err == nil {
		t.Error("no roots at all must be an error")
	}
}
