package runner

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net"
	"os"
	"sync"
	"time"
)

const caLifetime = 24 * time.Hour

var maxSerial = new(big.Int).Lsh(big.NewInt(1), 127)

// authority signs certificates for the catalog hosts during one run. Its key
// exists only in memory, and its certificate is useless for any other host, so
// a leak would matter little (E2).
type authority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey

	mu     sync.Mutex
	hosts  map[string]bool
	leaves map[string]*tls.Certificate
}

func newAuthority(hosts []string) (*authority, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		Subject:               pkix.Name{CommonName: "Valet local helper (this run only)"},
		NotBefore:             time.Now().Add(-time.Hour), // clocks differ
		NotAfter:              time.Now().Add(caLifetime),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,

		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         hosts,
		ExcludedIPRanges:            []*net.IPNet{allIPs(net.IPv4len), allIPs(net.IPv6len)},
	}
	if tmpl.SerialNumber, err = rand.Int(rand.Reader, maxSerial); err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	a := &authority{cert: cert, key: key, hosts: map[string]bool{}, leaves: map[string]*tls.Certificate{}}
	for _, h := range hosts {
		a.hosts[h] = true
	}
	return a, nil
}

func allIPs(size int) *net.IPNet {
	return &net.IPNet{IP: make(net.IP, size), Mask: make(net.IPMask, size)}
}

// leaf returns a certificate for one catalog host, made on first use.
func (a *authority) leaf(host string) (*tls.Certificate, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.hosts[host] {
		return nil, fmt.Errorf("runner: %s is not in the catalog", host)
	}
	if c := a.leaves[host]; c != nil {
		return c, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		Subject:     pkix.Name{CommonName: host},
		DNSNames:    []string{host},
		NotBefore:   a.cert.NotBefore,
		NotAfter:    a.cert.NotAfter,
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if tmpl.SerialNumber, err = rand.Int(rand.Reader, maxSerial); err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.cert, key.Public(), a.key)
	if err != nil {
		return nil, err
	}
	c := &tls.Certificate{Certificate: [][]byte{der, a.cert.Raw}, PrivateKey: key}
	a.leaves[host] = c
	return c, nil
}

// bundlePaths is where macOS and the common Linux distributions keep their
// trusted roots.
var bundlePaths = []string{
	"/etc/ssl/cert.pem",                                 // macOS, Alpine
	"/etc/ssl/certs/ca-certificates.crt",                // Debian, Ubuntu, Arch
	"/etc/pki/tls/certs/ca-bundle.crt",                  // Fedora, RHEL
	"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", // newer Fedora, RHEL
	"/etc/ssl/ca-bundle.pem",                            // openSUSE
}

// bundle returns the normal roots plus this run's CA. It starts from the
// parent's SSL_CERT_FILE when that is set.
func (a *authority) bundle(sslCertFile string) ([]byte, error) {
	paths := bundlePaths
	if sslCertFile != "" {
		paths = []string{sslCertFile}
	}
	for _, p := range paths {
		roots, err := os.ReadFile(p)
		if errors.Is(err, fs.ErrNotExist) && sslCertFile == "" {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("read the trusted certificates: %w", err)
		}
		if len(roots) > 0 && roots[len(roots)-1] != '\n' {
			roots = append(roots, '\n')
		}
		return append(roots, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.cert.Raw})...), nil
	}
	return nil, errors.New("no trusted certificates found on this system: set SSL_CERT_FILE to your CA bundle")
}
