package valet

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/Priyadharshan0903/valet/internal/jwk"
)

// Key is a client's Ed25519 key pair. The private part never leaves this
// machine: Valet only ever sees the public part.
type Key struct {
	private  ed25519.PrivateKey
	clientID string
}

// keyFile is the key as a JWK (RFC 8037), with the client ID as its "kid".
type keyFile struct {
	Kid string `json:"kid"`
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	D   string `json:"d"`
}

// GenerateKey makes a new key pair.
func GenerateKey() (*Key, error) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return newKey(private), nil
}

func newKey(private ed25519.PrivateKey) *Key {
	return &Key{private: private, clientID: jwk.ClientID(jwk.Thumbprint(private.Public().(ed25519.PublicKey)))}
}

// ClientID is derived from the public key, so it is known before the key is
// registered.
func (k *Key) ClientID() string { return k.clientID }

// Public returns the public key.
func (k *Key) Public() ed25519.PublicKey { return k.private.Public().(ed25519.PublicKey) }

// String keeps the private key out of logs and error messages.
func (k *Key) String() string { return "valet.Key(" + k.clientID + ")" }

// GoString does the same for %#v.
func (k *Key) GoString() string { return k.String() }

// Save writes the key to a new file that only the owner can read. It never
// overwrites a file. The directory is made private too.
func (k *Key) Save(path string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	enc := base64.RawURLEncoding
	raw, err := json.Marshal(keyFile{
		Kid: k.clientID, Kty: "OKP", Crv: "Ed25519",
		X: enc.EncodeToString(k.Public()), D: enc.EncodeToString(k.private.Seed()),
	})
	if err != nil {
		return err
	}
	defer clear(raw)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(raw, '\n')); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	return f.Close()
}

// LoadKey reads a key that Save wrote. It refuses a file that other users can
// read, like ssh does.
func LoadKey(path string) (*Key, error) {
	info, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("valet: there is no key at %s", path)
	}
	if err != nil {
		return nil, err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("valet: %s can be read by other users: run chmod 600 on it", path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	var f keyFile
	bad := fmt.Errorf("valet: %s is not a valid key file", path) // never quotes the file
	if err := json.Unmarshal(raw, &f); err != nil || f.Kty != "OKP" || f.Crv != "Ed25519" {
		return nil, bad
	}
	seed, err := base64.RawURLEncoding.DecodeString(f.D)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, bad
	}
	defer clear(seed)
	k := newKey(ed25519.NewKeyFromSeed(seed))
	if f.Kid != k.clientID {
		return nil, bad
	}
	return k, nil
}

// assertion proves to POST /v1/token who is asking (RFC 7523). It is valid for a
// minute and works once.
func (k *Key) assertion(tokenURL string, now time.Time) (string, error) {
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: k.private}, (&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		return "", err
	}
	return jwt.Signed(signer).Claims(jwt.Claims{
		Issuer: k.clientID, Subject: k.clientID, Audience: jwt.Audience{tokenURL}, ID: rand.Text(),
		IssuedAt: jwt.NewNumericDate(now), Expiry: jwt.NewNumericDate(now.Add(time.Minute)),
	}).Serialize()
}
