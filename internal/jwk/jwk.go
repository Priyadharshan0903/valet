// Package jwk names Ed25519 keys. The server and the SDK share it, so both work
// out the same client ID for a key.
package jwk

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/v2"
)

// Thumbprint is the RFC 7638 thumbprint of an Ed25519 public key.
func Thumbprint(key ed25519.PublicKey) string {
	// The RFC fixes the members, their order and that there is no white space.
	raw, _ := json.Marshal(struct {
		Crv string `json:"crv"`
		Kty string `json:"kty"`
		X   string `json:"x"`
	}{"Ed25519", "OKP", base64.RawURLEncoding.EncodeToString(key)})
	sum := sha256.Sum256(raw)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// ClientID derives a client ID from the key's thumbprint. So a key can be
// registered only once, and a revoked key can never come back.
func ClientID(jkt string) string { return "cli_" + jkt[:16] }
