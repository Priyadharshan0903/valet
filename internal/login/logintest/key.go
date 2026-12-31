// Package logintest has what a test needs to sign in to the dashboard: a fake
// GitHub and a passkey in software.
package logintest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"testing"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
)

// Key is a passkey in software. It does what a browser and a fingerprint
// reader do together.
type Key struct {
	Private  *ecdsa.PrivateKey
	ID       []byte
	Count    uint32
	Origin   string
	RPID     string
	Verified bool // whether it checked a fingerprint or PIN
}

// NewKey returns a key that a browser at origin would use for Valet.
func NewKey(t *testing.T, rpID, origin string) *Key {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 16)
	rand.Read(id)
	return &Key{Private: private, ID: id, Origin: origin, RPID: rpID, Verified: true}
}

var b64 = base64.RawURLEncoding

func (k *Key) clientData(kind, challenge string) []byte {
	b, _ := json.Marshal(map[string]any{"type": kind, "challenge": challenge, "origin": k.Origin, "crossOrigin": false})
	return b
}

func (k *Key) authData(attested []byte) []byte {
	hash := sha256.Sum256([]byte(k.RPID))
	flags := byte(0x01) // a person was there
	if k.Verified {
		flags |= 0x04
	}
	if attested != nil {
		flags |= 0x40
	}
	k.Count++
	out := append(hash[:], flags)
	out = binary.BigEndian.AppendUint32(out, k.Count)
	return append(out, attested...)
}

func challengeOf(t *testing.T, options []byte) string {
	t.Helper()
	var o struct {
		Challenge        string `json:"challenge"`
		UserVerification string `json:"userVerification"`
		Selection        struct {
			UserVerification string `json:"userVerification"`
		} `json:"authenticatorSelection"`
	}
	if err := json.Unmarshal(options, &o); err != nil || o.Challenge == "" {
		t.Fatalf("options = %s (%v)", options, err)
	}
	if o.UserVerification+o.Selection.UserVerification != "required" {
		t.Errorf("user verification is not required: %s", options)
	}
	return o.Challenge
}

// Create answers the options for a new passkey.
func (k *Key) Create(t *testing.T, options []byte) jsontext.Value {
	t.Helper()
	point, err := k.Private.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	public, err := webauthncbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: point[1:33], -3: point[33:]})
	if err != nil {
		t.Fatal(err)
	}
	attested := append(make([]byte, 16), byte(len(k.ID)>>8), byte(len(k.ID)))
	attested = append(append(attested, k.ID...), public...)
	object, err := webauthncbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": k.authData(attested)})
	if err != nil {
		t.Fatal(err)
	}
	return k.credential(map[string]any{
		"clientDataJSON": b64.EncodeToString(k.clientData("webauthn.create", challengeOf(t, options))), "attestationObject": b64.EncodeToString(object),
	})
}

// Get answers the options for a check.
func (k *Key) Get(t *testing.T, options []byte) jsontext.Value {
	t.Helper()
	client, auth := k.clientData("webauthn.get", challengeOf(t, options)), k.authData(nil)
	clientHash := sha256.Sum256(client)
	digest := sha256.Sum256(append(bytes.Clone(auth), clientHash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, k.Private, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return k.credential(map[string]any{
		"clientDataJSON": b64.EncodeToString(client), "authenticatorData": b64.EncodeToString(auth), "signature": b64.EncodeToString(sig),
	})
}

func (k *Key) credential(response map[string]any) jsontext.Value {
	b, _ := json.Marshal(map[string]any{"id": b64.EncodeToString(k.ID), "rawId": b64.EncodeToString(k.ID), "type": "public-key", "response": response})
	return b
}
