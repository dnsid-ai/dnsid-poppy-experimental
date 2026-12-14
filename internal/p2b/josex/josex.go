// Package josex holds the small JOSE primitives the B1 proof needs: unpadded
// base64url, RFC 7638 thumbprints over the required public members, compact
// JWS splitting, and ES256 / EdDSA(Ed25519) signature verification.
//
// It is deliberately minimal and has no notion of Poppy or DNSid semantics.
package josex

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

var B64 = base64.RawURLEncoding

// Thumbprint returns the unpadded base64url RFC 7638 SHA-256 thumbprint of a
// public key, computed over the required members only, in lexicographic order.
// Supported: *ecdsa.PublicKey (P-256), ed25519.PublicKey, *rsa.PublicKey.
func Thumbprint(pub crypto.PublicKey) (string, error) {
	var canon string
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() {
			return "", errors.New("thumbprint: only P-256 EC keys supported")
		}
		x, y := pad32(k.X), pad32(k.Y)
		canon = fmt.Sprintf(`{"crv":"P-256","kty":"EC","x":"%s","y":"%s"}`, B64.EncodeToString(x), B64.EncodeToString(y))
	case ed25519.PublicKey:
		canon = fmt.Sprintf(`{"crv":"Ed25519","kty":"OKP","x":"%s"}`, B64.EncodeToString(k))
	case *rsa.PublicKey:
		e := big.NewInt(int64(k.E)).Bytes()
		canon = fmt.Sprintf(`{"e":"%s","kty":"RSA","n":"%s"}`, B64.EncodeToString(e), B64.EncodeToString(k.N.Bytes()))
	default:
		return "", fmt.Errorf("thumbprint: unsupported key type %T", pub)
	}
	sum := sha256.Sum256([]byte(canon))
	return B64.EncodeToString(sum[:]), nil
}

func pad32(n *big.Int) []byte {
	b := n.Bytes()
	if len(b) >= 32 {
		return b
	}
	out := make([]byte, 32)
	copy(out[32-len(b):], b)
	return out
}

// ECPublicJWK renders a P-256 public key as a JWK map (public members only).
func ECPublicJWK(k *ecdsa.PublicKey) map[string]any {
	return map[string]any{"kty": "EC", "crv": "P-256", "x": B64.EncodeToString(pad32(k.X)), "y": B64.EncodeToString(pad32(k.Y))}
}

// ParseECPublicJWK parses a P-256 public JWK map. It rejects private members.
func ParseECPublicJWK(m map[string]any) (*ecdsa.PublicKey, error) {
	if _, ok := m["d"]; ok {
		return nil, errors.New("jwk contains private member d")
	}
	if m["kty"] != "EC" || m["crv"] != "P-256" {
		return nil, errors.New("jwk is not EC P-256")
	}
	xs, _ := m["x"].(string)
	ys, _ := m["y"].(string)
	x, err1 := B64.DecodeString(xs)
	y, err2 := B64.DecodeString(ys)
	if err1 != nil || err2 != nil || len(x) != 32 || len(y) != 32 {
		return nil, errors.New("jwk x/y malformed")
	}
	pub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
	if !pub.Curve.IsOnCurve(pub.X, pub.Y) {
		return nil, errors.New("jwk point not on curve")
	}
	return pub, nil
}

// Compact is a split compact JWS. Header and Payload are the decoded JSON.
type Compact struct {
	Raw          string
	SigningInput string
	HeaderJSON   []byte
	PayloadJSON  []byte
	Signature    []byte
}

// SplitCompact splits a compact JWS and base64url-decodes its parts.
func SplitCompact(s string) (*Compact, error) {
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return nil, errors.New("compact JWS must have three parts")
	}
	h, err := B64.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("header not base64url: %w", err)
	}
	p, err := B64.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("payload not base64url: %w", err)
	}
	sig, err := B64.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("signature not base64url: %w", err)
	}
	return &Compact{Raw: s, SigningInput: parts[0] + "." + parts[1], HeaderJSON: h, PayloadJSON: p, Signature: sig}, nil
}

// SigningInput returns b64url(header).b64url(payload) for JSON-marshalled values.
func SigningInput(header, payload any) (string, error) {
	h, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	p, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	return B64.EncodeToString(h) + "." + B64.EncodeToString(p), nil
}

// SignES256 signs input with a P-256 key and returns raw R||S (64 bytes).
func SignES256(priv *ecdsa.PrivateKey, input string) ([]byte, error) {
	h := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, priv, h[:])
	if err != nil {
		return nil, err
	}
	out := make([]byte, 64)
	r.FillBytes(out[:32])
	s.FillBytes(out[32:])
	return out, nil
}

// VerifyES256 verifies a raw R||S signature. High-S signatures are accepted
// (KMS signers may not normalise; the dnsid-go verifier also accepts them).
func VerifyES256(pub *ecdsa.PublicKey, input string, sig []byte) bool {
	if len(sig) != 64 {
		return false
	}
	h := sha256.Sum256([]byte(input))
	return ecdsa.Verify(pub, h[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
}

// VerifyEdDSA verifies an Ed25519 signature.
func VerifyEdDSA(pub ed25519.PublicKey, input string, sig []byte) bool {
	return len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, []byte(input), sig)
}

// StrictJSON decodes JSON into a map, rejecting duplicate keys is not
// supported by encoding/json, so callers must not rely on duplicate-key
// detection; this is recorded as a known limitation of the B1 proof.
func StrictJSON(b []byte) (map[string]any, error) {
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, errors.New("trailing data after JSON object")
	}
	return m, nil
}

// Int64 reads a JSON number claim as an integer.
func Int64(m map[string]any, k string) (int64, bool) {
	n, ok := m[k].(json.Number)
	if !ok {
		return 0, false
	}
	v, err := n.Int64()
	return v, err == nil
}

// Str reads a string claim.
func Str(m map[string]any, k string) (string, bool) {
	v, ok := m[k].(string)
	return v, ok
}
