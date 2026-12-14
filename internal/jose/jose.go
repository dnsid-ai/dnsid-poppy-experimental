// Package jose is a minimal, strict JOSE subset for Poppy 1.0 native
// verification: compact JWS framing, public JWK parsing (EC P-256, RSA),
// RFC 7638 thumbprints, ES256 and PS384 verification.
//
// Provenance: adapted from this research's earlier binding proof-of-concept
// JOSE helper (internal/p2b/josex; stdlib-only). Changes: canonical base64url (b64u), duplicate-rejecting JSON
// (sjson), private-member rejection, RSA parsing and PS384, key validation.
package jose

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/b64u"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/sjson"
)

// Compact is a parsed compact JWS. Header and Payload are strict-JSON objects.
type Compact struct {
	Raw          string
	SigningInput string
	Header       map[string]any
	Payload      map[string]any
	Signature    []byte
}

// MaxCompact bounds a compact JWS (Session JWTs carry their delegation).
const MaxCompact = 16 * 1024

var ErrFraming = errors.New("not a compact JWS")

// ParseCompact splits and decodes a compact JWS. Every segment must be
// canonical base64url and non-empty; header and payload must be JSON objects
// without duplicate members.
func ParseCompact(s string) (*Compact, error) {
	if len(s) == 0 || len(s) > MaxCompact {
		return nil, ErrFraming
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return nil, ErrFraming
	}
	hb, err := b64u.Decode(parts[0])
	if err != nil {
		return nil, fmt.Errorf("header: %w", err)
	}
	pb, err := b64u.Decode(parts[1])
	if err != nil {
		return nil, fmt.Errorf("payload: %w", err)
	}
	sig, err := b64u.Decode(parts[2])
	if err != nil {
		return nil, fmt.Errorf("signature: %w", err)
	}
	h, err := sjson.Object(hb)
	if err != nil {
		return nil, fmt.Errorf("header: %w", err)
	}
	p, err := sjson.Object(pb)
	if err != nil {
		return nil, fmt.Errorf("payload: %w", err)
	}
	return &Compact{Raw: s, SigningInput: parts[0] + "." + parts[1], Header: h, Payload: p, Signature: sig}, nil
}

// privateMembers must never appear in a public JWK (RFC 7517/7518).
var privateMembers = []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k"}

// HasPrivateMember reports whether a JWK object carries private-key material.
func HasPrivateMember(m map[string]any) bool {
	for _, k := range privateMembers {
		if _, ok := m[k]; ok {
			return true
		}
	}
	return false
}

var (
	ErrUnsupportedKey = errors.New("unsupported key type")
	ErrPrivateKey     = errors.New("JWK contains private key members")
	ErrBadKey         = errors.New("invalid public key")
	ErrKeySize        = errors.New("RSA modulus outside 2048-4096 bits")
)

// JWKValue is an immutable value form of a public JWK (evidence). Copying a
// JWKValue copies every member; there is no shared map (IR-1).
type JWKValue struct {
	Kty string `json:"kty"`
	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
	N   string `json:"n,omitempty"`
	E   string `json:"e,omitempty"`
}

// PublicJWKValue returns the canonical public members of a key as a value.
func PublicJWKValue(pub crypto.PublicKey) JWKValue {
	m := PublicJWK(pub)
	return JWKValue{Kty: m["kty"], Crv: m["crv"], X: m["x"], Y: m["y"], N: m["n"], E: m["e"]}
}

// RSA modulus bounds (SEC §7).
const MinRSABits, MaxRSABits = 2048, 4096

// ParsePublicJWK parses an EC P-256 or RSA public JWK. Other key types return
// ErrUnsupportedKey (callers ignore such keys in a JWKS).
func ParsePublicJWK(m map[string]any) (crypto.PublicKey, error) {
	if HasPrivateMember(m) {
		return nil, ErrPrivateKey
	}
	kty, _ := sjson.Str(m, "kty")
	switch kty {
	case "EC":
		crv, _ := sjson.Str(m, "crv")
		if crv != "P-256" {
			return nil, ErrUnsupportedKey
		}
		xs, ok1 := sjson.Str(m, "x")
		ys, ok2 := sjson.Str(m, "y")
		if !ok1 || !ok2 {
			return nil, ErrBadKey
		}
		x, err1 := b64u.Decode(xs)
		y, err2 := b64u.Decode(ys)
		if err1 != nil || err2 != nil || len(x) != 32 || len(y) != 32 {
			return nil, ErrBadKey
		}
		pt := append([]byte{4}, append(x, y...)...)
		pub, err := ecdsa.ParseUncompressedPublicKey(ecdsaP256(), pt) // validates the point is on the curve
		if err != nil {
			return nil, ErrBadKey
		}
		return pub, nil
	case "RSA":
		ns, ok1 := sjson.Str(m, "n")
		es, ok2 := sjson.Str(m, "e")
		if !ok1 || !ok2 {
			return nil, ErrBadKey
		}
		n, err1 := b64u.Decode(ns)
		e, err2 := b64u.Decode(es)
		if err1 != nil || err2 != nil || len(n) == 0 || n[0] == 0 || len(e) == 0 || e[0] == 0 || len(e) > 4 {
			return nil, ErrBadKey // non-minimal encodings rejected so the thumbprint is unique
		}
		N := new(big.Int).SetBytes(n)
		E := new(big.Int).SetBytes(e).Int64()
		if E < 3 || E%2 == 0 {
			return nil, ErrBadKey
		}
		if N.BitLen() < MinRSABits || N.BitLen() > MaxRSABits {
			return nil, ErrKeySize
		}
		return &rsa.PublicKey{N: N, E: int(E)}, nil
	}
	return nil, ErrUnsupportedKey
}

// Thumbprint returns the RFC 7638 SHA-256 thumbprint, base64url.
func Thumbprint(pub crypto.PublicKey) (string, error) {
	var canon string
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		b, err := k.Bytes() // uncompressed 0x04||X||Y
		if err != nil || len(b) != 65 {
			return "", ErrUnsupportedKey
		}
		canon = fmt.Sprintf(`{"crv":"P-256","kty":"EC","x":"%s","y":"%s"}`, b64u.Encode(b[1:33]), b64u.Encode(b[33:]))
	case *rsa.PublicKey:
		e := big.NewInt(int64(k.E)).Bytes()
		canon = fmt.Sprintf(`{"e":"%s","kty":"RSA","n":"%s"}`, b64u.Encode(e), b64u.Encode(k.N.Bytes()))
	default:
		return "", ErrUnsupportedKey
	}
	h := sha256.Sum256([]byte(canon))
	return b64u.Encode(h[:]), nil
}

// PublicJWK returns the canonical public members of a key (for evidence).
func PublicJWK(pub crypto.PublicKey) map[string]string {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		b, _ := k.Bytes()
		return map[string]string{"kty": "EC", "crv": "P-256", "x": b64u.Encode(b[1:33]), "y": b64u.Encode(b[33:])}
	case *rsa.PublicKey:
		return map[string]string{"kty": "RSA", "n": b64u.Encode(k.N.Bytes()), "e": b64u.Encode(big.NewInt(int64(k.E)).Bytes())}
	}
	return nil
}

// VerifyES256 verifies a raw 64-byte R||S signature. High-S is accepted
// (matches WebCrypto and the upstream validator; SEC §7).
func VerifyES256(pub *ecdsa.PublicKey, input string, sig []byte) bool {
	if pub == nil || len(sig) != 64 {
		return false
	}
	h := sha256.Sum256([]byte(input))
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	return ecdsa.Verify(pub, h[:], r, s)
}

// VerifyPS384 verifies RSASSA-PSS with SHA-384, MGF1-SHA-384, salt length 48
// (RFC 7518 §3.5).
func VerifyPS384(pub *rsa.PublicKey, input string, sig []byte) bool {
	if pub == nil || len(sig) != (pub.N.BitLen()+7)/8 {
		return false
	}
	h := sha512.Sum384([]byte(input))
	return rsa.VerifyPSS(pub, crypto.SHA384, h[:], sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA384}) == nil
}
