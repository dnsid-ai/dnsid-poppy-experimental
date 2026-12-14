package jose

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"math/big"
	"testing"
)

// RFC 7638 §3.1 example.
func TestThumbprintRFC7638(t *testing.T) {
	pub, err := ParsePublicJWK(map[string]any{
		"kty": "RSA", "e": "AQAB",
		"n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
	})
	if err != nil {
		t.Fatal(err)
	}
	tp, _ := Thumbprint(pub)
	if tp != "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs" {
		t.Fatalf("thumbprint %s", tp)
	}
}

func TestES256(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	in := "a.b"
	h := sha256.Sum256([]byte(in))
	r, s, _ := ecdsa.Sign(rand.Reader, k, h[:])
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	if !VerifyES256(&k.PublicKey, in, sig) {
		t.Fatal("valid signature rejected")
	}
	// High-S form is accepted (SEC: high-S ECDSA accepted).
	hs := new(big.Int).Sub(elliptic.P256().Params().N, s)
	sig2 := make([]byte, 64)
	r.FillBytes(sig2[:32])
	hs.FillBytes(sig2[32:])
	if !VerifyES256(&k.PublicKey, in, sig2) {
		t.Error("high-S rejected")
	}
	if VerifyES256(&k.PublicKey, in, sig[:63]) || VerifyES256(&k.PublicKey, "a.c", sig) {
		t.Error("bad length or input accepted")
	}
	jwk := PublicJWK(&k.PublicKey)
	m := map[string]any{}
	for kk, v := range jwk {
		m[kk] = v
	}
	p2, err := ParsePublicJWK(m)
	if err != nil || !p2.(*ecdsa.PublicKey).Equal(&k.PublicKey) {
		t.Fatal("JWK round trip", err)
	}
}

func TestPS384AndRSABounds(t *testing.T) {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	in := "a.b"
	h := sha512.Sum384([]byte(in))
	sig, _ := rsa.SignPSS(rand.Reader, k, crypto.SHA384, h[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	if !VerifyPS384(&k.PublicKey, in, sig) {
		t.Fatal("valid PS384 rejected")
	}
	sigAuto, _ := rsa.SignPSS(rand.Reader, k, crypto.SHA384, h[:], &rsa.PSSOptions{SaltLength: 100})
	if VerifyPS384(&k.PublicKey, in, sigAuto) {
		t.Error("PSS salt length other than hash length accepted")
	}
	small, _ := rsa.GenerateKey(rand.Reader, 1536)
	m := map[string]any{}
	for kk, v := range PublicJWK(&small.PublicKey) {
		m[kk] = v
	}
	if _, err := ParsePublicJWK(m); err == nil {
		t.Error("1536-bit RSA accepted")
	}
}

func TestParsePublicJWKRejects(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	base := func() map[string]any {
		m := map[string]any{}
		for kk, v := range PublicJWK(&k.PublicKey) {
			m[kk] = v
		}
		return m
	}
	m := base()
	m["d"] = "AAAA"
	if !HasPrivateMember(m) {
		t.Error("private member not detected")
	}
	m = base()
	m["crv"] = "P-384"
	if _, err := ParsePublicJWK(m); err == nil {
		t.Error("wrong curve accepted")
	}
	m = base()
	m["x"] = m["y"]
	if _, err := ParsePublicJWK(m); err == nil {
		t.Error("point not on curve accepted")
	}
	if _, err := ParsePublicJWK(map[string]any{"kty": "OKP", "crv": "Ed25519", "x": "AAAA"}); err == nil {
		t.Error("OKP accepted")
	}
}

func TestParseCompact(t *testing.T) {
	for _, bad := range []string{"", "a.b", "a.b.c.d", "e30.e30.", ".e30.AA", "e30=.e30.AA", "W10.e30.AA", "eyJhIjoxLCJhIjoyfQ.e30.AA"} {
		if _, err := ParseCompact(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if c, err := ParseCompact("e30.e30.AA"); err != nil || len(c.Signature) != 1 {
		t.Errorf("minimal: %v", err)
	}
	big := make([]byte, MaxCompact+1)
	for i := range big {
		big[i] = 'A'
	}
	if _, err := ParseCompact(string(big)); err == nil {
		t.Error("oversized accepted")
	}
}
