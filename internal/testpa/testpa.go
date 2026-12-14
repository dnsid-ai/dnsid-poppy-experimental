// Package testpa provides test-only support: a test PKI and a test Personal
// Agent (ES256 and PS384 jwks_uri keys, delegations, Session JWTs), including
// raw-byte JWS construction for adversarial inputs. Never used by the
// receiver at runtime.
package testpa

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"time"

	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/b64u"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/jose"
)

// ---- PKI ----

// CA is a test certificate authority.
type CA struct {
	Cert    *x509.Certificate
	Key     *ecdsa.PrivateKey
	CertPEM []byte
}

// NewCA creates a self-signed ECDSA P-256 root.
func NewCA(name string) (*CA, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	t := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(30 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		MaxPathLenZero: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &k.PublicKey, k)
	if err != nil {
		return nil, err
	}
	c, _ := x509.ParseCertificate(der)
	return &CA{Cert: c, Key: k, CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}, nil
}

// Pool returns a pool containing only this CA.
func (ca *CA) Pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(ca.Cert)
	return p
}

// Leaf issues a server certificate for san; returns PEM cert and key.
func (ca *CA) Leaf(san string) ([]byte, []byte, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	t := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: san},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(30 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: []string{san},
	}
	der, err := x509.CreateCertificate(rand.Reader, t, ca.Cert, &k.PublicKey, ca.Key)
	if err != nil {
		return nil, nil, err
	}
	kb, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), nil
}

// TLSCert issues a tls.Certificate for san.
func (ca *CA) TLSCert(san string) (tls.Certificate, error) {
	c, k, err := ca.Leaf(san)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.X509KeyPair(c, k)
}

// ---- keys and JWS ----

// Key is a signing key: EC (ES256) or RSA (PS384).
type Key struct {
	Kid string
	Alg string
	EC  *ecdsa.PrivateKey
	RSA *rsa.PrivateKey
}

// NewES256 generates an ES256 key.
func NewES256(kid string) *Key {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return &Key{Kid: kid, Alg: "ES256", EC: k}
}

// NewPS384 generates an RSA key for PS384.
func NewPS384(kid string, bits int) *Key {
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		panic(err)
	}
	return &Key{Kid: kid, Alg: "PS384", RSA: k}
}

// Public returns the public key.
func (k *Key) Public() crypto.PublicKey {
	if k.EC != nil {
		return &k.EC.PublicKey
	}
	return &k.RSA.PublicKey
}

// Thumbprint returns the RFC 7638 thumbprint.
func (k *Key) Thumbprint() string {
	t, _ := jose.Thumbprint(k.Public())
	return t
}

// JWK returns the public JWK with kid, alg and use.
func (k *Key) JWK() map[string]any {
	m := map[string]any{"kid": k.Kid, "alg": k.Alg, "use": "sig"}
	for kk, v := range jose.PublicJWK(k.Public()) {
		m[kk] = v
	}
	return m
}

// Sign signs input with k's algorithm.
func (k *Key) Sign(input string) []byte {
	if k.EC != nil {
		h := sha256.Sum256([]byte(input))
		r, s, _ := ecdsa.Sign(rand.Reader, k.EC, h[:])
		out := make([]byte, 64)
		r.FillBytes(out[:32])
		s.FillBytes(out[32:])
		return out
	}
	h := sha512.Sum384([]byte(input))
	sig, _ := rsa.SignPSS(rand.Reader, k.RSA, crypto.SHA384, h[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA384})
	return sig
}

// RawJWS signs raw header and payload bytes (allows adversarial JSON).
func RawJWS(k *Key, header, payload []byte) string {
	in := b64u.Encode(header) + "." + b64u.Encode(payload)
	return in + "." + b64u.Encode(k.Sign(in))
}

// JWS marshals header and payload maps and signs them.
func JWS(k *Key, header, payload map[string]any) string {
	h, _ := json.Marshal(header)
	p, _ := json.Marshal(payload)
	return RawJWS(k, h, p)
}

// ---- Personal Agent ----

// Agent is a test Personal Agent.
type Agent struct {
	ClientID string
	JWKSURI  string
	Roots    []*Key // keys published in jwks_uri
}

// Metadata returns the client metadata document.
func (a *Agent) Metadata() []byte {
	b, _ := json.Marshal(map[string]any{
		"client_id": a.ClientID, "client_name": "Phase 3 native test agent", "jwks_uri": a.JWKSURI,
		"redirect_uris": []string{a.JWKSURI[:len(a.JWKSURI)-len("jwks.json")] + "callback"}, "token_endpoint_auth_method": "private_key_jwt",
	})
	return b
}

// JWKS returns the published key set.
func (a *Agent) JWKS() []byte {
	var ks []any
	for _, k := range a.Roots {
		ks = append(ks, k.JWK())
	}
	b, _ := json.Marshal(map[string]any{"keys": ks})
	return b
}

// Delegation returns a delegation signed by root for the session key s.
func (a *Agent) Delegation(root *Key, s *Key, iat, exp int64) string {
	return JWS(root,
		map[string]any{"alg": root.Alg, "typ": "poppy-delegation+jwt", "kid": root.Kid},
		map[string]any{"iss": a.ClientID, "cnf": map[string]any{"jwk": jose.PublicJWK(s.Public())}, "iat": iat, "exp": exp, "jti": RandID()})
}

// SessionClaims are the native claims (map so tests can alter types).
func (a *Agent) SessionClaims(aud, sid, sub, htm, htu string, iat int64) map[string]any {
	return map[string]any{"iss": a.ClientID, "aud": aud, "sid": sid, "sub": sub, "htm": htm, "htu": htu, "iat": iat, "jti": RandID()}
}

// Session signs a Session JWT with s carrying dlg.
func Session(s *Key, dlg string, claims map[string]any) string {
	return JWS(s, map[string]any{"typ": "poppy-session+jwt", "alg": "ES256", "kid": s.Thumbprint(), "poppy_dlg": dlg}, claims)
}

// RandID returns a random 22-character base64url ID.
func RandID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return b64u.Encode(b)
}
