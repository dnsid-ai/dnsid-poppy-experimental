// Package binding implements the v2.0 proposed DNSid→Poppy binding assertion
// (typ "dnsid-poppy-binding+jwt") for the Phase 2B B1 proof:
//
//   - Service: the agent-side NARROW signing service for operational key D. It
//     never exposes raw Sign. Callers request a binding by (aud, client_id,
//     signer thumbprint); the service checks the request against a fixed
//     allowlist, constructs the header and payload itself, validates them, and
//     only then calls KeyProvider.Sign.
//   - Verify: the receiver-side check of a presented binding against the
//     DNSid-verified current operational key and the Poppy-verified inputs.
//   - ParseHeader / Digest: in-process parsing of DNSid-Binding field lines and
//     the experimental Session digest.
//
// The extension name, header, typ and claim name are v2.0's PROPOSED,
// EXPERIMENTAL conventions. Poppy 1.0 is silent on extension-defined Session
// claims; nothing here is standardized behaviour.
package binding

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/lestrrat-go/jwx/v3/jwk"

	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/p2b/josex"
)

const (
	Typ         = "dnsid-poppy-binding+jwt"
	Extension   = "profiles.example/dnsid-binding"
	ExtVersion  = "1"
	HeaderName  = "Dnsid-Binding" // canonical Go form of DNSid-Binding
	DigestClaim = "https://profiles.example/claims/dnsid-binding-sha256"
	MaxLifetime = 300 * time.Second
)

// ---------- agent side: narrow signing service ----------

// DSigner is the subset of dnsid.KeyProvider the service needs. The service
// holds it privately; it is never returned or exposed.
type DSigner interface {
	JWK(kid ...string) jwk.Key
	Sign(payload []byte) (*dnsid.KeySignature, error)
}

// Permit is one allowlisted (client_id, delegation-signer thumbprint) pair.
type Permit struct {
	ClientID         string
	SignerThumbprint string
}

// ServiceConfig fixes everything the service will ever sign.
type ServiceConfig struct {
	DNSid     string
	Permits   []Permit
	Audiences []string
	Lifetime  time.Duration // must be 0 < l <= MaxLifetime
}

// Service is the narrow binding signer for D.
type Service struct {
	cfg       ServiceConfig
	d         DSigner
	alg       string
	kid       string
	signCalls atomic.Int64
}

// Request is what a client workload may ask for.
type Request struct {
	Aud              string
	ClientID         string
	SignerThumbprint string
}

// NewService validates configuration and derives alg/kid from D's public key.
func NewService(cfg ServiceConfig, d DSigner) (*Service, error) {
	if cfg.DNSid == "" || len(cfg.Permits) == 0 || len(cfg.Audiences) == 0 {
		return nil, errors.New("binding service: dnsid, permits and audiences are required")
	}
	if cfg.Lifetime <= 0 || cfg.Lifetime > MaxLifetime {
		return nil, fmt.Errorf("binding service: lifetime %s outside (0, %s]", cfg.Lifetime, MaxLifetime)
	}
	pub, alg, err := publicOf(d.JWK())
	if err != nil {
		return nil, fmt.Errorf("binding service: D public key: %w", err)
	}
	kid, err := josex.Thumbprint(pub)
	if err != nil {
		return nil, err
	}
	return &Service{cfg: cfg, d: d, alg: alg, kid: kid}, nil
}

// SignCalls reports how many times the service invoked D (for evidence).
func (s *Service) SignCalls() int64 { return s.signCalls.Load() }

// Kid / Alg describe D as the service sees it.
func (s *Service) Kid() string { return s.kid }
func (s *Service) Alg() string { return s.alg }

// ErrNotPermitted is returned before any signing for a non-allowlisted request.
var ErrNotPermitted = errors.New("binding service: request not permitted by allowlist")

// Issue returns a compact binding JWS for an allowlisted request.
func (s *Service) Issue(r Request, now time.Time) (string, error) {
	if !contains(s.cfg.Audiences, r.Aud) {
		return "", fmt.Errorf("%w: aud %q", ErrNotPermitted, r.Aud)
	}
	permitted := false
	for _, p := range s.cfg.Permits {
		if p.ClientID == r.ClientID && p.SignerThumbprint == r.SignerThumbprint {
			permitted = true
		}
	}
	if !permitted {
		return "", fmt.Errorf("%w: (client_id, signer) pair", ErrNotPermitted)
	}
	iat := now.Unix()
	exp := now.Add(s.cfg.Lifetime).Unix()
	h := map[string]any{"typ": Typ, "alg": s.alg, "kid": s.kid}
	p := map[string]any{"dnsid": s.cfg.DNSid, "poppy_client_id": r.ClientID, "poppy_delegation_signer_thumbprint": r.SignerThumbprint,
		"aud": r.Aud, "iat": iat, "exp": exp}
	in, err := josex.SigningInput(h, p)
	if err != nil {
		return "", err
	}
	// Validate the exact bytes we are about to sign, re-parsed, before signing.
	if err := s.validateConstructed(in, r); err != nil {
		return "", fmt.Errorf("binding service: refusing to sign: %w", err)
	}
	s.signCalls.Add(1)
	sig, err := s.d.Sign([]byte(in))
	if err != nil {
		return "", err
	}
	if string(sig.Alg) != s.alg {
		return "", fmt.Errorf("binding service: signer returned alg %q, header says %q", sig.Alg, s.alg)
	}
	if sig.Kid != s.kid {
		// LocalKeyProvider kids are RFC 7638 thumbprints for generated keys and
		// for stored keys without a kid (an explicit kid in the key file is kept).
		// A mismatch means the active key is not the configured D, or its kid is
		// not D's thumbprint; either way the service refuses to sign.
		return "", fmt.Errorf("binding service: signer kid %q != configured D thumbprint %q", sig.Kid, s.kid)
	}
	return in + "." + josex.B64.EncodeToString(sig.Signature), nil
}

func (s *Service) validateConstructed(in string, r Request) error {
	c, err := josex.SplitCompact(in + ".AA")
	if err != nil {
		return err
	}
	h, err := josex.StrictJSON(c.HeaderJSON)
	if err != nil {
		return err
	}
	p, err := josex.StrictJSON(c.PayloadJSON)
	if err != nil {
		return err
	}
	if len(h) != 3 || h["typ"] != Typ || h["alg"] != s.alg || h["kid"] != s.kid {
		return errors.New("header not exactly {typ, alg, kid}")
	}
	if len(p) != 6 || p["dnsid"] != s.cfg.DNSid || p["poppy_client_id"] != r.ClientID ||
		p["poppy_delegation_signer_thumbprint"] != r.SignerThumbprint || p["aud"] != r.Aud {
		return errors.New("payload not exactly the permitted members")
	}
	iat, ok1 := josex.Int64(p, "iat")
	exp, ok2 := josex.Int64(p, "exp")
	if !ok1 || !ok2 || exp-iat <= 0 || time.Duration(exp-iat)*time.Second > MaxLifetime {
		return errors.New("lifetime")
	}
	return nil
}

// ---------- receiver side ----------

// VerifyInput: everything comes from an independently verified source,
// except Compact, which is untrusted presented evidence.
type VerifyInput struct {
	Compact string // exact presented binding JWS (untrusted)
	// From the experimental Session claim (Poppy-verified Session payload):
	SessionDigest string
	// From DNSid verification:
	VerifiedDNSid string
	VerifiedKU    jwk.Key // the single current operational key from ku
	// From Poppy verification:
	AuthClientID         string
	AuthSignerThumbprint string // thumbprint of the key that ACTUALLY verified the delegation
	// Receiver policy:
	ReceiverAud string
	Now         time.Time
	FutureSkew  time.Duration
	AllowedAlgs []string
}

// Result is the binding_verification stage outcome.
type Result struct {
	OK       bool              `json:"ok"`
	Reason   string            `json:"reason,omitempty"`
	Detail   string            `json:"detail,omitempty"`
	Checks   []string          `json:"checks_passed"`
	Asserted map[string]any    `json:"asserted_payload,omitempty"`
	Header   map[string]any    `json:"protected_header,omitempty"`
	Compared map[string]string `json:"compared,omitempty"`
}

// Digest is the unpadded base64url SHA-256 of the exact ASCII compact JWS.
func Digest(compact string) string {
	sum := sha256.Sum256([]byte(compact))
	return josex.B64.EncodeToString(sum[:])
}

// UnverifiedDNSidHint reads the dnsid member without verifying anything. The
// receiver uses it only as a discovery hint and resolves it independently.
func UnverifiedDNSidHint(compact string) (string, error) {
	c, err := josex.SplitCompact(compact)
	if err != nil {
		return "", err
	}
	p, err := josex.StrictJSON(c.PayloadJSON)
	if err != nil {
		return "", err
	}
	d, ok := josex.Str(p, "dnsid")
	if !ok || d == "" {
		return "", errors.New("binding payload has no dnsid")
	}
	return d, nil
}

// Verify checks the presented binding. The order puts the digest first, then
// the assertion's own integrity, then the comparisons against verified inputs,
// so a correctly formed binding naming a different signer fails at the final
// comparison with reason signer_mismatch.
func Verify(in VerifyInput) Result {
	r := Result{Checks: []string{}}
	f := func(reason, detail string) Result { r.OK, r.Reason, r.Detail = false, reason, detail; return r }
	pass := func(c string) { r.Checks = append(r.Checks, c) }

	if in.SessionDigest == "" {
		return f("digest_missing", "Session JWT carries no "+DigestClaim)
	}
	if in.SessionDigest != Digest(in.Compact) {
		return f("digest_mismatch", "signed Session digest does not match presented binding bytes")
	}
	pass("session_digest_matches_presented_bytes")

	c, err := josex.SplitCompact(in.Compact)
	if err != nil {
		return f("malformed", err.Error())
	}
	h, err := josex.StrictJSON(c.HeaderJSON)
	if err != nil {
		return f("malformed", "header json")
	}
	r.Header = h
	typ, hasTyp := josex.Str(h, "typ")
	if !hasTyp {
		return f("typ_missing", "binding must carry explicit typ")
	}
	if typ != Typ {
		return f("typ_mismatch", typ)
	}
	pass("typ")
	alg, _ := josex.Str(h, "alg")
	if !contains(in.AllowedAlgs, alg) {
		return f("alg_not_allowed", alg)
	}
	pass("alg_allowed")
	if in.VerifiedKU == nil {
		return f("no_verified_key", "DNSid stage supplied no operational key")
	}
	kuPub, kuAlg, err := publicOf(in.VerifiedKU)
	if err != nil {
		return f("no_verified_key", err.Error())
	}
	if alg != kuAlg {
		return f("alg_key_mismatch", fmt.Sprintf("header alg %s over verified key type requiring %s", alg, kuAlg))
	}
	pass("alg_matches_verified_ku_type")
	kuTP, _ := josex.Thumbprint(kuPub)
	if kid, _ := josex.Str(h, "kid"); kid != kuTP {
		// kid is only a lookup hint; ku serves exactly one key. Record, do not decide.
		r.Checks = append(r.Checks, "kid_hint_differs_from_ku_thumbprint(recorded_only)")
	}
	var sigOK bool
	switch k := kuPub.(type) {
	case ed25519.PublicKey:
		sigOK = josex.VerifyEdDSA(k, c.SigningInput, c.Signature)
	case *ecdsa.PublicKey:
		sigOK = josex.VerifyES256(k, c.SigningInput, c.Signature)
	}
	if !sigOK {
		return f("signature_invalid", "binding not signed by DNSid-verified current operational key")
	}
	pass("signature_by_verified_current_ku")

	p, err := josex.StrictJSON(c.PayloadJSON)
	if err != nil {
		return f("malformed", "payload json")
	}
	r.Asserted = p
	for _, k := range []string{"dnsid", "poppy_client_id", "poppy_delegation_signer_thumbprint", "aud", "iat", "exp"} {
		if _, ok := p[k]; !ok {
			return f("claim_missing", k)
		}
	}
	if aud, _ := josex.Str(p, "aud"); aud != in.ReceiverAud {
		return f("aud_mismatch", aud)
	}
	pass("aud")
	iat, ok1 := josex.Int64(p, "iat")
	exp, ok2 := josex.Int64(p, "exp")
	if !ok1 || !ok2 {
		return f("claim_type", "iat/exp")
	}
	if life := exp - iat; life <= 0 || time.Duration(life)*time.Second > MaxLifetime {
		return f("lifetime_exceeds_max", fmt.Sprintf("exp-iat=%ds", life))
	}
	now := in.Now.Unix()
	if iat-int64(in.FutureSkew/time.Second) > now {
		return f("iat_in_future", fmt.Sprintf("iat %d now %d", iat, now))
	}
	if now >= exp {
		return f("expired", fmt.Sprintf("exp %d now %d", exp, now))
	}
	pass("time_window")
	dn, _ := josex.Str(p, "dnsid")
	if dn != in.VerifiedDNSid {
		return f("dnsid_mismatch", dn)
	}
	pass("dnsid_matches_verified_record")
	cid, _ := josex.Str(p, "poppy_client_id")
	st, _ := josex.Str(p, "poppy_delegation_signer_thumbprint")
	r.Compared = map[string]string{
		"asserted_client_id": cid, "verified_client_id": in.AuthClientID,
		"asserted_signer_thumbprint": st, "verified_delegation_signer_thumbprint": in.AuthSignerThumbprint,
	}
	if cid != in.AuthClientID {
		return f("client_mismatch", "")
	}
	pass("client_id_matches_authenticated_iss")
	if st != in.AuthSignerThumbprint {
		return f("signer_mismatch", "binding names a different delegation signer than the one that verified the delegation")
	}
	pass("signer_thumbprint_matches_actual_delegation_signer")
	r.OK = true
	return r
}

// ParseHeader takes all DNSid-Binding field lines (in-process; no HTTP stack)
// and returns the exact compact JWS bytes to hash. Rules: exactly one field
// line; OWS (SP/HTAB) trimmed; no commas (field-line combination); only
// base64url characters and exactly two dots.
func ParseHeader(lines []string) (string, error) {
	if len(lines) == 0 {
		return "", errors.New("binding_header_missing")
	}
	if len(lines) > 1 {
		return "", errors.New("binding_header_multiple_field_lines")
	}
	v := strings.Trim(lines[0], " \t")
	if v == "" {
		return "", errors.New("binding_header_empty")
	}
	if strings.Contains(v, ",") {
		return "", errors.New("binding_header_combined_value")
	}
	if strings.Count(v, ".") != 2 {
		return "", errors.New("binding_header_not_compact_jws")
	}
	for _, ch := range v {
		if !(ch == '.' || ch == '-' || ch == '_' || (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')) {
			return "", fmt.Errorf("binding_header_invalid_char %q", ch)
		}
	}
	return v, nil
}

// publicOf exports a jwk.Key public key and returns the JOSE alg its type requires.
func publicOf(k jwk.Key) (crypto.PublicKey, string, error) {
	if k == nil {
		return nil, "", errors.New("nil key")
	}
	pk, err := k.PublicKey()
	if err != nil {
		return nil, "", err
	}
	var raw any
	if err := jwk.Export(pk, &raw); err != nil {
		return nil, "", err
	}
	switch v := raw.(type) {
	case ed25519.PublicKey:
		return v, "EdDSA", nil
	case *ecdsa.PublicKey:
		if v.Curve != elliptic.P256() {
			return nil, "", errors.New("EC key not P-256")
		}
		return v, "ES256", nil
	default:
		return nil, "", fmt.Errorf("unsupported operational key type %T", raw)
	}
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}
