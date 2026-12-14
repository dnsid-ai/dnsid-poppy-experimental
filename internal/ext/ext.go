// Package ext is the Phase 3C.4 experimental DNSid binding extension stage
// for restricted routes (SECURITY-CONTRACT §4, §10; WIRE-CONTRACT §3-§9).
// It runs only after native authentication, replay consumption and Session
// entry have succeeded; it can only withhold, never rescue, a request.
//
//	Phase L (local, no network): steps 1-7; reject-only.
//	Phase N (DNSid evidence):    step 8, dnsidev.Collect + dnsidev.Decide
//	                             (Phase 3D typed classification, C4-IR-1).
//	Phase V (verified key):      steps 9-11, reused Phase 2B binding.Verify
//	                             plus the sponsor (gi) policy.
//
// The final Session/declaration transition (IR-4) is done by the caller
// after Allow, inside the Session store lock.
package ext

import (
	"context"
	"encoding/base64"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"

	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/dnsidev"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/native"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/p2b/binding"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/p2b/dnsidstage"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/sjson"
)

const (
	Name        = "profiles.example/dnsid-binding"
	Version     = "1"
	HeaderName  = "Dnsid-Binding"
	DigestClaim = binding.DigestClaim // https://profiles.example/claims/dnsid-binding-sha256
	MaxLifetime = 300
	FutureSkew  = 30
	RetryAfter  = 5
)

var (
	compactRE = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)
	digestRE  = regexp.MustCompile(`^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$`)
	labelRE   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

// Config is the extension configuration. The zero value is disabled.
type Config struct {
	Enabled          bool
	Audience         string   // receiver identifier, e.g. https://shop.p3.test
	SponsorZones     []string // the dnsid hint must be under one of these
	AcceptedSponsors []string // accepted gi values (sponsor policy, step 11)
	MaxStatusAge     time.Duration
	RegistryURL      string // the SDK's registry URL, for the Local reduced-assurance guard
	// Environment is the Company-configured DNSid environment: "local"
	// (default; DNSid Local, Local reduced assurance possible) or "sandbox"
	// (hosted Sandbox; Sandbox experimental profile possible). Phase 3F.1b.
	Environment string
}

// EnvSandbox / EnvLocal are the Environment values.
const (
	EnvLocal   = "local"
	EnvSandbox = "sandbox"
)

// Route is the per-route extension policy. LocalReducedAssurance defaults to
// false (production policy: DNSSEC UNKNOWN withholds with 503).
type Route struct {
	LocalReducedAssurance bool
	// Sandbox, when non-nil, applies the Phase 3F.1b Sandbox experimental
	// assurance profile pinned to one identity (SEC §21). Route
	// configuration only: never selected by a request.
	Sandbox *dnsidev.SandboxPin
}

// Evidence is Phase N. The SDK implementation serialises calls (O-4).
type Evidence interface {
	Verify(ctx context.Context, fqdn string, pol dnsidstage.Policy) dnsidev.Evidence
}

// SDKEvidence wraps the dnsid-go v0.48.0 IdentityManager.
type SDKEvidence struct {
	IDM  *dnsid.IdentityManager
	Mode dnsid.DNSSECMode
	mu   sync.Mutex
}

func (s *SDKEvidence) Verify(ctx context.Context, fqdn string, pol dnsidstage.Policy) dnsidev.Evidence {
	s.mu.Lock()
	defer s.mu.Unlock()
	return dnsidev.Collect(ctx, s.IDM, fqdn, pol)
}

// Input is everything the stage may use. Native is verified; the declaration
// and binding lines are untrusted request data.
type Input struct {
	Native       *native.VerifiedNative
	Decl         native.Declarations
	DeclChanged  bool // the Session already holds a different declaration
	BindingLines []string
	Route        Route
	Now          time.Time
}

// Trace is the extension part of the diagnostic trace (SEC §11). It never
// carries compact tokens or keys.
type Trace struct {
	Phase                    string   `json:"extension_phase_reached"`
	Checks                   []string `json:"checks_passed"`
	Reason                   string   `json:"reason,omitempty"`
	DNSidCalls               int      `json:"dnsid_calls"`
	BindingDigest            string   `json:"binding_digest,omitempty"`
	AssertedSignerThumbprint string   `json:"asserted_signer_thumbprint,omitempty"`
	ActualSignerThumbprint   string   `json:"actual_signer_thumbprint,omitempty"`
	ActualSignerAlg          string   `json:"actual_signer_alg,omitempty"`
	DNSidHint                string   `json:"dnsid_hint,omitempty"`
	BindingIat               int64    `json:"binding_iat,omitempty"`
	BindingExp               int64    `json:"binding_exp,omitempty"`
	DNSid                    *DNSidTrace `json:"stage_dnsid,omitempty"`
	SponsorGI                string   `json:"sponsor_gi,omitempty"`
}

// DNSidTrace summarises the Phase N evidence and decision.
type DNSidTrace struct {
	Outcome                 string            `json:"outcome"` // verified | rejected | unclassified | unavailable
	Findings                []dnsidev.Finding `json:"findings,omitempty"`
	DNSSECStateActual       string            `json:"dnssec_state_actual"`
	DNSSECDecision          string            `json:"dnssec_decision"`
	ReducedAssuranceEnabled bool              `json:"local_reduced_assurance_enabled"`
	ReducedAssuranceApplied bool              `json:"local_reduced_assurance_applied"`
	LogReaderType           string            `json:"log_reader_type,omitempty"`
	KUThumbprint            string            `json:"ku_thumbprint,omitempty"`
	KUAlg                   string            `json:"ku_alg,omitempty"`
	EKNotKU                 bool              `json:"ek_ne_ku"`
	LoggedState             string            `json:"logged_state,omitempty"`
	StatusState             string            `json:"status_state,omitempty"`
	StatusAge               string            `json:"status_age,omitempty"`
	StatusCheckedAt         string            `json:"status_checked_at,omitempty"`
	GI                      string            `json:"gi,omitempty"`
	GIVerified              bool              `json:"gi_verified"`
	SDKVersion              string            `json:"sdk_version"`
	PriorTerminalVerdict    *terminalVerdict  `json:"prior_terminal_verdict,omitempty"`
	AssuranceProfile        string            `json:"assurance_profile"`
	AssuranceLabel          string            `json:"assurance_label"`
	SandboxPinMismatch      string            `json:"sandbox_pin_mismatch,omitempty"`
	SDKVerifiedAt           string            `json:"sdk_verified_at,omitempty"`
	SDKDNSTTL               string            `json:"sdk_dns_ttl,omitempty"`
	SDKCacheExpiry          string            `json:"sdk_cache_expiry,omitempty"`
}

// Outcome is the stage decision.
type Outcome struct {
	Allow      bool
	Status     int
	Code       string // extension_required | invalid_extension_request | sponsor_required | temporarily_unavailable
	RetryAfter int
	Trace      Trace
}

// Stage evaluates restricted-route requests.
type Stage struct {
	cfg Config
	ev  Evidence

	vmu      sync.Mutex
	verdicts map[string]terminalVerdict // FQDN → terminal lifecycle verdict (D-3E-STICKY)
}

// terminalVerdict is a remembered definitive terminal lifecycle verdict.
type terminalVerdict struct {
	Code       string `json:"code"`
	ObservedAt int64  `json:"observed_at"`
}

// MaxTerminalVerdicts bounds the process-local verdict memory. When full, the
// oldest entry is dropped (the identity then falls back to live evidence,
// which still reports the terminal state when reachable).
const MaxTerminalVerdicts = 10000

func (s *Stage) remember(fqdn, code string, at time.Time) {
	s.vmu.Lock()
	defer s.vmu.Unlock()
	if s.verdicts == nil {
		s.verdicts = map[string]terminalVerdict{}
	}
	if _, ok := s.verdicts[fqdn]; ok {
		return
	}
	if len(s.verdicts) >= MaxTerminalVerdicts {
		var oldK string
		var oldT int64 = 1<<63 - 1
		for k, v := range s.verdicts {
			if v.ObservedAt < oldT {
				oldK, oldT = k, v.ObservedAt
			}
		}
		delete(s.verdicts, oldK)
	}
	s.verdicts[fqdn] = terminalVerdict{Code: code, ObservedAt: at.Unix()}
}

func (s *Stage) recall(fqdn string) (terminalVerdict, bool) {
	s.vmu.Lock()
	defer s.vmu.Unlock()
	v, ok := s.verdicts[fqdn]
	return v, ok
}

// New validates the configuration. A Local reduced-assurance route requires
// the guard to pass for the configured registry (checked again per request).
func New(cfg Config, ev Evidence, routes map[string]Route) (*Stage, error) {
	if !cfg.Enabled {
		return &Stage{cfg: cfg}, nil
	}
	if cfg.Audience == "" || len(cfg.SponsorZones) == 0 || len(cfg.AcceptedSponsors) == 0 || cfg.MaxStatusAge <= 0 || ev == nil {
		return nil, fmt.Errorf("extension: audience, sponsor zones, accepted sponsors, max status age and evidence are required")
	}
	env := cfg.Environment
	if env == "" {
		env = EnvLocal
	}
	if env != EnvLocal && env != EnvSandbox {
		return nil, fmt.Errorf("extension: unknown dnsid environment %q", cfg.Environment)
	}
	cfg.Environment = env
	for name, r := range routes {
		if r.LocalReducedAssurance && r.Sandbox != nil {
			return nil, fmt.Errorf("route %s: Local reduced assurance and the Sandbox profile are mutually exclusive", name)
		}
		if r.LocalReducedAssurance && env != EnvLocal {
			return nil, fmt.Errorf("route %s: Local reduced assurance requires dnsid environment %q", name, EnvLocal)
		}
		if r.Sandbox != nil {
			if err := sandboxGuard(cfg, *r.Sandbox); err != nil {
				return nil, fmt.Errorf("route %s: %w", name, err)
			}
		}
		if r.LocalReducedAssurance {
			for _, z := range cfg.SponsorZones {
				if err := (dnsidstage.Policy{LocalReducedAssurance: true}).Guard(cfg.RegistryURL, "x."+z); err != nil {
					return nil, fmt.Errorf("route %s: %w", name, err)
				}
			}
		}
	}
	return &Stage{cfg: cfg, ev: ev}, nil
}

var thumbRE = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

// sandboxGuard: the Sandbox profile requires the sandbox environment, no
// Local registry, a complete pin, and pins consistent with the Company's
// sponsor policy. Checked at startup and on every request.
func sandboxGuard(cfg Config, p dnsidev.SandboxPin) error {
	switch {
	case cfg.Environment != EnvSandbox:
		return fmt.Errorf("Sandbox profile requires dnsid environment %q", EnvSandbox)
	case cfg.RegistryURL != "":
		return fmt.Errorf("Sandbox profile refused: a registry URL (%q) is configured (Local)", cfg.RegistryURL)
	case p.Identity == "" || p.GovernanceDomain == "" || !thumbRE.MatchString(p.EntityKey) || !thumbRE.MatchString(p.OperationalKey) || p.EntityKey == p.OperationalKey:
		return fmt.Errorf("Sandbox profile pin incomplete or malformed")
	case !contains(cfg.AcceptedSponsors, p.GovernanceDomain):
		return fmt.Errorf("Sandbox profile governance domain %q is not an accepted sponsor", p.GovernanceDomain)
	}
	inZone := false
	for _, z := range cfg.SponsorZones {
		if strings.HasSuffix(p.Identity, "."+z) {
			inZone = true
		}
	}
	if !inZone {
		return fmt.Errorf("Sandbox profile identity %q is outside the sponsor zones", p.Identity)
	}
	return nil
}

// Enabled reports whether the extension is enabled.
func (s *Stage) Enabled() bool { return s.cfg.Enabled }

// Evaluate runs Phase L, N and V.
func (s *Stage) Evaluate(ctx context.Context, in Input) Outcome {
	o := Outcome{Trace: Trace{Phase: "L", Checks: []string{}}}
	t := &o.Trace
	pass := func(c string) { t.Checks = append(t.Checks, c) }
	stop := func(status int, code, reason string) Outcome {
		o.Status, o.Code, t.Reason = status, code, reason
		if status == 503 {
			o.RetryAfter = RetryAfter
		}
		return o
	}
	const er, ir, sr, tu = "extension_required", "invalid_extension_request", "sponsor_required", "temporarily_unavailable"
	vn := in.Native
	t.ActualSignerThumbprint, t.ActualSignerAlg = vn.DelegationSigner.Thumbprint, vn.DelegationSigner.Alg

	// ---- Phase L ----
	// 1. Extension disabled (PD-8).
	if !s.cfg.Enabled {
		return stop(403, er, "extension_disabled")
	}
	// 2. Declaration (WIRE §3).
	vers, declared := in.Decl.Declared[Name]
	if !in.Decl.ParseOK || !declared {
		return stop(403, er, "extension_not_declared")
	}
	for _, c := range in.Decl.Conflicts {
		if c == Name {
			return stop(400, ir, "declaration_conflict")
		}
	}
	if len(vers) != 1 || vers[0] != Version {
		return stop(403, er, "extension_version_unsupported")
	}
	if in.DeclChanged {
		return stop(400, ir, "declaration_changed_within_session")
	}
	pass("declaration")
	// 3. Binding header framing (WIRE §4).
	if len(in.BindingLines) == 0 {
		return stop(403, sr, "binding_missing")
	}
	if len(in.BindingLines) > 1 {
		return stop(400, ir, "binding_header_multiple")
	}
	compact := strings.Trim(in.BindingLines[0], " \t")
	if strings.Contains(compact, ",") {
		return stop(400, ir, "binding_header_combined")
	}
	if len(compact) < 16 || len(compact) > 4096 || !compactRE.MatchString(compact) {
		return stop(400, ir, "binding_header_not_compact_jws")
	}
	pass("binding_framing")
	// 4. Digest claim in the natively verified Session JWT (WIRE §6).
	raw, present := vn.Claims[DigestClaim]
	if !present {
		return stop(403, sr, "digest_missing")
	}
	dg, isStr := raw.(string)
	if !isStr || !digestRE.MatchString(dg) || !canonicalB64(dg) {
		return stop(400, ir, "digest_malformed")
	}
	t.BindingDigest = binding.Digest(compact)
	if dg != t.BindingDigest {
		return stop(403, sr, "digest_mismatch")
	}
	pass("digest_matches_presented_bytes")
	// 5. Binding structure (WIRE §5): canonical base64url, strict JSON,
	// closed member sets, typ, alg, signature length.
	parts := strings.Split(compact, ".")
	hb, e1 := decodeCanonical(parts[0])
	pb, e2 := decodeCanonical(parts[1])
	sig, e3 := decodeCanonical(parts[2])
	if e1 != nil || e2 != nil || e3 != nil {
		return stop(400, ir, "binding_base64url")
	}
	h, err := sjson.Object(hb)
	if err != nil {
		return stop(400, ir, "binding_header_json")
	}
	p, err := sjson.Object(pb)
	if err != nil {
		return stop(400, ir, "binding_payload_json")
	}
	if !exactMembers(h, "alg", "typ", "kid") {
		return stop(400, ir, "binding_header_members")
	}
	if !exactMembers(p, "dnsid", "poppy_client_id", "poppy_delegation_signer_thumbprint", "aud", "iat", "exp") {
		return stop(400, ir, "binding_payload_members")
	}
	typ, ok1 := sjson.Str(h, "typ")
	alg, ok2 := sjson.Str(h, "alg")
	_, ok3 := sjson.Str(h, "kid")
	hint, ok4 := sjson.Str(p, "dnsid")
	cid, ok5 := sjson.Str(p, "poppy_client_id")
	stp, ok6 := sjson.Str(p, "poppy_delegation_signer_thumbprint")
	aud, ok7 := sjson.Str(p, "aud")
	iat, ok8 := sjson.Int(p, "iat")
	exp, ok9 := sjson.Int(p, "exp")
	if !(ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7 && ok8 && ok9) || iat < 0 || !digestRE.MatchString(stp) {
		return stop(400, ir, "binding_member_types")
	}
	if len(sig) != 64 {
		return stop(400, ir, "binding_signature_length")
	}
	t.DNSidHint, t.AssertedSignerThumbprint, t.BindingIat, t.BindingExp = hint, stp, iat, exp
	if typ != binding.Typ {
		return stop(403, sr, "binding_typ")
	}
	if alg != "EdDSA" {
		return stop(403, sr, "binding_alg")
	}
	pass("binding_structure")
	// 6. Claims, pre-verification (reject-only); signer compared last.
	now := in.Now.Unix()
	if aud != s.cfg.Audience {
		return stop(403, sr, "aud_mismatch")
	}
	if exp-iat <= 0 || exp-iat > MaxLifetime {
		return stop(403, sr, "lifetime")
	}
	if iat-FutureSkew > now {
		return stop(403, sr, "iat_in_future")
	}
	if now >= exp {
		return stop(403, sr, "expired")
	}
	if !s.hintAcceptable(hint) {
		return stop(403, sr, "dnsid_hint_not_acceptable")
	}
	if cid != vn.ClientID {
		return stop(403, sr, "client_mismatch")
	}
	if stp != vn.DelegationSigner.Thumbprint {
		return stop(403, sr, "signer_mismatch")
	}
	pass("binding_claims_local")
	// 7. Signer type (PD-6): only ES256 delegation signers in v1.
	if vn.DelegationSigner.Alg != "ES256" {
		return stop(403, sr, "signer_alg_not_supported_by_extension_v1")
	}
	pass("signer_alg_es256")

	// ---- Phase N ----
	t.Phase = "N"
	pol := dnsidstage.Policy{MaxStatusAge: s.cfg.MaxStatusAge, LocalReducedAssurance: in.Route.LocalReducedAssurance}
	if err := pol.Guard(s.cfg.RegistryURL, hint); err != nil {
		return stop(403, sr, "local_reduced_assurance_guard")
	}
	if in.Route.LocalReducedAssurance && s.cfg.Environment != EnvLocal {
		return stop(403, sr, "local_reduced_assurance_guard")
	}
	if in.Route.Sandbox != nil {
		if err := sandboxGuard(s.cfg, *in.Route.Sandbox); err != nil {
			return stop(403, sr, "sandbox_profile_guard")
		}
	}
	t.DNSidCalls++
	res := s.ev.Verify(ctx, hint, pol)
	var pinMismatch string
	if in.Route.Sandbox != nil {
		_, pinMismatch = dnsidev.ApplySandboxProfile(&res, *in.Route.Sandbox, hint)
	}
	d := dnsidev.Decide(res)
	t.DNSid = summarise(res, d)
	t.DNSid.AssuranceProfile, t.DNSid.AssuranceLabel = assurance(in.Route, res, d)
	if pinMismatch != "" {
		// The verified identity or keys differ from the Company's pin: a
		// policy rejection (403). An evidence-based 403 (definitive or
		// unclassified) keeps its own deciding check.
		t.DNSid.SandboxPinMismatch = pinMismatch
		if d.Status != 403 {
			return stop(403, sr, "sandbox_pin_mismatch")
		}
	}
	// D-3E-STICKY: a definitive terminal lifecycle verdict (revoked/retired)
	// is remembered for this FQDN; later transient, unknown or contradictory
	// evidence (or a "verified" result, which would contradict a terminal
	// state) cannot override it.
	if code, ok := dnsidev.Terminal(res); ok && d.Status == 403 && d.Code == "dnsid_rejected" {
		s.remember(hint, code, in.Now)
	} else if v, ok := s.recall(hint); ok {
		t.DNSid.PriorTerminalVerdict = &v
		return stop(403, sr, "dnsid_rejected")
	}
	switch d.Status {
	case 0:
	case 503:
		return stop(503, tu, d.Code)
	default: // 403: definitive (dnsid_rejected) or unclassified; never 200
		return stop(403, sr, d.Code)
	}
	pass("dnsid_lifecycle")

	// ---- Phase V ----
	t.Phase = "V"
	br := binding.Verify(binding.VerifyInput{
		Compact: compact, SessionDigest: dg, VerifiedDNSid: hint, VerifiedKU: res.KU,
		AuthClientID: vn.ClientID, AuthSignerThumbprint: vn.DelegationSigner.Thumbprint,
		ReceiverAud: s.cfg.Audience, Now: in.Now, FutureSkew: FutureSkew * time.Second, AllowedAlgs: []string{"EdDSA"},
	})
	if !br.OK {
		return stop(403, sr, "binding:"+br.Reason)
	}
	pass("binding_signature_by_verified_ku")
	t.SponsorGI = res.GI
	if !contains(s.cfg.AcceptedSponsors, res.GI) {
		return stop(403, sr, "sponsor_not_accepted")
	}
	pass("sponsor_policy")
	o.Allow, o.Status = true, 200
	return o
}

func (s *Stage) hintAcceptable(h string) bool {
	if h == "" || len(h) > 253 || strings.HasSuffix(h, ".") || h != strings.ToLower(h) {
		return false
	}
	labels := strings.Split(h, ".")
	for _, l := range labels {
		if !labelRE.MatchString(l) {
			return false
		}
	}
	for _, z := range s.cfg.SponsorZones {
		if strings.HasSuffix(h, "."+z) {
			return true
		}
	}
	return false
}

// assurance names the route's profile and a presenter-safe label.
func assurance(rt Route, r dnsidev.Evidence, d dnsidev.Decision) (string, string) {
	switch {
	case rt.Sandbox != nil && r.SandboxApplied:
		return "sandbox-experimental", dnsidev.SandboxLabel
	case rt.Sandbox != nil:
		return "sandbox-experimental", "SANDBOX EXPERIMENTAL — not applied (" + r.DNSSECStateActual + ")"
	case rt.LocalReducedAssurance:
		return "local-reduced-assurance", "LOCAL REDUCED ASSURANCE — DNSSEC " + r.DNSSECStateActual
	case r.DNSSECStateActual == string(dnsid.DNSSECStateValid):
		return "production", "PRODUCTION — DNSSEC VALID"
	}
	return "production", "PRODUCTION POLICY — DNSSEC " + r.DNSSECStateActual
}

func summarise(r dnsidev.Evidence, d dnsidev.Decision) *DNSidTrace {
	t := &DNSidTrace{Outcome: d.Outcome, Findings: r.Findings, DNSSECStateActual: r.DNSSECStateActual, DNSSECDecision: r.DNSSECDecision,
		ReducedAssuranceEnabled: r.ReducedAssuranceEnabled, ReducedAssuranceApplied: r.ReducedAssuranceApplied, LogReaderType: r.LogReaderType,
		KUThumbprint: r.KUThumbprint, KUAlg: r.KUAlg, EKNotKU: r.EKNotKU, LoggedState: r.LoggedState, StatusState: r.StatusState,
		GI: r.GI, GIVerified: d.Outcome == "verified", SDKVersion: "github.com/dnsid-ai/dnsid-go v0.48.0"}
	if !r.VerifiedAt.IsZero() {
		t.SDKVerifiedAt, t.SDKDNSTTL = r.VerifiedAt.UTC().Format(time.RFC3339), r.DNSTTL.String()
	}
	if !r.CacheExpiry.IsZero() {
		t.SDKCacheExpiry = r.CacheExpiry.UTC().Format(time.RFC3339)
	}
	if !r.LastStatusCheckAt.IsZero() {
		t.StatusCheckedAt = r.LastStatusCheckAt.UTC().Format(time.RFC3339)
		t.StatusAge = r.StatusAge.Round(time.Millisecond).String()
	}
	return t
}

func exactMembers(m map[string]any, names ...string) bool {
	if len(m) != len(names) {
		return false
	}
	for _, n := range names {
		if _, ok := m[n]; !ok {
			return false
		}
	}
	return true
}

func canonicalB64(s string) bool {
	_, err := decodeCanonical(s)
	return err == nil
}

func decodeCanonical(s string) ([]byte, error) {
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, err
	}
	if base64.RawURLEncoding.EncodeToString(b) != s {
		return nil, fmt.Errorf("non-canonical base64url")
	}
	return b, nil
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}
