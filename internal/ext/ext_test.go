package ext

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwk"

	dnsid "github.com/dnsid-ai/dnsid-go"

	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/dnsidev"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/jose"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/native"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/p2b/binding"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/p2b/dnsidstage"
)

const (
	tAud    = "https://shop.p3.test"
	tClient = "https://agent.p3.test/main/agent.json"
	tFQDN   = "p3c-sys.test"
)

var b64 = base64.RawURLEncoding

type fake struct {
	calls  atomic.Int64
	result func(pol dnsidstage.Policy) dnsidev.Evidence
}

func (f *fake) Verify(_ context.Context, fqdn string, pol dnsidstage.Policy) dnsidev.Evidence {
	f.calls.Add(1)
	return f.result(pol)
}

type world struct {
	dPriv   ed25519.PrivateKey
	dPub    ed25519.PublicKey
	tpA     string
	tpB     string
	now     time.Time
	ev      *fake
	stage   *Stage
	kuJWK   jwk.Key
	gi      string
	dnssec   dnsid.DNSSECState // UNKNOWN (Local) unless changed
	findings []dnsidev.Finding // SYNTHETIC Phase N findings (not live DNSid evidence)
}

func newWorld(t *testing.T) *world {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	a, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	b, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	w := &world{dPriv: priv, dPub: pub, now: time.Unix(1_800_000_000, 0), gi: tFQDN, dnssec: dnsid.DNSSECStateUnknown}
	w.tpA, _ = jose.Thumbprint(&a.PublicKey)
	w.tpB, _ = jose.Thumbprint(&b.PublicKey)
	w.kuJWK, _ = jwk.Import(pub)
	w.ev = &fake{}
	w.ev.result = func(pol dnsidstage.Policy) dnsidev.Evidence {
		// SYNTHETIC evidence: the real DNSSEC route policy (dnsidev.ApplyDNSSEC)
		// plus the test's chosen findings.
		e := dnsidev.Evidence{PresentedFQDNHint: tFQDN, GI: w.gi, KU: w.kuJWK, ReducedAssuranceEnabled: pol.LocalReducedAssurance}
		dnsidev.ApplyDNSSEC(&e, w.dnssec, pol)
		for _, f := range w.findings {
			f.Synthetic = true
			e.Findings = append(e.Findings, f)
		}
		return e
	}
	s, err := New(Config{Enabled: true, Audience: tAud, SponsorZones: []string{"test"}, AcceptedSponsors: []string{tFQDN},
		MaxStatusAge: time.Minute, RegistryURL: dnsidstage.IsolatedRegistry}, w.ev, map[string]Route{"/l": {LocalReducedAssurance: true}})
	if err != nil {
		t.Fatal(err)
	}
	w.stage = s
	return w
}

func (w *world) payload() map[string]any {
	return map[string]any{"dnsid": tFQDN, "poppy_client_id": tClient, "poppy_delegation_signer_thumbprint": w.tpA,
		"aud": tAud, "iat": w.now.Unix(), "exp": w.now.Unix() + 300}
}

func header() map[string]any { return map[string]any{"alg": "EdDSA", "typ": binding.Typ, "kid": "d"} }

func js(v any) string { b, _ := json.Marshal(v); return string(b) }

// signRaw signs arbitrary header/payload JSON text with key k.
func signRaw(k ed25519.PrivateKey, h, p string) string {
	in := b64.EncodeToString([]byte(h)) + "." + b64.EncodeToString([]byte(p))
	return in + "." + b64.EncodeToString(ed25519.Sign(k, []byte(in)))
}

func (w *world) binding() string { return signRaw(w.dPriv, js(header()), js(w.payload())) }

type req struct {
	compact  string
	lines    []string
	digest   any // nil: digest of compact; "-": absent
	decl     []string
	changed  bool
	alg      string
	signerTP string
	local    bool
	client   string
}

func (w *world) eval(r req) Outcome {
	if r.lines == nil {
		r.lines = []string{r.compact}
	}
	claims := map[string]any{"iss": tClient}
	switch d := r.digest.(type) {
	case nil:
		claims[DigestClaim] = binding.Digest(strings.Trim(r.lines[0], " \t"))
	case string:
		if d != "-" {
			claims[DigestClaim] = d
		}
	default:
		claims[DigestClaim] = d
	}
	if r.decl == nil {
		r.decl = []string{`"profiles.example/dnsid-binding";v="1"`}
	}
	if r.alg == "" {
		r.alg = "ES256"
	}
	if r.signerTP == "" {
		r.signerTP = w.tpA
	}
	if r.client == "" {
		r.client = tClient
	}
	vn := &native.VerifiedNative{ClientID: r.client, Claims: claims, H: w.now.Unix(),
		DelegationSigner: native.SignerEvidence{Alg: r.alg, Thumbprint: r.signerTP}}
	return w.stage.Evaluate(context.Background(), Input{Native: vn, Decl: native.ParseDeclarations(r.decl), DeclChanged: r.changed,
		BindingLines: r.lines, Route: Route{LocalReducedAssurance: r.local}, Now: w.now})
}

func check(t *testing.T, w *world, name string, o Outcome, status int, code, reason string, calls int64) {
	t.Helper()
	if o.Allow != (status == 200) || o.Status != status || o.Code != code || o.Trace.Reason != reason || w.ev.calls.Load() != calls {
		t.Fatalf("%s: got allow=%v %d %s %q calls=%d; want %d %s %q calls=%d", name, o.Allow, o.Status, o.Code, o.Trace.Reason, w.ev.calls.Load(), status, code, reason, calls)
	}
	if status == 503 && o.RetryAfter != RetryAfter {
		t.Fatalf("%s: 503 without Retry-After", name)
	}
	t.Logf("ROW ext %-34s [PASS] %d %s %s phase=%s dnsid_calls=%d", name, o.Status, code, reason, o.Trace.Phase, calls)
}

func TestAllowLocalReducedAssurance(t *testing.T) {
	w := newWorld(t)
	o := w.eval(req{compact: w.binding(), local: true})
	check(t, w, "S1/S9 allow (local RA, all checks)", o, 200, "", "", 1)
	if o.Trace.Phase != "V" || o.Trace.DNSid == nil || !o.Trace.DNSid.ReducedAssuranceApplied {
		t.Fatalf("trace %+v", o.Trace)
	}
}

func TestProductionPolicyUnknownWithholds(t *testing.T) {
	w := newWorld(t)
	check(t, w, "S8 production DNSSEC UNKNOWN", w.eval(req{compact: w.binding()}), 503, "temporarily_unavailable", "dnsid_indeterminate", 1)
}

func TestPhaseLRejectsWithoutDNSid(t *testing.T) {
	w := newWorld(t)
	good := w.binding()
	mod := func(f func(p map[string]any)) string { p := w.payload(); f(p); return signRaw(w.dPriv, js(header()), js(p)) }
	modH := func(f func(h map[string]any)) string { h := header(); f(h); return signRaw(w.dPriv, js(h), js(w.payload())) }
	digestGood := binding.Digest(good)
	// Standard-alphabet variant of the valid digest. When the digest has no
	// '-' or '_', force a '+' into the first position so the case always
	// contains a standard-alphabet character (the regex then rejects it).
	digestStd := strings.NewReplacer("-", "+", "_", "/").Replace(digestGood)
	if !strings.ContainsAny(digestStd, "+/") {
		digestStd = "+" + digestStd[1:]
	}
	cases := []struct {
		name   string
		r      req
		status int
		code   string
		reason string
	}{
		{"not_declared", req{compact: good, decl: []string{}}, 403, "extension_required", "extension_not_declared"},
		{"declared_token_not_string", req{compact: good, decl: []string{`profiles.example/dnsid-binding;v="1"`}}, 403, "extension_required", "extension_not_declared"},
		{"unparseable_declaration", req{compact: good, decl: []string{`"profiles.example/dnsid-binding";v=`}}, 403, "extension_required", "extension_not_declared"},
		{"version_2", req{compact: good, decl: []string{`"profiles.example/dnsid-binding";v="2"`}}, 403, "extension_required", "extension_version_unsupported"},
		{"declaration_conflict", req{compact: good, decl: []string{`"profiles.example/dnsid-binding";v="1", "profiles.example/dnsid-binding";v="2"`}}, 400, "invalid_extension_request", "declaration_conflict"},
		{"declaration_changed", req{compact: good, changed: true}, 400, "invalid_extension_request", "declaration_changed_within_session"},
		{"binding_missing", req{lines: []string{}, digest: "-"}, 403, "sponsor_required", "binding_missing"},
		{"binding_two_lines", req{lines: []string{good, good}}, 400, "invalid_extension_request", "binding_header_multiple"},
		{"binding_combined", req{lines: []string{good + "," + good}}, 400, "invalid_extension_request", "binding_header_combined"},
		{"binding_padded", req{lines: []string{good + "="}}, 400, "invalid_extension_request", "binding_header_not_compact_jws"},
		{"binding_quoted", req{lines: []string{`"` + good + `"`}}, 400, "invalid_extension_request", "binding_header_not_compact_jws"},
		{"binding_too_short", req{lines: []string{"a.b.c"}}, 400, "invalid_extension_request", "binding_header_not_compact_jws"},
		{"binding_too_long", req{lines: []string{strings.Repeat("a", 4095) + ".b.c"}}, 400, "invalid_extension_request", "binding_header_not_compact_jws"},
		{"digest_missing", req{compact: good, digest: "-"}, 403, "sponsor_required", "digest_missing"},
		{"digest_non_string", req{compact: good, digest: json.Number("1")}, 400, "invalid_extension_request", "digest_malformed"},
		{"digest_padded", req{compact: good, digest: digestGood + "="}, 400, "invalid_extension_request", "digest_malformed"},
		{"digest_std_alphabet", req{compact: good, digest: digestStd}, 400, "invalid_extension_request", "digest_malformed"},
		{"digest_array", req{compact: good, digest: []any{digestGood}}, 400, "invalid_extension_request", "digest_malformed"},
		{"digest_noncanonical_last", req{compact: good, digest: digestGood[:42] + "B"}, 400, "invalid_extension_request", "digest_malformed"},
		{"digest_hex", req{compact: good, digest: fmt.Sprintf("%x", []byte(digestGood))[:64]}, 400, "invalid_extension_request", "digest_malformed"},
		{"digest_mismatch_substitution", req{compact: good, digest: binding.Digest(mod(func(p map[string]any) { p["iat"] = w.now.Unix() - 1 }))}, 403, "sponsor_required", "digest_mismatch"},
		{"header_extra_crit", req{compact: modH(func(h map[string]any) { h["crit"] = []string{"b64"} })}, 400, "invalid_extension_request", "binding_header_members"},
		{"header_jwk", req{compact: modH(func(h map[string]any) { h["jwk"] = map[string]string{"kty": "OKP"} })}, 400, "invalid_extension_request", "binding_header_members"},
		{"header_no_kid", req{compact: modH(func(h map[string]any) { delete(h, "kid") })}, 400, "invalid_extension_request", "binding_header_members"},
		{"payload_extra_member", req{compact: mod(func(p map[string]any) { p["sponsor"] = "x" })}, 400, "invalid_extension_request", "binding_payload_members"},
		{"payload_missing_exp", req{compact: mod(func(p map[string]any) { delete(p, "exp") })}, 400, "invalid_extension_request", "binding_payload_members"},
		{"payload_duplicate_member", req{compact: signRaw(w.dPriv, js(header()), strings.Replace(js(w.payload()), `"aud":`, `"aud":"https://evil.test","aud":`, 1))}, 400, "invalid_extension_request", "binding_payload_json"},
		{"header_duplicate_member", req{compact: signRaw(w.dPriv, `{"alg":"EdDSA","alg":"none","typ":"`+binding.Typ+`","kid":"d"}`, js(w.payload()))}, 400, "invalid_extension_request", "binding_header_json"},
		{"payload_iat_fraction", req{compact: signRaw(w.dPriv, js(header()), strings.Replace(js(w.payload()), fmt.Sprintf(`"iat":%d`, w.now.Unix()), fmt.Sprintf(`"iat":%d.0`, w.now.Unix()), 1))}, 400, "invalid_extension_request", "binding_member_types"},
		{"payload_aud_array", req{compact: mod(func(p map[string]any) { p["aud"] = []string{tAud} })}, 400, "invalid_extension_request", "binding_member_types"},
		{"signer_tp_noncanonical", req{compact: mod(func(p map[string]any) { p["poppy_delegation_signer_thumbprint"] = w.tpA[:42] + "B" })}, 400, "invalid_extension_request", "binding_member_types"},
		{"noncanonical_b64_signature", req{compact: good[:len(good)-1] + nextB64(good[len(good)-1])}, 400, "invalid_extension_request", "binding_base64url"},
		{"signature_63_bytes", req{compact: good[:strings.LastIndex(good, ".")+1] + b64.EncodeToString(make([]byte, 63))}, 400, "invalid_extension_request", "binding_signature_length"},
		{"typ_wrong", req{compact: modH(func(h map[string]any) { h["typ"] = "JWT" })}, 403, "sponsor_required", "binding_typ"},
		{"alg_es256", req{compact: modH(func(h map[string]any) { h["alg"] = "ES256" })}, 403, "sponsor_required", "binding_alg"},
		{"alg_none", req{compact: modH(func(h map[string]any) { h["alg"] = "none" })}, 403, "sponsor_required", "binding_alg"},
		{"aud_mismatch", req{compact: mod(func(p map[string]any) { p["aud"] = "https://other.p3.test" })}, 403, "sponsor_required", "aud_mismatch"},
		{"lifetime_301", req{compact: mod(func(p map[string]any) { p["exp"] = w.now.Unix() + 301 })}, 403, "sponsor_required", "lifetime"},
		{"lifetime_zero", req{compact: mod(func(p map[string]any) { p["exp"] = w.now.Unix() })}, 403, "sponsor_required", "lifetime"},
		{"iat_future_31", req{compact: mod(func(p map[string]any) { p["iat"] = w.now.Unix() + 31; p["exp"] = w.now.Unix() + 300 })}, 403, "sponsor_required", "iat_in_future"},
		{"expired_at_exp", req{compact: mod(func(p map[string]any) { p["iat"] = w.now.Unix() - 300; p["exp"] = w.now.Unix() })}, 403, "sponsor_required", "expired"},
		{"hint_uppercase", req{compact: mod(func(p map[string]any) { p["dnsid"] = "P3C-SYS.test" })}, 403, "sponsor_required", "dnsid_hint_not_acceptable"},
		{"hint_other_zone", req{compact: mod(func(p map[string]any) { p["dnsid"] = "p3c-sys.example" })}, 403, "sponsor_required", "dnsid_hint_not_acceptable"},
		{"hint_trailing_dot", req{compact: mod(func(p map[string]any) { p["dnsid"] = "p3c-sys.test." })}, 403, "sponsor_required", "dnsid_hint_not_acceptable"},
		{"client_mismatch", req{compact: good, client: "https://agent.p3.test/other/agent.json"}, 403, "sponsor_required", "client_mismatch"},
		{"S2 signer_mismatch (B presents A's binding)", req{compact: good, signerTP: w.tpB}, 403, "sponsor_required", "signer_mismatch"},
		{"ps384_signer_withheld", req{compact: mod(func(p map[string]any) { p["poppy_delegation_signer_thumbprint"] = w.tpB }), alg: "PS384", signerTP: w.tpB}, 403, "sponsor_required", "signer_alg_not_supported_by_extension_v1"},
	}
	for _, c := range cases {
		o := w.eval(c.r)
		check(t, w, c.name, o, c.status, c.code, c.reason, 0)
		if o.Trace.Phase != "L" {
			t.Fatalf("%s: phase %s", c.name, o.Trace.Phase)
		}
	}
	if w.ev.calls.Load() != 0 {
		t.Fatal("Phase L defect reached DNSid")
	}
}

func nextB64(c byte) string {
	// a different final character with the same 6-bit prefix group, so the
	// decoded bytes are equal but the encoding is non-canonical
	const a = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	i := strings.IndexByte(a, c)
	return string(a[(i&^3)|((i+1)&3)])
}

func TestPhaseNAndV(t *testing.T) {
	w := newWorld(t)
	good := w.binding()
	// SYNTHETIC findings (classified by the real dnsidev.ClassifyError from
	// real SDK error constructors); not live DNSid lifecycle evidence.
	revoked := dnsidev.Finding{Check: dnsidev.CheckStatus, Class: dnsidev.Definitive, Code: "status_revoked"}
	stale := dnsidev.Finding{Check: dnsidev.CheckStatusAge, Class: dnsidev.Unavailable, Code: "status_stale"}
	logDown := dnsidev.ClassifyError(dnsidev.CheckBilateral, dnsid.NewVerificationError(dnsid.VerificationCodeLogError, true, "log 502", nil))
	untyped := dnsidev.ClassifyError(dnsidev.CheckBilateral, fmt.Errorf("connection refused"))
	terminal := dnsidev.ClassifyError(dnsidev.CheckNonRevocation, dnsid.NewVerificationError(dnsid.VerificationCodeTerminalState, false, "revoked", nil))
	w.stage.verdicts = nil // per-request classification rows: fresh verdict memory (sticky behaviour: TestTerminalVerdictNotOverridden)
	w.findings = []dnsidev.Finding{revoked}
	check(t, w, "definitive status revoked → 403", w.eval(req{compact: good, local: true}), 403, "sponsor_required", "dnsid_rejected", 1)
	w.stage.verdicts = nil // per-request classification rows: fresh verdict memory (sticky behaviour: TestTerminalVerdictNotOverridden)
	w.findings = []dnsidev.Finding{stale}
	check(t, w, "status stale only → 503", w.eval(req{compact: good, local: true}), 503, "temporarily_unavailable", "dnsid_status_stale", 2)
	w.stage.verdicts = nil
	w.findings = nil
	check(t, w, "production route DNSSEC UNKNOWN → 503", w.eval(req{compact: good}), 503, "temporarily_unavailable", "dnsid_indeterminate", 3)
	w.stage.verdicts = nil // per-request classification rows: fresh verdict memory (sticky behaviour: TestTerminalVerdictNotOverridden)
	w.findings = []dnsidev.Finding{logDown}
	check(t, w, "typed transient log error → 503", w.eval(req{compact: good, local: true}), 503, "temporarily_unavailable", "dnsid_evidence_unavailable", 4)
	w.stage.verdicts = nil // per-request classification rows: fresh verdict memory (sticky behaviour: TestTerminalVerdictNotOverridden)
	w.findings = []dnsidev.Finding{terminal}
	check(t, w, "typed TERMINAL_STATE → 403", w.eval(req{compact: good, local: true}), 403, "sponsor_required", "dnsid_rejected", 5)
	w.stage.verdicts = nil // per-request classification rows: fresh verdict memory (sticky behaviour: TestTerminalVerdictNotOverridden)
	w.findings = []dnsidev.Finding{logDown, revoked}
	check(t, w, "transient + definitive → 403", w.eval(req{compact: good, local: true}), 403, "sponsor_required", "dnsid_rejected", 6)
	// An untyped error no longer counts as unavailable.
	w.stage.verdicts = nil // per-request classification rows: fresh verdict memory (sticky behaviour: TestTerminalVerdictNotOverridden)
	w.findings = []dnsidev.Finding{untyped}
	check(t, w, "untyped error → 403 unclassified", w.eval(req{compact: good, local: true}), 403, "sponsor_required", "dnsid_unclassified", 7)
	w.stage.verdicts = nil // per-request classification rows: fresh verdict memory (sticky behaviour: TestTerminalVerdictNotOverridden)
	w.findings = []dnsidev.Finding{logDown, untyped}
	check(t, w, "transient + untyped → 403 unclassified", w.eval(req{compact: good, local: true}), 403, "sponsor_required", "dnsid_unclassified", 8)
	w.stage.verdicts = nil
	w.findings = nil
	// Binding signed by a key that is not the DNSid-verified ku.
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	check(t, w, "binding not by verified ku", w.eval(req{compact: signRaw(other, js(header()), js(w.payload())), local: true}), 403, "sponsor_required", "binding:signature_invalid", 9)
	w.gi = "someone-else.test"
	check(t, w, "sponsor gi not accepted", w.eval(req{compact: good, local: true}), 403, "sponsor_required", "sponsor_not_accepted", 10)
	w.gi = tFQDN
	check(t, w, "allow after policy restored", w.eval(req{compact: good, local: true}), 200, "", "", 11)
}

func TestDisabledAndGuard(t *testing.T) {
	s, _ := New(Config{}, nil, nil)
	o := s.Evaluate(context.Background(), Input{Native: &native.VerifiedNative{}})
	if o.Status != 403 || o.Code != "extension_required" || o.Trace.Reason != "extension_disabled" || o.Trace.DNSidCalls != 0 {
		t.Fatalf("disabled: %+v", o)
	}
	t.Logf("ROW ext %-34s [PASS] 403 extension_required extension_disabled dnsid_calls=0", "S7 extension disabled")
	// Local reduced assurance is refused outside the isolated registry.
	if _, err := New(Config{Enabled: true, Audience: tAud, SponsorZones: []string{"test"}, AcceptedSponsors: []string{tFQDN}, MaxStatusAge: time.Minute,
		RegistryURL: "https://registry.dnsid.example"}, &fake{}, map[string]Route{"/l": {LocalReducedAssurance: true}}); err == nil {
		t.Fatal("reduced assurance accepted for a non-isolated registry")
	}
	// ...and with the right registry but a non-.test sponsor zone.
	if _, err := New(Config{Enabled: true, Audience: tAud, SponsorZones: []string{"example"}, AcceptedSponsors: []string{tFQDN}, MaxStatusAge: time.Minute,
		RegistryURL: dnsidstage.IsolatedRegistry}, &fake{}, map[string]Route{"/l": {LocalReducedAssurance: true}}); err == nil {
		t.Fatal("reduced assurance accepted for a non-.test zone")
	}
	t.Logf("ROW ext %-34s [PASS] reduced assurance refused for other registry / zone at startup", "guard")
}

// An established terminal verdict is not overridden by
// later transient, unknown or "verified" evidence. SYNTHETIC findings.
func TestTerminalVerdictNotOverridden(t *testing.T) {
	w := newWorld(t)
	good := w.binding()
	transient := dnsidev.ClassifyError(dnsidev.CheckDomain, dnsid.NewVerificationError(dnsid.VerificationCodeStatusUnavailable, true, "outage", nil))
	// A non-terminal definitive verdict is not remembered.
	w.findings = []dnsidev.Finding{{Check: dnsidev.CheckDNSSEC, Class: dnsidev.Definitive, Code: "dnssec_failed"}}
	check(t, w, "non-terminal definitive (dnssec_failed)", w.eval(req{compact: good, local: true}), 403, "sponsor_required", "dnsid_rejected", 1)
	w.findings = []dnsidev.Finding{transient}
	check(t, w, "then outage → 503 (non-terminal not sticky)", w.eval(req{compact: good, local: true}), 503, "temporarily_unavailable", "dnsid_evidence_unavailable", 2)
	// Terminal verdict observed (VerifyDomain status_not_active with REVOKED).
	w.findings = []dnsidev.Finding{dnsidev.ClassifyError(dnsidev.CheckDomain, dnsid.NewVerificationError(dnsid.VerificationCodeStatusNotActive, false, "REVOKED", nil, dnsid.WithAgentState(dnsid.AgentStateRevoked)))}
	check(t, w, "terminal: status_not_active REVOKED", w.eval(req{compact: good, local: true}), 403, "sponsor_required", "dnsid_rejected", 3)
	for i, c := range []struct {
		name string
		fs   []dnsidev.Finding
	}{
		{"then outage (transient)", []dnsidev.Finding{transient}},
		{"then untyped error", []dnsidev.Finding{dnsidev.ClassifyError(dnsidev.CheckDomain, fmt.Errorf("weird"))}},
		{"then contradictory", []dnsidev.Finding{dnsidev.ClassifyError(dnsidev.CheckDomain, dnsid.NewVerificationError(dnsid.VerificationCodeTerminalState, true, "x", nil))}},
		{"then 'verified' evidence", nil},
	} {
		w.findings = c.fs
		o := w.eval(req{compact: good, local: true})
		check(t, w, "sticky: "+c.name, o, 403, "sponsor_required", "dnsid_rejected", int64(4+i))
		if o.Trace.DNSid == nil || o.Trace.DNSid.PriorTerminalVerdict == nil {
			t.Fatalf("%s: no prior verdict recorded", c.name)
		}
	}
}
