package ext

import (
	"context"
	"crypto"
	"errors"
	"testing"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/lestrrat-go/jwx/v3/jwk"

	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/dnsidev"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/native"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/p2b/binding"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/p2b/dnsidstage"
)

// Sandbox experimental assurance profile: policy and negative
// tests. ALL evidence here is SYNTHETIC (constructed findings and keys);
// live Sandbox evidence is reported separately.

const (
	sbxFQDN = "sbx-agent.example"
	sbxGI   = "sandbox-governance.example"
	sbxEK   = "SYNTHETICentityKeyThumbprint0000000000000EK"
)

type sbxWorld struct {
	w     *world
	ku    jwk.Key
	kuTP  string
	stage *Stage
	pin   dnsidev.SandboxPin
	// synthetic evidence knobs
	dnssec   dnsid.DNSSECState
	gi, ekTP string
	kuTPOver string
	kuCount  int
	findings []dnsidev.Finding
	noRecord bool
}

func sbxConfig() Config {
	return Config{Enabled: true, Audience: tAud, SponsorZones: []string{"example"}, AcceptedSponsors: []string{sbxGI},
		MaxStatusAge: time.Minute, Environment: EnvSandbox}
}

func newSbxWorld(t *testing.T) *sbxWorld {
	t.Helper()
	w := newWorld(t)
	s := &sbxWorld{w: w, ku: w.kuJWK, dnssec: dnsid.DNSSECStateUnknown, gi: sbxGI, ekTP: sbxEK, kuCount: 1}
	tp, _ := w.kuJWK.Thumbprint(crypto.SHA256)
	s.kuTP = b64.EncodeToString(tp)
	s.pin = dnsidev.SandboxPin{Identity: sbxFQDN, GovernanceDomain: sbxGI, EntityKey: sbxEK, OperationalKey: s.kuTP}
	w.ev.result = func(pol dnsidstage.Policy) dnsidev.Evidence {
		e := dnsidev.Evidence{PresentedFQDNHint: sbxFQDN}
		if s.noRecord {
			e.Findings = []dnsidev.Finding{dnsidev.ClassifyError(dnsidev.CheckDomain, dnsid.NewVerificationError(dnsid.VerificationCodeStatusUnavailable, true, "outage", nil))}
			return e
		}
		e.GI, e.KU, e.EKThumbprint, e.KUCount = s.gi, s.ku, s.ekTP, s.kuCount
		e.KUThumbprint = s.kuTP
		if s.kuTPOver != "" {
			e.KUThumbprint = s.kuTPOver
		}
		e.EKNotKU = true
		dnsidev.ApplyDNSSEC(&e, s.dnssec, pol)
		e.Findings = append(e.Findings, s.findings...)
		return e
	}
	st, err := New(sbxConfig(), w.ev, map[string]Route{"/s": {Sandbox: &s.pin}, "/p": {}})
	if err != nil {
		t.Fatal(err)
	}
	s.stage = st
	return s
}

func (s *sbxWorld) binding(hint string) string {
	p := s.w.payload()
	p["dnsid"] = hint
	return signRaw(s.w.dPriv, js(header()), js(p))
}

func (s *sbxWorld) eval(route Route, compact string) Outcome {
	s.stage.verdicts = nil
	claims := map[string]any{"iss": tClient, DigestClaim: binding.Digest(compact)}
	vn := &native.VerifiedNative{ClientID: tClient, Claims: claims, H: s.w.now.Unix(),
		DelegationSigner: native.SignerEvidence{Alg: "ES256", Thumbprint: s.w.tpA}}
	return s.stage.Evaluate(context.Background(), Input{Native: vn, Decl: native.ParseDeclarations([]string{`"profiles.example/dnsid-binding";v="1"`}),
		BindingLines: []string{compact}, Route: route, Now: s.w.now})
}

func sbxCheck(t *testing.T, name string, o Outcome, status int, reason string, wantLabel string) {
	t.Helper()
	if o.Status != status || o.Trace.Reason != reason || (status == 200) != o.Allow {
		t.Fatalf("%s: got %d %q allow=%v; want %d %q", name, o.Status, o.Trace.Reason, o.Allow, status, reason)
	}
	label := ""
	if o.Trace.DNSid != nil {
		label = o.Trace.DNSid.AssuranceLabel
	}
	if wantLabel != "" && label != wantLabel {
		t.Fatalf("%s: label %q, want %q", name, label, wantLabel)
	}
	t.Logf("ROW sandbox [SYNTHETIC] %-58s [PASS] %d %s label=%q", name, o.Status, reason, label)
}

func TestSandboxProfileDecisions(t *testing.T) {
	s := newSbxWorld(t)
	sbx, prod := Route{Sandbox: &s.pin}, Route{}
	good := s.binding(sbxFQDN)
	reset := func() {
		s.dnssec, s.gi, s.ekTP, s.kuTPOver, s.kuCount, s.findings, s.noRecord = dnsid.DNSSECStateUnknown, sbxGI, sbxEK, "", 1, nil, false
	}
	reset()
	sbxCheck(t, "pinned identity, UNKNOWN, all evidence good → allow", s.eval(sbx, good), 200, "", dnsidev.SandboxLabel)
	sbxCheck(t, "same evidence on the production route → 503", s.eval(prod, good), 503, "dnsid_indeterminate", "PRODUCTION POLICY — DNSSEC UNKNOWN")
	s.dnssec = dnsid.DNSSECStateFailed
	sbxCheck(t, "DNSSEC FAILED (sandbox route) → 403", s.eval(sbx, good), 403, "dnsid_rejected", "")
	sbxCheck(t, "DNSSEC FAILED (production route) → 403", s.eval(prod, good), 403, "dnsid_rejected", "")
	s.dnssec = dnsid.DNSSECStateUnsigned
	sbxCheck(t, "DNSSEC UNSIGNED not reinterpreted (sandbox route) → 403", s.eval(sbx, good), 403, "dnsid_rejected", "")
	s.dnssec = "MAYBE"
	sbxCheck(t, "unrecognised DNSSEC state (sandbox route) → 403", s.eval(sbx, good), 403, "dnsid_unclassified", "")
	reset()
	s.dnssec = dnsid.DNSSECStateValid
	sbxCheck(t, "DNSSEC VALID (sandbox route): no exception needed → allow", s.eval(sbx, good), 200, "", "SANDBOX EXPERIMENTAL — not applied (VALID)")
	reset()
	sbxCheck(t, "wrong identity (other in-zone hint, same gi/keys) → 403", s.eval(sbx, s.binding("other-identity.example")), 403, "sandbox_pin_mismatch", "")
	s.gi = "other-governance.example"
	sbxCheck(t, "wrong governance domain → 403", s.eval(sbx, good), 403, "sandbox_pin_mismatch", "")
	reset()
	s.ekTP = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	sbxCheck(t, "wrong entity-key thumbprint → 403", s.eval(sbx, good), 403, "sandbox_pin_mismatch", "")
	reset()
	s.kuTPOver = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
	sbxCheck(t, "wrong operational-key thumbprint → 403", s.eval(sbx, good), 403, "sandbox_pin_mismatch", "")
	reset()
	s.kuCount = 2
	s.findings = nil
	o := s.eval(sbx, good)
	if o.Allow {
		t.Fatal("two ku keys allowed")
	}
	t.Logf("ROW sandbox [SYNTHETIC] %-58s [PASS] %d %s", "ku serves two keys → denied", o.Status, o.Trace.Reason)
	reset()
	s.ekTP, s.kuTPOver = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC", "DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD"
	sbxCheck(t, "shared governance domain alone (other identity, other keys) → 403", s.eval(sbx, s.binding("another-agent.example")), 403, "sandbox_pin_mismatch", "")
	reset()
	s.findings = []dnsidev.Finding{{Check: dnsidev.CheckStatusAge, Class: dnsidev.Unavailable, Code: "status_stale"}}
	sbxCheck(t, "stale status + UNKNOWN → 503 (not applied)", s.eval(sbx, good), 503, "dnsid_status_stale", "SANDBOX EXPERIMENTAL — not applied (UNKNOWN)")
	s.findings = []dnsidev.Finding{dnsidev.ClassifyError(dnsidev.CheckBilateral, dnsid.NewVerificationError(dnsid.VerificationCodeLogError, true, "502", nil))}
	sbxCheck(t, "transient log failure + UNKNOWN → 503", s.eval(sbx, good), 503, "dnsid_evidence_unavailable", "")
	s.findings = []dnsidev.Finding{dnsidev.ClassifyError(dnsidev.CheckBilateral, errors.New("untyped"))}
	sbxCheck(t, "untyped/ambiguous error + UNKNOWN → 403 unclassified", s.eval(sbx, good), 403, "dnsid_unclassified", "")
	s.findings = nil
	s.findings = append(s.findings, dnsidev.Finding{Check: dnsidev.CheckStatus, Class: dnsidev.Definitive, Code: "status_revoked"})
	sbxCheck(t, "definitive terminal (status REVOKED) → 403", s.eval(sbx, good), 403, "dnsid_rejected", "")
	s.findings = []dnsidev.Finding{{Check: dnsidev.CheckNonRevocation, Class: dnsidev.Definitive, Code: "logged_state_revoked"}}
	sbxCheck(t, "definitive terminal (logged REVOKED) → 403", s.eval(sbx, good), 403, "dnsid_rejected", "")
	s.findings = []dnsidev.Finding{{Check: dnsidev.CheckStatus, Class: dnsidev.Unknown, Code: "status_missing"}}
	sbxCheck(t, "missing lifecycle/status evidence → 403", s.eval(sbx, good), 403, "dnsid_unclassified", "")
	reset()
	s.noRecord = true
	sbxCheck(t, "no verified record (outage) → 503, pins not evaluable", s.eval(sbx, good), 503, "dnsid_evidence_unavailable", "")
	// The real Phase N terminal memory still applies on the sandbox route.
	reset()
	s.findings = []dnsidev.Finding{dnsidev.ClassifyError(dnsidev.CheckDomain, dnsid.NewVerificationError(dnsid.VerificationCodeStatusNotActive, false, "REVOKED", nil, dnsid.WithAgentState(dnsidlog.AgentStateRevoked)))}
	claims := map[string]any{"iss": tClient, DigestClaim: binding.Digest(good)}
	vn := &native.VerifiedNative{ClientID: tClient, Claims: claims, H: s.w.now.Unix(), DelegationSigner: native.SignerEvidence{Alg: "ES256", Thumbprint: s.w.tpA}}
	in := Input{Native: vn, Decl: native.ParseDeclarations([]string{`"profiles.example/dnsid-binding";v="1"`}), BindingLines: []string{good}, Route: sbx, Now: s.w.now}
	s.stage.verdicts = nil
	if o := s.stage.Evaluate(context.Background(), in); o.Status != 403 {
		t.Fatal("terminal not denied")
	}
	s.findings = nil
	if o := s.stage.Evaluate(context.Background(), in); o.Status != 403 || o.Trace.DNSid.PriorTerminalVerdict == nil {
		t.Fatalf("terminal verdict overridden on sandbox route: %d", o.Status)
	}
	t.Logf("ROW sandbox [SYNTHETIC] %-58s [PASS] 403 dnsid_rejected (prior terminal verdict)", "terminal verdict not overridden by later good evidence")
}

func TestSandboxConfigGuards(t *testing.T) {
	pin := dnsidev.SandboxPin{Identity: sbxFQDN, GovernanceDomain: sbxGI, EntityKey: sbxEK, OperationalKey: "SYNTHETICoperationalKeyThumbprint00000000KU"}
	ev := &fake{}
	cases := []struct {
		name   string
		cfg    func(c *Config)
		routes map[string]Route
	}{
		{"Sandbox route in the local environment", func(c *Config) { c.Environment = EnvLocal }, map[string]Route{"/s": {Sandbox: &pin}}},
		{"Sandbox route with environment unset (default local)", func(c *Config) { c.Environment = "" }, map[string]Route{"/s": {Sandbox: &pin}}},
		{"Sandbox route with a Local registry URL configured", func(c *Config) { c.RegistryURL = dnsidstage.IsolatedRegistry }, map[string]Route{"/s": {Sandbox: &pin}}},
		{"Local reduced assurance in the sandbox environment", func(c *Config) { c.RegistryURL = dnsidstage.IsolatedRegistry; c.SponsorZones = []string{"test"} }, map[string]Route{"/l": {LocalReducedAssurance: true}}},
		{"both profiles on one route", func(c *Config) {}, map[string]Route{"/x": {LocalReducedAssurance: true, Sandbox: &pin}}},
		{"pin: governance not an accepted sponsor", func(c *Config) { c.AcceptedSponsors = []string{"other.example"} }, map[string]Route{"/s": {Sandbox: &pin}}},
		{"pin: identity outside sponsor zones", func(c *Config) { c.SponsorZones = []string{"test"} }, map[string]Route{"/s": {Sandbox: &pin}}},
		{"pin: malformed key thumbprint", func(c *Config) {}, map[string]Route{"/s": {Sandbox: &dnsidev.SandboxPin{Identity: sbxFQDN, GovernanceDomain: sbxGI, EntityKey: "short", OperationalKey: pin.OperationalKey}}}},
		{"pin: entity key equals operational key", func(c *Config) {}, map[string]Route{"/s": {Sandbox: &dnsidev.SandboxPin{Identity: sbxFQDN, GovernanceDomain: sbxGI, EntityKey: sbxEK, OperationalKey: sbxEK}}}},
		{"pin: identity missing", func(c *Config) {}, map[string]Route{"/s": {Sandbox: &dnsidev.SandboxPin{GovernanceDomain: sbxGI, EntityKey: sbxEK, OperationalKey: pin.OperationalKey}}}},
		{"unknown environment value", func(c *Config) { c.Environment = "production-ish" }, map[string]Route{"/s": {Sandbox: &pin}}},
	}
	for _, c := range cases {
		cfg := sbxConfig()
		c.cfg(&cfg)
		if _, err := New(cfg, ev, c.routes); err == nil {
			t.Errorf("%s: accepted", c.name)
			continue
		}
		t.Logf("ROW sandbox-config %-56s [PASS] refused at startup", c.name)
	}
	if _, err := New(sbxConfig(), ev, map[string]Route{"/s": {Sandbox: &pin}, "/p": {}}); err != nil {
		t.Fatalf("control configuration refused: %v", err)
	}
	// Per-request guard: a stage whose config is altered after New (e.g. a
	// Local registry URL) refuses the sandbox route without a DNSid call.
	st, _ := New(sbxConfig(), ev, map[string]Route{"/s": {Sandbox: &pin}})
	st.cfg.RegistryURL = dnsidstage.IsolatedRegistry
	w := newWorld(t)
	p := w.payload()
	p["dnsid"] = sbxFQDN
	compact := signRaw(w.dPriv, js(header()), js(p))
	vn := &native.VerifiedNative{ClientID: tClient, Claims: map[string]any{"iss": tClient, DigestClaim: binding.Digest(compact)}, H: w.now.Unix(),
		DelegationSigner: native.SignerEvidence{Alg: "ES256", Thumbprint: w.tpA}}
	o := st.Evaluate(context.Background(), Input{Native: vn, Decl: native.ParseDeclarations([]string{`"profiles.example/dnsid-binding";v="1"`}), BindingLines: []string{compact}, Route: Route{Sandbox: &pin}, Now: w.now})
	if o.Status != 403 || o.Trace.Reason != "sandbox_profile_guard" || ev.calls.Load() != 0 {
		t.Fatalf("per-request guard: %d %s calls=%d", o.Status, o.Trace.Reason, ev.calls.Load())
	}
	t.Logf("ROW sandbox-config %-56s [PASS] 403 sandbox_profile_guard, 0 DNSid calls", "per-request guard (Local registry appears)")
}
