package acceptance

import (
	"strings"
	"testing"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/lestrrat-go/jwx/v3/jwk"

	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/dnsidev"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/fetch"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/native"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/p2b/dnsidstage"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/receiver"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/testpa"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/trace"
)

// sessWithRoot is newSess with an explicit root key (X19 needs B's key under
// A's kid, which is not a named fixture key).
func sessWithRoot(e Env, f *Fixtures, agentName string, root *testpa.Key, method, path string) *sess {
	a := f.Agents[agentName]
	s := testpa.NewES256("")
	now := e.Now()
	dlg := a.Delegation(root, s, now-60, now+3600)
	c := a.SessionClaims(e.Audience(), testpa.RandID(), "usr_"+testpa.RandID()[:10], method, e.Origin()+path, now)
	h := map[string]any{"typ": "poppy-session+jwt", "alg": "ES256", "kid": s.Thumbprint(), "poppy_dlg": dlg}
	return &sess{agent: a, root: root, s: s, dlg: dlg, claims: c, header: h}
}

func lastTrace(t *testing.T, w *extWorld) trace.Record {
	t.Helper()
	r, ok := w.e.sink.Last()
	if !ok {
		t.Fatal("no trace")
	}
	return r
}

// X19: a native delegation signed by B whose header names A's kid.
func TestX19MisleadingKidInproc(t *testing.T) {
	w := newExtWorld(t)
	kl := KidLie(w.f.Keys)
	tpA, tpB := w.f.Keys["A"].Thumbprint(), w.f.Keys["B"].Thumbprint()
	if kl.Kid != "a-es256" || kl.Thumbprint() != tpB {
		t.Fatalf("fixture: kidlie key kid %q thumbprint %s (B %s)", kl.Kid, kl.Thumbprint(), tpB)
	}
	kidlie := w.f.Agents["kidlie"].ClientID
	bA := w.bindingFor("A", func(p map[string]any) { p["poppy_client_id"] = kidlie })

	// 1. Native verification succeeds with B (ordinary route) despite kid "a-es256".
	x := sessWithRoot(w.e, w.f, "kidlie", kl, "GET", "/api/ordinary")
	r := w.e.Do("GET", "/api/ordinary", "", hdr(x.jwt()))
	rec := lastTrace(t, w)
	if r.Status != 200 || rec.DelegationSigner == nil || rec.DelegationSigner.Thumbprint != tpB || rec.DelegationSigner.KidHint != "a-es256" {
		t.Fatalf("native with misleading kid: %d %+v", r.Status, rec.DelegationSigner)
	}
	t.Logf("ROW ext-inproc X19-native [PASS] 200 native_pass; verified signer %s (= B), kid_hint a-es256 (names A)", tpB)

	// 2. Restricted: same construction + binding endorsing A → actual signer mismatch.
	c0 := w.ev.calls.Load()
	x = sessWithRoot(w.e, w.f, "kidlie", kl, "GET", rstLocal)
	r, _ = w.send(extReq{path: rstLocal, binding: bA}, x)
	rec = lastTrace(t, w)
	if r.Status != 403 || r.Decide != "extension:signer_mismatch" || w.ev.calls.Load() != c0 || rec.StageNative.Status != "pass" ||
		rec.DelegationSigner.Thumbprint != tpB || rec.DelegationSigner.KidHint != "a-es256" {
		t.Fatalf("X19 restricted: %d %s calls=%d native=%s signer=%+v", r.Status, r.Decide, w.ev.calls.Load()-c0, rec.StageNative.Status, rec.DelegationSigner)
	}
	t.Logf("ROW ext-inproc X19 [PASS] 403 extension:signer_mismatch dnsid_calls=0; native pass with signer %s (B), kid_hint a-es256, binding asserts %s (A)", tpB, tpA)

	// 3. Control: the same client and binding with a delegation really signed by A passes.
	x = sessWithRoot(w.e, w.f, "kidlie", w.f.Keys["A"], "GET", rstLocal)
	r, _ = w.send(extReq{path: rstLocal, binding: bA}, x)
	rec = lastTrace(t, w)
	if r.Status != 200 || r.Decide != "extension_pass" || rec.DelegationSigner.Thumbprint != tpA {
		t.Fatalf("X19 control: %d %s %+v", r.Status, r.Decide, rec.DelegationSigner)
	}
	t.Logf("ROW ext-inproc X19-control [PASS] 200 extension_pass; signer %s (A), same kid a-es256", tpA)
}

// X39: sponsor mismatch combined with a DNSid outage. Evidence is
// SYNTHETIC (fake Phase N), labelled; not live DNSid lifecycle validation.
func TestX39SponsorMismatchOutageInproc(t *testing.T) {
	w := newExtWorld(t)
	bA := w.bindingFor("A", nil)
	ku, _ := jwk.Import(w.dPriv.Public())
	outage := func(fqdn string, pol dnsidstage.Policy) dnsidev.Evidence {
		return dnsidev.Evidence{PresentedFQDNHint: fqdn, DNSSECStateActual: "not_reached", DNSSECDecision: "not_reached",
			Findings: []dnsidev.Finding{dnsidev.ClassifyError(dnsidev.CheckDomain, dnsid.NewVerificationError(dnsid.VerificationCodeStatusUnavailable, true, "fetching agent status", nil))}}
	}
	// (a) Locally detectable mismatch: the binding's dnsid hint is outside the
	// configured sponsor zones. Decided in Phase L, before any DNSid call,
	// identically with DNSid down.
	w.ev.result = outage
	c0 := w.ev.calls.Load()
	r, _ := w.send(extReq{root: "A", path: rstLocal, binding: w.bindingFor("A", func(p map[string]any) { p["dnsid"] = "p3c-sys.example" })}, nil)
	if r.Status != 403 || r.Decide != "extension:dnsid_hint_not_acceptable" || w.ev.calls.Load() != c0 {
		t.Fatalf("X39a: %d %s calls=%d", r.Status, r.Decide, w.ev.calls.Load()-c0)
	}
	t.Logf("ROW ext-inproc X39a [PASS] outage + hint outside sponsor zones → 403 extension:dnsid_hint_not_acceptable dnsid_calls=0")

	// (b) Mismatch only knowable from verified DNSid evidence (gi): with the
	// evidence unavailable the claimed gi is not trusted → 503, not 403.
	w.ev.result = func(fqdn string, pol dnsidstage.Policy) dnsidev.Evidence {
		e := outage(fqdn, pol)
		e.GI = "someone-else.test" // would fail the sponsor policy, but is not verified
		return e
	}
	c0 = w.ev.calls.Load()
	r, _ = w.send(extReq{root: "A", path: rstLocal, binding: bA}, nil)
	if r.Status != 503 || r.Decide != "extension:dnsid_evidence_unavailable" || w.ev.calls.Load()-c0 != 1 || strings.Contains(string(w.e.LastTrace()), `"sponsor_gi"`) {
		t.Fatalf("X39b: %d %s calls=%d trace=%s", r.Status, r.Decide, w.ev.calls.Load()-c0, w.e.LastTrace())
	}
	t.Logf("ROW ext-inproc X39b [PASS] outage + sponsor mismatch needing verified gi → 503 extension:dnsid_evidence_unavailable (gi not trusted, sponsor policy not evaluated)")

	// (c) Control: evidence available, gi verified and not accepted → 403.
	w.ev.result = func(fqdn string, pol dnsidstage.Policy) dnsidev.Evidence {
		e := dnsidev.Evidence{PresentedFQDNHint: fqdn, GI: "someone-else.test", KU: ku}
		dnsidev.ApplyDNSSEC(&e, dnsid.DNSSECStateUnknown, pol)
		return e
	}
	r, _ = w.send(extReq{root: "A", path: rstLocal, binding: bA}, nil)
	if r.Status != 403 || r.Decide != "extension:sponsor_not_accepted" {
		t.Fatalf("X39c: %d %s", r.Status, r.Decide)
	}
	t.Logf("ROW ext-inproc X39c [PASS] evidence available, verified gi not accepted → 403 extension:sponsor_not_accepted")

	// (d) Definitive negative evidence plus outage elsewhere → 403 (definitive wins).
	w.ev.result = func(fqdn string, pol dnsidstage.Policy) dnsidev.Evidence {
		e := dnsidev.Evidence{PresentedFQDNHint: fqdn, GI: "someone-else.test", KU: ku}
		dnsidev.ApplyDNSSEC(&e, dnsid.DNSSECStateUnknown, pol)
		e.Findings = append(e.Findings, dnsidev.ClassifyError(dnsidev.CheckBilateral, dnsid.NewVerificationError(dnsid.VerificationCodeLogError, true, "502", nil)))
		dnsidev.ApplyStatus(&e, true, "REVOKED", time.Now(), time.Now(), time.Minute)
		return e
	}
	r, _ = w.send(extReq{root: "A", path: rstLocal, binding: bA}, nil)
	if r.Status != 403 || r.Decide != "extension:dnsid_rejected" {
		t.Fatalf("X39d: %d %s", r.Status, r.Decide)
	}
	t.Logf("ROW ext-inproc X39d [PASS] revoked status + transient log error → 403 extension:dnsid_rejected")
}

// X29: reduced-assurance configuration negatives. None may
// produce a receiver that can return restricted success under UNKNOWN.
func TestX29ReducedAssuranceConfigNegatives(t *testing.T) {
	base := func() receiver.FileConfig {
		return receiver.FileConfig{
			OrganizationName: "Phase 3 Test Shop", Domain: "shop.p3.test", Origin: "https://shop.p3.test",
			ExtensionEnabled: true, CAFile: "unused", ReplayCapacity: 1000, ClientCapacity: 100, DelegationCap: 100,
			Session:      native.SessionConfig{MaxLive: 100, MaxEnded: 100, IdleSeconds: 3600, LifetimeSeconds: 86400, TombstoneSeconds: 86400},
			SponsorZones: []string{"test"}, AcceptedSponsors: []string{"p3c-sys.test"}, MaxStatusAge: time.Minute,
			LocalReducedRoutes: []string{rstLocal}, RegistryURL: dnsidstage.IsolatedRegistry,
		}
	}
	ev := &fakeEvidence{}
	if _, err := receiver.AssembleWith(base(), nil, fetch.Config{RootCAs: getWorld(t).ca.Pool()}, trace.NewSink(&syncBuf{}), ev); err != nil {
		t.Fatalf("control configuration refused: %v", err)
	}
	cases := map[string]func(c *receiver.FileConfig){
		"registry not the isolated Local URL":    func(c *receiver.FileConfig) { c.RegistryURL = "https://registry.dnsid.example" },
		"registry URL empty":                      func(c *receiver.FileConfig) { c.RegistryURL = "" },
		"registry URL other loopback port":        func(c *receiver.FileConfig) { c.RegistryURL = "http://127.0.0.1:7755" },
		"sponsor zone outside .test":              func(c *receiver.FileConfig) { c.SponsorZones = []string{"example"} },
		"reduced assurance on the ordinary route": func(c *receiver.FileConfig) { c.LocalReducedRoutes = []string{"/api/ordinary"} },
		"reduced assurance on an unknown route":   func(c *receiver.FileConfig) { c.LocalReducedRoutes = []string{"/api/nope"} },
		"reduced assurance with extension disabled": func(c *receiver.FileConfig) { c.ExtensionEnabled = false },
	}
	for name, mod := range cases {
		c := base()
		mod(&c)
		_, err := receiver.AssembleWith(c, nil, fetch.Config{RootCAs: getWorld(t).ca.Pool()}, trace.NewSink(&syncBuf{}), ev)
		if err == nil || !(strings.Contains(err.Error(), "local_reduced_assurance")) {
			t.Errorf("X29 %s: not refused for reduced assurance: %v", name, err)
			continue
		}
		t.Logf("ROW config X29 %-42s [PASS] refused at startup: %v", name, err)
	}
	// Production policy never accepts DNSSEC UNKNOWN (per-request; the route is
	// not configured for reduced assurance).
	e := dnsidev.Evidence{GI: "p3c-sys.test", KU: nil}
	dnsidev.ApplyDNSSEC(&e, dnsid.DNSSECStateUnknown, dnsidstage.Policy{MaxStatusAge: time.Minute})
	if d := dnsidev.Decide(e); d.Status != 503 || d.Code != "dnsid_indeterminate" {
		t.Fatalf("production UNKNOWN: %+v", d)
	}
	// The per-request guard is re-checked: a Policy with reduced assurance
	// for a non-isolated registry is refused even if a route were mis-built.
	if err := (dnsidstage.Policy{LocalReducedAssurance: true}).Guard("https://registry.dnsid.example", "p3c-sys.test"); err == nil {
		t.Fatal("guard accepted a non-isolated registry")
	}
	t.Logf("ROW config X29 production UNKNOWN → 503 dnsid_indeterminate; per-request guard refuses non-isolated registry [PASS]")
}
