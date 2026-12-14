package acceptance

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/lestrrat-go/jwx/v3/jwk"

	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/dnsidev"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/ext"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/native"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/p2b/binding"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/p2b/dnsidstage"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/testpa"
)

// In-process HTTPS rehearsal of the extension scenarios with fake DNSid evidence
// (a generated Ed25519 D stands in for the Local identity). The live run
// (DNSid Local harness, not included in this repository) repeated them against real DNSid Local; this test pins the
// receiver wiring: ordering, 0 DNSid calls on native or Phase L failure,
// trace fields, and the atomic commit on the restricted route.

const rstLocal = "/api/restricted-local"

type extWorld struct {
	e     *inproc
	f     *Fixtures
	ev    *fakeEvidence
	dPriv ed25519.PrivateKey
}

func newExtWorld(t *testing.T) *extWorld {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	ku, _ := jwk.Import(pub)
	ev := &fakeEvidence{}
	ev.result = func(fqdn string, pol dnsidstage.Policy) dnsidev.Evidence {
		// SYNTHETIC verified evidence; Local DNSSEC is UNKNOWN, decided by the
		// real route policy (production withholds, reduced assurance continues).
		e := dnsidev.Evidence{PresentedFQDNHint: fqdn, GI: fqdn, KU: ku, ReducedAssuranceEnabled: pol.LocalReducedAssurance}
		dnsidev.ApplyDNSSEC(&e, dnsid.DNSSECStateUnknown, pol)
		return e
	}
	e := newEnv(t, opts{ext: true, ev: ev, localRA: []string{rstLocal}})
	return &extWorld{e: e, f: getWorld(t).f, ev: ev, dPriv: priv}
}

// bindingFor builds a binding signed by D endorsing signer key `endorse`.
func (w *extWorld) bindingFor(endorse string, mod func(p map[string]any)) string {
	now := w.e.Now()
	p := map[string]any{"dnsid": "p3c-sys.test", "poppy_client_id": w.f.Agents["main"].ClientID,
		"poppy_delegation_signer_thumbprint": w.f.Keys[endorse].Thumbprint(), "aud": w.e.Audience(), "iat": now, "exp": now + 300}
	if mod != nil {
		mod(p)
	}
	hb, _ := json.Marshal(map[string]any{"alg": "EdDSA", "typ": binding.Typ, "kid": "d"})
	pb, _ := json.Marshal(p)
	in := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(pb)
	return in + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(w.dPriv, []byte(in)))
}

type extReq struct {
	root, path, binding, digest string // digest "": digest of binding; "-": none
	decl                        string // "": the extension; "-": none
	noBinding                   bool
	corrupt                     bool
}

func (w *extWorld) send(r extReq, x *sess) (Resp, string) {
	if x == nil {
		x = newSess(w.e, w.f, "main", r.root, "GET", r.path)
	}
	switch r.digest {
	case "":
		x.claims[ext.DigestClaim] = digestOf(r.binding)
	case "-":
		delete(x.claims, ext.DigestClaim)
	default:
		x.claims[ext.DigestClaim] = r.digest
	}
	j := x.jwt()
	if r.corrupt {
		j = flipLast(j)
	}
	h := hdr(j)
	switch r.decl {
	case "":
		h.Set("Poppy-Extensions", `"profiles.example/dnsid-binding";v="1"`)
	case "-":
	default:
		h.Set("Poppy-Extensions", r.decl)
	}
	if !r.noBinding {
		h.Set("DNSid-Binding", r.binding)
	}
	return w.e.Do("GET", r.path, "", h), j
}

func TestExtScenariosInproc(t *testing.T) {
	w := newExtWorld(t)
	bA := w.bindingFor("A", nil)
	type sc struct {
		id     string
		r      extReq
		status int
		code   string
		decide string
		calls  int64
	}
	before := func() int64 { return w.ev.calls.Load() }
	run := func(s sc) {
		t.Helper()
		c0 := before()
		resp, _ := w.send(s.r, nil)
		ok, d := expect(resp, s.status, s.code)
		dc := before() - c0
		if !ok || resp.Decide != s.decide || dc != s.calls {
			t.Errorf("ROW ext-inproc %s [FAIL] %s decide=%s dnsid_calls=%d (want %s, %d)", s.id, d, resp.Decide, dc, s.decide, s.calls)
			return
		}
		t.Logf("ROW ext-inproc %s [PASS] %s dnsid_calls=%d", s.id, d, dc)
	}
	for _, s := range []sc{
		{"S1 A+binding(A) local-RA route", extReq{root: "A", path: rstLocal, binding: bA}, 200, "", "extension_pass", 1},
		{"S2 B+binding(A)", extReq{root: "B", path: rstLocal, binding: bA}, 403, "sponsor_required", "extension:signer_mismatch", 0},
		{"S3 B ordinary route", extReq{root: "B", path: "/api/ordinary", binding: bA, decl: "-"}, 200, "", "native_pass", 0},
		{"S4 valid binding, invalid native Session", extReq{root: "A", path: rstLocal, binding: bA, corrupt: true}, 400, "invalid_session", "native:session_signature", 0},
		{"S5a missing declaration", extReq{root: "A", path: rstLocal, binding: bA, decl: "-"}, 403, "extension_required", "extension:extension_not_declared", 0},
		{"S5b missing binding", extReq{root: "A", path: rstLocal, binding: bA, noBinding: true}, 403, "sponsor_required", "extension:binding_missing", 0},
		{"S5c missing digest", extReq{root: "A", path: rstLocal, binding: bA, digest: "-"}, 403, "sponsor_required", "extension:digest_missing", 0},
		{"S6a binding substitution", extReq{root: "A", path: rstLocal, binding: w.bindingFor("A", func(p map[string]any) { p["iat"] = p["iat"].(int64) - 1 }), digest: digestOf(bA)}, 403, "sponsor_required", "extension:digest_mismatch", 0},
		{"S6b digest malformed", extReq{root: "A", path: rstLocal, binding: bA, digest: digestOf(bA) + "="}, 400, "invalid_extension_request", "extension:digest_malformed", 0},
		{"S8 production policy (DNSSEC UNKNOWN)", extReq{root: "A", path: "/api/restricted", binding: bA}, 503, "temporarily_unavailable", "extension:dnsid_indeterminate", 1},
		{"PS384 signer on restricted", extReq{root: "P", path: rstLocal, binding: w.bindingFor("P", nil)}, 403, "sponsor_required", "extension:signer_alg_not_supported_by_extension_v1", 0},
		{"PS384 signer on ordinary", extReq{root: "P", path: "/api/ordinary", binding: bA, decl: "-"}, 200, "", "native_pass", 0},
	} {
		run(s)
	}
	// 503 carries Retry-After and the extension member; bodies carry no evidence.
	resp, _ := w.send(extReq{root: "A", path: "/api/restricted", binding: bA}, nil)
	if resp.Body["extension"] != ext.Name || len(resp.Body) != 2 {
		t.Errorf("503 body %v", resp.Body)
	}

	// S10a replay: the identical Session JWT twice → native replay, 0 DNSid calls.
	x := newSess(w.e, w.f, "main", "A", "GET", rstLocal)
	r1, j := w.send(extReq{root: "A", path: rstLocal, binding: bA}, x)
	c0 := before()
	h := hdr(j)
	h.Set("Poppy-Extensions", `"profiles.example/dnsid-binding";v="1"`)
	h.Set("DNSid-Binding", bA)
	r2 := w.e.Do("GET", rstLocal, "", h)
	if r1.Status != 200 || r2.Status != 400 || r2.Body["error"] != "invalid_session" || before() != c0 {
		t.Errorf("ROW ext-inproc S10a replay [FAIL] first %d second %d %v calls %d", r1.Status, r2.Status, r2.Body["error"], before()-c0)
	} else {
		t.Logf("ROW ext-inproc S10a replay [PASS] first 200, replay → 400 invalid_session (%s), dnsid_calls=0", r2.Decide)
	}

	// S10b concurrent conflicting declarations on one fresh Session: exactly
	// one declaration can ever be committed; the other never succeeds.
	x = newSess(w.e, w.f, "main", "A", "GET", rstLocal)
	declX := `"profiles.example/dnsid-binding";v="1"`
	declY := `"profiles.example/dnsid-binding";v="1", "profiles.example/other";v="1"`
	var mu sync.Mutex
	ok := map[string]int{}
	codes := map[string]int{}
	var wg sync.WaitGroup
	jwts := make([]string, 16)
	for i := range jwts {
		x.claims["jti"] = testpa.RandID()
		x.claims[ext.DigestClaim] = digestOf(bA)
		jwts[i] = x.jwt()
	}
	for i, jw := range jwts {
		d := declX
		if i%2 == 1 {
			d = declY
		}
		wg.Add(1)
		go func(jw, d string) {
			defer wg.Done()
			h := http.Header{}
			h.Set("Poppy-Session", jw)
			h.Set("Poppy-Version", "1.0")
			h.Set("Poppy-Extensions", d)
			h.Set("DNSid-Binding", bA)
			r := w.e.Do("GET", rstLocal, "", h)
			mu.Lock()
			defer mu.Unlock()
			if r.Status == 200 {
				ok[d]++
			}
			codes[fmt.Sprint(r.Status, " ", r.Body["error"])]++
		}(jw, d)
	}
	wg.Wait()
	// Deciding checks from the complete trace log (the per-response label is
	// unreliable under concurrency: the in-process sink keeps only the last).
	lines := strings.Split(strings.TrimSpace(w.e.buf.String()), "\n")
	decides := map[string]int{}
	for _, l := range lines[len(lines)-len(jwts):] {
		var m map[string]any
		json.Unmarshal([]byte(l), &m)
		decides[fmt.Sprint(m["http_status"], " ", m["deciding_check"])]++
	}
	codes["traces: "+fmt.Sprint(decides)] = 0
	if len(ok) != 1 {
		t.Errorf("ROW ext-inproc S10b concurrent declarations [FAIL] committed declarations: %v codes %v", ok, codes)
	} else {
		t.Logf("ROW ext-inproc S10b concurrent declarations [PASS] one declaration committed (%d×200), others refused: %v", sumMap(ok), codes)
	}
	checkTraceHygiene(t, w.e)
}

func sumMap(m map[string]int) int {
	n := 0
	for _, v := range m {
		n += v
	}
	return n
}

// S7: extension disabled → fail closed with extension_required, 0 DNSid calls,
// and Local reduced-assurance routes cannot be configured.
func TestExtDisabledInproc(t *testing.T) {
	e := newEnv(t, opts{})
	f := getWorld(t).f
	x := newSess(e, f, "main", "A", "GET", rstLocal)
	x.claims[ext.DigestClaim] = digestOf("aaaa.bbbb.cccc")
	h := hdr(x.jwt())
	h.Set("Poppy-Extensions", `"profiles.example/dnsid-binding";v="1"`)
	h.Set("DNSid-Binding", "aaaa.bbbb.cccc")
	r := e.Do("GET", rstLocal, "", h)
	ok, d := expect(r, 403, "extension_required")
	if c, _ := traceField(e, "dnsid_calls"); !ok || r.Decide != "extension:extension_disabled" || c != float64(0) {
		t.Errorf("ROW ext-inproc S7 [FAIL] %s", d)
	} else {
		t.Logf("ROW ext-inproc S7 extension disabled [PASS] %s dnsid_calls=0", d)
	}
}

// ---- One declaration for every request of an extension Session ----

// nextReq prepares x for another request on path: new jti, current iat and htu.
func nextReq(w *extWorld, x *sess, path string) {
	x.claims["jti"] = testpa.RandID()
	x.claims["iat"] = w.e.Now()
	x.claims["htu"] = w.e.Origin() + path
}

// ordinaryReq sends an ordinary-route request on x (no binding, no digest),
// with or without the declaration.
func ordinaryReq(w *extWorld, x *sess, declare bool) Resp {
	nextReq(w, x, ord)
	delete(x.claims, ext.DigestClaim)
	h := hdr(x.jwt())
	if declare {
		h.Set("Poppy-Extensions", `"profiles.example/dnsid-binding";v="1"`)
	}
	return w.e.Do("GET", ord, "", h)
}

func restrictedReq(w *extWorld, x *sess, r extReq) Resp {
	nextReq(w, x, rstLocal)
	r.root, r.path = "A", rstLocal
	resp, _ := w.send(r, x)
	return resp
}

func TestDeclarationConsistencyInproc(t *testing.T) {
	w := newExtWorld(t)
	b := w.bindingFor("A", nil)
	check := func(id string, r Resp, status int, decide string) {
		t.Helper()
		if r.Status != status || r.Decide != decide {
			t.Errorf("ROW %s [FAIL] got %d %s; want %d %s", id, r.Status, r.Decide, status, decide)
			return
		}
		t.Logf("ROW %s [PASS] %d %s", id, r.Status, r.Decide)
	}
	// declaration-5: extension Session (declaration on every request): ordinary → restricted → ordinary.
	x := newSess(w.e, w.f, "main", "A", "GET", ord)
	check("declaration-5a ordinary + declaration, no binding", ordinaryReq(w, x, true), 200, "native_pass")
	check("declaration-5b restricted + declaration + binding (same Session)", restrictedReq(w, x, extReq{binding: b}), 200, "extension_pass")
	check("declaration-5c ordinary + declaration (same Session)", ordinaryReq(w, x, true), 200, "native_pass")
	// declaration-6: restricted still requires a binding in a declared Session.
	check("declaration-6 restricted + declaration, no binding", restrictedReq(w, x, extReq{binding: b, noBinding: true, digest: "-"}), 403, "extension:binding_missing")
	// declaration-7: a changed declaration set within the Session is refused.
	check("declaration-7 declaration set changed within the Session", restrictedReq(w, x, extReq{binding: b, decl: `"profiles.example/dnsid-binding";v="1", "profiles.example/other";v="1"`}), 400, "extension:declaration_changed_within_session")
	// declaration-8: native-only Session (never declares): ordinary works repeatedly.
	n := newSess(w.e, w.f, "main", "A", "GET", ord)
	check("declaration-8a native-only ordinary", ordinaryReq(w, n, false), 200, "native_pass")
	check("declaration-8b native-only ordinary again", ordinaryReq(w, n, false), 200, "native_pass")
	if got := lastConsistency(w); got != "equal" {
		t.Errorf("declaration-8 native-only consistency %q, want equal", got)
	}
	// A native-only Session cannot change into an extension Session (spec L410-411).
	check("declaration-8c native-only Session then restricted", restrictedReq(w, n, extReq{binding: b}), 400, "extension:declaration_changed_within_session")
}

func lastConsistency(w *extWorld) string {
	var r struct {
		Declaration struct {
			Consistency string `json:"consistency"`
		} `json:"declaration"`
	}
	json.Unmarshal(w.e.LastTrace(), &r)
	return r.Declaration.Consistency
}

// ---- Validity judged at commit, not at receipt ----

func TestCommitTimeValidityInproc(t *testing.T) {
	type c struct {
		id      string
		advance int64 // seconds that pass during (synthetic) DNSid verification
		status  int
		code    string
		decide  string
	}
	for _, x := range []c{
		{"commit-6 no delay (control)", 0, 200, "", "extension_pass"},
		{"commit-1 binding expires during verification (+400 s)", 400, 403, "sponsor_required", "extension:expired_at_commit"},
		{"commit-2 delegation expires during verification (+4000 s)", 4000, 400, "invalid_session", "commit:delegation_exp"},
		{"commit-3 Session lifetime passes during verification (+90000 s)", 90000, 400, "invalid_session", "commit:delegation_exp"},
	} {
		w := newExtWorld(t)
		b := w.bindingFor("A", nil) // exp = now + 300; delegation exp = now + 3600; Session lifetime 86400
		inner := w.ev.result
		adv := x.advance
		w.ev.result = func(fqdn string, pol dnsidstage.Policy) dnsidev.Evidence {
			w.e.wall.Add(adv)
			return inner(fqdn, pol)
		}
		s := newSess(w.e, w.f, "main", "A", "GET", rstLocal)
		r := restrictedReq(w, s, extReq{binding: b})
		if r.Status != x.status || r.Decide != x.decide || (x.code != "" && r.Body["error"] != x.code) {
			t.Errorf("ROW %s [FAIL] got %d %v %s", x.id, r.Status, r.Body["error"], r.Decide)
			continue
		}
		// A refusal at commit never commits the declaration.
		if x.status != 200 {
			if d := w.e.parts.Sessions.CheckDeclaration(s.agent.ClientID, s.claims["sid"].(string), s.claims["sub"].(string), "[]"); d != native.DeclSet {
				t.Errorf("ROW %s [FAIL] declaration state %s after a refused commit (want unset)", x.id, d)
				continue
			}
		}
		t.Logf("ROW %s [PASS] %d %v %s", x.id, r.Status, r.Body["error"], r.Decide)
	}
	// commit-3 (Session lifetime alone): a delegation that outlives the Session
	// lifetime, so the Session check at commit is the deciding one.
	// Session lifetime 100 s; 150 s pass; binding (300 s) and delegation (3600 s) stay valid.
	w := newExtWorld(t)
	e := newEnv(t, opts{ext: true, ev: w.ev, localRA: []string{rstLocal}, lifetime: 100})
	w.e = e
	inner := w.ev.result
	s := newSess(e, w.f, "main", "A", "GET", rstLocal)
	b := w.bindingFor("A", nil)
	w.ev.result = func(fqdn string, pol dnsidstage.Policy) dnsidev.Evidence { e.wall.Add(150); return inner(fqdn, pol) }
	r := restrictedReq(w, s, extReq{binding: b})
	if r.Status != 400 || r.Body["error"] != "session_ended" {
		t.Errorf("ROW commit-3b Session lifetime (100 s) passes during verification [FAIL] got %d %v %s", r.Status, r.Body["error"], r.Decide)
	} else {
		t.Logf("ROW commit-3b Session lifetime (100 s) passes during verification [PASS] %d %v %s", r.Status, r.Body["error"], r.Decide)
	}

	// commit-8: the jti stays consumed after a commit-time refusal.
	// The binding expires 5 s after issue and 10 s pass, so the replayed JWT
	// is still inside the Session JWT window and reaches the replay check.
	w2 := newExtWorld(t)
	b2 := w2.bindingFor("A", func(p map[string]any) { p["exp"] = p["iat"].(int64) + 5 })
	inner2 := w2.ev.result
	w2.ev.result = func(fqdn string, pol dnsidstage.Policy) dnsidev.Evidence { w2.e.wall.Add(10); return inner2(fqdn, pol) }
	x := newSess(w2.e, w2.f, "main", "A", "GET", rstLocal)
	x.claims[ext.DigestClaim] = digestOf(b2)
	j := x.jwt()
	h := hdr(j)
	h.Set("Poppy-Extensions", `"profiles.example/dnsid-binding";v="1"`)
	h.Set("DNSid-Binding", b2)
	r1 := w2.e.Do("GET", rstLocal, "", h)
	w2.ev.result = inner2
	r2 := w2.e.Do("GET", rstLocal, "", h)
	if r1.Decide != "extension:expired_at_commit" || r2.Status != 400 || r2.Decide != "native:replay" {
		t.Errorf("ROW commit-8 [FAIL] first %d %s; replay %d %s", r1.Status, r1.Decide, r2.Status, r2.Decide)
	} else {
		t.Logf("ROW commit-8 jti consumed after commit-time refusal [PASS] first %s; same JWT again → %d %s", r1.Decide, r2.Status, r2.Decide)
	}
	_ = fmt.Sprint()
	_ = strings.TrimSpace
	_ = http.Header{}
}
