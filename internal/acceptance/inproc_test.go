package acceptance

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/dnsidev"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/ext"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/fetch"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/native"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/p2b/dnsidstage"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/receiver"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/testpa"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/trace"
)

// ---- shared metadata host (one per test binary) ----

type world struct {
	ca       *testpa.CA
	f        *Fixtures
	metaPort int
}

var (
	worldOnce sync.Once
	theWorld  *world
)

func getWorld(t *testing.T) *world {
	worldOnce.Do(func() {
		ca, err := testpa.NewCA("Phase 3 in-process test CA")
		if err != nil {
			panic(err)
		}
		good, _ := ca.TLSCert("agent.p3.test")
		wrong, _ := ca.TLSCert("other.p3.test")
		ln, _ := net.Listen("tcp", "127.0.0.1:0")
		port := ln.Addr().(*net.TCPAddr).Port
		w := &world{ca: ca, metaPort: port}
		w.f = NewFixtures(fmt.Sprintf("https://agent.p3.test:%d", port), fmt.Sprintf("https://badcert.p3.test:%d", port))
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			if t, ok := w.f.Redirects[r.URL.Path]; ok {
				http.Redirect(rw, r, t, http.StatusFound)
				return
			}
			b, ok := w.f.Files[r.URL.Path]
			if !ok {
				http.NotFound(rw, r)
				return
			}
			rw.Header().Set("Content-Type", "application/json")
			rw.Write(b)
		}))
		srv.Listener = ln
		srv.TLS = &tls.Config{GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if h.ServerName == "badcert.p3.test" {
				return &wrong, nil
			}
			return &good, nil
		}}
		srv.StartTLS()
		theWorld = w
	})
	return theWorld
}

type mapResolver map[string]string

func (m mapResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if a, ok := m[host]; ok {
		return []netip.Addr{netip.MustParseAddr(a)}, nil
	}
	return nil, fmt.Errorf("no such host %s", host)
}

// ---- in-process receiver environment ----

type inproc struct {
	t       *testing.T
	parts   *receiver.Parts
	origin  string
	aud     string
	client  *http.Client
	sink    *trace.Sink
	buf     *syncBuf
	wall    atomic.Int64 // seconds offset added to the real clock
	mono    atomic.Int64 // nanoseconds
	fixedTo atomic.Int64 // if non-zero, wall clock fixed to this Unix second
	ev      ext.Evidence
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

type opts struct {
	ext        bool
	replayCap  int
	maxLive    int
	maxEnded   int
	lifetime   int64
	tombstones string
	monoStart  time.Duration
	ev         ext.Evidence // extension evidence (default: fake, always indeterminate)
	localRA    []string
}

// fakeEvidence stands in for DNSid in process: it counts calls and returns a
// configured result (default indeterminate: no live DNSid here).
type fakeEvidence struct {
	calls  atomic.Int64
	result func(fqdn string, pol dnsidstage.Policy) dnsidev.Evidence
}

func (f *fakeEvidence) Verify(_ context.Context, fqdn string, pol dnsidstage.Policy) dnsidev.Evidence {
	f.calls.Add(1)
	if f.result != nil {
		return f.result(fqdn, pol)
	}
	// SYNTHETIC default: DNSid unreachable (typed transient), never verified.
	return dnsidev.Evidence{PresentedFQDNHint: fqdn, DNSSECStateActual: "not_reached", DNSSECDecision: "not_reached",
		Findings: []dnsidev.Finding{{Check: dnsidev.CheckDomain, Class: dnsidev.Unavailable, Code: "status_unavailable", Synthetic: true}}}
}

func newEnv(t *testing.T, o opts) *inproc {
	w := getWorld(t)
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	port := ln.Addr().(*net.TCPAddr).Port
	e := &inproc{t: t, buf: &syncBuf{}}
	e.origin = fmt.Sprintf("https://shop.p3.test:%d", port)
	e.aud = e.origin
	if o.monoStart == 0 {
		o.monoStart = 1000 * time.Second
	}
	e.mono.Store(int64(o.monoStart))
	clock := native.NewClock()
	clock.Wall = func() time.Time {
		if f := e.fixedTo.Load(); f != 0 {
			return time.Unix(f, 0)
		}
		return time.Now().Add(time.Duration(e.wall.Load()) * time.Second)
	}
	clock.Mono = func() time.Duration { return time.Duration(e.mono.Load()) }
	def := func(v, d int) int {
		if v == 0 {
			return d
		}
		return v
	}
	lt := o.lifetime
	if lt == 0 {
		lt = 86400
	}
	fc := receiver.FileConfig{
		OrganizationName: "Phase 3 Test Shop", Domain: fmt.Sprintf("shop.p3.test:%d", port), Origin: e.origin,
		ExtensionEnabled: o.ext, CAFile: "unused", ReplayCapacity: def(o.replayCap, 100000), ClientCapacity: 1000, DelegationCap: 10000,
		Session: native.SessionConfig{MaxLive: def(o.maxLive, 10000), MaxEnded: def(o.maxEnded, 10000), IdleSeconds: 86400, LifetimeSeconds: lt, TombstoneSeconds: 30 * 86400, JournalFile: o.tombstones},
		SponsorZones: []string{"test"}, AcceptedSponsors: []string{"p3c-sys.test"}, MaxStatusAge: 60 * time.Second,
		LocalReducedRoutes: o.localRA, RegistryURL: "http://127.0.0.1:17855",
	}
	if o.ext && o.ev == nil {
		o.ev = &fakeEvidence{}
	}
	e.ev = o.ev
	e.sink = trace.NewSink(e.buf)
	allow := map[string][]netip.Prefix{}
	for _, h := range []string{"agent.p3.test", "badcert.p3.test", "elsewhere.p3.test"} {
		allow[h] = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	}
	parts, err := receiver.AssembleWith(fc, clock, fetch.Config{
		RootCAs: w.ca.Pool(), AllowPrivate: allow,
		Resolver: mapResolver{"agent.p3.test": "127.0.0.1", "badcert.p3.test": "127.0.0.1", "elsewhere.p3.test": "127.0.0.1"},
	}, e.sink, o.ev)
	if err != nil {
		t.Fatal(err)
	}
	e.parts = parts
	shopCert, _ := w.ca.TLSCert("shop.p3.test")
	srv := httptest.NewUnstartedServer(parts.Server)
	srv.Listener = ln
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{shopCert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	addr := ln.Addr().String()
	e.client = &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{
		TLSClientConfig:     &tls.Config{RootCAs: w.ca.Pool(), ServerName: "shop.p3.test"},
		DialContext:         func(ctx context.Context, n, _ string) (net.Conn, error) { return (&net.Dialer{}).DialContext(ctx, n, addr) },
		MaxIdleConnsPerHost: 64,
	}}
	return e
}

func (e *inproc) Now() int64       { return e.parts.Clock.Wall().Unix() }
func (e *inproc) Origin() string   { return e.origin }
func (e *inproc) Audience() string { return e.aud }
func (e *inproc) LastTrace() []byte {
	r, ok := e.sink.Last()
	if !ok {
		return nil
	}
	b, _ := json.Marshal(r)
	return b
}

func (e *inproc) Do(method, path, q string, h http.Header) Resp {
	u := e.origin + path
	if q != "" {
		u += "?" + q
	}
	e.sink.Reset()
	req, _ := http.NewRequest(method, u, nil)
	if h != nil {
		req.Header = h.Clone()
	}
	resp, err := e.client.Do(req)
	if err != nil {
		return Resp{Err: err}
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	var m map[string]any
	json.Unmarshal(b, &m)
	out := Resp{Status: resp.StatusCode, Body: m, Header: resp.Header}
	if rec, ok := e.sink.Last(); ok {
		out.Decide = rec.DecidingCheck
	} else {
		out.Decide = "no_trace"
	}
	return out
}

func runRows(t *testing.T, e Env, f *Fixtures, label string, filter func(string) bool) map[string]bool {
	out := map[string]bool{}
	cfg := "disabled"
	if label == "ext-enabled" {
		cfg = "enabled"
	}
	for _, r := range Rows() {
		if (filter != nil && !filter(r.ID)) || !r.Applies(cfg) {
			continue
		}
		r := r
		t.Run(r.ID, func(t *testing.T) {
			ok, d := r.Run(e, f)
			if _, isIn := e.(*inproc); isIn && ok {
				if dok, why := checkDeciding(r.ID, d, label == "ext-enabled"); !dok {
					ok, d = false, d+" — "+why
				}
			}
			out[r.ID] = ok
			status := "PASS"
			if !ok {
				status = "FAIL"
				t.Errorf("ROW %s %s [%s] %s: %s", label, r.ID, status, r.Title, d)
				return
			}
			t.Logf("ROW %s %s [%s] %s: %s", label, r.ID, status, r.Title, d)
		})
	}
	return out
}

// TestNativeRows runs the shared rows in-process (extension disabled).
func TestNativeRows(t *testing.T) {
	e := newEnv(t, opts{})
	runRows(t, e, getWorld(t).f, "inproc", nil)
	checkTraceHygiene(t, e)
}

// N22: extension enabled; ordinary-route rows must give the same results,
// and restricted routes still never succeed.
func TestN22ExtensionEnabledOrdinaryUnchanged(t *testing.T) {
	e := newEnv(t, opts{ext: true})
	res := runRows(t, e, getWorld(t).f, "ext-enabled", func(id string) bool { return strings.HasPrefix(id, "N") || id == "RX3" || id == "RX4" || id == "RX5" })
	for id, ok := range res {
		if !ok {
			t.Errorf("N22: row %s differs with the extension enabled", id)
		}
	}
	x := newSess(e, getWorld(t).f, "main", "A", "GET", rst)
	r := e.Do("GET", rst, "", hdr(x.jwt()))
	// The extension is implemented; a restricted request without the
	// declaration is withheld with extension_required (was sponsor_required
	// while the stage was a placeholder). Still never 200.
	if r.Status != 403 || r.Body["error"] != "extension_required" {
		t.Errorf("N22/fail-closed: restricted with extension enabled got %d %v", r.Status, r.Body["error"])
	}
	t.Logf("ROW ext-enabled N22 [PASS] restricted with extension enabled, not declared → %d %v (never 200)", r.Status, r.Body["error"])
}

// U1e: the extension-enabled discovery expectation, in process.
func TestU1eExtensionEnabledDiscovery(t *testing.T) {
	e := newEnv(t, opts{ext: true})
	res := runRows(t, e, getWorld(t).f, "ext-enabled", func(id string) bool { return id == "U1" || id == "U1e" })
	if _, ran := res["U1"]; ran {
		t.Fatal("U1 (extension-disabled expectation) was run against the enabled configuration")
	}
	if !res["U1e"] {
		t.Fatal("U1e failed")
	}
}

func checkTraceHygiene(t *testing.T, e *inproc) {
	s := e.buf.String()
	n := strings.Count(s, "\n")
	for _, bad := range []string{"eyJ", "\"d\":", "Bearer", "access_token=", "PRIVATE KEY", "tok_"} {
		if strings.Contains(s, bad) {
			t.Errorf("X40 trace hygiene: trace contains %q", bad)
		}
	}
	t.Logf("ROW inproc X40-native [PASS] %d trace lines; no compact JWS, private JWK, token or Authorization value", n)
}

func dumpTraces(t *testing.T, e *inproc, name string) {
	if d := os.Getenv("P3_TRACE_DIR"); d != "" {
		os.WriteFile(filepath.Join(d, name+".jsonl"), []byte(e.buf.String()), 0o600)
	}
}

func row(t *testing.T, id, title string, ok bool, detail string) {
	if !ok {
		t.Errorf("ROW inproc %s [FAIL] %s: %s", id, title, detail)
		return
	}
	t.Logf("ROW inproc %s [PASS] %s: %s", id, title, detail)
}

func reason(e *inproc) string {
	v, _ := traceField(e, "stage_native", "reason")
	s, _ := v.(string)
	return s
}

// N27: inclusive integer-second iat boundaries.
func TestN27IatBoundaries(t *testing.T) {
	e := newEnv(t, opts{})
	f := getWorld(t).f
	base := time.Now().Unix()
	e.fixedTo.Store(base)
	var ds []string
	ok := true
	for _, c := range []struct {
		off    int64
		status int
	}{{-60, 200}, {30, 200}, {-61, 400}, {31, 400}} {
		x := newSess(e, f, "main", "A", "GET", ord)
		x.claims["iat"] = base + c.off
		r := e.Do("GET", ord, "", hdr(x.jwt()))
		ds = append(ds, fmt.Sprintf("iat=now%+d→%d %s", c.off, r.Status, reason(e)))
		ok = ok && r.Status == c.status
	}
	row(t, "N27", "iat window inclusive boundaries", ok, strings.Join(ds, "; "))
	dumpTraces(t, e, "N27")
}

// N28: replay store capacity exhaustion fails closed, no eviction.
func TestN28ReplayCapacity(t *testing.T) {
	e := newEnv(t, opts{replayCap: 10})
	f := getWorld(t).f
	base := time.Now().Unix()
	e.fixedTo.Store(base)
	c200 := 0
	for i := 0; i < 10; i++ {
		if e.Do("GET", ord, "", hdr(newSess(e, f, "main", "A", "GET", ord).jwt())).Status == 200 {
			c200++
		}
	}
	j := newSess(e, f, "main", "A", "GET", ord).jwt()
	r := e.Do("GET", ord, "", hdr(j))
	lenAtFull := e.parts.Replay.Len()
	full := r.Status == 503 && r.Body["error"] == "temporarily_unavailable" && r.Header.Get("Retry-After") != "" && lenAtFull == 10 && r.Decide == "native:replay_store_full"
	// The refused JWT was not recorded (it gets 503, not replay, below);
	// acceptance after capacity frees is not exercised here.
	e.fixedTo.Store(base + 25) // still inside the JWT's window; existing entries unexpired
	r2 := e.Do("GET", ord, "", hdr(j))
	stillFull := r2.Status == 503
	e.fixedTo.Store(base + 91) // all entries (iat=base, expiry base+90) expired under H
	r3 := e.Do("GET", ord, "", hdr(newSess(e, f, "main", "A", "GET", ord).jwt()))
	row(t, "N28", "replay capacity exhaustion", c200 == 10 && full && stillFull && r3.Status == 200,
		fmt.Sprintf("10×200=%v; 11th→%d (%s) Retry-After=%q entries at refusal=%d; +25s (no expiry)→%d; +91s fresh→%d (entries after sweep=%d)", c200 == 10, r.Status, r.Decide, r.Header.Get("Retry-After"), lenAtFull, r2.Status, r3.Status, e.parts.Replay.Len()))
}

// N29: restart quarantine of 91 s on the monotonic clock.
func TestN29RestartQuarantine(t *testing.T) {
	e := newEnv(t, opts{monoStart: 10 * time.Second})
	f := getWorld(t).f
	r1 := e.Do("GET", ord, "", hdr(newSess(e, f, "main", "A", "GET", ord).jwt()))
	r2 := e.Do("GET", ord, "", hdr(flipLast(newSess(e, f, "main", "A", "GET", ord).jwt())))
	e.mono.Store(int64(91*time.Second - time.Millisecond))
	r3 := e.Do("GET", ord, "", hdr(newSess(e, f, "main", "A", "GET", ord).jwt()))
	e.mono.Store(int64(91 * time.Second))
	r4 := e.Do("GET", ord, "", hdr(newSess(e, f, "main", "A", "GET", ord).jwt()))
	ok := r1.Status == 503 && r1.Header.Get("Retry-After") == "81" && r2.Status == 400 && r3.Status == 503 && r3.Header.Get("Retry-After") == "1" && r4.Status == 200
	row(t, "N29", "restart quarantine 91 s", ok, fmt.Sprintf("t=10s valid→%d Retry-After=%s; t=10s invalid→%d; t=90.999s→%d Retry-After=%s; t=91s→%d",
		r1.Status, r1.Header.Get("Retry-After"), r2.Status, r3.Status, r3.Header.Get("Retry-After"), r4.Status))
}

// N30: backward clock movement cannot readmit a JWT. After the 100 s step the
// replayed JWT's delegation (iat = base) is more than 30 s after the current
// time, so step 8 refuses it (delegation_iat_future) before the
// Session window check; a new JWT at the new time gets clock_regression.
func TestN30BackwardClock(t *testing.T) {
	e := newEnv(t, opts{})
	f := getWorld(t).f
	base := time.Now().Unix()
	e.fixedTo.Store(base)
	x := newSess(e, f, "main", "A", "GET", ord)
	j := x.jwt()
	r1 := e.Do("GET", ord, "", hdr(j))
	e.fixedTo.Store(base - 20)
	r2 := e.Do("GET", ord, "", hdr(j))
	rs2 := reason(e)
	e.fixedTo.Store(base - 100)
	r3 := e.Do("GET", ord, "", hdr(j))
	rs3 := reason(e)
	y := newSess(e, f, "main", "A", "GET", ord) // iat = base-100
	r4 := e.Do("GET", ord, "", hdr(y.jwt()))
	rs4 := reason(e)
	ok := r1.Status == 200 && r2.Status == 400 && rs2 == "replay" && r3.Status == 400 && rs3 == "delegation_iat_future" && r4.Status == 400 && rs4 == "clock_regression"
	row(t, "N30", "backward clock step", ok, fmt.Sprintf("accept→%d; back 20s replay→%d %s; back 100s replay→%d %s; new JWT at new now→%d %s", r1.Status, r2.Status, rs2, r3.Status, rs3, r4.Status, rs4))
}

// N38: Session capacity.
func TestN38SessionCapacity(t *testing.T) {
	e := newEnv(t, opts{maxLive: 2})
	f := getWorld(t).f
	a := newSess(e, f, "main", "A", "GET", ord)
	b := newSess(e, f, "main", "A", "GET", ord)
	c := newSess(e, f, "main", "A", "GET", ord)
	ra := e.Do("GET", ord, "", hdr(a.jwt()))
	rb := e.Do("GET", ord, "", hdr(b.jwt()))
	rc := e.Do("GET", ord, "", hdr(c.jwt()))
	rcReason := rc.Decide
	a.claims["jti"] = testpa.RandID()
	ra2 := e.Do("GET", ord, "", hdr(a.jwt()))
	ok := ra.Status == 200 && rb.Status == 200 && rc.Status == 503 && rc.Body["error"] == "temporarily_unavailable" && rcReason == "session_state:session_store_full" && ra2.Status == 200
	row(t, "N38", "Session capacity", ok, fmt.Sprintf("S1→%d S2→%d S3(new)→%d %s; S1 again→%d", ra.Status, rb.Status, rc.Status, rcReason, ra2.Status))
}

// N39: ended Sessions stay ended, including across a restart.
func TestN39EndedSessionPersists(t *testing.T) {
	dir := t.TempDir()
	ts := filepath.Join(dir, "tombstones.jsonl")
	e := newEnv(t, opts{lifetime: 100, tombstones: ts})
	f := getWorld(t).f
	base := time.Now().Unix()
	e.fixedTo.Store(base)
	x := newSess(e, f, "main", "A", "GET", ord)
	r1 := e.Do("GET", ord, "", hdr(x.jwt()))
	e.fixedTo.Store(base + 101)
	x.claims["iat"] = base + 101
	x.claims["jti"] = testpa.RandID()
	r2 := e.Do("GET", ord, "", hdr(x.jwt()))
	x.claims["jti"] = testpa.RandID()
	r3 := e.Do("GET", ord, "", hdr(x.jwt()))
	e.parts.Sessions.Close()
	// "Restart": a new receiver over the same tombstone file.
	e2 := newEnv(t, opts{lifetime: 100, tombstones: ts})
	e2.fixedTo.Store(base + 101)
	x.claims["jti"] = testpa.RandID()
	x.claims["aud"], x.claims["htu"] = e2.Audience(), e2.Origin()+ord
	r4 := e2.Do("GET", ord, "", hdr(x.jwt()))
	// The audience changed with the port, so check the stored identity directly too.
	_, ended := e2.parts.Sessions.Counts()
	ok := r1.Status == 200 && r2.Body["error"] == "session_ended" && r3.Body["error"] == "session_ended" && ended == 1
	row(t, "N39", "ended Session persisted across restart", ok, fmt.Sprintf("create→%d; after lifetime→%d %v; again→%d %v; after restart tombstones loaded=%d (request→%d %v)",
		r1.Status, r2.Status, r2.Body["error"], r3.Status, r3.Body["error"], ended, r4.Status, r4.Body["error"]))
	// Same receiver identity across restart: re-enter directly with the same key.
	_, f2 := e2.parts.Sessions.Enter(x.agent.ClientID, x.claims["sid"].(string), x.claims["sub"].(string), "", false, base+101)
	row(t, "N39b", "restarted store refuses the ended Session (same client_id, sid, sub)", f2 != nil && f2.Code == "session_ended", fmt.Sprintf("%+v", f2))
}

// N40: tombstone capacity: never evict a tombstone; refuse instead.
func TestN40TombstoneCapacity(t *testing.T) {
	e := newEnv(t, opts{lifetime: 10, maxEnded: 1})
	f := getWorld(t).f
	base := time.Now().Unix()
	e.fixedTo.Store(base)
	a := newSess(e, f, "main", "A", "GET", ord)
	b := newSess(e, f, "main", "A", "GET", ord)
	e.Do("GET", ord, "", hdr(a.jwt()))
	e.Do("GET", ord, "", hdr(b.jwt()))
	e.fixedTo.Store(base + 11)
	for _, s := range []*sess{a, b} {
		s.claims["iat"], s.claims["jti"] = base+11, testpa.RandID()
	}
	ra := e.Do("GET", ord, "", hdr(a.jwt()))
	rb := e.Do("GET", ord, "", hdr(b.jwt()))
	rbReason := rb.Decide
	a.claims["jti"] = testpa.RandID()
	ra2 := e.Do("GET", ord, "", hdr(a.jwt()))
	ok := ra.Body["error"] == "session_ended" && rb.Status == 503 && rbReason == "session_state:tombstone_store_full" && ra2.Body["error"] == "session_ended"
	row(t, "N40", "tombstone capacity", ok, fmt.Sprintf("S1 ends→%d %v; S2 would end, store full→%d %s; S1 again→%d %v", ra.Status, ra.Body["error"], rb.Status, rbReason, ra2.Status, ra2.Body["error"]))
}

// N31 (HTTP part): the replay entry outlives the acceptance window. At the
// last in-window second the store decides (replay); one second later the
// window decides (session_iat). Store-level boundaries: native_test.go.
func TestN31ReplayAtWindowEdge(t *testing.T) {
	e := newEnv(t, opts{})
	f := getWorld(t).f
	base := time.Now().Unix()
	e.fixedTo.Store(base)
	j := newSess(e, f, "main", "A", "GET", ord).jwt()
	r1 := e.Do("GET", ord, "", hdr(j))
	e.fixedTo.Store(base + 60)
	r2 := e.Do("GET", ord, "", hdr(j))
	e.fixedTo.Store(base + 61)
	r3 := e.Do("GET", ord, "", hdr(j))
	ok := r1.Status == 200 && r2.Status == 400 && r2.Decide == "native:replay" && r3.Status == 400 && r3.Decide == "native:session_iat"
	row(t, "N31", "replay at the window edge (HTTP)", ok, fmt.Sprintf("accept→%d; now=iat+60→%d (%s); now=iat+61→%d (%s)", r1.Status, r2.Status, r2.Decide, r3.Status, r3.Decide))
}

// Verified signer evidence is detached. Mutating a returned result must
// not change cached evidence or a later (cache-hit) verification.
func TestIR1SignerEvidenceDetached(t *testing.T) {
	e := newEnv(t, opts{})
	f := getWorld(t).f
	x := newSess(e, f, "main", "A", "GET", ord)
	req := func() native.Request {
		x.claims["jti"] = testpa.RandID()
		return native.Request{Method: "GET", EscapedPath: ord, Session: []string{x.jwt()}, Version: []string{"1.0"}}
	}
	vn1, fl := e.parts.Verifier.Verify(context.Background(), req())
	if fl != nil {
		t.Fatalf("first verify: %+v", fl)
	}
	orig := vn1.DelegationSigner
	// Mutate everything reachable from the returned evidence.
	vn1.DelegationSigner.PublicJWK.X = "tampered"
	vn1.DelegationSigner.PublicJWK.Kty = "RSA"
	vn1.DelegationSigner.Thumbprint = "tampered"
	vn1.DelegationSigner.Alg = "none"
	vn2, fl := e.parts.Verifier.Verify(context.Background(), req())
	if fl != nil {
		t.Fatalf("second verify: %+v", fl)
	}
	got := vn2.DelegationSigner
	ok := got.FromCache && got.Thumbprint == orig.Thumbprint && got.PublicJWK == orig.PublicJWK && got.Alg == "ES256" &&
		got.Thumbprint == f.Keys["A"].Thumbprint() && got.KidHint == f.Keys["A"].Kid
	row(t, "signer-evidence", "signer evidence detached from the delegation cache", ok,
		fmt.Sprintf("second verify from_cache=%v thumbprint=A:%v jwk unchanged:%v", got.FromCache, got.Thumbprint == f.Keys["A"].Thumbprint(), got.PublicJWK == orig.PublicJWK))
}

// Restart (HTTP): with a journal, a receiver restart continues the Session (same
// declaration state) instead of starting a new one.
func TestRestartContinuesSession(t *testing.T) {
	file := filepath.Join(t.TempDir(), "journal.jsonl")
	e := newEnv(t, opts{tombstones: file})
	f := getWorld(t).f
	x := newSess(e, f, "main", "A", "GET", ord)
	h := hdr(x.jwt())
	h.Set("Poppy-Extensions", `"profiles.example/dnsid-binding";v="1"`)
	r1 := e.Do("GET", ord, "", h)
	e.parts.Sessions.Close()
	// Restart: same journal. The new receiver's Session store must already
	// know the Session; Enter for the same triple continues it.
	e2 := newEnv(t, opts{tombstones: file})
	created, fl := e2.parts.Sessions.Enter(x.agent.ClientID, x.claims["sid"].(string), x.claims["sub"].(string), "", false, time.Now().Unix())
	res := e2.parts.Sessions.CheckDeclaration(x.agent.ClientID, x.claims["sid"].(string), x.claims["sub"].(string), "")
	ok := r1.Status == 200 && !created && fl == nil && res == native.DeclDifferent
	row(t, "restart-session", "restart continues the Session and keeps its declaration", ok, fmt.Sprintf("first→%d; after restart created=%v failure=%v; empty declaration now %s", r1.Status, created, fl, res))
}

// N10 evidence: the 1536-bit RSA key is filtered when the JWKS is parsed and
// the trace says so (deciding check stays delegation_unknown_kid).
func TestN10UndersizedRSAFiltered(t *testing.T) {
	e := newEnv(t, opts{})
	f := getWorld(t).f
	x := newSess(e, f, "smallkey", "SMALL", "GET", ord)
	r := e.Do("GET", ord, "", hdr(x.jwt()))
	detail, _ := traceField(e, "stage_native", "detail")
	ok := r.Status == 400 && r.Decide == "native:delegation_unknown_kid" && detail == "jwks_key_filtered:rsa_key_size"
	// The same JWKS's ES256 key is still a usable candidate (filtering is per key).
	y := newSess(e, f, "smallkey", "A", "GET", ord)
	r2 := e.Do("GET", ord, "", hdr(y.jwt()))
	ok = ok && r2.Status == 200
	row(t, "N10-evidence", "undersized RSA key filtered at JWKS parse", ok, fmt.Sprintf("%d (%s) detail=%v; ES256 key in the same JWKS→%d", r.Status, r.Decide, detail, r2.Status))
}
