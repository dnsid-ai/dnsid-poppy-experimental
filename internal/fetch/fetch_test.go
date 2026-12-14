package fetch

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/testpa"
)

type env struct {
	ca     *testpa.CA
	srv    *httptest.Server
	mu     sync.Mutex
	dials  []string
	lookup int
	answer func(n int) []netip.Addr
}

func (e *env) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.lookup++
	return e.answer(e.lookup), nil
}

// dial records the validated target and connects to the local test server
// (no real network is used; the build container has none).
func (e *env) dial(ctx context.Context, n, addr string) (net.Conn, error) {
	e.mu.Lock()
	e.dials = append(e.dials, addr)
	e.mu.Unlock()
	return (&net.Dialer{}).DialContext(ctx, n, e.srv.Listener.Addr().String())
}

func newEnv(t *testing.T, h http.HandlerFunc, san string) *env {
	ca, err := testpa.NewCA("fetch test CA")
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := ca.TLSCert(san)
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return &env{ca: ca, srv: srv, answer: func(int) []netip.Addr { return []netip.Addr{netip.MustParseAddr("127.0.0.1")} }}
}

func (e *env) fetcher(allow map[string][]netip.Prefix) *Fetcher {
	return New(Config{RootCAs: e.ca.Pool(), Resolver: e, Dial: e.dial, AllowPrivate: allow, Total: 2 * time.Second, HeaderTimeout: time.Second})
}

var loop = map[string][]netip.Prefix{"agent.p3.test": {netip.MustParsePrefix("127.0.0.0/8")}}

func ok(rw http.ResponseWriter, _ *http.Request) { rw.Write([]byte(`{"ok":true}`)) }

func class(err error) string {
	var fe *Error
	if errors.As(err, &fe) {
		return fe.Class
	}
	if err == nil {
		return "nil"
	}
	return "other:" + err.Error()
}

func TestFetchOK(t *testing.T) {
	e := newEnv(t, ok, "agent.p3.test")
	b, err := e.fetcher(loop).Get(context.Background(), "https://agent.p3.test/x")
	if err != nil || string(b) != `{"ok":true}` {
		t.Fatal(string(b), err)
	}
	if e.lookup != 1 || len(e.dials) != 1 || e.dials[0] != "127.0.0.1:443" {
		t.Fatalf("lookups %d dials %v", e.lookup, e.dials)
	}
}

// N32: DNS rebinding. The resolver would answer differently on a second
// lookup; the fetcher resolves once and dials only the validated address.
func TestN32Rebinding(t *testing.T) {
	e := newEnv(t, ok, "agent.p3.test")
	e.answer = func(n int) []netip.Addr {
		if n == 1 {
			return []netip.Addr{netip.MustParseAddr("8.8.8.8")} // public: permitted
		}
		return []netip.Addr{netip.MustParseAddr("169.254.169.254")} // metadata address
	}
	if _, err := e.fetcher(nil).Get(context.Background(), "https://agent.p3.test/x"); err != nil {
		t.Fatal(err)
	}
	if e.lookup != 1 {
		t.Fatalf("resolved %d times; want exactly 1", e.lookup)
	}
	for _, d := range e.dials {
		if d != "8.8.8.8:443" {
			t.Fatalf("dialled unvalidated %s", d)
		}
	}
	// Reverse order: first answer disallowed → refused, nothing dialled.
	e2 := newEnv(t, ok, "agent.p3.test")
	e2.answer = func(int) []netip.Addr { return []netip.Addr{netip.MustParseAddr("169.254.169.254")} }
	if c := class2(e2.fetcher(nil).Get(context.Background(), "https://agent.p3.test/x")); c != ClassAddress || len(e2.dials) != 0 {
		t.Fatalf("metadata address: %s dials %v", c, e2.dials)
	}
}

func class2(_ []byte, err error) string { return class(err) }

// N33: a mixed answer (one allowed, one not) is refused; a host without an
// AllowPrivate entry may not reach private space.
func TestN33MixedAndNotAllowlisted(t *testing.T) {
	e := newEnv(t, ok, "agent.p3.test")
	e.answer = func(int) []netip.Addr {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("10.0.0.1")}
	}
	if c := class2(e.fetcher(loop).Get(context.Background(), "https://agent.p3.test/x")); c != ClassAddress || len(e.dials) != 0 {
		t.Fatalf("mixed: %s dials %v", c, e.dials)
	}
	e2 := newEnv(t, ok, "other.p3.test")
	if c := class2(e2.fetcher(loop).Get(context.Background(), "https://other.p3.test/x")); c != ClassAddress || len(e2.dials) != 0 {
		t.Fatalf("not allowlisted: %s", c)
	}
	for _, a := range []string{"0.0.0.0", "100.64.0.1", "::1", "fc00::1", "fe80::1", "::ffff:127.0.0.1", "192.0.2.1", "224.0.0.1"} {
		e3 := newEnv(t, ok, "x.p3.test")
		addr := netip.MustParseAddr(a)
		e3.answer = func(int) []netip.Addr { return []netip.Addr{addr} }
		if c := class2(e3.fetcher(nil).Get(context.Background(), "https://x.p3.test/x")); c != ClassAddress {
			t.Errorf("%s: %s", a, c)
		}
	}
	// IP-literal URLs follow the same rules.
	if c := class2(e.fetcher(nil).Get(context.Background(), "https://127.0.0.1/x")); c != ClassAddress {
		t.Errorf("IP literal loopback: %s", c)
	}
}

// N34 (fetch level): certificate for another name; and an unknown CA.
func TestN34TLS(t *testing.T) {
	e := newEnv(t, ok, "other.p3.test")
	if c := class2(e.fetcher(loop).Get(context.Background(), "https://agent.p3.test/x")); c != ClassTLS {
		t.Errorf("wrong name: %s", c)
	}
	e2 := newEnv(t, ok, "agent.p3.test")
	other, _ := testpa.NewCA("unrelated CA")
	f := New(Config{RootCAs: other.Pool(), Resolver: e2, Dial: e2.dial, AllowPrivate: loop})
	if c := class2(f.Get(context.Background(), "https://agent.p3.test/x")); c != ClassTLS {
		t.Errorf("unknown CA: %s", c)
	}
}

// N35: too large; stalled headers; stalled body (total deadline).
func TestN35LimitsAndStalls(t *testing.T) {
	e := newEnv(t, func(rw http.ResponseWriter, _ *http.Request) { rw.Write([]byte(strings.Repeat("a", 64*1024+1))) }, "agent.p3.test")
	if c := class2(e.fetcher(loop).Get(context.Background(), "https://agent.p3.test/x")); c != ClassTooLarge {
		t.Errorf("64 KiB+1: %s", c)
	}
	e2 := newEnv(t, func(rw http.ResponseWriter, _ *http.Request) { rw.Write([]byte(strings.Repeat("a", 64*1024))) }, "agent.p3.test")
	if c := class2(e2.fetcher(loop).Get(context.Background(), "https://agent.p3.test/x")); c != "nil" {
		t.Errorf("exactly 64 KiB: %s", c)
	}
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	e3 := newEnv(t, func(rw http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}, "agent.p3.test")
	start := time.Now()
	if c := class2(e3.fetcher(loop).Get(context.Background(), "https://agent.p3.test/x")); c != ClassTimeout {
		t.Errorf("header stall: %s", c)
	}
	if d := time.Since(start); d > 1900*time.Millisecond {
		t.Errorf("header stall took %v (header deadline 1 s)", d)
	}
	e4 := newEnv(t, func(rw http.ResponseWriter, r *http.Request) {
		rw.Write([]byte("{"))
		rw.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}, "agent.p3.test")
	start = time.Now()
	if c := class2(e4.fetcher(loop).Get(context.Background(), "https://agent.p3.test/x")); c != ClassTimeout {
		t.Errorf("body stall: %s", c)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("body stall took %v (total deadline 2 s)", d)
	}
}

// N36: HTTPS_PROXY / HTTP_PROXY are never honoured.
func TestN36ProxyIgnored(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("https_proxy", "http://127.0.0.1:1")
	e := newEnv(t, ok, "agent.p3.test")
	if _, err := e.fetcher(loop).Get(context.Background(), "https://agent.p3.test/x"); err != nil {
		t.Fatalf("with proxy env: %v", err)
	}
	if len(e.dials) != 1 || e.dials[0] != "127.0.0.1:443" {
		t.Fatalf("dials %v", e.dials)
	}
}

func TestRedirectAndStatus(t *testing.T) {
	e := newEnv(t, func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/r" {
			http.Redirect(rw, r, "https://agent.p3.test/x", http.StatusFound)
			return
		}
		http.NotFound(rw, r)
	}, "agent.p3.test")
	if c := class2(e.fetcher(loop).Get(context.Background(), "https://agent.p3.test/r")); c != ClassRedirect || len(e.dials) != 1 {
		t.Errorf("redirect: %s dials %v", c, e.dials)
	}
	if c := class2(e.fetcher(loop).Get(context.Background(), "https://agent.p3.test/404")); c != ClassStatus {
		t.Errorf("404: %s", c)
	}
}

func TestCheckURL(t *testing.T) {
	for _, bad := range []string{"http://agent.p3.test/x", "https://u:p@agent.p3.test/x", "https://agent.p3.test/x#f", "https:///x", "ftp://a/x", "https://a/" + strings.Repeat("x", 2048)} {
		if _, err := CheckURL(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if _, err := CheckURL("https://agent.p3.test:8443/x?y=1"); err != nil {
		t.Error(err)
	}
}
