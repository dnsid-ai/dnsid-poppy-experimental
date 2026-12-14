package native

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/testpa"
)

// Targeted tests for the clock-failure, failed-fetch backoff and delegation future-bound behaviour.
// Everything is in memory: a counting fake Fetcher, a settable wall and
// monotonic clock, and testpa keys. No network and no DNSid.

const (
	implAud  = "https://company.impl.test"
	implPath = "/api/ordinary"
	implT0   = int64(1_800_000_000)
)

// implFetcher serves fixed documents, can fail chosen URLs, and can hold
// every fetch until a gate is closed. It counts fetches per URL.
type implFetcher struct {
	mu     sync.Mutex
	docs   map[string][]byte
	fail   map[string]bool
	gate   chan struct{}
	perURL map[string]int
}

func (f *implFetcher) Get(ctx context.Context, u string) ([]byte, error) {
	f.mu.Lock()
	f.perURL[u]++
	g, failing := f.gate, f.fail[u]
	b, ok := f.docs[u]
	f.mu.Unlock()
	if g != nil {
		select {
		case <-g:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if failing || !ok {
		return nil, errors.New("fetch failed (test)")
	}
	return b, nil
}

func (f *implFetcher) setFail(u string, v bool) { f.mu.Lock(); f.fail[u] = v; f.mu.Unlock() }
func (f *implFetcher) setGate(g chan struct{})  { f.mu.Lock(); f.gate = g; f.mu.Unlock() }
func (f *implFetcher) count(u string) int       { f.mu.Lock(); defer f.mu.Unlock(); return f.perURL[u] }

type implWorld struct {
	f      *implFetcher
	wall   atomic.Int64 // Unix seconds
	mono   atomic.Int64 // nanoseconds since "start"
	clock  *Clock
	cs     *ClientStore
	replay *ReplayStore
	v      *Verifier
	agent  *testpa.Agent
	root   *testpa.Key
}

func newImplWorld(t *testing.T, capacity int) *implWorld {
	t.Helper()
	w := &implWorld{root: testpa.NewES256("impl-root")}
	w.agent = &testpa.Agent{ClientID: "https://agent.impl.test/main/agent.json", JWKSURI: "https://agent.impl.test/main/jwks.json", Roots: []*testpa.Key{w.root}}
	w.f = &implFetcher{docs: map[string][]byte{w.agent.ClientID: w.agent.Metadata(), w.agent.JWKSURI: w.agent.JWKS()}, fail: map[string]bool{}, perURL: map[string]int{}}
	w.wall.Store(implT0)
	w.mono.Store(int64(200 * time.Second)) // past the restart quarantine
	c := NewClock()
	c.Wall = func() time.Time { return time.Unix(w.wall.Load(), 0) }
	c.Mono = func() time.Duration { return time.Duration(w.mono.Load()) }
	w.clock = c
	w.cs = NewClientStore(w.f, c.Mono, capacity)
	w.replay = NewReplayStore(100)
	w.v = NewVerifier(Config{Audience: implAud, PublicOrigin: implAud, Clock: c, Clients: w.cs, Delegations: NewDelegationCache(100), Replay: w.replay})
	return w
}

// advance moves both clocks forward together.
func (w *implWorld) advance(d time.Duration) {
	w.mono.Add(int64(d))
	w.wall.Add(int64(d / time.Second))
}

// setWall steps only the wall clock (a host clock step); monotonic time is unchanged.
func (w *implWorld) setWall(s int64) { w.wall.Store(s) }

func (w *implWorld) delegation(s *testpa.Key, iat, exp int64) string {
	return w.agent.Delegation(w.root, s, iat, exp)
}

func (w *implWorld) request(s *testpa.Key, dlg string, iat int64) Request {
	claims := w.agent.SessionClaims(implAud, testpa.RandID(), "user-1", "GET", implAud+implPath, iat)
	return Request{Method: "GET", EscapedPath: implPath, Session: []string{testpa.Session(s, dlg, claims)}, Version: []string{"1.0"}}
}

// valid returns a fresh, valid request at the current wall time.
func (w *implWorld) valid() Request {
	now := w.wall.Load()
	s := testpa.NewES256("impl-session")
	return w.request(s, w.delegation(s, now, now+3600), now)
}

func wantReason(t *testing.T, f *Failure, status int, reason string) {
	t.Helper()
	if f == nil {
		t.Fatalf("accepted; want %d %s", status, reason)
	}
	if f.Status != status || f.Reason != reason {
		t.Fatalf("got %d %s; want %d %s", f.Status, f.Reason, status, reason)
	}
}

func (w *implWorld) accept(t *testing.T, r Request) {
	t.Helper()
	if vn, f := w.v.Verify(context.Background(), r); f != nil || vn == nil {
		t.Fatalf("rejected: %+v", f)
	}
}
