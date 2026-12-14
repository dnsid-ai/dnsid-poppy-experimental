package native

import (
	"context"
	"fmt"
	"math"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/jose"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/testpa"
)

// ---- Bounded 30 s failed-fetch backoff ----

func TestFetchBackoffRepeatedFailuresSuppressed(t *testing.T) {
	w := newImplWorld(t, 10)
	id := w.agent.ClientID
	w.f.setFail(id, true)
	for i := 0; i < 29; i++ {
		if e, reason := w.cs.Get(context.Background(), id); e != nil || reason == "" {
			t.Fatalf("attempt %d: entry %v reason %q", i, e, reason)
		}
		_, f := w.v.Verify(context.Background(), w.valid())
		if f == nil || f.Status != 400 {
			t.Fatalf("attempt %d: verify %+v", i, f)
		}
		w.advance(time.Second)
	}
	if n := w.f.count(id); n != 1 {
		t.Fatalf("metadata fetches during the backoff: %d, want 1", n)
	}
}

func TestFetchBackoffConcurrentRequestsShareOneFetch(t *testing.T) {
	w := newImplWorld(t, 10)
	id := w.agent.ClientID
	w.f.setFail(id, true)
	gate := make(chan struct{})
	w.f.setGate(gate)
	const n = 64
	var wg sync.WaitGroup
	var accepted atomic.Int64
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if e, _ := w.cs.Get(context.Background(), id); e != nil {
				accepted.Add(1)
			}
		}()
	}
	close(start)
	deadline := time.Now().Add(10 * time.Second)
	for w.f.count(id) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("no fetch started")
		}
		time.Sleep(time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond) // let the other callers reach the in-flight fetch
	close(gate)
	wg.Wait()
	w.f.setGate(nil)
	if accepted.Load() != 0 {
		t.Fatalf("%d callers got an entry after a failed fetch", accepted.Load())
	}
	// A second concurrent wave inside the backoff makes no fetch at all.
	var wg2 sync.WaitGroup
	for i := 0; i < n; i++ {
		wg2.Add(1)
		go func() { defer wg2.Done(); w.cs.Get(context.Background(), id) }()
	}
	wg2.Wait()
	if c := w.f.count(id); c != 1 {
		t.Fatalf("metadata fetches %d, want 1", c)
	}
	w.cs.mu.Lock()
	inflight := len(w.cs.inflight)
	w.cs.mu.Unlock()
	if inflight != 0 {
		t.Fatalf("in-flight records left: %d", inflight)
	}
}

func TestFetchBackoffFailureStateBounded(t *testing.T) {
	const capacity = 8
	w := newImplWorld(t, capacity)
	for i := 0; i < 100; i++ {
		id := fmt.Sprintf("https://agent.impl.test/c%d/agent.json", i) // not served: every fetch fails
		if e, reason := w.cs.Get(context.Background(), id); e != nil || reason == "" {
			t.Fatalf("%s: entry %v reason %q", id, e, reason)
		}
	}
	w.cs.mu.Lock()
	size, inflight := len(w.cs.m), len(w.cs.inflight)
	w.cs.mu.Unlock()
	if size > capacity || inflight != 0 {
		t.Fatalf("entries %d (capacity %d), in-flight %d", size, capacity, inflight)
	}
	// A valid client still works at capacity (a failure record is evicted).
	w.accept(t, w.valid())
}

// TestFetchBackoffNoStaleKeysAfterFailedFetch: once a refresh fails, keys cached
// before it are never used again, on the TTL path and on the unknown-kid path.
func TestFetchBackoffNoStaleKeysAfterFailedFetch(t *testing.T) {
	t.Run("ttl-expiry", func(t *testing.T) {
		w := newImplWorld(t, 10)
		w.accept(t, w.valid())
		w.advance(301 * time.Second) // past the 300 s client cache
		w.f.setFail(w.agent.ClientID, true)
		_, f := w.v.Verify(context.Background(), w.valid())
		if f == nil || f.Status != 400 {
			t.Fatalf("accepted with keys cached before a failed refresh: %+v", f)
		}
		if e, _ := w.cs.Get(context.Background(), w.agent.ClientID); e != nil {
			t.Fatal("cached keys returned after a failed refresh")
		}
	})
	t.Run("unknown-kid-refetch", func(t *testing.T) {
		w := newImplWorld(t, 10)
		w.accept(t, w.valid())
		w.advance(31 * time.Second) // the unknown-kid refetch is allowed again
		other := testpa.NewES256("impl-unpublished")
		s := testpa.NewES256("impl-session")
		now := w.wall.Load()
		dlg := testpa.JWS(other, map[string]any{"alg": "ES256", "typ": "poppy-delegation+jwt", "kid": other.Kid},
			map[string]any{"iss": w.agent.ClientID, "cnf": map[string]any{"jwk": jose.PublicJWK(s.Public())}, "iat": now, "exp": now + 3600, "jti": testpa.RandID()})
		w.f.setFail(w.agent.JWKSURI, true)
		_, f := w.v.Verify(context.Background(), w.request(s, dlg, now))
		if f == nil {
			t.Fatal("unknown kid accepted")
		}
		// The failed refetch replaced the entry: the previously valid key is not used.
		_, f = w.v.Verify(context.Background(), w.valid())
		if f == nil || f.Status != 400 {
			t.Fatalf("previously cached key used after a failed refetch: %+v", f)
		}
	})
}

func TestFetchBackoffRecoveryAfterBackoff(t *testing.T) {
	w := newImplWorld(t, 10)
	id := w.agent.ClientID
	w.f.setFail(id, true)
	w.cs.Get(context.Background(), id)
	w.advance(29 * time.Second)
	if e, _ := w.cs.Get(context.Background(), id); e != nil || w.f.count(id) != 1 {
		t.Fatalf("inside the backoff: entry %v fetches %d", e, w.f.count(id))
	}
	w.f.setFail(id, false)
	w.advance(time.Second) // exactly 30 s after the failure: the backoff has ended
	w.accept(t, w.valid())
	if n := w.f.count(id); n != 2 {
		t.Fatalf("metadata fetches %d, want 2", n)
	}
}

// TestFetchBackoffNativeBehaviourIntact: the success path, caching, replay and the
// unknown-kid refetch rate limit are unchanged.
func TestFetchBackoffNativeBehaviourIntact(t *testing.T) {
	w := newImplWorld(t, 10)
	r := w.valid()
	w.accept(t, r)
	_, f := w.v.Verify(context.Background(), r)
	wantReason(t, f, 400, "replay")
	for i := 0; i < 5; i++ {
		w.accept(t, w.valid())
	}
	if n := w.f.count(w.agent.ClientID); n != 1 {
		t.Fatalf("metadata fetches %d, want 1 (cached)", n)
	}
	w.advance(31 * time.Second) // an unknown-kid refetch is allowed again
	other := testpa.NewES256("impl-unpublished")
	s := testpa.NewES256("impl-session")
	now := w.wall.Load()
	dlg := testpa.JWS(other, map[string]any{"alg": "ES256", "typ": "poppy-delegation+jwt", "kid": other.Kid},
		map[string]any{"iss": w.agent.ClientID, "cnf": map[string]any{"jwk": jose.PublicJWK(s.Public())}, "iat": now, "exp": now + 3600, "jti": testpa.RandID()})
	for i := 0; i < 3; i++ {
		_, f := w.v.Verify(context.Background(), w.request(s, dlg, now))
		wantReason(t, f, 400, "delegation_unknown_kid")
	}
	if n := w.f.count(w.agent.JWKSURI); n != 2 {
		t.Fatalf("JWKS fetches %d, want 2 (one refetch, then rate-limited inside 30 s)", n)
	}
	w.accept(t, w.valid()) // the successfully refetched entry still serves valid requests
}

// TestFetchBackoffCallerCancellationRecordsNothing: a requester that cancels its own
// request during a fetch cannot create a failure record for that client.
func TestFetchBackoffCallerCancellationRecordsNothing(t *testing.T) {
	w := newImplWorld(t, 10)
	id := w.agent.ClientID
	gate := make(chan struct{})
	w.f.setGate(gate)
	ctx, cancel := context.WithCancel(context.Background())
	got := make(chan *clientEntry, 1)
	go func() { e, _ := w.cs.Get(ctx, id); got <- e }()
	deadline := time.Now().Add(10 * time.Second)
	for w.f.count(id) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("no fetch started")
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	if e := <-got; e != nil {
		t.Fatal("entry returned to a cancelled caller")
	}
	close(gate)
	w.f.setGate(nil)
	w.accept(t, w.valid()) // no failure record: the next request fetches and succeeds
	if n := w.f.count(id); n != 2 {
		t.Fatalf("metadata fetches %d, want 2", n)
	}
}

// ---- Delegation lifetime range and overflow ----

// TestDelegationLifetimeRange: a negative iat is refused (delegation_times)
// and the lifetime comparison cannot wrap. Exactly 24 h stays accepted.
func TestDelegationLifetimeRange(t *testing.T) {
	cases := []struct {
		id       string
		iat, exp func(now int64) int64
		reason   string // "" = accepted
	}{
		{"lifetime-1 iat=MinInt64 exp=4102444800", func(int64) int64 { return math.MinInt64 }, func(int64) int64 { return 4102444800 }, "delegation_times"},
		{"lifetime-2 first wrapping difference", func(int64) int64 { return -(math.MaxInt64 - 4102444800) - 1 }, func(int64) int64 { return 4102444800 }, "delegation_times"},
		{"lifetime-3 largest non-wrapping difference (iat<0)", func(int64) int64 { return -(math.MaxInt64 - 4102444800) }, func(int64) int64 { return 4102444800 }, "delegation_times"},
		{"lifetime-4 iat=MinInt64 exp=now+60", func(int64) int64 { return math.MinInt64 }, func(n int64) int64 { return n + 60 }, "delegation_times"},
		{"lifetime-4b iat=-1 exp=now+60", func(int64) int64 { return -1 }, func(n int64) int64 { return n + 60 }, "delegation_times"},
		{"lifetime-5 exactly 86400 s", func(n int64) int64 { return n }, func(n int64) int64 { return n + 86400 }, ""},
		{"lifetime-6 86401 s", func(n int64) int64 { return n }, func(n int64) int64 { return n + 86401 }, "delegation_lifetime"},
		{"lifetime-7a exp == iat", func(n int64) int64 { return n }, func(n int64) int64 { return n }, "delegation_lifetime"},
		{"lifetime-7b exp < iat", func(n int64) int64 { return n }, func(n int64) int64 { return n - 1 }, "delegation_lifetime"},
		{"lifetime-7c exp=MinInt64 iat=now (no wrap: ordered check)", func(n int64) int64 { return n }, func(int64) int64 { return math.MinInt64 }, "delegation_lifetime"},
		{"lifetime-8 iat=0 exp=86400 (in range, expired)", func(int64) int64 { return 0 }, func(int64) int64 { return 86400 }, "delegation_exp"},
		{"lifetime-9 exp=MaxInt64 iat=now", func(n int64) int64 { return n }, func(int64) int64 { return math.MaxInt64 }, "delegation_lifetime"},
		{"lifetime-10 iat 31 s in the future", func(n int64) int64 { return n + 31 }, func(n int64) int64 { return n + 3600 }, "delegation_iat_future"},
		{"legitimate 1 h delegation", func(n int64) int64 { return n - 60 }, func(n int64) int64 { return n + 3600 }, ""},
	}
	for _, c := range cases {
		w := newImplWorld(t, 100)
		now := w.wall.Load()
		s := testpa.NewES256("b01")
		vn, f := w.v.Verify(context.Background(), w.request(s, w.delegation(s, c.iat(now), c.exp(now)), now))
		switch {
		case c.reason == "" && (f != nil || vn == nil):
			t.Errorf("%s: rejected %+v", c.id, f)
		case c.reason != "" && f == nil:
			t.Errorf("%s: accepted; want %s", c.id, c.reason)
		case c.reason != "" && (f.Status != 400 || f.Reason != c.reason):
			t.Errorf("%s: got %d %s; want 400 %s", c.id, f.Status, f.Reason, c.reason)
		default:
			t.Logf("ROW %s [PASS] %v", c.id, map[bool]string{true: "accepted", false: "400 " + c.reason}[c.reason == ""])
		}
	}
	// lifetime-11: the refused delegation never enters the cache; 30 days later it is still refused.
	w := newImplWorld(t, 100)
	s := testpa.NewES256("b01-cache")
	dlg := w.delegation(s, math.MinInt64, 4102444800)
	for i := 0; i < 2; i++ {
		_, f := w.v.Verify(context.Background(), w.request(s, dlg, w.wall.Load()))
		wantReason(t, f, 400, "delegation_times")
		w.advance(30 * 24 * time.Hour)
	}
	t.Logf("ROW lifetime-11 cached path [PASS] refused on both requests")
}

// ---- Commit-time clock refresh (Verifier.Recheck) ----

func TestRecheckAtCommit(t *testing.T) {
	// commit-4 (native): the delegation expires during the metadata fetch.
	w := newImplWorld(t, 100)
	now := w.wall.Load()
	s := testpa.NewES256("b05")
	r := w.request(s, w.delegation(s, now-60, now+5), now)
	gate := make(chan struct{})
	w.f.setGate(gate)
	type res struct {
		vn *VerifiedNative
		f  *Failure
	}
	ch := make(chan res, 1)
	go func() { vn, f := w.v.Verify(context.Background(), r); ch <- res{vn, f} }()
	time.Sleep(200 * time.Millisecond)
	w.advance(20 * time.Second)
	close(gate)
	out := <-ch
	if out.f != nil {
		t.Fatalf("Verify (receipt-time checks) rejected: %+v", out.f)
	}
	if out.vn.DelegationExp != now+5 {
		t.Fatalf("DelegationExp %d", out.vn.DelegationExp)
	}
	_, f := w.v.Recheck(out.vn)
	wantReason(t, f, 400, "delegation_exp")
	t.Logf("ROW commit-4 native: delegation expired during fetch [PASS] Verify ok at H=%d, Recheck → 400 delegation_exp", out.vn.H)

	// Normal case: H′ ≥ vn.H and the request continues.
	w2 := newImplWorld(t, 100)
	vn, f := w2.v.Verify(context.Background(), w2.valid())
	if f != nil {
		t.Fatal(f)
	}
	w2.advance(3 * time.Second)
	h2, f := w2.v.Recheck(vn)
	if f != nil || h2 != vn.H+3 {
		t.Fatalf("Recheck: h=%d f=%+v (vn.H=%d)", h2, f, vn.H)
	}
	// commit-7: a backward wall step between verify and commit never lowers H′.
	w2.setWall(vn.H - 100)
	h3, f := w2.v.Recheck(vn)
	if f != nil || h3 < h2 {
		t.Fatalf("Recheck after backward step: h=%d (previous %d) f=%+v", h3, h2, f)
	}
	t.Logf("ROW commit-7 high-water never decreases [PASS] H=%d → H′=%d → after −100 s step H′=%d", vn.H, h2, h3)

	// commit-5: clock persistence fails between verify and commit → 503.
	w3 := newImplWorld(t, 100)
	dir := t.TempDir()
	if err := w3.clock.OpenClockState(filepath.Join(dir, "clock.json")); err != nil {
		t.Fatal(err)
	}
	vn3, f := w3.v.Verify(context.Background(), w3.valid())
	if f != nil {
		t.Fatal(f)
	}
	w3.clock.mu.Lock()
	w3.clock.file = filepath.Join(dir, "gone", "clock.json")
	w3.clock.mu.Unlock()
	w3.advance(ClockPersistSlack*time.Second + time.Second)
	_, f = w3.v.Recheck(vn3)
	wantReason(t, f, 503, "clock_state_unavailable")
	if f.RetryAfter != 5 {
		t.Fatalf("Retry-After %d", f.RetryAfter)
	}
	t.Logf("ROW commit-5 clock persistence failure at commit [PASS] 503 clock_state_unavailable Retry-After 5")
}
