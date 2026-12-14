package native

import (
	"strings"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// N31 (store level): an entry expires at iat+90; a replay is detected at
// h = iat+89 and iat+90 (inclusive) and the key is free again at iat+91.
func TestReplayRetentionBoundary(t *testing.T) {
	const iat = 1_000_000
	cases := []struct {
		h    int64
		want ReplayOutcome
	}{{iat + 89, ReplaySeen}, {iat + 90, ReplaySeen}, {iat + 91, ReplayFresh}}
	for _, c := range cases {
		s := NewReplayStore(10)
		if got := s.Consume("c", "j", iat, iat); got != ReplayFresh {
			t.Fatalf("first consume: %v", got)
		}
		if got := s.Consume("c", "j", iat, c.h); got != c.want {
			t.Errorf("N31: Consume at h=iat+%d = %v, want %v", c.h-iat, got, c.want)
		}
	}
	if ReplayRetention != 90 || Quarantine != 91*time.Second {
		t.Errorf("constants: retention %d quarantine %v", ReplayRetention, Quarantine)
	}
}

func TestReplayKeyedByClient(t *testing.T) {
	s := NewReplayStore(10)
	if s.Consume("c1", "j", 100, 100) != ReplayFresh || s.Consume("c2", "j", 100, 100) != ReplayFresh {
		t.Fatal("same jti under different client_id must be independent")
	}
	if s.Consume("c1", "j", 100, 100) != ReplaySeen {
		t.Fatal("replay not detected")
	}
}

func TestReplayFullNoEviction(t *testing.T) {
	s := NewReplayStore(3)
	for i := 0; i < 3; i++ {
		s.Consume("c", fmt.Sprint(i), 100, 100)
	}
	if got := s.Consume("c", "x", 100, 190); got != ReplayFull { // entries expire at 190: not < 190
		t.Fatalf("at h=expiry: %v, want Full (no eviction of unexpired)", got)
	}
	if s.Consume("c", "0", 100, 190) != ReplaySeen {
		t.Fatal("entry 0 must still be present at h=190")
	}
	if got := s.Consume("c", "x", 100, 191); got != ReplayFresh {
		t.Fatalf("at h=191: %v, want Fresh after sweep", got)
	}
}

func TestReplayConcurrent(t *testing.T) {
	s := NewReplayStore(1000)
	var wg sync.WaitGroup
	var mu sync.Mutex
	fresh := 0
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if s.Consume("c", "same", 100, 100) == ReplayFresh {
				mu.Lock()
				fresh++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if fresh != 1 {
		t.Fatalf("fresh = %d, want 1", fresh)
	}
}

func TestClockHighWaterMark(t *testing.T) {
	c := NewClock()
	w := int64(1000)
	c.Wall = func() time.Time { return time.Unix(w, 0) }
	if n, h := c.Observe(); n != 1000 || h != 1000 {
		t.Fatal(n, h)
	}
	w = 900
	if n, h := c.Observe(); n != 900 || h != 1000 {
		t.Fatalf("after backward step: now=%d h=%d", n, h)
	}
	w = 1001
	if _, h := c.Observe(); h != 1001 {
		t.Fatal(h)
	}
}

func cfg(file string) SessionConfig {
	return SessionConfig{MaxLive: 10, MaxEnded: 10, IdleSeconds: 50, LifetimeSeconds: 100, TombstoneSeconds: 1000, JournalFile: file}
}

func TestSessionLifetimeEnds(t *testing.T) {
	s, _ := OpenSessionStore(cfg(""), 0)
	if c, f := s.Enter("c", "sid", "sub", "", false, 0); !c || f != nil {
		t.Fatal(c, f)
	}
	if c, f := s.Enter("c", "sid", "sub", "", false, 40); c || f != nil {
		t.Fatal("continue", c, f)
	}
	if _, f := s.Enter("c", "sid", "sub", "", false, 100); f == nil || f.Code != "session_ended" {
		t.Fatalf("at lifetime: %+v", f)
	}
	if _, f := s.Enter("c", "sid", "sub", "", false, 101); f == nil || f.Code != "session_ended" {
		t.Fatalf("after: %+v", f)
	}
}

// A sweep must end (not forget) a Session past its
// lifetime, so the same sid cannot start again as a new Session.
func TestSweepEndsSessionsPastLifetime(t *testing.T) {
	c := cfg("")
	c.MaxLive = 1
	c.IdleSeconds = 30
	s, _ := OpenSessionStore(c, 0)
	s.Enter("c", "old", "sub", "", false, 0)
	s.Enter("c", "old", "sub", "", false, 20) // last seen 20; idle after 50; lifetime ends at 100
	// At 150 a new Session needs room: the sweep ends "old" (past lifetime).
	if c, f := s.Enter("c", "new", "sub", "", false, 150); !c || f != nil {
		t.Fatalf("new: %v %+v", c, f)
	}
	if _, f := s.Enter("c", "old", "sub", "", false, 151); f == nil || f.Code != "session_ended" {
		t.Fatalf("old sid after sweep: %+v (must not be recreated)", f)
	}
}

// An idle Session ENDS instead of being
// forgotten, so its sid cannot start again with a new lifetime or declaration.
func TestIdleSessionEnds(t *testing.T) {
	c := cfg("")
	c.MaxLive = 1
	s, _ := OpenSessionStore(c, 0) // idle 50, lifetime 100
	s.Enter("c", "a", "sub", "", false, 0)
	if cr, f := s.Enter("c", "b", "sub", "", false, 60); !cr || f != nil { // a idle at 60: ended by the sweep
		t.Fatalf("b: %v %+v", cr, f)
	}
	if _, ended := s.Counts(); ended != 1 {
		t.Fatalf("idle Session must be ended (tombstoned); ended=%d", ended)
	}
	if _, f := s.Enter("c", "a", "sub", "", false, 61); f == nil || f.Code != "session_ended" {
		t.Fatalf("idle-ended sid recreated: %+v", f)
	}
	// Direct idle detection on the Session's own request.
	s2, _ := OpenSessionStore(cfg(""), 0)
	s2.Enter("c", "x", "sub", "", false, 0)
	if _, f := s2.Enter("c", "x", "sub", "", false, 51); f == nil || f.Code != "session_ended" {
		t.Fatalf("idle on own request: %+v", f)
	}
}

func TestTombstoneFullKeepsSessionRefused(t *testing.T) {
	c := cfg("")
	c.MaxEnded = 1
	s, _ := OpenSessionStore(c, 0)
	s.Enter("c", "a", "sub", "", false, 0)
	s.Enter("c", "b", "sub", "", false, 0)
	s.Enter("c", "a", "sub", "", false, 100) // a ends (tombstone 1/1)
	for _, h := range []int64{100, 101, 500} {
		if _, f := s.Enter("c", "b", "sub", "", false, h); f == nil || f.Status != 503 || f.Reason != "tombstone_store_full" {
			t.Fatalf("b at %d: %+v (must stay refused, never 200)", h, f)
		}
	}
	// After a's tombstone retention (1000 s) b can end.
	if _, f := s.Enter("c", "b", "sub", "", false, 1101); f == nil || f.Code != "session_ended" {
		t.Fatalf("b after room: %+v", f)
	}
}

func TestTombstonePersistence(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "t.jsonl")
	s, err := OpenSessionStore(cfg(file), 0)
	if err != nil {
		t.Fatal(err)
	}
	s.Enter("c", "sid", "sub", "", false, 0)
	s.End("c", "sid", "sub", 10)
	s.Close()
	st, _ := os.Stat(file)
	if st.Mode().Perm() != 0o600 {
		t.Errorf("tombstone file mode %v", st.Mode().Perm())
	}
	s2, err := OpenSessionStore(cfg(file), 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, f := s2.Enter("c", "sid", "sub", "", false, 11); f == nil || f.Code != "session_ended" {
		t.Fatalf("after reopen: %+v", f)
	}
	os.WriteFile(file, []byte("not json\n"), 0o600)
	if _, err := OpenSessionStore(cfg(file), 0); err == nil {
		t.Fatal("corrupt tombstone file must refuse to start")
	}
}

func TestDeclarationCAS(t *testing.T) {
	s, _ := OpenSessionStore(cfg(""), 0)
	if r, f := s.Finalize("c", "sid", "sub", "x", 0); r != DeclNoSession || f == nil || f.Code != "session_ended" {
		t.Fatal("missing Session at commit must withhold", r, f)
	}
	s.Enter("c", "sid", "sub", "", false, 0)
	if r, f := s.Finalize("c", "sid", "sub", "x", 1); r != DeclSet || f != nil {
		t.Fatal(r, f)
	}
	if r, _ := s.Finalize("c", "sid", "sub", "x", 2); r != DeclEqual {
		t.Fatal(r)
	}
	if r, _ := s.Finalize("c", "sid", "sub", "y", 3); r != DeclDifferent {
		t.Fatal(r)
	}
	if r := s.CheckDeclaration("c", "sid", "sub", "x"); r != DeclEqual {
		t.Fatalf("state changed after inconsistent commit: %v", r)
	}
	// Ended Session at commit withholds.
	s.End("c", "sid", "sub", 4)
	if _, f := s.Finalize("c", "sid", "sub", "x", 5); f == nil || f.Code != "session_ended" {
		t.Fatalf("ended at commit: %+v", f)
	}
	// Lifetime reached exactly at commit withholds and ends the Session.
	s.Enter("c", "life", "sub", "", false, 10)
	if _, f := s.Finalize("c", "life", "sub", "x", 110); f == nil || f.Code != "session_ended" {
		t.Fatalf("lifetime at commit: %+v", f)
	}
}

// Concurrent conflicting declarations on one Session: exactly one value
// wins; every other different value is inconsistent; state never flips.
func TestFinalizeConcurrentConflicts(t *testing.T) {
	for round := 0; round < 50; round++ {
		s, _ := OpenSessionStore(cfg(""), 0)
		s.Enter("c", "sid", "sub", "", false, 0)
		var wg sync.WaitGroup
		res := make([]DeclarationResult, 40)
		for i := range res {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				res[i], _ = s.Finalize("c", "sid", "sub", fmt.Sprint(i%2), 1)
			}(i)
		}
		wg.Wait()
		set, winner := 0, -1
		for i, r := range res {
			if r == DeclSet {
				set++
				winner = i % 2
			}
		}
		if set != 1 {
			t.Fatalf("round %d: %d DeclSet", round, set)
		}
		for i, r := range res {
			if i%2 == winner && r == DeclDifferent || i%2 != winner && r != DeclDifferent {
				t.Fatalf("round %d: value %d got %v (winner %d)", round, i%2, r, winner)
			}
		}
	}
}

// Live Session state (created time, agent, declaration) survives restart.
func TestJournalRestartPreservesLiveSession(t *testing.T) {
	file := filepath.Join(t.TempDir(), "j.jsonl")
	s, err := OpenSessionStore(cfg(file), 0)
	if err != nil {
		t.Fatal(err)
	}
	s.Enter("c", "sid", "sub", "agent-1", true, 10)
	s.Finalize("c", "sid", "sub", "declared-x", 11)
	s.Close()
	s2, err := OpenSessionStore(cfg(file), 20)
	if err != nil {
		t.Fatal(err)
	}
	if cr, f := s2.Enter("c", "sid", "sub", "agent-1", true, 21); cr || f != nil {
		t.Fatalf("restart must continue the Session, not recreate it: created=%v %+v", cr, f)
	}
	if r, _ := s2.Finalize("c", "sid", "sub", "other", 22); r != DeclDifferent {
		t.Fatalf("declaration reset by restart: %v", r)
	}
	if _, f := s2.Enter("c", "sid", "sub", "agent-2", true, 23); f == nil || f.Reason != "agent_id_changed" {
		t.Fatalf("agent binding lost on restart: %+v", f)
	}
	// Lifetime is measured from the original creation (10 + 100), not restart.
	s2.Close()
	s3, _ := OpenSessionStore(cfg(file), 110)
	if _, f := s3.Enter("c", "sid", "sub", "agent-1", true, 110); f == nil || f.Code != "session_ended" {
		t.Fatalf("lifetime reset by restart: %+v", f)
	}
}

// Startup limits, corrupt and inconsistent journals refuse to start.
func TestJournalStartupLimits(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "j.jsonl")
	k := strings.Repeat("a", 64)
	cases := map[string]string{
		"corrupt":       "not json\n",
		"unknown-field": `{"op":"e","k":"` + k + `","t":1,"x":1}` + "\n",
		"bad-key":       `{"op":"e","k":"zz","t":1}` + "\n",
		"decl-no-live":  `{"op":"d","k":"` + k + `","v":"` + k + `"}` + "\n",
		"create-ended":  `{"op":"e","k":"` + k + `","t":1}` + "\n" + `{"op":"c","k":"` + k + `","t":2}` + "\n",
		"long-line":     strings.Repeat("x", 1000) + "\n",
	}
	for name, body := range cases {
		os.WriteFile(file, []byte(body), 0o600)
		if _, err := OpenSessionStore(cfg(file), 5); err == nil {
			t.Errorf("%s: started", name)
		}
	}
	// More ended Sessions than capacity: refuse rather than drop any.
	var b strings.Builder
	for i := 0; i < 11; i++ {
		fmt.Fprintf(&b, `{"op":"e","k":"%064x","t":1}`+"\n", i)
	}
	os.WriteFile(file, []byte(b.String()), 0o600)
	if _, err := OpenSessionStore(cfg(file), 5); err == nil || !strings.Contains(err.Error(), "capacity") {
		t.Errorf("over capacity: %v", err)
	}
	// Oversized file.
	c := cfg(file)
	c.MaxJournalBytes = 64 * 1024
	os.WriteFile(file, make([]byte, 64*1024+1), 0o600)
	if _, err := OpenSessionStore(c, 5); err == nil || !strings.Contains(err.Error(), "startup limit") {
		t.Errorf("oversized: %v", err)
	}
	// A bound too small for the capacities is a configuration error.
	c.MaxJournalBytes = 1024
	os.Remove(file)
	if _, err := OpenSessionStore(c, 5); err == nil {
		t.Error("undersized bound accepted")
	}
}

// The journal stays bounded under churn (compaction), and a
// persistence failure fails closed for every later state change.
func TestJournalBoundedAndFailClosed(t *testing.T) {
	file := filepath.Join(t.TempDir(), "j.jsonl")
	c := cfg(file)
	c.MaxJournalBytes = 64 * 1024
	s, err := OpenSessionStore(c, 0)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3000; i++ { // create and end many Sessions; ended expire after 1000 s
		h := int64(i * 2)
		sid := fmt.Sprint(i)
		s.Enter("c", sid, "sub", "", false, h)
		s.End("c", sid, "sub", h+1)
	}
	st, _ := os.Stat(file)
	if st.Size() > c.MaxJournalBytes {
		t.Fatalf("journal grew to %d bytes", st.Size())
	}
	// Simulate an I/O failure: close the underlying file.
	s.mu.Lock()
	s.file.Close()
	s.mu.Unlock()
	if _, f := s.Enter("c", "new", "sub", "", false, 7000); f == nil || f.Status != 503 {
		t.Fatalf("after write failure: %+v", f)
	}
	if _, f := s.Enter("c", "new2", "sub", "", false, 7001); f == nil || f.Reason != "session_store_unavailable" {
		t.Fatalf("store must stay closed: %+v", f)
	}
	if _, f := s.Finalize("c", "x", "sub", "d", 7002); f == nil || f.Status != 503 {
		t.Fatalf("finalize after failure: %+v", f)
	}
}

// The persisted high-water mark survives restart; a backward wall clock
// cannot readmit a JWT accepted before the restart.
func TestClockStatePersistence(t *testing.T) {
	file := filepath.Join(t.TempDir(), "clock.json")
	w := int64(1_000_000)
	c := NewClock()
	c.Wall = func() time.Time { return time.Unix(w, 0) }
	if err := c.OpenClockState(file); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		w++
		c.Observe()
	}
	hBefore := c.HighWater() // 1_000_020; persisted at most 5 s behind
	// Restart with the wall clock stepped back 100 s.
	w = 999_920
	c2 := NewClock()
	c2.Wall = func() time.Time { return time.Unix(w, 0) }
	if err := c2.OpenClockState(file); err != nil {
		t.Fatal(err)
	}
	_, h := c2.Observe()
	// A JWT accepted before restart had iat <= hBefore+30; the window lower
	// bound after restart is h-60, which must exceed it.
	if h-60 <= hBefore+30 {
		t.Fatalf("restart floor too low: h=%d, old max iat=%d", h, hBefore+30)
	}
	// Boundary: exactly persisted+5+91.
	b, _ := os.ReadFile(file)
	if !strings.Contains(string(b), `"h":`) {
		t.Fatal(string(b))
	}
	os.WriteFile(file, []byte("garbage"), 0o600)
	if err := NewClock().OpenClockState(file); err == nil {
		t.Fatal("corrupt clock state accepted")
	}
	// Persistence failure makes the clock unhealthy.
	c3 := NewClock()
	c3.Wall = func() time.Time { return time.Unix(w, 0) }
	dir := t.TempDir()
	if err := c3.OpenClockState(filepath.Join(dir, "c.json")); err != nil {
		t.Fatal(err)
	}
	os.Chmod(dir, 0o500)
	defer os.Chmod(dir, 0o700)
	w += 100
	c3.Observe()
	if c3.Healthy() {
		t.Fatal("clock still healthy after failed persistence")
	}
}

func TestClockFloorBoundary(t *testing.T) {
	file := filepath.Join(t.TempDir(), "clock.json")
	os.WriteFile(file, []byte(`{"h":1000}`), 0o600)
	c := NewClock()
	c.Wall = func() time.Time { return time.Unix(500, 0) }
	if err := c.OpenClockState(file); err != nil {
		t.Fatal(err)
	}
	if got := c.HighWater(); got != 1000+ClockPersistSlack+91 {
		t.Fatalf("floor %d, want %d", got, 1000+ClockPersistSlack+91)
	}
}

func TestParseDeclarations(t *testing.T) {
	cases := []struct {
		lines    []string
		declared bool
		parseOK  bool
	}{
		{[]string{`"profiles.example/dnsid-binding";v="1"`}, true, true},
		{[]string{`profiles-example;v="1"`}, false, true},          // Token: does not declare
		{[]string{`"profiles.example/dnsid-binding";v=1`}, false, true}, // Integer v
		{[]string{`"unterminated`}, false, false},
		{nil, false, true},
	}
	for i, c := range cases {
		d := ParseDeclarations(c.lines)
		if (len(d.Declared) > 0) != c.declared || d.ParseOK != c.parseOK {
			t.Errorf("case %d %q: %+v", i, c.lines, d)
		}
	}
}
