package native

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Persistence tests. They complement TestJournalStartupLimits,
// TestJournalBoundedAndFailClosed, TestTombstonePersistence,
// TestClockStatePersistence, TestClockFloorBoundary and
// TestFinalizeConcurrentConflicts (native), and TestRestartContinuesSession /
// TestN29RestartQuarantine (acceptance).

// withSyncDir replaces the directory-sync hook for one test.
func withSyncDir(t *testing.T, f func(string) error) {
	old := syncDir
	syncDir = f
	t.Cleanup(func() { syncDir = old })
}

func TestTruncatedJournalRefusesStart(t *testing.T) {
	k := strings.Repeat("b", 64)
	full := `{"op":"c","k":"` + k + `","t":1}` + "\n" + `{"op":"d","k":"` + k + `","v":"` + k + `"}` + "\n"
	for name, body := range map[string]string{
		"cut mid-record, no newline": full[:len(full)-20],
		"cut mid-record, newline":    full[:len(full)-20] + "\n",
		"blank line":                 full + "\n",
		"NUL bytes (torn write)":     full + "\x00\x00\x00\n",
		"record without op":          `{"k":"` + k + `","t":1}` + "\n",
		"two objects on one line":    `{"op":"e","k":"` + k + `","t":1}{"op":"e","k":"` + k + `","t":1}` + "\n",
	} {
		file := filepath.Join(t.TempDir(), "j.jsonl")
		os.WriteFile(file, []byte(body), 0o600)
		if _, err := OpenSessionStore(cfg(file), 5); err == nil {
			t.Errorf("%s: started", name)
			continue
		}
		t.Logf("ROW persist journal %-28s [PASS] refused to start", name)
	}
	// The complete journal (control) is accepted.
	file := filepath.Join(t.TempDir(), "j.jsonl")
	os.WriteFile(file, []byte(full), 0o600)
	if _, err := OpenSessionStore(cfg(file), 5); err != nil {
		t.Fatalf("control: %v", err)
	}
}

func TestCorruptClockStateRefusesStart(t *testing.T) {
	for name, body := range map[string]string{
		"truncated":      `{"h":17`,
		"empty":          ``,
		"zero":           `{"h":0}`,
		"negative":       `{"h":-5}`,
		"unknown field":  `{"h":5,"x":1}`,
		"oversized":      `{"h":5}` + strings.Repeat(" ", 64),
		"not json":       `h=5`,
		"string value":   `{"h":"5"}`,
	} {
		file := filepath.Join(t.TempDir(), "clock.json")
		os.WriteFile(file, []byte(body), 0o600)
		c := NewClock()
		if err := c.OpenClockState(file); err == nil {
			t.Errorf("%s: started", name)
			continue
		}
		t.Logf("ROW persist clock %-16s [PASS] refused to start", name)
	}
}

func TestDirectorySyncFailure(t *testing.T) {
	boom := errors.New("injected directory sync failure")
	// Startup: journal compaction cannot be made durable → refuse to start.
	withSyncDir(t, func(string) error { return boom })
	if _, err := OpenSessionStore(cfg(filepath.Join(t.TempDir(), "j.jsonl")), 0); err == nil || !errors.Is(err, boom) {
		t.Fatalf("journal startup with failing dir sync: %v", err)
	}
	c := NewClock()
	if err := c.OpenClockState(filepath.Join(t.TempDir(), "clock.json")); err == nil || !errors.Is(err, boom) {
		t.Fatalf("clock startup with failing dir sync: %v", err)
	}
	t.Logf("ROW persist dir-sync failure at startup [PASS] journal and clock refuse to start")

	// Runtime: the clock persists ahead of use; a failing sync makes it unhealthy.
	syncDir = func(string) error { return nil }
	w := int64(1_000_000)
	c = NewClock()
	c.Wall = func() time.Time { return time.Unix(w, 0) }
	if err := c.OpenClockState(filepath.Join(t.TempDir(), "clock.json")); err != nil {
		t.Fatal(err)
	}
	syncDir = func(string) error { return boom }
	for i := 0; i < 2*ClockPersistSlack; i++ {
		w++
		c.Observe()
	}
	if c.Healthy() {
		t.Fatal("clock healthy after failed persistence")
	}
	t.Logf("ROW persist dir-sync failure at runtime (clock) [PASS] Healthy()=false → 503 clock_state_unavailable")

	// Runtime: a journal compaction whose directory sync fails breaks the store.
	syncDir = func(string) error { return nil }
	jc := cfg(filepath.Join(t.TempDir(), "j.jsonl"))
	jc.MaxJournalBytes = 64 * 1024
	s, err := OpenSessionStore(jc, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, f := s.Enter("c", "before", "sub", "", false, 1); f != nil {
		t.Fatal(f)
	}
	// Put the journal at its compaction threshold so the next append compacts.
	s.mu.Lock()
	s.bytes = jc.MaxJournalBytes / 2
	s.mu.Unlock()
	syncDir = func(string) error { return boom }
	_, f := s.Enter("c", "trigger", "sub", "", false, 2)
	if f == nil || f.Reason != "session_store_unavailable" || f.Status != 503 {
		t.Fatalf("store not broken by failed compaction: %+v", f)
	}
	syncDir = func(string) error { return nil }
	if _, f := s.Enter("c", "new", "sub", "", false, 10_000); f == nil || f.Reason != "session_store_unavailable" {
		t.Fatalf("broken store recovered without restart: %+v", f)
	}
	t.Logf("ROW persist dir-sync failure at runtime (journal compaction) [PASS] store broken; later operations 503 session_store_unavailable")
}

func TestJournalWriteFailure(t *testing.T) {
	file := filepath.Join(t.TempDir(), "j.jsonl")
	s, err := OpenSessionStore(cfg(file), 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, f := s.Enter("c", "s1", "sub", "", false, 1); f != nil {
		t.Fatal(f)
	}
	// Replace the append handle with a read-only one: the next write fails.
	ro, _ := os.Open(file)
	s.mu.Lock()
	s.file.Close()
	s.file = ro
	s.mu.Unlock()
	if _, f := s.Enter("c", "s2", "sub", "", false, 2); f == nil || f.Reason != "session_store_unavailable" {
		t.Fatalf("write failure not fail-closed: %+v", f)
	}
	if r, f := s.Finalize("c", "s1", "sub", "decl", 3); f == nil || f.Reason != "session_store_unavailable" {
		t.Fatalf("finalize after write failure: %v %+v", r, f)
	}
	if live, _ := s.Counts(); live != 1 {
		t.Fatalf("failed create took effect in memory: live=%d", live)
	}
	t.Logf("ROW persist journal write failure [PASS] create and finalize fail closed (503); no in-memory effect")
}

func TestCapacityExhaustion(t *testing.T) {
	c := cfg(filepath.Join(t.TempDir(), "j.jsonl"))
	c.MaxLive, c.MaxEnded = 2, 1
	s, err := OpenSessionStore(c, 0)
	if err != nil {
		t.Fatal(err)
	}
	s.Enter("c", "a", "sub", "", false, 1)
	s.Enter("c", "b", "sub", "", false, 1)
	if _, f := s.Enter("c", "x", "sub", "", false, 2); f == nil || f.Reason != "session_store_full" || f.Status != 503 {
		t.Fatalf("live capacity: %+v", f)
	}
	// Ending one fills the tombstone store; the next end cannot be recorded,
	// so that Session stays live (never forgotten) and the new one is refused.
	if err := s.End("c", "a", "sub", 3); err != nil {
		t.Fatal(err)
	}
	if err := s.End("c", "b", "sub", 4); err == nil {
		t.Fatal("end beyond tombstone capacity accepted")
	}
	if _, f := s.Enter("c", "a", "sub", "", false, 5); f == nil || f.Code != "session_ended" {
		t.Fatalf("ended Session restarted: %+v", f)
	}
	if live, ended := s.Counts(); live != 1 || ended != 1 {
		t.Fatalf("counts live=%d ended=%d", live, ended)
	}
	t.Logf("ROW persist capacity exhaustion [PASS] new Session 503 session_store_full; tombstones full → Session kept live, never forgotten")
}

func TestRestartPreservesEndedAndDeclaration(t *testing.T) {
	file := filepath.Join(t.TempDir(), "j.jsonl")
	s, _ := OpenSessionStore(cfg(file), 0)
	s.Enter("c", "ended", "sub", "", false, 1)
	s.End("c", "ended", "sub", 2)
	s.Enter("c", "live", "sub", "", false, 1)
	if r, f := s.Finalize("c", "live", "sub", "decl-A", 3); f != nil || r != DeclSet {
		t.Fatal(r, f)
	}
	s.Close()
	s2, err := OpenSessionStore(cfg(file), 4)
	if err != nil {
		t.Fatal(err)
	}
	if _, f := s2.Enter("c", "ended", "sub", "", false, 5); f == nil || f.Code != "session_ended" {
		t.Fatalf("ended Session not preserved: %+v", f)
	}
	s2.Enter("c", "live", "sub", "", false, 5)
	if r, _ := s2.Finalize("c", "live", "sub", "decl-B", 6); r != DeclDifferent {
		t.Fatalf("declaration restriction lost across restart: %v", r)
	}
	if r, _ := s2.Finalize("c", "live", "sub", "decl-A", 7); r != DeclEqual {
		t.Fatalf("original declaration: %v", r)
	}
	t.Logf("ROW persist restart [PASS] ended Session stays ended; declaration restriction preserved (different → inconsistent)")
}

// ---- Recreation of a forgotten Session key is recoverable ----

const reuseClient, reuseSub = "https://agent.b02.test/agent.json", "usr_1"

func reuseCfg(file string, maxLive, maxEnded int) SessionConfig {
	return SessionConfig{MaxLive: maxLive, MaxEnded: maxEnded, IdleSeconds: 10, LifetimeSeconds: 10, TombstoneSeconds: 20, JournalFile: file}
}

func reuseEnter(t *testing.T, s *SessionStore, sid string, h int64) (bool, *Failure) {
	t.Helper()
	return s.Enter(reuseClient, sid, reuseSub, "", false, h)
}

// forgetAUnderEndedPressure: A created (1000) and ended (1011); B created
// (1040) and ended (1051), which with MaxEnded=1 forgets A's tombstone.
func forgetAUnderEndedPressure(t *testing.T, s *SessionStore) {
	t.Helper()
	reuseEnter(t, s, "sidA", 1000)
	reuseEnter(t, s, "sidA", 1011)
	reuseEnter(t, s, "sidB", 1040)
	reuseEnter(t, s, "sidB", 1051)
	if _, ok := s.forgotten[sessionKey(reuseClient, "sidA", reuseSub)]; !ok {
		t.Fatal("precondition: A's tombstone was not forgotten")
	}
}

func TestJournalReuseAfterForgetRestarts(t *testing.T) {
	// journal-1: create → end → forget (MaxEnded pressure) → reuse → restart.
	file := filepath.Join(t.TempDir(), "j.jsonl")
	s, err := OpenSessionStore(reuseCfg(file, 4, 1), 1000)
	if err != nil {
		t.Fatal(err)
	}
	forgetAUnderEndedPressure(t, s)
	if c, f := reuseEnter(t, s, "sidA", 1052); !c || f != nil {
		t.Fatalf("reuse: created=%v %+v", c, f)
	}
	if n := len(s.forgotten); n != 0 {
		t.Fatalf("forgotten set not cleared by the compaction: %d", n)
	}
	s.Close()
	s2, err := OpenSessionStore(reuseCfg(file, 4, 1), 1053)
	if err != nil {
		t.Fatalf("journal-1 restart refused: %v", err)
	}
	if c, f := reuseEnter(t, s2, "sidA", 1054); c || f != nil {
		t.Fatalf("A after restart: created=%v %+v (want continued)", c, f)
	}
	if _, f := reuseEnter(t, s2, "sidB", 1054); f == nil || f.Code != "session_ended" {
		t.Fatalf("B after restart: %+v (want session_ended)", f)
	}
	t.Logf("ROW journal-1 reuse after forget, restart [PASS] restart ok; A live; B session_ended")

	// journal-2: A ends again, then restart.
	// At 1075 A is past its lifetime (created 1052) and B's tombstone (1051)
	// is past retention, so ending A forgets B and records A's end.
	if _, f := reuseEnter(t, s2, "sidA", 1075); f == nil || f.Code != "session_ended" {
		t.Fatalf("A at 1075: %+v", f)
	}
	s2.Close()
	s3, err := OpenSessionStore(reuseCfg(file, 4, 1), 1076)
	if err != nil {
		t.Fatalf("journal-2 restart refused: %v", err)
	}
	if _, f := reuseEnter(t, s3, "sidA", 1077); f == nil || f.Code != "session_ended" {
		t.Fatalf("A after second end: %+v", f)
	}
	t.Logf("ROW journal-2 second end of the recreated Session, restart [PASS] A session_ended")
}

func TestJournalForgetUnderLivePressure(t *testing.T) {
	// journal-3: the tombstone is forgotten by sweep() when MaxLive is reached.
	file := filepath.Join(t.TempDir(), "j.jsonl")
	s, _ := OpenSessionStore(reuseCfg(file, 2, 10), 1000)
	reuseEnter(t, s, "sidA", 1000)
	reuseEnter(t, s, "sidA", 1011) // A ended at 1011
	reuseEnter(t, s, "sidB", 1040)
	reuseEnter(t, s, "sidC", 1040) // live = {B, C}: full
	reuseEnter(t, s, "sidD", 1052) // sweep: A forgotten (1011+20 < 1052); B, C idle → ended; D created
	if c, f := reuseEnter(t, s, "sidA", 1053); !c || f != nil {
		t.Fatalf("reuse: created=%v %+v", c, f)
	}
	s.Close()
	if _, err := OpenSessionStore(reuseCfg(file, 2, 10), 1054); err != nil {
		t.Fatalf("journal-3 restart refused: %v", err)
	}
	t.Logf("ROW journal-3 forget via MaxLive sweep, reuse, restart [PASS]")
}

func TestJournalRecreateCompactionFailureFailsClosed(t *testing.T) {
	// journal-4: the compaction before recreation fails → 503, store broken, no "c" appended.
	file := filepath.Join(t.TempDir(), "j.jsonl")
	s, _ := OpenSessionStore(reuseCfg(file, 4, 1), 1000)
	forgetAUnderEndedPressure(t, s)
	withSyncDir(t, func(string) error { return errors.New("injected directory sync failure") })
	c, f := reuseEnter(t, s, "sidA", 1052)
	if c || f == nil || f.Status != 503 || f.Reason != "session_store_unavailable" {
		t.Fatalf("got created=%v %+v; want 503 session_store_unavailable", c, f)
	}
	if _, f2 := reuseEnter(t, s, "sidZ", 1053); f2 == nil || f2.Status != 503 {
		t.Fatalf("store not broken: %+v", f2)
	}
	s.Close()
	b, _ := os.ReadFile(file)
	ka := sessionKey(reuseClient, "sidA", reuseSub)
	if strings.Count(string(b), `"op":"c","k":"`+ka) != 0 {
		t.Fatalf("a create record for A was written: %s", b)
	}
	withSyncDir(t, func(string) error { return nil })
	s2, err := OpenSessionStore(reuseCfg(file, 4, 1), 1054)
	if err != nil {
		t.Fatalf("restart after failure: %v", err)
	}
	if l, _ := s2.Counts(); l != 0 {
		t.Fatalf("live after restart %d, want 0", l)
	}
	t.Logf("ROW journal-4 compaction failure before recreation [PASS] 503, store broken, no create record, restart ok")
}

func TestJournalNoResurrectionAndStrictReplay(t *testing.T) {
	// journal-5: within retention an ended Session is never recreated.
	file := filepath.Join(t.TempDir(), "j.jsonl")
	s, _ := OpenSessionStore(reuseCfg(file, 4, 10), 1000)
	reuseEnter(t, s, "sidA", 1000)
	reuseEnter(t, s, "sidA", 1011)
	for _, h := range []int64{1012, 1031} {
		if _, f := reuseEnter(t, s, "sidA", h); f == nil || f.Code != "session_ended" {
			t.Fatalf("t=%d: %+v (want session_ended)", h, f)
		}
	}
	s.Close()
	t.Logf("ROW journal-5 no resurrection within retention [PASS]")
	// journal-9: inconsistent journals are still refused (strict replay unchanged).
	k := strings.Repeat("a", 64)
	for name, body := range map[string]string{
		"c after e (hand-written)": `{"op":"c","k":"` + k + `","t":1}` + "\n" + `{"op":"e","k":"` + k + `","t":2}` + "\n" + `{"op":"c","k":"` + k + `","t":3}` + "\n",
		"d without c":              `{"op":"d","k":"` + k + `","v":"` + k + `"}` + "\n",
	} {
		f := filepath.Join(t.TempDir(), "j.jsonl")
		os.WriteFile(f, []byte(body), 0o600)
		if _, err := OpenSessionStore(cfg(f), 5); err == nil || !strings.Contains(err.Error(), "inconsistent") {
			t.Errorf("journal-9 %s: %v", name, err)
		}
	}
	t.Logf("ROW journal-9 inconsistent journals still refused [PASS]")
	// journal-7: a journal in the baseline format loads (no format change).
	f := filepath.Join(t.TempDir(), "j.jsonl")
	k2 := strings.Repeat("b", 64)
	os.WriteFile(f, []byte(`{"op":"e","k":"`+k+`","t":4}`+"\n"+`{"op":"c","k":"`+k2+`","t":5}`+"\n"+`{"op":"d","k":"`+k2+`","v":"`+k+`"}`+"\n"), 0o600)
	if _, err := OpenSessionStore(cfg(f), 6); err != nil {
		t.Fatalf("journal-7: %v", err)
	}
	t.Logf("ROW journal-7 baseline-format journal loads [PASS]")
}

// TestJournalBoundedReuseCycles: repeated forget/reuse cycles with restarts keep
// the journal, the forgotten set and the stores within their bounds.
func TestJournalBoundedReuseCycles(t *testing.T) {
	file := filepath.Join(t.TempDir(), "j.jsonl")
	conf := reuseCfg(file, 4, 2)
	conf.MaxJournalBytes = 64 << 10
	h := int64(1000)
	s, err := OpenSessionStore(conf, h)
	if err != nil {
		t.Fatal(err)
	}
	maxForgotten, maxBytes, compactions, recreated := 0, int64(0), 0, 0
	outcomes := map[string]int{}
	for i := 0; i < 300; i++ {
		sid := fmt.Sprintf("sid%d", i%3) // identifiers are reused continually
		_, wasForgotten := s.forgotten[sessionKey(reuseClient, sid, reuseSub)]
		c, f := s.Enter(reuseClient, sid, reuseSub, "", false, h)
		switch {
		case f != nil && f.Reason == "session_store_unavailable":
			t.Fatalf("cycle %d: persistence failure %+v", i, f)
		case f != nil:
			outcomes[f.Reason]++ // documented capacity / lifecycle outcomes
		case c:
			outcomes["created"]++
			if wasForgotten {
				recreated++
			}
		default:
			outcomes["continued"]++
		}
		recs, by := s.JournalStats()
		if by > maxBytes {
			maxBytes = by
		}
		if recs <= 2 {
			compactions++
		}
		if n := len(s.forgotten); n > maxForgotten {
			maxForgotten = n
		}
		if int64(len(s.forgotten)) > recs { // each forgotten key has an "e" record in the current file
			t.Fatalf("cycle %d: forgotten set %d exceeds journal records %d", i, len(s.forgotten), recs)
		}
		if l, e := s.Counts(); l > conf.MaxLive || e > conf.MaxEnded {
			t.Fatalf("cycle %d: counts %d/%d over capacity", i, l, e)
		}
		h += 7
		if i%25 == 24 { // restart
			s.Close()
			if s, err = OpenSessionStore(conf, h); err != nil {
				t.Fatalf("restart after cycle %d: %v", i, err)
			}
		}
	}
	if maxBytes > conf.MaxJournalBytes/2 {
		t.Fatalf("journal grew to %d bytes", maxBytes)
	}
	if recreated == 0 {
		t.Fatalf("no forgotten identifier was re-created (test did not exercise identifier reuse): %v", outcomes)
	}
	t.Logf("ROW journal bounded reuse cycles [PASS] 300 requests, 12 restarts all ok, %d re-creations of forgotten identifiers, outcomes %v, max journal %d B (half-bound %d), max forgotten set %d, journal compacted states observed %d", recreated, outcomes, maxBytes, conf.MaxJournalBytes/2, maxForgotten, compactions)
}

// ---- Idle reset after restart: documented limitation, behaviour unchanged ----

// TestIdleResetAfterRestart: a restored live Session's idle window
// restarts at the load-time H (documented limitation); its absolute lifetime does not.
func TestIdleResetAfterRestart(t *testing.T) {
	file := filepath.Join(t.TempDir(), "j.jsonl")
	conf := SessionConfig{MaxLive: 10, MaxEnded: 10, IdleSeconds: 10, LifetimeSeconds: 100, TombstoneSeconds: 1000, JournalFile: file}
	s, _ := OpenSessionStore(conf, 1000)
	s.Enter("c", "sid", "u", "", false, 1000) // lastSeen 1000; idle would end it after 1010
	s.Close()
	s2, _ := OpenSessionStore(conf, 1008) // restart: lastSeen := 1008
	if c, f := s2.Enter("c", "sid", "u", "", false, 1015); c || f != nil {
		t.Fatalf("idle reset: at 1015 (idle since 1000 > 10 s, since restart 7 s) got created=%v %+v; want continued", c, f)
	}
	if _, f := s2.Enter("c", "sid", "u", "", false, 1026); f == nil || f.Code != "session_ended" {
		t.Fatalf("idle after the restored window: %+v", f)
	}
	s2.Close()
	// Absolute lifetime is not extended by a restart.
	file2 := filepath.Join(t.TempDir(), "j.jsonl")
	conf.JournalFile = file2
	s3, _ := OpenSessionStore(conf, 1000)
	s3.Enter("c", "sid", "u", "", false, 1000)
	s3.Close()
	s4, _ := OpenSessionStore(conf, 1095)
	if _, f := s4.Enter("c", "sid", "u", "", false, 1100); f == nil || f.Code != "session_ended" {
		t.Fatalf("lifetime after restart: %+v", f)
	}
	t.Logf("ROW idle timer resets at restart; absolute lifetime not extended [PASS] (behaviour unchanged)")
}
