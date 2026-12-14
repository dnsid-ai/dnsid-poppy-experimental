package native

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// ---- Clock persistence failure fails closed, early ----

// TestClockPersistenceFailureEarly503 drives a real persistence failure
// (the state file's directory disappears) and checks the documented
// ordering: 503 clock_state_unavailable, no outbound fetch, no jti consumed,
// even for a request that would later fail a native check.
func TestClockPersistenceFailureEarly503(t *testing.T) {
	w := newImplWorld(t, 10)
	dir := t.TempDir()
	if err := w.clock.OpenClockState(filepath.Join(dir, "clock.json")); err != nil {
		t.Fatal(err)
	}
	good := w.valid()
	bad := w.valid()
	bad.Session[0] = bad.Session[0][:len(bad.Session[0])-2] + "AA" // corrupt Session signature
	gone := filepath.Join(dir, "gone")
	w.clock.mu.Lock()
	w.clock.file = filepath.Join(gone, "clock.json") // directory does not exist: the next persist fails
	w.clock.mu.Unlock()
	w.advance(ClockPersistSlack*time.Second + time.Second) // forces a persist on the next Observe
	for name, r := range map[string]Request{"valid": good, "bad-signature": bad} {
		_, f := w.v.Verify(context.Background(), r)
		wantReason(t, f, 503, "clock_state_unavailable")
		if f.RetryAfter != 5 {
			t.Fatalf("%s: Retry-After %d, want 5", name, f.RetryAfter)
		}
	}
	if w.clock.Healthy() {
		t.Fatal("clock reports healthy after a persistence failure")
	}
	if n := w.f.count(w.agent.ClientID) + w.f.count(w.agent.JWKSURI); n != 0 {
		t.Fatalf("outbound fetches %d, want 0", n)
	}
	if n := w.replay.Len(); n != 0 {
		t.Fatalf("replay entries %d, want 0 (no jti consumed)", n)
	}
	if _, err := os.Stat(gone); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("test precondition: %v", err)
	}
}
