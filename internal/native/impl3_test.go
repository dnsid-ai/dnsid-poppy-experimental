package native

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/testpa"
)

// ---- Delegation future bound uses the current time ----

func (w *implWorld) dlgAt(iat int64) (*testpa.Key, string) {
	s := testpa.NewES256("impl-session")
	return s, w.delegation(s, iat, iat+3600)
}

// raiseHighWater makes H = now+ahead, then steps the wall clock back to now.
func (w *implWorld) raiseHighWater(ahead int64) {
	now := w.wall.Load()
	w.setWall(now + ahead)
	w.clock.Observe()
	w.setWall(now)
}

func TestFutureBoundUsesCurrentTime(t *testing.T) {
	for _, ahead := range []int64{0, 30, 60, 90} {
		t.Run(fmt.Sprintf("H=now+%d", ahead), func(t *testing.T) {
			w := newImplWorld(t, 10)
			w.raiseHighWater(ahead)
			now := w.wall.Load()
			_, h := w.clock.Observe()
			sessIat := h - IatPast // inside both bounds for every case here
			if sessIat < now {
				sessIat = now
			}
			s, dlg := w.dlgAt(now + IatFuture + 1)
			_, f := w.v.Verify(context.Background(), w.request(s, dlg, sessIat))
			wantReason(t, f, 400, "delegation_iat_future")
			s, dlg = w.dlgAt(now + IatFuture) // the documented boundary is inclusive
			w.accept(t, w.request(s, dlg, sessIat))
		})
	}
}

func TestFutureBoundRestartFloorDoesNotWiden(t *testing.T) {
	w := newImplWorld(t, 10)
	file := filepath.Join(t.TempDir(), "clock.json")
	if err := os.WriteFile(file, []byte(fmt.Sprintf(`{"h":%d}`, implT0-10)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := w.clock.OpenClockState(file); err != nil {
		t.Fatal(err)
	}
	now := w.wall.Load()
	_, h := w.clock.Observe()
	if h != implT0-10+ClockPersistSlack+91 {
		t.Fatalf("restart floor %d", h)
	}
	sessIat := h - IatPast // = now+26: inside the Session window
	s, dlg := w.dlgAt(now + IatFuture + 1)
	_, f := w.v.Verify(context.Background(), w.request(s, dlg, sessIat))
	wantReason(t, f, 400, "delegation_iat_future")
	s, dlg = w.dlgAt(now + IatFuture)
	w.accept(t, w.request(s, dlg, sessIat))
}

// TestFutureBoundCachedDelegationAfterBackwardStep: a delegation verified and
// cached before a backward clock step is judged again against the current
// time when it is reused.
func TestFutureBoundCachedDelegationAfterBackwardStep(t *testing.T) {
	w := newImplWorld(t, 10)
	w.setWall(implT0 + 20)
	s, dlg := w.dlgAt(implT0 + 50) // = now+30 at T0+20: accepted and cached
	w.accept(t, w.request(s, dlg, implT0+20))
	w.setWall(implT0) // backward step of 20 s; H stays T0+20
	_, f := w.v.Verify(context.Background(), w.request(s, dlg, implT0))
	wantReason(t, f, 400, "delegation_iat_future")
}

func TestFutureBoundClockAndReplayProtectionsIntact(t *testing.T) {
	t.Run("clock_regression", func(t *testing.T) {
		w := newImplWorld(t, 10)
		w.raiseHighWater(100) // now+30 < H-60
		now := w.wall.Load()
		s, dlg := w.dlgAt(now)
		_, f := w.v.Verify(context.Background(), w.request(s, dlg, now))
		wantReason(t, f, 400, "clock_regression")
	})
	t.Run("session_iat_below_high_water", func(t *testing.T) {
		w := newImplWorld(t, 10)
		w.raiseHighWater(20)
		now := w.wall.Load()
		s, dlg := w.dlgAt(now)
		_, f := w.v.Verify(context.Background(), w.request(s, dlg, now+20-IatPast-1))
		wantReason(t, f, 400, "session_iat")
	})
	t.Run("delegation_exp_against_high_water", func(t *testing.T) {
		w := newImplWorld(t, 10)
		w.raiseHighWater(20)
		now := w.wall.Load()
		s := testpa.NewES256("impl-session")
		dlg := w.delegation(s, now-100, now+10) // unexpired at now, expired at H
		_, f := w.v.Verify(context.Background(), w.request(s, dlg, now))
		wantReason(t, f, 400, "delegation_exp")
	})
	t.Run("replay", func(t *testing.T) {
		w := newImplWorld(t, 10)
		r := w.valid()
		w.accept(t, r)
		_, f := w.v.Verify(context.Background(), r)
		wantReason(t, f, 400, "replay")
	})
}
