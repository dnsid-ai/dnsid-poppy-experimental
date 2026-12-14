package native

import (
	"sync"
	"time"
)

// Window bounds (SEC §8): now-IatPast <= iat <= now+IatFuture, inclusive.
const (
	IatPast   = 60
	IatFuture = 30
	// ReplayRetention: an entry lives until iat+90 (the full window).
	ReplayRetention = IatPast + IatFuture
	// Quarantine: full window + 1 s for integer-second truncation (F1).
	Quarantine = time.Duration(ReplayRetention+1) * time.Second
)

type replayKey struct{ client, jti string }

// ReplayStore is an atomic, bounded (client_id, jti) store (F1).
type ReplayStore struct {
	mu       sync.Mutex
	m        map[replayKey]int64 // value: expiry (iat + ReplayRetention), wall seconds
	capacity int
}

// NewReplayStore returns a store with the given capacity.
func NewReplayStore(capacity int) *ReplayStore {
	return &ReplayStore{m: map[replayKey]int64{}, capacity: capacity}
}

// Outcome of Consume.
type ReplayOutcome int

const (
	ReplayFresh ReplayOutcome = iota // recorded; first use
	ReplaySeen                       // already recorded: replay
	ReplayFull                       // store full; not recorded
)

// Consume atomically checks and records (client, jti). h is the clock
// high-water mark; only entries with expiry < h are swept, so no unexpired
// entry is ever evicted.
func (s *ReplayStore) Consume(client, jti string, iat, h int64) ReplayOutcome {
	k := replayKey{client, jti}
	s.mu.Lock()
	defer s.mu.Unlock()
	if exp, ok := s.m[k]; ok && exp >= h {
		return ReplaySeen
	}
	if len(s.m) >= s.capacity {
		for kk, exp := range s.m {
			if exp < h {
				delete(s.m, kk)
			}
		}
		if len(s.m) >= s.capacity {
			return ReplayFull
		}
	}
	s.m[k] = iat + ReplayRetention
	return ReplayFresh
}

// Len reports the number of entries (tests).
func (s *ReplayStore) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.m)
}
