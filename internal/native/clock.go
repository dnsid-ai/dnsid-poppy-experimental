package native

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// ClockPersistSlack bounds how far the in-use high-water mark may run ahead of
// the persisted one (IR-5).
const ClockPersistSlack = 5

// Clock supplies wall time (integer Unix seconds, with a high-water mark for
// backward steps; SEC §8) and monotonic time since process start.
//
// IR-5: with a state file the high-water mark survives restarts. At startup
// it is raised to persisted+ClockPersistSlack+Quarantine, so a JWT accepted
// before the restart (iat ≤ old mark + 30) is outside the window afterwards
// even if the host clock stepped back. While the wall clock is behind that
// mark the window check fails closed (clock_regression). Without a state file
// (tests) the mark is process-local and restart safety relies on a stable
// host clock plus the 91 s quarantine.
type Clock struct {
	Wall      func() time.Time     // default time.Now
	Mono      func() time.Duration // default: time.Since(start), monotonic
	mu        sync.Mutex
	hwm       int64
	start     time.Time
	file      string
	persisted int64
	broken    bool
}

// NewClock returns a real clock without persistence.
func NewClock() *Clock {
	c := &Clock{start: time.Now()}
	c.Wall = time.Now
	c.Mono = func() time.Duration { return time.Since(c.start) }
	return c
}

type clockState struct {
	H int64 `json:"h"`
}

// OpenClockState attaches a state file. It must be called before use. A
// corrupt file refuses startup; a missing file is a first start.
func (c *Clock) OpenClockState(file string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.file = file
	now := c.Wall().Unix()
	b, err := os.ReadFile(file)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return fmt.Errorf("clock state: %w", err)
	default:
		var st clockState
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&st); err != nil || st.H <= 0 || len(b) > 64 {
			return errors.New("clock state corrupt; refusing to start")
		}
		floor := st.H + ClockPersistSlack + int64(Quarantine/time.Second)
		if floor > c.hwm {
			c.hwm = floor
		}
	}
	if now > c.hwm {
		c.hwm = now
	}
	return c.writeLocked(c.hwm)
}

func (c *Clock) writeLocked(h int64) error {
	dir := filepath.Dir(c.file)
	tmp, err := os.CreateTemp(dir, ".clock-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	b, _ := json.Marshal(clockState{H: h})
	_, werr := tmp.Write(b)
	if werr == nil {
		werr = tmp.Chmod(0o600)
	}
	if werr == nil {
		werr = tmp.Sync()
	}
	cerr := tmp.Close()
	if werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Rename(name, c.file)
	}
	if werr != nil {
		os.Remove(name)
		return werr
	}
	// 3D (C4-IR-5): the rename is durable only after the directory is
	// synced; a failure is a persistence failure (fail closed).
	if err := syncDir(dir); err != nil {
		return fmt.Errorf("clock state: directory sync: %w", err)
	}
	c.persisted = h
	return nil
}

// Observe returns (now, H): now = floor(wall seconds), H = max(now, every
// previously observed now, and the startup floor). H never decreases. With a
// state file, H is persisted before it runs more than ClockPersistSlack ahead
// of the persisted value; a persistence failure makes Healthy false.
func (c *Clock) Observe() (now, h int64) {
	now = c.Wall().Unix()
	c.mu.Lock()
	defer c.mu.Unlock()
	if now > c.hwm {
		if c.file != "" && !c.broken && now > c.persisted+ClockPersistSlack {
			if err := c.writeLocked(now); err != nil {
				c.broken = true
			}
		}
		c.hwm = now
	}
	return now, c.hwm
}

// Healthy reports whether the clock state can be persisted (fail closed when
// not: restart safety would otherwise be lost silently).
func (c *Clock) Healthy() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return !c.broken
}

// HighWater returns the current mark (tests).
func (c *Clock) HighWater() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hwm
}
