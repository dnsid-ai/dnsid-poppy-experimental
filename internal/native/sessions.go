package native

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sync"
)

// SessionConfig bounds Session state (SEC §15, F3; IR-2, IR-3).
type SessionConfig struct {
	MaxLive, MaxEnded int
	IdleSeconds       int64 // an idle live Session ENDS (it is never silently forgotten)
	LifetimeSeconds   int64 // absolute lifetime; then the Session ends
	TombstoneSeconds  int64 // ended-Session retention (then forgotten; documented)
	// JournalFile persists live and ended Sessions (write-ahead, fsync). Empty
	// means memory only (tests); a restart then forgets every Session.
	JournalFile     string
	MaxJournalBytes int64 // hard bound on the journal file (default 32 MiB)
}

// maxRecordBytes bounds one journal line. Keys, agent IDs and declarations are
// stored as SHA-256 hex, so a record is at most ~200 bytes.
const maxRecordBytes = 256

// DefaultMaxJournalBytes is the journal size bound when none is configured.
const DefaultMaxJournalBytes = 32 << 20

type liveSession struct {
	created, lastSeen int64
	agentHash         string // SHA-256 of agent_id ("" when absent)
	hasAgent          bool
	declHash          string // SHA-256 of the canonical declaration
	declSet           bool
}

// SessionStore holds live and ended Sessions, persisted in a bounded journal.
type SessionStore struct {
	cfg     SessionConfig
	mu      sync.Mutex
	live    map[string]*liveSession
	ended   map[string]int64 // key -> ended at
	file    *os.File
	records int64 // journal records in the current file
	bytes   int64 // journal bytes in the current file
	broken  bool  // a persistence failure occurred: fail closed until restart
	// forgotten holds keys whose tombstone was forgotten (retention passed)
	// since the journal file was last compacted: their "e" record is still in
	// the file. Re-creating one first compacts the journal, so replay never
	// sees "c" after "e" for the same key (B-02). Bounded by the "e" records in
	// the current file; cleared by every successful compaction.
	forgotten map[string]struct{}
}

func sessionKey(client, sid, sub string) string {
	return hashHex(fmt.Sprintf("%d:%s|%d:%s|%d:%s", len(client), client, len(sid), sid, len(sub), sub))
}

func hashHex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// jrec is one journal record. Op: "c" create, "d" declaration set, "e" end.
type jrec struct {
	Op string `json:"op"`
	K  string `json:"k"`
	T  int64  `json:"t,omitempty"`
	A  string `json:"a,omitempty"`
	HA bool   `json:"ha,omitempty"`
	V  string `json:"v,omitempty"`
}

var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

var errStoreUnavailable = errors.New("session store persistence unavailable")

// OpenSessionStore validates the configuration, loads the journal (refusing to
// start if it is unreadable, corrupt, inconsistent or beyond the startup
// limits), applies lifetime and retention at h, and rewrites it compactly.
func OpenSessionStore(cfg SessionConfig, h int64) (*SessionStore, error) {
	if cfg.MaxJournalBytes == 0 {
		cfg.MaxJournalBytes = DefaultMaxJournalBytes
	}
	if cfg.MaxLive <= 0 || cfg.MaxEnded <= 0 || cfg.IdleSeconds <= 0 || cfg.LifetimeSeconds <= 0 || cfg.TombstoneSeconds <= 0 {
		return nil, errors.New("session config: all bounds must be positive")
	}
	// A full compacted journal (two records per live Session, one per ended
	// Session) must fit in half the bound, so compaction always succeeds.
	if need := int64(2*cfg.MaxLive+cfg.MaxEnded) * maxRecordBytes; need > cfg.MaxJournalBytes/2 {
		return nil, fmt.Errorf("session config: capacities need %d journal bytes; bound %d is too small", need*2, cfg.MaxJournalBytes)
	}
	s := &SessionStore{cfg: cfg, live: map[string]*liveSession{}, ended: map[string]int64{}, forgotten: map[string]struct{}{}}
	if cfg.JournalFile == "" {
		return s, nil
	}
	if err := s.load(h); err != nil {
		return nil, err
	}
	if err := s.compact(); err != nil {
		return nil, fmt.Errorf("session journal: %w", err)
	}
	return s, nil
}

func (s *SessionStore) load(h int64) error {
	f, err := os.Open(s.cfg.JournalFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("session journal: %w", err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if st.Size() > s.cfg.MaxJournalBytes {
		return fmt.Errorf("session journal %d bytes exceeds the %d-byte startup limit; refusing to start", st.Size(), s.cfg.MaxJournalBytes)
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, maxRecordBytes), maxRecordBytes)
	n := 0
	for sc.Scan() {
		n++
		var r jrec
		dec := json.NewDecoder(bytes.NewReader(sc.Bytes()))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&r); err != nil || dec.More() || !hex64.MatchString(r.K) {
			return fmt.Errorf("session journal corrupt at record %d; refusing to start", n)
		}
		_, isEnded := s.ended[r.K]
		ls, isLive := s.live[r.K]
		switch {
		case r.Op == "c" && !isEnded && !isLive && (r.A == "" || hex64.MatchString(r.A)):
			s.live[r.K] = &liveSession{created: r.T, lastSeen: h, agentHash: r.A, hasAgent: r.HA}
		case r.Op == "d" && isLive && !ls.declSet && hex64.MatchString(r.V):
			ls.declHash, ls.declSet = r.V, true
		case r.Op == "e" && !isEnded:
			delete(s.live, r.K)
			s.ended[r.K] = r.T
		default:
			return fmt.Errorf("session journal inconsistent at record %d (op %q); refusing to start", n, r.Op)
		}
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("session journal unreadable (%v); refusing to start", err)
	}
	// Apply retention and lifetime at h. Lifetime-expired live Sessions end
	// now; they are never resurrected or forgotten (IR-2).
	for k, t := range s.ended {
		if t+s.cfg.TombstoneSeconds < h {
			delete(s.ended, k)
		}
	}
	for k, ls := range s.live {
		if ls.created+s.cfg.LifetimeSeconds <= h {
			delete(s.live, k)
			s.ended[k] = h
		}
	}
	if len(s.live) > s.cfg.MaxLive || len(s.ended) > s.cfg.MaxEnded {
		return fmt.Errorf("session journal holds %d live / %d ended Sessions, above the configured capacity %d / %d; refusing to start (no Session is dropped)",
			len(s.live), len(s.ended), s.cfg.MaxLive, s.cfg.MaxEnded)
	}
	return nil
}

// syncDir makes a completed rename in dir durable (fsync of the directory).
// It is a variable only so tests can inject a failure.
var syncDir = func(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	serr := d.Sync()
	cerr := d.Close()
	if serr != nil {
		return serr
	}
	return cerr
}

// compact writes the current state to a new file and atomically replaces the
// journal (temp file 0600, fsync, rename, directory fsync).
func (s *SessionStore) compact() error {
	if s.cfg.JournalFile == "" {
		return nil
	}
	dir := filepath.Dir(s.cfg.JournalFile)
	tmp, err := os.CreateTemp(dir, ".journal-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	done := false
	defer func() {
		if !done {
			tmp.Close()
			os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return err
	}
	w := bufio.NewWriter(tmp)
	var n, nb int64
	put := func(r jrec) error {
		b, _ := json.Marshal(r)
		n++
		nb += int64(len(b)) + 1
		_, err := w.Write(append(b, '\n'))
		return err
	}
	for k, t := range s.ended {
		if err := put(jrec{Op: "e", K: k, T: t}); err != nil {
			return err
		}
	}
	for k, ls := range s.live {
		if err := put(jrec{Op: "c", K: k, T: ls.created, A: ls.agentHash, HA: ls.hasAgent}); err != nil {
			return err
		}
		if ls.declSet {
			if err := put(jrec{Op: "d", K: k, V: ls.declHash}); err != nil {
				return err
			}
		}
	}
	if err := w.Flush(); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, s.cfg.JournalFile); err != nil {
		return err
	}
	done = true
	// 3D (C4-IR-5): directory sync errors are persistence failures. The
	// callers mark the store broken (runtime) or refuse to start (startup).
	if err := syncDir(dir); err != nil {
		return fmt.Errorf("directory sync: %w", err)
	}
	f, err := os.OpenFile(s.cfg.JournalFile, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	if s.file != nil {
		s.file.Close()
	}
	s.file, s.records, s.bytes = f, n, nb
	s.forgotten = map[string]struct{}{} // the new file holds no forgotten tombstone
	return nil
}

// persist appends one record (write-ahead) and fsyncs. Any failure marks the
// store broken: every later state-changing operation fails closed (IR-3).
func (s *SessionStore) persist(r jrec) error {
	if s.broken {
		return errStoreUnavailable
	}
	if s.cfg.JournalFile == "" {
		return nil
	}
	if s.file == nil { // closed
		s.broken = true
		return errStoreUnavailable
	}
	b, _ := json.Marshal(r)
	if s.bytes+int64(len(b))+1 > s.cfg.MaxJournalBytes/2 || s.records > int64(2*(len(s.live)+len(s.ended))+1024) {
		if err := s.compact(); err != nil {
			s.broken = true
			return errStoreUnavailable
		}
	}
	if s.bytes+int64(len(b))+1 > s.cfg.MaxJournalBytes {
		s.broken = true
		return errStoreUnavailable
	}
	if _, err := s.file.Write(append(b, '\n')); err != nil {
		s.broken = true
		return errStoreUnavailable
	}
	if err := s.file.Sync(); err != nil {
		s.broken = true
		return errStoreUnavailable
	}
	s.records++
	s.bytes += int64(len(b)) + 1
	return nil
}

// Close closes the journal. Later state changes fail closed.
func (s *SessionStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.file != nil {
		err := s.file.Close()
		s.file = nil
		return err
	}
	return nil
}

func storeUnavailable() *Failure { return unavailable("session_store_unavailable", 5) }

// sweep ends live Sessions past their lifetime or idle limit (never forgets
// them) and forgets ended Sessions past retention.
func (s *SessionStore) sweep(h int64) {
	s.sweepEnded(h)
	for k, ls := range s.live {
		if ls.created+s.cfg.LifetimeSeconds <= h || ls.lastSeen+s.cfg.IdleSeconds < h {
			_ = s.endLocked(k, h) // full or failed: stays live, and Enter refuses it
		}
	}
}

func (s *SessionStore) sweepEnded(h int64) {
	for k, t := range s.ended {
		if t+s.cfg.TombstoneSeconds < h {
			delete(s.ended, k) // documented forgetting after retention (SEC §15)
			if s.cfg.JournalFile != "" {
				s.forgotten[k] = struct{}{}
			}
		}
	}
}

var errTombstonesFull = errors.New("tombstone store full")

func (s *SessionStore) endLocked(k string, h int64) error {
	if len(s.ended) >= s.cfg.MaxEnded {
		s.sweepEnded(h)
		if len(s.ended) >= s.cfg.MaxEnded {
			return errTombstonesFull
		}
	}
	if err := s.persist(jrec{Op: "e", K: k, T: h}); err != nil {
		return err
	}
	s.ended[k] = h
	delete(s.live, k)
	return nil
}

func endFailure(err error) *Failure {
	if errors.Is(err, errTombstonesFull) {
		return unavailable("tombstone_store_full", 1)
	}
	return storeUnavailable()
}

// liveOrEnd returns the live Session for k at h (nil if unknown), ending it
// first if its lifetime or idle limit has passed. A failure means the Session
// is ended, or could not be recorded as ended.
func (s *SessionStore) liveOrEnd(k string, h int64) (*liveSession, *Failure) {
	if _, ok := s.ended[k]; ok {
		return nil, fail(400, "session_ended", "session_ended")
	}
	ls, ok := s.live[k]
	if !ok {
		return nil, nil
	}
	if ls.created+s.cfg.LifetimeSeconds <= h || ls.lastSeen+s.cfg.IdleSeconds < h {
		// IR-2: lifetime or idle limit reached. The Session ends; the same sid
		// can never start again with a fresh lifetime or declaration.
		if err := s.endLocked(k, h); err != nil {
			return nil, endFailure(err)
		}
		return nil, fail(400, "session_ended", "session_ended")
	}
	return ls, nil
}

// Enter performs spec 5.3 step 4: look up or start the Session, and check
// ended Sessions. It returns (created, failure).
func (s *SessionStore) Enter(client, sid, sub, agentID string, hasAgent bool, h int64) (bool, *Failure) {
	k := sessionKey(client, sid, sub)
	ah := ""
	if hasAgent {
		ah = hashHex(agentID)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.broken {
		return false, storeUnavailable()
	}
	ls, f := s.liveOrEnd(k, h)
	if f != nil {
		return false, f
	}
	if ls != nil {
		if ls.hasAgent != hasAgent || ls.agentHash != ah {
			return false, fail(400, "invalid_session", "agent_id_changed")
		}
		ls.lastSeen = h
		return false, nil
	}
	if len(s.live) >= s.cfg.MaxLive {
		s.sweep(h)
		if s.broken {
			return false, storeUnavailable()
		}
		if len(s.live) >= s.cfg.MaxLive {
			return false, unavailable("session_store_full", 1)
		}
	}
	if _, ok := s.forgotten[k]; ok {
		// B-02: the journal still holds this key's old "e" record. Compact
		// first (atomic rewrite without it); a failure is a persistence failure.
		if err := s.compact(); err != nil {
			s.broken = true
			return false, storeUnavailable()
		}
	}
	if err := s.persist(jrec{Op: "c", K: k, T: h, A: ah, HA: hasAgent}); err != nil {
		return false, storeUnavailable()
	}
	s.live[k] = &liveSession{created: h, lastSeen: h, agentHash: ah, hasAgent: hasAgent}
	return true, nil
}

// End ends a live Session (Company decision; tests and lifetime policy).
func (s *SessionStore) End(client, sid, sub string, h int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.endLocked(sessionKey(client, sid, sub), h)
}

// DeclarationResult of a declaration check or the final transition.
type DeclarationResult string

const (
	DeclSet       DeclarationResult = "set"
	DeclEqual     DeclarationResult = "equal"
	DeclDifferent DeclarationResult = "inconsistent"
	DeclNoSession DeclarationResult = "no_session"
)

// CheckDeclaration compares without changing state. It is only an early
// rejection (before any DNSid call); the decision is Finalize's.
func (s *SessionStore) CheckDeclaration(client, sid, sub, decl string) DeclarationResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	ls, ok := s.live[sessionKey(client, sid, sub)]
	switch {
	case !ok:
		return DeclNoSession
	case !ls.declSet:
		return DeclSet
	case ls.declHash == hashHex(decl):
		return DeclEqual
	}
	return DeclDifferent
}

// Finalize is the single atomic final transition for an otherwise accepted
// request (IR-4). Under one lock it requires the Session to be live (not
// ended, not past its lifetime or idle limit) and applies the declaration
// compare-and-set, persisting a newly set declaration before it takes effect.
//   - failure != nil: withhold access (ended, missing, or not persistable);
//   - DeclSet / DeclEqual: consistent;
//   - DeclDifferent: inconsistent; state unchanged.
func (s *SessionStore) Finalize(client, sid, sub, decl string, h int64) (DeclarationResult, *Failure) {
	k := sessionKey(client, sid, sub)
	dh := hashHex(decl)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.broken {
		return "", storeUnavailable()
	}
	ls, f := s.liveOrEnd(k, h)
	if f != nil {
		return "", f
	}
	if ls == nil {
		return DeclNoSession, fail(400, "session_ended", "session_missing_at_commit")
	}
	switch {
	case !ls.declSet:
		if err := s.persist(jrec{Op: "d", K: k, V: dh}); err != nil {
			return "", storeUnavailable()
		}
		ls.declHash, ls.declSet = dh, true
		return DeclSet, nil
	case ls.declHash == dh:
		return DeclEqual, nil
	}
	return DeclDifferent, nil
}

// Counts reports live and ended counts (tests).
func (s *SessionStore) Counts() (int, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.live), len(s.ended)
}

// JournalStats reports journal records and bytes in the current file (tests).
func (s *SessionStore) JournalStats() (int64, int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.records, s.bytes
}
