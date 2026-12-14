// Package trace writes one secret-free JSON object per request (SEC §11).
// Callers must never put compact JWS values, keys, tokens, Authorization
// values, cookies or query strings into a Record.
package trace

import (
	"encoding/json"
	"io"
	"sync"
)

// Signer is the delegation-signer evidence subset recorded in traces.
type Signer struct {
	Alg        string `json:"alg"`
	Thumbprint string `json:"thumbprint"`
	KidHint    string `json:"kid_hint"`
	FromCache  bool   `json:"from_cache"`
}

// Stage outcome.
type Stage struct {
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// Declaration summary.
type Declaration struct {
	Present     bool     `json:"present"`
	ParseOK     bool     `json:"parse_ok"`
	Declared    []string `json:"declared"`
	Conflicts   []string `json:"conflicts,omitempty"`
	Consistency string   `json:"consistency,omitempty"`
}

// Record is one request's trace.
type Record struct {
	RequestID             string       `json:"request_id"`
	Time                  string       `json:"time"`
	Route                 string       `json:"route"`
	RoutePolicy           string       `json:"route_policy"`
	Method                string       `json:"method"`
	Path                  string       `json:"path"`
	QueryPresent          bool         `json:"query_present"`
	AuthorizationPresent  bool         `json:"authorization_present"`
	ExtensionEnabled      bool         `json:"extension_enabled"`
	StageNative           Stage        `json:"stage_native"`
	ExtensionPhaseReached string       `json:"extension_phase_reached"`
	StageExtension        *Stage       `json:"stage_extension,omitempty"`
	ReplayConsumed        bool         `json:"replay_consumed"`
	DNSidCalls            int          `json:"dnsid_calls"`
	ClientID              string       `json:"client_id,omitempty"`
	SessionCreated        *bool        `json:"session_created,omitempty"`
	DelegationSigner      *Signer      `json:"delegation_signer,omitempty"`
	SessionKeyThumbprint  string       `json:"session_key_thumbprint,omitempty"`
	Declaration           *Declaration `json:"declaration,omitempty"`
	Extension             any          `json:"extension,omitempty"` // ext.Trace (no tokens or keys)
	DecidingCheck         string       `json:"deciding_check"`
	HTTPStatus            int          `json:"http_status"`
	ErrorCode             string       `json:"error_code,omitempty"`
}

// Sink serialises records as JSON Lines.
type Sink struct {
	mu sync.Mutex
	w  io.Writer
	last    Record
	hasLast bool
}

// Last returns the most recent record, if any since the last Reset (tests).
func (s *Sink) Last() (Record, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.last, s.hasLast
}

// Reset forgets the most recent record (tests).
func (s *Sink) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.last, s.hasLast = Record{}, false
}

// NewSink returns a Sink writing to w (may be io.Discard).
func NewSink(w io.Writer) *Sink { return &Sink{w: w} }

// Write appends a record.
func (s *Sink) Write(r Record) {
	b, _ := json.Marshal(r)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.last, s.hasLast = r, true
	s.w.Write(append(b, '\n'))
}
