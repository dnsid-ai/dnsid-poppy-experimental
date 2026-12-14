// Package bindsvc is the Phase 3C.4 narrow binding service (SECURITY-CONTRACT
// §13): exactly one operation, IssueBinding(aud, client_id, signer_thumbprint),
// over a Unix socket with peer-credential checks, strict bounded decoding,
// rate limiting and an allowlist. Payload construction and the pre-sign
// validation are the reused Phase 2B binding.Service (internal/p2b/binding).
//
// The signer thumbprint is never trusted from the caller: the allowlist is
// built from the configured public JWK of each client's ES256 delegation
// signer, and a request is permitted only if its thumbprint equals that
// derived value. There is no raw-sign, key-export or key-info operation.
package bindsvc

import (
	"bytes"
	"crypto/ecdsa"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/jose"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/p2b/binding"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/sjson"
)

// MaxRequest is the largest accepted request body (SEC §13).
const MaxRequest = 4096

var thumbRE = regexp.MustCompile(`^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$`)

// Client is one allowlisted client and its delegation signer's public JWK.
type Client struct {
	ClientID   string `json:"client_id"`
	SignerJWK  string `json:"signer_jwk_file"` // public ES256 JWK (file path)
	thumbprint string
}

// Config is the strict service configuration.
type Config struct {
	SocketDir       string   `json:"socket_dir"`
	SocketGID       int      `json:"socket_gid"`        // -1 (default when omitted): no group access (0600); ≥ 0: that group, 0660
	AllowedPeerUIDs []int    `json:"allowed_peer_uids"` // checked before any byte is parsed
	DNSid           string   `json:"dnsid"`
	Audiences       []string `json:"audiences"`
	Clients         []Client `json:"clients"`
	DKeyFile        string   `json:"d_key_file"`
	LifetimeSeconds int      `json:"lifetime_seconds"`
	RatePerSecond   int      `json:"rate_per_second"`
	AuditFile       string   `json:"audit_file"`
}

// MaxPeerUID is the largest valid peer UID: (uid_t)-1 = 4294967295 is never a
// real UID.
const MaxPeerUID = 4294967294

// LoadConfig reads a strict config (duplicates and unknown members rejected).
// An omitted socket_gid means -1 (owner-only socket).
func LoadConfig(path string) (Config, error) {
	c := Config{SocketGID: -1} // encoding/json leaves absent members unchanged
	b, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	if _, err := sjson.Object(b); err != nil { // duplicate members at any depth
		return c, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return c, fmt.Errorf("config: %w", err)
	}
	if c.LifetimeSeconds <= 0 || c.LifetimeSeconds > 300 || c.RatePerSecond <= 0 || len(c.AllowedPeerUIDs) == 0 {
		return c, errors.New("config: lifetime_seconds 1..300, rate_per_second > 0 and allowed_peer_uids are required")
	}
	if c.SocketGID < -1 {
		return c, errors.New("config: socket_gid must be -1 (owner-only) or a group ID ≥ 0")
	}
	for _, u := range c.AllowedPeerUIDs {
		if u < 0 || int64(u) > MaxPeerUID {
			return c, fmt.Errorf("config: allowed_peer_uids entry %d is not a valid UID (0..%d)", u, int64(MaxPeerUID))
		}
	}
	return c, nil
}

// Permits derives the allowlist from the configured public JWKs.
func Permits(cs []Client) ([]binding.Permit, error) {
	var out []binding.Permit
	for i := range cs {
		b, err := os.ReadFile(cs[i].SignerJWK)
		if err != nil {
			return nil, err
		}
		tp, err := ES256Thumbprint(b)
		if err != nil {
			return nil, fmt.Errorf("client %s signer: %w", cs[i].ClientID, err)
		}
		cs[i].thumbprint = tp
		out = append(out, binding.Permit{ClientID: cs[i].ClientID, SignerThumbprint: tp})
	}
	return out, nil
}

// ES256Thumbprint parses a public P-256 JWK (strict; private members refused)
// and returns its RFC 7638 thumbprint over {crv,kty,x,y}.
func ES256Thumbprint(b []byte) (string, error) {
	m, err := sjson.Object(b)
	if err != nil {
		return "", err
	}
	for _, k := range []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k"} {
		if _, ok := m[k]; ok {
			return "", errors.New("private member in signer JWK")
		}
	}
	pub, err := jose.ParsePublicJWK(m)
	if err != nil {
		return "", err
	}
	if _, ok := pub.(*ecdsa.PublicKey); !ok {
		return "", errors.New("signer must be an ES256 (P-256) key")
	}
	return jose.Thumbprint(pub)
}

// Issuer is the binding.Service surface the server uses.
type Issuer interface {
	Issue(r binding.Request, now time.Time) (string, error)
	SignCalls() int64
}

// Server handles connections. PeerUID is injectable for tests.
type Server struct {
	cfg     Config
	iss     Issuer
	PeerUID func(c any) (uid, pid int, err error)
	Now     func() time.Time
	mu      sync.Mutex
	bucket  map[int]*tokenBucket
	audit   io.Writer
	auditMu sync.Mutex
	Refused atomic.Int64
	Issued  atomic.Int64
}

// NewServer returns a server for an already-validated issuer.
func NewServer(cfg Config, iss Issuer, audit io.Writer) *Server {
	return &Server{cfg: cfg, iss: iss, Now: time.Now, bucket: map[int]*tokenBucket{}, audit: audit}
}

type tokenBucket struct {
	tokens float64
	last   time.Time
}

func (s *Server) allow(uid int, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	rate := float64(s.cfg.RatePerSecond)
	b, ok := s.bucket[uid]
	if !ok {
		b = &tokenBucket{tokens: rate, last: now}
		s.bucket[uid] = b
	}
	b.tokens += now.Sub(b.last).Seconds() * rate
	if b.tokens > rate {
		b.tokens = rate
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

type auditLine struct {
	Time      string `json:"time"`
	PeerUID   int    `json:"peer_uid"`
	PeerPID   int    `json:"peer_pid"`
	Op        string `json:"op,omitempty"`
	Aud       string `json:"aud,omitempty"`
	ClientID  string `json:"client_id,omitempty"`
	SignerTP  string `json:"signer_thumbprint,omitempty"`
	Outcome   string `json:"outcome"`
	Reason    string `json:"reason,omitempty"`
	SignCalls int64  `json:"sign_calls"`
}

func (s *Server) record(a auditLine) {
	a.Time = s.Now().UTC().Format(time.RFC3339Nano)
	a.SignCalls = s.iss.SignCalls()
	if a.Outcome == "issued" {
		s.Issued.Add(1)
	} else {
		s.Refused.Add(1)
	}
	if s.audit == nil {
		return
	}
	b, _ := json.Marshal(a)
	s.auditMu.Lock()
	s.audit.Write(append(b, '\n'))
	s.auditMu.Unlock()
}

// Response is the only reply shape. The error is generic on purpose.
type Response struct {
	Binding string `json:"binding,omitempty"`
	Error   string `json:"error,omitempty"`
}

// HandleConn identifies the peer with peer() and serves one request. If the
// peer's credentials cannot be read, the connection is refused before any
// byte is read or written: an unidentified caller is never authorised (B-03).
func (s *Server) HandleConn(rw io.ReadWriter, peer func() (uid, pid int, err error)) Response {
	uid, pid, err := peer()
	if err != nil {
		s.record(auditLine{PeerUID: -1, PeerPID: -1, Outcome: "refused", Reason: "peer_credentials_unavailable"})
		return Response{Error: "refused"}
	}
	return s.Handle(rw, uid, pid)
}

// Handle serves one request on rw from a peer already identified as uid/pid.
// It returns the response written (for tests).
func (s *Server) Handle(rw io.ReadWriter, uid, pid int) Response {
	a := auditLine{PeerUID: uid, PeerPID: pid}
	refuse := func(reason string) Response {
		a.Outcome, a.Reason = "refused", reason
		s.record(a)
		r := Response{Error: "refused"}
		writeMsg(rw, r)
		return r
	}
	if uid < 0 || int64(uid) > MaxPeerUID {
		// Not an identified caller (defence in depth: LoadConfig already
		// rejects such allowlist entries). Nothing is read.
		a.Outcome, a.Reason = "refused", "peer_unidentified"
		s.record(a)
		return Response{Error: "refused"}
	}
	permitted := false
	for _, u := range s.cfg.AllowedPeerUIDs {
		permitted = permitted || u == uid
	}
	if !permitted {
		// Nothing is read from an unauthorised peer.
		a.Outcome, a.Reason = "refused", "peer_uid_not_allowed"
		s.record(a)
		return Response{Error: "refused"}
	}
	now := s.Now()
	if !s.allow(uid, now) {
		return refuse("rate_limited")
	}
	body, err := readMsg(rw)
	if err != nil {
		return refuse("framing:" + err.Error())
	}
	req, err := decodeRequest(body)
	if err != nil {
		return refuse("decode:" + err.Error())
	}
	a.Op, a.Aud, a.ClientID, a.SignerTP = "IssueBinding", req.Aud, req.ClientID, req.SignerThumbprint
	compact, err := s.iss.Issue(req, now)
	if err != nil {
		return refuse("not_permitted")
	}
	a.Outcome = "issued"
	s.record(a)
	r := Response{Binding: compact}
	writeMsg(rw, r)
	return r
}

// decodeRequest accepts exactly {"op":"IssueBinding","aud","client_id",
// "signer_thumbprint"} with string values; anything else is refused.
func decodeRequest(b []byte) (binding.Request, error) {
	var r binding.Request
	m, err := sjson.Object(b)
	if err != nil {
		return r, errors.New("strict_json")
	}
	want := map[string]bool{"op": true, "aud": true, "client_id": true, "signer_thumbprint": true}
	if len(m) != len(want) {
		return r, errors.New("member_set")
	}
	for k, v := range m {
		if !want[k] {
			return r, errors.New("unknown_member")
		}
		s, ok := v.(string)
		if !ok || s == "" || len(s) > 2048 {
			return r, errors.New("member_type")
		}
	}
	if m["op"] != "IssueBinding" {
		return r, errors.New("unknown_op")
	}
	tp := m["signer_thumbprint"].(string)
	if !thumbRE.MatchString(tp) {
		return r, errors.New("thumbprint_syntax")
	}
	return binding.Request{Aud: m["aud"].(string), ClientID: m["client_id"].(string), SignerThumbprint: tp}, nil
}

// Framing: 4-byte big-endian length, then that many bytes (≤ MaxRequest).
func readMsg(r io.Reader) ([]byte, error) {
	var l [4]byte
	if _, err := io.ReadFull(r, l[:]); err != nil {
		return nil, errors.New("short_length")
	}
	n := binary.BigEndian.Uint32(l[:])
	if n == 0 || n > MaxRequest {
		return nil, errors.New("oversized_or_empty")
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, errors.New("short_body")
	}
	return b, nil
}

func writeMsg(w io.Writer, v any) {
	b, _ := json.Marshal(v)
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(b)))
	w.Write(append(l[:], b...))
}

// WriteRequest / ReadResponse are the client side of the framing (tests, tools).
func WriteRequest(w io.Writer, body []byte) error {
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(body)))
	_, err := w.Write(append(l[:], body...))
	return err
}

func ReadResponse(r io.Reader) (Response, error) {
	var resp Response
	var l [4]byte
	if _, err := io.ReadFull(r, l[:]); err != nil {
		return resp, err
	}
	n := binary.BigEndian.Uint32(l[:])
	if n > 1<<16 {
		return resp, errors.New("response too large")
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return resp, err
	}
	return resp, json.Unmarshal(b, &resp)
}
