// Package receiver is the Phase 3 native HTTPS Company receiver (issuerless,
// signed-out APIs; NS-1..NS-5). Restricted routes additionally run the
// experimental DNSid binding extension stage (internal/ext, Phase 3C.4),
// only after native verification has succeeded.
package receiver

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/ext"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/native"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/trace"
)

// Policy of a route.
type Policy string

const (
	Ordinary   Policy = "ordinary"
	Restricted Policy = "restricted"
	Unauth     Policy = "unauth"
)

// ExtensionName is the experimental extension (WIRE §1).
const ExtensionName = "profiles.example/dnsid-binding"

// Config configures the receiver.
type Config struct {
	OrganizationName string
	Domain           string // organization.domain, e.g. shop.p3.test
	Origin           string // https://shop.p3.test
	ExtensionEnabled bool
	Routes           map[string]Policy
	ExtRoutes        map[string]ext.Route // per-route extension policy (default: production)
	Ext              *ext.Stage           // nil = disabled
}

// Server is the HTTP handler.
type Server struct {
	cfg      Config
	verifier *native.Verifier
	sessions *native.SessionStore
	traces   *trace.Sink
}

// New returns a Server.
func New(cfg Config, v *native.Verifier, s *native.SessionStore, t *trace.Sink) *Server {
	return &Server{cfg: cfg, verifier: v, sessions: s, traces: t}
}

// DefaultRoutes is the 3C route table (ARCHITECTURE §2.3).
func DefaultRoutes() map[string]Policy {
	return map[string]Policy{"/api/ordinary": Ordinary, "/api/restricted": Restricted, "/api/restricted-local": Restricted, "/api/restricted-sandbox": Restricted, "/api/unauth": Unauth}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

// PoppyJSON returns the discovery document (spec 3.1; issuerless).
func (s *Server) PoppyJSON() map[string]any {
	doc := map[string]any{
		"protocol_version": "1.0",
		"organization":     map[string]any{"name": s.cfg.OrganizationName, "domain": s.cfg.Domain},
		"apis": []any{map[string]any{
			"type":        "openapi",
			"url":         s.cfg.Origin + "/openapi.json",
			"description": "Phase 3 experimental test API: signed-out Session-authenticated routes.",
		}},
	}
	if s.cfg.ExtensionEnabled {
		doc["extensions"] = map[string]any{ExtensionName: []any{map[string]any{"version": "1"}}}
	}
	return doc
}

// OpenAPI returns a minimal OpenAPI 3.1 description of the API routes.
func (s *Server) OpenAPI() map[string]any {
	op := func(summary string) map[string]any {
		return map[string]any{
			"summary": summary,
			"responses": map[string]any{
				"200": map[string]any{"description": "OK"},
				"400": map[string]any{"description": "invalid_session, session_ended or version_unsupported"},
			},
		}
	}
	return map[string]any{
		"openapi": "3.1.0",
		"info":    map[string]any{"title": "Phase 3 test shop", "version": "0.1.0"},
		"servers": []any{map[string]any{"url": s.cfg.Origin}},
		"paths": map[string]any{
			"/api/ordinary":   map[string]any{"get": op("Signed-out data for any verified Session")},
			"/api/restricted": map[string]any{"get": op("Requires the experimental DNSid sponsorship extension (currently unavailable)")},
		},
	}
}

func newID() string {
	b := make([]byte, 8)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// ServeHTTP routes requests.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Body != nil {
		io.Copy(io.Discard, io.LimitReader(r.Body, 64*1024))
	}
	switch r.URL.Path {
	case "/.well-known/poppy.json":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeJSON(w, 405, map[string]string{"error": "method_not_allowed"})
			return
		}
		writeJSON(w, 200, s.PoppyJSON())
		return
	case "/.well-known/oauth-protected-resource":
		writeJSON(w, 404, map[string]string{"error": "not_found"}) // issuerless (NS-1)
		return
	case "/openapi.json":
		writeJSON(w, 200, s.OpenAPI())
		return
	}
	pol, ok := s.cfg.Routes[r.URL.Path]
	if !ok {
		writeJSON(w, 404, map[string]string{"error": "not_found"})
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost && !(pol == Unauth && r.Method == http.MethodHead) {
		writeJSON(w, 405, map[string]string{"error": "method_not_allowed"})
		return
	}
	if pol == Unauth {
		writeJSON(w, 200, map[string]any{"ok": true, "route": "unauth"})
		return
	}
	s.handlePoppy(w, r, pol)
}

func (s *Server) handlePoppy(w http.ResponseWriter, r *http.Request, pol Policy) {
	tr := trace.Record{
		RequestID: newID(), Time: time.Now().UTC().Format(time.RFC3339Nano),
		Route: r.URL.Path, RoutePolicy: string(pol), Method: r.Method, Path: r.URL.Path,
		QueryPresent: r.URL.RawQuery != "", ExtensionEnabled: s.cfg.ExtensionEnabled,
		ExtensionPhaseReached: "not_entered",
	}
	authz := r.Header.Values("Authorization")
	tr.AuthorizationPresent = len(authz) > 0
	token := ""
	if len(authz) == 1 {
		if sp := strings.IndexByte(authz[0], ' '); sp > 0 {
			token = strings.TrimSpace(authz[0][sp+1:])
		}
	}
	// The query string (including any access_token) is never read (S L1197-1199).
	req := native.Request{
		Method: r.Method, EscapedPath: r.URL.EscapedPath(),
		Session: r.Header.Values("Poppy-Session"), Version: r.Header.Values("Poppy-Version"),
		AccessToken: token, HasAuthHeader: len(authz) > 0,
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	vn, f := s.verifier.Verify(ctx, req)
	if f != nil {
		s.reject(w, &tr, "native", f)
		return
	}
	tr.ReplayConsumed = true
	tr.ClientID = vn.ClientID
	tr.DelegationSigner = &trace.Signer{Alg: vn.DelegationSigner.Alg, Thumbprint: vn.DelegationSigner.Thumbprint, KidHint: vn.DelegationSigner.KidHint, FromCache: vn.DelegationSigner.FromCache}
	tr.SessionKeyThumbprint = vn.SessionKeyThumbprint

	// Access tokens: 3C issues none (NS-3, experimental local policy).
	if len(authz) > 0 {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		s.reject(w, &tr, "access_token", &native.Failure{Status: 401, Code: "invalid_token", Reason: "access_token_not_issued"})
		return
	}
	// Step 4: Session lookup and ended Sessions.
	created, f := s.sessions.Enter(vn.ClientID, vn.Sid, vn.Sub, vn.AgentID, vn.HasAgentID, vn.H)
	if f != nil {
		s.reject(w, &tr, "session_state", f)
		return
	}
	tr.SessionCreated = &created
	tr.StageNative = trace.Stage{Status: "pass"}

	decl := native.ParseDeclarations(r.Header.Values("Poppy-Extensions"))
	td := &trace.Declaration{Present: decl.Present, ParseOK: decl.ParseOK, Conflicts: decl.Conflicts}
	for n := range decl.Declared {
		td.Declared = append(td.Declared, n)
	}
	sort.Strings(td.Declared)
	tr.Declaration = td

	if pol == Restricted {
		// Extension stage (SEC §4). Runs only here, after native success.
		tr.ExtensionPhaseReached = "L"
		in := ext.Input{Native: vn, Decl: decl, BindingLines: r.Header.Values(ext.HeaderName), Route: s.cfg.ExtRoutes[r.URL.Path], Now: time.Unix(vn.H, 0)}
		in.DeclChanged = s.sessions.CheckDeclaration(vn.ClientID, vn.Sid, vn.Sub, decl.Canonical()) == native.DeclDifferent
		var out ext.Outcome
		if s.cfg.Ext == nil {
			out = ext.Outcome{Status: 403, Code: "extension_required", Trace: ext.Trace{Phase: "L", Reason: "extension_disabled"}}
		} else {
			out = s.cfg.Ext.Evaluate(ctx, in)
		}
		tr.Extension = out.Trace
		tr.ExtensionPhaseReached = out.Trace.Phase
		tr.DNSidCalls = out.Trace.DNSidCalls
		if !out.Allow {
			tr.StageExtension = &trace.Stage{Status: "fail", Reason: out.Trace.Reason}
			if out.RetryAfter > 0 {
				w.Header().Set("Retry-After", strconv.Itoa(out.RetryAfter))
			}
			s.rejectBody(w, &tr, "extension:"+out.Trace.Reason, out.Status, map[string]string{"error": out.Code, "extension": ExtensionName})
			return
		}
		tr.StageExtension = &trace.Stage{Status: "pass"}
		// B-05: refresh the clock at commit. The delegation, the binding and
		// (in Finalize) the Session are judged against H′, not the H captured
		// before network verification.
		hc, cf := s.verifier.Recheck(vn)
		if cf != nil {
			s.reject(w, &tr, "commit", cf)
			return
		}
		if hc >= out.Trace.BindingExp {
			tr.StageExtension = &trace.Stage{Status: "fail", Reason: "expired_at_commit"}
			s.rejectBody(w, &tr, "extension:expired_at_commit", 403, map[string]string{"error": "sponsor_required", "extension": ExtensionName})
			return
		}
		// Final atomic transition (IR-4): Session live at commit, declaration CAS.
		res, ff := s.sessions.Finalize(vn.ClientID, vn.Sid, vn.Sub, decl.Canonical(), hc)
		if ff != nil {
			s.reject(w, &tr, "session_state", ff)
			return
		}
		td.Consistency = string(res)
		if res == native.DeclDifferent {
			s.rejectBody(w, &tr, "extension:declaration_conflict_at_commit", 400, map[string]string{"error": "invalid_extension_request", "extension": ExtensionName})
			return
		}
		tr.DecidingCheck = "extension_pass"
		tr.HTTPStatus = 200
		s.traces.Write(tr)
		writeJSON(w, 200, map[string]any{"ok": true, "route": r.URL.Path, "sponsor": "accepted"})
		return
	}

	// Ordinary route: accepted. Final atomic transition (F5, IR-4): the Session
	// must still be live; the declaration is set if unset. B-05: the
	// delegation and the Session are judged against the clock at commit.
	hc, cf := s.verifier.Recheck(vn)
	if cf != nil {
		s.reject(w, &tr, "commit", cf)
		return
	}
	res, ff := s.sessions.Finalize(vn.ClientID, vn.Sid, vn.Sub, decl.Canonical(), hc)
	if ff != nil {
		s.reject(w, &tr, "session_state", ff)
		return
	}
	td.Consistency = string(res)
	if res == native.DeclDifferent {
		td.Consistency = "declaration_inconsistent" // native handling continues; state unchanged
	}
	tr.DecidingCheck = "native_pass"
	tr.HTTPStatus = 200
	s.traces.Write(tr)
	writeJSON(w, 200, map[string]any{"ok": true, "route": "ordinary", "session": map[bool]string{true: "new", false: "continued"}[created]})
}

func (s *Server) reject(w http.ResponseWriter, tr *trace.Record, stage string, f *native.Failure) {
	if stage == "native" {
		tr.StageNative = trace.Stage{Status: "fail", Reason: f.Reason, Detail: f.Detail}
	} else {
		tr.StageNative = trace.Stage{Status: "pass"}
	}
	if f.RetryAfter > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(f.RetryAfter))
	}
	s.rejectBody(w, tr, stage+":"+f.Reason, f.Status, map[string]string{"error": f.Code})
}

func (s *Server) rejectBody(w http.ResponseWriter, tr *trace.Record, deciding string, status int, body map[string]string) {
	tr.DecidingCheck = deciding
	tr.HTTPStatus = status
	tr.ErrorCode = body["error"]
	s.traces.Write(*tr)
	writeJSON(w, status, body)
}
