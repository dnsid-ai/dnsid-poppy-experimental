package dnsidev

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/dnsid-ai/dnsid-go/log/c2sptlog"
	"github.com/lestrrat-go/jwx/v3/jwk"

	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/p2b/dnsidstage"
)

// realLifecycleError returns a genuine *dnsidlog.VerificationError produced by
// the SDK's own lifecycle reducer (history that does not start with ISSUANCE).
func realLifecycleError(t *testing.T) error {
	t.Helper()
	_, err := dnsidlog.NewDomainLog("p3c-sys.test", []dnsidlog.LogEvent{{Type: dnsidlog.LogEventRevocation}}).SnapshotAt(time.Now())
	var le *dnsidlog.VerificationError
	if !errors.As(err, &le) {
		t.Fatalf("SDK reducer did not return a lifecycle VerificationError: %T %v", err, err)
	}
	return err
}

// TestClassifyError: classification of real SDK error values (types and
// codes only). Inputs are constructed with the SDK's exported constructors or
// produced by SDK code; none is observed from a live registry.
func TestClassifyError(t *testing.T) {
	lifecycle := realLifecycleError(t)
	var le *dnsidlog.VerificationError
	errors.As(lifecycle, &le)
	fetch502 := &c2sptlog.ResourceFetchError{Kind: c2sptlog.ResourceFetchHTTPStatus, HTTPStatus: 502, TransientFailure: true}
	fetchRefused := &c2sptlog.ResourceFetchError{TransientFailure: true, Cause: errors.New("connection refused")}
	cases := []struct {
		name      string
		err       error
		class     Class
		code      string
		innerCode string
	}{
		{"status_not_active (revoked status document)", dnsid.NewVerificationError(dnsid.VerificationCodeStatusNotActive, false, "not ACTIVE: REVOKED", nil, dnsid.WithAgentState(dnsid.AgentStateRevoked)), Definitive, "status_not_active", ""},
		{"jwks_unavailable 410 (revocation)", dnsid.NewVerificationError(dnsid.VerificationCodeJWKSUnavailable, false, "410", nil), Definitive, "jwks_unavailable", ""},
		{"jwks_unavailable 503 (outage)", dnsid.NewVerificationError(dnsid.VerificationCodeJWKSUnavailable, true, "503", nil), Unavailable, "jwks_unavailable", ""},
		{"dnssec_failed", dnsid.NewVerificationError(dnsid.VerificationCodeDNSSECFailed, false, "bogus", nil), Definitive, "dnssec_failed", ""},
		{"record_not_found", dnsid.NewVerificationError(dnsid.VerificationCodeRecordNotFound, false, "nx", nil), Definitive, "record_not_found", ""},
		{"TERMINAL_STATE (root lifecycle code)", dnsid.NewVerificationError(dnsid.VerificationCodeTerminalState, false, "revoked", nil), Definitive, "TERMINAL_STATE", ""},
		{"LOG_FORK", dnsid.NewVerificationError(dnsid.VerificationCodeLogFork, false, "fork", nil), Definitive, "LOG_FORK", ""},
		{"status_unavailable transient (registry outage)", dnsid.NewVerificationError(dnsid.VerificationCodeStatusUnavailable, true, "fetching agent status", errors.New("dial")), Unavailable, "status_unavailable", ""},
		{"log_error transient wrapping ResourceFetchError 502 (live X26 shape)", dnsid.NewVerificationError(dnsid.VerificationCodeLogError, true, "c2sp-tlog verification failed", fetch502), Unavailable, "log_error", ""},
		{"bare ResourceFetchError transient", fetchRefused, Unavailable, "transient_error", ""},
		{"log_error non-transient wrapping lifecycle verdict", dnsid.NewVerificationError(dnsid.VerificationCodeLogError, false, "lifecycle log verification failed", lifecycle), Definitive, "log_error", le.Code()},
		{"bare lifecycle error", lifecycle, Definitive, le.Code(), le.Code()},
		{"log_error non-transient wrapping ParseError", dnsid.NewVerificationError(dnsid.VerificationCodeLogError, false, "x", dnsid.NewParseError("bad entry", nil)), Definitive, "log_error", ""},
		{"log_error non-transient wrapping untyped cause (SDK default transient=false)", dnsid.NewVerificationError(dnsid.VerificationCodeLogError, false, "x", errors.New("weird")), Unknown, "log_error", ""},
		{"unrecognised VerificationCode non-transient", dnsid.NewVerificationError(dnsid.VerificationCode("FUTURE_CODE"), false, "x", nil), Unknown, "FUTURE_CODE", ""},
		{"dns_resolution non-transient (not a verdict)", dnsid.NewVerificationError(dnsid.VerificationCodeDNSResolution, false, "x", nil), Unknown, "dns_resolution", ""},
		{"CHECKPOINT_STORE_ERROR (local store)", dnsid.NewVerificationError(dnsid.VerificationCodeCheckpointStore, false, "x", nil), Unknown, "CHECKPOINT_STORE_ERROR", ""},
		{"untyped error (message says revoked)", errors.New("agent REVOKED: TERMINAL_STATE"), Unknown, "unclassified_error", ""},
		{"untyped *url.Error (message says refused)", &url.Error{Op: "Get", URL: "https://registry.test", Err: errors.New("connection refused")}, Unknown, "unclassified_error", ""},
		{"Transient() == false on an untyped carrier", &c2sptlog.ResourceFetchError{TransientFailure: false}, Unknown, "unclassified_error", ""},
		{"ArgumentError (caller bug)", dnsid.NewArgumentError("bad arg", nil), Unknown, "unclassified_error", ""},
		{"context deadline", fmt.Errorf("verify: %w", context.DeadlineExceeded), Unavailable, "context_deadline", ""},
		// Contradictory typed evidence (verdict code + transient flag).
		{"CONTRADICTORY TERMINAL_STATE flagged transient", dnsid.NewVerificationError(dnsid.VerificationCodeTerminalState, true, "revoked", nil), Unknown, "contradictory:TERMINAL_STATE", ""},
		{"CONTRADICTORY status_not_active flagged transient", dnsid.NewVerificationError(dnsid.VerificationCodeStatusNotActive, true, "REVOKED", nil), Unknown, "contradictory:status_not_active", ""},
		{"CONTRADICTORY LOG_FORK flagged transient", dnsid.NewVerificationError(dnsid.VerificationCodeLogFork, true, "fork", nil), Unknown, "contradictory:LOG_FORK", ""},
		{"CONTRADICTORY dnssec_failed flagged transient", dnsid.NewVerificationError(dnsid.VerificationCodeDNSSECFailed, true, "bogus", nil), Unknown, "contradictory:dnssec_failed", ""},
		{"CONTRADICTORY log_error transient wrapping lifecycle verdict", dnsid.NewVerificationError(dnsid.VerificationCodeLogError, true, "x", lifecycle), Unknown, "contradictory:log_error/" + le.Code(), le.Code()},
		{"conditional: status_unavailable transient (outage, not contradictory)", dnsid.NewVerificationError(dnsid.VerificationCodeStatusUnavailable, true, "x", nil), Unavailable, "status_unavailable", ""},
	}
	for _, c := range cases {
		f := ClassifyError("check", c.err)
		if f.Class != c.class || f.Code != c.code || f.InnerLogCode != c.innerCode {
			t.Errorf("%s: got %s/%s/%s want %s/%s/%s", c.name, f.Class, f.Code, f.InnerLogCode, c.class, c.code, c.innerCode)
			continue
		}
		t.Logf("ROW classify %-72s [PASS] %s code=%s inner=%s type=%s", c.name, f.Class, f.Code, f.InnerLogCode, f.ErrType)
	}
}

// Diagnostics carry typed fields only, never message text.
func TestDiagnosticsCarryNoMessageText(t *testing.T) {
	secret := "tok_SECRET-should-not-appear https://registry.test/x?api_key=SECRET"
	for _, err := range []error{
		errors.New(secret),
		dnsid.NewVerificationError(dnsid.VerificationCodeLogError, true, secret, errors.New(secret)),
		&c2sptlog.ResourceFetchError{Kind: c2sptlog.ResourceFetchHTTPStatus, HTTPStatus: 502, URL: "https://registry.test/x?api_key=SECRET", TransientFailure: true, Cause: errors.New(secret)},
	} {
		f := ClassifyError("check", err)
		b := fmt.Sprintf("%+v", f)
		if strings.Contains(b, "SECRET") || strings.Contains(b, "api_key") {
			t.Fatalf("diagnostic leaked message text: %s", b)
		}
		t.Logf("ROW diag [PASS] %s", f.Diag)
	}
}

func ku(t *testing.T) jwk.Key {
	k, err := jwk.Import([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// TestDecide: the precedence over SYNTHETIC combinations of findings. Every
// finding below is produced by the package's own Apply*/ClassifyError
// functions from SDK-typed inputs; the combinations are constructed, not
// observed live, and are not live DNSid lifecycle validation.
func TestDecide(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	lra := dnsidstage.Policy{MaxStatusAge: time.Minute, LocalReducedAssurance: true}
	prod := dnsidstage.Policy{MaxStatusAge: time.Minute}
	transientLog := dnsid.NewVerificationError(dnsid.VerificationCodeLogError, true, "c2sp-tlog verification failed", &c2sptlog.ResourceFetchError{HTTPStatus: 502, TransientFailure: true})
	terminal := dnsid.NewVerificationError(dnsid.VerificationCodeLogError, false, "lifecycle", realLifecycleError(t))
	type step func(e *Evidence)
	dnssec := func(s dnsid.DNSSECState, p dnsidstage.Policy) step { return func(e *Evidence) { ApplyDNSSEC(e, s, p) } }
	nonrev := func(st dnsidlog.AgentState, err error) step { return func(e *Evidence) { ApplyNonRevocation(e, st, err) } }
	status := func(present bool, st dnsidlog.AgentState, age time.Duration) step {
		return func(e *Evidence) { ApplyStatus(e, present, st, now.Add(-age), now, time.Minute) }
	}
	errAt := func(check string, err error) step { return func(e *Evidence) { e.add(ClassifyError(check, err)) } }
	healthy := []step{dnssec(dnsid.DNSSECStateUnknown, lra), nonrev(dnsidlog.AgentStateActive, nil), status(true, dnsidlog.AgentStateActive, time.Second)}
	with := func(extra ...step) []step { return append(append([]step{}, healthy...), extra...) }
	cases := []struct {
		name    string
		steps   []step
		outcome string
		status  int
		code    string
	}{
		{"healthy (LRA route, DNSSEC UNKNOWN)", healthy, "verified", 0, ""},
		// Definitive rejection only.
		{"definitive: status document REVOKED", []step{dnssec(dnsid.DNSSECStateUnknown, lra), nonrev(dnsidlog.AgentStateActive, nil), status(true, dnsidlog.AgentStateRevoked, time.Second)}, "rejected", 403, "dnsid_rejected"},
		{"definitive: logged state REVOKED (no error)", []step{dnssec(dnsid.DNSSECStateUnknown, lra), nonrev(dnsidlog.AgentStateRevoked, nil), status(true, dnsidlog.AgentStateActive, time.Second)}, "rejected", 403, "dnsid_rejected"},
		{"definitive: lifecycle verdict on bilateral", with(errAt(CheckBilateral, terminal)), "rejected", 403, "dnsid_rejected"},
		{"definitive: VerifyDomain status_not_active", []step{errAt(CheckDomain, dnsid.NewVerificationError(dnsid.VerificationCodeStatusNotActive, false, "REVOKED", nil))}, "rejected", 403, "dnsid_rejected"},
		// Transient failure only.
		{"transient: bilateral log 502", with(errAt(CheckBilateral, transientLog)), "unavailable", 503, "dnsid_evidence_unavailable"},
		{"transient: non-revocation log 502 (evidence zeroed by SDK)", []step{dnssec(dnsid.DNSSECStateUnknown, lra), nonrev("", transientLog), status(true, dnsidlog.AgentStateActive, time.Second)}, "unavailable", 503, "dnsid_evidence_unavailable"},
		// Registry outage (VerifyDomain cannot refresh status / fetch JWKS).
		{"registry outage: status_unavailable transient", []step{errAt(CheckDomain, dnsid.NewVerificationError(dnsid.VerificationCodeStatusUnavailable, true, "fetching agent status", errors.New("dial")))}, "unavailable", 503, "dnsid_evidence_unavailable"},
		{"registry outage: jwks_unavailable transient", []step{errAt(CheckDomain, dnsid.NewVerificationError(dnsid.VerificationCodeJWKSUnavailable, true, "502", nil))}, "unavailable", 503, "dnsid_evidence_unavailable"},
		// Mixed definitive and transient: definitive wins (either order).
		{"mixed: transient bilateral + REVOKED status", []step{dnssec(dnsid.DNSSECStateUnknown, lra), errAt(CheckBilateral, transientLog), nonrev("", transientLog), status(true, dnsidlog.AgentStateRevoked, time.Second)}, "rejected", 403, "dnsid_rejected"},
		{"mixed: lifecycle verdict + transient non-revocation", []step{dnssec(dnsid.DNSSECStateUnknown, lra), errAt(CheckBilateral, terminal), nonrev("", transientLog), status(true, dnsidlog.AgentStateActive, time.Second)}, "rejected", 403, "dnsid_rejected"},
		{"mixed: stale status + REVOKED status", []step{dnssec(dnsid.DNSSECStateUnknown, lra), nonrev(dnsidlog.AgentStateActive, nil), status(true, dnsidlog.AgentStateRevoked, 5*time.Minute)}, "rejected", 403, "dnsid_rejected"},
		{"mixed: DNSSEC FAILED + transient log", []step{dnssec(dnsid.DNSSECStateFailed, prod), errAt(CheckBilateral, transientLog)}, "rejected", 403, "dnsid_rejected"},
		// Non-active logged state with a transient error (SDK contract anomaly).
		{"non-active logged state + transient error", with(nonrev(dnsidlog.AgentStateRevoked, transientLog)), "unclassified", 403, "dnsid_unclassified"},
		// Missing or malformed error metadata.
		{"untyped error only", with(errAt(CheckBilateral, errors.New("connection refused"))), "unclassified", 403, "dnsid_unclassified"},
		{"untyped + transient (no 503 on mixed ambiguity)", with(errAt(CheckBilateral, transientLog), errAt(CheckContinuity, errors.New("skipped"))), "unclassified", 403, "dnsid_unclassified"},
		{"unknown code non-transient", with(errAt(CheckBilateral, dnsid.NewVerificationError("FUTURE_CODE", false, "x", nil))), "unclassified", 403, "dnsid_unclassified"},
		{"log_error non-transient with untyped cause", with(errAt(CheckNonRevocation, dnsid.NewVerificationError(dnsid.VerificationCodeLogError, false, "x", errors.New("?")))), "unclassified", 403, "dnsid_unclassified"},
		{"status document missing", []step{dnssec(dnsid.DNSSECStateUnknown, lra), nonrev(dnsidlog.AgentStateActive, nil), status(false, "", time.Second)}, "unclassified", 403, "dnsid_unclassified"},
		{"status check time missing", []step{dnssec(dnsid.DNSSECStateUnknown, lra), nonrev(dnsidlog.AgentStateActive, nil), func(e *Evidence) { ApplyStatus(e, true, dnsidlog.AgentStateActive, time.Time{}, now, time.Minute) }}, "unclassified", 403, "dnsid_unclassified"},
		{"unrecognised logged state", with(nonrev("SUSPENDED", nil)), "unclassified", 403, "dnsid_unclassified"},
		{"unrecognised DNSSEC state", []step{dnssec("MAYBE", prod), nonrev(dnsidlog.AgentStateActive, nil), status(true, dnsidlog.AgentStateActive, time.Second)}, "unclassified", 403, "dnsid_unclassified"},
		{"unexpected class value", []step{func(e *Evidence) { e.add(Finding{Check: "x", Class: "bogus", Code: "x"}) }}, "unclassified", 403, "dnsid_unclassified"},
		// Stale status.
		{"stale status only", []step{dnssec(dnsid.DNSSECStateUnknown, lra), nonrev(dnsidlog.AgentStateActive, nil), status(true, dnsidlog.AgentStateActive, 2*time.Minute)}, "unavailable", 503, "dnsid_status_stale"},
		{"stale status + transient log", with(errAt(CheckBilateral, transientLog), status(true, dnsidlog.AgentStateActive, 2*time.Minute)), "unavailable", 503, "dnsid_evidence_unavailable"},
		// DNSSEC FAILED and UNKNOWN.
		{"DNSSEC FAILED (production route)", []step{dnssec(dnsid.DNSSECStateFailed, prod), nonrev(dnsidlog.AgentStateActive, nil), status(true, dnsidlog.AgentStateActive, time.Second)}, "rejected", 403, "dnsid_rejected"},
		{"DNSSEC FAILED (LRA route: no override)", []step{dnssec(dnsid.DNSSECStateFailed, lra), nonrev(dnsidlog.AgentStateActive, nil), status(true, dnsidlog.AgentStateActive, time.Second)}, "rejected", 403, "dnsid_rejected"},
		{"DNSSEC UNKNOWN (production route)", []step{dnssec(dnsid.DNSSECStateUnknown, prod), nonrev(dnsidlog.AgentStateActive, nil), status(true, dnsidlog.AgentStateActive, time.Second)}, "unavailable", 503, "dnsid_indeterminate"},
		{"DNSSEC UNKNOWN (production) + REVOKED", []step{dnssec(dnsid.DNSSECStateUnknown, prod), nonrev(dnsidlog.AgentStateRevoked, nil), status(true, dnsidlog.AgentStateActive, time.Second)}, "rejected", 403, "dnsid_rejected"},
		{"DNSSEC UNSIGNED (route does not permit)", []step{dnssec(dnsid.DNSSECStateUnsigned, prod), nonrev(dnsidlog.AgentStateActive, nil), status(true, dnsidlog.AgentStateActive, time.Second)}, "rejected", 403, "dnsid_rejected"},
		{"DNSSEC VALID (production route)", []step{dnssec(dnsid.DNSSECStateValid, prod), nonrev(dnsidlog.AgentStateActive, nil), status(true, dnsidlog.AgentStateActive, time.Second)}, "verified", 0, ""},
	}
	for _, c := range cases {
		e := Evidence{GI: "p3c-sys.test", KU: ku(t)}
		for _, s := range c.steps {
			s(&e)
		}
		d := Decide(e)
		if d.Outcome != c.outcome || d.Status != c.status || d.Code != c.code {
			t.Errorf("%s: got %+v want %s/%d/%s (findings %+v)", c.name, d, c.outcome, c.status, c.code, e.Findings)
			continue
		}
		t.Logf("ROW decide [SYNTHETIC] %-56s [PASS] %s %d %s findings=%d", c.name, d.Outcome, d.Status, d.Code, len(e.Findings))
	}
	// Contradictory evidence never promises retry and never
	// overrides an established definitive verdict.
	contra := ClassifyError(CheckNonRevocation, dnsid.NewVerificationError(dnsid.VerificationCodeTerminalState, true, "x", nil))
	for name, c := range map[string]struct {
		fs     []Finding
		status int
		code   string
	}{
		"contradictory alone":               {[]Finding{contra}, 403, "dnsid_unclassified"},
		"contradictory + transient":         {[]Finding{contra, ClassifyError(CheckBilateral, transientLog)}, 403, "dnsid_unclassified"},
		"contradictory + definitive REVOKED": {[]Finding{contra, {Check: CheckStatus, Class: Definitive, Code: "status_revoked"}}, 403, "dnsid_rejected"},
	} {
		d := Decide(Evidence{GI: "p3c-sys.test", KU: ku(t), Findings: c.fs})
		if d.Status != c.status || d.Code != c.code {
			t.Errorf("%s: %+v", name, d)
			continue
		}
		t.Logf("ROW decide [SYNTHETIC] %-56s [PASS] %d %s", name, d.Status, d.Code)
	}
	// No findings but no verified key or gi: never allow.
	if d := Decide(Evidence{}); d.Status != 403 {
		t.Fatalf("empty evidence: %+v", d)
	}
}
