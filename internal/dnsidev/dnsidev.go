// Package dnsidev is the Phase 3D (C4-IR-1) DNSid evidence collector and
// classifier for the extension stage (SECURITY-CONTRACT §4 step 8, §18).
//
// It replaces the C4 use of the reused Phase 2B dnsidstage.Verify for the
// extension, because that function flattens SDK errors into maps (losing
// types) and mixes untyped placeholders ("skipped", "current keys
// unavailable") with real errors. dnsidstage itself is unchanged and still
// provides Policy and the Local reduced-assurance Guard.
//
// Every check yields zero or one Finding. A Finding's class is decided only
// from typed SDK evidence (error types, VerificationCode, Transient(), SDK
// enumerations), never from error message text:
//
//	definitive  typed negative evidence (revocation, invalid lifecycle,
//	            DNSSEC FAILED, non-active state, policy-failing key layout)
//	unavailable typed temporary unavailability (Transient()==true, context
//	            deadline), stale status, production DNSSEC UNKNOWN
//	unknown     anything not positively classified: untyped errors,
//	            unrecognised codes, non-transient errors without a known
//	            verdict code, SDK contract anomalies
//
// Decide applies a fixed precedence: definitive (403) > unknown (403, no
// retry promise) > unavailable (503 + Retry-After) > verified. Transient
// evidence therefore never overrides definitive negative evidence, and
// ambiguous evidence never yields 503 or 200.
package dnsidev

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/lestrrat-go/jwx/v3/jwk"

	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/p2b/dnsidstage"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/safediag"
)

// Class is a finding's classification.
type Class string

const (
	Definitive  Class = "definitive"
	Unavailable Class = "unavailable"
	Unknown     Class = "unknown"
)

// Checks, in evaluation order.
const (
	CheckDomain        = "verify_domain"
	CheckDNSSEC        = "dnssec"
	CheckLogReader     = "log_reader"
	CheckKeys          = "current_keys"
	CheckKeyLayout     = "key_layout"
	CheckBilateral     = "bilateral_binding"
	CheckContinuity    = "operational_continuity"
	CheckNonRevocation = "non_revocation"
	CheckStatus        = "status_state"
	CheckStatusAge     = "status_age"
)

// Finding is one check's negative or incomplete result.
type Finding struct {
	Check        string `json:"check"`
	Class        Class  `json:"class"`
	Code         string `json:"code"`                    // SDK code or local observation code
	ErrType      string `json:"err_type,omitempty"`      // Go type of the outermost error
	InnerLogCode string `json:"inner_log_code,omitempty"` // dnsidlog.VerificationError code, if wrapped
	SDKTransient *bool  `json:"sdk_transient,omitempty"`  // as reported by the SDK, when typed
	AgentState   string `json:"agent_state,omitempty"`    // VerificationError.AgentState(), when the SDK sets it
	Diag         string `json:"diag,omitempty"`           // safediag fields only (no message text); never used to classify
	Synthetic    bool   `json:"synthetic,omitempty"`      // constructed by a test, not observed from the SDK
}

// definitiveCodes are root dnsid.VerificationCode values that, when the SDK
// reports Transient()==false, are negative evidence about the identity.
// Codes outside this set (dns_resolution, CHECKPOINT_STORE_ERROR, the
// application-profile codes, any future code) are "unknown".
var definitiveCodes = map[dnsid.VerificationCode]bool{
	dnsid.VerificationCodeDNSSECFailed:            true,
	dnsid.VerificationCodeRecordNotFound:          true,
	dnsid.VerificationCodeRecordInvalid:           true,
	dnsid.VerificationCodeSignatureInvalid:        true,
	dnsid.VerificationCodeTLSError:                true,
	dnsid.VerificationCodeKeyAgeExceeded:          true,
	dnsid.VerificationCodeStatusUnavailable:       true, // non-transient only: 4xx from the status endpoint
	dnsid.VerificationCodeStatusNotActive:         true,
	dnsid.VerificationCodeJWKSUnavailable:         true, // non-transient only: e.g. 404/410 (Phase 2A revocation)
	dnsid.VerificationCodeCounterpartyNotAccepted: true,
	dnsid.VerificationCodeChainContinuity:         true,
	dnsid.VerificationCodeDuplicateIssuance:       true,
	dnsid.VerificationCodeInvalidEvidence:         true,
	dnsid.VerificationCodeIncompleteStream:        true,
	dnsid.VerificationCodeKeyContinuity:           true,
	dnsid.VerificationCodeInvalidMigration:        true,
	dnsid.VerificationCodeTerminalState:           true,
	dnsid.VerificationCodeLogRollback:             true,
	dnsid.VerificationCodeLogFork:                 true,
	dnsid.VerificationCodeLogInconsistent:         true,
}

// intrinsicVerdictCodes are definitive codes that the pinned SDK documents or
// constructs as permanent verdicts; a Transient()==true flag on one of them is
// contradictory evidence (Phase 3E B1). jwks_unavailable, status_unavailable
// and log_error are conditional: the SDK legitimately marks them transient
// during outages.
var intrinsicVerdictCodes = map[dnsid.VerificationCode]bool{}

func init() {
	for c := range definitiveCodes {
		switch c {
		case dnsid.VerificationCodeJWKSUnavailable, dnsid.VerificationCodeStatusUnavailable:
		default:
			intrinsicVerdictCodes[c] = true
		}
	}
}

// definitiveLogCodes are dnsidlog lifecycle-reducer codes (wrapped by the SDK
// as log_error, Transient()==false) that are definitive lifecycle evidence.
var definitiveLogCodes = map[string]bool{
	dnsidlog.VerificationCodeGenesisRequired:         true,
	dnsidlog.VerificationCodeDuplicateIssuance:       true,
	dnsidlog.VerificationCodeInvalidIssuance:         true,
	dnsidlog.VerificationCodeTerminalState:           true,
	dnsidlog.VerificationCodeDomainMismatch:          true,
	dnsidlog.VerificationCodeKeyContinuity:           true,
	dnsidlog.VerificationCodeInvalidRevocationReason: true,
	dnsidlog.VerificationCodeInvalidMigration:        true,
	dnsidlog.VerificationCodeSnapshotEmpty:           true,
	dnsidlog.VerificationCodeSnapshotNonPrefix:       true,
}

func boolp(b bool) *bool { return &b }

// ClassifyError classifies a non-nil error from check. It inspects only types
// and SDK-provided codes/flags.
func ClassifyError(check string, err error) Finding {
	f := Finding{Check: check, Class: Unknown, Code: "unclassified_error", ErrType: fmt.Sprintf("%T", err), Diag: safediag.Of(err).String()}
	var ve *dnsid.VerificationError
	var le *dnsidlog.VerificationError
	hasLog := errors.As(err, &le)
	if hasLog {
		f.InnerLogCode = le.Code()
	}
	switch {
	case errors.As(err, &ve):
		f.Code = string(ve.Code())
		f.SDKTransient = boolp(ve.Transient())
		f.AgentState = string(ve.AgentState())
		innerVerdict := ve.Code() == dnsid.VerificationCodeLogError && hasLog && definitiveLogCodes[le.Code()]
		switch {
		case intrinsicVerdictCodes[ve.Code()] && ve.Transient(), innerVerdict && (ve.Transient() || le.Transient()):
			// Phase 3E B1: a verdict code (or a wrapped lifecycle verdict)
			// flagged transient is contradictory typed evidence. A definitive
			// verdict cannot safely be established from it, and retry is not
			// known to help: unknown (403, no Retry-After), never unavailable.
			f.Class = Unknown
			f.Code = "contradictory:" + f.Code
			if innerVerdict {
				f.Code += "/" + le.Code()
			}
		case ve.Transient():
			f.Class = Unavailable
		case definitiveCodes[ve.Code()]:
			f.Class = Definitive
		case ve.Code() == dnsid.VerificationCodeLogError && hasLog && definitiveLogCodes[le.Code()] && !le.Transient():
			// Lifecycle reducer verdict wrapped as log_error by the SDK.
			f.Class = Definitive
		case ve.Code() == dnsid.VerificationCodeLogError && isParseOrValidation(err):
			// Malformed log evidence (ParseError/ValidationError are
			// permanent by SDK contract).
			f.Class = Definitive
		default:
			// e.g. non-transient log_error wrapping an unclassified cause:
			// the SDK defaulted Transient to false; that is not a verdict.
			f.Class = Unknown
		}
	case errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled):
		f.Code, f.Class = "context_deadline", Unavailable
	case hasLog:
		f.Code = le.Code()
		f.SDKTransient = boolp(le.Transient())
		switch {
		case definitiveLogCodes[le.Code()] && le.Transient():
			f.Class, f.Code = Unknown, "contradictory:"+le.Code()
		case le.Transient():
			f.Class = Unavailable
		case definitiveLogCodes[le.Code()]:
			f.Class = Definitive
		}
	case isParseOrValidation(err):
		f.Code, f.Class = "evidence_malformed", Definitive
	default:
		var tr interface{ Transient() bool }
		if errors.As(err, &tr) {
			f.SDKTransient = boolp(tr.Transient())
			if tr.Transient() {
				f.Code, f.Class = "transient_error", Unavailable
			}
		}
	}
	return f
}

func isParseOrValidation(err error) bool {
	var pe *dnsid.ParseError
	var va *dnsid.ValidationError
	return errors.As(err, &pe) || errors.As(err, &va)
}

// Evidence is the collected Phase N evidence for one presented FQDN hint.
type Evidence struct {
	PresentedFQDNHint       string
	Findings                []Finding
	DNSSECStateActual       string
	DNSSECDecision          string
	ReducedAssuranceEnabled bool
	ReducedAssuranceApplied bool
	LogReaderType           string
	KUThumbprint            string
	KUAlg                   string
	EKNotKU                 bool
	EKThumbprint            string // verified record-signing (entity) key thumbprint
	KUCount                 int    // number of keys served at ku
	SandboxApplied          bool   // Phase 3F.1b: Sandbox experimental profile removed the dnssec_unknown finding
	LoggedState             string
	StatusState             string
	StatusAge               time.Duration
	LastStatusCheckAt       time.Time
	VerifiedAt              time.Time     // SDK VerifiedDomain.VerifiedAt (full verification time)
	DNSTTL                  time.Duration // SDK VerifiedDomain.DNSTTL
	CacheExpiry             time.Time     // SDK VerifiedDomain.Expiry (cache-reuse deadline)
	GI                      string  // from the verified record; used only if Decide → verified
	KU                      jwk.Key // the DNSid-verified ku; used only if Decide → verified
}

func (e *Evidence) add(f Finding) { e.Findings = append(e.Findings, f) }

// Collect gathers evidence through the dnsid-go v0.48.0 IdentityManager. It
// performs the same checks as Phase 2B dnsidstage.Verify, but keeps each
// check's typed classification and never records a skipped dependent check
// as an error.
func Collect(ctx context.Context, idm *dnsid.IdentityManager, fqdn string, pol dnsidstage.Policy) Evidence {
	e := Evidence{PresentedFQDNHint: fqdn, ReducedAssuranceEnabled: pol.LocalReducedAssurance, DNSSECStateActual: "not_reached", DNSSECDecision: "not_reached"}
	vd, err := idm.VerifyDomain(ctx, fqdn)
	if err != nil {
		e.add(ClassifyError(CheckDomain, err))
		return e
	}
	rec := vd.Record()
	e.GI = rec.GovernanceID
	e.VerifiedAt, e.DNSTTL, e.CacheExpiry = vd.VerifiedAt(), vd.DNSTTL(), vd.Expiry()
	ApplyDNSSEC(&e, vd.DNSSECState(), pol)

	lr := vd.LogReader()
	e.LogReaderType = fmt.Sprintf("%T", lr)
	if _, isNoop := lr.(dnsidlog.NoopLogReader); lr == nil || isNoop {
		e.add(Finding{Check: CheckLogReader, Class: Definitive, Code: "no_real_log_reader"})
		return e
	}
	ku, kuErr := vd.KeySet().CurrentOperationalSigningKey(dnsid.DefaultPublishProfile)
	ek, ekErr := vd.RecordSigningKeySet().CurrentRecordSigningKey(dnsid.DefaultPublishProfile)
	for _, ke := range []error{kuErr, ekErr} {
		if ke != nil {
			e.add(ClassifyError(CheckKeys, ke))
		}
	}
	var ekThumb string
	if kuErr == nil {
		e.KUThumbprint, _ = ku.Thumbprint()
		e.KUAlg = string(ku.Alg())
		e.KU = ku.Raw()
	}
	if ekErr == nil {
		ekThumb, _ = ek.Thumbprint()
		e.EKThumbprint = ekThumb
	}
	e.EKNotKU = e.KUThumbprint != "" && ekThumb != "" && e.KUThumbprint != ekThumb
	if kuErr == nil && ekErr == nil && !e.EKNotKU {
		e.add(Finding{Check: CheckKeyLayout, Class: Definitive, Code: "ek_equals_ku"})
	}
	e.KUCount = len(vd.KeySet().SigningKeys())
	if n := e.KUCount; n != 1 {
		e.add(Finding{Check: CheckKeyLayout, Class: Definitive, Code: fmt.Sprintf("ku_serves_%d_keys", n)})
	}
	if kuErr == nil && ekErr == nil {
		bb, bbErr := lr.VerifyBilateralBinding(ctx, dnsidlog.BilateralBindingInput{Domain: fqdn, GovernanceID: rec.GovernanceID, EntityKey: ek.Raw(), OperationalKey: ku.Raw()})
		if bbErr != nil {
			e.add(ClassifyError(CheckBilateral, bbErr))
		} else if cErr := lr.VerifyOperationalContinuity(ctx, fqdn, bb.InitialOperationalThumbprint, e.KUThumbprint); cErr != nil {
			e.add(ClassifyError(CheckContinuity, cErr))
		}
		// Continuity is not evaluated when bilateral binding failed: that is
		// a dependency, not a second error.
	}
	ev, nrErr := vd.VerifyLogEvidence(ctx, time.Time{})
	ApplyNonRevocation(&e, ev.LoggedState, nrErr)
	st := vd.Status()
	var state dnsidlog.AgentState
	if st != nil {
		state = st.State
	}
	ApplyStatus(&e, st != nil, state, vd.LastStatusCheckAt(), time.Now(), pol.MaxStatusAge)
	return e
}

// ApplyDNSSEC records the DNSSEC route-policy finding (v2.0 policy).
func ApplyDNSSEC(e *Evidence, s dnsid.DNSSECState, pol dnsidstage.Policy) {
	e.DNSSECStateActual = string(s)
	switch s {
	case dnsid.DNSSECStateValid:
		e.DNSSECDecision = "continue (VALID)"
	case dnsid.DNSSECStateUnsigned:
		if pol.PermitUnsigned {
			e.DNSSECDecision = "continue (UNSIGNED, route permits reduced-assurance WebPKI path)"
		} else {
			e.DNSSECDecision = "reject (UNSIGNED not permitted on this route)"
			e.add(Finding{Check: CheckDNSSEC, Class: Definitive, Code: "dnssec_unsigned_not_permitted"})
		}
	case dnsid.DNSSECStateFailed:
		e.DNSSECDecision = "reject (FAILED)"
		e.add(Finding{Check: CheckDNSSEC, Class: Definitive, Code: "dnssec_failed"})
	case dnsid.DNSSECStateUnknown:
		if pol.LocalReducedAssurance {
			e.DNSSECDecision = "continue (UNKNOWN; LOCAL REDUCED-ASSURANCE OVERRIDE — isolated test only)"
			e.ReducedAssuranceApplied = true
		} else {
			e.DNSSECDecision = "withhold (UNKNOWN; production policy)"
			e.add(Finding{Check: CheckDNSSEC, Class: Unavailable, Code: "dnssec_unknown"})
		}
	default:
		e.DNSSECDecision = "withhold (unrecognised DNSSEC state)"
		e.add(Finding{Check: CheckDNSSEC, Class: Unknown, Code: "dnssec_state_unrecognised"})
	}
}

var knownStates = map[dnsidlog.AgentState]bool{
	dnsidlog.AgentStatePending: true, dnsidlog.AgentStateProvisioning: true, dnsidlog.AgentStateVerifying: true,
	dnsidlog.AgentStateActive: true, dnsidlog.AgentStateRetired: true, dnsidlog.AgentStateRevoked: true,
}

// ApplyNonRevocation records the operation-time log evidence. By SDK contract
// (VerifiedDomain.VerifyLogEvidence) the evidence is zeroed whenever an error
// is returned; a logged state reported together with an error is therefore a
// contract anomaly (unknown), never definitive and never ignored.
func ApplyNonRevocation(e *Evidence, logged dnsidlog.AgentState, err error) {
	e.LoggedState = string(logged)
	switch {
	case err != nil:
		e.add(ClassifyError(CheckNonRevocation, err))
		if logged != "" {
			e.add(Finding{Check: CheckNonRevocation, Class: Unknown, Code: "logged_state_reported_with_error"})
		}
	case logged == dnsidlog.AgentStateActive:
	case knownStates[logged]:
		e.add(Finding{Check: CheckNonRevocation, Class: Definitive, Code: "logged_state_" + strings.ToLower(string(logged))})
	default:
		e.add(Finding{Check: CheckNonRevocation, Class: Unknown, Code: "logged_state_unrecognised"})
	}
}

// ApplyStatus records the status-document state and age. The SDK refreshes a
// cached status after StatusCheckInterval and returns an error if it cannot,
// so a status older than maxAge is evidence that could not be refreshed.
func ApplyStatus(e *Evidence, present bool, state dnsidlog.AgentState, checkedAt, now time.Time, maxAge time.Duration) {
	e.StatusState = string(state)
	e.LastStatusCheckAt = checkedAt
	switch {
	case !present:
		e.add(Finding{Check: CheckStatus, Class: Unknown, Code: "status_missing"})
	case state == dnsidlog.AgentStateActive:
	case knownStates[state]:
		e.add(Finding{Check: CheckStatus, Class: Definitive, Code: "status_" + strings.ToLower(string(state))})
	default:
		e.add(Finding{Check: CheckStatus, Class: Unknown, Code: "status_state_unrecognised"})
	}
	if checkedAt.IsZero() {
		e.add(Finding{Check: CheckStatusAge, Class: Unknown, Code: "status_check_time_missing"})
		return
	}
	e.StatusAge = now.Sub(checkedAt)
	if maxAge <= 0 || e.StatusAge > maxAge {
		e.add(Finding{Check: CheckStatusAge, Class: Unavailable, Code: "status_stale"})
	}
}

// Terminal reports a definitive finding that establishes a terminal lifecycle
// state (REVOKED or RETIRED, or a TERMINAL_STATE lifecycle verdict). Such a
// verdict cannot be undone (dnsid revoke: "There is no way to un-revoke"), so
// the extension stage remembers it (Phase 3E, D-3E-STICKY).
func Terminal(e Evidence) (string, bool) {
	for _, f := range e.Findings {
		if f.Class != Definitive {
			continue
		}
		switch {
		case f.Code == "status_revoked", f.Code == "status_retired", f.Code == "logged_state_revoked", f.Code == "logged_state_retired",
			f.Code == string(dnsid.VerificationCodeTerminalState), f.InnerLogCode == dnsidlog.VerificationCodeTerminalState,
			f.Code == string(dnsid.VerificationCodeStatusNotActive) && (f.AgentState == string(dnsidlog.AgentStateRevoked) || f.AgentState == string(dnsidlog.AgentStateRetired)):
			return f.Check + ":" + f.Code + agentSuffix(f), true
		}
	}
	return "", false
}

func agentSuffix(f Finding) string {
	if f.AgentState != "" {
		return ":" + f.AgentState
	}
	return ""
}

// SandboxPin is the receiving Company's configuration for the Phase 3F.1b
// Sandbox experimental assurance profile: the single designated disposable
// identity and its trusted key material. Specific to a non-rotating demo.
type SandboxPin struct {
	Identity         string // exact FQDN
	GovernanceDomain string // verified gi
	EntityKey        string // RFC 7638 thumbprint of the verified record-signing (entity) key
	OperationalKey   string // RFC 7638 thumbprint of the single verified ku key
}

// SandboxLabel is the non-secret assurance label for diagnostics/presenters.
const SandboxLabel = "SANDBOX EXPERIMENTAL — DNSSEC UNKNOWN"

// ApplySandboxProfile (Phase 3F.1b, SEC §21) evaluates the pins against
// VERIFIED evidence and, only if every pin matches and the sole remaining
// finding is the production-policy dnssec_unknown finding with an actual
// DNSSEC state of exactly UNKNOWN, removes that finding (SandboxApplied).
// It never removes any other finding, never applies to FAILED, UNSIGNED or
// unrecognised states, and does nothing when no verified record exists.
// mismatch names the first pin that does not match ("" if none).
func ApplySandboxProfile(e *Evidence, pin SandboxPin, hint string) (applied bool, mismatch string) {
	if e.GI == "" { // VerifyDomain did not produce a verified record: nothing to pin against
		return false, ""
	}
	switch {
	case pin.Identity == "" || hint != pin.Identity:
		return false, "identity"
	case pin.GovernanceDomain == "" || e.GI != pin.GovernanceDomain:
		return false, "governance_domain"
	case pin.EntityKey == "" || e.EKThumbprint != pin.EntityKey:
		return false, "entity_key"
	case pin.OperationalKey == "" || e.KUCount != 1 || e.KUThumbprint != pin.OperationalKey:
		return false, "operational_key"
	}
	if e.DNSSECStateActual != string(dnsid.DNSSECStateUnknown) || len(e.Findings) != 1 {
		return false, ""
	}
	f := e.Findings[0]
	if f.Check != CheckDNSSEC || f.Class != Unavailable || f.Code != "dnssec_unknown" {
		return false, ""
	}
	e.Findings = nil
	e.SandboxApplied = true
	e.DNSSECDecision = "continue (UNKNOWN; " + SandboxLabel + "; pinned identity and keys)"
	return true, ""
}

// Decision is the Phase N result.
type Decision struct {
	Outcome string // verified | rejected | unclassified | unavailable
	Status  int    // 0 (continue), 403 or 503
	Code    string // deciding check (without the "extension:" prefix)
}

// Decide applies the fixed precedence. It is a pure function of the findings.
func Decide(e Evidence) Decision {
	var def, unk, transient, stale, dnssec bool
	for _, f := range e.Findings {
		switch f.Class {
		case Definitive:
			def = true
		case Unavailable:
			switch f.Code {
			case "status_stale":
				stale = true
			case "dnssec_unknown":
				dnssec = true
			default:
				transient = true
			}
		default: // Unknown or any unexpected class value
			unk = true
		}
	}
	switch {
	case def:
		return Decision{"rejected", 403, "dnsid_rejected"}
	case unk:
		return Decision{"unclassified", 403, "dnsid_unclassified"}
	case transient:
		return Decision{"unavailable", 503, "dnsid_evidence_unavailable"}
	case stale:
		return Decision{"unavailable", 503, "dnsid_status_stale"}
	case dnssec:
		return Decision{"unavailable", 503, "dnsid_indeterminate"}
	}
	if e.KU == nil || e.GI == "" {
		// No finding but no verified key or gi: never allow on absent evidence.
		return Decision{"unclassified", 403, "dnsid_unclassified"}
	}
	return Decision{"verified", 0, ""}
}
