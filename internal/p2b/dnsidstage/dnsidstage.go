// Package dnsidstage is the receiver's DNSid verification stage. The checks are
// carried over unchanged in substance from this research's earlier DNSid
// verification gate (core, requireRealReader, classify), plus the v2.0 DNSSEC route policy.
//
// DNSSEC policy (v2.0): VALID → continue; UNSIGNED → withhold unless the route
// permits reduced assurance; FAILED → rejected; UNKNOWN → indeterminate.
// LocalReducedAssurance (default false) additionally lets UNKNOWN continue. It
// may only be enabled for the isolated Phase 2B registry and the .test zone;
// the actual DNSSEC state is always recorded either way.
package dnsidstage

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"
	"github.com/lestrrat-go/jwx/v3/jwk"
)

const IsolatedRegistry = "http://127.0.0.1:17855"

// Policy is the receiver's DNSid policy. The zero value is production policy.
type Policy struct {
	MaxStatusAge          time.Duration
	PermitUnsigned        bool // route allows the reduced-assurance WebPKI path for UNSIGNED
	LocalReducedAssurance bool // ISOLATED LOCAL TEST ONLY: treat UNKNOWN as continue
}

// Guard refuses LocalReducedAssurance outside the isolated Phase 2B Local registry.
func (p Policy) Guard(registryURL, domain string) error {
	if !p.LocalReducedAssurance {
		return nil
	}
	if registryURL != IsolatedRegistry {
		return fmt.Errorf("local_reduced_assurance refused: registry %q is not the isolated Phase 2B registry", registryURL)
	}
	if !strings.HasSuffix(domain, ".test") {
		return fmt.Errorf("local_reduced_assurance refused: %q is not in the .test zone", domain)
	}
	return nil
}

// Result is the dnsid_verification stage outcome.
type Result struct {
	Outcome                 string         `json:"outcome"` // verified | rejected | indeterminate
	Reasons                 []string       `json:"reasons,omitempty"`
	Error                   any            `json:"error,omitempty"`
	PresentedFQDNHint       string         `json:"presented_fqdn_hint"`
	VerifiedDNSid           string         `json:"verified_dnsid,omitempty"`
	GI                      string         `json:"gi,omitempty"`
	DNSSECStateActual       string         `json:"dnssec_state_actual"`
	DNSSECDecision          string         `json:"dnssec_decision"`
	ReducedAssuranceEnabled bool           `json:"local_reduced_assurance_enabled"`
	ReducedAssuranceApplied bool           `json:"local_reduced_assurance_applied"`
	SDKDNSSECMode           string         `json:"sdk_dnssec_mode"`
	LogReaderType           string         `json:"log_reader_type,omitempty"`
	KUThumbprint            string         `json:"ku_thumbprint,omitempty"`
	KUAlg                   string         `json:"ku_alg,omitempty"`
	KUCount                 int            `json:"ku_count,omitempty"`
	EKThumbprint            string         `json:"ek_thumbprint,omitempty"`
	EKNotKU                 bool           `json:"ek_ne_ku"`
	Bilateral               map[string]any `json:"bilateral_issuance,omitempty"`
	Continuity              map[string]any `json:"continuity_initial_to_current,omitempty"`
	NonRevocation           map[string]any `json:"log_non_revocation,omitempty"`
	Status                  any            `json:"status,omitempty"`
	StatusAge               string         `json:"status_age,omitempty"`
	LastStatusCheckAt       time.Time      `json:"last_status_check_at,omitempty"`
	VerifiedAt              time.Time      `json:"verified_at,omitempty"`
	KU                      jwk.Key        `json:"-"`
}

// Verify runs the DNSid stage for a presented FQDN hint.
func Verify(ctx context.Context, idm *dnsid.IdentityManager, sdkMode dnsid.DNSSECMode, fqdn string, pol Policy) Result {
	r := Result{PresentedFQDNHint: fqdn, ReducedAssuranceEnabled: pol.LocalReducedAssurance, SDKDNSSECMode: string(sdkMode)}
	vd, err := idm.VerifyDomain(ctx, fqdn)
	if err != nil {
		r.Error = ErrInfo(err)
		r.Outcome = Classify(err)
		r.DNSSECStateActual = "not_reached"
		r.DNSSECDecision = "not_reached"
		return r
	}
	r.VerifiedAt = vd.VerifiedAt().UTC()
	r.DNSSECStateActual = string(vd.DNSSECState())
	rec := vd.Record()
	r.GI = rec.GovernanceID
	reasons := []string{}
	indeterminate := false

	// DNSSEC route policy (decided by the adapter, not by the SDK mode).
	switch vd.DNSSECState() {
	case dnsid.DNSSECStateValid:
		r.DNSSECDecision = "continue (VALID)"
	case dnsid.DNSSECStateUnsigned:
		if pol.PermitUnsigned {
			r.DNSSECDecision = "continue (UNSIGNED, route permits reduced-assurance WebPKI path)"
		} else {
			r.DNSSECDecision = "withhold (UNSIGNED not permitted on this route)"
			reasons = append(reasons, "dnssec_unsigned_not_permitted")
		}
	case dnsid.DNSSECStateFailed:
		r.DNSSECDecision = "reject (FAILED)"
		reasons = append(reasons, "dnssec_failed")
	default: // UNKNOWN
		if pol.LocalReducedAssurance {
			r.DNSSECDecision = "continue (UNKNOWN; LOCAL REDUCED-ASSURANCE OVERRIDE — isolated test only)"
			r.ReducedAssuranceApplied = true
		} else {
			r.DNSSECDecision = "indeterminate (UNKNOWN; production policy withholds)"
			indeterminate = true
		}
	}

	t := fmt.Sprintf("%T", vd.LogReader())
	r.LogReaderType = t
	lr := vd.LogReader()
	if _, isNoop := lr.(dnsidlog.NoopLogReader); lr == nil || isNoop || strings.Contains(t, "Noop") {
		r.Outcome = "rejected"
		r.Reasons = append(reasons, "no_real_log_reader")
		return r
	}
	ku, kuErr := vd.KeySet().CurrentOperationalSigningKey(dnsid.DefaultPublishProfile)
	ek, ekErr := vd.RecordSigningKeySet().CurrentRecordSigningKey(dnsid.DefaultPublishProfile)
	if kuErr == nil {
		r.KUThumbprint, _ = ku.Thumbprint()
		r.KUAlg = string(ku.Alg())
		r.KU = ku.Raw()
	}
	r.KUCount = len(vd.KeySet().SigningKeys())
	if ekErr == nil {
		r.EKThumbprint, _ = ek.Thumbprint()
	}
	r.EKNotKU = r.KUThumbprint != "" && r.EKThumbprint != "" && r.KUThumbprint != r.EKThumbprint
	if !r.EKNotKU {
		reasons = append(reasons, "ek_ku_not_distinct_or_missing")
	}
	if r.KUCount != 1 {
		reasons = append(reasons, "ku_must_serve_exactly_one_key")
	}

	var bb dnsidlog.BilateralBinding
	bbErr := errors.New("current keys unavailable")
	if kuErr == nil && ekErr == nil {
		bb, bbErr = vd.LogReader().VerifyBilateralBinding(ctx, dnsidlog.BilateralBindingInput{Domain: fqdn, GovernanceID: rec.GovernanceID, EntityKey: ek.Raw(), OperationalKey: ku.Raw()})
	}
	r.Bilateral = map[string]any{"ok": bbErr == nil, "initial_operational_thumbprint": bb.InitialOperationalThumbprint, "initial_entity_thumbprint": bb.InitialEntityThumbprint, "timestamp": bb.Timestamp, "error": ErrInfo(bbErr)}
	if bbErr != nil {
		reasons = append(reasons, "bilateral_binding_unverified")
	}
	contErr := errors.New("skipped")
	if bbErr == nil {
		contErr = vd.LogReader().VerifyOperationalContinuity(ctx, fqdn, bb.InitialOperationalThumbprint, r.KUThumbprint)
	}
	r.Continuity = map[string]any{"ok": contErr == nil, "rotated": bbErr == nil && bb.InitialOperationalThumbprint != r.KUThumbprint, "error": ErrInfo(contErr)}
	if contErr != nil {
		reasons = append(reasons, "continuity_unverified")
	}
	ev, nrErr := vd.VerifyLogEvidence(ctx, time.Time{})
	r.NonRevocation = map[string]any{"ok": nrErr == nil, "logged_state": ev.LoggedState, "completeness_mode": ev.CompletenessMode, "freshness_time": ev.FreshnessTime, "error": ErrInfo(nrErr)}
	if nrErr != nil || ev.LoggedState != dnsidlog.AgentStateActive {
		if nrErr != nil && Classify(nrErr) == "indeterminate" {
			indeterminate = true
		} else {
			reasons = append(reasons, "non_revocation_unverified")
		}
	}
	st := vd.Status()
	r.Status = st
	r.LastStatusCheckAt = vd.LastStatusCheckAt().UTC()
	age := time.Since(vd.LastStatusCheckAt())
	r.StatusAge = age.String()
	if st == nil || st.State != dnsidlog.AgentStateActive {
		reasons = append(reasons, "inactive_identity")
	}
	if age > pol.MaxStatusAge {
		reasons = append(reasons, "stale_status")
	}
	r.VerifiedDNSid = fqdn
	r.Reasons = reasons
	switch {
	case len(reasons) > 0:
		r.Outcome = "rejected"
		r.VerifiedDNSid = ""
	case indeterminate:
		r.Outcome = "indeterminate"
		r.VerifiedDNSid = ""
	default:
		r.Outcome = "verified"
	}
	if r.Outcome != "verified" {
		r.KU = nil
	}
	return r
}

// Classify maps an SDK error to verified/rejected/indeterminate (Phase 2A).
func Classify(err error) string {
	if err == nil {
		return "verified"
	}
	var ve *dnsid.VerificationError
	if errors.As(err, &ve) {
		if ve.Transient() {
			return "indeterminate"
		}
		return "rejected"
	}
	var t interface{ Transient() bool }
	if errors.As(err, &t) && t.Transient() {
		return "indeterminate"
	}
	return "rejected"
}

// ErrInfo renders an error with SDK code/transient flags (Phase 2A).
func ErrInfo(err error) any {
	if err == nil {
		return nil
	}
	o := map[string]any{"type": fmt.Sprintf("%T", err), "message": err.Error()}
	var ve *dnsid.VerificationError
	if errors.As(err, &ve) {
		o["code"] = ve.Code()
		o["transient"] = ve.Transient()
	}
	return o
}
