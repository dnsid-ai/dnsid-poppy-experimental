package dnsidev

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"

	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/p2b/dnsidstage"
)

// Without a real lifecycle-log reader, restricted access
// is denied in every mode, before any DNSid key, log or status evidence is
// accepted. The fixtures follow the SDK's own in-memory VerifyDomain example
// (fixed TXT answers and documents; no network, no DNSid service). The
// record and keys are SYNTHETIC; this is not live DNSid validation.

type impl4Resolver map[string][]dnsid.TXTRecordRData

func (r impl4Resolver) FetchTXT(_ context.Context, name string) ([]dnsid.TXTRecordRData, dnsid.DNSSECState, error) {
	return r[name], dnsid.DNSSECStateUnsigned, nil
}

type impl4Fetcher map[string]json.RawMessage

func (f impl4Fetcher) FetchJSON(_ context.Context, rawURL string, _ dnsid.FetchOptions) (json.RawMessage, *tls.Certificate, error) {
	body, ok := f[rawURL]
	if !ok {
		return nil, nil, fmt.Errorf("no fixture for %s", rawURL)
	}
	return body, nil, nil
}

const impl4Domain = "agent.example"

// impl4Manager returns a verify-only IdentityManager over in-memory fixtures.
// registry nil: no registry (the SDK supplies a NoopLogReader).
func impl4Manager(t *testing.T, registry *dnsidlog.LogRegistry) *dnsid.IdentityManager {
	t.Helper()
	entityKey := dnsid.GenerateES256KeyProvider()
	operationalKey := dnsid.GenerateEd25519KeyProvider()
	publisher, err := dnsid.NewIdentityManager(dnsid.Config{Identity: &dnsid.IdentityConfig{
		Domain:       impl4Domain,
		GovernanceID: impl4Domain,
		LogRef:       "impl4-log:1",
		StatusURL:    "https://" + impl4Domain + "/dnsid-status.json",
		KeyURL:       "https://" + impl4Domain + "/jwks.json",
		EntityKeyURL: "https://" + impl4Domain + "/entity-jwks.json",
	}}, operationalKey, dnsid.WithEntityKeyProvider(entityKey))
	if err != nil {
		t.Fatal(err)
	}
	record, err := publisher.CreateTXTRecord()
	if err != nil {
		t.Fatal(err)
	}
	ekJSON, _ := json.Marshal(publisher.GetEntityKeySet().Raw())
	kuJSON, _ := json.Marshal(publisher.GetKeySet().Raw())
	status := `{"state":"ACTIVE","lastTransitionAt":"` + time.Now().UTC().Format(time.RFC3339) + `"}`
	opts := []dnsid.IdentityManagerOption{
		dnsid.WithDNSResolver(impl4Resolver{"_dnsid." + impl4Domain: {{Value: record.Serialize(), TTL: time.Minute}}}),
		dnsid.WithHTTPSFetcher(impl4Fetcher{record.EntityKeyURI: ekJSON, record.KeyURI: kuJSON, record.StatusURI: json.RawMessage(status)}),
	}
	if registry != nil {
		opts = append(opts, dnsid.WithLogRegistry(registry))
	}
	m, err := dnsid.NewIdentityManager(dnsid.Config{}, nil, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestNoRealLogReaderDeniesEveryMode(t *testing.T) {
	nilFactory := dnsidlog.NewLogRegistry()
	if err := nilFactory.Register("impl4-log", func(string) dnsidlog.LogReader { return nil }); err != nil {
		t.Fatal(err)
	}
	readers := map[string]*dnsidlog.LogRegistry{
		"no-registry (NoopLogReader)":         nil,
		"unregistered method (NoopLogReader)": dnsidlog.NewLogRegistry(),
		"factory returns nil (missing)":       nilFactory,
	}
	policies := map[string]dnsidstage.Policy{
		"production":              {MaxStatusAge: time.Minute},
		"local-reduced-assurance": {MaxStatusAge: time.Minute, LocalReducedAssurance: true},
	}
	for rn, reg := range readers {
		for pn, pol := range policies {
			t.Run(rn+"/"+pn, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				e := Collect(ctx, impl4Manager(t, reg), impl4Domain, pol)
				d := Decide(e)
				if d.Status != 403 || d.Outcome == "verified" {
					t.Fatalf("decision %+v; findings %+v", d, e.Findings)
				}
				if e.KU != nil || e.KUThumbprint != "" {
					t.Fatalf("operational key accepted without a real log reader")
				}
				// Sandbox profile: pins cannot remove the finding.
				pin := SandboxPin{Identity: impl4Domain, GovernanceDomain: impl4Domain, EntityKey: e.EKThumbprint, OperationalKey: e.KUThumbprint}
				if applied, _ := ApplySandboxProfile(&e, pin, impl4Domain); applied || Decide(e).Status != 403 {
					t.Fatalf("sandbox profile changed the decision: %+v", Decide(e))
				}
				first := "none"
				if len(e.Findings) > 0 {
					first = e.Findings[0].Check + ":" + e.Findings[0].Code
				}
				t.Logf("ROW impl4 %s/%s [PASS] %d %s findings=%d first=%s", rn, pn, d.Status, d.Code, len(e.Findings), first)
			})
		}
	}
}

// TestDefensiveLogReaderFinding: the receiver's own no_real_log_reader
// finding (reached only if the SDK verified a domain with a no-op reader) is
// definitive, and neither reduced assurance nor the Sandbox profile removes it.
func TestDefensiveLogReaderFinding(t *testing.T) {
	for _, pol := range []dnsidstage.Policy{{MaxStatusAge: time.Minute}, {MaxStatusAge: time.Minute, LocalReducedAssurance: true}} {
		e := Evidence{PresentedFQDNHint: impl4Domain, GI: impl4Domain, KU: ku(t), DNSSECStateActual: string(dnsid.DNSSECStateUnknown)}
		e.add(Finding{Check: CheckLogReader, Class: Definitive, Code: "no_real_log_reader"})
		ApplyDNSSEC(&e, dnsid.DNSSECStateUnknown, pol)
		if d := Decide(e); d.Status != 403 || d.Code != "dnsid_rejected" {
			t.Fatalf("policy %+v: %+v", pol, d)
		}
		if applied, _ := ApplySandboxProfile(&e, SandboxPin{Identity: impl4Domain, GovernanceDomain: impl4Domain}, impl4Domain); applied {
			t.Fatal("sandbox profile applied over no_real_log_reader")
		}
	}
}
