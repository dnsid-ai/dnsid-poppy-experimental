package acceptance

import (
	"context"
	"strings"
	"testing"

	dnsid "github.com/dnsid-ai/dnsid-go"
	dnsidlog "github.com/dnsid-ai/dnsid-go/log"

	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/dnsidev"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/p2b/dnsidstage"
)

// Route level, in process: with the evidence a receiver
// gets when no real lifecycle-log reader is available, both restricted
// routes (production and Local reduced assurance) deny with 403, and an
// ordinary route is unaffected and makes no DNSid call. The evidence is
// SYNTHETIC but built from the SDK's own NoopLogReader error and the
// package's real classification.
func TestRoutesWithoutRealLogReader(t *testing.T) {
	_, noopErr := dnsidlog.NoopLogReader{Method: "impl4-log"}.VerifyBilateralBinding(context.Background(), dnsidlog.BilateralBindingInput{})
	if noopErr == nil {
		t.Fatal("test precondition: NoopLogReader returned no error")
	}
	variants := map[string]func(fqdn string, pol dnsidstage.Policy) dnsidev.Evidence{
		// dnsid-go v0.48.0: domain verification itself fails for a no-op reader.
		"sdk-domain-verification": func(fqdn string, pol dnsidstage.Policy) dnsidev.Evidence {
			e := dnsidev.Evidence{PresentedFQDNHint: fqdn, ReducedAssuranceEnabled: pol.LocalReducedAssurance}
			e.Findings = append(e.Findings, dnsidev.ClassifyError(dnsidev.CheckDomain, noopErr))
			return e
		},
		// The receiver's own defensive check (verified record, no-op reader).
		"receiver-no_real_log_reader": func(fqdn string, pol dnsidstage.Policy) dnsidev.Evidence {
			e := dnsidev.Evidence{PresentedFQDNHint: fqdn, GI: fqdn, ReducedAssuranceEnabled: pol.LocalReducedAssurance}
			dnsidev.ApplyDNSSEC(&e, dnsid.DNSSECStateUnknown, pol)
			e.Findings = append(e.Findings, dnsidev.Finding{Check: dnsidev.CheckLogReader, Class: dnsidev.Definitive, Code: "no_real_log_reader"})
			return e
		},
	}
	for name, result := range variants {
		t.Run(name, func(t *testing.T) {
			w := newExtWorld(t)
			w.ev.result = result
			bA := w.bindingFor("A", nil)
			for _, path := range []string{"/api/restricted", rstLocal} {
				c0 := w.ev.calls.Load()
				resp, _ := w.send(extReq{root: "A", path: path, binding: bA}, nil)
				if resp.Status != 403 || !strings.HasPrefix(resp.Decide, "extension:dnsid_") || w.ev.calls.Load()-c0 != 1 {
					t.Fatalf("%s: %d %v decide=%s calls=%d", path, resp.Status, resp.Body["error"], resp.Decide, w.ev.calls.Load()-c0)
				}
				t.Logf("ROW impl4-route %s %s [PASS] 403 %v %s", name, path, resp.Body["error"], resp.Decide)
			}
			c0 := w.ev.calls.Load()
			resp, _ := w.send(extReq{root: "A", path: "/api/ordinary", binding: bA, decl: "-"}, nil)
			if resp.Status != 200 || resp.Decide != "native_pass" || w.ev.calls.Load() != c0 {
				t.Fatalf("ordinary route: %d %s calls=%d", resp.Status, resp.Decide, w.ev.calls.Load()-c0)
			}
			t.Logf("ROW impl4-route %s /api/ordinary [PASS] 200 native_pass dnsid_calls=0", name)
		})
	}
}
