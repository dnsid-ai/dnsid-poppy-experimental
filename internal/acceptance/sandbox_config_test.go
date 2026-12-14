package acceptance

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/dnsidev"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/fetch"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/native"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/p2b/dnsidstage"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/receiver"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/trace"
)

// Sandbox assurance configuration at the receiver assembly
// level (company configuration file → routes → stage).
func TestSandboxAssemblyGuards(t *testing.T) {
	pin := dnsidev.SandboxPin{Identity: "sbx-agent.example", GovernanceDomain: "sandbox-governance.example",
		EntityKey: "SYNTHETICentityKeyThumbprint0000000000000EK", OperationalKey: "SYNTHETICoperationalKeyThumbprint00000000KU"}
	base := func() receiver.FileConfig {
		return receiver.FileConfig{OrganizationName: "Phase 3 Test Shop", Domain: "shop.p3.test", Origin: "https://shop.p3.test",
			ExtensionEnabled: true, CAFile: "unused", ReplayCapacity: 1000, ClientCapacity: 100, DelegationCap: 100,
			Session:      native.SessionConfig{MaxLive: 100, MaxEnded: 100, IdleSeconds: 3600, LifetimeSeconds: 86400, TombstoneSeconds: 86400},
			SponsorZones: []string{"example"}, AcceptedSponsors: []string{"sandbox-governance.example"}, MaxStatusAge: time.Minute,
			DNSidEnvironment: "sandbox", SandboxRoutes: []string{"/api/restricted-sandbox"}, SandboxPin: pin}
	}
	asm := func(c receiver.FileConfig) error {
		_, err := receiver.AssembleWith(c, nil, fetch.Config{RootCAs: getWorld(t).ca.Pool()}, trace.NewSink(&syncBuf{}), &fakeEvidence{})
		return err
	}
	if err := asm(base()); err != nil {
		t.Fatalf("control: %v", err)
	}
	for name, mod := range map[string]func(c *receiver.FileConfig){
		"sandbox routes in the local environment":         func(c *receiver.FileConfig) { c.DNSidEnvironment = "local" },
		"sandbox routes with a Local registry URL":        func(c *receiver.FileConfig) { c.RegistryURL = dnsidstage.IsolatedRegistry },
		"Local reduced-assurance routes in sandbox env":   func(c *receiver.FileConfig) { c.LocalReducedRoutes = []string{"/api/restricted-local"} },
		"same route in both profiles":                     func(c *receiver.FileConfig) { c.LocalReducedRoutes = []string{"/api/restricted-sandbox"} },
		"sandbox profile on the ordinary route":           func(c *receiver.FileConfig) { c.SandboxRoutes = []string{"/api/ordinary"} },
		"sandbox pin without sandbox routes":              func(c *receiver.FileConfig) { c.SandboxRoutes = nil },
		"sandbox routes with the extension disabled":      func(c *receiver.FileConfig) { c.ExtensionEnabled = false },
		"sandbox pin governance not an accepted sponsor":  func(c *receiver.FileConfig) { c.AcceptedSponsors = []string{"p3c-sys.test"} },
	} {
		c := base()
		mod(&c)
		if err := asm(c); err == nil {
			t.Errorf("%s: accepted", name)
			continue
		} else {
			t.Logf("ROW sandbox-assembly %-48s [PASS] refused: %v", name, err)
		}
	}
	// Strict file parsing of sandbox_pin.
	dir := t.TempDir()
	for name, body := range map[string]string{
		"extra member":       `"sandbox_pin":{"identity":"a.ac","governance_domain":"g","entity_key_thumbprint":"e","operational_key_thumbprint":"o","extra":"x"}`,
		"missing member":     `"sandbox_pin":{"identity":"a.ac","governance_domain":"g","entity_key_thumbprint":"e"}`,
		"non-string member":  `"sandbox_pin":{"identity":1,"governance_domain":"g","entity_key_thumbprint":"e","operational_key_thumbprint":"o"}`,
		"unknown environment": `"dnsid_environment":"prod"`,
	} {
		f := filepath.Join(dir, strings.ReplaceAll(name, " ", "_")+".json")
		os.WriteFile(f, []byte(`{"organization_name":"x","domain":"d","origin":"https://d","ca_file":"c",`+body+`}`), 0o600)
		if _, err := receiver.LoadFileConfig(f); err == nil {
			t.Errorf("config %s: accepted", name)
			continue
		}
		t.Logf("ROW sandbox-config-file %-30s [PASS] refused", name)
	}
}
