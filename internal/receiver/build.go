package receiver

import (
	"crypto/x509"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/dnsidev"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/ext"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/fetch"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/native"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/sjson"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/trace"
)

// FileConfig is the on-disk receiver configuration (strict JSON).
type FileConfig struct {
	OrganizationName string
	Domain           string
	Origin           string
	ExtensionEnabled bool
	CAFile           string              // trust anchor for outbound fetches (Phase 3 test CA)
	AllowPrivate     map[string][]string // host -> prefixes (explicit test destinations only)
	ReplayCapacity   int
	ClientCapacity   int
	DelegationCap    int
	Session          native.SessionConfig
	ClockStateFile   string // IR-5: persisted clock high-water mark ("" = process-local)
	// Extension (3C.4). Reduced assurance is off unless a route is listed.
	ExtAudience        string
	SponsorZones       []string
	AcceptedSponsors   []string
	MaxStatusAge       time.Duration
	LocalReducedRoutes []string
	RegistryURL        string // set by the caller from the SDK environment
	// Phase 3F.1b: Company-configured DNSid environment and the pinned
	// Sandbox experimental assurance profile (disabled unless routes listed).
	DNSidEnvironment string // "local" (default) | "sandbox"
	SandboxRoutes    []string
	SandboxPin       dnsidev.SandboxPin
}

// LoadFileConfig reads a strict-JSON config (duplicates rejected).
func LoadFileConfig(path string) (FileConfig, error) {
	var c FileConfig
	b, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	m, err := sjson.Object(b)
	if err != nil {
		return c, err
	}
	known := map[string]string{
		"organization_name": "string", "domain": "string", "origin": "string", "ca_file": "string",
		"extension_enabled": "bool", "allow_private": "object", "replay_capacity": "int", "client_capacity": "int",
		"delegation_capacity": "int", "session_max_live": "int", "session_max_ended": "int", "session_idle_seconds": "int",
		"session_lifetime_seconds": "int", "tombstone_seconds": "int", "session_journal_file": "string",
		"session_max_journal_bytes": "int", "clock_state_file": "string",
		"extension_audience": "string", "sponsor_zones": "array", "accepted_sponsors": "array",
		"max_status_age_seconds": "int", "local_reduced_assurance_routes": "array",
		"dnsid_environment": "string", "sandbox_experimental_routes": "array", "sandbox_pin": "object",
	}
	for k, v := range m {
		typ, ok := known[k]
		if !ok {
			return c, fmt.Errorf("config: unknown key %q", k)
		}
		good := false
		switch typ {
		case "string":
			_, good = v.(string)
		case "bool":
			_, good = v.(bool)
		case "object":
			_, good = v.(map[string]any)
		case "array":
			arr, isArr := v.([]any)
			good = isArr
			for _, e := range arr {
				if es, isStr := e.(string); !isStr || es == "" {
					good = false
				}
			}
		case "int":
			n, isInt := sjson.Int(m, k)
			good = isInt && n > 0
		}
		if !good {
			return c, fmt.Errorf("config: %q must be a %s", k, typ)
		}
	}
	str := func(k string) string { s, _ := m[k].(string); return s }
	num := func(k string, d int) int {
		if n, ok := sjson.Int(m, k); ok {
			return int(n)
		}
		return d
	}
	c.OrganizationName, c.Domain, c.Origin, c.CAFile = str("organization_name"), str("domain"), str("origin"), str("ca_file")
	c.ExtensionEnabled, _ = m["extension_enabled"].(bool)
	c.AllowPrivate = map[string][]string{}
	if ap, ok := m["allow_private"].(map[string]any); ok {
		for h, v := range ap {
			arr, ok := v.([]any)
			if !ok || h != strings.ToLower(h) {
				return c, fmt.Errorf("config: allow_private[%q] must be a lowercase host with a list of prefixes", h)
			}
			for _, p := range arr {
				s, ok := p.(string)
				if !ok {
					return c, fmt.Errorf("config: allow_private[%q]: prefixes must be strings", h)
				}
				c.AllowPrivate[h] = append(c.AllowPrivate[h], s)
			}
		}
	}
	c.ReplayCapacity = num("replay_capacity", 100000)
	c.ClientCapacity = num("client_capacity", 1000)
	c.DelegationCap = num("delegation_capacity", 10000)
	c.Session = native.SessionConfig{
		MaxLive: num("session_max_live", 10000), MaxEnded: num("session_max_ended", 10000),
		IdleSeconds: int64(num("session_idle_seconds", 86400)), LifetimeSeconds: int64(num("session_lifetime_seconds", 86400)),
		TombstoneSeconds: int64(num("tombstone_seconds", 30*86400)), JournalFile: str("session_journal_file"),
		MaxJournalBytes: int64(num("session_max_journal_bytes", native.DefaultMaxJournalBytes)),
	}
	c.ClockStateFile = str("clock_state_file")
	strs := func(k string) []string {
		var out []string
		if arr, ok := m[k].([]any); ok {
			for _, e := range arr {
				out = append(out, e.(string))
			}
		}
		return out
	}
	c.ExtAudience = str("extension_audience")
	c.SponsorZones, c.AcceptedSponsors, c.LocalReducedRoutes = strs("sponsor_zones"), strs("accepted_sponsors"), strs("local_reduced_assurance_routes")
	c.MaxStatusAge = time.Duration(num("max_status_age_seconds", 60)) * time.Second
	c.DNSidEnvironment = str("dnsid_environment")
	if c.DNSidEnvironment == "" {
		c.DNSidEnvironment = "local"
	}
	if c.DNSidEnvironment != "local" && c.DNSidEnvironment != "sandbox" {
		return c, fmt.Errorf("config: dnsid_environment must be \"local\" or \"sandbox\"")
	}
	c.SandboxRoutes = strs("sandbox_experimental_routes")
	if sp, ok := m["sandbox_pin"].(map[string]any); ok {
		want := map[string]*string{"identity": &c.SandboxPin.Identity, "governance_domain": &c.SandboxPin.GovernanceDomain,
			"entity_key_thumbprint": &c.SandboxPin.EntityKey, "operational_key_thumbprint": &c.SandboxPin.OperationalKey}
		for k, v := range sp {
			dst, known := want[k]
			str, isStr := v.(string)
			if !known || !isStr || str == "" {
				return c, fmt.Errorf("config: sandbox_pin: invalid member %q", k)
			}
			*dst = str
		}
		if len(sp) != len(want) {
			return c, fmt.Errorf("config: sandbox_pin needs exactly identity, governance_domain, entity_key_thumbprint, operational_key_thumbprint")
		}
	}
	if c.Domain == "" || c.Origin == "" || c.CAFile == "" || c.OrganizationName == "" {
		return c, fmt.Errorf("config: organization_name, domain, origin and ca_file are required")
	}
	return c, nil
}

// Parts are the assembled components (exposed for tests).
type Parts struct {
	Server   *Server
	Verifier *native.Verifier
	Sessions *native.SessionStore
	Replay   *native.ReplayStore
	Clients  *native.ClientStore
	Clock    *native.Clock
}

// Assemble builds the receiver from a FileConfig with the extension disabled
// unless evidence is supplied (AssembleWith). resolver/dial may be nil.
func Assemble(c FileConfig, clock *native.Clock, fc fetch.Config, sink *trace.Sink) (*Parts, error) {
	return AssembleWith(c, clock, fc, sink, nil)
}

// AssembleWith builds the receiver; ev is the DNSid evidence for the
// extension and is required when the extension is enabled.
func AssembleWith(c FileConfig, clock *native.Clock, fc fetch.Config, sink *trace.Sink, ev ext.Evidence) (*Parts, error) {
	if fc.RootCAs == nil {
		pem, err := os.ReadFile(c.CAFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("ca_file: no certificates")
		}
		fc.RootCAs = pool
	}
	if fc.AllowPrivate == nil {
		fc.AllowPrivate = map[string][]netip.Prefix{}
		for h, ps := range c.AllowPrivate {
			for _, p := range ps {
				pp, err := netip.ParsePrefix(p)
				if err != nil {
					return nil, fmt.Errorf("allow_private %s: %w", h, err)
				}
				fc.AllowPrivate[h] = append(fc.AllowPrivate[h], pp)
			}
		}
	}
	if clock == nil {
		clock = native.NewClock()
	}
	if c.ClockStateFile != "" {
		if err := clock.OpenClockState(c.ClockStateFile); err != nil {
			return nil, err
		}
	}
	_, h := clock.Observe()
	f := fetch.New(fc)
	clients := native.NewClientStore(f, clock.Mono, c.ClientCapacity)
	replay := native.NewReplayStore(c.ReplayCapacity)
	sessions, err := native.OpenSessionStore(c.Session, h)
	if err != nil {
		return nil, err
	}
	v := native.NewVerifier(native.Config{
		Audience: "https://" + c.Domain, PublicOrigin: c.Origin, Clock: clock,
		Clients: clients, Delegations: native.NewDelegationCache(c.DelegationCap), Replay: replay,
	})
	routes := DefaultRoutes()
	extRoutes := map[string]ext.Route{}
	for _, rt := range c.LocalReducedRoutes {
		if routes[rt] != Restricted {
			return nil, fmt.Errorf("local_reduced_assurance_routes: %s is not a restricted route", rt)
		}
		extRoutes[rt] = ext.Route{LocalReducedAssurance: true}
	}
	for _, rt := range c.SandboxRoutes {
		if routes[rt] != Restricted {
			return nil, fmt.Errorf("sandbox_experimental_routes: %s is not a restricted route", rt)
		}
		if extRoutes[rt].LocalReducedAssurance {
			return nil, fmt.Errorf("sandbox_experimental_routes: %s is also a Local reduced-assurance route", rt)
		}
		pin := c.SandboxPin
		extRoutes[rt] = ext.Route{Sandbox: &pin}
	}
	if len(c.SandboxRoutes) == 0 && c.SandboxPin != (dnsidev.SandboxPin{}) {
		return nil, fmt.Errorf("sandbox_pin set without sandbox_experimental_routes")
	}
	var stage *ext.Stage
	if c.ExtensionEnabled {
		aud := c.ExtAudience
		if aud == "" {
			aud = "https://" + c.Domain
		}
		stage, err = ext.New(ext.Config{Enabled: true, Audience: aud, SponsorZones: c.SponsorZones, AcceptedSponsors: c.AcceptedSponsors,
			MaxStatusAge: c.MaxStatusAge, RegistryURL: c.RegistryURL, Environment: c.DNSidEnvironment}, ev, extRoutes)
		if err != nil {
			return nil, err
		}
	} else if len(extRoutes) > 0 {
		return nil, fmt.Errorf("local_reduced_assurance_routes or sandbox_experimental_routes set while the extension is disabled")
	}
	srv := New(Config{OrganizationName: c.OrganizationName, Domain: c.Domain, Origin: c.Origin, ExtensionEnabled: c.ExtensionEnabled,
		Routes: routes, ExtRoutes: extRoutes, Ext: stage}, v, sessions, sink)
	return &Parts{Server: srv, Verifier: v, Sessions: sessions, Replay: replay, Clients: clients, Clock: clock}, nil
}
