package binding

// G-B5 offline vector tests. Mode: in-process, no network, disposable
// in-memory keys. These are unit tests of the binding verifier, the narrow
// signing service and the in-process DNSid-Binding field parser. The parser
// tests are NOT HTTP header-handling or interoperability tests.

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/lestrrat-go/jwx/v3/jwk"

	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/p2b/josex"
)

const (
	tClient = "https://agent.wayfinder.example/travel/client.json"
	tAud    = "https://auth.harbor.example"
	tDNSid  = "travel-agent.wayfinder.test"
)

type fixture struct {
	edPriv  ed25519.PrivateKey
	ecPriv  *ecdsa.PrivateKey
	edKU    jwk.Key
	ecKU    jwk.Key
	signerA string
	now     time.Time
}

func newFixture(t *testing.T) fixture {
	_, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	ecPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	edKU, err := jwk.Import(edPriv.Public())
	if err != nil {
		t.Fatal(err)
	}
	ecKU, err := jwk.Import(&ecPriv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpA, _ := josex.Thumbprint(&a.PublicKey)
	return fixture{edPriv: edPriv, ecPriv: ecPriv, edKU: edKU, ecKU: ecKU, signerA: tpA, now: time.Now()}
}

func (f fixture) payload() map[string]any {
	return map[string]any{"dnsid": tDNSid, "poppy_client_id": tClient, "poppy_delegation_signer_thumbprint": f.signerA,
		"aud": tAud, "iat": f.now.Unix(), "exp": f.now.Add(300 * time.Second).Unix()}
}

func signWith(t *testing.T, priv crypto.Signer, header, payload map[string]any) string {
	in, err := josex.SigningInput(header, payload)
	if err != nil {
		t.Fatal(err)
	}
	var sig []byte
	switch k := priv.(type) {
	case ed25519.PrivateKey:
		sig = ed25519.Sign(k, []byte(in))
	case *ecdsa.PrivateKey:
		sig, err = josex.SignES256(k, in)
		if err != nil {
			t.Fatal(err)
		}
	}
	return in + "." + josex.B64.EncodeToString(sig)
}

func (f fixture) input(compact string, ku jwk.Key) VerifyInput {
	return VerifyInput{Compact: compact, SessionDigest: Digest(compact), VerifiedDNSid: tDNSid, VerifiedKU: ku,
		AuthClientID: tClient, AuthSignerThumbprint: f.signerA, ReceiverAud: tAud, Now: f.now,
		FutureSkew: 30 * time.Second, AllowedAlgs: []string{"EdDSA", "ES256"}}
}

func edHeader() map[string]any { return map[string]any{"typ": Typ, "alg": "EdDSA", "kid": "d"} }
func ecHeader() map[string]any { return map[string]any{"typ": Typ, "alg": "ES256", "kid": "d"} }

func TestBindingVectors(t *testing.T) {
	f := newFixture(t)
	type tc struct {
		name   string
		build  func() VerifyInput
		reason string // "" means allow
	}
	mod := func(fn func(p map[string]any)) map[string]any { p := f.payload(); fn(p); return p }
	cases := []tc{
		{"allow EdDSA over Ed25519 D", func() VerifyInput { return f.input(signWith(t, f.edPriv, edHeader(), f.payload()), f.edKU) }, ""},
		{"allow ES256 over P-256 D", func() VerifyInput { return f.input(signWith(t, f.ecPriv, ecHeader(), f.payload()), f.ecKU) }, ""},
		{"missing typ", func() VerifyInput {
			return f.input(signWith(t, f.edPriv, map[string]any{"alg": "EdDSA", "kid": "d"}, f.payload()), f.edKU)
		}, "typ_missing"},
		{"wrong typ JWT", func() VerifyInput {
			return f.input(signWith(t, f.edPriv, map[string]any{"typ": "JWT", "alg": "EdDSA", "kid": "d"}, f.payload()), f.edKU)
		}, "typ_mismatch"},
		{"EdDSA header over P-256 key", func() VerifyInput {
			return f.input(signWith(t, f.ecPriv, map[string]any{"typ": Typ, "alg": "EdDSA", "kid": "d"}, f.payload()), f.ecKU)
		}, "alg_key_mismatch"},
		{"ES256 header over Ed25519 key", func() VerifyInput {
			return f.input(signWith(t, f.edPriv, map[string]any{"typ": Typ, "alg": "ES256", "kid": "d"}, f.payload()), f.edKU)
		}, "alg_key_mismatch"},
		{"alg none", func() VerifyInput {
			return f.input(signWith(t, f.edPriv, map[string]any{"typ": Typ, "alg": "none"}, f.payload()), f.edKU)
		}, "alg_not_allowed"},
		{"alg HS256", func() VerifyInput {
			return f.input(signWith(t, f.edPriv, map[string]any{"typ": Typ, "alg": "HS256"}, f.payload()), f.edKU)
		}, "alg_not_allowed"},
		{"alg ES384", func() VerifyInput {
			return f.input(signWith(t, f.ecPriv, map[string]any{"typ": Typ, "alg": "ES384"}, f.payload()), f.ecKU)
		}, "alg_not_allowed"},
		{"signed by a different key", func() VerifyInput {
			_, other, _ := ed25519.GenerateKey(rand.Reader)
			return f.input(signWith(t, other, edHeader(), f.payload()), f.edKU)
		}, "signature_invalid"},
		{"payload altered after signing (digest recomputed)", func() VerifyInput {
			c := signWith(t, f.edPriv, edHeader(), f.payload())
			parts := strings.Split(c, ".")
			alt, _ := josex.SigningInput(edHeader(), mod(func(p map[string]any) { p["aud"] = "https://auth.other.example" }))
			c2 := strings.Split(alt, ".")[0] + "." + strings.Split(alt, ".")[1] + "." + parts[2]
			return f.input(c2, f.edKU)
		}, "signature_invalid"},
		{"wrong aud", func() VerifyInput {
			return f.input(signWith(t, f.edPriv, edHeader(), mod(func(p map[string]any) { p["aud"] = "https://auth.other.example" })), f.edKU)
		}, "aud_mismatch"},
		{"lifetime 301s", func() VerifyInput {
			return f.input(signWith(t, f.edPriv, edHeader(), mod(func(p map[string]any) { p["exp"] = f.now.Add(301 * time.Second).Unix() })), f.edKU)
		}, "lifetime_exceeds_max"},
		{"exp == iat", func() VerifyInput {
			return f.input(signWith(t, f.edPriv, edHeader(), mod(func(p map[string]any) { p["exp"] = f.now.Unix() })), f.edKU)
		}, "lifetime_exceeds_max"},
		{"expired", func() VerifyInput {
			return f.input(signWith(t, f.edPriv, edHeader(), mod(func(p map[string]any) {
				p["iat"] = f.now.Add(-400 * time.Second).Unix()
				p["exp"] = f.now.Add(-100 * time.Second).Unix()
			})), f.edKU)
		}, "expired"},
		{"client clock +20s (allow)", func() VerifyInput {
			return f.input(signWith(t, f.edPriv, edHeader(), mod(func(p map[string]any) {
				p["iat"] = f.now.Add(20 * time.Second).Unix()
				p["exp"] = f.now.Add(320 * time.Second).Unix()
			})), f.edKU)
		}, ""},
		{"client clock +60s (withhold)", func() VerifyInput {
			return f.input(signWith(t, f.edPriv, edHeader(), mod(func(p map[string]any) {
				p["iat"] = f.now.Add(60 * time.Second).Unix()
				p["exp"] = f.now.Add(360 * time.Second).Unix()
			})), f.edKU)
		}, "iat_in_future"},
		{"different dnsid", func() VerifyInput {
			return f.input(signWith(t, f.edPriv, edHeader(), mod(func(p map[string]any) { p["dnsid"] = "other.wayfinder.test" })), f.edKU)
		}, "dnsid_mismatch"},
		{"different client_id", func() VerifyInput {
			return f.input(signWith(t, f.edPriv, edHeader(), mod(func(p map[string]any) { p["poppy_client_id"] = "https://evil.example/c.json" })), f.edKU)
		}, "client_mismatch"},
		{"signer mismatch", func() VerifyInput {
			in := f.input(signWith(t, f.edPriv, edHeader(), f.payload()), f.edKU)
			b, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			in.AuthSignerThumbprint, _ = josex.Thumbprint(&b.PublicKey)
			return in
		}, "signer_mismatch"},
		{"missing claim", func() VerifyInput {
			return f.input(signWith(t, f.edPriv, edHeader(), mod(func(p map[string]any) { delete(p, "poppy_delegation_signer_thumbprint") })), f.edKU)
		}, "claim_missing"},
		{"digest missing", func() VerifyInput {
			in := f.input(signWith(t, f.edPriv, edHeader(), f.payload()), f.edKU)
			in.SessionDigest = ""
			return in
		}, "digest_missing"},
		{"digest of other bytes", func() VerifyInput {
			in := f.input(signWith(t, f.edPriv, edHeader(), f.payload()), f.edKU)
			in.SessionDigest = Digest(in.Compact + " ")
			return in
		}, "digest_mismatch"},
		{"no verified key", func() VerifyInput { return f.input(signWith(t, f.edPriv, edHeader(), f.payload()), nil) }, "no_verified_key"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := Verify(c.build())
			if c.reason == "" {
				if !r.OK {
					t.Fatalf("expected allow, got %s (%s)", r.Reason, r.Detail)
				}
				return
			}
			if r.OK || r.Reason != c.reason {
				t.Fatalf("expected %s, got ok=%v reason=%s detail=%s", c.reason, r.OK, r.Reason, r.Detail)
			}
		})
	}
}

// High-S ES256 signatures are accepted (a KMS may not normalise to low-S).
func TestES256HighSAccepted(t *testing.T) {
	f := newFixture(t)
	c := signWith(t, f.ecPriv, ecHeader(), f.payload())
	parts := strings.Split(c, ".")
	sig, _ := josex.B64.DecodeString(parts[2])
	n := elliptic.P256().Params().N
	s := new(big.Int).SetBytes(sig[32:])
	s.Sub(n, s) // flip to the other S
	s.FillBytes(sig[32:])
	c2 := parts[0] + "." + parts[1] + "." + josex.B64.EncodeToString(sig)
	if r := Verify(f.input(c2, f.ecKU)); !r.OK {
		t.Fatalf("flipped-S signature rejected: %s", r.Reason)
	}
}

func TestParseHeaderInProcess(t *testing.T) {
	ok := "aGVhZA.cGF5bG9hZA.c2ln"
	cases := []struct {
		name  string
		lines []string
		want  string // error prefix, or "" for ok
	}{
		{"single line", []string{ok}, ""},
		{"OWS trimmed", []string{" \t" + ok + " "}, ""},
		{"missing", nil, "binding_header_missing"},
		{"multiple field lines", []string{ok, ok}, "binding_header_multiple_field_lines"},
		{"comma-combined value", []string{ok + ", " + ok}, "binding_header_combined_value"},
		{"empty", []string{"  "}, "binding_header_empty"},
		{"not compact", []string{"abc.def"}, "binding_header_not_compact_jws"},
		{"padding char", []string{"aGVhZA==.cGF5.c2ln"}, "binding_header_invalid_char"},
		{"space inside", []string{"aGVh ZA.cGF5.c2ln"}, "binding_header_invalid_char"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v, err := ParseHeader(c.lines)
			if c.want == "" {
				if err != nil || v != ok {
					t.Fatalf("want %q, got %q err=%v", ok, v, err)
				}
				return
			}
			if err == nil || !strings.HasPrefix(err.Error(), c.want) {
				t.Fatalf("want error %s, got %v", c.want, err)
			}
		})
	}
}

type countingSigner struct {
	DSigner
	calls   int
	kidOver string
}

func (c *countingSigner) Sign(p []byte) (*dnsid.KeySignature, error) {
	c.calls++
	s, err := c.DSigner.Sign(p)
	if err == nil && c.kidOver != "" {
		s.Kid = c.kidOver
	}
	return s, err
}

func TestServiceAllowlistAndConstruction(t *testing.T) {
	a, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	b, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpA, _ := josex.Thumbprint(&a.PublicKey)
	tpB, _ := josex.Thumbprint(&b.PublicKey)
	cfg := ServiceConfig{DNSid: tDNSid, Permits: []Permit{{ClientID: tClient, SignerThumbprint: tpA}}, Audiences: []string{tAud}, Lifetime: 300 * time.Second}

	for _, alg := range []string{"EdDSA", "ES256"} {
		t.Run(alg, func(t *testing.T) {
			var kp *dnsid.LocalKeyProvider
			if alg == "EdDSA" {
				kp = dnsid.GenerateEd25519KeyProvider()
			} else {
				kp = dnsid.GenerateES256KeyProvider()
			}
			cs := &countingSigner{DSigner: kp}
			svc, err := NewService(cfg, cs)
			if err != nil {
				t.Fatal(err)
			}
			if svc.Alg() != alg {
				t.Fatalf("alg %s", svc.Alg())
			}
			for _, bad := range []Request{
				{Aud: "https://auth.other.example", ClientID: tClient, SignerThumbprint: tpA},
				{Aud: tAud, ClientID: tClient, SignerThumbprint: tpB},
				{Aud: tAud, ClientID: "https://evil.example/c.json", SignerThumbprint: tpA},
			} {
				if _, err := svc.Issue(bad, time.Now()); !errors.Is(err, ErrNotPermitted) {
					t.Fatalf("expected ErrNotPermitted for %+v, got %v", bad, err)
				}
			}
			if cs.calls != 0 {
				t.Fatalf("D was invoked %d times for refused requests", cs.calls)
			}
			c, err := svc.Issue(Request{Aud: tAud, ClientID: tClient, SignerThumbprint: tpA}, time.Now())
			if err != nil || cs.calls != 1 {
				t.Fatalf("issue: %v calls=%d", err, cs.calls)
			}
			in := VerifyInput{Compact: c, SessionDigest: Digest(c), VerifiedDNSid: tDNSid, VerifiedKU: kp.JWK(), AuthClientID: tClient,
				AuthSignerThumbprint: tpA, ReceiverAud: tAud, Now: time.Now(), FutureSkew: 30 * time.Second, AllowedAlgs: []string{"EdDSA", "ES256"}}
			if r := Verify(in); !r.OK {
				t.Fatalf("service-issued binding rejected: %s", r.Reason)
			}
			// A signer that reports a different kid than configured is refused.
			cs2 := &countingSigner{DSigner: kp, kidOver: "rotated-key"}
			svc2, _ := NewService(cfg, cs2)
			if _, err := svc2.Issue(Request{Aud: tAud, ClientID: tClient, SignerThumbprint: tpA}, time.Now()); err == nil {
				t.Fatal("kid mismatch from signer accepted")
			}
		})
	}
	bad := cfg
	bad.Lifetime = 301 * time.Second
	if _, err := NewService(bad, dnsid.GenerateEd25519KeyProvider()); err == nil {
		t.Fatal("lifetime > 300s accepted at construction")
	}
}

// RFC 7638 thumbprints from josex must match jwx for EC, OKP and RSA.
func TestThumbprintMatchesJWX(t *testing.T) {
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	for _, pub := range []crypto.PublicKey{ed.Public(), &ec.PublicKey, &rk.PublicKey} {
		mine, err := josex.Thumbprint(pub)
		if err != nil {
			t.Fatal(err)
		}
		k, _ := jwk.Import(pub)
		tp, _ := k.Thumbprint(crypto.SHA256)
		if josex.B64.EncodeToString(tp) != mine {
			t.Fatalf("thumbprint mismatch for %T", pub)
		}
	}
}
