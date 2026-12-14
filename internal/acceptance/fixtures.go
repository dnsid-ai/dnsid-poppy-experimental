// Package acceptance holds the native acceptance rows (ACCEPTANCE-MATRIX N*,
// restricted-route fail-closed X*) shared by the in-process test suite and
// the live client (cmd/p3client).
package acceptance

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/testpa"
)

// Fixtures are the test agents and the files the metadata host serves.
type Fixtures struct {
	AgentBase   string // e.g. https://agent.p3.test[:port]
	BadCertBase string // host whose certificate names another host
	Keys        map[string]*testpa.Key
	Agents      map[string]*testpa.Agent
	Files       map[string][]byte // served path -> body
	Redirects   map[string]string // served path -> redirect target
}

func agent(base, name string, roots ...*testpa.Key) *testpa.Agent {
	return &testpa.Agent{ClientID: base + "/" + name + "/agent.json", JWKSURI: base + "/" + name + "/jwks.json", Roots: roots}
}

// NewFixtures generates keys and documents.
func NewFixtures(agentBase, badCertBase string) *Fixtures {
	k := map[string]*testpa.Key{
		"A": testpa.NewES256("a-es256"), "P": testpa.NewPS384("p-ps384", 2048), "B": testpa.NewES256("b-es256"),
		"D1": testpa.NewES256("dup"), "D2": testpa.NewES256("dup"), "D3": testpa.NewES256("dup"),
		"SMALL": testpa.NewPS384("small-ps384", 1536),
	}
	f := &Fixtures{AgentBase: agentBase, BadCertBase: badCertBase, Keys: k}
	f.build()
	return f
}

func (f *Fixtures) build() {
	k := f.Keys
	base := f.AgentBase
	f.Agents = map[string]*testpa.Agent{
		"main":       agent(base, "main", k["A"], k["P"], k["B"]),
		"dupkid":     agent(base, "dupkid", k["D1"], k["D2"]),
		"smallkey":   agent(base, "smallkey", k["SMALL"], k["A"]),
		"mismatch":   agent(base, "mismatch", k["A"]),
		"crosshost":  agent(base, "crosshost", k["A"]),
		"httpjwks":   agent(base, "httpjwks", k["A"]),
		"privjwks":   agent(base, "privjwks", k["A"]),
		"redirect":   agent(base, "redirect", k["A"]),
		"big":        agent(base, "big", k["A"]),
		"dupmember":  agent(base, "dupmember", k["A"]),
		"dupjwks":    agent(base, "dupjwks", k["A"]),
		"badcert":    agent(f.BadCertBase, "main", k["A"]),
		// Phase 3D X19: B's key published under A's kid ("a-es256"), next to
		// A. A delegation whose header names kid "a-es256" but is signed by B
		// verifies natively with B (exactly one candidate verifies, I3); the
		// kid is a misleading hint, the signer evidence is B's thumbprint.
		"kidlie": agent(base, "kidlie", k["A"], KidLie(k)),
	}
	f.Files = map[string][]byte{}
	f.Redirects = map[string]string{}
	pub := func(name string, a *testpa.Agent) {
		f.Files["/"+name+"/agent.json"] = a.Metadata()
		f.Files["/"+name+"/jwks.json"] = a.JWKS()
	}
	for _, n := range []string{"kidlie", "main", "dupkid", "smallkey", "privjwks", "big", "dupmember", "dupjwks", "redirect", "mismatch", "crosshost", "httpjwks"} {
		pub(n, f.Agents[n])
	}
	// Adversarial variants.
	f.Files["/mismatch/agent.json"] = replaceJSON(f.Agents["mismatch"].Metadata(), f.Agents["mismatch"].ClientID, base+"/main/agent.json")
	f.Files["/crosshost/agent.json"] = replaceJSON(f.Agents["crosshost"].Metadata(), f.Agents["crosshost"].JWKSURI, "https://elsewhere.p3.test/crosshost/jwks.json")
	f.Files["/httpjwks/agent.json"] = replaceJSON(f.Agents["httpjwks"].Metadata(), f.Agents["httpjwks"].JWKSURI, strings.Replace(f.Agents["httpjwks"].JWKSURI, "https://", "http://", 1))
	var priv map[string]any
	json.Unmarshal(f.Agents["privjwks"].JWKS(), &priv)
	priv["keys"].([]any)[0].(map[string]any)["d"] = "AAAA"
	f.Files["/privjwks/jwks.json"], _ = json.Marshal(priv)
	f.Files["/big/agent.json"] = append(f.Agents["big"].Metadata()[:len(f.Agents["big"].Metadata())-1], []byte(`,"padding":"`+strings.Repeat("x", 70*1024)+`"}`)...)
	m := f.Agents["dupmember"].Metadata()
	f.Files["/dupmember/agent.json"] = append(m[:len(m)-1], []byte(`,"client_id":"`+f.Agents["dupmember"].ClientID+`"}`)...)
	j := f.Agents["dupjwks"].JWKS()
	f.Files["/dupjwks/jwks.json"] = append(j[:len(j)-1], []byte(`,"keys":[]}`)...)
	delete(f.Files, "/redirect/agent.json")
	f.Redirects["/redirect/agent.json"] = base + "/main/agent.json"
}

// KidLie is B's private key presented under A's kid (X19 fixture). It is the
// same key material as B, so its thumbprint is B's.
func KidLie(k map[string]*testpa.Key) *testpa.Key {
	return &testpa.Key{Kid: k["A"].Kid, Alg: "ES256", EC: k["B"].EC}
}

func replaceJSON(b []byte, old, new string) []byte {
	return []byte(strings.Replace(string(b), `"`+old+`"`, `"`+new+`"`, 1))
}

// ---- persistence for the live client (setup and run are separate processes) ----

type savedKey struct {
	Kid, Alg, PEM string
}

// Save writes keys (0600) and served files plus routes.json into dir.
func (f *Fixtures) Save(dir string) error {
	if err := os.MkdirAll(filepath.Join(dir, "files"), 0o700); err != nil {
		return err
	}
	sk := map[string]savedKey{}
	for n, k := range f.Keys {
		var der []byte
		var err error
		if k.EC != nil {
			der, err = x509.MarshalPKCS8PrivateKey(k.EC)
		} else {
			der, err = x509.MarshalPKCS8PrivateKey(k.RSA)
		}
		if err != nil {
			return err
		}
		sk[n] = savedKey{k.Kid, k.Alg, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))}
	}
	b, _ := json.Marshal(map[string]any{"agent_base": f.AgentBase, "badcert_base": f.BadCertBase, "keys": sk})
	if err := os.WriteFile(filepath.Join(dir, "keys.json"), b, 0o600); err != nil {
		return err
	}
	routes := map[string]string{}
	for p, body := range f.Files {
		name := strings.ReplaceAll(strings.TrimPrefix(p, "/"), "/", "__")
		if err := os.WriteFile(filepath.Join(dir, "files", name), body, 0o644); err != nil {
			return err
		}
		routes[p] = "files/" + name
	}
	for p, t := range f.Redirects {
		routes[p] = "redirect:" + t
	}
	rb, _ := json.MarshalIndent(routes, "", " ")
	return os.WriteFile(filepath.Join(dir, "routes.json"), rb, 0o644)
}

// Load restores fixtures saved by Save.
func Load(dir string) (*Fixtures, error) {
	b, err := os.ReadFile(filepath.Join(dir, "keys.json"))
	if err != nil {
		return nil, err
	}
	var s struct {
		AgentBase   string              `json:"agent_base"`
		BadCertBase string              `json:"badcert_base"`
		Keys        map[string]savedKey `json:"keys"`
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, err
	}
	f := &Fixtures{AgentBase: s.AgentBase, BadCertBase: s.BadCertBase, Keys: map[string]*testpa.Key{}}
	for n, sk := range s.Keys {
		blk, _ := pem.Decode([]byte(sk.PEM))
		if blk == nil {
			return nil, errors.New("bad key PEM")
		}
		pk, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
		if err != nil {
			return nil, err
		}
		k := &testpa.Key{Kid: sk.Kid, Alg: sk.Alg}
		if sk.Alg == "ES256" {
			k.EC = pk.(*ecdsaPriv)
		} else {
			k.RSA = pk.(*rsaPriv)
		}
		f.Keys[n] = k
	}
	f.build() // regenerates documents deterministically from the same keys
	return f, nil
}
