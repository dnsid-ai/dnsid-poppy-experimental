package bindsvc

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"

	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/jose"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/p2b/binding"
)

const (
	tAud    = "https://shop.p3.test"
	tClient = "https://agent.p3.test/main/agent.json"
	tDNSid  = "p3c-sys.test"
	okUID   = 4712
)

type counting struct {
	binding.DSigner
	mu    sync.Mutex
	calls int
}

func (c *counting) Sign(p []byte) (*dnsid.KeySignature, error) {
	c.mu.Lock()
	c.calls++
	c.mu.Unlock()
	return c.DSigner.Sign(p)
}

type rw struct {
	*bytes.Reader
	out bytes.Buffer
}

func (r *rw) Write(b []byte) (int, error) { return r.out.Write(b) }

func frame(body []byte) []byte {
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(body)))
	return append(l[:], body...)
}

func req(aud, client, tp string) []byte {
	b, _ := json.Marshal(map[string]string{"op": "IssueBinding", "aud": aud, "client_id": client, "signer_thumbprint": tp})
	return b
}

type env struct {
	srv      *Server
	d        *counting
	tpA, tpB string
	audit    *bytes.Buffer
	now      time.Time
}

func pubJWKFile(t *testing.T, dir, name string, k *ecdsa.PrivateKey, extra map[string]string) string {
	m := map[string]string{}
	for k, v := range jose.PublicJWK(&k.PublicKey) {
		m[k] = v
	}
	for k, v := range extra {
		m[k] = v
	}
	b, _ := json.Marshal(m)
	p := filepath.Join(dir, name)
	os.WriteFile(p, b, 0o600)
	return p
}

func newEnv(t *testing.T) *env {
	t.Helper()
	a, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	b, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	dir := t.TempDir()
	cfg := Config{AllowedPeerUIDs: []int{okUID}, DNSid: tDNSid, Audiences: []string{tAud}, LifetimeSeconds: 300, RatePerSecond: 10,
		Clients: []Client{{ClientID: tClient, SignerJWK: pubJWKFile(t, dir, "a.json", a, nil)}}}
	permits, err := Permits(cfg.Clients)
	if err != nil {
		t.Fatal(err)
	}
	d := &counting{DSigner: dnsid.GenerateEd25519KeyProvider()}
	svc, err := binding.NewService(binding.ServiceConfig{DNSid: tDNSid, Permits: permits, Audiences: cfg.Audiences, Lifetime: 300 * time.Second}, d)
	if err != nil {
		t.Fatal(err)
	}
	audit := &bytes.Buffer{}
	e := &env{d: d, audit: audit, now: time.Unix(1_800_000_000, 0)}
	e.srv = NewServer(cfg, svc, audit)
	e.srv.Now = func() time.Time { return e.now }
	e.tpA = permits[0].SignerThumbprint
	e.tpB, _ = jose.Thumbprint(&b.PublicKey)
	return e
}

func (e *env) call(uid int, wire []byte) (Response, *rw) {
	c := &rw{Reader: bytes.NewReader(wire)}
	return e.srv.Handle(c, uid, 1), c
}

func TestIssueAllowlisted(t *testing.T) {
	e := newEnv(t)
	r, _ := e.call(okUID, frame(req(tAud, tClient, e.tpA)))
	if r.Binding == "" || r.Error != "" {
		t.Fatalf("refused: %+v", r)
	}
	parts := strings.Split(r.Binding, ".")
	h, _ := base64.RawURLEncoding.DecodeString(parts[0])
	p, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var hm, pm map[string]any
	json.Unmarshal(h, &hm)
	json.Unmarshal(p, &pm)
	if len(hm) != 3 || hm["alg"] != "EdDSA" || hm["typ"] != binding.Typ || len(pm) != 6 || pm["poppy_delegation_signer_thumbprint"] != e.tpA ||
		pm["dnsid"] != tDNSid || pm["aud"] != tAud || pm["exp"].(float64)-pm["iat"].(float64) != 300 {
		t.Fatalf("issued content: %v %v", hm, pm)
	}
	if e.d.calls != 1 {
		t.Fatalf("sign calls %d", e.d.calls)
	}
}

func TestRefusals(t *testing.T) {
	e := newEnv(t)
	ok := req(tAud, tClient, e.tpA)
	cases := []struct {
		name   string
		uid    int
		wire   []byte
		reason string
	}{
		{"unauthorized_peer_uid", 4713, frame(ok), "peer_uid_not_allowed"},
		{"unauthorized_root", 0, frame(ok), "peer_uid_not_allowed"},
		{"raw_sign_op", okUID, frame([]byte(`{"op":"Sign","aud":"x","client_id":"y","signer_thumbprint":"` + e.tpA + `"}`)), "decode:unknown_op"},
		{"export_key_op", okUID, frame([]byte(`{"op":"ExportKey"}`)), "decode:member_set"},
		{"caller_payload_member", okUID, frame([]byte(`{"op":"IssueBinding","aud":"` + tAud + `","client_id":"` + tClient + `","signer_thumbprint":"` + e.tpA + `","payload":"eyJ4IjoxfQ"}`)), "decode:member_set"},
		{"caller_exp_member", okUID, frame([]byte(`{"op":"IssueBinding","aud":"` + tAud + `","client_id":"` + tClient + `","signer_thumbprint":"` + e.tpA + `","exp":9999999999}`)), "decode:member_set"},
		{"caller_dnsid_member", okUID, frame([]byte(`{"op":"IssueBinding","aud":"` + tAud + `","client_id":"` + tClient + `","signer_thumbprint":"` + e.tpA + `","dnsid":"evil.test"}`)), "decode:member_set"},
		{"duplicate_member", okUID, frame([]byte(`{"op":"IssueBinding","aud":"` + tAud + `","aud":"https://evil.example","client_id":"` + tClient + `","signer_thumbprint":"` + e.tpA + `"}`)), "decode:strict_json"},
		{"non_string_member", okUID, frame([]byte(`{"op":"IssueBinding","aud":["` + tAud + `"],"client_id":"` + tClient + `","signer_thumbprint":"` + e.tpA + `"}`)), "decode:member_type"},
		{"signer_substitution_B", okUID, frame(req(tAud, tClient, e.tpB)), "not_permitted"},
		{"signer_noncanonical", okUID, frame(req(tAud, tClient, e.tpA[:42]+"B")), "decode:thumbprint_syntax"},
		{"audience_substitution", okUID, frame(req("https://other.p3.test", tClient, e.tpA)), "not_permitted"},
		{"client_substitution", okUID, frame(req(tAud, "https://agent.p3.test/other/agent.json", e.tpA)), "not_permitted"},
		{"oversized_4097", okUID, frame(make([]byte, MaxRequest+1)), "framing:oversized_or_empty"},
		{"empty_body", okUID, frame(nil), "framing:oversized_or_empty"},
		{"truncated", okUID, frame(ok)[:20], "framing:short_body"},
		{"trailing_garbage_json", okUID, frame(append(ok, []byte(" {}")...)), "decode:strict_json"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e.now = e.now.Add(time.Second) // each case starts with a full rate bucket
			before := e.d.calls
			r, conn := e.call(c.uid, c.wire)
			lines := strings.Split(strings.TrimSpace(e.audit.String()), "\n")
			var last map[string]any
			json.Unmarshal([]byte(lines[len(lines)-1]), &last)
			if last["reason"] != c.reason {
				t.Fatalf("refusal reason %v, want %s", last["reason"], c.reason)
			}
			if r.Error != "refused" || r.Binding != "" {
				t.Fatalf("not refused: %+v", r)
			}
			if e.d.calls != before {
				t.Fatalf("D invoked for a refused request")
			}
			if strings.HasPrefix(c.name, "unauthorized") && conn.Len() != len(c.wire) {
				t.Fatalf("bytes were read from an unauthorised peer")
			}
			if strings.HasPrefix(c.name, "oversized") && conn.Len() != len(c.wire)-4 {
				t.Fatalf("an oversized body was read (%d unread of %d)", conn.Len(), len(c.wire))
			}
		})
	}
	if e.d.calls != 0 {
		t.Fatalf("sign calls %d", e.d.calls)
	}
	for _, l := range strings.Split(strings.TrimSpace(e.audit.String()), "\n") {
		var a map[string]any
		if err := json.Unmarshal([]byte(l), &a); err != nil || a["outcome"] != "refused" {
			t.Fatalf("audit line %q", l)
		}
	}
}

func TestRateLimit(t *testing.T) {
	e := newEnv(t)
	n := 0
	for i := 0; i < 11; i++ {
		if r, _ := e.call(okUID, frame(req(tAud, tClient, e.tpA))); r.Binding != "" {
			n++
		}
	}
	if n != 10 {
		t.Fatalf("issued %d in one instant, want 10", n)
	}
	e.now = e.now.Add(time.Second)
	if r, _ := e.call(okUID, frame(req(tAud, tClient, e.tpA))); r.Binding == "" {
		t.Fatal("refused after refill")
	}
}

// Key isolation: the response carries only the compact binding, the binding
// carries no key material, and a signer JWK with a private member is refused.
func TestKeyIsolation(t *testing.T) {
	e := newEnv(t)
	_, conn := e.call(okUID, frame(req(tAud, tClient, e.tpA)))
	var raw map[string]any
	json.Unmarshal(conn.out.Bytes()[4:], &raw)
	if len(raw) != 1 || raw["binding"] == nil {
		t.Fatalf("response members %v", raw)
	}
	h, _ := base64.RawURLEncoding.DecodeString(strings.Split(raw["binding"].(string), ".")[0])
	for _, bad := range []string{`"jwk"`, `"x5c"`, `"jku"`, `"d"`} {
		if bytes.Contains(h, []byte(bad)) {
			t.Fatalf("binding header carries %s", bad)
		}
	}
	if strings.Contains(e.audit.String(), raw["binding"].(string)) {
		t.Fatal("audit contains the binding JWS")
	}
	a, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	dir := t.TempDir()
	if _, err := Permits([]Client{{ClientID: tClient, SignerJWK: pubJWKFile(t, dir, "x.json", a, map[string]string{"d": "AAAA"})}}); err == nil {
		t.Fatal("signer JWK with a private member accepted")
	}
}

func TestConcurrentIssue(t *testing.T) {
	e := newEnv(t)
	e.srv.cfg.RatePerSecond = 1000
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); e.call(okUID, frame(req(tAud, tClient, e.tpA))) }()
	}
	wg.Wait()
	if e.srv.Issued.Load() != 50 || int64(e.d.calls) != 50 {
		t.Fatalf("issued %d calls %d", e.srv.Issued.Load(), e.d.calls)
	}
}

// ---- Configuration validation and caller identification ----

func writeConfig(t *testing.T, member string) string {
	t.Helper()
	dir := t.TempDir()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	jw := pubJWKFile(t, dir, "a.json", k, nil)
	body := fmt.Sprintf(`{"socket_dir":%q,%s"dnsid":%q,"audiences":[%q],"clients":[{"client_id":%q,"signer_jwk_file":%q}],"d_key_file":"d.jwk","lifetime_seconds":300,"rate_per_second":10,"audit_file":"audit.log"}`,
		dir, member, tDNSid, tAud, tClient, jw)
	p := filepath.Join(dir, "cfg.json")
	os.WriteFile(p, []byte(body), 0o600)
	return p
}

func TestLoadConfigPeerAndSocketValidation(t *testing.T) {
	for _, c := range []struct {
		id, member string
		gid        int
		errPart    string // "" = accepted
	}{
		{"socket-1 socket_gid omitted → -1", `"allowed_peer_uids":[4712],`, -1, ""},
		{"socket-3a socket_gid -1", `"socket_gid":-1,"allowed_peer_uids":[4712],`, -1, ""},
		{"socket-3b socket_gid 0 (explicit)", `"socket_gid":0,"allowed_peer_uids":[4712],`, 0, ""},
		{"socket-3c socket_gid 4711", `"socket_gid":4711,"allowed_peer_uids":[4712],`, 4711, ""},
		{"socket-2 socket_gid -2", `"socket_gid":-2,"allowed_peer_uids":[4712],`, 0, "socket_gid"},
		{"peer-1a allowed_peer_uids [-1]", `"socket_gid":-1,"allowed_peer_uids":[-1],`, 0, "allowed_peer_uids"},
		{"peer-1b allowed_peer_uids [-2]", `"socket_gid":-1,"allowed_peer_uids":[-2],`, 0, "allowed_peer_uids"},
		{"peer-1c allowed_peer_uids [1000,-1]", `"socket_gid":-1,"allowed_peer_uids":[1000,-1],`, 0, "allowed_peer_uids"},
		{"peer-8 allowed_peer_uids [4294967295]", `"socket_gid":-1,"allowed_peer_uids":[4294967295],`, 0, "allowed_peer_uids"},
		{"allowed_peer_uids [0, 4294967294] (valid bounds)", `"socket_gid":-1,"allowed_peer_uids":[0,4294967294],`, -1, ""},
		{"config-1 socket_gid omitted + negative UID", `"allowed_peer_uids":[-1],`, 0, "allowed_peer_uids"},
	} {
		cfg, err := LoadConfig(writeConfig(t, c.member))
		switch {
		case c.errPart == "" && err != nil:
			t.Errorf("%s: %v", c.id, err)
		case c.errPart == "" && cfg.SocketGID != c.gid:
			t.Errorf("%s: SocketGID %d, want %d", c.id, cfg.SocketGID, c.gid)
		case c.errPart != "" && (err == nil || !strings.Contains(err.Error(), c.errPart)):
			t.Errorf("%s: err %v, want mention of %s", c.id, err, c.errPart)
		default:
			t.Logf("ROW %s [PASS] gid=%d err=%v", c.id, cfg.SocketGID, err)
		}
	}
}

type countingReader struct {
	*bytes.Reader
	reads  int
	writes int
}

func (c *countingReader) Read(p []byte) (int, error)  { c.reads++; return c.Reader.Read(p) }
func (c *countingReader) Write(p []byte) (int, error) { c.writes++; return len(p), nil }

func TestUnidentifiedCallerRefused(t *testing.T) {
	// peer-2: credentials cannot be read → refused before any byte is read or written.
	e := newEnv(t)
	conn := &countingReader{Reader: bytes.NewReader(frame(req(tAud, tClient, e.tpA)))}
	r := e.srv.HandleConn(conn, func() (int, int, error) { return 0, 0, errors.New("SO_PEERCRED failed (test)") })
	if r.Binding != "" || conn.reads != 0 || conn.writes != 0 || e.d.calls != 0 || !strings.Contains(e.audit.String(), `"reason":"peer_credentials_unavailable"`) {
		t.Fatalf("peer-2: %+v reads=%d writes=%d sign=%d audit=%s", r, conn.reads, conn.writes, e.d.calls, e.audit.String())
	}
	t.Logf("ROW peer-2 credential failure [PASS] refused; 0 reads, 0 writes, 0 sign calls; audit peer_credentials_unavailable")
	// config-2 control: identified, allowlisted peer through HandleConn is served.
	ok := &countingReader{Reader: bytes.NewReader(frame(req(tAud, tClient, e.tpA)))}
	if r := e.srv.HandleConn(ok, func() (int, int, error) { return okUID, 7, nil }); r.Binding == "" {
		t.Fatalf("identified peer refused: %+v", r)
	}
	t.Logf("ROW config-2 identified allowlisted peer via HandleConn [PASS] binding issued")
	// peer-3: a negative or (uid_t)-1 UID is refused even if a programmatic Config lists it.
	for _, uid := range []int{-1, 4294967295} {
		e2 := newEnv(t)
		e2.srv.cfg.AllowedPeerUIDs = []int{uid}
		r2, c2 := e2.call(uid, frame(req(tAud, tClient, e2.tpA)))
		if r2.Binding != "" || e2.d.calls != 0 || c2.out.Len() != 0 || !strings.Contains(e2.audit.String(), `"reason":"peer_unidentified"`) {
			t.Fatalf("peer-3 uid %d: %+v sign=%d", uid, r2, e2.d.calls)
		}
		t.Logf("ROW peer-3 uid %d listed programmatically [PASS] refused peer_unidentified, 0 sign calls", uid)
	}
}
