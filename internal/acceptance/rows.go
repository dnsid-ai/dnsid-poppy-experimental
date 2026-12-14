package acceptance

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"

	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/b64u"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/testpa"
)

// Resp is an HTTP response.
type Resp struct {
	Status int
	Body   map[string]any
	Header http.Header
	Err    error
	// Decide is the trace's deciding_check, when the environment can see
	// traces (in-process). Empty in the live environment.
	Decide string
}

// Env is where rows run: in-process or live.
type Env interface {
	Do(method, path, rawQuery string, h http.Header) Resp
	Now() int64        // wall seconds as the receiver sees them
	Origin() string    // https://shop.p3.test[:port]
	Audience() string  // Company identifier
	LastTrace() []byte // most recent trace JSON (nil when unavailable, e.g. live)
}

// Result of a row.
type Result struct {
	ID, Title, Mode string
	Pass            bool
	Detail          string
}

// Row is one acceptance case.
type Row struct {
	ID, Title string
	Run       func(e Env, f *Fixtures) (bool, string)
}

// rowConfig names the receiver configuration a row's expectation is written
// for ("disabled" or "enabled" extension); rows not listed apply to both.
// A row is never run against the other configuration and reported as a pass
// (Phase 3D U1).
var rowConfig = map[string]string{"U1": "disabled", "U1e": "enabled", "RX3": "enabled", "RX3d": "disabled"}

// Applies reports whether the row's expectation applies to the extension
// configuration ("enabled" or "disabled"; "" or "any" runs every row).
func (r Row) Applies(extension string) bool {
	c := rowConfig[r.ID]
	return c == "" || extension == "" || extension == "any" || c == extension
}

// ---- helpers ----

type sess struct {
	agent  *testpa.Agent
	root   *testpa.Key
	s      *testpa.Key
	dlg    string
	claims map[string]any
	header map[string]any
}

// newSess builds a valid Session for method+path with a fresh S and delegation.
func newSess(e Env, f *Fixtures, agentName, rootName, method, path string) *sess {
	a := f.Agents[agentName]
	root := f.Keys[rootName]
	s := testpa.NewES256("")
	now := e.Now()
	dlg := a.Delegation(root, s, now-60, now+3600)
	c := a.SessionClaims(e.Audience(), testpa.RandID(), "usr_"+testpa.RandID()[:10], method, e.Origin()+path, now)
	h := map[string]any{"typ": "poppy-session+jwt", "alg": "ES256", "kid": s.Thumbprint(), "poppy_dlg": dlg}
	return &sess{agent: a, root: root, s: s, dlg: dlg, claims: c, header: h}
}

func (x *sess) jwt() string { return testpa.JWS(x.s, x.header, x.claims) }

func hdr(jwt string) http.Header {
	h := http.Header{}
	h.Set("Poppy-Session", jwt)
	h.Set("Poppy-Version", "1.0")
	return h
}

func expect(r Resp, status int, code string) (bool, string) {
	if r.Err != nil {
		return false, "transport error: " + r.Err.Error()
	}
	got := fmt.Sprintf("%d %v", r.Status, r.Body["error"])
	if r.Decide != "" {
		got += " (" + r.Decide + ")"
	}
	if r.Status != status {
		return false, "got " + got
	}
	if code != "" && r.Body["error"] != code {
		return false, "got " + got
	}
	if code == "" && status == 200 && r.Body["ok"] != true {
		return false, "got " + got
	}
	return true, got
}

func all(parts ...func() (bool, string)) (bool, string) {
	var ds []string
	ok := true
	for i, p := range parts {
		pass, d := p()
		ds = append(ds, fmt.Sprintf("[%d] %s", i+1, d))
		ok = ok && pass
	}
	return ok, strings.Join(ds, "; ")
}

func traceField(e Env, path ...string) (any, bool) {
	b := e.LastTrace()
	if b == nil {
		return nil, false
	}
	var m any
	json.Unmarshal(b, &m)
	for _, p := range path {
		mm, ok := m.(map[string]any)
		if !ok {
			return nil, false
		}
		m = mm[p]
	}
	return m, true
}

func flipLast(s string) string { // corrupt the final signature character but keep canonical form
	c := s[len(s)-2]
	r := byte('A')
	if c == 'A' {
		r = 'B'
	}
	return s[:len(s)-2] + string(r) + s[len(s)-1:]
}

const ord, rst = "/api/ordinary", "/api/restricted"

// Rows returns the shared native rows (both in-process and live).
func Rows() []Row {
	return []Row{
		{"N1", "valid ES256 delegation, ordinary route", func(e Env, f *Fixtures) (bool, string) {
			x := newSess(e, f, "main", "A", "GET", ord)
			ok, d := expect(e.Do("GET", ord, "", hdr(x.jwt())), 200, "")
			if v, has := traceField(e, "delegation_signer", "thumbprint"); has && v != f.Keys["A"].Thumbprint() {
				return false, d + "; evidence thumbprint is not A's"
			}
			return ok, d
		}},
		{"N2", "delegation signature invalid", func(e Env, f *Fixtures) (bool, string) {
			x := newSess(e, f, "main", "A", "GET", ord)
			x.header["poppy_dlg"] = flipLast(x.dlg)
			return expect(e.Do("GET", ord, "", hdr(x.jwt())), 400, "invalid_session")
		}},
		{"N3", "Session JWT signature invalid", func(e Env, f *Fixtures) (bool, string) {
			x := newSess(e, f, "main", "A", "GET", ord)
			return expect(e.Do("GET", ord, "", hdr(flipLast(x.jwt()))), 400, "invalid_session")
		}},
		{"N4", "Session JWT signed directly by A (no poppy_dlg; and poppy_dlg with A's signature) on ordinary and restricted", func(e Env, f *Fixtures) (bool, string) {
			A := f.Keys["A"]
			mk := func(path string, withDlg bool) func() (bool, string) {
				return func() (bool, string) {
					x := newSess(e, f, "main", "A", "GET", path)
					h := map[string]any{"typ": "poppy-session+jwt", "alg": "ES256", "kid": A.Thumbprint()}
					if withDlg {
						h["poppy_dlg"] = x.dlg
					}
					return expect(e.Do("GET", path, "", hdr(testpa.JWS(A, h, x.claims))), 400, "invalid_session")
				}
			}
			return all(mk(ord, false), mk(ord, true), mk(rst, false), mk(rst, true))
		}},
		{"N5", "wrong aud (another Company; array aud)", func(e Env, f *Fixtures) (bool, string) {
			return all(func() (bool, string) {
				x := newSess(e, f, "main", "A", "GET", ord)
				x.claims["aud"] = "https://other.p3.test"
				return expect(e.Do("GET", ord, "", hdr(x.jwt())), 400, "invalid_session")
			}, func() (bool, string) {
				x := newSess(e, f, "main", "A", "GET", ord)
				x.claims["aud"] = []string{e.Audience()}
				return expect(e.Do("GET", ord, "", hdr(x.jwt())), 400, "invalid_session")
			})
		}},
		{"N6", "delegation expired; delegation lifetime > 24 h", func(e Env, f *Fixtures) (bool, string) {
			now := e.Now()
			mk := func(iat, exp int64) func() (bool, string) {
				return func() (bool, string) {
					x := newSess(e, f, "main", "A", "GET", ord)
					x.header["poppy_dlg"] = x.agent.Delegation(x.root, x.s, iat, exp)
					return expect(e.Do("GET", ord, "", hdr(x.jwt())), 400, "invalid_session")
				}
			}
			return all(mk(now-7200, now-10), mk(now-60, now-60+86401))
		}},
		{"N7", "replay of the same Session JWT", func(e Env, f *Fixtures) (bool, string) {
			j := newSess(e, f, "main", "A", "GET", ord).jwt()
			return all(func() (bool, string) { return expect(e.Do("GET", ord, "", hdr(j)), 200, "") },
				func() (bool, string) { return expect(e.Do("GET", ord, "", hdr(j)), 400, "invalid_session") })
		}},
		{"N8", "Poppy-Version missing / 2.0 / two lines → version_unsupported; 1.1 compatible → 200", func(e Env, f *Fixtures) (bool, string) {
			mk := func(vals []string, status int, code string) func() (bool, string) {
				return func() (bool, string) {
					h := http.Header{}
					h.Set("Poppy-Session", newSess(e, f, "main", "A", "GET", ord).jwt())
					for _, v := range vals {
						h.Add("Poppy-Version", v)
					}
					return expect(e.Do("GET", ord, "", h), status, code)
				}
			}
			return all(mk(nil, 400, "version_unsupported"), mk([]string{"2.0"}, 400, "version_unsupported"),
				mk([]string{"1.0", "1.0"}, 400, "version_unsupported"), mk([]string{"1.1"}, 200, ""))
		}},
		{"N9", "valid PS384 delegation, ordinary route", func(e Env, f *Fixtures) (bool, string) {
			x := newSess(e, f, "main", "P", "GET", ord)
			ok, d := expect(e.Do("GET", ord, "", hdr(x.jwt())), 200, "")
			if v, has := traceField(e, "delegation_signer", "alg"); has && v != "PS384" {
				return false, d + "; trace alg not PS384"
			}
			return ok, d
		}},
		{"N10", "PS384 delegation by a 1536-bit RSA key", func(e Env, f *Fixtures) (bool, string) {
			x := newSess(e, f, "smallkey", "SMALL", "GET", ord)
			return expect(e.Do("GET", ord, "", hdr(x.jwt())), 400, "invalid_session")
		}},
		{"N11", "htm, htu, iat (−120 s, +120 s) mismatches", func(e Env, f *Fixtures) (bool, string) {
			mk := func(k string, v any) func() (bool, string) {
				return func() (bool, string) {
					x := newSess(e, f, "main", "A", "GET", ord)
					x.claims[k] = v
					return expect(e.Do("GET", ord, "", hdr(x.jwt())), 400, "invalid_session")
				}
			}
			now := e.Now()
			return all(mk("htm", "POST"), mk("htu", e.Origin()+"/api/other"), mk("htu", "https://other.p3.test"+ord), mk("iat", now-120), mk("iat", now+120), mk("iat", float64(now)+0.5))
		}},
		{"N12", "Authorization present: 401 invalid_token (with matching ath); 400 without ath", func(e Env, f *Fixtures) (bool, string) {
			return all(func() (bool, string) {
				x := newSess(e, f, "main", "A", "GET", ord)
				tok := "tok_" + testpa.RandID()
				x.claims["ath"] = athOf(tok)
				h := hdr(x.jwt())
				h.Set("Authorization", "Bearer "+tok)
				r := e.Do("GET", ord, "", h)
				ok, d := expect(r, 401, "invalid_token")
				if ok && !strings.Contains(r.Header.Get("WWW-Authenticate"), `error="invalid_token"`) {
					return false, d + "; WWW-Authenticate missing"
				}
				return ok, d
			}, func() (bool, string) {
				x := newSess(e, f, "main", "A", "GET", ord)
				h := hdr(x.jwt())
				h.Set("Authorization", "Bearer tok_x")
				return expect(e.Do("GET", ord, "", h), 400, "invalid_session")
			})
		}},
		{"N13", "ath without an access token", func(e Env, f *Fixtures) (bool, string) {
			x := newSess(e, f, "main", "A", "GET", ord)
			x.claims["ath"] = athOf("whatever")
			return expect(e.Do("GET", ord, "", hdr(x.jwt())), 400, "invalid_session")
		}},
		{"N14", "two Poppy-Session lines; comma-combined value", func(e Env, f *Fixtures) (bool, string) {
			return all(func() (bool, string) {
				h := hdr(newSess(e, f, "main", "A", "GET", ord).jwt())
				h.Add("Poppy-Session", newSess(e, f, "main", "A", "GET", ord).jwt())
				return expect(e.Do("GET", ord, "", h), 400, "invalid_session")
			}, func() (bool, string) {
				h := hdr(newSess(e, f, "main", "A", "GET", ord).jwt() + ", " + newSess(e, f, "main", "A", "GET", ord).jwt())
				return expect(e.Do("GET", ord, "", h), 400, "invalid_session")
			})
		}},
		{"N15", "duplicate member in the Session payload (plain and escaped)", func(e Env, f *Fixtures) (bool, string) {
			mk := func(dupKey string) func() (bool, string) {
				return func() (bool, string) {
					x := newSess(e, f, "main", "A", "GET", ord)
					p, _ := json.Marshal(x.claims)
					p = append(p[:len(p)-1], []byte(`,"`+dupKey+`":"https://evil.p3.test"}`)...)
					hb, _ := json.Marshal(x.header)
					return expect(e.Do("GET", ord, "", hdr(testpa.RawJWS(x.s, hb, p))), 400, "invalid_session")
				}
			}
			return all(mk("aud"), mk(`\u0061ud`), mk("iss"))
		}},
		{"N16", "duplicate member in the delegation, agent.json and jwks.json", func(e Env, f *Fixtures) (bool, string) {
			return all(func() (bool, string) {
				x := newSess(e, f, "main", "A", "GET", ord)
				hb := []byte(`{"alg":"ES256","typ":"poppy-delegation+jwt","kid":"a-es256"}`)
				now := e.Now()
				pb := []byte(fmt.Sprintf(`{"iss":%q,"cnf":{"jwk":%s},"iat":%d,"exp":%d,"jti":%q,"iss":%q}`,
					x.agent.ClientID, mustJSON(x.s.JWK()), now-60, now+3600, testpa.RandID(), x.agent.ClientID))
				x.header["poppy_dlg"] = testpa.RawJWS(x.root, hb, pb)
				return expect(e.Do("GET", ord, "", hdr(x.jwt())), 400, "invalid_session")
			}, func() (bool, string) {
				return expect(e.Do("GET", ord, "", hdr(newSess(e, f, "dupmember", "A", "GET", ord).jwt())), 400, "invalid_session")
			}, func() (bool, string) {
				return expect(e.Do("GET", ord, "", hdr(newSess(e, f, "dupjwks", "A", "GET", ord).jwt())), 400, "invalid_session")
			})
		}},
		{"N17", "Session alg none / HS256 / EdDSA", func(e Env, f *Fixtures) (bool, string) {
			mk := func(alg string) func() (bool, string) {
				return func() (bool, string) {
					x := newSess(e, f, "main", "A", "GET", ord)
					x.header["alg"] = alg
					return expect(e.Do("GET", ord, "", hdr(x.jwt())), 400, "invalid_session")
				}
			}
			return all(mk("none"), mk("HS256"), mk("EdDSA"))
		}},
		{"N18", "duplicate kid: two keys, only D2 verifies; evidence names D2", func(e Env, f *Fixtures) (bool, string) {
			x := newSess(e, f, "dupkid", "D2", "GET", ord)
			ok, d := expect(e.Do("GET", ord, "", hdr(x.jwt())), 200, "")
			if v, has := traceField(e, "delegation_signer", "thumbprint"); has {
				if v != f.Keys["D2"].Thumbprint() {
					return false, d + "; evidence is not D2"
				}
				d += "; evidence = D2 thumbprint"
			}
			return ok, d
		}},
		{"N19", "duplicate kid: neither published key verifies (signed by unpublished D3)", func(e Env, f *Fixtures) (bool, string) {
			x := newSess(e, f, "dupkid", "D3", "GET", ord)
			return expect(e.Do("GET", ord, "", hdr(x.jwt())), 400, "invalid_session")
		}},
		{"N20", "client metadata redirect; http jwks_uri", func(e Env, f *Fixtures) (bool, string) {
			return all(func() (bool, string) {
				return expect(e.Do("GET", ord, "", hdr(newSess(e, f, "redirect", "A", "GET", ord).jwt())), 400, "invalid_session")
			}, func() (bool, string) {
				return expect(e.Do("GET", ord, "", hdr(newSess(e, f, "httpjwks", "A", "GET", ord).jwt())), 400, "invalid_session")
			})
		}},
		{"N21", "ordinary route ignores extension headers", func(e Env, f *Fixtures) (bool, string) {
			h := hdr(newSess(e, f, "main", "A", "GET", ord).jwt())
			h.Set("Poppy-Extensions", `"profiles.example/dnsid-binding";v="1"`)
			h.Set("DNSid-Binding", "garbage.not.ajws")
			return expect(e.Do("GET", ord, "", h), 200, "")
		}},
		{"N24", "query access_token ignored, not evaluated, not logged", func(e Env, f *Fixtures) (bool, string) {
			tok := "validator" + testpa.RandID()
			r := e.Do("GET", ord, "access_token="+tok, hdr(newSess(e, f, "main", "A", "GET", ord).jwt()))
			ok, d := expect(r, 200, "")
			if t := e.LastTrace(); t != nil {
				if strings.Contains(string(t), tok) {
					return false, d + "; token appears in trace"
				}
				if v, _ := traceField(e, "query_present"); v != true {
					return false, d + "; query_present not recorded"
				}
				d += "; trace has query_present=true and no token"
			}
			return ok, d
		}},
		{"N25", "50 concurrent identical requests: exactly one 200", func(e Env, f *Fixtures) (bool, string) {
			j := newSess(e, f, "main", "A", "GET", ord).jwt()
			var wg sync.WaitGroup
			var mu sync.Mutex
			counts := map[int]int{}
			for i := 0; i < 50; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					r := e.Do("GET", ord, "", hdr(j))
					mu.Lock()
					counts[r.Status]++
					mu.Unlock()
				}()
			}
			wg.Wait()
			return counts[200] == 1 && counts[400] == 49, fmt.Sprintf("status counts %v", counts)
		}},
		{"N26", "RFC 9421 headers have no effect", func(e Env, f *Fixtures) (bool, string) {
			sig := func(h http.Header) http.Header {
				h.Set("Signature-Input", `sig1=("poppy-session");created=1`)
				h.Set("Signature", "sig1=:AAAA:")
				h.Set("Signature-Agent", `"https://agent.p3.test"`)
				return h
			}
			return all(func() (bool, string) {
				return expect(e.Do("GET", ord, "", sig(hdr(newSess(e, f, "main", "A", "GET", ord).jwt()))), 200, "")
			}, func() (bool, string) {
				return expect(e.Do("GET", ord, "", sig(hdr(flipLast(newSess(e, f, "main", "A", "GET", ord).jwt())))), 400, "invalid_session")
			})
		}},
		{"N34", "metadata host presents a certificate for another name", func(e Env, f *Fixtures) (bool, string) {
			return expect(e.Do("GET", ord, "", hdr(newSess(e, f, "badcert", "A", "GET", ord).jwt())), 400, "invalid_session")
		}},
		{"N35a", "client metadata larger than 64 KiB", func(e Env, f *Fixtures) (bool, string) {
			return expect(e.Do("GET", ord, "", hdr(newSess(e, f, "big", "A", "GET", ord).jwt())), 400, "invalid_session")
		}},
		{"N37", "client_id ≠ URL; jwks_uri other host; jwks_uri http; JWKS with private member", func(e Env, f *Fixtures) (bool, string) {
			mk := func(a string) func() (bool, string) {
				return func() (bool, string) {
					return expect(e.Do("GET", ord, "", hdr(newSess(e, f, a, "A", "GET", ord).jwt())), 400, "invalid_session")
				}
			}
			return all(mk("mismatch"), mk("crosshost"), mk("httpjwks"), mk("privjwks"))
		}},
		{"N41", "declaration inconsistency on ordinary route: native handling, state unchanged", func(e Env, f *Fixtures) (bool, string) {
			x := newSess(e, f, "main", "A", "GET", ord)
			h1 := hdr(x.jwt())
			h1.Set("Poppy-Extensions", `"a.example/x";v="1"`)
			x.claims["jti"] = testpa.RandID()
			h2 := hdr(x.jwt())
			x.claims["jti"] = testpa.RandID()
			h3 := hdr(x.jwt())
			h3.Set("Poppy-Extensions", `"a.example/x";v="1"`)
			return all(func() (bool, string) { return expect(e.Do("GET", ord, "", h1), 200, "") },
				func() (bool, string) {
					ok, d := expect(e.Do("GET", ord, "", h2), 200, "")
					if v, has := traceField(e, "declaration", "consistency"); has && v != "declaration_inconsistent" {
						return false, d + fmt.Sprintf("; consistency=%v", v)
					}
					return ok, d
				},
				func() (bool, string) {
					ok, d := expect(e.Do("GET", ord, "", h3), 200, "")
					if v, has := traceField(e, "declaration", "consistency"); has && v != "equal" {
						return false, d + fmt.Sprintf("; consistency=%v (state changed?)", v)
					}
					return ok, d
				})
		}},
		{"N42", "a natively rejected request does not poison declaration state", func(e Env, f *Fixtures) (bool, string) {
			x := newSess(e, f, "main", "A", "GET", ord)
			bad := hdr(flipLast(x.jwt()))
			bad.Set("Poppy-Extensions", `"x.example/poison";v="9"`)
			x.claims["jti"] = testpa.RandID()
			good := hdr(x.jwt())
			good.Set("Poppy-Extensions", `"y.example/ok";v="1"`)
			x.claims["jti"] = testpa.RandID()
			again := hdr(x.jwt())
			again.Set("Poppy-Extensions", `"y.example/ok";v="1"`)
			return all(func() (bool, string) { return expect(e.Do("GET", ord, "", bad), 400, "invalid_session") },
				func() (bool, string) {
					ok, d := expect(e.Do("GET", ord, "", good), 200, "")
					if v, has := traceField(e, "declaration", "consistency"); has && v != "set" {
						return false, d + fmt.Sprintf("; consistency=%v", v)
					}
					return ok, d
				},
				func() (bool, string) {
					ok, d := expect(e.Do("GET", ord, "", again), 200, "")
					if v, has := traceField(e, "declaration", "consistency"); has && v != "equal" {
						return false, d + fmt.Sprintf("; consistency=%v", v)
					}
					return ok, d
				})
		}},
		{"N43", "Poppy-Extensions forms: String declares; Token and Integer v do not; unparseable declares nothing", func(e Env, f *Fixtures) (bool, string) {
			mk := func(val string, wantDeclared bool) func() (bool, string) {
				return func() (bool, string) {
					h := hdr(newSess(e, f, "main", "A", "GET", ord).jwt())
					h.Set("Poppy-Extensions", val)
					ok, d := expect(e.Do("GET", ord, "", h), 200, "")
					if v, has := traceField(e, "declaration", "declared"); has {
						arr, _ := v.([]any)
						got := len(arr) == 1 && arr[0] == "profiles.example/dnsid-binding"
						if got != wantDeclared {
							return false, d + fmt.Sprintf("; declared=%v", v)
						}
						d += fmt.Sprintf("; declared=%v", v)
					}
					return ok, d
				}
			}
			return all(mk(`"profiles.example/dnsid-binding";v="1"`, true), mk(`profiles.example/dnsid-binding;v="1"`, false),
				mk(`"profiles.example/dnsid-binding";v=1`, false), mk(`"profiles.example/dnsid-binding";v="1",,`, false))
		}},
		{"N44", "agent_id changes within a Session", func(e Env, f *Fixtures) (bool, string) {
			x := newSess(e, f, "main", "A", "GET", ord)
			x.claims["agent_id"] = "agt_one"
			j1 := x.jwt()
			x.claims["jti"] = testpa.RandID()
			x.claims["agent_id"] = "agt_two"
			return all(func() (bool, string) { return expect(e.Do("GET", ord, "", hdr(j1)), 200, "") },
				func() (bool, string) { return expect(e.Do("GET", ord, "", hdr(x.jwt())), 400, "invalid_session") })
		}},
		// ---- restricted route: fail closed (no DNSid extension in 3C.2) ----
		{"RX1", "restricted: valid native Session, no declaration → 403 extension_required (X2)", func(e Env, f *Fixtures) (bool, string) {
			return expect(e.Do("GET", rst, "", hdr(newSess(e, f, "main", "A", "GET", rst).jwt())), 403, "extension_required")
		}},
		{"RX2", "restricted: DNSid-Binding alone → 403 extension_required (X3)", func(e Env, f *Fixtures) (bool, string) {
			h := hdr(newSess(e, f, "main", "A", "GET", rst).jwt())
			h.Set("DNSid-Binding", "aaaa.bbbb.cccc")
			return expect(e.Do("GET", rst, "", h), 403, "extension_required")
		}},
		{"RX3", "restricted: declaration + digest-matched but malformed binding (header lacks typ/kid) → 400 invalid_extension_request in Phase L, 0 DNSid calls (3C.4; was the placeholder fail-closed 403)", func(e Env, f *Fixtures) (bool, string) {
			x := newSess(e, f, "main", "A", "GET", rst)
			binding := "eyJhbGciOiJFZERTQSJ9.eyJ4IjoxfQ.c2ln"
			x.claims["https://profiles.example/claims/dnsid-binding-sha256"] = digestOf(binding)
			h := hdr(x.jwt())
			h.Set("Poppy-Extensions", `"profiles.example/dnsid-binding";v="1"`)
			h.Set("DNSid-Binding", binding)
			r := e.Do("GET", rst, "", h)
			if r.Status == 200 {
				return false, "restricted route returned 200"
			}
			if en, has := traceField(e, "extension_enabled"); has && en == false {
				return expect(r, 403, "extension_required") // extension disabled: Phase L step 1
			}
			ok, d := expect(r, 400, "invalid_extension_request")
			if c, has := traceField(e, "dnsid_calls"); has && c != float64(0) {
				return false, d + "; dnsid_calls≠0"
			}
			return ok, d
		}},
		// Phase 3D: RX3's live expectation is the enabled one (live runs cannot
		// read the trace, so its configuration branch only works in process).
		// RX3d states the disabled expectation explicitly.
		{"RX3d", "restricted (extension disabled): declaration + digest-matched malformed binding → 403 extension_required (Phase L step 1), never 200", func(e Env, f *Fixtures) (bool, string) {
			x := newSess(e, f, "main", "A", "GET", rst)
			binding := "eyJhbGciOiJFZERTQSJ9.eyJ4IjoxfQ.c2ln"
			x.claims["https://profiles.example/claims/dnsid-binding-sha256"] = digestOf(binding)
			h := hdr(x.jwt())
			h.Set("Poppy-Extensions", `"profiles.example/dnsid-binding";v="1"`)
			h.Set("DNSid-Binding", binding)
			return expect(e.Do("GET", rst, "", h), 403, "extension_required")
		}},
		{"RX4", "restricted: native failure gives the native error, extension never entered (X43 native part)", func(e Env, f *Fixtures) (bool, string) {
			h := hdr(flipLast(newSess(e, f, "main", "A", "GET", rst).jwt()))
			h.Set("Poppy-Extensions", `"profiles.example/dnsid-binding";v="1"`)
			ok, d := expect(e.Do("GET", rst, "", h), 400, "invalid_session")
			if v, has := traceField(e, "extension_phase_reached"); has {
				if v != "not_entered" {
					return false, d + fmt.Sprintf("; extension_phase_reached=%v", v)
				}
				if c, _ := traceField(e, "dnsid_calls"); c != float64(0) {
					return false, d + "; dnsid_calls≠0"
				}
				d += "; extension not entered, dnsid_calls=0"
			}
			return ok, d
		}},
		{"RX5", "restricted: version missing gives native version_unsupported (not 403)", func(e Env, f *Fixtures) (bool, string) {
			h := http.Header{}
			h.Set("Poppy-Session", newSess(e, f, "main", "A", "GET", rst).jwt())
			return expect(e.Do("GET", rst, "", h), 400, "version_unsupported")
		}},
		{"U1", "discovery: poppy.json 200; oauth-protected-resource 404; /api/unauth 200", func(e Env, f *Fixtures) (bool, string) {
			return all(func() (bool, string) {
				r := e.Do("GET", "/.well-known/poppy.json", "", nil)
				if r.Status != 200 || r.Body["protocol_version"] != "1.0" {
					return false, fmt.Sprintf("poppy.json %d", r.Status)
				}
				if _, has := r.Body["auth"]; has {
					return false, "poppy.json has auth (should be issuerless)"
				}
				if _, has := r.Body["extensions"]; has {
					return false, "extension advertised while disabled"
				}
				return true, "poppy.json 200, no auth, no extensions"
			}, func() (bool, string) {
				r := e.Do("GET", "/.well-known/oauth-protected-resource", "", nil)
				return r.Status == 404, fmt.Sprintf("oauth-protected-resource %d", r.Status)
			}, func() (bool, string) { return expect(e.Do("GET", "/api/unauth", "", nil), 200, "") })
		}},
		// Phase 3D: the extension-enabled discovery expectation (WIRE §2). U1
		// above is unchanged and keeps its extension-disabled expectation.
		{"U1e", "discovery (extension enabled): poppy.json advertises exactly the experimental extension; oauth-protected-resource 404; /api/unauth 200", func(e Env, f *Fixtures) (bool, string) {
			return all(func() (bool, string) {
				r := e.Do("GET", "/.well-known/poppy.json", "", nil)
				if r.Status != 200 || r.Body["protocol_version"] != "1.0" {
					return false, fmt.Sprintf("poppy.json %d", r.Status)
				}
				if _, has := r.Body["auth"]; has {
					return false, "poppy.json has auth (should be issuerless)"
				}
				got, _ := json.Marshal(r.Body["extensions"])
				if string(got) != `{"profiles.example/dnsid-binding":[{"version":"1"}]}` {
					return false, "extensions = " + string(got)
				}
				return true, "poppy.json 200, no auth, extensions = " + string(got)
			}, func() (bool, string) {
				r := e.Do("GET", "/.well-known/oauth-protected-resource", "", nil)
				return r.Status == 404, fmt.Sprintf("oauth-protected-resource %d", r.Status)
			}, func() (bool, string) { return expect(e.Do("GET", "/api/unauth", "", nil), 200, "") })
		}},
	}
}

func athOf(tok string) string { return digestOf(tok) }

func digestOf(s string) string {
	h := sha256Sum([]byte(s))
	return b64u.Encode(h[:])
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
