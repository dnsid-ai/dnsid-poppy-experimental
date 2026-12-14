package native

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"regexp"
	"strconv"
	"strings"

	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/b64u"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/fetch"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/jose"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/sjson"
)

// Config for the native verifier.
type Config struct {
	Audience     string // Company identifier (issuerless: https://{organization.domain})
	PublicOrigin string // scheme://host[:port] the receiver is reached at, for htu
	Clock        *Clock
	Clients      *ClientStore
	Delegations  *DelegationCache
	Replay       *ReplayStore
}

// Verifier implements spec 5.2/5.3 steps 1-3 plus replay (SEC §3, §8).
type Verifier struct{ c Config }

// NewVerifier returns a Verifier.
func NewVerifier(c Config) *Verifier { return &Verifier{c: c} }

// Request is the HTTP request data the verifier needs.
type Request struct {
	Method        string
	EscapedPath   string
	Session       []string // Poppy-Session field lines
	Version       []string // Poppy-Version field lines
	AccessToken   string   // from Authorization, if present
	HasAuthHeader bool
}

// SignerEvidence identifies the key that actually verified the delegation (I3).
type SignerEvidence struct {
	Alg        string            `json:"alg"`
	PublicJWK  jose.JWKValue `json:"public_jwk"` // value type: copies are detached (IR-1)
	Thumbprint string            `json:"thumbprint"`
	KidHint    string            `json:"kid_hint"`
	FromCache  bool              `json:"from_cache"`
}

// VerifiedNative is returned only on success.
type VerifiedNative struct {
	ClientID, Audience, Sid, Sub, Jti, AgentID string
	HasAgentID                                 bool
	Iat                                        int64
	H                                          int64
	DelegationExp                              int64 // the delegation's exp (re-checked at commit; B-05)
	DelegationSigner                           SignerEvidence
	SessionKeyThumbprint                       string
	DelegationHash                             string
	Claims                                     map[string]any
}

var (
	versionRE = regexp.MustCompile(`^([0-9]+)\.([0-9]+)$`)
	idRE      = regexp.MustCompile(`^[A-Za-z0-9_-]{1,256}$`)
)

// Limits (SEC §8, §15) [EXP].
const (
	MaxClientID = 2048
	MaxSub      = 1024
)

// CheckVersion applies spec 3.4 (a missing or incompatible Poppy-Version is
// rejected) and, as a receiver choice, also rejects more than one line.
func CheckVersion(lines []string) *Failure {
	if len(lines) != 1 {
		return fail(400, "version_unsupported", "version_missing_or_multiple")
	}
	m := versionRE.FindStringSubmatch(strings.Trim(lines[0], " \t"))
	if m == nil || m[1] != "1" {
		return fail(400, "version_unsupported", "version_incompatible")
	}
	return nil
}

// Verify runs native steps 1-11 as numbered in the security contract §3
// (spec 5.3 steps 1-3, plus replay). On success the replay identifier has
// been consumed. Session lookup (security contract §3 step 12; spec 5.3
// step 4) is SessionStore.Enter.
func (v *Verifier) Verify(ctx context.Context, r Request) (*VerifiedNative, *Failure) {
	// Framing: exactly one Session header line, no comma (one compact JWS).
	if len(r.Session) == 0 {
		return nil, invalid("session_header_missing")
	}
	if len(r.Session) != 1 || strings.Contains(r.Session[0], ",") {
		return nil, invalid("session_header_multiple")
	}
	if f := CheckVersion(r.Version); f != nil {
		return nil, f
	}
	raw := strings.Trim(r.Session[0], " \t")
	sj, err := jose.ParseCompact(raw)
	if err != nil {
		return nil, invalid(framingReason(err, "session"))
	}
	if typ, _ := sjson.Str(sj.Header, "typ"); typ != "poppy-session+jwt" {
		return nil, invalid("session_typ")
	}
	if alg, _ := sjson.Str(sj.Header, "alg"); alg != "ES256" {
		return nil, invalid("session_alg")
	}
	if _, crit := sj.Header["crit"]; crit {
		return nil, invalid("session_crit")
	}
	skid, ok := sjson.Str(sj.Header, "kid")
	if !ok || skid == "" {
		return nil, invalid("session_kid")
	}
	dlgRaw, ok := sjson.Str(sj.Header, "poppy_dlg")
	if !ok || dlgRaw == "" { // includes a JWT signed directly with a jwks_uri key (L1051-1053)
		return nil, invalid("session_header_poppy_dlg")
	}
	iss, ok := sjson.Str(sj.Payload, "iss")
	if !ok || len(iss) > MaxClientID {
		return nil, invalid("session_iss")
	}
	if _, err := fetch.CheckURL(iss); err != nil {
		return nil, invalid("session_iss")
	}
	now, h := v.c.Clock.Observe()
	if !v.c.Clock.Healthy() { // IR-5: restart safety cannot be maintained
		return nil, unavailable("clock_state_unavailable", 5)
	}

	// Step 1: client metadata and keys.
	client, reason := v.c.Clients.Get(ctx, iss)
	if client == nil {
		return nil, invalid(reason)
	}

	// Step 2 (Delegated keys 1-2): delegation.
	dlgHash := sha256.Sum256([]byte(dlgRaw))
	mono := v.c.Clock.Mono()
	var de *dlgEntry
	fromCache := false
	if c := v.c.Delegations.get(dlgRaw, iss, client.generation, mono); c != nil {
		de, fromCache = c, true // shared entry: read-only from here
	} else {
		var f *Failure
		de, client, f = v.verifyDelegation(ctx, iss, dlgRaw, client, now, h)
		if f != nil {
			return nil, f
		}
		de.jwksExpires = client.fetchedAt + v.c.Clients.ttl
		v.c.Delegations.put(dlgRaw, de)
	}
	signer := de.signer // copy; the cached entry is never mutated
	signer.FromCache = fromCache
	if de.iss != iss {
		return nil, invalid("delegation_iss")
	}
	if h >= de.exp { // expired, judged against the high-water mark
		return nil, invalid("delegation_exp")
	}
	if de.iat > now+IatFuture { // SEC §3 step 8 on every request, cached or not
		return nil, invalid("delegation_iat_future")
	}

	// Step 2 (Delegated keys 3): Session signature with cnf.jwk; kid = thumbprint.
	if !jose.VerifyES256(de.cnf.(*ecdsa.PublicKey), sj.SigningInput, sj.Signature) {
		return nil, invalid("session_signature")
	}
	if skid != de.cnfThumb {
		return nil, invalid("session_kid")
	}

	// Claims.
	p := sj.Payload
	aud, ok := sjson.Str(p, "aud")
	if !ok || aud != v.c.Audience { // single string, exact (L936-937, 10.4)
		return nil, invalid("session_aud")
	}
	sid, ok := sjson.Str(p, "sid")
	if !ok || !idRE.MatchString(sid) {
		return nil, invalid("session_sid")
	}
	sub, ok := sjson.Str(p, "sub")
	if !ok || sub == "" || len(sub) > MaxSub {
		return nil, invalid("session_sub")
	}
	agentID, hasAgent := "", false
	if a, present := p["agent_id"]; present {
		s, ok := a.(string)
		if !ok || s == "" || len(s) > MaxSub {
			return nil, invalid("session_agent_id")
		}
		agentID, hasAgent = s, true
	}
	htm, ok := sjson.Str(p, "htm")
	if !ok || htm != r.Method {
		return nil, invalid("session_htm")
	}
	htu, ok := sjson.Str(p, "htu")
	if !ok {
		return nil, invalid("session_htu")
	}
	got, err1 := NormalizeHTU(htu)
	want, err2 := NormalizeHTU(v.c.PublicOrigin + r.EscapedPath)
	if err1 != nil || err2 != nil || got != want {
		return nil, invalid("session_htu")
	}
	iat, ok := sjson.Int(p, "iat")
	if !ok {
		return nil, invalid("session_iat")
	}
	if now+IatFuture < h-IatPast {
		return nil, invalid("clock_regression")
	}
	if iat < now-IatPast || iat > now+IatFuture || iat < h-IatPast {
		return nil, invalid("session_iat")
	}
	jti, ok := sjson.Str(p, "jti")
	if !ok || jti == "" || len(jti) > 256 {
		return nil, invalid("session_jti")
	}
	// Step 3: ath.
	athV, hasAth := p["ath"]
	if r.HasAuthHeader {
		want := sha256.Sum256([]byte(r.AccessToken))
		if s, ok := athV.(string); !ok || s != b64u.Encode(want[:]) {
			return nil, invalid("session_ath")
		}
	} else if hasAth {
		return nil, invalid("session_ath") // "Without an access token, ath MUST be absent."
	}

	// Step 11: restart quarantine, then atomic replay consumption.
	if mono < Quarantine {
		left := int((Quarantine - mono + 999_999_999) / 1_000_000_000)
		return nil, unavailable("restart_quarantine", left)
	}
	switch v.c.Replay.Consume(iss, jti, iat, h) {
	case ReplaySeen:
		return nil, invalid("replay")
	case ReplayFull:
		return nil, unavailable("replay_store_full", 1)
	}
	return &VerifiedNative{
		ClientID: iss, Audience: aud, Sid: sid, Sub: sub, Jti: jti, AgentID: agentID, HasAgentID: hasAgent,
		Iat: iat, H: h, DelegationExp: de.exp, DelegationSigner: signer, SessionKeyThumbprint: de.cnfThumb,
		DelegationHash: b64u.Encode(dlgHash[:]), Claims: p,
	}, nil
}

// Recheck is the commit-time clock refresh (B-05). Verification (metadata and
// JWKS fetches, and on restricted routes DNSid evidence) can take time, so vn.H
// may be stale by the time a request is about to be committed. Recheck observes
// the clock again, with the same persistence handling as Verify (an unhealthy
// clock fails closed with 503), and re-checks the delegation's exp against the
// fresh high-water mark H′. On success it returns H′, which the caller uses for
// every remaining time check up to and including SessionStore.Finalize.
func (v *Verifier) Recheck(vn *VerifiedNative) (int64, *Failure) {
	_, h := v.c.Clock.Observe()
	if !v.c.Clock.Healthy() {
		return 0, unavailable("clock_state_unavailable", 5)
	}
	if h >= vn.DelegationExp {
		return 0, invalid("delegation_exp")
	}
	return h, nil
}

func framingReason(err error, what string) string {
	s := err.Error()
	if strings.Contains(s, "duplicate") {
		return "duplicate_member"
	}
	if strings.Contains(s, "base64url") {
		return what + "_b64"
	}
	return what + "_framing"
}

// verifyDelegation verifies a delegation against candidate jwks_uri keys.
func (v *Verifier) verifyDelegation(ctx context.Context, iss, raw string, client *clientEntry, now, h int64) (*dlgEntry, *clientEntry, *Failure) {
	d, err := jose.ParseCompact(raw)
	if err != nil {
		return nil, client, invalid(framingReason(err, "delegation"))
	}
	alg, _ := sjson.Str(d.Header, "alg")
	if alg != "ES256" && alg != "PS384" {
		return nil, client, invalid("delegation_alg")
	}
	if _, crit := d.Header["crit"]; crit {
		return nil, client, invalid("delegation_crit")
	}
	kid, ok := sjson.Str(d.Header, "kid")
	if !ok || kid == "" {
		return nil, client, invalid("delegation_kid")
	}
	signer, f := verifyAgainst(client, kid, alg, d)
	if f != nil && f.Reason == "delegation_unknown_kid" {
		if ne, refreshed := v.c.Clients.Refetch(ctx, iss, client); refreshed {
			client = ne
			signer, f = verifyAgainst(client, kid, alg, d)
		}
	}
	if f != nil {
		return nil, client, f
	}
	// Claims (Delegated keys 2).
	if typ, _ := sjson.Str(d.Header, "typ"); typ != "poppy-delegation+jwt" {
		return nil, client, invalid("delegation_typ")
	}
	p := d.Payload
	diss, ok := sjson.Str(p, "iss")
	if !ok || diss != iss {
		return nil, client, invalid("delegation_iss")
	}
	iat, ok1 := sjson.Int(p, "iat")
	exp, ok2 := sjson.Int(p, "exp")
	// A negative iat can never belong to a live delegation (exp ≤ iat + 86400
	// would be long past), and excluding it keeps the lifetime arithmetic in
	// range.
	if !ok1 || !ok2 || iat < 0 {
		return nil, client, invalid("delegation_times")
	}
	// Order matters: with iat ≥ 0 and exp > iat, exp − iat lies in
	// [1, 2^63−1] and cannot overflow.
	if exp <= iat || exp-iat > 86400 {
		return nil, client, invalid("delegation_lifetime")
	}
	if h >= exp {
		return nil, client, invalid("delegation_exp")
	}
	if iat > now+IatFuture { // SEC §3 step 8: iat − 30 ≤ now (current time, not H)
		return nil, client, invalid("delegation_iat_future")
	}
	if j, ok := sjson.Str(p, "jti"); !ok || j == "" {
		return nil, client, invalid("delegation_jti")
	}
	cnf, ok := p["cnf"].(map[string]any)
	if !ok {
		return nil, client, invalid("delegation_cnf")
	}
	jwk, ok := cnf["jwk"].(map[string]any)
	if !ok || jose.HasPrivateMember(jwk) { // L1017-1018
		return nil, client, invalid("delegation_cnf")
	}
	pub, err := jose.ParsePublicJWK(jwk)
	if err != nil {
		return nil, client, invalid("delegation_cnf")
	}
	ec, ok := pub.(*ecdsa.PublicKey)
	if !ok { // Session JWTs are ES256, so the delegated key must be P-256
		return nil, client, invalid("delegation_cnf")
	}
	tp, _ := jose.Thumbprint(ec)
	djti, _ := sjson.Str(p, "jti")
	return &dlgEntry{client: iss, generation: client.generation, iss: diss, jti: djti, iat: iat, exp: exp, cnf: ec, cnfThumb: tp, signer: signer}, client, nil
}

// verifyAgainst tries every candidate key named by kid with a compatible type;
// exactly one distinct key must verify. The evidence is that key (I3).
func verifyAgainst(client *clientEntry, kid, alg string, d *jose.Compact) (SignerEvidence, *Failure) {
	seen := map[string]bool{}
	var cands []candidateKey
	for _, k := range client.keys {
		if k.kid != kid || seen[k.thumb] {
			continue
		}
		if k.use != "" && k.use != "sig" {
			continue
		}
		if k.alg != "" && k.alg != alg {
			continue
		}
		switch alg {
		case "ES256":
			if _, ok := k.pub.(*ecdsa.PublicKey); !ok {
				continue
			}
		case "PS384":
			if _, ok := k.pub.(*rsa.PublicKey); !ok {
				continue
			}
		}
		seen[k.thumb] = true
		cands = append(cands, k)
	}
	if len(cands) == 0 {
		f := invalid("delegation_unknown_kid")
		for _, s := range client.skipped {
			if s.kid == kid {
				f.Detail = "jwks_key_filtered:" + s.reason // e.g. rsa_key_size (N10)
				break
			}
		}
		return SignerEvidence{}, f
	}
	var verified []candidateKey
	for _, k := range cands {
		if verifyWith(alg, k.pub, d) {
			verified = append(verified, k)
		}
	}
	if len(verified) != 1 {
		return SignerEvidence{}, invalid("delegation_signature")
	}
	k := verified[0]
	return SignerEvidence{Alg: alg, PublicJWK: jose.PublicJWKValue(k.pub), Thumbprint: k.thumb, KidHint: kid}, nil
}

func verifyWith(alg string, pub crypto.PublicKey, d *jose.Compact) bool {
	switch alg {
	case "ES256":
		return jose.VerifyES256(pub.(*ecdsa.PublicKey), d.SigningInput, d.Signature)
	case "PS384":
		return jose.VerifyPS384(pub.(*rsa.PublicKey), d.SigningInput, d.Signature)
	}
	return false
}

// NormalizeHTU applies RFC 3986 §6.2.2-6.2.3 normalization to an https URI,
// dropping query and fragment (RFC 9449 §4.3).
func NormalizeHTU(s string) (string, error) {
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		s = s[:i]
	}
	const pfx = "://"
	i := strings.Index(s, pfx)
	if i <= 0 {
		return "", errHTU
	}
	scheme := strings.ToLower(s[:i])
	if scheme != "https" {
		return "", errHTU
	}
	rest := s[i+len(pfx):]
	slash := strings.IndexByte(rest, '/')
	authority, path := rest, "/"
	if slash >= 0 {
		authority, path = rest[:slash], rest[slash:]
	}
	if authority == "" || strings.ContainsAny(authority, "@") {
		return "", errHTU
	}
	authority = strings.ToLower(authority)
	if strings.HasSuffix(authority, ":443") {
		authority = strings.TrimSuffix(authority, ":443")
	} else if strings.HasSuffix(authority, ":") {
		authority = strings.TrimSuffix(authority, ":")
	}
	np, err := normalizePercent(path)
	if err != nil {
		return "", err
	}
	return scheme + "://" + authority + removeDotSegments(np), nil
}

type htuError struct{}

func (htuError) Error() string { return "invalid htu" }

var errHTU = htuError{}

func isUnreserved(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~'
}

func normalizePercent(p string) (string, error) {
	var b strings.Builder
	for i := 0; i < len(p); i++ {
		c := p[i]
		if c != '%' {
			if c <= 0x20 || c >= 0x7f {
				return "", errHTU
			}
			b.WriteByte(c)
			continue
		}
		if i+2 >= len(p) {
			return "", errHTU
		}
		v, err := strconv.ParseUint(p[i+1:i+3], 16, 8)
		if err != nil {
			return "", errHTU
		}
		if isUnreserved(byte(v)) {
			b.WriteByte(byte(v))
		} else {
			b.WriteString("%" + strings.ToUpper(p[i+1:i+3]))
		}
		i += 2
	}
	return b.String(), nil
}

// removeDotSegments implements RFC 3986 §5.2.4.
func removeDotSegments(in string) string {
	var out []string
	segs := strings.Split(in, "/")
	for i, s := range segs {
		switch s {
		case ".":
			if i == len(segs)-1 {
				out = append(out, "")
			}
		case "..":
			if len(out) > 1 {
				out = out[:len(out)-1]
			}
			if i == len(segs)-1 {
				out = append(out, "")
			}
		default:
			out = append(out, s)
		}
	}
	r := strings.Join(out, "/")
	if !strings.HasPrefix(r, "/") {
		r = "/" + r
	}
	return r
}
