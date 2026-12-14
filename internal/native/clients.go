package native

import (
	"context"
	"crypto"
	"crypto/sha256"
	"errors"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/fetch"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/jose"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/sjson"
)

// Fetcher abstracts fetch.Fetcher.
type Fetcher interface {
	Get(ctx context.Context, rawURL string) ([]byte, error)
}

type candidateKey struct {
	kid, alg, use string
	pub           crypto.PublicKey
	thumb         string
}

// skippedKey records a JWKS key that cannot be a candidate, and why (N10).
type skippedKey struct{ kid, reason string }

type clientEntry struct {
	keys        []candidateKey
	skipped     []skippedKey
	generation  uint64
	fetchedAt   time.Duration // monotonic
	lastRefetch time.Duration
	lastUsed    time.Duration
	// IMPL-2: a failure record has no keys. It is kept for refetchMin so
	// that requests for the client are refused without a new fetch.
	failed   string // fetch failure reason; "" for a fetched entry
	failedAt time.Duration
}

// ClientStore caches verified client metadata and JWKS (SEC §15).
type ClientStore struct {
	f          Fetcher
	mono       func() time.Duration
	ttl        time.Duration
	refetchMin time.Duration
	capacity   int
	mu         sync.Mutex
	m          map[string]*clientEntry
	gen        uint64
	// inflight holds one channel per client whose fetch is in progress; it
	// is closed when that fetch completes. Concurrent callers wait for it
	// instead of fetching again (IMPL-2). Entries exist only during a fetch.
	inflight map[string]chan struct{}
}

// NewClientStore returns a bounded client cache.
func NewClientStore(f Fetcher, mono func() time.Duration, capacity int) *ClientStore {
	return &ClientStore{f: f, mono: mono, ttl: 300 * time.Second, refetchMin: 30 * time.Second, capacity: capacity, m: map[string]*clientEntry{}, inflight: map[string]chan struct{}{}}
}

var errClientMeta = errors.New("client metadata invalid")

// fetchClient fetches and validates client metadata and its JWKS.
func (c *ClientStore) fetchClient(ctx context.Context, clientID string) ([]candidateKey, []skippedKey, string, error) {
	body, err := c.f.Get(ctx, clientID)
	if err != nil {
		return nil, nil, classOf(err), err
	}
	meta, err := sjson.Object(body)
	if err != nil {
		return nil, nil, "client_metadata_json", err
	}
	if cid, ok := sjson.Str(meta, "client_id"); !ok || cid != clientID { // spec L491
		return nil, nil, "client_metadata_client_id", errClientMeta
	}
	jwksURI, ok := sjson.Str(meta, "jwks_uri")
	if !ok {
		return nil, nil, "client_metadata_jwks_uri", errClientMeta
	}
	ju, err := fetch.CheckURL(jwksURI)
	if err != nil {
		return nil, nil, "client_metadata_jwks_uri", errClientMeta
	}
	cu, _ := url.Parse(clientID)
	if !strings.EqualFold(ju.Hostname(), cu.Hostname()) { // same domain (spec L492-494; exact host, conservative)
		return nil, nil, "client_metadata_jwks_uri", errClientMeta
	}
	jb, err := c.f.Get(ctx, jwksURI)
	if err != nil {
		return nil, nil, classOf(err), err
	}
	jwks, err := sjson.Object(jb)
	if err != nil {
		return nil, nil, "jwks_json", err
	}
	arr, ok := jwks["keys"].([]any)
	if !ok {
		return nil, nil, "jwks_keys", errClientMeta
	}
	var keys []candidateKey
	var skipped []skippedKey
	for _, k := range arr {
		km, ok := k.(map[string]any)
		if !ok {
			return nil, nil, "jwks_keys", errClientMeta
		}
		if jose.HasPrivateMember(km) { // "contains only public keys" (spec L493)
			return nil, nil, "jwks_private_member", errClientMeta
		}
		kid, _ := sjson.Str(km, "kid")
		pub, err := jose.ParsePublicJWK(km)
		if err != nil { // unsupported or unusable keys cannot verify; recorded and ignored
			reason := "invalid_key"
			switch {
			case errors.Is(err, jose.ErrKeySize):
				reason = "rsa_key_size"
			case errors.Is(err, jose.ErrUnsupportedKey):
				reason = "unsupported_key_type"
			}
			skipped = append(skipped, skippedKey{kid: kid, reason: reason})
			continue
		}
		alg, _ := sjson.Str(km, "alg")
		use, _ := sjson.Str(km, "use")
		tp, err := jose.Thumbprint(pub)
		if err != nil {
			continue
		}
		keys = append(keys, candidateKey{kid: kid, alg: alg, use: use, pub: pub, thumb: tp})
	}
	return keys, skipped, "", nil
}

func classOf(err error) string {
	var fe *fetch.Error
	if errors.As(err, &fe) {
		return fe.Class
	}
	return "fetch_error"
}

// Get returns the cached entry or fetches it. Within refetchMin of a failed
// fetch it returns that failure without fetching. Concurrent callers for a
// client being fetched wait for that one fetch (IMPL-2).
func (c *ClientStore) Get(ctx context.Context, clientID string) (*clientEntry, string) {
	c.mu.Lock()
	for {
		now := c.mono()
		e, ok := c.m[clientID]
		if ok && e.failed != "" && now-e.failedAt < c.refetchMin {
			c.mu.Unlock()
			return nil, e.failed
		}
		if ok && e.failed == "" && now-e.fetchedAt <= c.ttl {
			e.lastUsed = now
			c.mu.Unlock()
			return e, ""
		}
		done, busy := c.inflight[clientID]
		if !busy {
			break
		}
		c.mu.Unlock()
		select {
		case <-done:
		case <-ctx.Done():
			return nil, fetch.ClassTimeout
		}
		c.mu.Lock()
	}
	done := c.begin(clientID)
	c.mu.Unlock()
	defer c.end(clientID, done)
	return c.refresh(ctx, clientID, c.mono())
}

// begin records an in-flight fetch; c.mu must be held.
func (c *ClientStore) begin(clientID string) chan struct{} {
	done := make(chan struct{})
	c.inflight[clientID] = done
	return done
}

// end removes the in-flight record and releases waiting callers.
func (c *ClientStore) end(clientID string, done chan struct{}) {
	c.mu.Lock()
	delete(c.inflight, clientID)
	c.mu.Unlock()
	close(done)
}

// Refetch refreshes an entry for an unknown kid, at most once per 30 s.
func (c *ClientStore) Refetch(ctx context.Context, clientID string, e *clientEntry) (*clientEntry, bool) {
	now := c.mono()
	c.mu.Lock()
	cur, ok := c.m[clientID]
	if ok && cur.failed != "" { // a recent fetch failed: no refetch, no keys (IMPL-2)
		c.mu.Unlock()
		return e, false
	}
	if ok && cur.generation != e.generation { // someone already refreshed
		c.mu.Unlock()
		return cur, true
	}
	if ok && now-cur.lastRefetch < c.refetchMin {
		c.mu.Unlock()
		return e, false
	}
	if _, busy := c.inflight[clientID]; busy { // another fetch is already in progress
		c.mu.Unlock()
		return e, false
	}
	if ok {
		cur.lastRefetch = now
	}
	done := c.begin(clientID)
	c.mu.Unlock()
	defer c.end(clientID, done)
	ne, reason := c.refresh(ctx, clientID, now)
	if reason != "" {
		return e, false
	}
	return ne, true
}

func (c *ClientStore) refresh(ctx context.Context, clientID string, now time.Duration) (*clientEntry, string) {
	keys, skipped, reason, err := c.fetchClient(ctx, clientID)
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil {
		if reason == "" {
			reason = "fetch_error"
		}
		if ctx.Err() != nil {
			// The caller's own cancellation or deadline is not evidence
			// about the client: record nothing, so that one requester
			// cannot suppress another's client for 30 s.
			return nil, reason
		}
		// A failed fetch invalidates the cached client: the failure record
		// replaces it and carries no keys (IMPL-2).
		c.putLocked(clientID, &clientEntry{failed: reason, failedAt: now, lastUsed: now})
		return nil, reason
	}
	c.gen++
	e := &clientEntry{keys: keys, skipped: skipped, generation: c.gen, fetchedAt: now, lastRefetch: now, lastUsed: now}
	c.putLocked(clientID, e)
	return e, ""
}

// putLocked stores e under the capacity bound; c.mu must be held. Fetched
// entries and failure records share the bound and the LRU eviction.
func (c *ClientStore) putLocked(clientID string, e *clientEntry) {
	if _, ok := c.m[clientID]; !ok && len(c.m) >= c.capacity {
		var oldK string
		var oldT time.Duration = 1<<63 - 1
		for k, v := range c.m {
			if v.lastUsed < oldT {
				oldK, oldT = k, v.lastUsed
			}
		}
		delete(c.m, oldK) // safe: a cache, refetched on demand
	}
	c.m[clientID] = e
}

// ---- delegation cache ----

type dlgEntry struct {
	client      string
	generation  uint64
	iss, jti    string
	iat, exp    int64
	cnf         crypto.PublicKey
	cnfThumb    string
	signer      SignerEvidence
	lastUsed    time.Duration
	jwksExpires time.Duration
}

// DelegationCache caches verified delegations by SHA-256 of their bytes.
type DelegationCache struct {
	mu       sync.Mutex
	m        map[[32]byte]*dlgEntry
	capacity int
}

// NewDelegationCache returns a bounded cache.
func NewDelegationCache(capacity int) *DelegationCache {
	return &DelegationCache{m: map[[32]byte]*dlgEntry{}, capacity: capacity}
}

func (d *DelegationCache) get(raw string, client string, gen uint64, now time.Duration) *dlgEntry {
	k := sha256.Sum256([]byte(raw))
	d.mu.Lock()
	defer d.mu.Unlock()
	e, ok := d.m[k]
	if !ok {
		return nil
	}
	if e.client != client || e.generation != gen || now > e.jwksExpires {
		delete(d.m, k)
		return nil
	}
	e.lastUsed = now
	return e
}

func (d *DelegationCache) put(raw string, e *dlgEntry) {
	k := sha256.Sum256([]byte(raw))
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, ok := d.m[k]; !ok && len(d.m) >= d.capacity {
		var oldK [32]byte
		var oldT time.Duration = 1<<63 - 1
		for kk, v := range d.m {
			if v.lastUsed < oldT {
				oldK, oldT = kk, v.lastUsed
			}
		}
		delete(d.m, oldK)
	}
	d.m[k] = e
}
