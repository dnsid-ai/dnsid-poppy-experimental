# Security contract (experimental)

> **Experimental reference integration documentation.** This is not an official Poppy extension, a standardized integration, an endorsed implementation or a production-ready system. It describes the behaviour of this implementation and the conditions under which it was tested. It is not a security guarantee, and it has not been independently audited. Live DNSid Local and hosted Sandbox observations are historical and cannot be reproduced from this repository; see [`docs/evidence/`](evidence/README.md).

**Status:** implemented as described.

**Labels:**
- **[NATIVE]**: Poppy 1.0 at pin `589743a` (`spec Lnnn`). Line numbers refer to [`content/versions/1.0/spec.mdx` at that commit](https://github.com/personal-agent-protocol/personal-agent-protocol/blob/589743afa56ee02bea71d1509c29b0b4ca5b3e50/content/versions/1.0/spec.mdx); append `#Lnnn` to that link to reach a cited line.
- **[EXP]**: experimental policy.
- **[OPEN]**: an unresolved question.

**Origin:** parts of the code began as an earlier binding proof of concept (see `docs/PROVENANCE.md`).

**Sponsorship semantics.** DNSid sponsorship, as used here, provides **identity and sponsorship evidence** about the operator of a Personal Agent. It is **not** authorization to act, **not** a guarantee of the agent's behaviour, and **not** an assumption of liability by the sponsor, by DNSid or by this implementation. A receiver decides for itself what to do with that evidence (§12).

## 1. Invariants

These are the design invariants of this implementation. The tests listed in `docs/experimental-tests.md` cover them in the tested configurations.

| # | Invariant |
|---|---|
| I1 | **Native first and independent.** Native Poppy verification (§3) runs to completion before, and independently of, any DNSid or binding step. It needs no DNSid input. Native failures produce native errors only. |
| I2 | **Extension is additive.** A request the native stage rejects is not accepted by the extension. A request the extension stage rejects on a restricted route is not accepted. On ordinary routes the extension is not consulted, and responses are identical to the extension-disabled receiver (acceptance row N22; the upstream-validator interoperability run covered the extension-disabled configuration only, and `/.well-known/poppy.json` additionally advertises the extension when it is enabled). |
| I3 | **Signer evidence comes from verification, not from identifiers.** The delegation signer is the public key whose signature verification succeeded. `kid` only selects candidates. |
| I4 | **No ambiguity.** Duplicate JSON members and non-canonical base64url are rejected and, on restricted routes, so are multiple `DNSid-Binding` lines and conflicting extension declarations. They are not resolved by "first" or "last wins". |
| I5 | **Signing chain.** D signs the binding. A signs the delegation authorising S. S signs the Session JWT, which carries the digest. A Session JWT signed directly by A (no `poppy_dlg`, or `kid` ≠ thumbprint of S) is `invalid_session` [NATIVE L1051-1053]. |
| I6 | **Sponsorship does not grant account access.** It is an additional gate only. OAuth and resource authorisation are separate (§12). |
| I7 | **Secrets stay with their custodians.** No private key, API key, compact JWS or token is written to traces, logs or HTTP response bodies. The one compact JWS that leaves its custodian by design is the binding, which is public: the binding service returns it to its caller over the Unix socket, and the client sends it in a request header. |

## 2. Trust and TLS

| Connection | Trust anchor | Rule |
|---|---|---|
| Receiver → client metadata (`client_id`) and `jwks_uri` | a **test PKI root** (`state/pki/`, Git-ignored), passed as an explicit `x509.CertPool` | HTTPS only. **No redirects** [NATIVE L1079-1080]. Address checks per spec §3 (reject loopback, private and link-local), with an explicit test allowlist in the receiver configuration (`allow_private`: exact host → prefixes) for an isolated Docker network only. Response ≤ 64 KiB. JSON strict (§5). `client_id` must equal the fetch URL [NATIVE L491]. `jwks_uri` must be HTTPS on the same domain [NATIVE L492-494]. JWKS public keys only (any private member → reject). |
| Receiver → DNSid (`_dnsid` DNS, `ku` JWKS, `su=` status, log) | the **DNSid Local root CA** (`DNSID_CA_BUNDLE`), passed to the SDK, which adds it to the system root pool (so publicly trusted CAs are also accepted for these connections) | As dnsid-go v0.48.0. Verifier-only: the receiver builds the SDK without a credential or key provider, so it does not use an API key. In the Local environment the receiver does not refuse a set `DNSID_API_KEY`; the sandbox environment does. |
| Client → receiver (live rows: `p3client -ca`) | the test PKI root, passed explicitly to the client | HTTPS only. |
| Upstream validator (R2) → receiver | same, via `NODE_EXTRA_CA_CERTS` plus `--allow-private-addresses` | test-only flag |

**Global rules:**
- Do not modify the host or system trust store.
- Do not set `SSL_CERT_FILE` process-wide in the receiver; use per-client pools.
- The two roots are configured separately (the receiver's `ca_file` pool for metadata hosts; `DNSID_CA_BUNDLE` for the SDK), so, provided they are different CAs, a DNSid Local certificate does not authenticate a Poppy metadata host, and the reverse.
- TLS 1.2 minimum.

### 2.1 Outbound metadata and JWKS fetching [`internal/fetch`]

- **One resolution per fetch.** The fetcher resolves the host **once**, validates **every** returned address, and then dials **only** those validated addresses. The HTTP transport's own resolution is bypassed: its dial function refuses any address that is not in the validated set. A second DNS answer (rebinding) is therefore not consulted for the connection.
- **Address policy:**
  - Loopback, private ([RFC 1918](https://www.rfc-editor.org/rfc/rfc1918), ULA), link-local, unspecified, multicast, broadcast, CGNAT (100.64/10), benchmarking, documentation and IPv4-mapped forms of these are **disallowed**.
  - If **any** resolved address is disallowed, the whole fetch is refused. The fetcher does not pick a "good" address.
  - **Exception:** an explicit configured map `host → allowed prefixes` (for example `agent.p3.test → 10.79.64.0/24`). It applies only to that exact hostname, and only to addresses inside its prefixes. There is no global "allow private" switch.
  - IP-literal URLs are subject to the same checks.
- **TLS:**
  - Certificate verification uses the configured root pool (the test CA only).
  - The TLS server name is the **original URL host**, not the dialed IP.
  - TLS 1.2 minimum. `InsecureSkipVerify` is not set.
- **No redirects:** a 3xx response is a failure; `CheckRedirect` refuses.
- **No proxy:** `Proxy` is nil, so `HTTPS_PROXY` and related environment variables are ignored.
- **Deadlines:** dial 3 s, TLS handshake 3 s, response header 3 s, whole fetch 5 s.
- **Body limit:** 64 KiB; one byte more fails the fetch.
- **Status:** only 200 is accepted.
- **URL rules:**
  - scheme `https`;
  - no userinfo;
  - no fragment;
  - at most 2048 octets.
- **Errors:** every fetch failure maps to 400 `invalid_session` for the request (the client cannot be resolved). The trace records the class (`fetch_url`, `fetch_resolve`, `fetch_address_disallowed`, `fetch_connection`, `fetch_tls`, `fetch_redirect`, `fetch_status`, `fetch_too_large`, `fetch_timeout`, or `fetch_error` for an unclassified failure), not the body.

## 3. Native verification flow [NATIVE L1042-1053, L1075-1107]

Each step fails with 400 `invalid_session` unless another error is stated.

1. **Header framing:**
   - exactly one `Poppy-Session` field line;
   - compact JWS (3 segments, canonical base64url);
   - strict JSON for the header, with no duplicates.
2. **Version:** `Poppy-Version` present and compatible with 1.0; otherwise 400 `version_unsupported` [NATIVE L423-428].
3. **Session header:**
   - `typ = poppy-session+jwt`;
   - `alg = ES256`;
   - `kid` a string;
   - `poppy_dlg` present and a string. Absent: reject. This covers a JWT signed directly by A [L1051-1053].
4. **Delegation framing:** compact JWS, strict JSON with no duplicates; `typ = poppy-delegation+jwt`; `alg ∈ {ES256, PS384}`.
5. **Client:**
   - read `iss` from the Session payload. Parse it strictly but **do not trust it yet**; it is only used to fetch metadata.
   - Fetch client metadata and JWKS per §2.
   - Cache ≤ 300 s. Refetch at most once, rate-limited, for an unknown `kid` [guides L111-114].
   - A failed fetch is remembered for 30 s from the start of that fetch, per client, as the guides advise for failed fetches [guides L111-114]: requests for that client are refused without a new fetch, concurrent requests share one fetch, and no previously cached key is used after a failure. A requester's own cancellation is not recorded as a failure.
6. **Candidates:** the JWKS keys with `kid` equal to the delegation `kid` and a compatible type (`EC P-256` for ES256; `RSA`, 2048–4096 bits, for PS384).
   - Deduplicate by [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638) thumbprint.
   - Zero candidates: reject.
7. **Delegation signature:**
   - Verify against each candidate.
   - **Exactly one distinct key must verify.** Zero: reject.
   - (More than one cannot happen after deduplication, but is treated as reject as a defence in depth.)
   - PS384 uses RSASSA-PSS, SHA-384, salt length 48 (native MUST accept, L1012-1013).
8. **Delegation claims:**
   - `iss` = Session `iss`;
   - integer `iat` and `exp`, with `iat ≥ 0` (a negative `iat` → `delegation_times`);
   - `0 < exp − iat ≤ 86400` (`delegation_lifetime`). `exp ≤ iat` is checked first, so the difference is computed only when it is positive and cannot overflow;
   - `iat − 30 ≤ now < exp` (the future bound uses the current time, on every request, including a cached delegation; the clock high-water mark does not widen it, and expiry is judged against the high-water mark, which is stricter). Expiry is judged again at commit, against the high-water mark observed then (§16);
   - `cnf.jwk` is EC P-256 with no `d`;
   - `jti` a string.
9. **Session signature:**
   - verify with `cnf.jwk` (ES256; exactly 64-byte r‖s);
   - header `kid` = RFC 7638 thumbprint of `cnf.jwk`.
10. **Session claims:**
    - strict JSON with no duplicates;
    - required `iss aud sid sub htm htu iat jti`;
    - `aud` = the receiver's Company identifier (exact);
    - `htm` = the method;
    - `htu` = the public origin plus path, without query ([RFC 9449](https://www.rfc-editor.org/rfc/rfc9449) §4.3);
    - `now − 60 ≤ iat ≤ now + 30`;
    - if `ath` is present without an `Authorization` header: reject.
11. **Replay** (§8): atomic check-and-store of (`client_id`, `jti`).
12. **Session state:** look up or create by (`client_id`, `sid`, `sub`) [L1088-1090]; ended Session → `session_ended`. No key pinning [L1056-1061].

**Native output: `VerifiedNative`** (returned only on success; not modified after it is returned, by convention rather than enforced by the type: `Claims` is the parsed payload map). Simplified; the struct also carries `AgentID`, `HasAgentID`, the clock high-water mark `H` and the delegation `exp`:

```
VerifiedNative {
  ClientID            string        // verified iss
  Audience            string        // receiver identifier the aud matched
  Sid, Sub, Jti       string
  Iat                 int64
  DelegationSigner {                // I3: the key that verified the delegation
     Alg              "ES256" | "PS384"
     PublicJWK        canonical public members only
     Thumbprint       RFC 7638 b64url (EC: crv,kty,x,y; RSA: e,kty,n)
     KidHint          string        // recorded, not used for decisions
     FromCache        bool          // cache hits carry the same evidence
  }
  SessionKeyThumbprint string       // thumbprint of S
  DelegationHash      string        // SHA-256 of the exact delegation compact bytes
  Claims              read-only map // verified Session claims, including unknown ones
}
```

**Delegation cache** [NATIVE MAY L1053-1054]:
- Key: SHA-256 of the exact delegation bytes [guides L758-759].
- Value: verified claims **plus `DelegationSigner`**.
- TTL: `min(exp, jwks-cache expiry)`.
- When a key leaves `jwks_uri`, every entry it verified is evicted once the JWKS is next refetched (at the latest when the 300 s JWKS cache expires, or earlier on an unknown-`kid` refetch).

## 4. Extension flow (restricted routes only) [EXP]

Ordinary routes stop after §3. **If native verification fails, the extension stage is not entered and no DNSid network call is made.**

Restricted routes continue in three phases.

**Phase L: local checks, no network.** Every check that can be decided from the request, `VerifiedNative`, configuration and the clock runs first. These checks only *reject*: an unverified binding payload is not used to accept anything.

1. **Extension disabled** → 403 `extension_required`.
2. **Declaration** (WIRE §3): full [RFC 9651](https://www.rfc-editor.org/rfc/rfc9651) parse.
   - Not declared, or unsupported `v` → 403 `extension_required`.
   - Conflicting entries, or a change within the Session → 400 `invalid_extension_request`.
3. **Binding header framing** (WIRE §4):
   - missing → 403 `sponsor_required` (`binding_missing`);
   - multiple, combined, malformed or not compact → 400.
4. **Digest claim:**
   - absent → 403 (`digest_missing`);
   - non-canonical → 400;
   - ≠ SHA-256 of the presented JWS value → 403 (`digest_mismatch`).
5. **Binding structure:** strict JSON for header and payload (no duplicates; the closed v1 member set); canonical base64url; forbidden header parameters; `typ`; `alg = EdDSA`. Failure → 400, or 403 for a wrong `typ` or `alg` value.
6. **Binding claims, pre-verification (reject-only):**
   - `aud` = receiver identifier;
   - lifetime ≤ 300 and the time window;
   - `poppy_client_id` = `VerifiedNative.ClientID`;
   - **`poppy_delegation_signer_thumbprint` = `VerifiedNative.DelegationSigner.Thumbprint`**, compared last among the local claim checks;
   - the `dnsid` hint is a syntactically valid FQDN under a configured acceptable sponsor zone.
   - Any failure → 403 `sponsor_required`.
7. **Signer type:** `DelegationSigner.Alg ≠ ES256` → 403 (`signer_alg_not_supported_by_extension_v1`).

**Phase N: network evidence**, entered only when Phase L passed.

8. **DNSid lifecycle** (§6) for the `dnsid` hint, classified from **typed** SDK evidence only (§18):
   - definitive negative evidence (revoked, not `ACTIVE`, invalid lifecycle, DNSSEC FAILED, record mismatch) → **403** `sponsor_required` (deciding check `dnsid_rejected`);
   - an unknown or ambiguous error (untyped, unrecognised code, contract anomaly) → **403** `sponsor_required` (deciding check `dnsid_unclassified`; withheld; no retry promise);
   - evidence that cannot currently be established (typed transient error, status older than 60 s and refresh failing, DNSSEC UNKNOWN under production policy) → **503** with `Retry-After`. Only at this point is the request "otherwise potentially acceptable".
   - Precedence: definitive > unknown > unavailable. Transient evidence does not override definitive negative evidence.

**Phase V: verification with the verified key.**

9. **Binding signature** by the DNSid-verified current `ku`. Failure → 403. The `kid` is a lookup hint only: a `kid` that differs from the `ku` thumbprint is recorded in the trace but does not decide (see `wire-contract.md` §4).
10. `dnsid` = the FQDN that Phase N verified → 403 on mismatch. Phase N verifies the binding's own `dnsid` hint, so this comparison is defence in depth; the substantive check is that Phase N verified exactly that FQDN and that the binding signature was verified with its `ku`.
11. **Sponsor policy:** the verified `gi` is in the route's accepted set → otherwise 403.
12. **Allow** (after the commit-time checks, §16).

**Binding reuse:**
- A binding may be reused across requests within its ≤ 300 s validity for the same `aud` and `client_id`.
- **Binding validity does not substitute for current evidence.** Every restricted-route request that passes the native and Phase L checks runs Phase N afresh, subject only to the SDK's cached identity evidence and the status-age bound (§6, ≤ 60 s). Revocation recorded in the DNSid log, stale status and receiver policy changes take effect on the next such request, even if the binding has not expired. A non-`ACTIVE` status takes effect when the SDK next re-fetches the status document (cached status older than `StatusCheckInterval`, 30 s, is re-fetched). A `ku` change takes effect when the SDK's verified-domain cache expires (bounded by the DNS TTL of the identity records; for example 5 minutes in DNSid Local). Until then, requests fail closed once the rotation is published in the log, because the cached key no longer passes the per-request operational-continuity check (§20). Acceptance of a retired key before the log publishes the rotation was not observed and is not tested.
- There is no cache of "binding accepted" decisions.
- Request replay is caught natively by the Session `jti` (§8). Substituting a binding requires a new Session JWT signed by S, because the Session JWT commits to the binding digest.

## 5. Duplicate and ambiguity rejection [EXP policy; guides L179 recommends it]

**Objects parsed with a duplicate-detecting, token-level JSON decoder** (reject on any repeated member name at any depth, after JSON string unescaping, so `"a"` and `"a"` are duplicates):
- Session JWT header and payload;
- delegation header and payload;
- binding header and payload;
- client metadata;
- JWKS;
- the receiver configuration file, and the binding service's configuration and requests (§13).

Also required:
- UTF-8 only;
- no trailing data;
- numbers in `iat` and `exp` must be JSON integers (no fraction or exponent) that fit in int64.

| Ambiguity | Handling |
|---|---|
| Duplicate member in the Session JWT or delegation | 400 `invalid_session` (native object ambiguous) |
| Duplicate member in the binding | 400 `invalid_extension_request` |
| Duplicate in client metadata or JWKS | 400 `invalid_session` (client cannot be resolved unambiguously) |
| Multiple `Poppy-Session` field lines | 400 `invalid_session` |
| Multiple `DNSid-Binding` field lines, or a comma-combined value | 400 `invalid_extension_request` |
| Non-canonical base64url in any JWS segment or the digest | 400 (`invalid_session` for Poppy objects; `invalid_extension_request` for the binding or digest) |
| Conflicting extension declarations | 400 `invalid_extension_request` (restricted route only) |
| Duplicate `kid` in a JWKS | not an error by itself. Candidates are tried; the verifying key is the evidence (§3.6-7). |

**Client-side guard (adapter):**
- The adapter's only claim input is the digest; there is no generic `extra`.
- It builds `extra` itself as exactly `{ [DIGEST_CLAIM]: digest }`.
- It asserts, once at load, that the name is not in the native claim set `{iss, aud, sid, sub, agent_id, htm, htu, iat, jti, ath}`.
- After signing, it decodes its own output and asserts that the claim set is exactly the native claims it sent plus the digest, that `iss`, `aud`, `sid`, `sub`, `htm`, `htu` and `iat` equal the values it intended, and that the digest is as built.
- This is needed because upstream `signSessionJwt` spreads `extra` after the native claims (`V/jose.ts:216`).

## 6. DNSid lifecycle verification and freshness [EXP; `internal/p2b/dnsidstage`, `internal/dnsidev`]

- **SDK:** dnsid-go **v0.48.0**, verifier-only `IdentityManager`, `DNSSECMode=auto`. DNSSEC is decided in the adapter from `DNSSECState()`, not by the SDK's `validated` mode.
- **Required:**
  - `VerifyDomain` (record, `sg`, `ku` JWKS);
  - `ek ≠ ku`;
  - bilateral ISSUANCE;
  - `VerifyOperationalContinuity`, called whenever bilateral binding succeeds (not only when a rotation is present);
  - log non-revocation through a real `*c2sptlog.Client`. **Without a real log reader** (none registered, or a no-op reader), no restricted request is allowed: a request that reaches DNSid verification is refused with 403 before any DNSid key, log or status evidence is accepted, and a request that fails native verification first keeps its native error (for example 400). With dnsid-go v0.48.0 the SDK's own domain verification already fails for a no-op reader; the receiver's `no_real_log_reader` check (403 `dnsid_rejected`) is a second, defensive layer. The receiver still starts, and ordinary routes are unaffected.
- **Freshness:**
  - status age from `LastStatusCheckAt()` ≤ **60 s** (adapter-enforced; `CheckFreshness` does not cover status);
  - `StatusCheckInterval = 30 s` (status older than this is re-fetched by the SDK);
  - DNS TTL, key age and certificate validity via the SDK's identity-freshness check, which `VerifyDomain` applies on every call (the receiver does not call `CheckFreshness` itself).
- **Outcomes:**
  - `VerificationError.Transient()` or status unreachable → **indeterminate**, 503;
  - `ku` JWKS 410, `TERMINAL_STATE`, or status not `ACTIVE` → **reject**, 403.
- **DNSSEC policy:**
  - `VALID` → continue.
  - `UNSIGNED` → reject (definitive, 403) unless the route sets `PermitUnsigned`; no configuration key currently sets it.
  - `FAILED` → reject.
  - `UNKNOWN` → **indeterminate (503)** under production policy.
  - The pinned SDK's built-in DNS resolvers always report `UNKNOWN` and the receiver supplies no DNSSEC-aware resolver, so the `VALID`, `UNSIGNED` and `FAILED` branches are exercised only by synthetic tests.
- **Reduced-assurance Local policy:** **disabled by default.**
  - It may be enabled only when all of these hold:
    - the registry URL is exactly the isolated loopback registry address `http://127.0.0.1:17855` (the guard checks this address; that it reaches the run's own isolated registry is a deployment property, §17);
    - the FQDN is in `.test`;
    - an explicit config flag is set.
  - Otherwise construction fails (`dnsidstage.Guard`).
  - When enabled, `UNKNOWN` continues, and the trace records `dnssec_state_actual=UNKNOWN`, `local_reduced_assurance_applied=true`.
  - **Not for production configuration**, and refused for any non-`.test` name.

### 6.1 Evidence freshness versus outage and revocation detection

- **Two separate signals.** The **lifecycle log** non-revocation check (SDK `VerifyLogEvidence` at the current time) is required before **any** restricted request is allowed. It runs in Phase N once DNSid domain verification has succeeded with a real log reader; requests refused earlier (native, Phase L or DNSid domain verification) end before it. **Status** evidence is re-fetched by the SDK when older than 30 s (`StatusCheckInterval`), and a request is refused as stale when its status is older than `max_status_age_seconds` (default **60 s**).
- **Status younger than `StatusCheckInterval` (30 s)** from a successful check is acceptable status evidence, even if the status endpoint has since become unreachable. Older status is re-fetched by the SDK, and a failed re-fetch withholds the request (503 for typed transient errors, 403 otherwise) even within `max_status_age_seconds`. It does not override the log check: a revocation recorded in the DNSid log is detected on the next request once the log has published it.
- **Stale status:** age > `max_status_age_seconds` → 503 (`dnsid_status_stale`). Refresh returning revoked or terminal → 403.
- **Consequence:** detection of a status-only change is bounded by roughly the status-age limit plus one request (≤ 60 s + request time with the default). Detection of a log-recorded revocation depends on when the DNSid log publishes it.
- **No latency guarantee is made.**

## 7. Algorithm restrictions

| Object | Allowed | Rejected |
|---|---|---|
| Session JWT | ES256 only [NATIVE L932] | everything else, including `none`, HS*, PS*, EdDSA |
| Delegation | ES256, PS384 [NATIVE L1012-1013]; RSA 2048–4096 bits | everything else |
| Binding | EdDSA (Ed25519) | ES256 D (not supported), and everything else |
| Signer A on restricted routes | ES256 | PS384 (not supported by the extension; 403) |

**Further rules:**
- The JOSE `alg` must match the verifying key's type.
- The ES256 signature is exactly 64 bytes.
- High-S ECDSA signatures are **accepted**, matching WebCrypto and the upstream validator.

## 8. Replay and concurrency [`internal/native/replay.go`]

**Time base.** The native `iat` acceptance window is inclusive, in integer Unix seconds:
`now − 60 ≤ iat ≤ now + 30`, where `now = floor(wall clock)`.
- Boundaries: `iat = now − 60` and `iat = now + 30` are accepted; `now − 61` and `now + 31` are rejected.
- The full window is 90 s.

**What and when:**
- (`client_id`, `jti`) is consumed **atomically** (a single mutex-guarded check-and-insert) after native authentication succeeds (§3 steps 1–10), and before Session-state transitions and any extension check.
- An extension or later failure does not restore eligibility.
- A retry after a 503 that occurred after the `jti` was consumed needs a fresh Session JWT and `jti`. That covers an extension-stage 503, and the **commit-time** clock-state 503 (§16). A 503 that occurs **before** consumption leaves the `jti` unrecorded, so the same JWT may be retried while still inside its window. That covers the replay store being full (see Capacity below), and the **receipt-time** clock-state 503, which is checked before client metadata is fetched. Using a fresh Session JWT is always safe.

**Retention:** each entry is kept until `iat + 90 s` (conservative: at least the latest time the JWT could still be inside the window). An entry is removed only when `iat + 90 < H`, where `H` is the clock high-water mark below. **Unexpired entries are not evicted to admit a new request.**

**Capacity:**
- Default 100,000 entries; 10 in the capacity-exhaustion test.
- When full after a sweep, the request gets **503 `temporarily_unavailable` + `Retry-After: 1`**, and the `jti` is **not** recorded.
- The same JWT may be retried while still inside its window. This is safe: it was not admitted.

**Restart quarantine:**
- The in-memory store is empty after start.
- A JWT accepted just before a restart can still be inside its window for up to 90 s: accepted at `t` with `iat = t + 30` stays acceptable until `iat + 60 = t + 90`.
- With integer-second truncation the bound is **91 s**. For 91 s after process start, measured on the **monotonic** clock, every request that passes native verification is refused with **503 + `Retry-After`** (the remaining seconds, at least 1) at the replay step.
- Requests that fail native checks still get their native 400 during quarantine.

**Backward clock movement:**
- The store keeps a high-water mark `H = max(all observed wall-clock seconds)`.
- The acceptance window is evaluated against **both** `now` and `H`: `iat ≥ H − 60` and `now − 60 ≤ iat ≤ now + 30`.
- Sweeping uses `H` only, so a backward step cannot cause an entry to be swept and then readmitted.
- If the clock steps back so far that `now + 30 < H − 60`, every request fails closed with 400 `invalid_session` until the clock catches up (trace `clock_regression`; a request whose delegation `iat` is more than 30 s after the current time is refused earlier, at step 8, with trace `delegation_iat_future`).
- Forward steps simply advance `H`.

**Bounded key sizes [EXP]:**
- `client_id` ≤ 2048 octets;
- `jti` 1–256 octets.
- Larger values get 400 `invalid_session` before the store is touched.

**Clock state across restarts:**
- Assumption without a state file (tests only): the host clock does not step back across a restart by more than the quarantine covers.
- With `clock_state_file` (set in every tested deployment configuration) the high-water mark is persisted: atomically (temp file 0600, fsync, rename, directory fsync) before the in-use mark runs more than `ClockPersistSlack` = 5 s ahead of the stored value.
- At startup `H` is raised to `stored + 5 + 91`. A JWT accepted before the restart had `iat ≤ old H + 30`, so it is outside the window `iat ≥ H − 60` afterwards, whatever the host clock did. While the wall clock is more than 90 s behind that floor (`now + 30 < H − 60`), every request fails closed with `clock_regression`; closer to the floor, only Session JWTs with `iat ≥ H − 60` are accepted, which still excludes every JWT accepted before the restart.
- A corrupt clock file refuses startup. A persistence failure at run time makes a request 503 `temporarily_unavailable` (trace `clock_state_unavailable`) once it has passed the preliminary Session checks (header framing, `Poppy-Version`, the Session JWT header members `typ`, `alg`, `crit`, `kid` and `poppy_dlg`, and the `iss` check); a request that fails one of those checks still gets its native 400. This receipt-time check runs before client metadata is fetched or any signature is verified, so no outbound fetch happens and no `jti` is consumed while restart safety cannot be maintained. Such a request may get 503 even if it would later fail a native check. The clock is checked again at commit (§16).
- Tests: `TestClockStatePersistence`, `TestClockFloorBoundary` (the restored high-water mark equals `stored + 5 + 91`; acceptance at the floor boundary is not exercised by this test).

**Scope:**
- Single process.
- Multi-instance deployment would need a shared atomic store; none is provided.
- The other caches use simple mutex locking with bounded capacity (§15).

## 9. Key custody and secret handling

| Key | Custodian | Storage | Rules |
|---|---|---|---|
| A (ES256 Poppy delegation signer) | client adapter | a 0600 key file in the Git-ignored `state/` directory | signs only delegations (and client assertions, not used here); not logged; public half in the hosted `jwks.json` |
| B (second `jwks_uri` key, for negative tests) | client adapter | same | as A |
| S (delegated session keys) | client adapter | **memory only**, non-extractable WebCrypto | one per (User ID, run) [NATIVE L1063-1067]; not persisted |
| D (DNSid operational key, Ed25519) | **binding service only** | a `LocalKeyProvider` key file (`d_key_file`, 0600) in a dedicated key store outside DNSid Local state (§13, §20) | not exported; no raw-sign API (§ARCHITECTURE 3.2); signs only allowlisted (aud, client_id, signer thumbprint) |
| DNSid Local API key | test harness only | Local env files (Git-ignored) | not loaded by the receiver or the binding verifier |
| Test PKI root private key | harness | Git-ignored state, 0600 | used once to issue leaf certificates |

**Further rules:**
- Traces and evidence record identifiers and metadata (for example `client_id`, path, the `dnsid` hint, `gi`, times and findings), thumbprints, digests, lengths and decisions. They do **not** record compact JWS values, keys, API keys or the full `Poppy-Session` value.

## 10. Error precedence (receiver)

Evaluation order, which is also response precedence. The first failing step decides.

1. **Native framing, version and Session JWT checks** (§3 steps 1–11) → native errors (400 `invalid_session` / `version_unsupported`). **Native semantics are preserved**: no extension condition changes a native error, and no extension evidence can rescue a native failure.
2. **Access-token handling** (§12): an `Authorization` header (no tokens are issued) → 401 `invalid_token` with `WWW-Authenticate`. Session state (§3 step 12) is looked up after this: an ended Session → 400 `session_ended`; a changed `agent_id` → 400 `invalid_session`; Session store full or unavailable → 503.
3. **Route is ordinary** → native handling, then the commit-time checks and the final Session commit (§16); done.
4. **Phase L local checks** (§4 steps 1–7) → 403 `extension_required`, 400 `invalid_extension_request` or 403 `sponsor_required`, **without any DNSid network call**.
5. **Phase N** (§4 step 8): definitive reject → 403; evidence not currently establishable → 503 + `Retry-After`.
6. **Phase V** (§4 steps 9–11) → 403.
7. Allow, after the commit-time checks and the final Session commit (§16). The commit-time checks can still return 503 `temporarily_unavailable` (`clock_state_unavailable`), 400 `invalid_session` (`delegation_exp`) or 403 `sponsor_required` (`expired_at_commit`); the final Session commit can still return 400 `session_ended` or `invalid_extension_request`.

**Rules:**
- **A DNSid-evidence 503 does not take precedence over 403.** A request that already has a locally detectable extension defect gets 400 or 403, even if DNSid is also unreachable. Native infrastructure 503s (clock state, restart quarantine, replay store full, Session store) are decided before the extension stage, except the commit-time clock and Session-store checks (§16), which run after a request has passed every extension check.
- An extension 503 means "every check that could be decided passed; required evidence is missing". The receipt-time clock-state 503 (§8) is returned early in native verification, after the preliminary Session checks and before client metadata is fetched or any signature is verified, and carries no such implication.
- The replay store and the restart guard (§8) can also produce 503. These are infrastructure conditions, evaluated at native step 11.

**[OPEN] O-3:** OAuth/extension ordering (upstream issue [#87](https://github.com/personal-agent-protocol/personal-agent-protocol/issues/87), open, raises a related native precedence question). Operations precedent puts extension checks after Session and token checks (`operations.mdx` L555-557), which is consistent with this order.

## 11. Diagnostic traces

- **One JSON object per request on a Session-verified route** (ordinary or restricted; discovery, unauthenticated, 404 and 405 responses write none), written to a local trace sink (`out/traces/*.jsonl`). **Not** returned to the client.
- **Schema:**
  - `request_id`, `time`, `route`, `route_policy` (`ordinary` | `restricted`), `method`, `path`, `query_present`, `authorization_present`, `extension_enabled`;
  - `stage_native {status, reason}`, with reasons such as `delegation_signature`, `session_kid`, `replay`, `version_incompatible`, `duplicate_member`;
  - `declaration` (`present`, `parse_ok`, `declared`, `conflicts`, `consistency`), `stage_extension {status, reason}`, and on restricted routes an `extension` object: `checks_passed`, `reason`, `binding_digest`, `asserted_signer_thumbprint`, `actual_signer_thumbprint`, `dnsid_hint`, `binding_iat`, `binding_exp`, `sponsor_gi` and `stage_dnsid` (`findings`, `dnssec_state_actual`, `dnssec_decision`, `local_reduced_assurance_enabled`, `local_reduced_assurance_applied`, `status_age`, `status_checked_at`, `log_reader_type`, `sdk_version`, `assurance_profile`, `assurance_label`);
  - `deciding_check`, `http_status`, `error_code`;
  - `replay_consumed` (bool), `dnsid_calls` (count of DNSid network operations for this request), and an `extension_phase_reached` of `not_entered`, `L`, `N` or `V` (used by X42/X43);
  - `client_id`, `delegation_signer {alg, thumbprint, kid_hint, from_cache}`, `session_key_thumbprint`.
- **Forbidden in traces:** compact tokens, keys, API keys, `Authorization` values, cookies.
- The binding service writes its own audit lines (§13).

## 12. Native OAuth and resource authorisation boundary [checked against the spec at `589743a`]

**Classification** (`S` = `content/versions/1.0/spec.mdx`):

| Item | Category | Handling here | Citation |
|---|---|---|---|
| Signed-out API access with **only** a verified Session header | **Native: permitted** | Both routes are signed-out APIs | S L43, L452-455, L1132-1135, L1410-1413 |
| Session verification before using any Session claim | **Native MUST** | §3 | S L1075-1077, L1093-1094 |
| `Poppy-Version` check → 400 `version_unsupported` | **Native MUST** | §3 step 2 | S L423-428 |
| `ath` MUST be absent without an access token | **Native MUST** | `invalid_session` | S L1086-1087 |
| Do not accept access tokens or JWTs from the URL | **Native MUST** | `?access_token=` is ignored, not checked (validator `token.in-url` fails a 401 `invalid_token` answer) | S L1192-1199; `V/checks/resource.ts` `tokenInUrl` |
| 429 + `Retry-After` when rate limiting | **Native MUST if limiting** | No rate limiting is implemented | S L1201-1205 |
| OAuth issuer, token endpoint, client assertions, refresh, revocation | **Optional capability** (required only for account access / sign-in) | **Not offered.** The Company is issuerless. | S L198-200, L213-214, L238-243 |
| Access tokens, scopes, `insufficient_scope`, DPoP | **Optional capability** | Not offered | S L666-667, L1410-1411, L1460-1462 |
| `auth.disabled` | **Optional**, defined for a Company *with* an issuer | **Not used**: issuerless is simpler and needs no [RFC 8414](https://www.rfc-editor.org/rfc/rfc8414) metadata (`auth.disabled` with an issuer still requires token and revocation endpoints, S L271-316) | S L185, L230-236 |
| DNSid sponsorship on restricted routes | **Experimental DNSid requirement** | §4 | EXP |
| Account access, OAuth enforcement, DPoP, scopes | **Not implemented** | — | — |

**Resource policy of this receiver:**
- **Issuerless Company:**
  - `/.well-known/oauth-protected-resource` returns 404;
  - no `auth.issuer`;
  - Company identifier = `https://shop.p3.test` (S L202-204), which is the Session `aud`.
- **Ordinary route:** signed-out, non-account data for any verified Session (S L82 "pseudonymous"; guides L1213-1217).
- **Restricted route:** a verified Session **plus** the experimental DNSid sponsorship gate. This is Company acceptance policy over the verified `client_id` (S L514-518), not account access.
- **`Authorization` header present:** 401 with `WWW-Authenticate: Bearer error="invalid_token"`. This is experimental local policy, not a native requirement.
- **Query `access_token`:** not consumed, evaluated or logged. Traces record only the path and a `query_present` flag.
  - **This is our inference, not a quoted rule.** S L1086 cannot be satisfied by a Company that issues no tokens, and S L1452-1461 places access-token errors in `WWW-Authenticate`.
  - The validator skips `token.invented` for issuerless Companies, so this behaviour is not oracle-tested.
- **What must not be claimed:**
  - This implementation has **no OAuth enforcement**.
  - Any test authorisation fixture (for example a route allowlist keyed on `client_id`) is Company acceptance policy, not "OAuth", "scopes" or "account access".
  - DNSid sponsorship is an additional gate. It is not account access, not User approval of a delegation or transaction [EXP policy; by analogy with NATIVE L2559-2564, under which a signature by a `jwks_uri` key does not mean the Personal Agent's own systems approved what it signed], not authorization to act, not a guarantee of agent behaviour, and not an assumption of liability (see "Sponsorship semantics" above).

## 13. Binding service access control

- **Transport:** a Unix domain socket only; no TCP listener.
  - Path: `bind.sock` in the configured socket directory (for example `state/binding/`).
  - `socket_gid` = −1, which is also the value when the member is omitted, gives a private socket (0600), and the directory must grant no group access. A `socket_gid` ≥ 0 is an explicit opt-in (group 0 included): the socket is assigned to that group and is 0660, and the directory may grant that group read and execute, not write. A value below −1 is refused at startup. In all cases the directory must be owned by the service's effective UID and grant no access to others; the service checks these permissions and does not set them.
  - The service refuses to start if the directory is not owned by its effective UID, is accessible to others, or grants group access other than read and execute to the configured group.
- **Caller authentication:** on every connection the service reads peer credentials with `SO_PEERCRED` (Linux only; there is no macOS implementation).
  - If the credentials cannot be read (including a failing `raw.Control` call), the connection is closed before any byte is read or written, nothing is signed, and the refusal is audited (`peer_credentials_unavailable`). An unidentified caller is not treated as an allowlisted UID.
  - It accepts only the configured client-adapter UIDs (`allowed_peer_uids`). Each entry must be a valid UID, 0 to 4294967294; negative values and 4294967295 (`(uid_t)−1`) are refused at startup. Any other UID is refused before any request is parsed.
  - These checks are covered by tests that run on Linux (linux/arm64, in the pinned image); `SO_PEERCRED` behaviour is not exercised or claimed on macOS.
  - The directory permissions plus the UID check are the access control. See the same-UID limitation below.
- **Interface:** exactly one operation, `IssueBinding(aud, client_id, signer_thumbprint)`.
  - Length-prefixed JSON request, strict decoding (§5), at most 4 KiB.
  - Unknown operations and members are refused.
  - There is no raw-sign, sign-bytes, sign-payload, key-export or key-info operation that returns key material.
- **Independent validation:** the service does **not** trust the caller's framing of the triple.
  - `aud` must exactly equal a configured receiver identifier.
  - `client_id` must exactly equal a configured client.
  - `signer_thumbprint` must be a canonical 43-character RFC 7638 thumbprint that equals the configured thumbprint of that client's **ES256** delegation signer A, which the service loads from its own configured public JWK, not from the caller.
  - `aud` must be in the configured audience list, and the (`client_id`, signer thumbprint) pair must be allowlisted. The two checks are separate, so with several configured audiences a permitted pair may obtain a binding for any of them. Each receiver accepts only bindings for its own audience.
  - Any failure → refusal with a generic error; the D signing count does not change.
- **Issued content** is fixed by the service: `iat`, `exp` (`iat` + the configured `lifetime_seconds`, at most 300 s), `dnsid` (configured), `typ`, `alg`, `kid`. The caller cannot supply any other member.
- **Rate limit:** a token bucket per caller UID, refilled at `rate_per_second` (required; 10 in the tested configuration) and holding at most that many tokens, so a burst of up to about twice the rate can pass within one second. The check runs before the request is read, so a request refused later (for example for framing or decoding) still uses a token. Over the limit → refusal; no queueing.
- **Audit:** each issue or refusal is a trace line (time, peer UID and PID, triple, outcome, reason, sign count). The trace does **not** contain the binding JWS.

**Deployment isolation (guidance; the deployment harness is not included in this repository):**
- **Ownership:** the socket directory and socket are owned by a dedicated binding-service UID; the socket is shared **only** with the client adapter; containers run with explicit `--user <uid>:<gid>`.
- **Separation:** the **adapter does not mount D's key storage** (only the binding service does), and the **receiver mounts neither the socket nor the key storage**. The tested arrangement used distinct UIDs for the binding service and the adapter, sharing a group for the socket, and `--network none` for the binding service.
- **Key material inside DNSid Local state.** The DNSid Local tooling keeps an identity's agent configuration, including its private operational key, inside its state directory, which the Local containers mount. If D originates there, either keep D in a dedicated key store outside Local state (as here, §20), or mask the agents directory in every Local container (for example an empty tmpfs over `/state/agents`), so that only the binding service can read D.
- **Docker Desktop (macOS) limitation:** bind-mounted host files appear to a container as owned by the accessing container UID, so file permissions on bind mounts are **not** an isolation boundary between container UIDs there. Isolation then rests on **mount isolation** (containers that must not read D do not mount it). A named volume (in the VM's filesystem) gives real permissions and SO_PEERCRED for the socket directory.
- **Same-UID limitation:** the peer-UID check cannot distinguish two processes running under the same UID. When the adapter and service share a UID, any process of that UID can request bindings (still limited to the allowlist). Distinct UIDs remove this.

## 14. RFC 9421 HTTP Message Signatures boundary

- **Native status:** a Personal Agent **SHOULD** sign Session-header requests with an [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421) / Web Bot Auth operator signature. If it signs, the signature MUST cover `poppy-session` (and `authorization` when present). "Its absence does not make a Session JWT invalid". The Company "MUST verify the Session JWT independently" [S L1111-1122].
- **The Company has no MUST** to verify, require or emit HTTP Message Signatures in 1.0. The upstream validator has no RFC 9421 check at either pin.
- **Boundary:**
  - The receiver **ignores** `Signature`, `Signature-Input` and `Signature-Agent`.
  - It does not reject a request for lacking them.
  - It does not treat a valid one as Session verification or as sponsorship evidence.
  - The client adapter does not sign them.
- **Outside the selected flow:** the UCP extension (`extensions/ucp.mdx` L130-138) and the 1.1 draft (`versions/1.1/spec.mdx` L1145-1157) use RFC 9421 more broadly. Neither is in scope.
- **Category:** optional protocol capability, not implemented.

## 15. Native state bounds [`internal/native`]

Single-instance experimental implementation.

| State | Key | Retention | Capacity (default) | At capacity |
|---|---|---|---|---|
| Replay store | (`client_id`, `jti`) | `iat + 90 s` (§8) | 100,000 | 503, no eviction of unexpired entries |
| Client metadata + JWKS cache | `client_id` | ≤ 300 s from fetch; an unknown-`kid` refetch at most once per 30 s per client; a failed fetch is remembered (with no keys) for 30 s from the start of that fetch | 1,000 (failure records included) | evict least-recently-used (safe: refetch) |
| Delegation cache | SHA-256 of the delegation compact bytes | `min(delegation exp, JWKS cache expiry)`; invalidated when the client's JWKS is refetched | 10,000 | evict LRU (safe: re-verify) |
| Live Sessions | (`client_id`, `sid`, `sub`) | idle 24 h; absolute lifetime 24 h, after which the Session **ends** (moves to ended) | 10,000 | new Session creation refused with 503 `temporarily_unavailable`; existing Sessions continue |
| Ended Sessions (tombstones) | (`client_id`, `sid`, `sub`) | **30 days**, then forgotten (spec L1167 allows forgetting; this is the documented retention, not silent) | 10,000 | a Session that would end is kept **live but refused** with 503 until capacity frees. A tombstone is not evicted early. |

- **Session journal:** live and ended Sessions (and the declaration hash) are persisted write-ahead to a JSONL journal (`session_journal_file`, 0600, fsync per record) in the Git-ignored state directory. A restart restores both, so neither eviction nor restart resets a Session's declaration or resurrects an ended Session.
- **Startup limits:** the journal is bounded (`session_max_journal_bytes`, default 32 MiB; records ≤ 256 B; the capacities must fit in half the bound). Startup refuses a journal over the bound, a corrupt or unknown-field line, an inconsistent op sequence, or counts over capacity (no Session is dropped; this includes Sessions that reach their lifetime at load). After load it is compacted atomically (temp, fsync, rename, directory fsync).
- **Durability:** a rename is made durable by fsyncing the directory; a directory open or sync error is a persistence failure for both the journal and the clock state (startup: refuse; runtime: store broken / clock unhealthy → 503). Assumptions, not verified by these tests: the filesystem honours `fsync` on files and directories, and a crash loses at most the in-flight record. On Docker Desktop the state directory is a host bind mount through the Docker VM; directory fsync returns success there, but whether it reaches the host disk before a host crash is a Docker Desktop property, not established here. Torn or truncated journal lines, NUL padding and malformed clock state all refuse startup (tests `TestTruncatedJournalRefusesStart`, `TestCorruptClockStateRefusesStart`).
- **Fail closed:** any persistence failure marks the store broken; every later Session operation returns 503 `temporarily_unavailable` (`session_store_unavailable`, `Retry-After: 5`).
- **Idle and lifetime both END a Session:** a live Session idle past `session_idle_seconds`, or past its lifetime, becomes a tombstone. **Limitation:** after a receiver restart, a restored live Session's idle time is measured from the restored clock high-water mark (about the restart time), because the journal does not record last activity; a Session that was close to its idle limit before the restart therefore gets a new idle window. The absolute lifetime is measured from the recorded creation time and is not extended. A tombstone is not silently forgotten, so a later request with the same (`client_id`, `sid`, `sub`) gets 400 `session_ended`, not a fresh Session with reset restrictions. No recreation is permitted while the tombstone is retained (30 days); after it is forgotten, a new Session under the same `sid` is the documented, spec-permitted outcome (L1167). A tombstone past retention is forgotten at the next start, or at runtime when a capacity bound forces a sweep. If a (`client_id`, `sid`, `sub`) forgotten at runtime is used again before the journal has been compacted, the journal is first compacted (atomically, as at startup), so a later start replays a consistent journal; a failure of that compaction is a persistence failure (503, store broken). Tests `TestIdleSessionEnds`, `TestIdleResetAfterRestart` and `TestJournal*`.
- `agent_id` must stay the same within a Session [EXP enforcement of the PA MUST, L951-952]; a change gives 400 `invalid_session`.

## 16. Declaration state

- **Native parsing on every route:**
  - `Poppy-Extensions` is an RFC 9651 List. Only **String** items with a **String** `v` parameter declare an extension (spec L405-409).
  - Token items, other types and non-String `v` are not declarations and are ignored.
  - A parse failure means nothing is declared. Unknown names and versions are ignored.
- **Recording:** the declaration set is recorded only from a request that has **passed full native verification, including replay consumption**. The header itself is not signed, so a natively failed request does not touch state.
- **Commit point:** the declaration is committed to the Session **only when the request is accepted** (2xx). A rejected request (400, 403 or 503) does not set or change it, so it cannot poison the Session.
- **Commit-time validity:** "live at commit" means the following. Immediately before `Finalize`, the receiver observes the clock again, giving a high-water mark H′ that is not lower than the one used at receipt; a clock-state persistence failure → 503 `temporarily_unavailable` (`clock_state_unavailable`, `Retry-After: 5`), after the `jti` was consumed (§8). Against H′ it then judges the delegation `exp` (→ 400 `invalid_session`, trace `commit:delegation_exp`), on restricted routes the binding `exp` (→ 403 `sponsor_required`, `extension:expired_at_commit`), and, inside `Finalize`, the Session's absolute lifetime and idle limit. **Not re-judged at commit:** the Session JWT `iat` window and replay consumption (judged at receipt), the delegation's future-`iat` bound (judged at receipt; time only moves forward), and DNSid status age and lifecycle evidence (judged when Phase N runs). Work after the commit, such as writing the response, is not covered. A refusal at commit does not commit the declaration, and the Session JWT's `jti` stays consumed.
- **Atomic transition:** `SessionStore.Finalize` is the single commit point, run after every other check. Inside the store lock it re-checks that the Session exists and is live (missing → 400 `session_ended`, trace `session_missing_at_commit`; ended or lifetime reached → `session_ended`), then does the compare-and-set, persisting before the in-memory set. The early `CheckDeclaration` is advisory only. Test `TestFinalizeConcurrentConflicts`: of N concurrent conflicting declarations exactly one commits.
  - state unset → set;
  - state equal → no-op;
  - state different → *inconsistent*.
- **On inconsistency:**
  - **Ordinary route** (native): the spec makes consistency a Personal Agent duty and defines no Company response, so the request is handled natively. State is unchanged, and the trace records `declaration_inconsistent`.
  - **Restricted route** (extension enabled): 400 `invalid_extension_request`, state unchanged.
  - With the extension disabled, restricted routes fail closed earlier with 403 `extension_required`.

## 17. DNSid Local topology

- The reduced-assurance guard (`dnsidstage.IsolatedRegistry`) requires the registry URL to be exactly `http://127.0.0.1:17855`, and DNS goes to `127.0.0.1:17853`. The guard is not weakened.
- When the receiver runs on an isolated container network, `127.0.0.1` is the container itself. The historical DNSid Local runs therefore used a **loopback test relay** in the receiver's network namespace that forwarded only to that run's own isolated registry and DNS containers. The receiver still saw exactly `127.0.0.1:17855`.
- The relay, the Local harness and its preflight checks are **not included** in this repository. Only the receiver behaviour (the unchanged guard and the bounded SDK initialisation wait, §19) is.
- **Deployment requirements recommended for any reproduction:** no published host ports on the receiver, relays or Local containers; internal (no-egress) networks; non-root containers with exact mounts and no Docker socket; and D masked from every Local container (§13).

## 18. DNSid evidence classification [`internal/dnsidev`]

The extension's Phase N uses `dnsidev.Collect` (the `dnsidstage.Verify` checks, with typed results) and the pure `dnsidev.Decide`. `dnsidstage` supplies `Policy` and the guard.

**Per-check findings.** Each finding has a class decided from types, SDK codes, `Transient()` and SDK enumerations, not from message text. A check can yield more than one finding (for example `current_keys` for both keys, `key_layout`, or a non-revocation error plus the contract anomaly below). A dependent check that is not evaluated (continuity after a failed bilateral binding) is not a finding.

| Input (pinned dnsid-go v0.48.0) | Class |
|---|---|
| `*dnsid.VerificationError`, `Transient()==true` (any code, except the contradictory-evidence case below, which takes precedence) | unavailable |
| `*dnsid.VerificationError`, non-transient, code ∈ {`dnssec_failed`, `record_not_found`, `record_invalid`, `signature_invalid`, `tls_error`, `key_age_exceeded`, `status_unavailable`, `status_not_active`, `jwks_unavailable`, `counterparty_not_accepted`, `CHAIN_CONTINUITY`, `DUPLICATE_ISSUANCE`, `INVALID_EVIDENCE`, `INCOMPLETE_STREAM`, `KEY_CONTINUITY`, `INVALID_MIGRATION`, `TERMINAL_STATE`, `LOG_ROLLBACK`, `LOG_FORK`, `LOG_INCONSISTENT`} | definitive |
| non-transient `log_error` wrapping a `*dnsidlog.VerificationError` lifecycle-reducer code (`GENESIS_REQUIRED`, `DUPLICATE_ISSUANCE`, `INVALID_ISSUANCE`, `TERMINAL_STATE`, `DOMAIN_MISMATCH`, `KEY_CONTINUITY`, `INVALID_REVOCATION_REASON`, `INVALID_MIGRATION`, `SNAPSHOT_EMPTY`, `SNAPSHOT_NON_PREFIX`), or a `ParseError`/`ValidationError` | definitive |
| non-transient `log_error` with any other cause (the SDK defaults `Transient` to false for unclassified causes) | **unknown** |
| **Contradictory evidence:** an intrinsic verdict code (every definitive code except the outage-capable `jwks_unavailable` and `status_unavailable`) flagged `Transient()==true`, or `log_error` flagged transient that wraps a lifecycle verdict | **unknown** (`contradictory:<code>`): no retry promise, not definitive by inference |
| any other non-transient code (`dns_resolution`, `CHECKPOINT_STORE_ERROR`, application-profile codes, future codes) | unknown |
| `context.DeadlineExceeded` / `context.Canceled` (stdlib sentinels) | unavailable |
| other error with `Transient()==true` | unavailable |
| other error with `Transient()==false` or no `Transient` method | unknown |
| untyped error (`errors.New`, `*url.Error`, …) | **unknown**, whatever its text says |
| DNSSEC FAILED; UNSIGNED on a route that does not permit it | definitive |
| DNSSEC UNKNOWN on a production route | unavailable (`dnssec_unknown`) |
| DNSSEC UNKNOWN on a guarded Local reduced-assurance route | no finding (reduced assurance recorded) |
| unrecognised DNSSEC state | unknown |
| no real log reader; `ek` = `ku`; `ku` not exactly one key | definitive |
| logged state (no error) ≠ ACTIVE, known state | definitive |
| logged state (no error) unrecognised | unknown |
| logged state reported **with** an error (the SDK zeroes evidence on error, so this is a contract anomaly) | unknown, plus the error's own finding |
| status document ≠ ACTIVE, known state | definitive |
| status document missing or state unrecognised; status check time missing | unknown |
| status older than `max_status_age_seconds` (the SDK refreshes after 30 s and errors if it cannot) | unavailable (`status_stale`) |

**Decision (fixed precedence):**

| Findings present | Outcome | Response | Deciding check |
|---|---|---|---|
| any definitive | rejected | 403 `sponsor_required` | `extension:dnsid_rejected` |
| else any unknown | unclassified | 403 `sponsor_required` (withheld; no `Retry-After`, because retry is not known to help) | `extension:dnsid_unclassified` |
| else a typed transient error | unavailable | 503 `temporarily_unavailable`, `Retry-After: 5` | `extension:dnsid_evidence_unavailable` |
| else stale status | unavailable | 503 | `extension:dnsid_status_stale` |
| else production DNSSEC UNKNOWN | unavailable | 503 | `extension:dnsid_indeterminate` |
| none, with a verified `ku` and `gi` | verified | continue to Phase V | — |
| none, but no verified `ku` or `gi` | unclassified | 403 | `extension:dnsid_unclassified` |

- The sponsor policy (step 11) is evaluated only on `verified`. An unverified `gi` is not used to classify a request (X39).
- Phase L checks, including the sponsor-zone check on the `dnsid` hint, run before any DNSid call and are identical with DNSid down (X42).
- An untyped error (for example `*url.Error`) counts as unknown (403), not as unavailable evidence (503).
- The trace records every finding (check, class, code, inner log code, SDK transient flag, bounded detail, and `synthetic` for test-constructed findings) and `gi_verified`.

## 19. Startup readiness [`internal/startup`, `cmd/p3receiver`]

- Order at startup (extension enabled): strict config → reduced-assurance guard (permanent; exit 2 immediately) → `config.LoadEnvironment` (permanent; exit 2) → bounded `config.Construct` wait → assemble → listen. **No listener exists before readiness**, so no HTTPS request (ordinary or restricted) can succeed early.
- `startup.Wait`: overall deadline `-dnsid-init-deadline` (default 60 s, at most 120 s); each attempt bounded by 10 s and by the deadline, even if the attempt ignores its context; 1 s backoff; context cancellation honoured. It re-checks the overall deadline and cancellation immediately before returning success; a success that completes at or after the deadline, or after cancellation, is discarded.
- Classification: `ArgumentError`, `ValidationError`, `ParseError`, non-transient `VerificationError` → permanent (no retry, exit 2). `Transient()==true`, attempt deadline, and unclassified errors → retried until the deadline (fail closed at the deadline, exit 3). The worst-case time to exit is deadline + one attempt timeout + backoff (≤ 71 s by default).
- Diagnostics: safe typed fields only (error type, SDK code, transient flag and similar `safediag` fields) and the class; not error message text (§20).

## 20. Lifecycle administration, rotation, revocation

The administration tool and key custody arrangement described here were used in historical controlled engineering runs; they are not included in this repository.

- **Administration:** a lifecycle administration tool using only the SDK.
  - It runs in a short-lived container on the internal Local network: no ports, no host networking, no Docker socket.
  - It uses Local's `compose.env`, with the API key passed by `--env-file` and not printed, and HTTPS to `registry.test` through the internal proxy.
  - **Rotation** is the SDK's managed rotation, with a durable journal and a signing pause. **Revocation** is the registry's revoke API, guarded by `-confirm <fqdn>`.
  - Output contains typed fields only.
- **Key custody:** the binding service's key store (`LocalKeyProvider`) lives in a dedicated directory outside Local state. A rotated operational key is generated there by the SDK. Only the binding service mounts the store (read-only). An administration container mounts the custody directory only while it runs. A superseded key that remains in Local's agent directory stays masked (§13).
- **Rotation visibility:** the receiver's SDK reuses a verified domain until its cache `Expiry` (DNS TTL; 5 minutes in DNSid Local).
  - Between rotation and cache expiry, continuity from the cached key fails against the log. The finding is `operational_continuity:unknown:log_error`, giving 403 `dnsid_unclassified` for **both** old and new bindings: fail-closed, no availability.
  - After refresh: an old-key binding gets 403 `binding:signature_invalid`, and a new-key binding gets 200.
  - **No claim of immediate operational-key invalidation** is made; relying-party visibility is governed by the SDK verified-domain cache.
- **Revocation detection:** the lifecycle-log check run in Phase N (`VerifyLogEvidence`) detects `TERMINAL_STATE` once the log has published the revocation. The status document follows at the next status refresh. No detection latency is guaranteed.
- **Terminal verdict memory:** once a definitive terminal finding is observed for an FQDN (status or logged state REVOKED or RETIRED, `TERMINAL_STATE`, or `status_not_active` with agent state REVOKED or RETIRED), the extension stage remembers it. Later unavailable, unknown, contradictory or even "verified" evaluations for that FQDN return 403 `dnsid_rejected`, with `prior_terminal_verdict` in the trace.
  - Bounded at 10,000 FQDNs; the oldest is dropped when full.
  - **Process-local:** a receiver restart forgets it, and live evidence then decides again.
  - Indexed by FQDN, not by agent ID.
  - No global linearisable revocation boundary: requests already in flight when the verdict is first recorded may complete with an earlier evaluation.
  - No production persistence and no multi-instance behaviour.
  - Non-terminal definitive verdicts are not remembered.
- **Freshness:** allowing a restricted request always needs a live lifecycle-log check, so fresh cached status alone does not authorise. An outage reported as typed transient evidence → 503 with `Retry-After` (an untyped or contradictory error → 403, §18); stale status cannot authorise.
- **Diagnostics:** startup and DNSid findings carry `safediag` fields (type, SDK code, transient flag, inner log code, fetch kind, HTTP status, category), not error message text.

## 21. Sandbox experimental assurance profile

**Purpose:** a disposable hosted DNSid Sandbox identity (identifier not published) is publicly verifiable (ek, ku, lifecycle log, status). DNSSEC is UNKNOWN: the pinned SDK resolver does not validate, and the zone tested was unsigned. The profile lets a Company accept **exactly that pinned identity** on **explicitly configured routes** while every other check passes. **It is not production assurance.**

**Configuration** (Company file; disabled by default):

| Key | Rule |
|---|---|
| `dnsid_environment` | `"local"` (default) or `"sandbox"`. Local reduced assurance is valid only in `local`; the Sandbox profile only in `sandbox`. Both are checked at startup and on every request. |
| `sandbox_experimental_routes` | restricted routes only; not also a Local reduced-assurance route |
| `sandbox_pin` | exactly `identity`, `governance_domain`, `entity_key_thumbprint`, `operational_key_thumbprint`. The governance domain must be an accepted sponsor, the identity must be inside a sponsor zone, the thumbprints must be well-formed, and ek ≠ ku. |

In the sandbox environment the receiver:
- uses the SDK-embedded DNSid-managed log trust and system TLS roots;
- refuses to start if any Local setting is present (`DNSID_REGISTRY_URL`, `DNSID_LOG_POLICY_URL`, `DNSID_CA_BUNDLE`, `DNSID_PRIVATE_HOSTS`, …).

**Evaluation** (`dnsidev.ApplySandboxProfile`, then the unchanged `Decide`):
1. **Pins** are compared with the **verified** record and keys: hint = identity, verified `gi` = pin, verified ek thumbprint = pin, exactly one verified `ku` whose thumbprint = pin. Request claims are not used.
   - Any mismatch → 403 `extension:sandbox_pin_mismatch`. An evidence-based 403 keeps its own deciding check.
   - With no verified record (VerifyDomain failed), pins are not evaluated and the ordinary decision applies.
2. **Removal of the UNKNOWN finding:** only when all pins match, the actual DNSSEC state is exactly `UNKNOWN`, and the **only** finding is the production-policy `dnssec_unknown` does the profile remove that finding (`SandboxApplied`). Then `Decide` applies; it needs a verified `ku` and `gi`.
3. **Not removed or reinterpreted:** FAILED (definitive), UNSIGNED (definitive unless the route permits it), unrecognised states (unknown), stale status, transient or untyped errors, definitive or terminal lifecycle evidence, and the terminal-verdict memory.
4. **Unchanged checks:** Phase L and Phase V (binding signature by the verified `ku`, sponsor policy), native verification and replay.

**Labels** (trace `assurance_profile` / `assurance_label`):
- `SANDBOX EXPERIMENTAL — DNSSEC UNKNOWN` when applied;
- `SANDBOX EXPERIMENTAL — not applied (<state>)` otherwise on the sandbox route;
- `PRODUCTION POLICY — DNSSEC <state>` / `PRODUCTION — DNSSEC VALID`;
- `LOCAL REDUCED ASSURANCE — DNSSEC <state>`.

**Scope limits:**
- The operational-key pin is specific to a disposable, **non-rotating** demonstration identity. A rotation would require a Company configuration change.
- The Sandbox governance domain is shared, so `gi` alone is not sufficient; the identity and key pins are mandatory.

**Runtime and network (limitation of the historical Sandbox runs; that harness is not included):**
- The receiver had **general outbound network access, not restricted by destination** (an accepted residual risk of the experiment).
- DNSid fetches use the SDK safe fetcher: resolve once, validate the addresses, refuse non-public addresses (no private hosts are configured in sandbox), dial the validated IP; TLS verification on; redirects none or HTTPS-only with checks.
- Native metadata-fetch protections are unchanged.
- The binding service ran with `--network none` and mounted only its key file (read-only).
- No published ports, no host networking, no privileged containers, no Docker socket.
