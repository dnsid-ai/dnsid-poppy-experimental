# Experimental architecture

> **Experimental reference integration documentation.** This is not an official Poppy extension, a standardized integration, an endorsed implementation or a production-ready system. It describes this implementation's behaviour under the tested conditions; it is not a security guarantee. Row identifiers such as N-n and X-n refer to `acceptance-matrix.md`. Live DNSid Local and hosted Sandbox observations are historical and cannot be reproduced from this repository; see [`docs/evidence/`](evidence/README.md).

**Companion documents:**
- `wire-contract.md`: bytes on the wire;
- `security-contract.md` (SEC): verification order, custody, errors, traces;
- `acceptance-matrix.md`: test rows;
- `known-limitations.md`.

**Baselines:**
- Specification baseline: Poppy 1.0 at `589743afa56ee02bea71d1509c29b0b4ca5b3e50`.
- Validator revisions: primary `d607f4e0a62a9ad601642a22680e8e450a5692d8`, control `589743afa56ee02bea71d1509c29b0b4ca5b3e50` (see `UPSTREAM.md`).

## 1. Scope

**Implemented:**
1. **Company receiver** (Go). Native Poppy 1.0 Company-side verification of the Session header on every Session route. On **restricted routes** it also enforces the experimental `profiles.example/dnsid-binding` v1 extension.
2. **Binding-signing service** (Go). The only component that can use the DNSid operational key (D). It issues one kind of short-lived binding JWS.
3. **Client adapter** (TypeScript). It drives the upstream Poppy Company kit's signing utilities to produce native Session JWTs and, on request, the extension headers.
4. **Test tooling:**
   - `cmd/p3pki`: a separate test PKI;
   - `cmd/p3static`: a Personal Agent metadata host;
   - `cmd/p3client`: a live acceptance-row client;
   - in-process acceptance tests;
   - the native interoperability harness `test/interop/run-r2.sh`.

**Not implemented or out of scope:**
- an OAuth issuer or token endpoint;
- PS384 delegation signers on restricted routes;
- an ES256 DNSid operational key;
- production DNSSEC validation;
- multi-instance replay state;
- [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421) message signatures;
- any change to upstream Poppy.

## 2. Components

```
 ┌────────────────────┐  HTTPS (test PKI)                ┌───────────────────────────┐
 │ Client adapter (TS)│ ───────────────────────────────▶ │ Receiver (Go)             │
 │  imports upstream  │  Poppy-Version, Poppy-Session,   │  /.well-known/poppy.json  │
 │  jose.ts (/up, ro) │  Poppy-Extensions, DNSid-Binding │  ordinary + restricted    │
 │  keys A (B), S     │                                  │  native → extension stage │
 └───┬────────────────┘                                  └────┬──────────────┬───────┘
     │ local Unix socket                       HTTPS fetch    │              │ dnsid-go v0.48.0
     ▼ (peer-credential checked)               (no redirects) ▼              ▼ (DNSid evidence)
 ┌──────────────────────┐                    ┌────────────────────┐   ┌──────────────────────┐
 │ Binding service (Go) │                    │ PA metadata host   │   │ DNSid (Local or      │
 │  IssueBinding only   │                    │ agent.json, jwks   │   │ hosted Sandbox; not  │
 │  key D via SDK       │                    │ (public keys only) │   │ part of this repo)   │
 └──────────────────────┘                    └────────────────────┘   └──────────────────────┘
```

### 2.1 Client adapter (`client/`)

- **Runtime:** Node 22 pinned by digest. No npm dependencies.
- **Upstream code:** the adapter imports signing and thumbprint helpers from the upstream `kit/company/validate/jose.ts`. The upstream tree is fetched and verified by `scripts/fetch-upstream.sh` and mounted **read-only** at `/up`. Upstream code is never copied or modified.
- **Extension headers:** a Session from `newSession` uses the extension unless it is created with `{ extension: false }`.
  - In an extension Session **every** request, ordinary or restricted, carries `Poppy-Extensions: "profiles.example/dnsid-binding";v="1"` (an [RFC 9651](https://www.rfc-editor.org/rfc/rfc9651) String item), because the spec requires the same values on every request in a Session (L410-411).
  - Restricted requests additionally carry one `DNSid-Binding` header with the compact binding JWS, and one extra Session JWT claim: the base64url SHA-256 digest of that exact compact JWS. Ordinary requests carry neither.
  - A native-only Session never sends the declaration, and the adapter refuses to build restricted headers for it (start a new Session instead).
- **Binding-service replies:** a reply that is not valid JSON, or not exactly one string `binding` or `error` member, rejects the `issueBinding` Promise. It does not terminate the client process (covered by the adapter tests).
- **Collision guard** (SEC §5):
  - The adapter never accepts caller-supplied extra claims.
  - Before signing, it asserts that the digest claim name isn't a native claim name.
  - After signing, it decodes its own JWT and checks that every native claim is intact and that exactly one non-native claim exists.
- **Key isolation:** the adapter has no access to the DNSid key D. It obtains bindings only from the binding service.
- **`adversary.ts`:** test-only. It assembles malformed and hostile inputs directly, for negative tests.

### 2.2 Binding-signing service (`cmd/p3bindsvc`, `internal/bindsvc`)

- **Interface:**
  - A Unix domain socket only. `socket_gid` −1, also the value when it is omitted, gives a private socket (0600); a value ≥ 0 is an explicit opt-in that assigns the socket to that group and makes it 0660; a value below −1 is refused (see SEC §13). The service refuses to start if the socket directory is not owned by its effective UID, is accessible to others, or grants group access other than read and execute to the configured group; these are checks, not modes the service sets.
  - There is no TCP listener.
  - The peer UID is checked on every connection (`SO_PEERCRED`; the service is Linux-only); only UIDs in the configured `allowed_peer_uids` list (valid UIDs 0 to 4294967294) are accepted. A connection whose credentials cannot be read is closed without reading the request or signing anything.
  - Requests are strictly decoded, length-prefixed and at most 4 KiB, and are rate-limited (SEC §13).
- **Single operation:** `IssueBinding(aud, client_id, signer_thumbprint)` returns a compact JWS. There is no raw signing and no arbitrary payload.
- **Independent validation:**
  - `aud` must be one of the configured audiences.
  - (`client_id`, `signer_thumbprint`) must be an allowlisted pair, where the thumbprint is the one the **service computes** from its own configured public key for that client.
  - The audience check and the pair check are independent; there is no combined triple allowlist.
  - A refused request leaves the key's signing count unchanged.
- **Issuance:**
  - `iat = now`, `exp = now + lifetime_seconds` (configured, 1 to 300 s);
  - `alg = EdDSA`;
  - `kid` = thumbprint of D;
  - `typ = dnsid-poppy-binding+jwt` (see `wire-contract.md` §5).
- **Key D** is used only through the DNSid SDK's key provider and is never exported.

### 2.3 Receiver (`cmd/p3receiver`, `internal/receiver`, `internal/native`, `internal/ext`)

- **Transport:** HTTPS via `net/http`, TLS 1.2 or later.
- **Configuration:** a strict configuration file, chosen over environment variables so it is reviewable. It covers:
  - which built-in restricted routes, if any, use a guarded assurance profile (the route table itself is fixed in code);
  - `extension_enabled`;
  - accepted sponsors (`gi`);
  - sponsor zones;
  - status-age bound;
  - optional guarded routes for either the Local reduced-assurance policy or the Sandbox experimental assurance profile, which are separate mechanisms with their own guards (SEC §6, §21);
  - trust anchors.

**Routes:**

| Route | Policy |
|---|---|
| `/.well-known/poppy.json` | Public discovery. The issuerless Company. `extensions` advertises `profiles.example/dnsid-binding` only when the extension is enabled. |
| `/.well-known/oauth-protected-resource` | 404: no issuer |
| `/openapi.json` | Public |
| `/api/ordinary` | **Ordinary.** Native Poppy only. Extension headers are ignored. |
| `/api/restricted` | **Restricted, production policy by default.** Native plus extension. DNSSEC UNKNOWN fails closed (503). It can be assigned the Local reduced-assurance or Sandbox profile only by explicit configuration (below). |
| `/api/restricted-local`, `/api/restricted-sandbox` | **Restricted.** Defined by default with the same production policy as `/api/restricted`, unless configured as one of the guarded routes below. The tests use them as the Local reduced-assurance and Sandbox routes. |
| Configured Local reduced-assurance routes (`local_reduced_assurance_routes`) | **Restricted, Local reduced-assurance policy only.** None by default. Restricted routes only; `dnsid_environment` must be `local`; refused unless the registry is the isolated loopback registry and the domain is in `.test` (SEC §6). Explicit, never selectable by the request. |
| Configured Sandbox experimental routes (`sandbox_experimental_routes`) | **Restricted, Sandbox experimental assurance profile only** (`SANDBOX EXPERIMENTAL — DNSSEC UNKNOWN`). Restricted routes only, never also a Local reduced-assurance route; `dnsid_environment` must be `sandbox`; bound to `sandbox_pin` (SEC §21). Explicit, never selectable by the request. |
| `/api/unauth` | No Session (sanity check) |

**Pipeline:**
1. **Native verification** (SEC §3): framing, `Poppy-Version`, client metadata and JWKS fetch, delegation verification against JWKS candidates, Session JWT verification with `cnf.jwk`, claims, replay consumption.
   - The verified delegation signer's key is recorded as `VerifiedNative.DelegationSigner`: its algorithm and [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638) thumbprint.
   - A native failure always returns the native error. The extension stage is never entered, and no DNSid call is made.
2. **Ordinary route:** done.
3. **Phase L: local checks, reject-only, no network.**
   - declaration;
   - binding header framing;
   - digest claim equals the SHA-256 of the presented compact JWS;
   - binding structure and claims: `aud`, time, `poppy_client_id`;
   - **`poppy_delegation_signer_thumbprint` equals the thumbprint of the independently verified delegation signer**;
   - signer algorithm: ES256 only on restricted routes.
4. **Phase N: DNSid evidence** for the hinted identity. Evidence is classified from typed SDK results as definitive (403), unknown (403) or unavailable (503). Status age is bounded by `max_status_age_seconds` (default 60 s; the SDK re-fetches status older than 30 s).
5. **Phase V:** the binding signature verifies with the current operational key from the DNSid evidence that Phase N obtained for exactly the `dnsid` hint, so the verified identity is the hinted one; the verified `gi` is an accepted sponsor.
6. **Allow.** The declaration is committed to the Session only on success.

**Stage isolation:**
- The extension stage receives only `VerifiedNative`, the parsed declaration, the raw binding bytes and the route policy.
- It never sees the raw `Poppy-Session` value.
- The binding is untrusted input. It never chooses the key used for native verification; it is only compared with the result of native verification.
- `Signature*` headers (RFC 9421) and `?access_token=` are ignored (SEC §12, §14).

### 2.4 Personal Agent metadata host (`cmd/p3static`)

- **Serving:**
  - an exact-route HTTPS file server for `agent.json` (`client_id`) and `jwks.json`;
  - no directory listing and no implicit redirects;
  - deliberate redirects only where a negative test needs one.
- **Files:** served verbatim from the test fixtures, including deliberately invalid ones for negative tests (for example a JWKS containing a private `d` member, row N37). Public-only keys are enforced by the receiver, not by the static server.

### 2.5 DNSid environment (external)

- The extension needs a DNSid environment: DNSid Local, or the hosted Sandbox under the experimental profile. Neither, and no tooling to start one, is included in this repository.
- The verifier needs only verification configuration. It never reads an API key, and it must run without an agent identity (SEC §9). The receiver enforces the latter only in the Sandbox environment, where it refuses to start if `DNSID_API_KEY` or `DNSID_DOMAIN` is set.

## 3. Trust boundaries and key custody

**Trust boundaries:**
- client ↔ receiver: HTTPS, test PKI;
- receiver ↔ metadata host: HTTPS, test PKI, no redirects, validated addresses only (SEC §2.1);
- receiver ↔ DNSid: the SDK's own trust configuration;
- client ↔ binding service: local socket, file permissions, peer credentials.

**Key custody:**
- In the documented deployment, the binding service is the **only** component that holds signing capability for D. Its API can't sign arbitrary bytes. The receiver never talks to it.
- Delegation key A and Session keys S belong to the client. The custody table is in SEC §9.

## 4. Request sequence (restricted route, success)

```
Client adapter                 Binding svc         Receiver                       Metadata host   DNSid
 │ S ← new ES256 (memory)            │                  │                               │             │
 │ dlg ← sign_A(iss, cnf.jwk=S, …)   │                  │                               │             │
 │ IssueBinding(aud,client_id,tp(A))▶│                  │                               │             │
 │◀──────────── binding (EdDSA by D) │                  │                               │             │
 │ d ← b64u(SHA256(binding))         │                  │                               │             │
 │ sj ← sign_S(native claims + {digest:d}, poppy_dlg=dlg)                               │             │
 │── GET restricted  Poppy-Version, Poppy-Session=sj, Poppy-Extensions, DNSid-Binding ─▶│             │
 │                                   │                  │ native: fetch agent.json/jwks ▶│            │
 │                                   │                  │ verify dlg → actual signer key K, tp(K)    │
 │                                   │                  │ verify sj with cnf.jwk; claims; replay      │
 │                                   │                  │ Phase L: digest == SHA256(binding); binding claims;
 │                                   │                  │          binding signer tp == tp(K)          │
 │                                   │                  │ Phase N: DNSid evidence ─────────────────────────▶│
 │                                   │                  │ Phase V: binding sig by verified ku; dnsid; gi │
 │◀────────────────────────────────────────── 200 ──────│ trace (secret-free, local only)             │
```

## 5. Route policy

- **Ordinary routes** use native verification only. Responses are identical in status and body to an extension-disabled receiver.
- **Restricted routes** use native verification plus the extension. **A missing declaration never bypasses the extension:** it gives 403 `extension_required`.
- **With the extension disabled**, restricted routes return 403 `extension_required`, and `poppy.json` doesn't advertise the extension. This fails closed.

## 6. Isolation in the provided harness

- **Network:** `test/interop/run-r2.sh` uses one internal Docker network with no egress and no published ports.
  - The subnet is `10.79.64.0/24` by default, configurable with `R2_SUBNET_PREFIX`.
  - Hostnames are container aliases (`shop.p3.test`, `agent.p3.test`, `badcert.p3.test`), so the host's `/etc/hosts` is never changed.
- **Run-owned resources:** containers and the network carry the run's label and a unique tag. Cleanup removes only resources whose label matches the current run. It never prunes and never removes existing state.
- **Local directories:** state goes to `state/` and sanitised outputs to `out/`. Both are ignored and 0700 where they hold keys.

## 7. Implementation layout

The Go module is `github.com/dnsid-ai/dnsid-poppy-experimental` (`go 1.27`). Native packages use only the standard library. The extension, DNSid evidence, binding and binding-service packages depend on `github.com/dnsid-ai/dnsid-go` v0.48.0 and `github.com/lestrrat-go/jwx/v3` v3.2.0. Builds and tests run via `scripts/rungo.sh` in a digest-pinned Go image. Provenance is in `docs/PROVENANCE.md`.

| Package / command | Responsibility |
|---|---|
| `internal/b64u` | Canonical unpadded base64url |
| `internal/sjson` | Strict JSON: duplicate members at any depth, UTF-8, trailing data, depth limit |
| `internal/sfv` | RFC 9651 List parser (`Poppy-Extensions`) |
| `internal/jose` | Compact JWS; public JWK (EC P-256, RSA 2048–4096); RFC 7638 thumbprints; ES256 and PS384 verification |
| `internal/fetch` | Client metadata and JWKS fetcher: validated addresses only, original SNI, no redirects, no proxy, deadlines, size bound |
| `internal/native` | Native Session verification (spec 5.3), JWKS candidates and signer evidence, caches, replay store and restart quarantine, Session and tombstone store, declaration consistency |
| `internal/receiver` | Routes, discovery, route policy, error mapping, strict configuration |
| `internal/ext` | Experimental extension stage (Phases L, N and V), assurance profiles, terminal-verdict memory |
| `internal/dnsidev` | Typed classification of DNSid evidence |
| `internal/p2b/{binding,dnsidstage,josex}` | Binding format and verification, DNSid verification stage, EdDSA JOSE helpers |
| `internal/bindsvc` | Binding-signing service core |
| `internal/startup` | Bounded startup readiness for DNSid SDK construction (fails closed) |
| `internal/trace`, `internal/safediag` | Secret-free traces and diagnostics |
| `internal/testpa`, `internal/acceptance` | Test-only fixtures; acceptance rows (in-process and live) |
| `cmd/p3receiver`, `cmd/p3bindsvc` | Receiver and binding-service binaries |
| `cmd/p3pki`, `cmd/p3static`, `cmd/p3client` | Test PKI (CA key never stored), metadata host, live acceptance-row client |

The `p3` prefixes on command names are historical.

## 8. Lifecycle (previously observed, DNSid Local)

The rotation, freshness, outage and revocation behaviour was observed on an isolated DNSid Local stack, using harnesses and an administration tool that are **not** included in this repository. The binding service's key was rotated with the SDK's managed rotation, run by that administration tool; the identity was later revoked. Results and their limits are in `docs/evidence/local-lifecycle.md`. The disposable DNSid Local identity used there is permanently revoked.
