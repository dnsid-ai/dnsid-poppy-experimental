# Wire contract (experimental)

> **Experimental reference integration documentation.** This is not an official Poppy extension, a standardized integration, an endorsed implementation or a production-ready system. It describes this implementation's behaviour under the tested conditions; it is not a security guarantee. Row identifiers such as N-n and X-n refer to `acceptance-matrix.md`. Live DNSid Local and hosted Sandbox observations are historical and cannot be reproduced from this repository; see [`docs/evidence/`](evidence/README.md).


**Status:** implemented as described. The identifiers and claim names are provisional and experimental. They are not registered, standardized or approved.

**Labels:**
- **[NATIVE]**: Poppy 1.0 behaviour, cited from [`content/versions/1.0/spec.mdx` at pin `589743a`](https://github.com/personal-agent-protocol/personal-agent-protocol/blob/589743afa56ee02bea71d1509c29b0b4ca5b3e50/content/versions/1.0/spec.mdx) (`spec Lnnn`; append `#Lnnn` to that link to reach a cited line).
- **[EXP]**: our experimental convention. It is not part of Poppy, and the issue #126 question is still open.
- **[OPEN]**: an unresolved specification question.

**Experimental namespace.** The extension name `profiles.example/dnsid-binding` and the claim name `https://profiles.example/claims/dnsid-binding-sha256` deliberately use `profiles.example`, a name under `example`, a DNS top-level domain reserved for documentation and testing ([RFC 2606](https://www.rfc-editor.org/rfc/rfc2606), [RFC 6761](https://www.rfc-editor.org/rfc/rfc6761)). That DNS reservation has nothing to do with Poppy: these are not officially registered or reserved Poppy extension names, and no Poppy body has recognized them. They are opaque identifiers. The implementation only compares and emits them as strings, and never resolves, fetches or contacts `profiles.example`. They do not identify an operational service endpoint. **Deviation from Poppy 1.0:** an extension name not defined by the protocol MUST start with a domain its author controls ([NATIVE] L352-353). No one controls a reserved domain, so this extension name does not meet that requirement, and this repository claims no exemption from it. For the same reason, the claim name is not in a namespace we control ([RFC 7519](https://www.rfc-editor.org/rfc/rfc7519) §4.2). This is a deliberate limitation of this experimental implementation. The native interoperability results in this repository were obtained with the extension disabled. They concern native Poppy behaviour only and say nothing about extension-naming conformance. A formally adopted integration would require a governed namespace and a corresponding interoperability review.

## 1. Names

| Item | Value | Label |
|---|---|---|
| Extension name | `profiles.example/dnsid-binding` | [EXP]; reserved experimental namespace (see above); does not meet the [NATIVE] L352-353 naming requirement |
| Extension version | `"1"` (a string; major version only) | [EXP]; rule [NATIVE] L354-356 |
| Request header | `DNSid-Binding` (case-insensitive field name) | [EXP]; core is silent on extension headers; precedent `Poppy-Approval` |
| Binding JWS `typ` | `dnsid-poppy-binding+jwt` | [EXP] |
| Session JWT digest claim | `https://profiles.example/claims/dnsid-binding-sha256` | [EXP]; URI-form claim name. It is not registered and, because nobody controls `profiles.example` (see above), it does not meet the namespace-control expectation for public claim names in RFC 7519 §4.2 |
| Experimental error codes | `invalid_extension_request` (400), `sponsor_required` (403), `temporarily_unavailable` (503) | [EXP]; error extensibility [NATIVE] L2185-2188, stated for conversation errors (see §9) |

## 2. Advertisement: `/.well-known/poppy.json` [NATIVE] mechanism

```json
"extensions": {
  "profiles.example/dnsid-binding": [ { "version": "1" } ]
}
```

- The v1 entry defines **no other fields** [EXP]. Route requirements are receiver policy and are not advertised: advertising them would add an untested discovery surface.
- **[OPEN] O-1:** whether to advertise which routes are restricted. Not needed for this implementation.
- Every other `poppy.json` member is native and unchanged.

## 3. Declaration: the `Poppy-Extensions` request header [NATIVE] L405-411

- **Syntax:** an [RFC 9651](https://www.rfc-editor.org/rfc/rfc9651) **List** of **String** items, each with a String parameter `v` (spec L405-407).
  - **Canonical form is the quoted String:** `"profiles.example/dnsid-binding";v="1"`.
  - An **unquoted Token** item (`profiles.example/dnsid-binding;v="1"`) parses as RFC 9651 but is a Token, not a String, so it **does not declare** the extension. It is ignored like any other non-conforming member; it is not a parse failure.
  - A non-String `v` (for example `v=1`, an Integer) likewise does not declare.
  - The receiver parser (`internal/sfv`), all examples and any future serializer use the quoted String form only.
  - Example: `Poppy-Extensions: "profiles.example/dnsid-binding";v="1"`
  - Other extensions may appear in the same list.
- **Parse failure (RFC 9651 §4.2), or header absent:** the request declares **no** extensions [NATIVE] L408-409.
- **Multiple field lines:** combined per RFC 9651 / [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110) §5.3 (joined with a comma) before parsing [NATIVE via RFC 9651].
- **Version:** only `v="1"` declares this extension. Any other value is an unsupported version, which a Company ignores [NATIVE] L360-361, so the extension counts as not declared.

**Conflicting declaration [EXP]:** the list names `profiles.example/dnsid-binding` more than once, whether with the same or different `v`.
- **Restricted route:** 400 `invalid_extension_request`.
- **Ordinary route:** ignored. Native behaviour is preserved.
- **Native parsing is not weakened anywhere.** The same RFC 9651 parser and the native rules above (a parse failure means nothing is declared; unknown extensions and versions are ignored) apply on every route. The conflict rule only *adds* a rejection on restricted routes, evaluated after a successful native parse. It never makes the ordinary-route parser stricter or looser.

**Session consistency** [NATIVE duty on the Personal Agent, L410-411; receiver enforcement is EXP]:
- The receiver records the complete declared extension set (every declared extension and its version, or none) per (`client_id`, `sid`, `sub`) on the first successful request of the Session, as the spec requires the same values on every request in a Session (L410-411).
- On a **restricted route**, a later request whose declaration differs gets 400 `invalid_extension_request`.
- Ordinary routes do not enforce this.
- The reference adapter (`client/adapter.ts`) therefore sends the declaration on every request of an extension Session, including ordinary-route requests, which carry no binding.

**A `DNSid-Binding` header without the declaration does not establish use** [EXP]:
- On a restricted route this is `extension_required` (403).
- It is never treated as the "request itself uses the extension" exemption in L366.

## 4. `DNSid-Binding` request header [EXP]

- **Exactly one field line.** Zero lines means the binding is missing. Two or more lines, or a value containing `,`, means 400 `invalid_extension_request`.
- **Value:**
  - Surrounding OWS (SP/HTAB) is trimmed.
  - The remaining bytes must match `^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`.
  - Length is between 16 and 4096 octets.
  - No padding (`=`), whitespace or quotes.
- These **exact trimmed bytes** are the compact binding JWS value: the "presented binding bytes" for the digest. The field name, the `:` delimiter, the surrounding OWS and the HTTP/1.1, HTTP/2 or HTTP/3 framing are **not** part of the value (PD-3).

## 5. Binding JWS (compact JWS, signed by D) [EXP]

**Protected header:** exactly these members, in any order, with no others:

| Member | Value |
|---|---|
| `alg` | `"EdDSA"` (Ed25519 D). `"ES256"` (P-256 D) is not supported and is rejected. |
| `typ` | `"dnsid-poppy-binding+jwt"` (exact, case-sensitive) |
| `kid` | unpadded base64url [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638) SHA-256 thumbprint of D's public JWK. **A lookup hint only**: the signature must verify with the DNSid-verified current `ku`, and a mismatched `kid` does not decide (binding verification notes the mismatch internally; the note is not written to the diagnostic trace). |

- `crit`, `jku`, `jwk`, `x5u`, `x5c` and `b64` are forbidden.
- Unknown members cause rejection (strict v1).

**Payload:** exactly these members, with no others (strict v1):

| Claim | Type | Rule |
|---|---|---|
| `dnsid` | string | DNSid FQDN, lowercase, no trailing dot, at most 253 octets; each label is 1–63 characters from `a-z`, `0-9` and `-`, neither starting nor ending with `-`. It must be a subdomain of one of the receiver's configured sponsor zones; otherwise the request is refused with 403 `sponsor_required`. **An unverified hint** until the DNSid stage resolves it. |
| `poppy_client_id` | string | must equal the natively verified Session JWT `iss`, character for character |
| `poppy_delegation_signer_thumbprint` | string (43 chars) | unpadded base64url RFC 7638 SHA-256 of the **ES256** JWK `{crv,kty,x,y}` of A. Must equal the thumbprint of the key that **actually verified** the delegation. RSA (PS384) signers are deferred; see §8. |
| `aud` | string | the receiver's configured extension audience, which by default is its Company identifier [NATIVE L936-937 semantics]; compared character for character; a single string, never an array |
| `iat` | integer | JSON integer: no fraction or exponent; ≥ 0 |
| `exp` | integer | `0 < exp − iat ≤ 300`; `iat − 30 ≤ now < exp` |

**Signature:** Ed25519 over the ASCII signing input `b64url(header) "." b64url(payload)`. The signature is exactly 64 bytes.

**JSON:** UTF-8, an object at the top level, **no duplicate member names at any depth**, and no trailing data.

**Base64url:**
- Unpadded, alphabet `[A-Za-z0-9_-]`.
- **Canonical:** decoding then re-encoding must reproduce the input exactly. This rejects non-zero trailing bits, which would otherwise allow ambiguous encodings.

**Strictness:** the v1 header and payload member sets above are closed. An unknown member is 400 `invalid_extension_request`. Any future member, algorithm or semantic change requires a new extension version (`v`), negotiated through `Poppy-Extensions`. It is never introduced silently under `v="1"`.

## 6. Session JWT digest claim [EXP], carried in the native Session JWT [NATIVE L930-952]

- **Name:** `https://profiles.example/claims/dnsid-binding-sha256`
- **Value:** a JSON **string**: `BASE64URL-NOPAD( SHA-256( compact binding JWS value ) )`.
  - The input is the exact ASCII octets of the compact JWS: `header.payload.signature` as presented (§4). It excludes the header name, the delimiter, surrounding whitespace and transport framing.
  - The receiver hashes the bytes it received, never a re-serialisation of decoded JSON.
  - The value is exactly 43 characters, `^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$`, so the final character carries no stray bits. It must be canonical as in §5.
  - Comparison is byte-exact. There is no case-folding and no Unicode normalisation.
  - **Ambiguous representations are rejected, not normalised:** padding, standard-alphabet base64 (`+` `/`), hex, a non-canonical final character, a non-string JSON type, and a duplicate member all fail (400; §9). A well-formed value that does not match is a mismatch (403).
- **Signed by the delegated session key S** as part of the native Session JWT. A authorises S through the delegation's `cnf.jwk` [NATIVE L66, L932-934, L980-982].
- **Present at most once.** A duplicate member gives a native-stage rejection (400 `invalid_session`), because duplicates are rejected for every security-sensitive object; see `security-contract.md` §5.
- On **ordinary routes** the claim is ignored, preserving native behaviour. The 1.0 spec does not say explicitly that unrecognised Session JWT claims are ignored; L1084-1085 says only that the JWT never grants account access, "whatever else it contains".
- **[OPEN] O-2 (#126):** whether Poppy permits an extension-defined Session JWT claim, and whether it may be required on extension routes. The 1.0 spec is silent.

**All other Session JWT header parameters and claims are native and unchanged:**
- header: `typ poppy-session+jwt`, `alg ES256`, `kid` = thumbprint of S, `poppy_dlg`;
- claims: `iss aud sid sub [agent_id] htm htu iat jti [ath]`; no `exp`.

## 7. Delegation [NATIVE, unchanged]

- Header: `typ poppy-delegation+jwt`, `alg ES256|PS384`, `kid` naming a key in `jwks_uri`.
- Payload: `iss`, `cnf.jwk` (ES256 public key S, no private members), `iat`, `exp` (≤ 24 h after `iat`), `jti`.
- **The extension adds nothing to the delegation** (L1022-1023 forbids Company or User data in it).

## 8. Signer algorithms on restricted routes [EXP]

| Delegation signer A | Ordinary route | Restricted route |
|---|---|---|
| ES256 (P-256) | native verification | eligible; thumbprint over `{crv,kty,x,y}` |
| PS384 (RSA 2048–4096) | **native verification (MUST accept, L1012-1013)** | **withheld** with 403 `sponsor_required`; trace `signer_alg_not_supported_by_extension_v1`. The RSA thumbprint `{e,kty,n}` is deferred. |

The extension never removes or weakens native algorithm support.

## 9. Responses

**Native responses** (unchanged):

| Condition | Status | Body | Label |
|---|---|---|---|
| Session header missing or invalid, or delegation invalid, or replay (local policy) | 400 | `{"error":"invalid_session"}` | [NATIVE] L1095-1100; replay rejection [NATIVE MAY L1106] |
| Ended Session | 400 | `{"error":"session_ended"}` | [NATIVE] |
| Missing or incompatible `Poppy-Version` | 400 | `{"error":"version_unsupported"}` | [NATIVE] L423-428 |
| Restricted route, extension not declared (absent, unparseable, unsupported version, or binding header alone) | 403 | `{"error":"extension_required","extension":"profiles.example/dnsid-binding"}`; **no** `WWW-Authenticate` | [NATIVE] L365-369, L1466 |
| Any `Authorization` header, once the Session header has verified (this receiver issues no access tokens) | 401 | `{"error":"invalid_token"}` with `WWW-Authenticate: Bearer error="invalid_token"` | [NATIVE] L1452-1456, L1461; issuing no tokens is experimental local policy |
| Restart quarantine, replay store full, clock-state or session-store failure | 503 | `{"error":"temporarily_unavailable"}` with `Retry-After` | not defined by the spec; infrastructure condition (`security-contract.md` §8) |

**Experimental responses** [EXP]:

| Condition | Status | Body |
|---|---|---|
| Malformed extension input: multiple or combined `DNSid-Binding`; header not a compact JWS; malformed or duplicate-member binding JSON; non-canonical base64url; malformed digest claim value; conflicting or mid-Session-changed declaration | 400 | `{"error":"invalid_extension_request","extension":"profiles.example/dnsid-binding"}` |
| Unacceptable sponsorship: binding missing; digest claim missing; digest mismatch; binding signature, `typ`, `alg`, `aud`, `client_id`, signer or time checks fail; DNSid rejected (revoked, no `ACTIVE`, bilateral or continuity failure, or a terminal verdict remembered for this identity); unclassified DNSid evidence; `dnsid` hint not acceptable; sponsor not accepted; a Local reduced-assurance or Sandbox-profile guard or pin refusal; PS384 signer | 403 | `{"error":"sponsor_required","extension":"profiles.example/dnsid-binding"}` |
| Required evidence temporarily unavailable: a typed transient SDK error (`Transient()==true`, deadline or cancellation), stale status evidence, or DNSSEC indeterminate under production policy. An unclassified error is treated as unknown and gets 403 `sponsor_required` instead. | 503 | `{"error":"temporarily_unavailable","extension":"profiles.example/dnsid-binding"}` with `Retry-After: 5` |

**Bodies:**
- Never carry the deciding check, thumbprints, FQDNs or digests. Those go only to the diagnostic trace (`security-contract.md` §11).
- Content type `application/json`.
- Experimental errors carry `extension`, as `extension_required` does.

**Reconciliation with the pinned spec:**
- Codes the spec doesn't define: the spec permits them for conversation errors ("Later versions and extensions may add error codes. A Personal Agent handles an `error` it doesn't recognize by the response's HTTP status", L2185-2188, in §8.13). The §7 API error table (L1458-1466) has no equivalent sentence, so applying this rule to these API routes is our extrapolation.
- Precedent for extension-defined 403 JSON errors: Operations' `approval_required` / `approval_declined`.
- Precedent for 503 + `Retry-After` in an extension: Operations' indeterminate state.
- Native `invalid_session`, `session_ended`, `version_unsupported` and `extension_required` keep their exact meanings and are never used for extension-only failures. The one exception is duplicate JSON members inside the *Session JWT*, which make the native object ambiguous.
- **[OPEN] O-3:** the precedence of Poppy, OAuth and extension errors. Upstream issue [#87](https://github.com/personal-agent-protocol/personal-agent-protocol/issues/87) (open) asks a related precedence question about native Session and version errors; there is no upstream guidance on extension errors. Our order is in `security-contract.md` §10.
- **Error precedence rules:**
  - 503 does **not** take unconditional precedence over 403.
  - Locally detectable invalid evidence is rejected (400 or 403) **before** any DNSid network verification.
  - 503 is returned only when every locally checkable condition has passed (the request is otherwise potentially acceptable) and required DNSid evidence cannot currently be established.
  - A definitive DNSid rejection is 403.
  - Native error semantics are unchanged.

## 10. Example (illustrative values)

```
GET /api/restricted HTTP/1.1
Host: shop.p3.test
Poppy-Version: 1.0
Poppy-Extensions: "profiles.example/dnsid-binding";v="1"
Poppy-Session: <ES256 JWS by S; header poppy_dlg=<ES256 JWS by A>; payload {...native..., "https://profiles.example/claims/dnsid-binding-sha256": "<43 chars>"}>
DNSid-Binding: <EdDSA JWS by D; payload {"dnsid":"wayfinder-sys.test","poppy_client_id":"https://agent.p3.test/agent.json","poppy_delegation_signer_thumbprint":"<A tp>","aud":"https://shop.p3.test","iat":…,"exp":…+300}>
```
