# Test coverage matrix (current state)

> **Experimental reference integration documentation.** This is not an official Poppy extension, a standardized integration, an endorsed implementation or a production-ready system. The rows below state the behaviour this implementation is designed to show and the evidence that exists for it. Passing tests show behaviour under the tested conditions only; they are not a security guarantee.

**Evidence classes:**
- **Offline:** reproducible from this repository by the offline tests (`docs/experimental-tests.md`, `docs/reproducing.md`). Extension rows use synthetic DNSid evidence in process.
- **Isolated live:** also reproducible from this repository over HTTPS on an isolated Docker network with the extension disabled (`test/interop/run-r2.sh`, which runs the upstream validator and the live native rows).
- **Classification only:** the DNSid evidence classification for the row is tested offline with synthetic evidence; the live behaviour is historical.
- **Historical live:** observed in historical controlled runs against DNSid Local or the hosted DNSid Sandbox. **Not reproducible from this repository**; summarised in [`docs/evidence/`](evidence/README.md).

**Conventions:**
- **Route:** O = `/api/ordinary`, R = `/api/restricted`.
- **Body:** the `error` member only. Experimental bodies also carry `"extension":"profiles.example/dnsid-binding"`; success bodies are `{"ok":true,…}`.
- **Deciding check:** the trace `deciding_check` (SEC §11), with its `native:` or `extension:` prefix omitted. It does not appear in a body.

**Cross-cutting expectations.** The tests check them as follows, not row by row:
- the trace exists and contains no compact JWS, key or API key: the in-process tests read each row's deciding check from its trace (and pin it for most rows), and scan the traces of the native-row run and of the extension-scenario run once each for compact JWS, private-key members, `Bearer` and token values. There is no API-key pattern; no API key is configured in process;
- the response body has no diagnostic member: not asserted per row (one in-process check confirms that the extension 503 body has only `error` and `extension`);
- the D sign count changes only when a binding was legitimately issued: asserted in the binding-service unit tests.

## 1. Native rows (extension disabled and enabled)

| ID | Case | Route | Expected | Deciding check | Source | Evidence |
|---|---|---|---|---|---|---|
| N1 | Valid Session JWT (ES256 A delegation) | O | 200 | — | spec L1042-1053 | Offline; isolated live |
| N2 | Delegation signature invalid (byte flipped) | O | 400 `invalid_session` | `delegation_signature` | spec; R2 oracle | Offline; isolated live |
| N3 | Session JWT signature invalid | O | 400 `invalid_session` | `session_signature` | spec | Offline; isolated live |
| N4 | **Session JWT signed directly by A** (no `poppy_dlg`; and a variant with `poppy_dlg` but signed by A, `kid` = thumbprint of A) | O, R | 400 `invalid_session` | `native:session_header_poppy_dlg` (no `poppy_dlg`) / `native:session_signature` (with `poppy_dlg`, signed by A: the delegation verifies, S's signature does not). | spec L1051-1053 | Offline; isolated live |
| N5 | Wrong `aud` | O | 400 `invalid_session` | `session_aud` | spec | Offline; isolated live |
| N6 | Delegation expired; and `exp − iat` > 24 h | O | 400 `invalid_session` | `delegation_exp` / `delegation_lifetime` | spec | Offline; isolated live |
| N7 | Replay: the same Session JWT twice | O | 1st 200, 2nd 400 `invalid_session` | `replay` | spec MAY L1106 | Offline; isolated live |
| N8 | `Poppy-Version` missing; unsupported value | O | 400 `version_unsupported` | `native:version_missing_or_multiple` (missing; two lines) / `native:version_incompatible` (2.0); 1.1 → `native_pass` (compatible minor). | spec L423-428 | Offline; isolated live |
| N9 | **PS384 A delegation, valid** | O | 200 | — | spec L1012-1013 | Offline; isolated live |
| N10 | PS384 with an RSA key < 2048 bits | O | 400 `invalid_session` | `native:delegation_unknown_kid`, trace detail `jwks_key_filtered:rsa_key_size`. | SEC §7 | Offline; isolated live |
| N11 | `htm`/`htu` mismatch; `iat` outside −60/+30 s | O | 400 `invalid_session` | `session_htm` / `session_htu` / `session_iat` | spec | Offline; isolated live |
| N12 | `Authorization` header present (issuerless; no tokens issued) | O | 401 + `WWW-Authenticate: Bearer error="invalid_token"` (**inferred** behaviour; not oracle-tested) | `access_token:access_token_not_issued` (with matching `ath`); without `ath`: `native:session_ath`. | spec L1086, L1452-1461; SEC §12 | Offline; isolated live |
| N13 | `ath` present without a token | O | 400 `invalid_session` | `session_ath` | SEC §12 | Offline; isolated live |
| N14 | Multiple `Poppy-Session` lines | O | 400 `invalid_session` | `session_header_multiple` | SEC §5 | Offline; isolated live |
| N15 | Duplicate member in Session JWT payload (`"aud"` twice; also `"aud"` followed by the escaped name `"\u0061ud"`, which decodes to the same member name) | O | 400 `invalid_session` | `duplicate_member` | SEC §5; guides L179 | Offline; isolated live |
| N16 | Duplicate member in delegation; in `agent.json`; in `jwks.json` | O | 400 `invalid_session` | `native:duplicate_member` (delegation) / `native:client_metadata_json` (`agent.json`) / `native:jwks_json` (`jwks.json`). | SEC §5 | Offline; isolated live |
| N17 | `alg: none`, `HS256`, `EdDSA` on the Session JWT | O | 400 `invalid_session` | `session_alg` | SEC §7 | Offline; isolated live |
| N18 | **Duplicate `kid` in JWKS:** two keys, same `kid`, only one verifies; the evidence names the verifying key | O (the row's test covers route O only) | 200; trace `delegation_signer.thumbprint` = the verifying key | — | SEC §3.6-7, I3 | Offline; isolated live |
| N19 | Duplicate `kid` in JWKS, **neither** verifies | O | 400 `invalid_session` | `delegation_signature` | SEC §3.7 | Offline; isolated live |
| N20 | Metadata redirect (302) or non-HTTPS `jwks_uri` | O | 400 `invalid_session` | `native:fetch_redirect` (302) / `native:client_metadata_jwks_uri` (http `jwks_uri`). | spec L1079-1080, L492-494 | Offline; isolated live |
| N21 | Extension disabled: ordinary route with every extension header present | O | 200, identical to N1 | — | EXP | Offline; isolated live |
| N22 | Extension enabled: N1–N21 rerun on ordinary routes | O | identical status and body to the extension-disabled run | — | I2 | Offline |
| N23 | **R2 oracle:** upstream validator at `d607f4e` (primary) and `589743a` (control), `--probe` = ordinary route, `--probe-session` | O | every applicable `session.*` and `token.in-url` check **passes**. Inconclusive, skipped and warn results are listed separately and **never counted as passes**; issuer and assertion checks and most metadata checks are skipped (issuerless; `metadata.issuer-required` passes); any difference between pins is explained | — | EXP | Isolated live (validator run) |
| N24 | `?access_token=<invented>` on the query string, with a valid Session | O | 200; the token is not evaluated (never 401 `invalid_token`) | — | spec L1197-1199; validator `token.in-url` | Offline; isolated live |
| N25 | **Concurrency, native:** 50 parallel requests with the identical Session JWT | O | **at most one** 200 (exactly one when all else is valid); 49 × 400 `invalid_session`; the in-process test asserts the status counts (one 200, 49 × 400), and a single acceptance at the replay store is shown by a separate store-level test | `replay` | SEC §8 | Offline; isolated live |
| N26 | [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421) `Signature`/`Signature-Input` headers present (garbage values) with a valid Session; and the same headers with an **invalid** Session | O | 200 / 400 `invalid_session`: the headers have no effect either way | — / native check | spec L1111-1122; SEC §14 | Offline; isolated live |
| N27 | **`iat` boundaries:** `iat = now−60` and `iat = now+30` accepted; `now−61` and `now+31` rejected | O | 200, 200, 400, 400 | `session_iat` | SEC §8 | Offline |
| N28 | **Replay capacity exhaustion** (capacity 10): 10 distinct valid JWTs, then an 11th | O | 10 × 200, then 503 + `Retry-After`, `jti` not recorded; after the earliest entry expires, a fresh JWT → 200 | `replay_store_full` | EXP | Offline |
| N29 | **Restart quarantine:** a valid request at t < 91 s after start (monotonic), and at t ≥ 91 s; an invalid request during quarantine | O | 503 + `Retry-After`; 200; native 400 during quarantine | `restart_quarantine` | EXP | Offline |
| N30 | **Backward clock step:** accept a JWT, move the clock back 100 s, replay the same JWT and send a JWT with `iat` = new now | O | after a 20 s step the replayed JWT gets 400 `replay`; after the 100 s step the replayed JWT gets 400 `delegation_iat_future` (its delegation was issued 100 s after the new current time; step 8 runs first) and the new JWT gets 400 `clock_regression` (window evaluated against the high-water mark: `now+30 < H−60`) | `replay` / `delegation_iat_future` / `clock_regression` | EXP | Offline |
| N31 | Replay entry retained until `iat + 90`, beyond the acceptance window. **(a) Store level:** `Consume` at `h = iat + 89` and `iat + 90` → seen; at `iat + 91` → fresh (entry swept). **(b) HTTP:** replay at `now = iat + 60` (last second inside the window) → `replay`; at `iat + 61` → rejected by the window before the store. | O | (a) seen / seen / fresh; (b) 400 / 400 | (b) `replay` / `session_iat` | EXP | Offline |
| N32 | **DNS rebinding:** a resolver whose second answer differs (allowed address, then a disallowed one; the fetcher-level test uses the link-local address `169.254.169.254`) | O | the fetcher resolves once and dials only the validated address; no connection to the substituted address | — | EXP | Offline |
| N33 | A resolution containing **any** disallowed address (mixed allowed + disallowed); a non-allowlisted host resolving to a private address; an allowlisted host resolving outside its prefix | O | 400 `invalid_session`; no dial attempted (tested at fetcher level: refusal class `fetch_address_disallowed` and zero dials; the HTTP response is not asserted) | `fetch_address_disallowed` | EXP | Offline |
| N34 | **Wrong TLS hostname:** the metadata host presents a certificate for another name; and a certificate from an unknown CA | O | 400 `invalid_session` | `fetch_tls` | EXP | Offline; isolated live |
| N35 | Metadata body > 64 KiB; server that stalls past the deadline (stall cases tested at fetcher level only) | O | 400 `invalid_session` | `fetch_too_large` / `fetch_timeout` | EXP | Offline; isolated live |
| N36 | `HTTPS_PROXY` set in the receiver's environment | O | ignored; a direct connection is used (the proxy sees no request) | — | EXP | Offline |
| N37 | `client_id` metadata mismatches: `client_id` ≠ fetch URL; `jwks_uri` on another host; `jwks_uri` http; JWKS key containing `d` | O | 400 `invalid_session` | `native:client_metadata_client_id` / `native:client_metadata_jwks_uri` (other host; http) / `native:jwks_private_member`. | spec L491-494 | Offline; isolated live |
| N38 | **Session capacity** (capacity 2): third new Session; existing Session continues | O | 503 for the new one; 200 for the existing one | `session_store_full` | EXP | Offline |
| N39 | **Ended Session:** end a Session (absolute lifetime elapses), then request it; restart the receiver and request again | O | 400 `session_ended`, both before and after restart (tombstone persisted) | `session_ended` | spec L1160-1167 | Offline |
| N40 | Tombstone capacity full: a Session that would end stays refused (503) rather than evicting a tombstone | O | 503; existing tombstones still give `session_ended` | `tombstone_store_full` | EXP | Offline |
| N41 | **Declaration consistency (ordinary route):** a Session declares `"a";v="1"`, then a later request declares nothing | O | both 200 (native handling); trace `declaration_inconsistent`; state unchanged | — | EXP | Offline; isolated live |
| N42 | **No poisoning:** first request of a Session fails natively (bad signature) with declaration X; then a valid request with declaration Y; then Y again | O | 400; 200; 200; no `declaration_inconsistent` | — | EXP | Offline; isolated live |
| N43 | `Poppy-Extensions` forms: quoted String; unquoted Token; `v=1` Integer; unparseable value | O | 200 for all; trace records declared = {name} only for the String form | — | WIRE §3 | Offline; isolated live |
| N44 | `agent_id` changes within a Session | O | 400 `invalid_session` | `agent_id_changed` | SEC §15 [EXP] | Offline; isolated live |

Route-policy rows RX1–RX5 and the discovery rows U1 (extension disabled) and U1e (extension enabled) are run with the native rows (`TestNativeRows`, `TestU1eExtensionEnabledDiscovery`; and live by `test/interop/run-r2.sh`, where RX3 and U1e apply to the extension-enabled configuration only).

## 2. Extension rows (restricted route; extension enabled unless stated)

| ID | Case | Expected | Deciding check | Source | Evidence |
|---|---|---|---|---|---|
| X1 | **Valid:** declaration + binding + digest + DNSid ok + sponsor accepted | 200 | — | EXP | Offline (`TestExtScenariosInproc` S1); historical live |
| X2 | No declaration, no binding | 403 `extension_required` | `extension_not_declared` | EXP | Offline (`internal/ext`); historical live |
| X3 | **Binding header alone**, no declaration | 403 `extension_required` | `extension_not_declared` | EXP | Offline (S5a; `internal/ext`); historical live |
| X4 | Declaration unparseable ([RFC 9651](https://www.rfc-editor.org/rfc/rfc9651) failure) | 403 `extension_required` | `extension_not_declared` | spec L405-411 | Offline (`internal/ext`); historical live |
| X5 | Declaration `v="2"` | 403 `extension_required` | `extension_version_unsupported` | WIRE §3 | Offline (`internal/ext`); historical live |
| X6 | Conflicting declarations (`v="1"` and `v="2"` for the same name) | 400 `invalid_extension_request` | `declaration_conflict` | EXP | Offline (`internal/ext`); historical live |
| X7 | Declaration changes mid-Session (same `sid`) | 400 `invalid_extension_request` | `declaration_changed_within_session` | spec L405-411 | Offline (`TestDeclarationConsistencyInproc`, `internal/ext`); historical live |
| X8 | Extension disabled in configuration; fully valid X1 request | 403 `extension_required` | `extension_disabled` | EXP | Offline (S7); historical live |
| X9 | Declaration present, **no** `DNSid-Binding` | 403 `sponsor_required` | `binding_missing` | WIRE §9 | Offline (S5b); historical live |
| X10 | **Two `DNSid-Binding` lines**; one comma-combined line | 400 `invalid_extension_request` | `binding_header_multiple` / `binding_header_combined` | EXP | Offline (`internal/ext`, `internal/p2b/binding`); historical live |
| X11 | Binding not compact JWS (2 segments; bad characters; > 4096 octets) | 400 `invalid_extension_request` | `binding_header_not_compact_jws` | WIRE §4 | Offline (`internal/ext`); historical live |
| X12 | Binding JSON has a duplicate member; an unknown member; non-canonical base64url | 400 `invalid_extension_request` | `binding_payload_json` or `binding_header_json` / `binding_payload_members` / `binding_base64url` | SEC §5 | Offline (`internal/ext`); historical live |
| X13 | **Digest claim missing** from the Session JWT | 403 `sponsor_required` | `digest_missing` | WIRE §6 | Offline (S5c); historical live |
| X14 | **Digest mismatch** (binding swapped for another valid binding) | 403 `sponsor_required` | `digest_mismatch` | EXP | Offline (S6a); historical live |
| X15 | **Ambiguous digest encodings:** padded `=`; standard base64 `+/`; hex; non-canonical last char; an array; a number | 400 `invalid_extension_request` | `digest_malformed` | WIRE §6 | Offline (S6b); historical live |
| X16 | Duplicate digest claim in the Session JWT | 400 `invalid_session` (native ambiguity) | `duplicate_member` | WIRE §6 | Offline (`internal/ext`); historical live |
| X17 | **`extra` overwrite attempt:** adversary sets `extra = {aud: …}`; normal adapter API | adapter refuses before signing (unit); adversary-built JWT → 400 `invalid_session` (`session_aud`) | — / `session_aud` | SEC §5 | Offline (adapter tests); historical live |
| X18 | **Signer mismatch:** binding names thumbprint of B; delegation signed by A | 403 `sponsor_required` | `signer_mismatch` | EXP | Offline (S2); historical live |
| X19 | **`kid` lie:** delegation `kid` = B's `kid`, signed by A, and JWKS has both A and B under that `kid` | native 200 (A verifies); evidence = A; binding naming A → 200, binding naming B → 403 `signer_mismatch`. The in-process test uses the mirror construction: B's key published under A's `kid`, delegation signed by B, binding naming A → 403; control signed by A → 200 | `signer_mismatch` | I3 | Offline (`TestX19MisleadingKidInproc`); historical live |
| X20 | PS384 A (native valid) on restricted route | 403 `sponsor_required` | `signer_alg_not_supported_by_extension_v1` | EXP | Offline (PS384 restricted case); historical live |
| X21 | Binding signed by a key other than DNSid-verified `ku` | 403 `sponsor_required` | `binding:signature_invalid` | WIRE §5 | Offline (`internal/ext`, `internal/p2b/binding`); historical live |
| X22 | Binding `alg` ES256 / `none`; `typ` wrong; `crit` or `jwk` present | 403 (`alg`/`typ`) / 400 (forbidden params) | `binding_alg` / `binding_typ` / `binding_header_members` | WIRE §5 | Offline (`internal/ext`); historical live |
| X23 | Binding `aud` = another receiver; `poppy_client_id` = another client; `dnsid` = another FQDN | 403 `sponsor_required` | `aud_mismatch` / `client_mismatch` / `dnsid_hint_not_acceptable` | EXP | Offline (`internal/ext`, `TestX39…`); historical live |
| X24 | Binding expired; `exp − iat` > 300; `iat` > now + 30 | 403 `sponsor_required` | `expired` / `lifetime` / `iat_in_future` | WIRE §5 | Offline (`internal/ext`, `internal/p2b/binding`); historical live |
| X25 | **DNSid revoked** (410 JWKS or `TERMINAL_STATE`, or terminal status) | 403 `sponsor_required` | `dnsid_rejected` (definitive `TERMINAL_STATE` or terminal status) | SEC §6 (deferred-live; see §3) | Classification only (`internal/dnsidev`, `internal/ext`); historical live (DNSid Local revocation) |
| X26 | **DNSid status stale** (older than `max_status_age_seconds`, refresh failing) / registry unreachable | 503 `temporarily_unavailable` + `Retry-After: 5` | `dnsid_status_stale` / `dnsid_evidence_unavailable` | EXP | Classification only (`internal/dnsidev`, `internal/ext`); historical live |
| X27 | DNSSEC UNKNOWN, production policy | 503 `temporarily_unavailable` | `dnsid_indeterminate` | EXP | Offline (S8; `internal/ext`); historical live |
| X28 | DNSSEC UNKNOWN, **reduced-assurance** Local override (guarded) | 200; trace `reduced_assurance=true` (observed trace field: `local_reduced_assurance_applied`) | — | SEC §6 | Offline (local reduced-assurance route, S1); historical live |
| X29 | Override requested for a non-`.test` name or non-loopback registry | receiver refuses to start | receiver refuses to start (reduced-assurance guard) | EXP | Offline (`TestX29ReducedAssuranceConfigNegatives`); historical live |
| X30 | Sponsor `gi` not in the accepted set | 403 `sponsor_required` | `sponsor_not_accepted` | EXP | Offline (`internal/ext`); historical live |
| X31 | Binding service refuses a request whose `aud` is not a configured audience or whose (`client_id`, signer) pair is not allowlisted; D sign count unchanged | refused, no binding | — | EXP | Offline (`internal/bindsvc`); historical live |
| X32 | **Concurrency:** 50 parallel identical X1 requests | **at most one** request authenticates natively (exactly 1 × 200), 49 × 400 `invalid_session` (`replay`); DNSid stage entered **once** | `replay` | SEC §8 | Historical live (the native counterpart N25 is offline) |
| X33 | Concurrency: 50 parallel distinct valid X1 requests | 50 × 200; no data race (`go test -race`) | — | SEC §8 | Historical live (data-race freedom of the suite is checked by `go test -race`) |
| X34 | Withheld request then retry with the same Session JWT and corrected binding | 400 `invalid_session` (`replay`) | `replay` | EXP | Offline (S10a); historical live |
| X35 | Binding reuse: two distinct Session JWTs (fresh `jti`), the same binding, within 300 s | 200, 200 | — | EXP | Historical live |
| X36 | Error precedence: Session invalid AND binding invalid | 400 `invalid_session` (native wins) | native check | SEC §10 | Offline (S4); historical live |
| X37 | Precedence: not declared AND binding malformed | 403 `extension_required` | `extension_not_declared` | SEC §10 | Offline (`internal/ext`); historical live |
| X38 | Precedence: malformed binding AND DNSid unavailable | 400 `invalid_extension_request` | the malformed binding's own check | SEC §10 | Offline (`internal/ext`); historical live |
| X39 | Precedence: DNSid unavailable AND sponsor not accepted (the sponsor `gi` is known only from verified DNSid, so it is not locally decidable) | 503 (the sponsor `gi` is known only from verified DNSid, so the mismatch is not locally decidable) | `dnsid_evidence_unavailable` | SEC §10 | Offline (`TestX39SponsorMismatchOutageInproc`, partly synthetic); historical live |
| X40 | Trace hygiene: grep all traces and evidence for compact-JWS regex, `"d":` and the API key pattern | no matches | — | I7 | Offline (in-process trace scans, see cross-cutting expectations) |
| X41 | **Fresh `jti` after 503:** X1 request while the registry is unreachable → 503. Retry the **same** Session JWT after recovery → 400 `invalid_session` (`replay`). Retry with a **fresh** Session JWT (new `jti`, same binding) → 200 | 503 / 400 / 200 | `dnsid_evidence_unavailable` / `replay` / — | EXP | Historical live |
| X42 | **Local evidence before remote:** each local-defect case (X9–X15, X18, X20, X22–X24) with a DNSid call counter, run (a) with DNSid up and (b) with the registry stopped | (a) and (b) give the **same** 400/403 as the base row, **never 503**; DNSid calls = 0 in the trace (`dnsid_calls`) | the base row's check | SEC §4 Phase L | Offline (DNSid call count 0 asserted in the in-process scenarios); historical live |
| X43 | **Binding cannot rescue native failure:** a perfect binding, digest, declaration and ACTIVE DNSid, combined with each native defect (no `Poppy-Version`; A-signed Session JWT; expired delegation; wrong `aud`; `ath` without a token; duplicate Session member; replayed `jti`) | the native error of the corresponding N row; DNSid calls = 0; extension stages `not_entered` | native check | I1, I2; SEC §10 | Historical live |
| X44 | **Binding service refuses arbitrary signing:** (a) unknown operation `sign`/`signBytes`; (b) `IssueBinding` with an extra member (`payload`, `exp`, `dnsid`); (c) connection from a UID other than the adapter's; (d) a thumbprint not equal to the service-computed thumbprint of the configured A; (e) a request > 4 KiB; (f) over the rate limit | every case refused before signing; D sign count unchanged; refusal traced without the JWS | — | SEC §13 | Offline (`internal/bindsvc`); historical live |
| X45 | **Unexpired binding vs current lifecycle:** within the binding's 300 s validity: (a) registry stopped while cached status is still fresh; (b) status older than the limit with refresh failing; (c) sponsor removed from the accepted set; (d) agent revoked | (a) 503 (this implementation requires live lifecycle-log evidence, so it withholds even while status is fresh; policy would permit 200); (b) 503; (c) 403 on the next request after the policy change takes effect; (d) 403 once the log or refreshed status shows the revocation. The unexpired binding does not yield 200 on stale or unavailable evidence | `dnsid_status_stale` or `dnsid_evidence_unavailable` / `sponsor_not_accepted` / `dnsid_rejected` | EXP | Classification only (classification); historical live (DNSid Local) |
| X46 | **Declaration consistency (restricted route, extension enabled):** commit only on acceptance; a rejected restricted request does not set state; a mismatch after commit → 400 | as described | `declaration_changed_within_session` | EXP | Offline (S10b, `TestDeclarationCAS`, `TestDeclarationConsistencyInproc`); historical live |

## 3. Additional targeted behaviour (offline)

| Behaviour | Evidence (tests) | Reference |
|---|---|---|
| Delegation `iat` must be ≥ 0, and the lifetime comparison cannot overflow; exactly 86400 s is accepted | Offline: `TestDelegationLifetimeRange` | SEC §3 |
| Recreating a Session forgotten at runtime keeps the journal consistent across restarts; ended Sessions stay ended within retention | Offline: `TestJournal*` | SEC §15 |
| A binding-service connection whose peer credentials cannot be read is refused before anything is read or signed; `allowed_peer_uids` accepts valid UIDs only | Offline: `TestUnidentifiedCallerRefused`, `TestLoadConfigPeerAndSocketValidation`; **Linux only:** `TestPeerCredentialsLinux` | SEC §13 |
| An extension Session sends one declaration on every request; ordinary → restricted → ordinary in one Session; native-only Sessions never declare | Offline: `TestDeclarationConsistencyInproc`, adapter tests | WIRE §3 |
| Delegation, binding and Session validity are judged against the clock observed at commit | Offline, receiver level: `TestCommitTimeValidityInproc`. Offline, native level only: `TestRecheckAtCommit` (a delegation expiring during the metadata fetch; a clock-state persistence failure at commit). These two cases are **not** exercised through the receiver | SEC §16 |
| An omitted `socket_gid` means an owner-only socket; values below −1 are refused | Offline: `TestLoadConfigPeerAndSocketValidation`; **Linux only:** `TestCheckDirSocketGIDLinux` | SEC §13 |
| A malformed binding-service reply rejects the adapter's Promise without terminating the process | Offline: adapter tests (both upstream pins) | ARCHITECTURE §2.1 |
| Known limitation, unchanged: a restored Session's idle window restarts at a receiver restart; the absolute lifetime is not extended | Offline: `TestIdleResetAfterRestart` | SEC §15 |

## 4. Not covered

- Production DNSSEC (`VALID`, `UNSIGNED`, `FAILED`) is exercised only with synthetic evidence: the pinned SDK resolvers report `UNKNOWN`.
- PS384 delegation signers on restricted routes and ES256 bindings are not supported by the extension (X20).
- Multi-instance deployment, OAuth enforcement, access tokens, DPoP and HTTP message signatures are not implemented (SEC §8, §12, §14).
- amd64 and the macOS runtime of the Linux-only binding-service checks are not tested.
