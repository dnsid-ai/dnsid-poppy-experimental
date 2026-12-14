# Known limitations

**Status**
- **Experimental reference integration.** Not production-ready, not standardized, not registered, not endorsed by the Poppy project. No commitment is made about support, future functionality, release dates or production readiness.
- **Provisional identifiers.** The extension identifier `profiles.example/dnsid-binding`, the `DNSid-Binding` header and the Session JWT digest claim are provisional names. They are not registered or reserved Poppy names. They deliberately use the reserved DNS domain `example`, so the extension name does not meet Poppy 1.0's controlled-domain naming requirement; see [`wire-contract.md`](wire-contract.md). Whether an extension may define a Session JWT claim at all is an open upstream question ([#126](https://github.com/personal-agent-protocol/personal-agent-protocol/issues/126)).

**Conformance**
- **Not full Poppy conformance.** The upstream validator reports 39 or 40 applicable checks passing, with **93 or 94 checks skipped** (`docs/evidence/native-interop.md`; the extension-disabled result, 39 pass and 94 skipped, is reproducible from this repository). The skipped checks cover features this receiver deliberately doesn't offer, including conversation endpoints, an OAuth issuer and client assertions, access tokens, MCP, tasks, feedback, web, version negotiation and Mediated Sign-In, plus extension checks when the extension is disabled.

**Algorithms**
- **PS384.** Native verification accepts PS384 delegations, as Poppy 1.0 requires. The experimental DNSid profile **does not accept PS384 delegation signers** on restricted routes (403 `sponsor_required`).
- **High-S ECDSA signatures are accepted,** matching WebCrypto and the upstream validator.

**DNSSEC and assurance**
- **DNSSEC.** The pinned SDK's resolver does not perform DNSSEC validation and reports **UNKNOWN** (dnsid-go v0.48.0, `identity_manager.go`: the default resolver "performs NO DNSSEC validation and ALWAYS reports DNSSECStateUnknown"), and the hosted Sandbox zone tested was unsigned. UNKNOWN is never treated as VALID.
- **Production policy versus the Sandbox profile.** Production policy fails UNKNOWN closed (503). The hosted Sandbox was accepted only under the separate **Sandbox experimental assurance profile** (`SANDBOX EXPERIMENTAL — DNSSEC UNKNOWN`), bound to a pinned identity and keys on designated routes.

**Lifecycle and timing**
- **Freshness.** The receiver requires live lifecycle evidence before it allows a restricted request, so it returns 503 during a DNSid outage even where policy would allow cached evidence. Requests refused earlier by native or local extension checks end without any DNSid call.
- **Key rotation.** After an operational-key rotation, bindings from the new key are refused (fail-closed) until the SDK's verified-domain cache expires, which depends on the DNS TTL of the identity records. This was observed in one historical DNSid Local run (`docs/evidence/local-lifecycle.md`).
- **Revocation.** Revocation is detected through the DNSid lifecycle log once the log has published it; no detection latency is claimed or guaranteed. Revocation was observed in one historical DNSid Local run.
- **Idle timer after a restart.** After a receiver restart, a restored Session's idle time is measured from the restart, because the Session journal does not record last activity; the absolute Session lifetime is not extended (`docs/security-contract.md` §15).
- **Restart at capacity.** A receiver refuses to start if its Session journal, after applying lifetimes, holds more Sessions than the configured capacities; no Session is dropped to make it fit (`docs/security-contract.md` §15).
- **Live hosted Sandbox revocation has not been demonstrated.**

**Deployment model**
- **Single process.** Replay state is held in memory per process, and Session and clock state are kept in local files per instance; none of it is shared between instances. Running several instances would need a shared atomic store. There is no production persistence model.
- **Egress.** In the Sandbox topology the receiver had general outbound network access, not restricted by destination (an accepted residual risk of the experiment).

**Test fixtures**
- **Synthetic JWS fixture.** `client/adapter.test.ts` contains `FAKE`, a synthetic, intentionally fabricated compact JWS used as test data. It is **not a real credential** and verifies under no key. Secret scanners may report it.

**Reproducibility and platform**
- **What this repository can reproduce:** only offline tests and native interoperability. DNSid Local lifecycle tests and hosted Sandbox runs need DNSid infrastructure not provided here. The DNSid Local tooling may not be publicly available. The executable Sandbox demonstration is not included.
- **Platforms.** Historical results come from linux/arm64 containers on Apple Silicon. The pinned images are multi-architecture, but other platforms haven't been tested.
