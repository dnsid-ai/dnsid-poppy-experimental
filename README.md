# dnsid-poppy-experimental

> **An experimental reference integration exploring how DNSid identity and lifecycle verification can complement Poppy's native authentication and delegation model.**
>
> **This is not an official Poppy extension, standardized integration, endorsed implementation or production-ready system.** It is not affiliated with or endorsed by the Personal Agent Protocol ("Poppy") project. The extension identifier and claim names used here are provisional and experimental. They are not registered, standardized or approved by anyone.

## Research motivation

Poppy 1.0 lets a Personal Agent authenticate to a Company with a signed **Session JWT**, and a **delegation**, signed by a key from the agent's `jwks_uri`, that names the delegated key used to sign the Session JWT. That native model answers "which client key signed this request?" It doesn't say which accountable organization stands behind the client, or whether that sponsorship is still current. DNSid publishes agent identities in DNS, in records that point to the identity's operational keys, lifecycle log and status. This repository explores whether a Company can **optionally** require DNSid-verified sponsorship on selected routes, while leaving native Poppy behaviour unchanged everywhere else.

Sponsorship, as used here, provides **identity and sponsorship evidence**. It is not authorization to act, not a guarantee of the agent's behaviour, and not an assumption of liability; each Company decides how to use the evidence (see [`docs/security-contract.md`](docs/security-contract.md)).

## How it works

- **Native Poppy session authentication.** The receiver performs Poppy 1.0 Company-side verification of the delegation and the Session JWT, including replay protection, clock bounds and JWKS handling. Ordinary routes use native verification only.
- **DNSid operational-key binding.** A binding-signing service holds a DNSid operational key (Ed25519). For a given `client_id` and audience, it signs a short-lived **binding** JWS that asserts the [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638) thumbprint of the agent's delegation-signing key. The binding is untrusted input until the receiver has verified it.
- **Binding to the actual delegation signer.** The receiver independently verifies the native Poppy delegation and obtains the actual verification key. It compares that key's RFC 7638 thumbprint with the delegation-signer thumbprint named in the DNSid-signed binding. A mismatch is rejected (`signer_mismatch`). The binding never selects the key used for native delegation verification.
- **Signed Session JWT digest commitment.** The signed Session JWT commits to the SHA-256 digest of the exact compact binding JWS (one extra claim). The binding travels in a separate request header. Substituting or modifying it without a corresponding valid signed commitment makes the digest check fail (`digest_mismatch`).
- **Receiver-controlled restricted-access policy.** The Company decides which routes are restricted, which sponsoring governance domains it accepts, and the maximum age of DNSid status evidence it accepts (this implementation also requires live lifecycle-log evidence before it allows any restricted request; requests refused earlier by native verification, local extension checks or DNSid domain verification end before that check; see the known limitations). On restricted routes it verifies the binding, the DNSid identity, keys, lifecycle and status. It fails closed when evidence is unavailable.
- **Ordinary native Poppy access.** Requests to ordinary routes, including those from clients that don't use the extension, are handled by native Poppy verification alone. On restricted routes native verification still runs first. A natively valid request that doesn't declare the extension is refused with 403 `extension_required`; other extension failures are refused with the status and error listed in [`docs/wire-contract.md`](docs/wire-contract.md).

Details: [`docs/architecture.md`](docs/architecture.md), [`docs/wire-contract.md`](docs/wire-contract.md), [`docs/security-contract.md`](docs/security-contract.md).

## What is implemented

- A Go receiver (`cmd/p3receiver`, `internal/native`, `internal/receiver`) with native Poppy 1.0 Company-side verification and the experimental extension stage (`internal/ext`, `internal/dnsidev`, `internal/p2b`).
- A Go binding-signing service (`cmd/p3bindsvc`, `internal/bindsvc`).
- A TypeScript client adapter (`client/`), which uses the upstream Poppy Company kit's JOSE helpers from a verified upstream checkout.
- Test fixtures and interoperability tooling (`cmd/p3pki`, `cmd/p3static`, `cmd/p3client`, `test/interop/run-r2.sh`).

## What you can reproduce from this repository

See [`docs/reproducing.md`](docs/reproducing.md).

1. **Go build, vet, unit and race tests, TypeScript adapter tests, and focused synthetic extension tests** (`scripts/test-experimental.sh`; see [`docs/experimental-tests.md`](docs/experimental-tests.md)), with synthetic fixtures only. These are in-process tests, not live DNSid verification.
2. **Native Poppy interoperability:** the unmodified upstream Poppy Company validator, at two pinned revisions fetched and verified by `scripts/fetch-upstream.sh`, run against the receiver with the extension disabled.

These need Docker. Tier 2 gives an aggregate PASS, FAIL or INCOMPLETE verdict against the accepted baseline. For the results reproduced from this tree, see `docs/evidence/README.md`.

## What was previously observed but can't be reproduced from this repository alone

- The extension-enabled validator runs, DNSid Local lifecycle tests (rotation, freshness, outage, revocation) and hosted DNSid Sandbox runs. These need a DNSid environment that this repository doesn't provide.
- The hosted Sandbox demonstration is **not included** in this repository.
- **Live Sandbox revocation has not been demonstrated.**

These are historical observations from the original research environment. They are not reproduced by this repository's tests, which use synthetic fixtures for the extension.

Sanitized summaries: [`docs/evidence/`](docs/evidence/README.md).

## Known limitations

See [`docs/known-limitations.md`](docs/known-limitations.md). Highlights:
- experimental and single-process;
- DNSSEC is UNKNOWN in the environments tested, and production policy fails UNKNOWN closed (503). The hosted Sandbox runs were accepted only on designated routes under the separate Sandbox experimental assurance profile, labelled `SANDBOX EXPERIMENTAL — DNSSEC UNKNOWN`. That profile is not the Local reduced-assurance policy, and neither is a recommendation for production;
- the experimental profile refuses PS384 delegation signers on restricted routes;
- the native interoperability results are **not** a claim of full Poppy conformance.

## Open protocol questions

The main question is whether a Poppy extension may define a mandatory claim in the signed Session JWT. It has been raised publicly as upstream issue **[#126: Extension guidance: Custom claims in the Session JWT](https://github.com/personal-agent-protocol/personal-agent-protocol/issues/126)**. No maintainer guidance is implied by this repository, and none should be inferred. The design deliberately keeps the extension optional and additive, so the question can be settled either way.

## Upstream

Upstream Poppy source is **fetched and verified at pinned revisions, never vendored**, and is not modified by this repository. See [`UPSTREAM.md`](UPSTREAM.md) and `upstream.lock`.

## Status and maintenance

This repository is an experimental reference integration, published as source only. No packages, binaries or tagged releases are published from it. It is maintained by dnsid-ai maintainers, but there is no commitment to maintain, update or support it. Any maintenance is at the maintainers' discretion. No response times, service levels or roadmap are offered, and the code and documentation may change incompatibly at any time.

## Feedback and contributions

Feedback is welcome: please open an issue to report technical errors, ask questions or suggest improvements. External code contributions (pull requests) are not currently accepted. See [`CONTRIBUTING.md`](CONTRIBUTING.md).

## Licence

Copyright 2026 Known Systems AI, Inc.

- **Apache License 2.0** ([`LICENSE`](LICENSE)) covers all source code and other non-Markdown files: Go, TypeScript, shell and Python sources, `go.mod`, `go.sum`, `upstream.lock`, test fixtures and data, and configuration files. Code blocks and commands embedded in Markdown files are also licensed under Apache-2.0.
- **Creative Commons Attribution 4.0 International** ([`LICENSE-docs.txt`](LICENSE-docs.txt)) covers documentation and prose: the Markdown files, except for code blocks embedded in them.
- Not covered by either grant: the licence texts themselves, and [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md), which is adapted from the Contributor Covenant under that project's own terms (see its Attribution section).
- Third-party dependencies and the upstream Poppy material fetched at test time are not redistributed by this repository. They are governed by their own licences and are not covered by either grant.

Third-party components and upstream attribution are listed in [`NOTICE`](NOTICE) and [`UPSTREAM.md`](UPSTREAM.md).

## Security

Please don't report suspected vulnerabilities in public issues. Report them privately as described in the [security policy](https://github.com/dnsid-ai/dnsid-poppy-experimental/security/policy). This repository is not intended for production use. Known limitations and accepted residual risks are in [`docs/known-limitations.md`](docs/known-limitations.md) and [`docs/security-contract.md`](docs/security-contract.md).
