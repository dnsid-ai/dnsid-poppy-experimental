# Provenance and dependencies

**Module:** `github.com/dnsid-ai/dnsid-poppy-experimental`, `go 1.27`. The toolchain is go1.27.4 in `golang@sha256:205c7636d74e0ffbe3d007162df7d74f859f5a8c8322dfb9f907977686c126cf`.

**Direct requirements:** `github.com/dnsid-ai/dnsid-go v0.48.0` (Apache-2.0) and `github.com/lestrrat-go/jwx/v3 v3.2.0` (MIT), as stated in each module's own licence file at that version (`LICENSE.txt` and `LICENSE` respectively, verified in the checksum-verified module cache). Indirect requirements are in `go.mod` and `go.sum`, and licences are summarised in `NOTICE`.

**Which packages use what:**
- Standard library only: `internal/{native,jose,sfv,sjson,fetch,b64u,trace,testpa}`, `internal/p2b/josex`, and `cmd/{p3client,p3pki,p3static}`.
- The DNSid SDK (and, in some, jwx): imported by `internal/{ext,dnsidev,safediag,startup}`, `internal/p2b/{binding,dnsidstage}`, `cmd/p3receiver` and `cmd/p3bindsvc`; used through those packages by `internal/{receiver,bindsvc}`; and imported by the tests in `internal/acceptance`.

## Origin of the code

- **Original to this work:** everything in this repository.
- **Publication:** this repository is published as a clean snapshot after private review. Its development and review history is maintained privately.
- **`internal/p2b/{binding,dnsidstage,josex}`** come from an earlier stage of the same work (a binding proof of concept). They are copied unchanged except for import paths, one provenance comment and one explanatory comment in `binding.go`; no code was changed.
- **`internal/jose`** adapts that earlier JOSE helper. Thumbprint structure ([RFC 7638](https://www.rfc-editor.org/rfc/rfc7638)) is unchanged. The additions are:
  - canonical base64url;
  - duplicate-rejecting JSON;
  - size bounds;
  - rejection of every private JWK member;
  - RSA 2048–4096 key bounds;
  - PS384.

  EdDSA and the signing helpers were removed.
- **`internal/native`** is a new implementation of Poppy 1.0 Company-side verification (the checks of spec §5.3, with local header checks done before any fetch). It covers:
  - `Poppy-Version`;
  - PS384 delegations;
  - multi-candidate JWKS;
  - signer evidence;
  - `htu` normalisation;
  - a bounded replay store;
  - restart quarantine.
- **`client/`** uses the upstream Poppy Company kit's `jose.ts` at test time from a verified, materialized upstream tree (see `UPSTREAM.md`). Upstream code is not copied into this repository.

## Packaging differences from the development tree

Internal package and command names are unchanged (the `p3` prefixes are historical).
- the module path;
- `scripts/rungo.sh`: public module download (`go list -deps -test`, `go.sum` enforced, `go mod verify`), then offline `-mod=readonly`, with caches under `.cache/go`;
- `test/interop/run-r2.sh`: repository-relative paths; verified upstream trees; an aggregate verdict against the accepted baseline; configuration keys of the accepted receiver; run-scoped cleanup;
- two Sandbox test files: synthetic identity and key fixtures in place of real ones;
- source comments and test names: references to the development directory layout and to internal review identifiers removed;
- two development-harness commands (a test relay and an administration tool) are not included;
- corrections made during pre-publication review, each with targeted tests, in native verification (failed-fetch backoff; delegation `iat` bounds and lifetime check), Session journal recovery, binding-service caller identification and socket defaults, the adapter's declaration and reply handling, and validity judged at commit. The current behaviour is described in `docs/security-contract.md` (§3, §8, §13, §15, §16) and `docs/architecture.md` (§2).

Apart from those corrections, no production behaviour was changed.

## Test-only material

- `internal/testpa` and `cmd/p3pki` generate **disposable** keys and a separate test CA at run time. The CA private key is held only in memory.
- When run through the included scripts, leaf and fixture private keys are written only under the ignored `state/` directory (key files 0600, directories 0700; certificates and public fixture files 0644).
- No production key, credential or DNSid identity is included or required.
