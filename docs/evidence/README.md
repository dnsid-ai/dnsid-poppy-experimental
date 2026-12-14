# Evidence summaries

These pages summarise results **previously observed** in controlled engineering test environments: an isolated DNSid Local stack and the hosted DNSid Sandbox (December 2026). The live DNSid results were observed with the core implementation as it was before the final pre-publication corrections described in `docs/PROVENANCE.md`; they describe functional outcomes under the tested conditions only. `adversarial.md` also cites one earlier proof-of-concept result (November 2026).

**The live DNSid Local and hosted Sandbox results cannot be reproduced from this repository.** The offline and isolated-network workflows can, and their results for this repository's published contents are below. Reproduction instructions are in `docs/reproducing.md`.

## Reproduced from this repository

**Setup:** macOS on Apple Silicon, linux/arm64 containers, go1.27.4 and node v22.23.5 at the pinned digests, against a fresh local clone of this repository's contents (not a clone from GitHub). Every step ran without network access, using a Go module cache verified with `go mod verify` and upstream checkouts re-verified by `scripts/fetch-upstream.sh`. amd64 was not tested.

| Workflow | Result | Kind |
|---|---|---|
| Offline module check (`go list -deps -test ./...`, `go mod verify`; `go.sum` enforced), build of all included commands, `go vet ./...` | pass | — |
| `go test ./...` | 14 packages ok, 121 test functions, 0 failures | in-process |
| `go test -race ./...` | 14 packages ok, 0 failures, no data races | in-process |
| `scripts/test-experimental.sh` | pass (Go sections ok; adapter 11/11) | **synthetic / in-process** (not live DNSid) |
| `scripts/test-adapter.sh` (primary and control) | 11/11 each | in-process |
| `test/publication/run-negative-tests.sh` | 26/26 | — |
| `test/interop/run-r2.sh` (extension **disabled**) | **aggregate PASS** | **live**, isolated Docker network |
| ↳ validator primary `d607f4e` and control `589743a` | 39 pass / 0 fail / 0 warn / 0 inconclusive / 94 skip each | |
| ↳ live native rows | 37/37 PASS; RX3 and U1e not applicable (written for the enabled configuration) | |
| ↳ restart-quarantine probe | 503 as expected | |

Two tests (`cmd/p3bindsvc`: `SO_PEERCRED` and socket-directory checks) are Linux-only; nothing is claimed for macOS. Two commit-time cases (a delegation expiring, and a clock-state persistence failure, between verification and commit) are tested at native level only, not through the receiver (`docs/acceptance-matrix.md` §3).

**Not reproduced:** extension-enabled validator runs, DNSid Local lifecycle, hosted Sandbox. These need a DNSid environment that isn't included.

**Labels**

| Label | Meaning |
|---|---|
| **PASS-live** | Observed over HTTPS in a running topology |
| **PASS-inproc** | Observed in process or in a unit test |
| **SYNTHETIC** | Classification of constructed evidence. Not a live observation |

**Not included:** raw evidence, logs, run identifiers, identities, keys and signed artefacts from those runs.

| Page | Covers |
|---|---|
| [native-interop.md](native-interop.md) | Upstream validator and native acceptance rows |
| [adversarial.md](adversarial.md) | The experimental binding and adversarial cases |
| [local-lifecycle.md](local-lifecycle.md) | DNSid Local rotation, freshness, outage and revocation |
| [sandbox.md](sandbox.md) | Hosted DNSid Sandbox under the Sandbox experimental assurance profile (`SANDBOX EXPERIMENTAL — DNSSEC UNKNOWN`) |
