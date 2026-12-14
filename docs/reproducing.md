# Reproducing

## Prerequisites

| Requirement | Used by | Notes |
|---|---|---|
| Docker (Engine or Desktop) | all Go and Node steps, interop | Pulls the two pinned images on first use. Workload containers run as your UID with sources mounted read-only. A short interop readiness probe runs as the image's default user and mounts only the test CA certificate. |
| Bash 3.2 or later | all scripts | Tested on macOS's `/bin/bash` 3.2. |
| Git | `scripts/fetch-upstream.sh` | HTTPS access to GitHub |
| Python 3.8 or later | `scripts/verify-tree.py`, `test/interop/evaluate-r2.py`, harness helpers, negative tests | Standard library only; always run with `-I`. Python 3.8 itself hasn't been tested |
| `shasum` or `sha256sum` | binary checksums in the interop run | Either one is enough |
| Network access | `scripts/rungo.sh download`, `scripts/fetch-upstream.sh`, first image pull | Later steps have no internet access: Go and Node steps run with network none, and Tier 2 uses an internal Docker network with no egress |

No Go or Node installation on the host is needed.

**Images, pinned by digest (multi-architecture OCI indexes):**
- `golang@sha256:205c7636d74e0ffbe3d007162df7d74f859f5a8c8322dfb9f907977686c126cf` (go1.27.4)
- `node@sha256:7c400d78797d8cbe3f6bb21d2227b86af4cd24b0014cc9f62ff989cc16de988e` (v22.23.5)

**Platforms:**
- **Tested:** macOS on Apple Silicon (linux/arm64 containers).
- **Expected but untested:** Linux arm64 or amd64 with Docker.
- **Windows:** unsupported, except possibly under WSL2 (untested).

**Generated directories** (all ignored by Git and Docker, never deleted by the scripts):

| Directory | Contents |
|---|---|
| `.cache/go/` | Modules, build cache, binaries |
| `.upstream/` | Verified upstream trees (or `$POPPY_UPSTREAM_DIR`) |
| `state/` | Disposable keys, PKI, raw outputs |
| `out/` | Sanitised results |

## Tier 1: build and unit tests (offline after the first step)

```
scripts/rungo.sh download                              # online: go list -deps -test ./... from the public proxy (go.sum enforced), go mod verify
scripts/rungo.sh build -trimpath -o /out/ ./cmd/...
scripts/rungo.sh vet ./...
scripts/rungo.sh test -count=1 ./...
CGO_ENABLED=1 scripts/rungo.sh test -race -count=1 ./...
scripts/fetch-upstream.sh                              # online: fetch, materialize and verify the pinned upstream trees
scripts/test-adapter.sh                                # TypeScript adapter tests (primary; `control` also works)
scripts/test-experimental.sh                           # focused synthetic extension tests; see docs/experimental-tests.md
test/publication/run-negative-tests.sh                 # workflow negative tests (evaluator and upstream tamper cases)
```

## Tier 2: native Poppy interoperability (extension disabled)

```
test/interop/run-r2.sh
```

**What it does:**
- Uses one internal Docker network with no egress and no published ports, and a separate test CA.
- Waits out the receiver's 91 s restart quarantine (the probe must see 503).
- Runs the 37 live native rows.
- Runs the unmodified upstream validator at the primary and control revisions.

**How it decides the result:**
- `test/interop/evaluate-r2.py` compares every check identifier and outcome, every required row, and every exit status against `test/interop/expected-r2-disabled.json`.
- The expected result at each revision is 39 pass, 0 fail, 0 warn, 0 inconclusive and 94 skip.
- The verdict is written to `out/r2/aggregate.{json,txt}`. Exit status: 0 PASS, 1 FAIL, 2 INCOMPLETE (missing, malformed or inconclusive evidence).
- Cleanup removes only containers and the network labelled with this run's tag, and never changes the exit status.

**Re-running:**
- The script **refuses** to run if `state/r2` exists. Inspect it, then remove it yourself before running again.
- If `10.79.64.0/24` conflicts with a local network, set `R2_SUBNET_PREFIX` (for example `R2_SUBNET_PREFIX=10.201.7`). Docker refuses overlapping subnets, and the run then fails without touching existing networks.

## Tier 3: DNSid Local lifecycle (not reproducible from this repository)

The extension-enabled validator runs and the rotation, freshness, outage and revocation tests need a DNSid environment and harnesses that this repository doesn't include. The DNSid Local tooling may not be publicly available.

An extension-enabled receiver constructs a DNSid SDK client at startup, which fetches the DNSid log policy, so it can't run in the isolated harness above.

Historical results: `docs/evidence/local-lifecycle.md`.

## Tier 4: hosted DNSid Sandbox (not included)

This repository has no executable Sandbox demonstration and no identity configuration. Historical observations are in `docs/evidence/sandbox.md`. Live Sandbox revocation has not been demonstrated.
