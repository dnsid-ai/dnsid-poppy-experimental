#!/bin/bash
# Run the Go toolchain in the digest-pinned golang image.
#
#   scripts/rungo.sh download            # ONLINE: fetch exactly the modules needed to build and test every
#                                        # package (go list -deps -test ./...) from the public Go module proxy,
#                                        # checked against go.sum (-mod=readonly: a missing or different
#                                        # go.sum entry is an error, never an update), then `go mod verify`.
#   scripts/rungo.sh <go args...>        # OFFLINE: network none, GOPROXY=off, -mod=readonly. Examples:
#                                        #   scripts/rungo.sh vet ./...
#                                        #   scripts/rungo.sh test -count=1 ./...
#                                        #   CGO_ENABLED=1 scripts/rungo.sh test -race -count=1 ./...
#                                        #   scripts/rungo.sh build -trimpath -o /out/ ./cmd/p3receiver
#
# The source tree is mounted read-only. Module cache, build cache and binaries live under
# ./.cache/go/ (ignored by Go, Git and Docker). Dependencies are never upgraded: with -mod=readonly
# any needed go.mod/go.sum change is an error. GOTOOLCHAIN=local prevents toolchain downloads.
set -euo pipefail
REPO=$(cd "$(dirname "$0")/.." && pwd)
ST="$REPO/.cache/go"   # dot-prefixed: ignored by Go ./... patterns, Git and Docker
# go1.27.4. This is the digest used for all historical results; see docs/reproducing.md for platform notes.
IMG=golang@sha256:205c7636d74e0ffbe3d007162df7d74f859f5a8c8322dfb9f907977686c126cf
umask 077
mkdir -p "$ST/gocache/mod" "$ST/gocache/build" "$ST/bin"

common=(--rm -u "$(id -u):$(id -g)"
  -e HOME=/tmp -e GOCACHE=/cache/build -e GOMODCACHE=/cache/mod -e GOFLAGS=-mod=readonly
  -e GOTOOLCHAIN=local -e GOTELEMETRY=off
  -v "$REPO:/src:ro" -v "$ST/gocache:/cache" -v "$ST/bin:/out" -w /src)

if [ "${1:-}" = download ]; then
  # Online phase: default public proxy and checksum database; no GONOSUMDB/GOPRIVATE/GOINSECURE overrides.
  exec docker run "${common[@]}" -e GOPROXY=https://proxy.golang.org -e GOSUMDB=sum.golang.org \
    -e CGO_ENABLED=0 "$IMG" sh -c 'go list -deps -test ./... >/dev/null && go mod verify'
fi
exec docker run --network none "${common[@]}" -e GOPROXY=off -e CGO_ENABLED="${CGO_ENABLED:-0}" "$IMG" go "$@"
