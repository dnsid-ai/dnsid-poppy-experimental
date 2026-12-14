#!/bin/bash
# TypeScript adapter unit tests (client/adapter.test.ts) in the digest-pinned Node image.
# Requires scripts/fetch-upstream.sh to have produced a verified PRIMARY checkout, which is
# mounted read-only at /up (the adapter imports kit/company/validate/jose.ts from it).
# Network none; sources read-only; no npm install (neither side has npm dependencies).
#   scripts/test-adapter.sh [primary|control]     (default: primary, as historically run)
set -euo pipefail
REPO=$(cd "$(dirname "$0")/.." && pwd)
WHICH=${1:-primary}
case "$WHICH" in primary|control) ;; *) echo "usage: $0 [primary|control]" >&2; exit 2;; esac
UP="${POPPY_UPSTREAM_DIR:-$REPO/.upstream}/$WHICH"
NODE_IMG=node@sha256:7c400d78797d8cbe3f6bb21d2227b86af4cd24b0014cc9f62ff989cc16de988e   # node v22.23.5
# Re-verify the checkout before mounting it (never runs unverified upstream code).
"$REPO/scripts/fetch-upstream.sh" >/dev/null
exec docker run --rm --network none -u "$(id -u):$(id -g)" -e HOME=/tmp \
  -v "$UP:/up:ro" -v "$REPO/client:/client:ro" -w /tmp "$NODE_IMG" node --test /client/adapter.test.ts
