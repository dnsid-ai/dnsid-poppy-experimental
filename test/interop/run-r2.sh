#!/bin/bash
# Native interoperability: live native acceptance rows and the unmodified upstream Poppy
# Company validator (primary and control revisions), extension DISABLED configuration.
# Prerequisites: scripts/rungo.sh download ; scripts/fetch-upstream.sh (both verified).
# Exit status: the aggregate verdict of test/interop/evaluate-r2.py (0 PASS, 1 FAIL, 2 INCOMPLETE);
# any earlier error exits nonzero. Cleanup never masks the original status.
# Options (environment): R2_SUBNET_PREFIX=a.b.c (default 10.79.64) if that /24 conflicts locally.
# Isolated: one internal Docker network (no published ports, no egress),
# uniquely named containers, separate test CA, no host trust changes.
# Sources are mounted read-only. Teardown removes only what this run created.
set -euo pipefail

REPO=$(cd "$(dirname "$0")/../.." && pwd)
RUN=$REPO/state/r2                  # ignored; holds disposable keys, PKI, traces
EV=$REPO/out/r2                     # ignored; sanitized run evidence only
UPD=${POPPY_UPSTREAM_DIR:-$REPO/.upstream}
UP_PRIMARY=$UPD/primary             # verified by scripts/fetch-upstream.sh (upstream.lock)
UP_CONTROL=$UPD/control
for b in docker python3 git; do command -v "$b" >/dev/null || { echo "missing prerequisite: $b"; exit 2; }; done
"$REPO/scripts/fetch-upstream.sh" >/dev/null || { echo "upstream verification failed"; exit 2; }
lockval() { grep -E "^$1=" "$REPO/upstream.lock" | cut -d= -f2-; }
sha256() { if command -v shasum >/dev/null; then shasum -a 256 "$@"; else sha256sum "$@"; fi; }
GO_IMG=golang@sha256:205c7636d74e0ffbe3d007162df7d74f859f5a8c8322dfb9f907977686c126cf
NODE_IMG=node@sha256:7c400d78797d8cbe3f6bb21d2227b86af4cd24b0014cc9f62ff989cc16de988e
TAG=p3r2-$(date -u +%Y%m%d%H%M%S)
NET=$TAG-net
PFX=${R2_SUBNET_PREFIX:-10.79.64}
[[ "$PFX" =~ ^(10|172|192)\.[0-9]{1,3}\.[0-9]{1,3}$ ]] || { echo "R2_SUBNET_PREFIX must look like 10.79.64"; exit 2; }
SUBNET=$PFX.0/24 IP_RCV=$PFX.10 IP_AGENT=$PFX.11 IP_BAD=$PFX.12
U="$(id -u):$(id -g)"
C_RCV=$TAG-shop C_AGENT=$TAG-agent C_BAD=$TAG-badcert

log() { printf '%s %s\n' "$(date -u +%H:%M:%SZ)" "$*" | tee -a "$EV/run-log.txt"; }

[ -e "$RUN" ] && { echo "refusing: $RUN exists (remove it deliberately first)"; exit 2; }
mkdir -p "$EV" && rm -f "$EV/run-log.txt"
mkdir -p "$REPO/state" && mkdir -m 0700 "$RUN" && mkdir -m 0700 "$RUN"/{pki,fixtures,rcv,val-primary,val-control}
echo "$TAG" > "$EV/run-tag.txt"

snap() { # $1 = pre|post
  local d="$EV/$1"; mkdir -p "$d"
  docker ps -a --format '{{.ID}} {{.Names}} {{.Image}} {{.Status}}' | sed 's/ Up .*/ Up/; s/ Exited (\([0-9]*\)).*/ Exited(\1)/' | sort > "$d/containers.txt"
  docker network ls --format '{{.ID}} {{.Name}} {{.Driver}}' | sort > "$d/networks.txt"
  docker volume ls --format '{{.Name}}' | sort > "$d/volumes.txt"
  docker images --digests --format '{{.Repository}}@{{.Digest}} {{.ID}}' | sort > "$d/images.txt"
  (lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null | awk 'NR>1{print $9}' | sort -u) > "$d/listeners.txt" || true
}

cleanup() {
  set +e
  log "teardown: removing only $C_RCV $C_AGENT $C_BAD and $NET"
  for c in "$C_RCV" "$C_AGENT" "$C_BAD"; do
    [ "$(docker inspect -f '{{index .Config.Labels "p3.run"}}' "$c" 2>/dev/null)" = "$TAG" ] || continue
    docker logs "$c" > "$RUN/rcv/$c.log" 2>&1; docker rm -f "$c" >/dev/null
  done
  [ "$(docker network inspect -f '{{index .Labels "p3.run"}}' "$NET" 2>/dev/null)" = "$TAG" ] && docker network rm "$NET" >/dev/null
  snap post
  log "teardown done"
}
trap 'rc=$?; cleanup; exit $rc' EXIT

snap pre
log "tag $TAG"

# 1. Build static binaries (network none, GOPROXY=off, -mod=readonly; run `scripts/rungo.sh download` first).
log "build"
"$REPO/scripts/rungo.sh" build -trimpath -o /out/ ./cmd/p3receiver ./cmd/p3static ./cmd/p3pki ./cmd/p3client
BIN=$REPO/.cache/go/bin
( cd "$BIN" && sha256 p3receiver p3static p3pki p3client ) > "$EV/binaries.sha256"

gorun() { docker run --rm --network none -u "$U" -v "$BIN:/bin3:ro" "$@"; }

# 2. Separate test PKI (CA key never written to disk).
log "pki"
gorun -v "$RUN/pki:/pki" "$GO_IMG" /bin3/p3pki -dir /pki -leaf shop.p3.test -leaf agent.p3.test -leaf badcert.p3.test=other.p3.test

# 3. Disposable PA fixtures.
log "fixtures"
gorun -v "$RUN/fixtures:/fx" "$GO_IMG" /bin3/p3client setup -dir /fx -agent-base https://agent.p3.test -badcert-base https://badcert.p3.test

# 4. Validator test identities (one per revision), keygen offline.
for which in primary control; do
  up=$UP_PRIMARY; [ $which = control ] && up=$UP_CONTROL
  log "validator keygen ($which)"
  docker run --rm --network none -u "$U" -e HOME=/tmp -v "$up:/up:ro" -v "$RUN/val-$which:/work" -w /work "$NODE_IMG" \
    node /up/kit/company/validate/index.ts keygen --base-url "https://agent.p3.test/r2-$which" > "$EV/keygen-$which.txt" 2>&1
  # Host only the public documents; refuse if a private member appears.
  python3 -I - "$RUN/val-$which/.poppy" "$RUN/fixtures" "$which" <<'PY'
import json, os, shutil, sys
src, fx, which = sys.argv[1:]
jwks = json.load(open(os.path.join(src, "jwks.json")))
for k in jwks["keys"]:
    bad = {"d","p","q","dp","dq","qi","oth","k"} & set(k)
    assert not bad, "private member in validator jwks"
routes = json.load(open(os.path.join(fx, "routes.json")))
for f in ("agent.json", "jwks.json"):
    name = f"r2-{which}__{f}"
    shutil.copyfile(os.path.join(src, f), os.path.join(fx, "files", name))
    routes[f"/r2-{which}/{f}"] = "files/" + name
json.dump(routes, open(os.path.join(fx, "routes.json"), "w"), indent=1)
PY
done

# 5. Isolated network and services.
log "network $NET ($SUBNET, internal)"
docker network create --internal --subnet "$SUBNET" --label p3.run="$TAG" "$NET" >/dev/null
cat > "$RUN/rcv/config.json" <<JSON
{"organization_name":"Phase 3 Test Shop","domain":"shop.p3.test","origin":"https://shop.p3.test",
 "ca_file":"/pki/ca.pem","extension_enabled":false,
 "allow_private":{"agent.p3.test":["$IP_AGENT/32"],"badcert.p3.test":["$IP_BAD/32"]},
 "session_journal_file":"/state/sessions.jsonl","clock_state_file":"/state/clock.json"}
JSON
static() { # name ip alias cert
  docker run -d --name "$1" --label p3.run="$TAG" --network "$NET" --ip "$2" --network-alias "$3" -u "$U" \
    -v "$BIN:/bin3:ro" -v "$RUN/fixtures/files:/srv/files:ro" -v "$RUN/fixtures/routes.json:/srv/routes.json:ro" \
    -v "$RUN/pki/$4.crt:/tls/c.crt:ro" -v "$RUN/pki/$4.key:/tls/c.key:ro" \
    "$GO_IMG" /bin3/p3static -routes /srv/routes.json -cert /tls/c.crt -key /tls/c.key >/dev/null
}
static "$C_AGENT" "$IP_AGENT" agent.p3.test agent.p3.test
static "$C_BAD" "$IP_BAD" badcert.p3.test badcert.p3.test
log "receiver start"
docker run -d --name "$C_RCV" --label p3.run="$TAG" --network "$NET" --ip "$IP_RCV" --network-alias shop.p3.test -u "$U" \
  -v "$BIN:/bin3:ro" -v "$RUN/pki:/pki:ro" -v "$RUN/rcv:/state" \
  "$GO_IMG" /bin3/p3receiver -config /state/config.json -cert /pki/shop.p3.test.crt -key /pki/shop.p3.test.key -trace /state/trace.jsonl >/dev/null
START=$(date +%s)

client() { docker run --rm --network "$NET" -u "$U" -v "$BIN:/bin3:ro" -v "$RUN/fixtures:/fx:ro" -v "$RUN/pki/ca.pem:/ca.pem:ro" -v "$EV:/ev" "$GO_IMG" /bin3/p3client "$@"; }

# 6. Restart quarantine observed live (N29 live part).
READY=no
for i in $(seq 1 30); do
  if docker run --rm --network "$NET" -v "$RUN/pki/ca.pem:/ca.pem:ro" "$NODE_IMG" node -e '
    require("https").get("https://shop.p3.test/.well-known/poppy.json",{ca:require("fs").readFileSync("/ca.pem")},r=>process.exit(r.statusCode===200?0:1)).on("error",()=>process.exit(1))' 2>/dev/null; then READY=yes; break; fi
  sleep 1
done
log "readiness: $READY; quarantine probe at +$(( $(date +%s) - START ))s"
set +e; client quarantine -dir /fx -ca /ca.pem -origin https://shop.p3.test > "$EV/quarantine.json"; QX=$?; set -e
log "quarantine exit $QX: $(cat "$EV/quarantine.json")"

WAIT=$(( START + 93 - $(date +%s) )); [ $WAIT -gt 0 ] && { log "waiting ${WAIT}s for quarantine to end"; sleep $WAIT; }

# 7. Live native rows.
log "live rows"
set +e; client run -dir /fx -ca /ca.pem -origin https://shop.p3.test -extension disabled -out /ev/live-rows.json > "$EV/live-rows.txt" 2>&1; LX=$?; set -e
log "live rows exit $LX: $(tail -1 "$EV/live-rows.txt")"

# 8. R2: unmodified validator, primary then control.
for which in primary control; do
  up=$UP_PRIMARY; [ $which = control ] && up=$UP_CONTROL
  log "R2 validator ($which) $(lockval "$which.commit")"
  set +e
  docker run --rm --network "$NET" -u "$U" -e HOME=/tmp -e NODE_EXTRA_CA_CERTS=/ca.pem \
    -v "$up:/up:ro" -v "$RUN/val-$which:/work" -v "$RUN/pki/ca.pem:/ca.pem:ro" -w /work "$NODE_IMG" \
    node /up/kit/company/validate/index.ts check https://shop.p3.test \
      --probe https://shop.p3.test/api/ordinary --probe-session --allow-private-addresses --json \
      > "$RUN/val-$which/stdout.json" 2> "$RUN/val-$which/stderr.txt"
  VX=$?
  set -e
  echo "$VX" > "$RUN/val-$which/exit-code"
  log "R2 $which exit $VX"
done

echo "{\"quarantine\": $QX, \"live_rows\": $LX}" > "$EV/exit-codes.json"
cp "$RUN/rcv/trace.jsonl" "$RUN/rcv/trace.copy.jsonl" || true
# 9. Aggregate verdict against the accepted baseline (identifiers and outcomes, not counts alone).
set +e
python3 -I "$REPO/test/interop/evaluate-r2.py" "$REPO/test/interop/expected-r2-disabled.json" "$EV" "$RUN"; AX=$?
set -e
log "aggregate verdict exit $AX (see $EV/aggregate.txt)"
exit $AX
