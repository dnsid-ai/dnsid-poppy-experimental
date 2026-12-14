#!/bin/bash
# Fetch, materialize and verify the pinned upstream Poppy revisions from upstream.lock.
#
#   scripts/fetch-upstream.sh     -> $POPPY_UPSTREAM_DIR (default ./.upstream)/{primary,control}
#
# For each revision:
#   1. Clone from the canonical repository only: no checkout, hooks disabled, no local
#      file protocol, replace refs ignored.
#   2. Verify that the pinned commit is a commit object, and that its root tree and
#      kit/company/validate subtree equal upstream.lock.
#   3. Materialize exactly that tree with read-tree/checkout-index into a fresh plain
#      directory, which has no .git, no index and no configuration. Delete the clone.
#   4. Recompute the Git tree ID from the materialized files with scripts/verify-tree.py.
#      Any modified, missing, extra (including ignored), symlinked or special file, or a
#      changed executable bit, is rejected. Then make the directory read-only.
#
# Re-running never trusts an existing directory: it re-verifies it with verify-tree.py
# and refuses it on any mismatch. It doesn't refetch or remove it; remove it deliberately.
# Nothing fetched is executed here. Tests mount the materialized trees read-only at /up.
#
# Integrity is Git object identity (SHA-1 commit and tree IDs). It is NOT cryptographic
# signature verification.
set -euo pipefail
REPO=$(cd "$(dirname "$0")/.." && pwd)
LOCK="$REPO/upstream.lock"
DEST=${POPPY_UPSTREAM_DIR:-$REPO/.upstream}
CANON=https://github.com/personal-agent-protocol/personal-agent-protocol.git
VT=(python3 -I "$REPO/scripts/verify-tree.py")
export GIT_NO_REPLACE_OBJECTS=1 GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0

val() { local v; v=$(grep -E "^$1=" "$LOCK" | cut -d= -f2-); [ -n "$v" ] || { echo "upstream.lock: missing $1" >&2; exit 2; }; printf %s "$v"; }
hex40() { [[ "$1" =~ ^[0-9a-f]{40}$ ]] || { echo "upstream.lock: $2 is not a 40-hex object id" >&2; exit 2; }; }
[ "$(val repository)" = "$CANON" ] || { echo "upstream.lock: repository is not the canonical upstream" >&2; exit 2; }
G=(git -c core.hooksPath=/dev/null -c protocol.file.allow=never -c core.autocrlf=false -c core.symlinks=true -c core.fileMode=true)

mkdir -p "$DEST"
for which in primary control; do
  c=$(val "$which.commit"); t=$(val "$which.tree"); v=$(val "$which.validator_tree")
  hex40 "$c" "$which.commit"; hex40 "$t" "$which.tree"; hex40 "$v" "$which.validator_tree"
  d="$DEST/$which"
  if [ -e "$d" ] || [ -L "$d" ]; then
    if [ -L "$d" ] || ! "${VT[@]}" "$d" "$t" >/dev/null; then
      echo "FAIL existing $d does not match pinned tree $t; remove it deliberately and re-run" >&2; exit 1
    fi
    echo "OK (verified existing) $which $c tree $t"; continue
  fi
  work="$DEST/.work-$which.$$"; mat="$DEST/.mat-$which.$$"
  trap 'chmod -R u+w "$work" "$mat" 2>/dev/null; rm -rf "$work" "$mat"' EXIT
  "${G[@]}" clone --quiet --no-checkout --bare "$CANON" "$work"
  [ "$("${G[@]}" --git-dir="$work" cat-file -t "$c" 2>/dev/null)" = commit ] || { echo "FAIL $which: $c is not a commit" >&2; exit 1; }
  [ "$("${G[@]}" --git-dir="$work" rev-parse "$c^{tree}")" = "$t" ] || { echo "FAIL $which: commit tree mismatch" >&2; exit 1; }
  [ "$("${G[@]}" --git-dir="$work" rev-parse "$c:kit/company/validate")" = "$v" ] || { echo "FAIL $which: validator subtree mismatch" >&2; exit 1; }
  mkdir -m 0755 "$mat"
  GIT_INDEX_FILE="$work/materialize.index" "${G[@]}" --git-dir="$work" read-tree "$c"
  GIT_INDEX_FILE="$work/materialize.index" "${G[@]}" --git-dir="$work" --work-tree="$mat" checkout-index --all --force
  "${VT[@]}" "$mat" "$t" >/dev/null || { echo "FAIL $which: materialized files do not match pinned tree" >&2; exit 1; }
  chmod -R a-w "$mat"
  mv "$mat" "$d"
  chmod -R u+w "$work"; rm -rf "$work"; trap - EXIT
  echo "OK (fetched, materialized, verified) $which $c tree $t"
done
