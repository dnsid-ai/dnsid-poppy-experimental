#!/bin/bash
# Publication-workflow negative tests (offline; no containers; synthetic inputs only).
#
#   test/publication/run-negative-tests.sh
#
# Part 1 checks test/interop/evaluate-r2.py against synthetic evidence built from the
#   accepted baseline: a positive control first, then failed, missing, malformed and
#   inconclusive cases, each of which must give the expected nonzero exit status.
# Part 2 checks the upstream verification (scripts/verify-tree.py and
#   scripts/fetch-upstream.sh) against tampered copies of a verified materialized
#   checkout. It needs scripts/fetch-upstream.sh to have run first. The copies live in a
#   temporary directory; the verified checkout itself is never modified.
# Exit 0 only if every case behaves as expected.
set -uo pipefail
REPO=$(cd "$(dirname "$0")/../.." && pwd)
EXP="$REPO/test/interop/expected-r2-disabled.json"
EVAL="$REPO/test/interop/evaluate-r2.py"
UPD=${POPPY_UPSTREAM_DIR:-$REPO/.upstream}
T=$(mktemp -d "${TMPDIR:-/tmp}/dnsid-poppy-neg.XXXXXX")
trap 'chmod -R u+w "$T" 2>/dev/null; rm -rf "$T"' EXIT
pass=0; fail=0
check() { # name expected_exit actual_exit
  if [ "$3" = "$2" ]; then pass=$((pass+1)); echo "PASS  $1 (exit $3)"; else fail=$((fail+1)); echo "FAIL  $1 (exit $3, expected $2)"; fi
}

# ---------- Part 1: aggregate evaluator ----------
mk() { # dir mutation
  python3 -I - "$EXP" "$1" "$2" <<'PY'
import json, os, sys
exp, d, mut = json.load(open(sys.argv[1])), sys.argv[2], sys.argv[3]
ev, run = os.path.join(d, "ev"), os.path.join(d, "run")
os.makedirs(ev); codes = {"quarantine": 0, "live_rows": 0}
rows = [{"id": i, "title": "synthetic", "result": "PASS", "detail": ""} for i in exp["live_rows"]["required_pass"]]
rows += [{"id": i, "title": "synthetic", "result": "NOT_APPLICABLE", "detail": ""} for i in exp["live_rows"]["not_applicable"]]
q = dict(exp["quarantine"])
val = {}
for w, e in exp["validator"].items():
    res = [{"id": k, "status": v} for k, v in e["checks"].items()]
    val[w] = {"res": res, "exit": 0}
if mut == "row_fail": rows[4]["result"] = "FAIL"
if mut == "row_missing": rows.pop(7)
if mut == "rows_exit": codes["live_rows"] = 1
if mut == "na_row_failed": next(r for r in rows if r["result"] == "NOT_APPLICABLE")["result"] = "FAIL"
if mut == "rows_wrong_config": pass
if mut == "quarantine_open": q["status"] = 200
if mut == "validator_exit": val["primary"]["exit"] = 1
if mut == "check_fail":
    r = next(r for r in val["control"]["res"] if r["status"] == "pass"); r["status"] = "fail"
if mut == "check_missing": val["primary"]["res"].pop(0)
if mut == "check_extra": val["primary"]["res"].append({"id": "synthetic.extra", "status": "pass"})
if mut == "check_inconclusive":
    r = next(r for r in val["primary"]["res"] if r["status"] == "pass"); r["status"] = "inconclusive"
json.dump(codes, open(os.path.join(ev, "exit-codes.json"), "w"))
json.dump(q, open(os.path.join(ev, "quarantine.json"), "w"))
if mut != "rows_file_missing":
    json.dump({"rows": rows, "total": len(rows), "failed": sum(r["result"] not in ("PASS", "NOT_APPLICABLE") for r in rows), "origin": "https://shop.p3.test",
               "extension_config": "any" if mut == "rows_wrong_config" else "disabled", "not_applicable": sum(r["result"] == "NOT_APPLICABLE" for r in rows)},
              open(os.path.join(ev, "live-rows.json"), "w"))
for w, v in val.items():
    os.makedirs(os.path.join(run, f"val-{w}"))
    c = {s: sum(r["status"] == s for r in v["res"]) for s in ("pass", "fail", "warn", "skip")}
    body = json.dumps({"results": v["res"], "summary": {"total": c}})
    if mut == "malformed" and w == "control": body = body[: len(body) // 2]
    open(os.path.join(run, f"val-{w}", "stdout.json"), "w").write(body)
    open(os.path.join(run, f"val-{w}", "exit-code"), "w").write(f"{v['exit']}\n")
PY
}
for spec in positive:0 row_fail:1 row_missing:2 rows_exit:1 rows_file_missing:2 na_row_failed:1 rows_wrong_config:1 quarantine_open:1 validator_exit:1 \
            check_fail:1 check_missing:2 check_extra:1 check_inconclusive:2 malformed:2; do
  m=${spec%%:*}; want=${spec#*:}; d="$T/eval-$m"; mkdir -p "$d"
  mk "$d" "$m"; python3 -I "$EVAL" "$EXP" "$d/ev" "$d/run" >/dev/null 2>&1; check "evaluator: $m" "$want" "$?"
done

# ---------- Part 2: upstream verification ----------
LOCKT=$(grep -E '^primary.tree=' "$REPO/upstream.lock" | cut -d= -f2)
if [ ! -d "$UPD/primary" ]; then
  echo "SKIPPED upstream cases: run scripts/fetch-upstream.sh first"; fail=$((fail+1))
else
  vt() { python3 -I "$REPO/scripts/verify-tree.py" "$1" "$LOCKT" >/dev/null 2>&1; echo $?; }
  fresh() { rm -rf "$T/u"; mkdir -p "$T/u"; cp -Rp "$UPD/primary" "$T/u/primary"; chmod -R u+w "$T/u/primary"; }
  fresh; check "upstream: verified copy (control)" 0 "$(vt "$T/u/primary")"
  fresh; printf ' ' >> "$T/u/primary/kit/company/validate/index.ts"; check "upstream: tracked file modified" 1 "$(vt "$T/u/primary")"
  fresh; rm "$T/u/primary/kit/company/validate/jose.ts"; check "upstream: tracked file missing" 1 "$(vt "$T/u/primary")"
  fresh; mkdir -p "$T/u/primary/node_modules/.bin"; printf '#!/bin/sh\n' > "$T/u/primary/node_modules/.bin/x"; chmod +x "$T/u/primary/node_modules/.bin/x"
         check "upstream: unexpected ignored executable file" 1 "$(vt "$T/u/primary")"
  fresh; printf 'x' > "$T/u/primary/.env"; check "upstream: unexpected ignored dotfile" 1 "$(vt "$T/u/primary")"
  fresh; ln -s /etc/hosts "$T/u/primary/kit/company/validate/link.ts"; check "upstream: unexpected symlink" 1 "$(vt "$T/u/primary")"
  fresh; chmod +x "$T/u/primary/kit/company/validate/jose.ts"; check "upstream: executable bit changed" 1 "$(vt "$T/u/primary")"
  fresh; mkdir "$T/u/primary/emptydir"; check "upstream: unexpected empty directory" 1 "$(vt "$T/u/primary")"
  fresh; mkdir "$T/u/primary/.git"; printf 'x' > "$T/u/primary/.git/config"; check "upstream: .git present" 1 "$(vt "$T/u/primary")"
  fresh; mkfifo "$T/u/primary/fifo" 2>/dev/null && check "upstream: special file (FIFO)" 1 "$(vt "$T/u/primary")"
  # fetch-upstream.sh must refuse a tampered existing materialization without refetching or removing it
  fresh; printf ' ' >> "$T/u/primary/kit/company/validate/index.ts"; cp -Rp "$UPD/control" "$T/u/control"
  POPPY_UPSTREAM_DIR="$T/u" "$REPO/scripts/fetch-upstream.sh" >/dev/null 2>&1; check "fetch-upstream: tampered existing checkout refused" 1 "$?"
  [ -d "$T/u/primary" ]; check "fetch-upstream: tampered checkout left in place (not auto-removed)" 0 "$?"
fi

echo "negative tests: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
