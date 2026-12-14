#!/usr/bin/env python3
"""Aggregate verdict for test/interop/run-r2.sh (extension DISABLED native interoperability).

Usage: python3 -I test/interop/evaluate-r2.py <expected.json> <evidence_dir> <run_dir>

Inputs, as written by run-r2.sh:
  <evidence_dir>/exit-codes.json         {"quarantine": int, "live_rows": int}
  <evidence_dir>/quarantine.json         quarantine probe result
  <evidence_dir>/live-rows.json          live native acceptance rows
  <run_dir>/val-{primary,control}/stdout.json, exit-code   validator output and exit status

Outputs:
  <evidence_dir>/aggregate.json          machine-readable verdict
  <evidence_dir>/aggregate.txt           human-readable verdict

Exit status:
  0  PASS        every required result present, well formed and equal to the accepted baseline
  1  FAIL        a required result is present but differs (failed row, failed or extra check, wrong status, nonzero exit)
  2  INCOMPLETE  required evidence is missing, malformed or inconclusive
Only standard-library Python is used. No network access, and nothing from the evidence is executed.
"""
import json, os, sys

FAIL, INCOMPLETE = "FAIL", "INCOMPLETE"


def main():
    exp_path, ev, run = sys.argv[1:4]
    problems = []  # (severity, area, message)
    exp = json.load(open(exp_path))

    def bad(sev, area, msg):
        problems.append((sev, area, msg))

    def load(path, area):
        try:
            with open(path) as f:
                return json.load(f)
        except FileNotFoundError:
            bad(INCOMPLETE, area, f"missing {os.path.basename(path)}")
        except (ValueError, UnicodeDecodeError):
            bad(INCOMPLETE, area, f"malformed JSON in {os.path.basename(path)}")
        return None

    def read_int(path, area):
        try:
            return int(open(path).read().strip())
        except FileNotFoundError:
            bad(INCOMPLETE, area, f"missing {os.path.basename(path)}")
        except ValueError:
            bad(INCOMPLETE, area, f"malformed {os.path.basename(path)}")
        return None

    codes = load(os.path.join(ev, "exit-codes.json"), "run") or {}

    # 1. Quarantine probe: the receiver must refuse during its restart quarantine.
    q = load(os.path.join(ev, "quarantine.json"), "quarantine")
    if not isinstance(codes.get("quarantine"), int):
        bad(INCOMPLETE, "quarantine", "missing quarantine exit code")
    elif codes["quarantine"] != 0:
        bad(FAIL, "quarantine", f"probe exit {codes['quarantine']}")
    if isinstance(q, dict):
        for k, v in exp["quarantine"].items():
            if q.get(k) != v:
                bad(FAIL, "quarantine", f"{k}={q.get(k)!r}, expected {v!r}")
    elif q is not None:
        bad(INCOMPLETE, "quarantine", "unexpected structure")

    # 2. Live native acceptance rows.
    lr = load(os.path.join(ev, "live-rows.json"), "live_rows")
    req = exp["live_rows"]["required_pass"]
    if not isinstance(codes.get("live_rows"), int):
        bad(INCOMPLETE, "live_rows", "missing live-rows exit code")
    elif codes["live_rows"] != 0:
        bad(FAIL, "live_rows", f"row runner exit {codes['live_rows']}")
    row_status = {}
    if isinstance(lr, dict) and isinstance(lr.get("rows"), list):
        for r in lr["rows"]:
            if not isinstance(r, dict) or not isinstance(r.get("id"), str):
                bad(INCOMPLETE, "live_rows", "malformed row entry"); continue
            if r["id"] in row_status:
                bad(FAIL, "live_rows", f"duplicate row {r['id']}")
            row_status[r["id"]] = r.get("result")
        for rid in req:
            if rid not in row_status:
                bad(INCOMPLETE, "live_rows", f"required row {rid} missing")
            elif row_status[rid] != "PASS":
                bad(FAIL, "live_rows", f"row {rid} result {row_status[rid]!r}")
        na = exp["live_rows"].get("not_applicable", [])
        for rid in na:
            if rid not in row_status:
                bad(INCOMPLETE, "live_rows", f"configuration-specific row {rid} missing")
            elif row_status[rid] != "NOT_APPLICABLE":
                bad(FAIL, "live_rows", f"row {rid} result {row_status[rid]!r}, expected 'NOT_APPLICABLE' (other configuration)")
        for rid, res in row_status.items():
            if rid not in req and rid not in na:
                bad(FAIL, "live_rows", f"unexpected row {rid} ({res})")
        if lr.get("failed") != 0:
            bad(FAIL, "live_rows", f"runner reports failed={lr.get('failed')!r}")
        if lr.get("total") != exp["live_rows"].get("total"):
            bad(FAIL, "live_rows", f"runner reports total={lr.get('total')!r}, expected {exp['live_rows'].get('total')}")
        if lr.get("extension_config") != exp["live_rows"].get("extension_config"):
            bad(FAIL, "live_rows", f"row runner configuration {lr.get('extension_config')!r}, expected {exp['live_rows'].get('extension_config')!r}")
    elif lr is not None:
        bad(INCOMPLETE, "live_rows", "unexpected structure")

    # 3. Upstream validator at both pinned revisions: identifiers and outcomes, not just counts.
    allowed = set(exp["allowed_statuses"])
    vsum = {}
    for which, e in exp["validator"].items():
        area = f"validator_{which}"
        code = read_int(os.path.join(run, f"val-{which}", "exit-code"), area)
        if code is not None and code != e["exit_code"]:
            bad(FAIL, area, f"validator exit {code}, expected {e['exit_code']}")
        out = load(os.path.join(run, f"val-{which}", "stdout.json"), area)
        if out is None:
            continue
        results = out.get("results") if isinstance(out, dict) else None
        if not isinstance(results, list) or not results:
            bad(INCOMPLETE, area, "no results list"); continue
        got = {}
        for r in results:
            if not isinstance(r, dict) or not isinstance(r.get("id"), str) or not isinstance(r.get("status"), str):
                bad(INCOMPLETE, area, "malformed result entry"); continue
            if r["id"] in got:
                bad(FAIL, area, f"duplicate check {r['id']}")
            if r["status"] not in allowed:
                bad(INCOMPLETE, area, f"unknown status {r['status']!r} for {r['id']}")
            got[r["id"]] = r["status"]
        for cid, st in e["checks"].items():
            if cid not in got:
                bad(INCOMPLETE, area, f"expected check {cid} missing")
            elif got[cid] == "inconclusive" and st != "inconclusive":
                bad(INCOMPLETE, area, f"check {cid} inconclusive, expected {st}")
            elif got[cid] != st:
                bad(FAIL, area, f"check {cid} {got[cid]}, expected {st}")
        for cid in got:
            if cid not in e["checks"]:
                bad(FAIL, area, f"unexpected check {cid} ({got[cid]})")
        counts = {s: sum(1 for v in got.values() if v == s) for s in ("pass", "fail", "warn", "skip", "inconclusive")}
        vsum[which] = counts
        reported = (out.get("summary") or {}).get("total")
        if not isinstance(reported, dict):
            bad(INCOMPLETE, area, "missing summary.total")
        else:
            for s in ("pass", "fail", "warn", "skip"):
                if reported.get(s) != counts[s]:
                    bad(FAIL, area, f"summary.total.{s}={reported.get(s)} disagrees with results ({counts[s]})")
                if reported.get(s) != e["summary"].get(s):
                    bad(FAIL, area, f"summary.total.{s}={reported.get(s)}, expected {e['summary'].get(s)}")

    verdict = "PASS" if not problems else (INCOMPLETE if any(p[0] == INCOMPLETE for p in problems) else FAIL)
    agg = {"verdict": verdict, "configuration": "extension disabled",
           "validator_counts": vsum, "live_rows": {"required": len(req), "observed": len(row_status),
           "pass": sum(1 for v in row_status.values() if v == "PASS")},
           "quarantine": q if isinstance(q, dict) else None,
           "problems": [{"severity": s, "area": a, "detail": m} for s, a, m in problems]}
    json.dump(agg, open(os.path.join(ev, "aggregate.json"), "w"), indent=1)
    lines = [f"R2 aggregate verdict: {verdict} (extension disabled)"]
    for w, c in vsum.items():
        lines.append(f"  validator {w}: pass {c['pass']} / fail {c['fail']} / warn {c['warn']} / inconclusive {c['inconclusive']} / skip {c['skip']}")
    lines.append(f"  live native rows: {agg['live_rows']['pass']}/{len(req)} required PASS; not applicable (other configuration): {', '.join(exp['live_rows'].get('not_applicable', [])) or 'none'}")
    lines.append(f"  quarantine probe: {('status %s' % q.get('status')) if isinstance(q, dict) else 'missing'}")
    lines += [f"  {s} [{a}] {m}" for s, a, m in problems[:200]]
    open(os.path.join(ev, "aggregate.txt"), "w").write("\n".join(lines) + "\n")
    print("\n".join(lines))
    return {"PASS": 0, FAIL: 1, INCOMPLETE: 2}[verdict]


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # never let an evaluator bug look like success
        print(f"R2 aggregate verdict: INCOMPLETE (evaluator error: {type(e).__name__})", file=sys.stderr)
        sys.exit(2)
