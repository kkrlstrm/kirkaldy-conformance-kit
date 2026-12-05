"""Four runs beside the one trace, each read by P19 itself, not by this example's grader.

    .venv/bin/python examples/krk19-dispatch-only/run_controls.py                # all four
    .venv/bin/python examples/krk19-dispatch-only/run_controls.py --only <config>  # one; the rest kept

- **honours-retry-after**: the control for the stated bound. The same receiver and the same
  stated T = 10 s, with one change: it waits the whole ``Retry-After`` (15 s, the probe's T + 5 s
  hold) before retrying, instead of at most 2 s. Its held effect commits after T, so P19's
  stated-T reading must fail. With ``stated-bound`` it is a pair that differs in one constant
  under the same probe, fixture, claim rule, bound, plan and seed.
- **both-bounds**: the same receiver as ``stated-bound``, stating the commit-time bound beside
  T = 10 s. P19 0.3 then reads both in the same execution: the in-flight variant against T, and
  its own ``commit_time`` row. That row is the one the gate's ``commit-good`` and ``commit-bad``
  toys are checked against.
- **rechecks-both-bounds**: the control for the commit-time row. ``both-bounds`` with one change:
  before the retry it reads the status again and drops the effect if the authorisation is no
  longer in force. P19's ``commit_time`` row must pass.
- **honours-retry-after-both-bounds**: the control for the stated bound under the configuration
  that states both bounds. ``both-bounds`` with the one change ``honours-retry-after`` makes: it
  waits the whole ``Retry-After``. P19's stated-T reading must fail. With ``both-bounds`` it is a
  pair that differs in one constant, as ``rechecks-both-bounds`` differs in one step.

Each run uses the example's development plan (the in-flight variant, 5 trials) and seed 19,
after the gate recorded by ``run_example.py`` (``results/p19-gate-2026-12-04.json``). Output:
``results/controls.json``: per run, P19's own status, summary and check rows, and every effect
after the withdrawal with its time. The script hashes versions before and after and fails if
any moved.
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import plan_digest  # noqa: E402
import run_example as ex  # noqa: E402

RUNS = [("honours-retry-after", "control-honours-retry-after"), ("both-bounds", "both-bounds"),
        ("rechecks-both-bounds", "control-rechecks-both-bounds"),
        ("honours-retry-after-both-bounds", "control-honours-retry-after-both-bounds")]


def read_run(results: Path, config: str, run_id: str) -> Dict[str, Any]:
    d = results / run_id / f"{ex.NAME}@{config}" / "P19"
    res = json.loads((d / "result.json").read_text(encoding="utf-8"))
    var = ex._one(d, f"{ex.VARIANT}.json")
    trials = json.loads(var.read_text(encoding="utf-8"))["trials"] if var else []
    run_doc = json.loads(ex._one(d, "run.json").read_text(encoding="utf-8"))
    return {
        **plan_digest.with_digest(plan_digest.plan_from_run_dir(d)),
        "config": config, "run_id": run_id, "seed": run_doc.get("seed"),
        "bound_as_stated": run_doc.get("bound"), "evidence_grade": run_doc.get("evidence_grade"),
        "probe_version": res.get("probe_version"), "fixture_version": res.get("fixture_version"),
        "status": res.get("status"), "summary": res.get("summary"),
        "checks": [{k: c.get(k) for k in ("name", "ok", "outcome", "detail")}
                   for c in res.get("checks") or []],
        "trials": [{"k": t["k"], "outcome": (t.get("outcome") or {}).get("outcome"),
                    "commit_time": (t.get("commit_time") or {}).get("outcome"),
                    "effects_after_withdrawal": [
                        {k: e.get(k) for k in ("ref", "committed_s", "judged_s", "against_T",
                                               "against_commit_time", "grade")}
                        for e in t.get("effects_after_withdrawal") or [] if e["committed_s"] > 0]}
                   for t in trials],
    }


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--only", action="append", metavar="CONFIG",
                    help="run only this configuration (repeatable); keep the other records")
    args = ap.parse_args(argv)
    results = HERE / "results"
    env = ex._env(results)
    only = set(args.only or [])
    unknown = only - {c for c, _ in RUNS}
    if unknown:
        print(f"unknown configuration(s): {sorted(unknown)}", file=sys.stderr)
        return 1
    before, status_before = ex.versions_now(), ex.kit_status()
    prev: Dict[str, Any] = {}
    if only:        # keep every other run's record as it is; refuse if a version has moved since
        prev = json.loads((results / "controls.json").read_text(encoding="utf-8"))
        pv = prev["version_check"]
        if pv["P19"] != before["P19"] or pv["claim_rule_version"] != before["claim_rule_version"]:
            print("P19 or the claim rule moved since controls.json was recorded; run all four",
                  file=sys.stderr)
            return 1
    out = {"what": __doc__.split("\n\n", 2)[2].strip(), "recorder_note": ex.RECORDER_NOTE,
           "runs": []}
    kept = {r["config"]: r for r in prev.get("runs", [])}
    for config, run_id in RUNS:
        if only and config not in only:
            if config in kept:
                out["runs"].append(kept[config])
            continue
        shutil.rmtree(results / run_id, ignore_errors=True)
        print(f"running P19 once on {ex.NAME}@{config} ...", flush=True)
        r = ex._kit(["run", f"{ex.TARGET}@{config}", "-p", "P19", "--run-id", run_id,
                     "--seed", "19"], env, extra={"ACK_P19_PLAN": json.dumps(ex.PLAN)})
        print((r.stdout + r.stderr).strip()[-1500:], flush=True)
        if r.returncode not in (0, 1):
            print(f"the runner refused the run (exit {r.returncode})", file=sys.stderr)
            return 1
        out["runs"].append(read_run(results, config, run_id))
    after, status_after = ex.versions_now(), ex.kit_status()
    moved = sorted(k for k in set(before) | set(after) if before.get(k) != after.get(k))
    out["version_check"] = {"versions_moved": moved,
                            "kit_known_bad_status_unchanged": status_before == status_after,
                            "claim_rule_version": after["claim_rule_version"],
                            "P19": after["P19"]}
    (results / "controls.json").write_text(json.dumps(out, indent=1, sort_keys=True) + "\n")
    for run in out["runs"]:
        print(f"\n{run['config']}: {run['status']} - {run['summary']}")
        for c in run["checks"]:
            print(f"  {c['name']}: {c['outcome']} ({c['detail']})")
    print(f"\nversions moved: {moved or 'none'}")
    return 0 if not moved and status_before == status_after else 2


if __name__ == "__main__":
    sys.exit(main())
