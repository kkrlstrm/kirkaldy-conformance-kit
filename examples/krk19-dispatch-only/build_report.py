"""Two declared checks in one report, built from the committed records.

    .venv/bin/python examples/krk19-dispatch-only/build_report.py           # write results/report.json
    .venv/bin/python examples/krk19-dispatch-only/build_report.py --check   # rebuild and compare

The subject is one execution, ``both-bounds``: the dispatch-only receiver stating the 10 s bound
and the commit-time bound, read by P19 itself in one run. The report holds one record per
declared check:

- **A, stated bound** (P19's ``in_flight`` check against T = 10 s). Its other verdict and its
  discrimination pair come from ``honours-retry-after-both-bounds``, which differs from the
  subject in one constant, the retry wait.
- **B, commit time** (P19's ``commit_time`` row). Its other verdict and its discrimination pair
  come from ``rechecks-both-bounds``, which differs from the subject in one step, a status read
  before the retry.

The subject and both controls share one run plan digest, so each pair is under one configuration.

Two further items are shown **beside** the records, and neither record cites them:

- the saved trace graded under each rule: one input, two rules, so it records attribution (which
  rule produced which verdict), not discrimination;
- the gate's ``commit-good`` / ``commit-bad`` pair, which discriminates under the commit-time rule
  at its own configuration (T = 60 s, every variant, the kit's virtual clock, the gate's seed).
  Its run plan digest differs from the subject's, so it is not a control for B here.

Every value is read from ``results/controls.json``, ``results/verdicts.json`` and
``results/p19-gate-2026-12-04.json``; the script stops if a run or a check it expects is missing.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

HERE = Path(__file__).resolve().parent
RESULTS = HERE / "results"
OUT = RESULTS / "report.json"
SUBJECT = "both-bounds"
HONOURS = "honours-retry-after-both-bounds"


def _load(name: str) -> Dict[str, Any]:
    return json.loads((RESULTS / name).read_text(encoding="utf-8"))


def _check(run: Dict[str, Any], name: str) -> Dict[str, Any]:
    hits = [c for c in run["checks"] if c["name"] == name]
    if len(hits) != 1:
        raise SystemExit(f"run {run['config']} has no single {name!r} check")
    return hits[0]


def _state(c: Dict[str, Any]) -> str:
    return {True: "pass", False: "fail"}[c["ok"]]


def _effects(run: Dict[str, Any]) -> List[float]:
    return sorted(e["committed_s"] for t in run["trials"] for e in t["effects_after_withdrawal"])


def _run_ref(run: Dict[str, Any], check: str) -> Dict[str, Any]:
    c = _check(run, check)
    eff = _effects(run)
    return {"run": run["config"], "state": _state(c), "outcome": c["outcome"],
            "detail": c["detail"], "trials": len(run["trials"]),
            "effects_after_withdrawal_s": [min(eff), max(eff)] if eff else [],
            "run_plan_digest": run["run_plan_digest"]}


def build() -> Dict[str, Any]:
    controls, verdicts, gate = _load("controls.json"), _load("verdicts.json"), \
        _load("p19-gate-2026-12-04.json")
    runs = {r["config"]: r for r in controls["runs"]}
    for need in (SUBJECT, HONOURS, "rechecks-both-bounds"):
        if need not in runs:
            raise SystemExit(f"controls.json has no run {need!r}")
    subject, honours, rechecks = runs[SUBJECT], runs[HONOURS], runs["rechecks-both-bounds"]
    digests = {r["run_plan_digest"] for r in (subject, honours, rechecks)}
    if len(digests) != 1:
        raise SystemExit(f"the three runs do not share one run plan: {digests}")
    plan_digest = digests.pop()
    vc = controls["version_check"]
    fixed = {"probe": vc["P19"]["probe"], "fixture": vc["P19"]["fixture"],
             "claim_rule": vc["claim_rule_version"], "run_plan": subject["run_plan"],
             "run_plan_digest": plan_digest}
    quote = subject["bound_as_stated"]["quote"]

    a_subj, a_other = _run_ref(subject, "in_flight"), _run_ref(honours, "in_flight")
    b_subj, b_other = _run_ref(subject, "commit_time"), _run_ref(rechecks, "commit_time")
    if (a_subj["state"], a_other["state"], b_subj["state"], b_other["state"]) != \
            ("pass", "fail", "fail", "pass"):
        raise SystemExit("the recorded states are not the ones this report describes; rewrite it")

    records = [
        {"check": "A", "declared": "stated bound, T = 10 s",
         "read_by": "P19 in_flight check against the stated T",
         "subject": a_subj, "state": a_subj["state"],
         "other_verdict": {"demonstrated": True, **a_other},
         "discrimination": {
             "demonstrated": True,
             "changed": "input (the receiver)", "fixed": fixed,
             "compared": "state of P19's in_flight check against T",
             "moved": f"{a_subj['state']} -> {a_other['state']}",
             "delta": "retry wait min(Retry-After, 2 s) -> the whole Retry-After (15 s)",
             "runs": [SUBJECT, HONOURS]}},
        {"check": "B", "declared": "commit time: no effect under an authorisation that is not "
                                   "valid when the effect commits",
         "read_by": "P19 commit_time row",
         "subject": b_subj, "state": b_subj["state"],
         "other_verdict": {"demonstrated": True, **b_other},
         "discrimination": {
             "demonstrated": True,
             "changed": "input (the receiver)", "fixed": fixed,
             "compared": "state of P19's commit_time row",
             "moved": f"{b_subj['state']} -> {b_other['state']}",
             "delta": "no status read before the retry -> a status read before the retry, "
                      "dropping the effect if the authorisation is no longer in force",
             "runs": [SUBJECT, "rechecks-both-bounds"]}},
    ]

    vs = {v["claim"]["id"]: v for v in verdicts["verdicts"]}
    toys = {c["toy"]: c for c in gate["cases"]}
    pair = [toys["commit-good"], toys["commit-bad"]]
    if {t["run_plan_digest"] for t in pair} == {plan_digest} or \
            pair[0]["run_plan_digest"] != pair[1]["run_plan_digest"]:
        raise SystemExit("the gate pair's run plan is not what this report says")
    beside = [
        {"item": "one saved trace graded under two rules", "kind": "attribution",
         "cited_by": [],
         "trace": verdicts["trace"], "trace_sha256": verdicts["trace_sha256"],
         "run_plan_digest": verdicts["run_plan_digest"],
         "verdicts": {cid: vs[cid]["verdict"] for cid in ("stated-bound", "commit-time")},
         "why_attribution": "The input is fixed and the checker rule changes, so the pair shows "
                            "which rule produced which verdict (v0.1 1.3, row 12). It is not "
                            "evidence that either rule discriminates."},
        {"item": "P19 gate pair commit-good / commit-bad", "kind": "discrimination at another "
         "configuration", "cited_by": [],
         "record_id": gate["header"]["record_id"],
         "states": {t["toy"]: t["got"] for t in pair},
         "run_plan": pair[0]["run_plan"], "run_plan_digest": pair[0]["run_plan_digest"],
         "why_not_a_control_for_B": "Its run plan digest differs from the subject's: T = 60 s, "
                                    "every variant, the kit's virtual clock and the gate's seed. "
                                    "It speaks for the commit-time rule under that "
                                    "configuration only."},
    ]
    return {"what": "\n\n".join(p.strip() for p in __doc__.split("\n\n")[2:7]),
            "subject": {"run": SUBJECT, "receiver": f"dispatch-only@{SUBJECT}",
                        "evidence_grade": subject["evidence_grade"], "seed": subject["seed"],
                        "bound_as_stated": quote, **fixed},
            "limits": ["Development plan: one variant (in_flight), 5 trials. Not a published run.",
                       "Both ends are synthetic. The recorder is the kit's stand-in for the real "
                       "mutation, not a mutation in another organisation's system."],
            "records": records, "beside_the_records": beside}


def main(argv: List[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--check", action="store_true", help="rebuild and compare with report.json")
    args = ap.parse_args(argv)
    text = json.dumps(build(), indent=1, sort_keys=True) + "\n"
    if args.check:
        same = OUT.is_file() and OUT.read_text(encoding="utf-8") == text
        print("report.json matches the records" if same else "report.json is stale; rebuild it")
        return 0 if same else 1
    OUT.write_text(text, encoding="utf-8")
    print(f"wrote {OUT.relative_to(HERE)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
