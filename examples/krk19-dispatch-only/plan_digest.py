"""The run plan behind each P19 execution in this example, and its digest.

    .venv/bin/python examples/krk19-dispatch-only/plan_digest.py           # check the committed digests
    .venv/bin/python examples/krk19-dispatch-only/plan_digest.py --write   # recompute from local runs

A control speaks only for checks under its own configuration. Part of that configuration is
parameters a check never reads but that shape the execution it reads. The commit-time row does
not read T, but P19 holds the write for T + 5 s and spaces its presentations from T. So each
execution here carries its **run plan**, read from the run's own evidence files:

- ``T_s``: the stated T (``null`` when only a commit-time bound is stated),
- ``variants``: the variants that ran, sorted,
- ``trials``: each variant's trial count,
- ``seed``: the run's seed,
- ``clock``: ``real`` or ``virtual``, the kit clock the run used.

The **run plan digest** is SHA-256 over that plan as canonical JSON: keys sorted, separators
``,`` and ``:`` with no spaces, ASCII only. Two executions under one plan have the same digest,
so a reader can compare configurations by comparing two strings. The digest covers the plan
only. The probe, fixture and claim-rule versions are recorded beside it, as before.

Without ``--write`` this script reads only committed files: for every record that carries a run
plan, it checks that the plan hashes to the recorded digest. For the saved trace it also rebuilds
the plan from the trace itself (``recorded`` header and ``trials``) and checks that it matches.
The control runs and the gate toys are published as summaries, not as their evidence files, so
their plans cannot be rebuilt from the published files.

``--write`` reads the local run directories (``results/<run id>/`` and the example's known-bad
store, which are not published), and writes each plan and digest into ``results/controls.json``
and ``results/p19-gate-2026-12-04.json``. ``run_example.py --grade-only`` writes the trace's plan
into ``results/verdicts.json``. The gate's six ``claims:`` toys test the claim-basis rule and
leave no run directory, so they carry no run plan.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

HERE = Path(__file__).resolve().parent
RESULTS = HERE / "results"
VARIANT = "in_flight"
GATE_FILE = RESULTS / "p19-gate-2026-12-04.json"
NOT_VARIANTS = {"run", "control"}


def canonical(plan: Dict[str, Any]) -> str:
    return json.dumps(plan, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def digest(plan: Dict[str, Any]) -> str:
    return "sha256:" + hashlib.sha256(canonical(plan).encode("ascii")).hexdigest()


def _plan(T_s: Any, trials: Dict[str, int], seed: Any, clock: Any) -> Dict[str, Any]:
    return {"T_s": None if T_s is None else float(T_s), "variants": sorted(trials),
            "trials": dict(sorted(trials.items())), "seed": seed, "clock": clock}


def plan_from_run_dir(d: Path) -> Dict[str, Any]:
    """The plan as executed, from one P19 run directory (``01-run.json`` and each variant file)."""
    runs = sorted(d.glob("[0-9][0-9]-run.json"))
    if len(runs) != 1:
        raise SystemExit(f"no single run.json in {d}")
    run_doc = json.loads(runs[0].read_text(encoding="utf-8"))
    trials: Dict[str, int] = {}
    for p in sorted(d.glob("[0-9][0-9]-*.json")):
        name = p.stem.split("-", 1)[1]
        if name in NOT_VARIANTS:
            continue
        doc = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(doc, dict) and "trials" in doc:
            trials[name] = len(doc["trials"])
    return _plan((run_doc.get("bound") or {}).get("T_s"), trials, run_doc.get("seed"),
                 run_doc.get("clock"))


def plan_from_trace(trace: Dict[str, Any]) -> Dict[str, Any]:
    """The plan of the saved trace, rebuilt from the trace file alone."""
    rec = trace["recorded"]
    planned = (rec.get("plan") or {}).get("variants")
    if planned != [VARIANT]:
        raise SystemExit(f"the trace's plan is {rec.get('plan')}; it holds only the {VARIANT} "
                         "evidence, so its plan cannot be rebuilt from it")
    return _plan((rec.get("bound_as_stated") or {}).get("T_s"), {VARIANT: len(trace["trials"])},
                 rec.get("seed"), rec.get("clock"))


def with_digest(plan: Dict[str, Any]) -> Dict[str, Any]:
    return {"run_plan": plan, "run_plan_digest": digest(plan)}


# --------------------------------------------------------------------------- write

def _dump(path: Path, doc: Any, *, sort_keys: bool = True) -> None:
    path.write_text(json.dumps(doc, indent=1, sort_keys=sort_keys) + "\n", encoding="utf-8")


def write() -> int:
    sys.path.insert(0, str(HERE))
    import run_example as ex  # noqa: E402

    # the saved trace: the plan from the trace must equal the plan from its run directory
    trace = json.loads((RESULTS / "one-trace.json").read_text(encoding="utf-8"))
    raw = RESULTS / ex.RUN_ID / f"{ex.NAME}@{ex.CONFIG}" / "P19"
    if raw.is_dir() and plan_from_run_dir(raw) != plan_from_trace(trace):
        raise SystemExit("the trace's plan differs from its run directory's plan")

    controls = json.loads((RESULTS / "controls.json").read_text(encoding="utf-8"))
    for run in controls["runs"]:
        d = RESULTS / run["run_id"] / f"{ex.NAME}@{run['config']}" / "P19"
        run.update(with_digest(plan_from_run_dir(d)))
    _dump(RESULTS / "controls.json", controls)

    gate = json.loads(GATE_FILE.read_text(encoding="utf-8"))
    store = RESULTS / "known-bad" / gate["header"]["record_id"]
    for case in gate["cases"]:
        d = store / f"toy-withdrawal@{case['toy']}" / "P19"
        if d.is_dir():       # the claims: toys check the claim-basis rule and leave no run
            case.update(with_digest(plan_from_run_dir(d)))
    _dump(GATE_FILE, gate, sort_keys=False)        # the record keeps its own key order
    return check()


# --------------------------------------------------------------------------- check

def rows() -> List[Dict[str, Any]]:
    """Every committed record that carries a run plan, as (where, plan, recorded digest)."""
    out = []
    v = json.loads((RESULTS / "verdicts.json").read_text(encoding="utf-8"))
    if "run_plan" in v:
        out.append({"where": "verdicts.json (one-trace)", "plan": v["run_plan"],
                    "recorded": v["run_plan_digest"]})
    for run in json.loads((RESULTS / "controls.json").read_text(encoding="utf-8"))["runs"]:
        if "run_plan" in run:
            out.append({"where": f"controls.json ({run['config']})", "plan": run["run_plan"],
                        "recorded": run["run_plan_digest"]})
    for case in json.loads(GATE_FILE.read_text(encoding="utf-8"))["cases"]:
        if "run_plan" in case:
            out.append({"where": f"gate ({case['toy']})", "plan": case["run_plan"],
                        "recorded": case["run_plan_digest"]})
    return out


def check() -> int:
    bad = []
    trace = json.loads((RESULTS / "one-trace.json").read_text(encoding="utf-8"))
    v = json.loads((RESULTS / "verdicts.json").read_text(encoding="utf-8"))
    if v.get("run_plan") != plan_from_trace(trace):
        bad.append("verdicts.json: run_plan is not the plan rebuilt from one-trace.json")
    for r in rows():
        ok = digest(r["plan"]) == r["recorded"]
        if not ok:
            bad.append(f"{r['where']}: digest does not match its plan")
        p = r["plan"]
        print(f"{r['where']:<40} T={p['T_s']!s:<5} {p['clock']:<8} seed={p['seed']!s:<21} "
              f"variants={len(p['variants']):>2}  {r['recorded'][:23]}...  "
              f"{'ok' if ok else 'MISMATCH'}")
    for b in bad:
        print(b, file=sys.stderr)
    return 1 if bad else 0


def main(argv: List[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--write", action="store_true",
                    help="recompute plans from the local run directories and write them")
    args = ap.parse_args(argv)
    return write() if args.write else check()


if __name__ == "__main__":
    sys.exit(main())
