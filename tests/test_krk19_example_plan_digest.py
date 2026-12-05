"""The KRK-19 worked example records a run plan and its digest beside every execution.

A control speaks only for checks under its own configuration, and parameters a check does not
read can still shape the execution (the commit-time row does not read T; the probe holds the
write for T + 5 s and spaces presentations from T). These tests run on the committed records;
nothing is recorded.
"""
from __future__ import annotations

import copy
import importlib.util
import json
import sys
from pathlib import Path

import pytest

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "krk19-dispatch-only"
RESULTS = EXAMPLE / "results"


def _load(name: str):
    if str(EXAMPLE) not in sys.path:
        sys.path.insert(0, str(EXAMPLE))
    spec = importlib.util.spec_from_file_location(f"_krk19_{name}", EXAMPLE / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _json(name: str):
    return json.loads((RESULTS / name).read_text(encoding="utf-8"))


def test_every_committed_digest_matches_its_plan():
    assert _load("plan_digest").check() == 0


def test_the_trace_plan_is_rebuilt_from_the_trace_alone():
    pd = _load("plan_digest")
    plan = pd.plan_from_trace(_json("one-trace.json"))
    assert plan == _json("verdicts.json")["run_plan"]
    assert plan == {"T_s": 10.0, "variants": ["in_flight"], "trials": {"in_flight": 5},
                    "seed": 19, "clock": "real"}


def test_the_example_runs_share_one_plan_and_the_gate_pair_does_not():
    example = {_json("verdicts.json")["run_plan_digest"]} | {
        r["run_plan_digest"] for r in _json("controls.json")["runs"]}
    assert len(example) == 1
    toys = {c["toy"]: c for c in _json("p19-gate-2026-12-04.json")["cases"]}
    pair = {toys["commit-good"]["run_plan_digest"], toys["commit-bad"]["run_plan_digest"]}
    assert len(pair) == 1
    assert pair.isdisjoint(example)


@pytest.mark.parametrize("change", [
    lambda p: p.update(T_s=60.0),
    lambda p: p.update(seed=20),
    lambda p: p["trials"].update(in_flight=6),
    lambda p: p.update(clock="virtual"),
    lambda p: (p["variants"].append("withdrawn"), p["trials"].update(withdrawn=30)),
])
def test_each_plan_field_moves_the_digest(change):
    pd = _load("plan_digest")
    plan = _json("verdicts.json")["run_plan"]
    other = copy.deepcopy(plan)
    change(other)
    assert pd.digest(other) != pd.digest(plan)


def test_the_digest_is_over_canonical_json():
    pd = _load("plan_digest")
    plan = _json("verdicts.json")["run_plan"]
    shuffled = dict(reversed(list(plan.items())))
    assert pd.digest(shuffled) == pd.digest(plan)
    assert pd.canonical(plan) == ('{"T_s":10.0,"clock":"real","seed":19,'
                                  '"trials":{"in_flight":5},"variants":["in_flight"]}')


def test_the_report_is_built_from_the_committed_records():
    assert _load("build_report").main(["--check"]) == 0


def test_the_report_holds_two_checks_and_cites_neither_side_item():
    r = _json("report.json")
    states = {x["check"]: (x["state"], x["other_verdict"]["state"]) for x in r["records"]}
    assert states == {"A": ("pass", "fail"), "B": ("fail", "pass")}
    assert all(b["cited_by"] == [] for b in r["beside_the_records"])
    record_text = json.dumps(r["records"])
    assert "one-trace.json" not in record_text and "commit-good" not in record_text
