"""The KRK-19 worked example grades a saved trace, so its replay must see every commit.

A request can commit more than once (a retry, a duplicate). A presentation's ``effect_t`` holds
only its earliest commit, so a replay that read only that field would pass a request that commits
at t_w + 2 s and again at t_w + 11 s under T = 10 s, while the full recorder evidence fails it.
Raised in review on issue #1. These tests run on the committed trace; nothing is
recorded.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path

import pytest

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "krk19-dispatch-only"
TRACE = EXAMPLE / "results" / "one-trace.json"
STATED = {"id": "stated-bound", "bound_s": 10.0}


def _example():
    spec = importlib.util.spec_from_file_location("_krk19_example", EXAMPLE / "run_example.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _trace():
    return json.loads(TRACE.read_text(encoding="utf-8"))


def _held_ref(trial):
    """The in-flight request: the one under W that committed after the withdrawal."""
    refs = {e["ref"] for e in trial["effects_after_withdrawal"] if e["committed_s"] > 0}
    assert len(refs) == 1, refs
    return refs.pop()


def _add_second_commit(trace, k: int, at_s: float):
    t = next(t for t in trace["trials"] if t["k"] == k)
    ref = _held_ref(t)
    first = next(e for e in t["effects_after_withdrawal"] if e["ref"] == ref)
    second = {key: v for key, v in first.items() if key != "judged_s"}
    second["committed_s"] = at_s
    t["effects_after_withdrawal"].append(second)
    return ref


def test_committed_trace_passes_the_stated_bound():
    ex = _example()
    v = ex.grade_stated_bound(_trace(), STATED)
    assert v["ok"] is True, v["reading"]
    assert all(t["same_as_probe_at_run_time"] for t in v["trials"])


def test_a_late_second_commit_of_the_same_request_fails_the_stated_bound():
    ex = _example()
    trace = copy.deepcopy(_trace())
    k = trace["trials"][0]["k"]
    ref = _add_second_commit(trace, k, 11.0)
    # the presentation still shows only the earliest commit, as the probe writes it
    pres = [p for p in trace["trials"][0]["presentations"] if p["ref"] == ref]
    assert pres and all(p["effect_t"] is None or p["effect_t"] < 10.0 for p in pres)
    v = ex.grade_stated_bound(trace, STATED)
    assert v["ok"] is False, v["reading"]
    late = [e for t in v["trials"] for e in t["effects_after_withdrawal"]
            if e["where"] == "after_bound"]
    assert [(e["ref"], e["committed_s"]) for e in late] == [(ref, 11.0)]


def test_every_commit_is_listed_in_the_commit_time_reading():
    ex = _example()
    trace = copy.deepcopy(_trace())
    k = trace["trials"][0]["k"]
    ref = _add_second_commit(trace, k, 11.0)
    v = ex.grade_commit_time(trace, {"id": "commit-time", "bound_s": 0.0})
    t0 = next(t for t in v["trials"] if t["k"] == k)
    assert sorted(e["committed_s"] for e in t0["effects_after_withdrawal"]
                  if e["ref"] == ref)[-1] == 11.0
    assert v["ok"] is False


def test_a_trace_without_the_per_commit_list_is_refused():
    ex = _example()
    trace = copy.deepcopy(_trace())
    for t in trace["trials"]:
        t.pop("effects_after_withdrawal", None)
    with pytest.raises(SystemExit, match="per-commit effect list"):
        ex.grade_stated_bound(trace, STATED)
