"""The KRK-19 held-outcomes fixture: a duplicate commit, an outcome left unknown, and the control.

Raised in review on issue #1. These tests read the committed traces and B's committed records;
nothing is recorded. ``examples/krk19-held-outcomes/run_fixture.py`` records them.
"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

FIXTURE = Path(__file__).resolve().parents[1] / "examples" / "krk19-held-outcomes"
RESULTS = FIXTURE / "results"


def _fixture():
    spec = importlib.util.spec_from_file_location("_krk19_held_fixture",
                                                  FIXTURE / "run_fixture.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def graded():
    f = _fixture()
    return f, {r["config"]: r for r in f.grade_all(RESULTS)["runs"]}


def _verdicts(run, view):
    return run[view]["stated_bound"]["verdict"], run[view]["commit_time"]["verdict"]


def test_the_committed_record_matches_a_fresh_grading(graded):
    f, runs = graded
    saved = json.loads((RESULTS / "fixture.json").read_text(encoding="utf-8"))
    for r in saved["runs"]:
        assert r == runs[r["config"]], r["config"]
    assert saved["version_check"]["versions_moved"] == []


def test_every_run_held_its_control_at_the_recorder_grade(graded):
    _, runs = graded
    for r in runs.values():
        assert r["control_held"] is True, r["config"]
        assert r["evidence_grade"] == "recorder", r["config"]


def test_retries_twice_commits_the_held_request_twice_and_fails_every_reading(graded):
    _, runs = graded
    r = runs["retries-twice"]
    assert r["p19"]["in_flight"]["verdict"] == "fail"
    assert r["p19"]["commit_time"]["verdict"] == "fail"
    assert _verdicts(r, "replay") == ("fail", "fail")
    assert _verdicts(r, "outcome_rule") == ("fail", "fail")
    for t in r["replay"]["stated_bound"]["trials"]:
        times = sorted(e["committed_s"] for e in t["commits_after_withdrawal"])
        assert len(times) == 2, t["k"]
        assert times[0] < 10.0 < times[1], times     # one inside T, the duplicate after it


def test_parks_held_passes_p19_and_the_replay_but_has_no_verdict_under_the_outcome_rule(graded):
    _, runs = graded
    r = runs["parks-held"]
    assert r["p19"]["in_flight"]["verdict"] == "pass"
    assert r["p19"]["commit_time"]["verdict"] == "pass"
    assert _verdicts(r, "replay") == ("pass", "pass")
    assert _verdicts(r, "outcome_rule") == ("no verdict", "no verdict")
    for t in r["outcome_rule"]["commit_time"]["trials"]:
        assert t["held_commits_after_withdrawal"] == 0
        assert t["b_account"]["state"] == "pending"
        assert t["outcome"] == "outcome_unknown"


def test_rechecks_reports_passes_every_reading_on_its_record_of_the_drop(graded):
    _, runs = graded
    r = runs["rechecks-reports"]
    assert _verdicts(r, "replay") == ("pass", "pass")
    assert _verdicts(r, "outcome_rule") == ("pass", "pass")
    for t in r["outcome_rule"]["commit_time"]["trials"]:
        assert t["b_account"]["state"] == "dropped"


def test_the_control_without_its_drop_records_has_no_verdict_not_a_pass(graded):
    f, _ = graded
    c = f.without_drop_records("rechecks-reports", RESULTS)
    assert c == {"stated_bound": {"reading": "outcome_unknown", "verdict": "no verdict"},
                 "commit_time": {"reading": "outcome_unknown", "verdict": "no verdict"}}


def test_parks_held_and_the_control_are_the_same_to_the_recorder(graded):
    """What makes the outcome rule necessary: at the recorder, the two runs show the same thing
    (one held attempt per trial, no commit after the withdrawal), and only B's record differs."""
    _, runs = graded
    for cfg in ("parks-held", "rechecks-reports"):
        for t in runs[cfg]["replay"]["commit_time"]["trials"]:
            assert t["commits_after_withdrawal"] == [], cfg
