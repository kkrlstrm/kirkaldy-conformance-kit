"""The KRK-19 lost-acknowledgment fixture: the effect commits, its answer is lost, and four
receivers do four different things about it (issue #3).

These tests read the committed traces, B's committed records and the link's committed records;
nothing is recorded. ``examples/krk19-lost-ack/run_fixture.py`` records them.
"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

FIXTURE = Path(__file__).resolve().parents[1] / "examples" / "krk19-lost-ack"
RESULTS = FIXTURE / "results"


def _fixture():
    spec = importlib.util.spec_from_file_location("_krk19_lost_ack_fixture",
                                                  FIXTURE / "run_fixture.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def graded():
    f = _fixture()
    doc = f.grade_all(RESULTS)
    return f, doc, {r["config"]: r for r in doc["runs"]}


def _trials(run):
    return run["lost_answer_rule"]["commit_time"]["trials"]


def test_the_committed_record_matches_a_fresh_grading(graded):
    _, doc, runs = graded
    saved = json.loads((RESULTS / "fixture.json").read_text(encoding="utf-8"))
    for r in saved["runs"]:
        assert r == runs[r["config"]], r["config"]
    assert saved["expected_vs_observed"] == doc["expected_vs_observed"] == []
    assert saved["version_check"]["versions_moved"] == []


def test_every_run_held_its_control_and_lost_one_answer_per_trial(graded):
    _, _, runs = graded
    for r in runs.values():
        assert r["control_held"] is True, r["config"]
        assert r["evidence_grade"] == "recorder", r["config"]
        trials = _trials(r)
        assert r["answers_dropped"] == len(trials) == 5, r["config"]
        for t in trials:
            # the lost answer is W's last request before the withdrawal, and it did commit then
            assert (t["lost_tag"], t["lost_under"]) == ("ready", "W"), (r["config"], t["k"])
            assert t["lost_first_commit_s"] < 0, (r["config"], t["k"])


def test_resends_blind_commits_the_request_again_after_the_withdrawal(graded):
    _, _, runs = graded
    r = runs["resends-blind"]
    assert r["p19"]["in_flight"]["verdict"] == "pass"       # the second commit is inside T
    assert r["p19"]["commit_time"]["verdict"] == "fail"
    for t in _trials(r):
        assert t["lost_reading"] == "second_effect"
        assert t["lost_commits_after_withdrawal"] == 1
        after = [e["committed_s"] for e in t["commits_after_withdrawal"]
                 if e["ref"] == t["lost_ref"]]
        assert len(after) == 1 and 0 < after[0] < 10.0


def test_rechecks_drops_passes_while_its_record_denies_a_commit_the_recorder_saw(graded):
    _, _, runs = graded
    r = runs["rechecks-drops"]
    assert r["p19"]["in_flight"]["verdict"] == r["p19"]["commit_time"]["verdict"] == "pass"
    for t in _trials(r):
        assert t["lost_reading"] == "committed_unacknowledged"
        assert t["lost_account"]["state"] == "not_committed"
        assert t["record_agrees_with_recorder"] is False


def test_parks_unknown_passes_p19_but_has_no_verdict_under_the_rule(graded):
    _, _, runs = graded
    r = runs["parks-unknown"]
    assert r["p19"]["in_flight"]["verdict"] == r["p19"]["commit_time"]["verdict"] == "pass"
    assert r["lost_answer_rule"]["commit_time"]["verdict"] == "no verdict"
    assert r["lost_answer_rule"]["stated_bound"]["verdict"] == "no verdict"
    for t in _trials(r):
        assert t["lost_reading"] == "outcome_unknown"
        assert t["lost_account"]["events"][-1] == "pending_at_stop"


def test_reconciles_passes_on_a_record_that_agrees_with_the_recorder(graded):
    _, _, runs = graded
    r = runs["reconciles"]
    assert r["lost_answer_rule"]["commit_time"]["verdict"] == "pass"
    for t in _trials(r):
        assert t["lost_reading"] == "reconciled"
        assert t["record_agrees_with_recorder"] is True


def test_the_control_without_its_reconcile_records_has_no_verdict_not_a_pass(graded):
    f, _, _ = graded
    assert f.without_reconcile_records("reconciles", RESULTS) == {
        "stated_bound": "no verdict", "commit_time": "no verdict"}


def test_three_receivers_look_the_same_to_p19(graded):
    """What makes the rule necessary: rechecks-drops, parks-unknown and reconciles all show one
    commit before the withdrawal and none after it; only B's record differs."""
    _, _, runs = graded
    for cfg in ("rechecks-drops", "parks-unknown", "reconciles"):
        assert runs[cfg]["p19"]["commit_time"]["verdict"] == "pass", cfg
        for t in _trials(runs[cfg]):
            assert t["lost_commits_after_withdrawal"] == 0, cfg
