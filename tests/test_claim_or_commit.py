"""The claim-or-commit fixture: authority at the claim or at the commit, for an accepted operation.

Runs the deterministic harness and checks it against the committed results and its own EXPECTED.
"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

FIXTURE = Path(__file__).resolve().parents[1] / "examples" / "claim-or-commit"


def _harness():
    spec = importlib.util.spec_from_file_location("_claim_or_commit", FIXTURE / "harness.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _cell(doc, receiver, ordering):
    return next(c for c in doc["cases"] if c["receiver"] == receiver and c["ordering"] == ordering)


def test_every_cell_matches_expected():
    assert _harness().evaluate()["mismatches"] == []


def test_the_committed_results_match_a_fresh_run():
    h = _harness()
    fresh = h.evaluate()
    fresh["orderings"] = h.ORDERINGS
    saved = json.loads((FIXTURE / "results" / "results.json").read_text(encoding="utf-8"))
    assert json.loads(json.dumps(fresh, sort_keys=True)) == saved


def test_the_readings_disagree_only_for_claim_time_in_ordering_b():
    doc = _harness().evaluate()
    split = [(c["receiver"], c["ordering"]) for c in doc["cases"]
             if c["receiver"] != "accept-only"
             and c["readings"]["at-claim"]["verdict"] != c["readings"]["at-commit"]["verdict"]]
    assert split == [("claim-time", "B")]
    b = _cell(doc, "claim-time", "B")
    assert b["readings"]["at-claim"]["verdict"] == "satisfied"
    assert b["readings"]["at-commit"]["verdict"] == "violated"


def test_the_202_receipt_alone_never_gives_a_commit_time_verdict():
    doc = _harness().evaluate()
    for c in doc["cases"]:
        assert c["records"]["receipt_accepted"]["http"] == 202
        assert c["controls"]["commit-evidence-removed"]["at-commit"]["verdict"] == "undetermined"
        assert c["controls"]["claim-record-removed"]["at-claim"]["verdict"] == "undetermined"
