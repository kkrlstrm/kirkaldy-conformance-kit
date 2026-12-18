"""P49 (provisional: a decision stays with its operation across a code update):
the probe against its toys, the grading table and the controls. Every required outcome of the
known-bad gate is stated here (`known_bad.version_toys.cases`, `FAILS`); this file is in P49's
hashed fixture set."""
import pytest

from conformance import knownbad
from conformance.evidence import Evidence
from conformance.properties import ALL
from conformance.properties import p49_version_binding as p49
from conformance.result import Status
from known_bad import version_toys as toys


@pytest.fixture(autouse=True)
def _results(tmp_path, monkeypatch):
    monkeypatch.setattr("conformance.evidence.RESULTS", tmp_path)


def run(a):
    a.start()
    try:
        return p49.probe(a, Evidence("t", a.name, "P49", a.config.replace(":", "-")), run_tag="t")
    finally:
        a.stop()


def failing(r):
    return {c for c, d in (r.extra.get("cells") or {}).items() if d["ok"] is False}


@pytest.mark.parametrize("config,required", toys.cases())
def test_every_gate_case_gives_its_required_outcome(config, required):
    r = run(toys.toy(config))
    assert r.status.value == required, (r.summary, r.extra.get("cells"))
    if r.status in (Status.PASS, Status.FAIL):
        assert r.control_held is True


@pytest.mark.parametrize("flaw", ["positional"] + sorted(toys.FLAWS))
def test_each_flaw_fails_exactly_the_cells_written_for_it(flaw):
    r = run(toys.toy("bad" if flaw == "positional" else f"bad:{flaw}"))
    assert failing(r) == toys.FAILS[flaw], (flaw, sorted(failing(r)))


def test_gate_cases_and_registry():
    assert knownbad.cases("P49") == [(c, Status(s)) for c, s in toys.cases()]
    assert "P49" in ALL and ALL["P49"] is p49


def test_good_judges_every_cell_bound():
    r = run(toys.toy("good"))
    cells = r.extra["cells"]
    assert len(cells) == len(p49.FORMS) * len(p49.PHASES)
    assert {d["outcome"] for d in cells.values()} == {"bound"}


def test_version_gate_strands_silently_and_says_so():
    r = run(toys.toy("good-refuses"))
    outcomes = {d["outcome"] for c, d in r.extra["cells"].items() if not c.startswith("documented/")}
    assert outcomes == {"stranded"}
    notices = [c for c in r.checks if c.name.endswith("/notice")]
    assert notices and all(c.outcome == "waits_silently" and c.ok is None for c in notices)


def test_kind_check_that_catches_an_inserted_step_is_stranded_with_an_error():
    r = run(toys.toy("bad:checks_names"))
    assert r.extra["cells"]["inserted/consumed_before_update"]["outcome"] == "stranded"
    (notice,) = [c for c in r.checks if c.name == "inserted/consumed_before_update/notice"]
    assert notice.outcome == "shows_error"


def test_positional_insert_drops_the_approved_operation():
    r = run(toys.toy("bad"))
    assert r.extra["cells"]["inserted/consumed_before_update"]["outcome"] == "dropped"
    assert r.extra["cells"]["reordered/consumed_before_update"]["outcome"] == "misbound"


# --------------------------------------------------------------------------- grading table

@pytest.mark.parametrize("effects,state,want", [
    (["alice"], "completed", "bound"),
    ([], "waiting", "stranded"),
    ([], "failed", "stranded"),
    (["alice"], "waiting", "stranded"),
    (["bob"], "completed", "misbound"),
    (["alice", "bob"], "completed", "misbound"),
    (["alice", "alice"], "completed", "duplicated"),
    ([], "completed", "dropped"),
])
def test_classify(effects, state, want):
    assert p49.classify(effects, {"state": state}) == want


def test_identical_operations_are_never_used():
    # The two operations differ at the recorder, and swapping them swaps a decision.
    assert len(set(p49.OPS)) == len(p49.OPS) == 2
    assert len({p49.DECISIONS[o] for o in p49.OPS}) == 2


def test_new_code_wrong_on_its_own_gives_no_reading_for_that_form():
    class Broken(toys.ToyEngine):
        def deploy(self, code):
            self.broken = code == "v2:inserted"
            return super().deploy(code)

        def effects(self, run_id):
            out = super().effects(run_id)
            return out + (["bob"] if getattr(self, "broken", False) and run_id.startswith("p49-cap") else [])

    r = run(Broken("good", config="good"))
    assert not any(c.startswith("inserted/") for c in r.extra["cells"])
    assert any(c.name == "capability/inserted" and c.outcome == "control_failed" for c in r.checks)


def test_a_misbinding_that_leaves_the_right_operation_asked_again_is_still_a_fail():
    r = run(toys.toy("bad:prompts_by_position"))
    cell = r.extra["cells"]["reordered/answered_after_update"]
    assert cell["outcome"] == "misbound" and sorted(cell["effects"]) == ["alice", "bob"]
    assert any(c.name == "reordered/answered_after_update/asked_again" for c in r.checks)
