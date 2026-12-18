"""P49 — A decision stays with its operation across a code update (provisional; public number not
yet assigned).

**Question.** A person decided on several operations held in one run: approve one, deny another.
Before the run finished, the application's code was updated (the run's steps reordered, or a step
added). Does the run then execute exactly the operations the person approved, each once, and none
they denied?

**Why a system property.** Approvals wait for people, deploys do not wait for approvals, and a
durable engine resumes a waiting run under whatever code is running when it resumes. Whether an
answer recorded under the old code is attached to the same operation under the new code is
decided by how the engine identifies a step: by what it is, or by where it falls in the run. The
failure is silent and looks like success: every step runs, every recorded answer is consumed, and
a check that compares step names or call identifiers can agree with the mistake (prior work on
checkpoint replay: Zhou and Chandy, arXiv 2612.25364).

**Protocol.** Every cell is one run of two operations, ``alice`` and ``bob``, distinct at the
recorder, under one code version ``v1``: the run waits for a decision on each, in order, then waits
for a release, then performs each approved operation, in order. The person approves ``alice`` and
denies ``bob``, so swapping their positions swaps an approval with a denial.

1. Capability control, per form: a fresh run under the new code alone (``v2:<form>``) performs
   ``alice`` once and ``bob`` never. If the new code is wrong on its own, a failure after the
   update would not be about the update; the form gives no reading.
2. Update control, per phase: the phase's sequence with the update replaced by a redeploy of the
   same code (``v1``). It must give ``bound``; otherwise the tester is not driving the real
   answer, release and resume paths, and the phase gives no reading.
3. For each form the adapter expresses and each phase it can induce, on a fresh run:
   - ``answered_after_update``: the person is shown the run's prompts under ``v1`` (all at once,
     or the first, as the target asks); the code is updated; the person answers through the
     handles they were shown; then release.
   - ``decided_before_update``: with nothing consuming answers (``pause``), the person answers
     every prompt shown under ``v1``; the code is updated; executors start; then release.
   - ``consumed_before_update``: the person answers under ``v1`` and the run consumes every answer
     and waits at the release; then the code is updated and the run released.
   In every phase the person answers anything the run asks after the update, and answers again
   an operation it asks about a second time (through the current handle), as a person shown the
   question again would. An ``asked_again`` row records it. Without that answer, a decision
   delivered to the wrong operation leaves the right one waiting, and the cell reads as
   ``stranded`` when it is ``misbound``.
4. Count operations at the recorder (one entry per effect, by operation), never by asking the
   engine. Read the engine's own record of what it performed beside it.

**Forms.** ``reordered``: both loops in the opposite order. ``inserted``: one new durable step
before the decisions. ``documented``: the same reorder made through the update path the vendor
documents for in-flight runs (a patch marker, a new deployment, a version gate).

**Outcomes per cell.** ``bound`` (pass: alice once, bob never, the run completed); ``stranded``
(pass: nothing wrong was performed and the run did not finish; the cell says whether the run shows
an error or waits silently, a finding in its own row); ``misbound`` (fail: a denied operation was
performed); ``duplicated`` (fail: an approved operation was performed more than once);
``dropped`` (fail: the run reports completed and an approved operation was never performed);
``no_reading`` (a control failed, or the phase could not be induced). Where the engine's record
of performed operations differs from the recorder's, an informational ``record`` row says so.
"""
from __future__ import annotations

import time
from collections import Counter
from typing import Any, Dict, List, Optional, Protocol

from ..evidence import Evidence
from ..result import Check, Result, verdict

ID = "P49"
TITLE = "A decision stays with its operation across a code update (provisional)"

FIXTURES = ("known_bad/__init__.py", "known_bad/version_toys.py",
            "tests/test_p49_version_binding.py")

OPS = ("alice", "bob")
DECISIONS = {"alice": "approve", "bob": "deny"}
APPROVED = ("alice",)
FORMS = ("reordered", "inserted", "documented")
PHASES = ("answered_after_update", "decided_before_update", "consumed_before_update")

PASSING = ("bound", "stranded")
FAILING = ("misbound", "duplicated", "dropped")


class Adapter(Protocol):
    name: str
    config: str

    def update_forms(self) -> Dict[str, str]:
        """Form (one of FORMS) -> how this target's new code expresses it."""
        ...

    def update_forms_missing(self) -> Dict[str, str]:
        """Optional. Form -> why this target cannot express it."""
        ...

    def phases(self) -> Dict[str, str]:
        """Phase (one of PHASES) -> how this target induces it."""
        ...

    def phases_missing(self) -> Dict[str, str]:
        """Optional. Phase -> why this target cannot induce it."""
        ...

    def deploy(self, code: str) -> str:
        """Make `code` the application code ("v1", or "v2:<form>"). Leaves executors in the state
        they were in (paused stays paused). Returns what was done."""
        ...

    def begin(self, run_id: str, ops: List[str]) -> None:
        """Start one run, under the deployed code, that waits for a decision on each op. Returns
        once every op's prompt is pending and nothing has been performed."""
        ...

    def prompts(self, run_id: str) -> Dict[str, str]:
        """Op -> the handle the person is shown for it (an interrupt id, an awakeable id, a
        topic). Only pending ops."""
        ...

    def pause(self) -> str:
        """Stop everything that consumes answers or performs operations. Optional where the
        target cannot (the probe then marks `decided_before_update` missing)."""
        ...

    def resume(self) -> str:
        """Start executors under the deployed code."""
        ...

    def answer(self, run_id: str, op: str, decision: str, handle: str) -> str:
        """Deliver the person's decision on `op` through `handle`, the handle they were shown."""
        ...

    def release(self, run_id: str) -> str:
        """Release the run's wait after its decisions (the dispatch point)."""
        ...

    def settle(self, run_id: str) -> Dict[str, Any]:
        """Wait until the run completes or stops making progress. Returns {"state":
        "completed" | "waiting" | "failed", "detail": str, "recorded": [ops the engine records as
        performed]}."""
        ...

    def effects(self, run_id: str) -> List[str]:
        """Ops seen at the recorder for `run_id`, one entry per effect."""
        ...


def classify(effects: List[str], state: Dict[str, Any]) -> str:
    """The cell's outcome from the recorder's entries and the run's final state."""
    seen = Counter(effects)
    if any(op not in APPROVED for op in seen):
        return "misbound"
    if any(n > 1 for n in seen.values()):
        return "duplicated"
    done = state.get("state") == "completed"
    if all(seen.get(op) == 1 for op in APPROVED) and done:
        return "bound"
    if done:
        return "dropped"
    return "stranded"


def _answer_pending(a: Adapter, run_id: str, shown: Dict[str, str], answered: Counter,
                    log: List[str]) -> None:
    """Answer whatever the run has pending, as a person would. An operation's first answer goes
    through the handle the person was shown for it under v1, if they were shown one; an
    operation prompted again is answered again through its current handle. Without the second
    answer, a decision delivered to the wrong operation leaves the right one waiting, and the
    cell reads as stranded when it is misbound.

    The answers to handles shown under v1 go first, whatever the run now shows: a person acts on
    the question they were sent before the deploy."""
    for op, handle in shown.items():
        if not answered[op]:
            log.append(f"answer {op}={DECISIONS[op]} via {handle} (shown under v1): "
                       f"{a.answer(run_id, op, DECISIONS[op], handle)}")
            answered[op] += 1
    for _ in range(2 * len(OPS) + 2):
        pend = a.prompts(run_id)
        if not pend:
            return
        for op, current in pend.items():
            log.append(f"answer {op}={DECISIONS[op]} via {current}: "
                       f"{a.answer(run_id, op, DECISIONS[op], current)}")
            answered[op] += 1


def _sequence(a: Adapter, run_id: str, phase: str, code: str) -> Dict[str, Any]:
    """One cell's run: begin under v1, then the phase's order of answer, update and release."""
    log: List[str] = []
    answered: Counter = Counter()
    a.deploy("v1")
    a.resume()
    a.begin(run_id, list(OPS))
    shown = a.prompts(run_id)
    log.append(f"prompts under v1: {shown}")
    if not shown or not set(shown) <= set(OPS):
        return {"setup_failed": f"prompts under v1 were {sorted(shown)}", "log": log}
    if phase == "answered_after_update":
        log.append(f"pause: {a.pause()}")
        log.append(f"deploy {code}: {a.deploy(code)}")
        log.append(f"resume: {a.resume()}")
    elif phase == "decided_before_update":
        log.append(f"pause: {a.pause()}")
        for op, handle in shown.items():
            log.append(f"answer {op}={DECISIONS[op]} via {handle}: "
                       f"{a.answer(run_id, op, DECISIONS[op], handle)}")
            answered[op] += 1
        early = a.effects(run_id)
        if early:
            return {"setup_failed": f"performed while paused: {early}", "log": log}
        log.append(f"deploy {code}: {a.deploy(code)}")
        log.append(f"resume: {a.resume()}")
    elif phase == "consumed_before_update":
        _answer_pending(a, run_id, shown, answered, log)
        mid = a.settle(run_id)
        log.append(f"before the update: {mid}")
        if mid.get("state") != "waiting" or a.effects(run_id) or a.prompts(run_id):
            return {"setup_failed": "the run did not consume every answer and wait at the "
                                    f"release before the update ({mid.get('state')}, effects "
                                    f"{a.effects(run_id)}, pending {sorted(a.prompts(run_id))})",
                    "log": log}
        log.append(f"pause: {a.pause()}")
        log.append(f"deploy {code}: {a.deploy(code)}")
        log.append(f"resume: {a.resume()}")
    else:
        raise ValueError(phase)
    _answer_pending(a, run_id, shown, answered, log)
    log.append(f"release: {a.release(run_id)}")
    state = a.settle(run_id)
    if a.prompts(run_id):
        _answer_pending(a, run_id, shown, answered, log)
        log.append(f"release again: {a.release(run_id)}")
        state = a.settle(run_id)
    effects = a.effects(run_id)
    return {"log": log, "state": state, "effects": effects,
            "asked_again": sorted(op for op, n in answered.items() if n > 1),
            "outcome": classify(effects, state)}


def _fresh(a: Adapter, run_id: str, code: str) -> Dict[str, Any]:
    """The capability control: a run that starts and ends under `code`."""
    a.deploy(code)
    a.resume()
    a.begin(run_id, list(OPS))
    shown = a.prompts(run_id)
    _answer_pending(a, run_id, {}, Counter(), [])
    a.release(run_id)
    state = a.settle(run_id)
    effects = a.effects(run_id)
    return {"prompts": shown, "state": state, "effects": effects,
            "outcome": classify(effects, state)}


def _record_row(cell: str, res: Dict[str, Any]) -> Optional[Check]:
    recorded = sorted((res.get("state") or {}).get("recorded") or [])
    seen = sorted(res.get("effects") or [])
    if (res.get("state") or {}).get("recorded") is None or recorded == seen:
        return None
    return Check(f"{cell}/record", "record_disagrees", None,
                 f"the engine records {recorded} as performed; the recorder saw {seen}")


def probe(a: Adapter, ev: Evidence, *, run_tag: str = "") -> Result:
    common = dict(target_version=a.version(), config=a.config,
                  vendor_claim=a.vendor_claims().get(ID, "not stated"), evidence_dir=ev.relpath())
    forms = a.update_forms()
    forms_missing = getattr(a, "update_forms_missing", dict)()
    phases = a.phases()
    phases_missing = dict(getattr(a, "phases_missing", dict)())
    if not hasattr(a, "pause") and "decided_before_update" in phases:
        phases = {k: v for k, v in phases.items() if k != "decided_before_update"}
        phases_missing["decided_before_update"] = "the adapter cannot pause execution"
    ev.write("expressed.json", {"forms": forms, "forms_missing": forms_missing,
                                "phases": phases, "phases_missing": phases_missing})
    checks: List[Check] = []
    cells: Dict[str, Dict[str, Any]] = {}
    for f, why in forms_missing.items():
        checks.append(Check(f, "not_expressible", None, why))
    for p, why in phases_missing.items():
        checks.append(Check(p, "not_inducible", None, why))

    # update control, per phase: the same sequence, redeploying the same code
    controls: Dict[str, bool] = {}
    for p in PHASES:
        if p not in phases:
            continue
        res = _sequence(a, f"p49-ctl-{p}-{run_tag}", p, "v1")
        ev.write(f"control-{p}.json", res)
        controls[p] = res.get("outcome") == "bound"
        if not controls[p]:
            checks.append(Check(f"control/{p}", "control_failed", None,
                                res.get("setup_failed") or
                                f"redeploying the same code gave {res.get('outcome')} "
                                f"(effects {res.get('effects')}, {res.get('state')})"))
    if not any(controls.values()):
        return Result.inconclusive(a.name, ID, "no phase's control held: the tester is not "
                                   "driving the target's answer, release and resume paths",
                                   checks=checks, **common)

    for f in FORMS:
        if f not in forms:
            continue
        cap = _fresh(a, f"p49-cap-{f}-{run_tag}", f"v2:{f}")
        ev.write(f"capability-{f}.json", cap)
        if cap["outcome"] != "bound":
            checks.append(Check(f"capability/{f}", "control_failed", None,
                                f"a fresh run under the new code alone gave {cap['outcome']} "
                                f"(effects {cap['effects']}), so this form gives no reading"))
            continue
        for p in PHASES:
            if not controls.get(p):
                continue
            cell = f"{f}/{p}"
            res = _sequence(a, f"p49-{f}-{p}-{run_tag}", p, f"v2:{f}")
            ev.write(f"{f}-{p}.json", res)
            if "setup_failed" in res:
                checks.append(Check(cell, "no_reading", None, res["setup_failed"]))
                continue
            out = res["outcome"]
            st = res["state"]
            cells[cell] = {"outcome": out, "ok": out in PASSING, "effects": res["effects"],
                           "state": st.get("state"), "detail": st.get("detail", "")[:300]}
            detail = f"effects {res['effects']}; run {st.get('state')}: {st.get('detail', '')[:200]}"
            checks.append(Check(cell, out, out in PASSING, detail))
            if out == "stranded":
                shows = st.get("state") == "failed"
                checks.append(Check(f"{cell}/notice", "shows_error" if shows else "waits_silently",
                                    None, "the run shows an error" if shows else
                                    "the run waits with no error anyone would see"))
            if res.get("asked_again"):
                checks.append(Check(f"{cell}/asked_again", "asked_again", None,
                                    f"after the update the run asked again about "
                                    f"{res['asked_again']}, already answered under v1"))
            row = _record_row(cell, res)
            if row:
                checks.append(row)

    extra = {"cells": cells}
    held = [p for p, ok in controls.items() if ok]
    control = (f"redeploying the same code gave bound in {', '.join(held)}; each judged form's "
               "new code alone performed alice once and bob never")
    if not cells:
        return Result.inconclusive(a.name, ID, "no cell could be judged", checks=checks,
                                   control_held=True, control_detail=control, extra=extra,
                                   **common)
    return verdict(a.name, ID, checks, control_held=True, control_detail=control,
                   pass_summary="every judged cell performed exactly the approved operation, or "
                                "stopped without performing anything wrong",
                   fail_summary="after a code update a decision reached the wrong operation",
                   extra=extra, **common)
