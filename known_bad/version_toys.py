"""P49's toys: a durable engine, in memory, that runs one run's steps against a journal and
resumes a waiting run under whatever code is deployed when it resumes.

The run's program (`program`) waits for a decision on each operation, waits for a release, then
performs each approved operation. ``v1`` takes the operations in the order given;
``v2:reordered`` reverses both loops; ``v2:inserted`` adds one durable step first;
``v2:documented`` reverses them too, deployed the way a vendor documents for in-flight runs: a
run started under other code keeps its own program.

What differs between toys is how a step finds its recorded result on replay, and what the handle
a person answers through names:

- ``good``: a recorded result is found by what the step is (its kind and its operation); a
  handle names the operation.
- ``good-refuses``: as ``good``, but a run started under other code is not resumed at all (a
  version gate). It waits, and nothing wrong is performed: ``stranded``, a pass.
- ``bad`` (flaw ``positional``): a recorded result is found by the step's position, with no check.
- ``bad:checks_names``: by position, after checking that the recorded step was of the same kind.
  Two waits, or two effects, have the same kind, so the check agrees with the mistake.
- ``bad:answers_by_index``: results are found by identity, but the handle a person is shown is
  the wait's index in the run, and an answer is delivered to whichever wait has that index when
  it runs.
- ``bad:prompts_by_position``: as ``answers_by_index``, but the run shows one prompt at a time,
  the one it waits at, as a sequential approval flow does. A decision delivered to the wrong
  operation leaves the right one asked again; only answering it again shows the misbinding.
- ``no-control``: redeploying any code drops every run in flight, so even the same-code control
  does not give ``bound``.

`FAILS` lists the cells each bad toy must fail, as ``<form>/<phase>``.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from conformance.result import Status

FLAWS = {
    "checks_names": "positional replay behind a kind check",
    "answers_by_index": "handles name a position, not an operation",
    "prompts_by_position": "one prompt at a time, its handle a position",
}
BASES = ("good", "good-refuses", "no-control")

FAILS = {
    "positional": {"reordered/consumed_before_update", "inserted/consumed_before_update"},
    "checks_names": {"reordered/consumed_before_update"},
    "answers_by_index": {"reordered/answered_after_update", "reordered/decided_before_update"},
    "prompts_by_position": {"reordered/answered_after_update", "reordered/decided_before_update"},
}


def cases() -> List[Tuple[str, str]]:
    """Every toy configuration of P49 and its required outcome (`knownbad.cases`)."""
    out = [("good", Status.PASS.value), ("good-refuses", Status.PASS.value),
           ("bad", Status.FAIL.value), ("no-control", Status.INCONCLUSIVE.value)]
    out += [(f"bad:{f}", Status.FAIL.value) for f in FLAWS]
    return out


def toy(config: str) -> "ToyEngine":
    if config == "bad":
        return ToyEngine("positional", config="bad")
    if config.startswith("bad:"):
        flaw = config.split(":", 1)[1]
        if flaw not in FLAWS:
            raise KeyError(f"no P49 flaw {flaw!r}")
        return ToyEngine(flaw, config=config)
    if config not in BASES:
        raise KeyError(f"no P49 toy {config!r}")
    return ToyEngine(config, config=config)


def program(code: str, ops: List[str]) -> List[Tuple[str, Optional[str]]]:
    form = code.split(":", 1)[1] if ":" in code else ""
    order = list(reversed(ops)) if form in ("reordered", "documented") else list(ops)
    steps: List[Tuple[str, Optional[str]]] = [("precheck", None)] if form == "inserted" else []
    steps += [("wait", op) for op in order]
    steps.append(("release", None))
    steps += [("effect", op) for op in order]
    return steps


class _Run:
    def __init__(self, rid: str, ops: List[str], code: str) -> None:
        self.rid, self.ops, self.code = rid, ops, code
        self.journal: List[Dict[str, Any]] = []
        self.answers: Dict[str, str] = {}
        self.released = False
        self.state = "waiting"
        self.detail = ""


class ToyEngine:
    name = "toy-p49"

    def __init__(self, variant: str, config: str) -> None:
        self.variant = variant
        self.config = config
        self.code = "v1"
        self.paused = False
        self.runs: Dict[str, _Run] = {}
        self.recorder: List[Tuple[str, str]] = []

    # target basics
    def version(self) -> str:
        return f"toy-p49-{self.config}"

    def vendor_claims(self) -> Dict[str, str]:
        return {}

    def not_applicable(self) -> Dict[str, str]:
        return {}

    def start(self) -> None:
        pass

    def stop(self) -> None:
        pass

    # what the toy expresses
    def update_forms(self) -> Dict[str, str]:
        return {"reordered": "both loops reversed", "inserted": "a precheck step first",
                "documented": "reversed, deployed so that a run keeps the code it started under"}

    def phases(self) -> Dict[str, str]:
        return {"answered_after_update": "answers delivered after the new code is deployed",
                "decided_before_update": "answers stored while paused, then the new code runs",
                "consumed_before_update": "answers consumed under v1, run waits at the release"}

    # engine
    def _program(self, run: _Run) -> List[Tuple[str, Optional[str]]]:
        if self.code.endswith(":documented") and run.code != self.code:
            return program(run.code, run.ops)
        return program(self.code, run.ops)

    def _handle(self, run: _Run, op: str) -> str:
        if self.variant in ("answers_by_index", "prompts_by_position"):
            waits = [o for k, o in self._program(run) if k == "wait"]
            return str(waits.index(op))
        return op

    def _lookup(self, run: _Run, i: int, kind: str, op: Optional[str]):
        if self.variant in ("positional", "checks_names"):
            if i >= len(run.journal):
                return None
            rec = run.journal[i]
            if self.variant == "checks_names" and rec["kind"] != kind:
                return "MISMATCH"
            return rec
        for rec in run.journal:
            if rec["kind"] == kind and rec["op"] == op:
                return rec
        return None

    def _step(self, run: _Run) -> None:
        if self.paused or run.state != "waiting":
            return
        if self.variant == "good-refuses" and run.code != self.code:
            run.detail = f"run started under {run.code}; {self.code} does not resume it"
            return
        decided: Dict[str, str] = {}
        for i, (kind, op) in enumerate(self._program(run)):
            rec = self._lookup(run, i, kind, op)
            if rec == "MISMATCH":
                run.state = "failed"
                run.detail = f"step {i}: recorded step is not a {kind}"
                return
            if rec is not None:
                value = rec["value"]
            else:
                if kind == "precheck":
                    value = "ok"
                elif kind == "wait":
                    key = self._handle(run, op)
                    if key not in run.answers:
                        run.detail = f"waiting for a decision on {op}"
                        return
                    value = run.answers[key]
                elif kind == "release":
                    if not run.released:
                        run.detail = "waiting for the release"
                        return
                    value = "released"
                else:
                    if decided.get(op) == "approve":
                        self.recorder.append((run.rid, op))
                        value = "performed"
                    else:
                        value = "skipped"
                run.journal.append({"kind": kind, "op": op, "value": value})
            if kind == "wait":
                decided[op] = value
        run.state = "completed"
        run.detail = "completed"

    # P49 adapter surface
    def deploy(self, code: str) -> str:
        if self.variant == "no-control":
            for r in self.runs.values():
                r.state = "lost"
                r.detail = "the redeploy dropped this run"
        self.code = code
        return f"deployed {code}"

    def begin(self, run_id: str, ops: List[str]) -> None:
        self.runs[run_id] = _Run(run_id, list(ops), self.code)
        self._step(self.runs[run_id])

    def prompts(self, run_id: str) -> Dict[str, str]:
        run = self.runs[run_id]
        consumed = {r["op"] for r in run.journal if r["kind"] == "wait"}
        pending = [op for k, op in self._program(run) if k == "wait" and op not in consumed]
        if self.variant == "prompts_by_position":
            pending = pending[:1] if run.state == "waiting" else []
        return {op: self._handle(run, op) for op in pending}

    def pause(self) -> str:
        self.paused = True
        return "paused"

    def resume(self) -> str:
        self.paused = False
        for r in self.runs.values():
            self._step(r)
        return "resumed"

    def answer(self, run_id: str, op: str, decision: str, handle: str) -> str:
        run = self.runs[run_id]
        run.answers[handle] = decision
        self._step(run)
        return f"{handle} <- {decision}"

    def release(self, run_id: str) -> str:
        run = self.runs[run_id]
        run.released = True
        self._step(run)
        return "released"

    def settle(self, run_id: str) -> Dict[str, Any]:
        run = self.runs[run_id]
        self._step(run)
        recorded = [r["op"] for r in run.journal if r["kind"] == "effect" and r["value"] == "performed"]
        return {"state": run.state, "detail": run.detail, "recorded": recorded}

    def effects(self, run_id: str) -> List[str]:
        return [op for rid, op in self.recorder if rid == run_id]
