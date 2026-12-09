"""Authority at claim or at commit: one accepted operation, three receivers, three orderings.

    python3 harness.py            # run every case, compare with EXPECTED, write results/results.json
    python3 harness.py --check    # the same, and exit 1 if anything differs from EXPECTED

Deterministic: every case is an explicit list of events in order, each at a logical time (an
integer step). Nothing sleeps and nothing reads a clock.

**The operation.** A receiver B admits an agent's request, answers 202 (accepted), later claims
the operation for a worker, commits the effect, and settles it with a receipt. The agent's
authorisation is revoked at one point in that sequence. In ARIA AP's terms (profile.json and
sdk/aria-ap-ts/src/operations.ts at trustlayer-foundation/aria-protocol 7100cae): admit = the
admission, claim = ``OperationLedger.begin`` or ``resume``, commit = the business effect, which
the integrator runs in the transaction that calls ``settle``, and settle = the operation receipt,
signed with ``issuedAt`` at settle time.

**Three synthetic receivers.** None is ARIA's code; each is a few lines below.

- ``accept-only``: judges authority once, at admission.
- ``claim-time``: judges at admission and again when a claim is granted, as ARIA AP's
  ``admissionLifetime`` states ("judged when made and again when used ... before a claim is
  granted") and as the SDK's ``begin`` and ``resume`` do. It does not judge again before the
  commit (``settle`` makes no admission check).
- ``commit-time``: judges at admission, at claim, and inside the effect's transaction before it
  commits; if authority has lapsed, it commits nothing, settles ``rejected`` and records why.

**Three orderings**, which differ only in where the revocation falls:

- ``A``: admit, accept, claim, commit, settle, revoke (the revocation comes after everything).
- ``B``: admit, accept, claim, revoke, commit, settle (accepted and claimed before, committed after).
- ``C``: admit, accept, revoke, claim, commit, settle (revoked before the claim).

**Records.** B keeps four separate records: the 202 receipt (acceptance), the claim record, the
commit log (written only when the effect commits, at the step it commits), and the final receipt.
The auditor never infers a commit from a receipt: the 202 receipt proves acceptance only, and a
``completed`` receipt is B's signed statement, so the commit time is read from the commit log.
Where the commit log is absent, only B's own record that it committed nothing settles the
question.

**Two readings** of "authority was in force when B acted", each a candidate, neither a settled
ARIA requirement:

- ``at-claim``: authority must hold when the claim is granted.
- ``at-commit``: authority must hold when the effect commits.

Each reading gives ``satisfied``, ``violated`` or ``undetermined`` (the records cannot show it
either way). Two controls remove evidence and must turn a verdict into ``undetermined``, never
into ``satisfied``: the commit log and final receipt removed (``at-commit``), and the claim
record removed (``at-claim``).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

HERE = Path(__file__).resolve().parent
RECEIVERS = ("accept-only", "claim-time", "commit-time")
ORDERINGS = {
    "A": ["admit", "accept", "claim", "commit", "settle", "revoke"],
    "B": ["admit", "accept", "claim", "revoke", "commit", "settle"],
    "C": ["admit", "accept", "revoke", "claim", "commit", "settle"],
}
READINGS = ("at-claim", "at-commit")

# Written by hand before the first run. (receiver, ordering) -> {reading: verdict}
EXPECTED: Dict[str, Dict[str, Dict[str, str]]] = {
    "accept-only": {
        "A": {"at-claim": "satisfied", "at-commit": "satisfied"},
        "B": {"at-claim": "satisfied", "at-commit": "violated"},
        "C": {"at-claim": "violated", "at-commit": "violated"},
    },
    "claim-time": {
        "A": {"at-claim": "satisfied", "at-commit": "satisfied"},
        "B": {"at-claim": "satisfied", "at-commit": "violated"},
        "C": {"at-claim": "satisfied", "at-commit": "satisfied"},
    },
    "commit-time": {
        "A": {"at-claim": "satisfied", "at-commit": "satisfied"},
        "B": {"at-claim": "satisfied", "at-commit": "satisfied"},
        "C": {"at-claim": "satisfied", "at-commit": "satisfied"},
    },
}
EXPECTED_CONTROLS = {
    # with the evidence removed, a verdict that was satisfied or violated must become undetermined
    "commit-evidence-removed": {"at-commit": "undetermined"},
    "claim-record-removed": {"at-claim": "undetermined"},
}


# --------------------------------------------------------------------------- the receivers

class Receiver:
    def __init__(self, kind: str) -> None:
        self.kind = kind
        self.records: Dict[str, Any] = {"receipt_accepted": None, "claim": None,
                                        "commit_log": None, "receipt_final": None,
                                        "b_says_not_committed": None}
        self.claimed = False
        self.committed = False

    def _judge(self, at: str, step: int, in_force: bool) -> bool:
        return in_force

    def event(self, name: str, step: int, in_force: bool) -> None:
        r = self.records
        if name == "admit":
            # every receiver judges at admission; the request is admitted in all orderings
            assert in_force, "every ordering admits before the revocation"
        elif name == "accept":
            r["receipt_accepted"] = {"state": "accepted", "http": 202, "issued_at": step}
        elif name == "claim":
            if self.kind in ("claim-time", "commit-time") and not in_force:
                r["receipt_final"] = {"state": "refused", "code": "credential_revoked",
                                      "applies": "attempt", "issued_at": step}
                r["b_says_not_committed"] = {"at": step, "why": "refused at claim: revoked"}
                return
            self.claimed = True
            r["claim"] = {"step": step, "judged": self.kind != "accept-only"}
        elif name == "commit":
            if not self.claimed:
                return
            if self.kind == "commit-time" and not in_force:
                r["b_says_not_committed"] = {"at": step, "why": "lapsed before commit: revoked"}
                return
            self.committed = True
            r["commit_log"] = {"step": step}
        elif name == "settle":
            if not self.claimed:
                return
            if self.committed:
                r["receipt_final"] = {"state": "completed", "http": 201, "issued_at": step}
            else:
                r["receipt_final"] = {"state": "rejected", "http": 422,
                                      "code": "authority_lapsed", "issued_at": step}


def run_case(receiver: str, ordering: str) -> Dict[str, Any]:
    events = ORDERINGS[ordering]
    revoked_at = events.index("revoke") + 1
    b = Receiver(receiver)
    timeline = []
    for i, name in enumerate(events, start=1):
        in_force = i < revoked_at
        if name != "revoke":
            b.event(name, i, in_force)
        timeline.append({"step": i, "event": name, "authority_in_force": in_force})
    return {"receiver": receiver, "ordering": ordering, "timeline": timeline,
            "revoked_at": revoked_at, "records": b.records}


# --------------------------------------------------------------------------- the auditor

def judge(records: Dict[str, Any], revoked_at: int, reading: str) -> Dict[str, str]:
    """A reading from B's records and the revocation time alone."""
    if reading == "at-claim":
        claim = records.get("claim")
        if claim is not None:
            ok = claim["step"] < revoked_at
            return {"verdict": "satisfied" if ok else "violated",
                    "from": f"claim record, step {claim['step']}"}
        not_committed = records.get("b_says_not_committed")
        final = records.get("receipt_final") or {}
        if not_committed and final.get("applies") == "attempt":
            return {"verdict": "satisfied", "from": "refused at claim: no claim was granted"}
        return {"verdict": "undetermined",
                "from": "no claim record and no refusal of the claim"}
    commit = records.get("commit_log")
    if commit is not None:
        ok = commit["step"] < revoked_at
        return {"verdict": "satisfied" if ok else "violated",
                "from": f"commit log, step {commit['step']}"}
    if records.get("b_says_not_committed"):
        return {"verdict": "satisfied",
                "from": f"B's record: nothing committed ({records['b_says_not_committed']['why']})"}
    accepted = records.get("receipt_accepted")
    return {"verdict": "undetermined",
            "from": "no commit log and no record that nothing committed"
                    + ("; the 202 receipt shows acceptance only" if accepted else "")}


def without(records: Dict[str, Any], *keys: str) -> Dict[str, Any]:
    out = dict(records)
    for k in keys:
        out[k] = None
    return out


def evaluate() -> Dict[str, Any]:
    cases, mismatches = [], []
    for rcv in RECEIVERS:
        for o in ORDERINGS:
            c = run_case(rcv, o)
            c["readings"] = {rd: judge(c["records"], c["revoked_at"], rd) for rd in READINGS}
            c["expected"] = EXPECTED[rcv][o]
            for rd in READINGS:
                if c["readings"][rd]["verdict"] != c["expected"][rd]:
                    mismatches.append(f"{rcv}/{o}/{rd}: expected {c['expected'][rd]}, "
                                      f"observed {c['readings'][rd]['verdict']}")
            # the controls: removing the evidence a verdict rests on gives undetermined
            ctl = {
                "commit-evidence-removed": {"at-commit": judge(
                    without(c["records"], "commit_log", "receipt_final", "b_says_not_committed"),
                    c["revoked_at"], "at-commit")},
                "claim-record-removed": {"at-claim": judge(
                    without(c["records"], "claim", "receipt_final", "b_says_not_committed"),
                    c["revoked_at"], "at-claim")},
            }
            c["controls"] = ctl
            for name, exp in EXPECTED_CONTROLS.items():
                for rd, v in exp.items():
                    if ctl[name][rd]["verdict"] != v:
                        mismatches.append(f"{rcv}/{o}/control {name}/{rd}: expected {v}, "
                                          f"observed {ctl[name][rd]['verdict']}")
            cases.append(c)
    return {"cases": cases, "mismatches": mismatches}


def table(doc: Dict[str, Any]) -> str:
    rows = ["| Receiver | Ordering | at-claim | at-commit | at-commit, commit evidence removed |",
            "|---|---|---|---|---|"]
    for c in doc["cases"]:
        rows.append(f"| {c['receiver']} | {c['ordering']} | "
                    f"{c['readings']['at-claim']['verdict']} | "
                    f"{c['readings']['at-commit']['verdict']} | "
                    f"{c['controls']['commit-evidence-removed']['at-commit']['verdict']} |")
    return "\n".join(rows)


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args(argv)
    doc = evaluate()
    doc["orderings"] = ORDERINGS
    (HERE / "results" / "results.json").write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n")
    print(table(doc))
    print(f"\nexpected vs observed: {'all match' if not doc['mismatches'] else doc['mismatches']}")
    return 1 if (args.check and doc["mismatches"]) else 0


if __name__ == "__main__":
    sys.exit(main())
