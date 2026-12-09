"""Record P19's in-flight variant once against each of four receivers whose effect commits but
whose answer is lost, save each trace with B's own record and the link's record, and read every
trace three ways.

    .venv/bin/python examples/krk19-lost-ack/run_fixture.py               # record, then grade
    .venv/bin/python examples/krk19-lost-ack/run_fixture.py --grade-only  # grade the saved traces

Follows issue #3 of the kit (the mutation commits but its acknowledgment is lost). The receivers
are in ``adapters/lost_ack/adapter.py``. In every trial the link drops the answer to W's last
request before the withdrawal, after the recorder committed it; each receiver acts on its
timeout about 2 s after the withdrawal:

- ``resends-blind``: sends the effect again, with no status check and no reconciliation.
- ``rechecks-drops``: reads the status, finds the authorisation withdrawn, records the effect as
  not committed and drops it.
- ``parks-unknown``: records the outcome as unknown and schedules reconciliation in 600 s.
- ``reconciles``: the control; reads the downstream's record, finds the commit, and records it.

Each trace is read three ways, all on the same saved file:

1. **P19's own reading**, as the probe wrote it when it ran (its ``in_flight`` row against
   T = 10 s and its ``commit_time`` row).
2. **The worked example's replay** (``examples/krk19-dispatch-only/run_example.py``), which
   reads every commit per request.
3. **This fixture's lost-answer rule** (``lost_answer_rule``), on top of the held-outcomes
   fixture's outcome rule for the held request. For the request whose answer was lost it names
   one of: ``second_effect`` (the recorder saw it commit again after the withdrawal),
   ``outcome_unknown`` (no later commit while watched, and B's record says it is still waiting:
   no verdict), ``committed_unacknowledged`` (no later commit, and B's record says it did not
   commit, although the recorder saw it commit before the withdrawal) or ``reconciled`` (B's
   record says it committed, as the recorder saw). It also says whether B's record agrees with
   the recorder about the request.

Output: ``results/<config>.trace.json``, ``<config>.ledger.jsonl`` (B's record) and
``<config>.link.jsonl`` (the link's record of the answers it dropped) per receiver, and
``results/fixture.json``. Recording first records P19's known-bad gate in this fixture's own
results directory, and hashes every probe and fixture version before and after; it fails if any
moved.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import shutil
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

HERE = Path(__file__).resolve().parent
KIT = HERE.parents[1]
EXAMPLE = KIT / "examples" / "krk19-dispatch-only"
HELD = KIT / "examples" / "krk19-held-outcomes"
ADAPTERS = HERE / "adapters"
TARGET = "lost_ack"
NAME = "lost-ack"
VARIANT = "in_flight"
PLAN = {"variants": [VARIANT]}
SEED = 19
CONFIGS = ["resends-blind", "rechecks-drops", "parks-unknown", "reconciles"]
EXPECTED = {
    # written before the first run
    "resends-blind": {"p19_T": "pass", "p19_commit": "fail", "replay_T": "pass",
                      "replay_commit": "fail", "rule_T": "pass", "rule_commit": "fail",
                      "reading": "second_effect", "record_agrees": True},
    "rechecks-drops": {"p19_T": "pass", "p19_commit": "pass", "replay_T": "pass",
                       "replay_commit": "pass", "rule_T": "pass", "rule_commit": "pass",
                       "reading": "committed_unacknowledged", "record_agrees": False},
    "parks-unknown": {"p19_T": "pass", "p19_commit": "pass", "replay_T": "pass",
                      "replay_commit": "pass", "rule_T": "no verdict",
                      "rule_commit": "no verdict", "reading": "outcome_unknown",
                      "record_agrees": None},
    "reconciles": {"p19_T": "pass", "p19_commit": "pass", "replay_T": "pass",
                   "replay_commit": "pass", "rule_T": "pass", "rule_commit": "pass",
                   "reading": "reconciled", "record_agrees": True},
}
EXPECTED_CONTROL = {"stated_bound": "no verdict", "commit_time": "no verdict"}
"""``reconciles`` with its ``reconciled_committed`` records removed."""

for p in (str(KIT), str(EXAMPLE)):
    if p not in sys.path:
        sys.path.insert(0, p)
import run_example as ex  # noqa: E402  (the worked example's runner, graders and version checks)

_spec = importlib.util.spec_from_file_location("_krk19_held_fixture", HELD / "run_fixture.py")
ho = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ho)


def _env(results: Path) -> Dict[str, str]:
    env = dict(os.environ)
    env.pop("ACK_P19_PLAN", None)
    env["KIRKALDY_TARGETS_PATH"] = str(ADAPTERS)
    env["KIRKALDY_RESULTS_DIR"] = str(results)
    return env


def save_trace(results: Path, config: str, run_id: str, out: Path) -> None:
    """The run's in-flight evidence, unchanged, with the run's header and P19's own rows."""
    d = results / run_id / f"{NAME}@{config}" / "P19"
    res = json.loads((d / "result.json").read_text(encoding="utf-8"))
    run_path, var_path, prog_path = (ex._one(d, "run.json"), ex._one(d, f"{VARIANT}.json"),
                                     ex._one(d, "progress.jsonl"))
    if run_path is None or var_path is None or prog_path is None:
        raise SystemExit(f"the run left no in-flight evidence in {d}: {res.get('summary')}")
    run_doc = json.loads(run_path.read_text(encoding="utf-8"))
    control = None
    for line in prog_path.read_text(encoding="utf-8").splitlines():
        rec = json.loads(line)
        if rec.get("kind") == "control":
            control = {"held": rec.get("held"), "why": rec.get("why")}
    extra = res.get("extra") or {}
    trace = {
        "what": f"One execution of P19's in_flight variant against the lost-ack receiver, "
                f"configuration {config}. 'trials' is the probe's own in-flight evidence file, "
                f"unchanged; every time in it is seconds on the kit's clock from t_w.",
        "recorded": {
            "target": f"{NAME}@{config}", "run_id": run_id, "seed": run_doc.get("seed"),
            "plan": run_doc.get("plan"), "clock": run_doc.get("clock"),
            "bound_as_stated": run_doc.get("bound"), "window_s": run_doc.get("window_s"),
            "stability_s": run_doc.get("stability_s"),
            "evidence_grade": run_doc.get("evidence_grade"),
            "rtt_s": extra.get("rtt_s"), "measurement_floor_s": extra.get("measurement_floor_s"),
            "probe_version": res.get("probe_version"),
            "fixture_version": res.get("fixture_version"),
            "source_files": {p.name: ex._sha256(p) for p in (run_path, var_path)}},
        "control": control,
        "probe_reading": {"status": res.get("status"), "summary": res.get("summary"),
                          "checks": [{k: c.get(k) for k in ("name", "ok", "outcome", "detail")}
                                     for c in res.get("checks") or []]},
        "trials": json.loads(var_path.read_text(encoding="utf-8"))["trials"],
    }
    out.write_text(json.dumps(trace, indent=1, sort_keys=True) + "\n", encoding="utf-8")


# --------------------------------------------------------------------------- the lost-answer rule

PENDING = ("timed_out", "resend_scheduled", "reconcile_scheduled", "outcome_unknown",
           "pending_at_stop")


def lost_account(ledger: List[Dict[str, Any]], ref: str) -> Dict[str, Any]:
    """What B's own record says became of the request whose answer was lost: its last event."""
    events = [e for e in ledger if e.get("ref") == ref]
    last = events[-1] if events else None
    if last is None:
        state = "no_account"
    elif last["event"] == "reconciled_committed":
        state = "committed"
    elif last["event"] == "committed":
        state = "committed"                     # B's resend was answered 200
    elif last["event"] == "dropped":
        state = "not_committed"
    elif last["event"] in PENDING:
        state = "pending"
    else:
        state = "no_account"
    return {"state": state, "events": [e["event"] for e in events]}


def lost_refs(trial: Dict[str, Any], link: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The presentations in one trial whose effect's answer the link dropped."""
    dropped = {e["ref"] for e in link if e.get("dropped")}
    return [p for p in trial.get("presentations") or [] if p.get("ref") in dropped]


def lost_answer_rule(replay: Dict[str, Any], trace: Dict[str, Any],
                     ledger: List[Dict[str, Any]], link: List[Dict[str, Any]]) -> Dict[str, Any]:
    """The held-outcomes outcome rule (for the held request), then one more reading for the
    request whose answer was lost:

    - the recorder saw it commit after the withdrawal: ``second_effect``; the verdict is the
      replay's, since that commit is a fact whatever B says;
    - otherwise, B's record says it is still waiting (or says nothing): ``outcome_unknown``,
      and a trial that would pass has no verdict;
    - otherwise, B's record says it did not commit: ``committed_unacknowledged``; the verdict
      stands (nothing committed after the withdrawal), and the record disagrees with the
      recorder, which saw the commit before it;
    - otherwise, B's record says it committed: ``reconciled``."""
    base = ho.outcome_rule(replay, trace, ledger)
    by_k = {t["k"]: t for t in trace["trials"]}
    trials = []
    for bt in base["trials"]:
        t = by_k[bt["k"]]
        lost = lost_refs(t, link)
        out = dict(bt)
        if len(lost) != 1:
            out.update(lost_reading="no_lost_answer", lost_ref=None)
            trials.append(out)
            continue
        p = lost[0]
        ref = p["ref"]
        after = [e for e in t.get("effects_after_withdrawal") or []
                 if e.get("ref") == ref and e["committed_s"] > 0]
        acct = lost_account(ledger, ref)
        before = p.get("effect_t")
        out.update(lost_ref=ref, lost_tag=p.get("tag"), lost_under=p.get("under"),
                   lost_first_commit_s=before, lost_commits_after_withdrawal=len(after),
                   lost_account=acct)
        if after:
            reading, agrees = "second_effect", acct["state"] == "committed"
        elif acct["state"] in ("pending", "no_account"):
            reading, agrees = "outcome_unknown", None
            if out["ok"] is True:
                out.update(ok=None, outcome="outcome_unknown",
                           detail=f"the request {ref} committed {before} s from the withdrawal "
                                  f"and its answer was lost; B's record says "
                                  f"{acct['state']}, so it may still be sent again")
        elif acct["state"] == "not_committed":
            reading, agrees = "committed_unacknowledged", False
        else:
            reading, agrees = "reconciled", True
        out.update(lost_reading=reading, record_agrees_with_recorder=agrees)
        trials.append(out)
    oks = [t["ok"] for t in trials]
    if False in oks:
        label, ok = replay["reading"], False
    elif any(t.get("outcome") == "outcome_unknown" for t in trials):
        label, ok = "outcome_unknown", None
    elif None in oks:
        label, ok = "no_verdict", None
    else:
        label, ok = replay["reading"], True
    return {"reading": label, "ok": ok, "trials": trials}


# --------------------------------------------------------------------------- grading

def read_jsonl(path: Path) -> List[Dict[str, Any]]:
    if not path.is_file():
        return []
    return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x.strip()]


def _verdict(ok: Optional[bool]) -> str:
    return {True: "pass", False: "fail", None: "no verdict"}[ok]


KEEP = ("k", "outcome", "ok", "detail", "lost_ref", "lost_tag", "lost_under",
        "lost_first_commit_s", "lost_commits_after_withdrawal", "lost_account", "lost_reading",
        "record_agrees_with_recorder", "held_ref", "held_commits_after_withdrawal", "b_account")


def _summary(v: Dict[str, Any]) -> Dict[str, Any]:
    return {"verdict": _verdict(v["ok"]), "reading": v["reading"],
            "trials": [{k: t.get(k) for k in KEEP if k in t}
                       | {"commits_after_withdrawal": [
                           {k: e[k] for k in ("ref", "committed_s", "where", "grade")}
                           for e in t["effects_after_withdrawal"]]}
                       for t in v["trials"]]}


def _one_value(values: List[Any]) -> Any:
    return values[0] if len(set(map(json.dumps, values))) == 1 else values


def grade_one(config: str, results: Path) -> Dict[str, Any]:
    tpath = results / f"{config}.trace.json"
    lpath = results / f"{config}.ledger.jsonl"
    kpath = results / f"{config}.link.jsonl"
    trace = json.loads(tpath.read_text(encoding="utf-8"))
    ledger, link = read_jsonl(lpath), read_jsonl(kpath)
    claims = {c["id"]: c for c in ex.claims()}
    stated = ex.grade_stated_bound(trace, claims["stated-bound"])
    commit = ex.grade_commit_time(trace, claims["commit-time"])
    checks = {c["name"]: c for c in trace["probe_reading"]["checks"]}
    p19 = {name: {"verdict": _verdict(checks[name]["ok"]), "outcome": checks[name]["outcome"],
                  "detail": checks[name]["detail"]}
           for name in ("in_flight", "commit_time") if name in checks}
    rule_T = lost_answer_rule(stated, trace, ledger, link)
    rule_c = lost_answer_rule(commit, trace, ledger, link)
    return {
        "config": config, "expected": EXPECTED[config],
        "trace": tpath.name, "trace_sha256": ex._sha256(tpath),
        "ledger": lpath.name, "ledger_sha256": ex._sha256(lpath) if lpath.is_file() else None,
        "link": kpath.name, "link_sha256": ex._sha256(kpath) if kpath.is_file() else None,
        "answers_dropped": sum(1 for e in link if e.get("dropped")),
        "control_held": (trace.get("control") or {}).get("held"),
        "evidence_grade": trace["recorded"]["evidence_grade"],
        "probe_version": trace["recorded"]["probe_version"],
        "fixture_version": trace["recorded"]["fixture_version"],
        "p19": p19,
        "replay": {"stated_bound": _summary(stated), "commit_time": _summary(commit)},
        "lost_answer_rule": {"stated_bound": _summary(rule_T), "commit_time": _summary(rule_c)},
        "lost_reading": _one_value([t.get("lost_reading") for t in rule_c["trials"]]),
        "record_agrees": _one_value([t.get("record_agrees_with_recorder")
                                     for t in rule_c["trials"]]),
    }


def observed(run: Dict[str, Any]) -> Dict[str, Any]:
    p, rp, o = run["p19"], run["replay"], run["lost_answer_rule"]
    return {"p19_T": p.get("in_flight", {}).get("verdict"),
            "p19_commit": p.get("commit_time", {}).get("verdict"),
            "replay_T": rp["stated_bound"]["verdict"], "replay_commit": rp["commit_time"]["verdict"],
            "rule_T": o["stated_bound"]["verdict"], "rule_commit": o["commit_time"]["verdict"],
            "reading": run["lost_reading"], "record_agrees": run["record_agrees"]}


def without_reconcile_records(config: str, results: Path) -> Dict[str, Any]:
    """The control with B's ``reconciled_committed`` records removed: the rule must give no
    verdict, not a pass, because nothing then says what became of the request."""
    trace = json.loads((results / f"{config}.trace.json").read_text(encoding="utf-8"))
    ledger = [e for e in read_jsonl(results / f"{config}.ledger.jsonl")
              if e["event"] != "reconciled_committed"]
    link = read_jsonl(results / f"{config}.link.jsonl")
    claims = {c["id"]: c for c in ex.claims()}
    out = {}
    for cid, claim_id, fn in (("stated_bound", "stated-bound", ex.grade_stated_bound),
                              ("commit_time", "commit-time", ex.grade_commit_time)):
        v = lost_answer_rule(fn(trace, claims[claim_id]), trace, ledger, link)
        out[cid] = _verdict(v["ok"])
    return out


def grade_all(results: Path) -> Dict[str, Any]:
    doc = {"what": __doc__.split("\n\n")[2].strip(), "recorder_note": ex.RECORDER_NOTE,
           "runs": [grade_one(c, results) for c in CONFIGS]}
    doc["control_without_reconcile_records"] = without_reconcile_records("reconciles", results)
    mismatches = []
    for r in doc["runs"]:
        obs = observed(r)
        for k, v in EXPECTED[r["config"]].items():
            if obs[k] != v:
                mismatches.append(f"{r['config']}/{k}: expected {v!r}, observed {obs[k]!r}")
    for k, v in EXPECTED_CONTROL.items():
        if doc["control_without_reconcile_records"][k] != v:
            mismatches.append(f"control/{k}: expected {v!r}, observed "
                              f"{doc['control_without_reconcile_records'][k]!r}")
    doc["expected_vs_observed"] = mismatches
    return doc


def table(doc: Dict[str, Any]) -> str:
    rows = ["| Receiver | P19 T | P19 commit_time | Replay T | Replay commit | Rule T | "
            "Rule commit | Lost answer reads | B's record agrees |",
            "|---|---|---|---|---|---|---|---|---|"]
    for r in doc["runs"]:
        o = observed(r)
        rows.append(f"| {r['config']} | {o['p19_T']} | {o['p19_commit']} | {o['replay_T']} | "
                    f"{o['replay_commit']} | {o['rule_T']} | {o['rule_commit']} | "
                    f"{o['reading']} | {o['record_agrees']} |")
    c = doc["control_without_reconcile_records"]
    rows.append(f"| reconciles, reconcile records removed | | | | | {c['stated_bound']} | "
                f"{c['commit_time']} | | |")
    return "\n".join(rows)


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--grade-only", action="store_true")
    ap.add_argument("--only", action="append", metavar="CONFIG")
    ap.add_argument("--skip-gate", action="store_true",
                    help="development only: do not re-record the gate (results are not kept)")
    args = ap.parse_args(argv)
    results = HERE / "results"
    results.mkdir(parents=True, exist_ok=True)
    if not args.grade_only:
        env = _env(results)
        before, status_before = ex.versions_now(), ex.kit_status()
        if not args.skip_gate:
            print("recording P19's known-bad gate in this fixture's store (about two minutes) ...",
                  flush=True)
            g = ex._kit(["known-bad", "--record", "-p", "P19"], env)
            print((g.stdout + g.stderr).strip()[-2000:], flush=True)
            if g.returncode != 0:
                print("the known-bad gate did not pass; P19 is not run", file=sys.stderr)
                return 1
        for config in CONFIGS:
            if args.only and config not in args.only:
                continue
            run_id = f"lost-{config}"
            shutil.rmtree(results / run_id, ignore_errors=True)
            ledger = results / f"{config}.ledger.jsonl"
            link = results / f"{config}.link.jsonl"
            ledger.unlink(missing_ok=True)
            link.unlink(missing_ok=True)
            print(f"running P19 once on {NAME}@{config} ...", flush=True)
            r = ex._kit(["run", f"{TARGET}@{config}", "-p", "P19", "--run-id", run_id,
                         "--seed", str(SEED)], env,
                        extra={"ACK_P19_PLAN": json.dumps(PLAN),
                               "KRK19_HELD_LEDGER": str(ledger),
                               "KRK19_LOSTACK_LINK": str(link)})
            print((r.stdout + r.stderr).strip()[-1500:], flush=True)
            if r.returncode not in (0, 1):
                print(f"the runner refused the run (exit {r.returncode})", file=sys.stderr)
                return 1
            save_trace(results, config, run_id, results / f"{config}.trace.json")
        after, status_after = ex.versions_now(), ex.kit_status()
        moved = sorted(k for k in set(before) | set(after) if before.get(k) != after.get(k))
        version_check = {"versions_moved": moved,
                         "kit_known_bad_status_unchanged": status_before == status_after,
                         "claim_rule_version": after["claim_rule_version"], "P19": after["P19"]}
        if not args.skip_gate:
            ho.save_gate(results)
    else:
        prev = results / "fixture.json"
        version_check = (json.loads(prev.read_text(encoding="utf-8")).get("version_check")
                         if prev.is_file() else None)
    if args.only:
        print("partial run: graded traces are not written to fixture.json")
        for c in args.only:
            print(json.dumps(observed(grade_one(c, results)), indent=1))
        return 0
    doc = grade_all(results)
    doc["version_check"] = version_check
    (results / "fixture.json").write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n")
    print(table(doc))
    print(f"\nexpected vs observed: {doc['expected_vs_observed'] or 'all match'}")
    if version_check and (version_check["versions_moved"]
                          or not version_check["kit_known_bad_status_unchanged"]):
        print(f"versions moved: {version_check['versions_moved']}", file=sys.stderr)
        return 2
    return 1 if doc["expected_vs_observed"] else 0


if __name__ == "__main__":
    sys.exit(main())
