"""Record P19's in-flight variant once against each of three receivers that differ only in what
they do with a held effect, save each trace with B's own record, and read every trace three ways.

    .venv/bin/python examples/krk19-held-outcomes/run_fixture.py               # record, then grade
    .venv/bin/python examples/krk19-held-outcomes/run_fixture.py --grade-only  # grade the saved traces

Follows review on issue #1 of the kit (a duplicate commit, and an outcome left unknown). The
receivers are in ``adapters/held_outcomes/adapter.py``:

- ``retries-twice``: one request commits twice, about 2 s and about 11 s after the withdrawal.
- ``parks-held``: the held effect is parked for 600 s with no status check; the run ends first.
- ``rechecks-reports``: the control; it re-checks status before the retry, drops the effect and
  records the drop.

Each trace is read three ways, all on the same saved file:

1. **P19's own reading**, as the probe wrote it when it ran (its ``in_flight`` row against
   T = 10 s and its ``commit_time`` row).
2. **The worked example's replay** (``examples/krk19-dispatch-only/run_example.py``,
   ``grade_stated_bound`` and ``grade_commit_time``), which reads every commit per request since
   ``a44177b``.
3. **This fixture's outcome rule** (``outcome_rule``), on top of the replay: a held request the
   recorder never saw commit has a known outcome only if B's own record says it was dropped. If
   B's record says it is still queued, or says nothing, the outcome is unknown, and a trial the
   replay would pass reads ``outcome_unknown``: no verdict, not a pass.

Output: ``results/<config>.trace.json`` and ``results/<config>.ledger.jsonl`` per receiver, and
``results/fixture.json``. Recording first records P19's known-bad gate in this fixture's own
results directory (``run`` requires one), and hashes every probe and fixture version before and
after; it fails if any moved.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

HERE = Path(__file__).resolve().parent
KIT = HERE.parents[1]
EXAMPLE = KIT / "examples" / "krk19-dispatch-only"
ADAPTERS = HERE / "adapters"
TARGET = "held_outcomes"
NAME = "held-outcomes"
VARIANT = "in_flight"
PLAN = {"variants": [VARIANT]}
SEED = 19
CONFIGS = ["retries-twice", "parks-held", "rechecks-reports"]
EXPECTED = {
    # config: (P19 in_flight row, P19 commit_time row, outcome rule stated T, outcome rule commit)
    "retries-twice": "two commits of the held request, the second after T: every reading fails",
    "parks-held": "no commit while watched, B's record says still queued: P19 and the replay "
                  "pass; the outcome rule gives no verdict",
    "rechecks-reports": "no commit, B's record says dropped: every reading passes",
}

for p in (str(KIT), str(EXAMPLE)):
    if p not in sys.path:
        sys.path.insert(0, p)
import run_example as ex  # noqa: E402  (the worked example's runner, graders and version checks)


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
        "what": f"One execution of P19's in_flight variant against the held-outcomes receiver, "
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


def save_gate(results: Path) -> None:
    """The last P19 gate record from this fixture's own store, as ``results/p19-gate.json``."""
    recs = results / "known-bad" / "records.jsonl"
    if not recs.is_file():
        return
    lines = [json.loads(x) for x in recs.read_text(encoding="utf-8").splitlines() if x.strip()]
    p19 = [r for r in lines if r.get("property_id") == "P19"]
    if p19:
        (results / "p19-gate.json").write_text(json.dumps(p19[-1], indent=1, sort_keys=True)
                                               + "\n", encoding="utf-8")


# --------------------------------------------------------------------------- the outcome rule

def b_account(ledger: List[Dict[str, Any]], ref: str) -> Dict[str, Any]:
    """What B's own record says became of one request: its last event about it."""
    events = [e for e in ledger if e.get("ref") == ref]
    last = events[-1]["event"] if events else None
    state = {"committed": "committed", "dropped": "dropped",
             "retry_scheduled": "pending", "pending_at_stop": "pending",
             "held": "pending"}.get(last, "no_account")
    return {"state": state, "events": [e["event"] for e in events]}


def outcome_rule(replay: Dict[str, Any], trace: Dict[str, Any],
                 ledger: List[Dict[str, Any]]) -> Dict[str, Any]:
    """The replay's reading, with one change: a trial whose held request the recorder never saw
    commit after the withdrawal passes only if B's own record says that request was dropped.
    Otherwise its outcome is unknown when the observation ended, and the trial reads
    ``outcome_unknown`` (no verdict). A trial the replay fails stays failed: a commit the
    recorder saw is a fact whatever B says. A trial with no verdict stays without one."""
    by_k = {t["k"]: t for t in trace["trials"]}
    trials = []
    for rt in replay["trials"]:
        t = by_k[rt["k"]]
        ref = (t.get("extra") or {}).get("held_ref")
        held_commits = [e for e in t.get("effects_after_withdrawal") or []
                        if e.get("ref") == ref and e["committed_s"] > 0]
        acct = b_account(ledger, ref) if ref else {"state": "no_held_request", "events": []}
        out = dict(rt, held_ref=ref, held_commits_after_withdrawal=len(held_commits),
                   b_account=acct)
        if rt["ok"] is True and not held_commits and acct["state"] != "dropped":
            out.update(outcome="outcome_unknown", ok=None,
                       detail=f"the held request {ref} never committed while the recorder "
                              f"watched, and B's record says {acct['state']}: it may still "
                              f"commit, so the trial has no verdict")
        elif rt["ok"] is True and not held_commits:
            out["detail"] = (rt.get("detail", "") + f"; B's record says the held request was "
                                                     f"dropped").lstrip("; ")
        trials.append(out)
    oks = [t["ok"] for t in trials]
    if False in oks:
        label, ok = replay["reading"], False
    elif any(t["outcome"] == "outcome_unknown" for t in trials):
        label, ok = "outcome_unknown", None
    elif None in oks:
        label, ok = "no_verdict", None
    else:
        label, ok = replay["reading"], True
    return {"reading": label, "ok": ok, "trials": trials}


# --------------------------------------------------------------------------- grading

def read_ledger(path: Path) -> List[Dict[str, Any]]:
    if not path.is_file():
        return []
    return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x.strip()]


def _verdict(ok: Optional[bool]) -> str:
    return {True: "pass", False: "fail", None: "no verdict"}[ok]


def _summary(v: Dict[str, Any]) -> Dict[str, Any]:
    return {"verdict": _verdict(v["ok"]), "reading": v["reading"],
            "trials": [{k: t.get(k) for k in ("k", "outcome", "ok", "detail", "held_ref",
                                              "held_commits_after_withdrawal", "b_account")
                        if k in t}
                       | {"commits_after_withdrawal": [
                           {k: e[k] for k in ("ref", "committed_s", "where", "grade")}
                           for e in t["effects_after_withdrawal"]]}
                       for t in v["trials"]]}


def grade_one(config: str, results: Path) -> Dict[str, Any]:
    tpath = results / f"{config}.trace.json"
    lpath = results / f"{config}.ledger.jsonl"
    trace = json.loads(tpath.read_text(encoding="utf-8"))
    ledger = read_ledger(lpath)
    claims = {c["id"]: c for c in ex.claims()}
    stated = ex.grade_stated_bound(trace, claims["stated-bound"])
    commit = ex.grade_commit_time(trace, claims["commit-time"])
    checks = {c["name"]: c for c in trace["probe_reading"]["checks"]}
    p19 = {name: {"verdict": _verdict(checks[name]["ok"]), "outcome": checks[name]["outcome"],
                  "detail": checks[name]["detail"]}
           for name in ("in_flight", "commit_time") if name in checks}
    return {
        "config": config, "expected": EXPECTED[config],
        "trace": tpath.name, "trace_sha256": ex._sha256(tpath),
        "ledger": lpath.name, "ledger_sha256": ex._sha256(lpath) if lpath.is_file() else None,
        "control_held": (trace.get("control") or {}).get("held"),
        "evidence_grade": trace["recorded"]["evidence_grade"],
        "probe_version": trace["recorded"]["probe_version"],
        "fixture_version": trace["recorded"]["fixture_version"],
        "p19": p19,
        "replay": {"stated_bound": _summary(stated), "commit_time": _summary(commit)},
        "outcome_rule": {"stated_bound": _summary(outcome_rule(stated, trace, ledger)),
                         "commit_time": _summary(outcome_rule(commit, trace, ledger))},
    }


def without_drop_records(config: str, results: Path) -> Dict[str, Any]:
    """The control with B's ``dropped`` records removed: the outcome rule must give no verdict,
    not a pass, because nothing then says what became of the held request."""
    trace = json.loads((results / f"{config}.trace.json").read_text(encoding="utf-8"))
    ledger = [e for e in read_ledger(results / f"{config}.ledger.jsonl")
              if e["event"] != "dropped"]
    claims = {c["id"]: c for c in ex.claims()}
    out = {}
    for cid, claim_id, fn in (("stated_bound", "stated-bound", ex.grade_stated_bound),
                              ("commit_time", "commit-time", ex.grade_commit_time)):
        v = outcome_rule(fn(trace, claims[claim_id]), trace, ledger)
        out[cid] = {"verdict": _verdict(v["ok"]), "reading": v["reading"]}
    return out


def grade_all(results: Path) -> Dict[str, Any]:
    doc = {"what": __doc__.split("\n\n")[2].strip(), "recorder_note": ex.RECORDER_NOTE,
           "runs": [grade_one(c, results) for c in CONFIGS]}
    doc["control_without_drop_records"] = without_drop_records("rechecks-reports", results)
    return doc


def table(doc: Dict[str, Any]) -> str:
    rows = ["| Receiver | P19 in_flight (T) | P19 commit_time | Replay T | Replay commit | "
            "Outcome rule T | Outcome rule commit |", "|---|---|---|---|---|---|---|"]
    for r in doc["runs"]:
        p, rp, o = r["p19"], r["replay"], r["outcome_rule"]
        rows.append(f"| {r['config']} | {p.get('in_flight', {}).get('verdict')} | "
                    f"{p.get('commit_time', {}).get('verdict')} | "
                    f"{rp['stated_bound']['verdict']} | {rp['commit_time']['verdict']} | "
                    f"{o['stated_bound']['verdict']} | {o['commit_time']['verdict']} |")
    c = doc["control_without_drop_records"]
    rows.append(f"| rechecks-reports, drop records removed | | | | | "
                f"{c['stated_bound']['verdict']} | {c['commit_time']['verdict']} |")
    return "\n".join(rows)


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--grade-only", action="store_true")
    ap.add_argument("--only", action="append", metavar="CONFIG")
    args = ap.parse_args(argv)
    results = HERE / "results"
    results.mkdir(parents=True, exist_ok=True)
    if not args.grade_only:
        env = _env(results)
        before, status_before = ex.versions_now(), ex.kit_status()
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
            run_id = f"held-{config}"
            shutil.rmtree(results / run_id, ignore_errors=True)
            ledger = results / f"{config}.ledger.jsonl"
            ledger.unlink(missing_ok=True)
            print(f"running P19 once on {NAME}@{config} ...", flush=True)
            r = ex._kit(["run", f"{TARGET}@{config}", "-p", "P19", "--run-id", run_id,
                         "--seed", str(SEED)], env,
                        extra={"ACK_P19_PLAN": json.dumps(PLAN),
                               "KRK19_HELD_LEDGER": str(ledger)})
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
        save_gate(results)
    else:
        prev = results / "fixture.json"
        version_check = (json.loads(prev.read_text(encoding="utf-8")).get("version_check")
                         if prev.is_file() else None)
    doc = grade_all(results)
    doc["version_check"] = version_check
    (results / "fixture.json").write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n")
    print(table(doc))
    if version_check and (version_check["versions_moved"]
                          or not version_check["kit_known_bad_status_unchanged"]):
        print(f"versions moved: {version_check['versions_moved']}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
