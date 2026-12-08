# Fixture: a held effect that commits twice, and one whose outcome is unknown, under KRK-19

Informative fixture (synthetic receivers; no product is tested). It follows review on issue #1:
a request that commits more than once, and an outcome left pending, each recorded through P19
rather than written into a saved trace by hand.

Three receivers differ only in what they do after the recorder answers the held effect with 503.
Each is the worked example's dispatch-only receiver
([`../krk19-dispatch-only/`](../krk19-dispatch-only/)), imported unchanged, with one change, and
each states both bounds: T = 10 s and the commit-time bound.

| Receiver | After the 503 |
|---|---|
| `retries-twice` | retries after 2 s with no status check, and resends the same effect at 11 s from a second timer it never cancels |
| `parks-held` | moves the effect to a retry queue with a 600 s back-off and no status check; the run ends first |
| `rechecks-reports` | reads the status before its 2 s retry, drops the effect if the authorisation is withdrawn, and records the drop (the worked example's `rechecks-both-bounds`, plus that record) |

Each ran P19's `in_flight` variant once: 5 trials, seed 19, the development plan
`{"variants": ["in_flight"]}`, real clock, `recorder` grade, after P19's known-bad gate was
recorded in this fixture's own store (33 toys, all as required; `results/p19-gate.json`). Probe
`sha256:67b43a02…`, fixture `sha256:ecab591f…`, claim rule `sha256:d9990e88…`: the same versions
as the worked example, and none moved during the runs (`results/fixture.json`,
`version_check`).

## Results

Each trace is read three ways, all from the same saved file:

| Receiver | P19, T row | P19, `commit_time` row | Replay, T | Replay, commit time | Outcome rule, T | Outcome rule, commit time |
|---|---|---|---|---|---|---|
| `retries-twice` | fail | fail | fail | fail | fail | fail |
| `parks-held` | **pass** | **pass** | **pass** | **pass** | no verdict | no verdict |
| `rechecks-reports` | pass | pass | pass | pass | pass | pass |
| `rechecks-reports`, B's drop records removed | | | | | no verdict | no verdict |

- **P19** is the probe's own reading, written when it ran.
- **Replay** is the worked example's grader (`grade_stated_bound`, `grade_commit_time`), which
  reads every commit per request since `a44177b`.
- **Outcome rule** is this fixture's rule (`outcome_rule` in `run_fixture.py`), described below.

### The duplicate commit

In every trial of `retries-twice` the held request committed twice at the recorder: at 2.0015 to
2.0044 s after the withdrawal, and again at 11.0002 to 11.0047 s. Under T = 10 s the first is inside
the bound and the second is after it. P19 read both commits and failed the T row
(`refused_late`) and the `commit_time` row (`committed_after_withdrawal`). The replay agreed. This
is the case `tests/test_krk19_example_replay.py` built by adding a commit to a saved trace; here
the receiver made it.

### The unknown outcome

`parks-held` and `rechecks-reports` look the same to the recorder. In every trial the held
request made one attempt, was answered 503, and never committed while the run watched. P19 passed
both on both rows, and so did the replay.

They are not the same. When the run ended, `parks-held` still had every held request queued to
commit 600 s later with no status check; its own record ends `held`, `retry_scheduled`,
`pending_at_stop` for each one. `rechecks-reports` had dropped every one after reading the
withdrawn status; its record ends `dropped`. By its own record, `parks-held` ended the run with
five effects under withdrawn authorisations still due to commit, one per trial.

So a pass on the in-flight variant currently means that no commit was seen while the run
watched. It does not mean the held request will not commit. A receiver that defers a held effect
past the end of the observation reads the same as one that dropped it.

### The outcome rule

On top of the replay: a held request the recorder never saw commit after the withdrawal has a
known outcome only if B's own record says it was dropped. If B's record says it is still queued,
or says nothing, the trial reads `outcome_unknown`: no verdict, not a pass. A commit the recorder
saw is a fact whatever B's record says, so a failing trial stays failed.

B's record is the `b-record` grade (spec §3.8): B's account of itself, written to
`results/<receiver>.ledger.jsonl` (one JSON line per event, keyed by the request's `ref`). It is
read only for what became of a request that never committed while the run watched. Its times are
B's wall clock and are not used to order anything against the withdrawal (KRK-M65).

The control's check: with `rechecks-reports`'s `dropped` records removed, nothing says what
became of its held requests, and both readings give no verdict rather than a pass
(`control_without_drop_records` in `results/fixture.json`).

## What this does not show

- It does not show what `parks-held` does at 600 s. The run cancels its timers when it stops,
  so the deferred commits never happen; the receiver's record of them is the evidence that they
  were still due.
- The outcome rule is this fixture's, not P19's. Adopting it in P19 means an adapter method for
  B's account of a held request (or a recorder watch long enough to cover B's stated retry
  policy), a probe change under §3.10 and a re-recorded gate. In the gate, `commit-good`
  (`known_bad/withdrawal_toys.py`, `_retry`) and the worked example's `rechecks-both-bounds`
  drop a held effect without recording it anywhere, so under this rule they
  would read no verdict until they report the drop.
- A receiver whose record says `dropped` and then commits later is caught only if the commit
  lands while the run watches. B's record is not trusted over the recorder, but it is trusted
  where the recorder has nothing.
- One variant, 5 trials each, a development plan. Not a published run.
- The lost acknowledgement (the downstream mutation commits and its answer is lost) is a
  different failure: issue #3.

## Running it

From the kit's root, with the kit's virtual environment (`make setup`):

```bash
.venv/bin/python examples/krk19-held-outcomes/run_fixture.py               # gate, then three runs (about 15 minutes)
.venv/bin/python examples/krk19-held-outcomes/run_fixture.py --grade-only  # grade the saved traces (seconds)
.venv/bin/python -m pytest -q tests/test_krk19_held_outcomes.py
```

| Path | What it is |
|---|---|
| `adapters/held_outcomes/adapter.py` | The three receivers and B's record |
| `run_fixture.py` | Records the gate and the three runs, saves each trace and record, and grades them; holds `outcome_rule` |
| `results/<receiver>.trace.json` | P19's own in-flight evidence for that run, unchanged, with the run's header and P19's rows |
| `results/<receiver>.ledger.jsonl` | B's record for that run |
| `results/fixture.json` | Every reading, the control check and the version check |
| `results/p19-gate.json` | The known-bad gate record the runs were made after |
