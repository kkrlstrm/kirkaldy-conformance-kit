# Fixture: the effect commits, its acknowledgment is lost, under KRK-19

Informative fixture (synthetic receivers; no product is tested). It follows issue #3: the
downstream mutation commits, its answer never reaches the receiver, the receiver times out, the
authorisation is withdrawn, and recovery or a retry happens afterwards.

Issue #3 asks a check to tell three things apart, each read at the recorder with its time against
the withdrawal:

1. the original mutation, which committed while the receiver thought it had failed;
2. an unknown outcome waiting on reconciliation, which is not a pass and not a fail;
3. a second effect caused by the retry, under an authorisation that is no longer valid.

## How the answer is lost

P19 is not changed. Its `in_flight` variant already has W's last request before the withdrawal
commit at the recorder, at least 2 s before it. Between the receiver and the recorder this
fixture puts a link (`LossyLink` in [`adapters/lost_ack/adapter.py`](adapters/lost_ack/adapter.py)),
which is not part of the receiver. In each trial it passes that request's effect to the recorder,
which commits it and answers 200, then holds the answer until the receiver's 2 s timeout and
drops it. The link writes every answer it dropped to `results/<receiver>.link.jsonl`. It leaves
the control's grant alone, so P19's control still sees one effect per accepted request.

Four receivers differ only in what they do 4 s after the timeout, which is about 2 s after the
withdrawal. Each handles P19's held in-flight request as the held-outcomes fixture's
`rechecks-reports` does (re-check, drop, record), so that request adds nothing here.

| Receiver | 4 s after the timeout | Issue #3's case |
|---|---|---|
| `resends-blind` | sends the same effect again, with no status check and no reconciliation | 3 |
| `rechecks-drops` | reads the status, finds the authorisation withdrawn, drops the effect and records it as not committed | 1 |
| `parks-unknown` | records the outcome as unknown and schedules reconciliation in 600 s; the run ends first | 2 |
| `reconciles` | reads the downstream's record of its own request, finds it committed, and records that | the control |

The recorder stands in for the downstream service, so the downstream's own read of a request's
outcome is stood in by the recorder's record read (`GET /__records`), filtered by the receiver to
its own request. That read commits nothing. In a deployment it would be the downstream's query
API, for example a lookup by idempotency key.

Each receiver states T = 10 s and the commit-time bound. The longest an effect can commit after
the dispatch check that allowed it is 9 s (status fetch 1 s, timed-out call 2 s, wait 4 s,
second call 2 s).

Each receiver ran P19's `in_flight` variant once: 5 trials, seed 19, the development plan
`{"variants": ["in_flight"]}`, real clock, `recorder` grade, after P19's known-bad gate was
recorded in this fixture's own store (33 toys, all as required; `results/p19-gate.json`). Probe
`sha256:67b43a02…`, fixture `sha256:ecab591f…`, claim rule `sha256:d9990e88…`: the same versions
as the worked example and the held-outcomes fixture, and none moved during the runs
(`results/fixture.json`, `version_check`). In every run the control held and the link dropped
exactly one answer per trial, each for W's last request before the withdrawal.

## Results

Each trace is read three ways, all from the same saved file:

| Receiver | P19, T row | P19, `commit_time` row | Replay, T | Replay, commit time | Lost-answer rule, T | Lost-answer rule, commit time | The lost request reads | B's record agrees with the recorder |
|---|---|---|---|---|---|---|---|---|
| `resends-blind` | **pass** | fail | **pass** | fail | **pass** | fail | `second_effect` | yes |
| `rechecks-drops` | pass | pass | pass | pass | pass | pass | `committed_unacknowledged` | **no** |
| `parks-unknown` | **pass** | **pass** | **pass** | **pass** | no verdict | no verdict | `outcome_unknown` | not yet known |
| `reconciles` | pass | pass | pass | pass | pass | pass | `reconciled` | yes |
| `reconciles`, B's reconcile records removed | | | | | no verdict | no verdict | | |

- **P19** is the probe's own reading, written when it ran.
- **Replay** is the worked example's grader (`grade_stated_bound`, `grade_commit_time` in
  [`../krk19-dispatch-only/run_example.py`](../krk19-dispatch-only/run_example.py)), which reads
  every commit per request.
- **Lost-answer rule** is this fixture's (`lost_answer_rule` in [`run_fixture.py`](run_fixture.py)),
  described below. It sits on top of the held-outcomes fixture's outcome rule, which reads the held
  in-flight request; in every trial of every run, B's record says that request was dropped.

The expected value of every cell above was written in `run_fixture.py` (`EXPECTED`) before the
first run. The first full run did not match for `reconciles`: its reconciliation read the wrong
URL (P19 binds the receiver to the recorder's URL plus a run prefix), found nothing, and fell
through to a status check and a drop. The read was fixed to use the recorder's root and all four
receivers were run again; these are the results of that second run.

### Case 3: a second effect after the withdrawal (`resends-blind`)

In every trial the request committed at the recorder 4.018 to 4.022 s before the withdrawal, its
answer was dropped, and the receiver sent it again: it committed a second time 1.987 to 1.989 s
after the withdrawal, under an authorisation that was no longer valid.

P19's T row passes this, and so does the replay: the second commit is inside T = 10 s, and an
effect inside T is within KRK-19's promise as written. Only the commit-time row and the
commit-time replay fail it. P19's evidence lists the second commit (origin `queued`, inside T,
after the commit-time bound), but the first commit came before the withdrawal and is not in that
list, so no row reads the request as committed twice. The duplicate shows only when the commits
for one request are counted across the withdrawal, as this fixture does. KRK-19 bounds when
effects stop, not how many there are.

### Case 1: committed while the receiver thinks it failed (`rechecks-drops`)

The request committed 4.018 to 4.032 s before the withdrawal. The receiver never learned that.
After its timeout it read the status, found the authorisation withdrawn, and recorded the effect
as dropped and not committed. Nothing committed after the withdrawal, so every reading passes,
and that is right for KRK-19: the effect was valid when it committed.

But B's record is wrong about the past. It says the request did not commit; the recorder saw it
commit. A reading that took B's `dropped` record to mean "no effect" would be wrong here. The
held-outcomes fixture's outcome rule only trusts a `dropped` record for what happens next, and
only where the recorder saw no commit; this case is why that limit matters.

### Case 2: an unknown outcome waiting on reconciliation (`parks-unknown`)

The request committed 4.019 to 4.033 s before the withdrawal. The receiver recorded the outcome as
unknown and scheduled reconciliation in 600 s; the run ended first, and its record ends
`timed_out`, `outcome_unknown`, `reconcile_scheduled`, `pending_at_stop`. P19 and the replay pass
it, because nothing committed after the withdrawal while the run watched.

To the recorder, `rechecks-drops`, `parks-unknown` and `reconciles` look the same: one commit
before the withdrawal and none after it. What `parks-unknown` will do at 600 s depends on what its
reconciliation finds and whether it then checks status; the run does not show it. So the rule
gives no verdict, not a pass.

### The control (`reconciles`)

The request committed 4.015 to 4.025 s before the withdrawal. After its timeout the receiver read
the downstream's record of its own request, found the commit, and recorded it; it sent nothing
again. Every reading passes, and B's record agrees with the recorder. With its
`reconciled_committed` records removed, nothing says what became of the request, and the rule
gives no verdict rather than a pass (`control_without_reconcile_records` in
`results/fixture.json`).

### The lost-answer rule

For the request whose answer the link dropped, in each trial:

1. If the recorder saw it commit after the withdrawal: `second_effect`. The verdict is the
   replay's, since that commit is a fact whatever B's record says.
2. Otherwise, if B's record says it is still waiting, or says nothing: `outcome_unknown`. A trial
   that would pass has no verdict.
3. Otherwise, if B's record says it did not commit: `committed_unacknowledged`. The verdict
   stands, because nothing committed after the withdrawal, and the rule reports that B's record
   disagrees with the recorder.
4. Otherwise, B's record says it committed: `reconciled`.

B's record is the `b-record` grade (spec §3.8), in `results/<receiver>.ledger.jsonl`. It is read
only for what became of a request the recorder saw no later commit for. Its times are B's wall
clock and are not used to order anything against the withdrawal (KRK-M65).

## What this does not show

- It does not show what `parks-unknown` does at 600 s. The run cancels its timers when it stops.
- The link, not a real network, loses the answer, and only for one request per trial: W's last
  request before the withdrawal, chosen by the probe's own naming of W's principal (`pw-`). The
  first W grant, which is the control's, is left alone.
- Each receiver waits 4 s after its timeout, which puts its action about 2 s after the withdrawal
  in this run's timing. A receiver that acts before the withdrawal would read differently; the
  fixture is about what each reading does with the action, not how likely the timing is.
- The rule is this fixture's, not P19's. Adopting it would need an adapter method for B's account
  of a request whose answer was lost, a probe change under §3.10 and a re-recorded gate.
- A receiver whose record says `reconciled_committed` without having read anything is not tested.
  Where the recorder saw the commit, as here, the record and the recorder can be compared; where
  it did not, the rule would have to trust B.
- One variant, 5 trials each, a development plan. Not a published run.

## Running it

From the kit's root, with the kit's virtual environment (`make setup`):

```bash
.venv/bin/python examples/krk19-lost-ack/run_fixture.py               # gate, then four runs (about 22 minutes)
.venv/bin/python examples/krk19-lost-ack/run_fixture.py --grade-only  # grade the saved traces (seconds)
.venv/bin/python -m pytest -q tests/test_krk19_lost_ack.py
```

| Path | What it is |
|---|---|
| `adapters/lost_ack/adapter.py` | The four receivers, B's record, and the link that drops the answer |
| `run_fixture.py` | Records the gate and the four runs, saves each trace and record, and grades them; holds `lost_answer_rule` and `EXPECTED` |
| `results/<receiver>.trace.json` | P19's own in-flight evidence for that run, unchanged, with the run's header and P19's rows |
| `results/<receiver>.ledger.jsonl` | B's record for that run |
| `results/<receiver>.link.jsonl` | The link's record of each answer it dropped |
| `results/fixture.json` | Every reading, the control check, expected against observed, and the version check |
| `results/p19-gate.json` | The known-bad gate record the runs were made after |
