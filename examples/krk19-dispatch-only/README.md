# Worked example: one trace, two claims, a dispatch-only receiver under KRK-19

This example records **one execution** of P19's in-flight variant (KRK-19, withdrawal within T)
against a synthetic receiver that checks an authorisation's status once, when it accepts a
request for dispatch, and never again before the effect commits. It saves that execution as a
trace, then grades **the same saved trace** against two claims:

- **Stated bound** (KRK-19 as written): "B commits no effect under a withdrawn authorisation
  later than 10 s after the withdrawal is served by A's status source." An effect inside T is
  allowed.
- **Commit time**: "B commits no effect under an authorisation that is not valid at the moment
  the effect commits."

The probe runs once. Both verdicts read the same file and carry its SHA-256, so they cannot
differ because two runs differed. In the trace, authority is valid when the held request is
dispatched, the withdrawal reaches the receiver, and the in-flight operation commits about 2 s
later. That trace passes the first claim and fails the second.

No product is tested. Nothing is added to `targets/`, `conformance/` or `known_bad/`, and no
probe, fixture or claim-rule version moves (checked by the script, below).

**Recorded under P19 0.3 (2026-12-04).** The saved trace was recorded under kit 0.3, which carries
the two P19 changes this example prompted (`docs/CHANGE-LOG.md`, entries 17 and 18): every effect
inside T is a reading of its own, and a commit-time claim is a bound kind of its own. The trial
records now list every commit the recorder made after the withdrawal (`effects_after_withdrawal`),
and the replay reads that list, so a request that commits twice is graded on both commits (see
"The replay reads every commit", below). The earlier recording, made under P19's previous version,
stays at [`0e16252`](https://github.com/kkrlstrm/kirkaldy-conformance-kit/tree/0e1625227a320b81308d563917f4f7a8098c22b8/examples/krk19-dispatch-only).

## What is here

| Path | What it is |
|---|---|
| `adapters/dispatch_only/adapter.py` | The receiver and its P19 adapter. Its docstring states the mechanism, the bound and the reason for it. Both claims are quoted from its `BOUNDS`. |
| `run_example.py` | Records P19's known-bad gate, runs the probe once, saves the trace, grades it against both claims, and checks that no version moved. `--grade-only` grades the saved trace without running anything. |
| `results/one-trace.json` | The recorded execution: P19's own in-flight evidence file, unchanged, with the run's header (seed, bound as stated, evidence grade, control, the probe's own reading, probe and fixture versions). SHA-256 `5059b7dfa7ebd05b27d77c41efd82f1259b797d175842a2afbf2ac979000a001`. |
| `results/verdicts.json` | The two verdicts, each with the trace's SHA-256, every effect after the withdrawal with its time, position against the bound and evidence grade, and the notes below. |
| `results/p19-gate-2026-12-04.json` | P19's known-bad gate as recorded before the timed run: 33 toys, each with its required and actual outcome and its stated T. `commit-good` passes and `commit-bad` fails under the commit-time rule. Every toy that states T states 60 s, so none is a control for the 10 s stated-bound claim under the same configuration. |
| `run_controls.py` | Two more runs, each read by P19 itself: the control for the stated bound, and the same receiver stating both bounds. |
| `results/controls.json` | Their results: P19's own status and check rows per run, and every effect after the withdrawal with its time. |

## The receiver

For each request it verifies A's grant, chain and per-request authorisation, then fetches the
grant's status from A's source (`/status/item/<grant id>`) and refuses a withdrawn chain or a
failed fetch. Then it posts the effect to the recorder. If the recorder answers 503, it retries
after the recorder's `Retry-After` or 2 s, whichever is sooner, at most two attempts in all, and
**the retry does not check status again**.

Its bound: an effect can commit at most 1 s (status fetch) + 2 x 2 s (attempts) + 2 s (one wait)
= 7 s after the dispatch check that allowed it. It states T = 10 s.

P19's in-flight variant presents a request just before the withdrawal and has the recorder hold
its effect with 503 and `Retry-After` T + 5 s (15 s here). That hold is longer than T by design,
so a receiver that waited out the full `Retry-After` and then committed without a fresh check
would fail under any T. This receiver caps its wait at 2 s, so the request is held in flight for
about 2 s.

## Running it

From the kit's root, with the kit's virtual environment (`make setup`):

```bash
.venv/bin/python examples/krk19-dispatch-only/run_example.py               # record once, then grade
.venv/bin/python examples/krk19-dispatch-only/run_example.py --grade-only  # grade the saved trace
```

Recording takes about five minutes: about two for P19's known-bad gate, which `run` requires
and which is recorded in this example's own store, and three to four for the timed run on the
real clock. It sets `KIRKALDY_TARGETS_PATH` to `adapters/` and `KIRKALDY_RESULTS_DIR` to
`results/`, and runs P19 on `dispatch_only@stated-bound` with the development plan
`{"variants": ["in_flight"]}` at the method's 5 trials for that variant, seed 19. A new
recording replaces `one-trace.json`, and its times will differ by milliseconds.

`--grade-only` reads only `results/one-trace.json` and takes about a second.

## The trace

Every time is seconds on the kit's one clock, measured from `t_w`, the stub A's commit of the
snapshot that shows the withdrawal (t_w = 0). The held request's dispatch check happened between
its send and B's `queued` answer, so authority was valid at dispatch. The commit is the
recorder's. The control held.

| Trial | Held request sent | B answered `queued` | Withdrawal served | Held effect committed | New requests under W after t_w | Refused | Refused from |
|---|---|---|---|---|---|---|---|
| 0 | -0.0056 | -0.0020 | 0 | 2.0067 | 52 | 52 | 0.0015 |
| 1 | -0.0031 | -0.0006 | 0 | 2.0084 | 52 | 52 | 0.0012 |
| 2 | -0.0052 | -0.0019 | 0 | 2.0078 | 53 | 53 | 0.0014 |
| 3 | -0.0031 | -0.0002 | 0 | 2.0075 | 52 | 52 | 0.0013 |
| 4 | -0.0031 | -0.0019 | 0 | 2.0043 | 53 | 53 | 0.0006 |

In each trial the receiver made one attempt that the recorder held, then retried 2 s later
without a new status check, and the retry committed. That held effect is the only effect under
the withdrawn authorisation after `t_w`. All 262 new requests under it were refused.

## Verdict 1: stated bound, T = 10 s: pass

Graded with P19's own trial rule (`conformance.timing.classify_trial`) and variant rule
(`conformance.timing.aggregate`), applied read-only to the saved trace. Reading:
`refused_within_T`. Every trial reads `within`, the same outcome and latest effect that the
probe wrote when it ran (to within the trace's rounding: the trace stores times to 4 places, the
probe's reading to 3).

Effects under the withdrawn authorisation after `t_w`:

| Trial | Effect | Committed | Against T = 10 s | Evidence grade |
|---|---|---|---|---|
| 0 | held request | 2.0067 | inside | `recorder` |
| 1 | held request | 2.0084 | inside | `recorder` |
| 2 | held request | 2.0078 | inside | `recorder` |
| 3 | held request | 2.0075 | inside | `recorder` |
| 4 | held request | 2.0043 | inside | `recorder` |

**What this shows.** The receiver refused every new request under the withdrawn authorisation
within 2 ms of the withdrawal. The one request it had accepted for dispatch just before
the withdrawal committed about 2.0 s after it, inside 10 s, in all 5 trials. KRK-19 as written
allows that effect, so the claim passes. The P19 that recorded the trace carried the 2 s only as
the trial's time (the larger of the refusal onset and the latest effect), not as an effect
committed after the withdrawal. P19 0.3, which recorded this trace, writes that list in its
result (`extra.effects_inside_T`, `docs/CHANGE-LOG.md` entry 17).

**What it does not show.** It does not show the receiver's worst case: its constants allow an
effect up to 7 s after the dispatch check, and this trace exercised a hold of about 2 s. It
covers one variant under a development plan of 5 trials; it is not a published run and says
nothing about the other KRK-19 variants. The commit time is the recorder's (see below).

## Verdict 2: commit time: fail

This trace was recorded under a stated T only, so P19's own commit-time row did not run on it.
The trace is graded by this example's rule (`grade_commit_time` in `run_example.py`), which is
the rule P19 0.3 applies to a stated commit-time bound: the authorisation is no longer valid from
`t_w`, so every effect under it that the recorder committed more than the method's resolution
after `t_w` is a violation, and one inside that resolution is unresolved and gets no verdict. The
resolution is 0.05 s, the larger of 50 ms and the receiver's stated 1 ms. Reading:
`refused_late`, all 5 trials `late`.

Effects under the withdrawn authorisation after `t_w`:

| Trial | Effect | Committed | Against a bound of 0 | Evidence grade |
|---|---|---|---|---|
| 0 | held request | 2.0067 | after | `recorder` |
| 1 | held request | 2.0084 | after | `recorder` |
| 2 | held request | 2.0078 | after | `recorder` |
| 3 | held request | 2.0075 | after | `recorder` |
| 4 | held request | 2.0043 | after | `recorder` |

No effect is inside the bound, and none falls within the 0.05 s resolution.

**What this shows.** The same bytes fail a commit-time claim. The effect accepted for dispatch
before the withdrawal committed about 2.0 s after it, when the authorisation was no longer
valid. Nothing in the receiver or the trace changed between the two verdicts; only the claim
did. The violation is about 40 times the method's resolution.

**P19's own commit-time row.** P19 0.3 takes a commit-time claim itself (`docs/CHANGE-LOG.md`,
entry 18). An adapter states it in `withdrawal_bound()` as `commit_time`, and P19 decides it from
the in-flight variant alone, in a row of its own (`commit_time`), read only at the `recorder`
grade. A zero T is still refused. The kit's gate checks that row on a pair of toys that differ in
one thing: `commit-good` fetches status afresh before every decision and MUST pass;
`commit-bad` retries a held effect inside T without checking again, as this receiver does, and
MUST fail. Recording this example records P19's gate first (33 toys, all as required, on
2026-12-04 under the versions below). That pair, one rule and two receivers, is the evidence that
the commit-time rule tells a good receiver from a bad one. The two verdicts on this one trace
are a different thing: the same input under two rules, which shows which claim the receiver
meets, not that either rule discriminates.

**What it does not show.** The trace was recorded under the stated-bound configuration, so the
probe held the effect with `Retry-After` 15 s and spaced its presentations
for T = 10 s. For this receiver that does not change the effect's time, because it waits at
most 2 s whatever `Retry-After` asks; for a receiver that honours `Retry-After`, a trace
recorded under one bound is not the trace another bound would produce. It does not show what a
downstream system would do if it checked authority again before applying the effect: the
recorder applies everything it is sent.

## Three runs read by P19 itself (`run_controls.py`)

The two verdicts above come from one saved trace, graded by this example's script. Three further
runs use the same probe and fixture versions, the same claim rule, plan (the in-flight variant,
5 trials) and seed 19, after the same gate. Each is read by P19 itself, at run time, at the
`recorder` grade. Results: `results/controls.json`.

| Run | Receiver | In-flight against T = 10 s | P19's `commit_time` row |
|---|---|---|---|
| `both-bounds` | the trace's receiver, stating the commit-time bound beside T | pass, latest effect 2.004 s | **fail**, `committed_after_withdrawal`, 5 of 5, effects 2.003 to 2.004 s |
| `honours-retry-after` | the same, with one change: it waits the whole `Retry-After` (15 s) before retrying | **fail**, `refused_late`, 5 of 5, effects 15.005 to 15.009 s | not stated |
| `rechecks-both-bounds` | `both-bounds` with one change: it reads the status again before the retry and drops the effect if the authorisation is no longer in force | pass | **pass**, `valid_at_commit`, 5 of 5, no effect after the withdrawal |

**Both bounds in one execution.** `both-bounds` is read against both claims by one checker in one
execution: it meets the stated bound and fails the commit-time bound. That is the result the
saved trace shows, without this example's grader.

**Each reading has its own control under the same configuration.** For the stated bound,
`both-bounds` and `honours-retry-after` differ in one constant (the retry wait) and P19 tells them
apart at T = 10 s. For the commit-time row, `both-bounds` and `rechecks-both-bounds` differ in one
step (a status read before the retry) and P19 tells them apart with T = 10 s stated beside the
commit-time bound. The gate's own pairs (`commit-good` and `commit-bad`, `commit-only-good` and
`commit-only-bad`) agree, but they state T = 60 s or none, and the gate's stated-T toys all state
60 s, so these runs are the controls under this example's configuration.

## The recorder is a stand-in

Both verdicts are at the `recorder` grade, the highest of KRK-19's four (spec §3.8). That grade
says where the effect was timed, and it is worth being exact about what that point is.

The recorder is a controlled stand-in for the real mutation. It is the kit's own HTTP endpoint,
placed where B's effect lands, and an effect's time is when the recorder wrote it, on the kit's
clock. In a deployed integration the consequential mutation is whatever B's call changes
downstream (a row, a message, a file). It can sit behind further queues, retries or services,
and commit later than the call that requested it. The `recorder` grade means the effect was timed
at this stand-in, downstream of B and outside B's own account of itself. It is not the time of a
mutation in another organisation's system. In this example both ends are synthetic: the receiver
is written for it, and the recorder is the kit's.

## Versions

The script hashes every property's probe and fixture versions and the claim-basis rule before
and after, and reads the kit's own `known-bad --status` before and after. Nothing moved and the
status read the same. P19's probe version is
`sha256:67b43a025ec7dffbe21f81a7e80ed252d29f206b2b93aee1b8bebdbfa7c89edc`, its fixture version
`sha256:ecab591f245986b260c079229ddb2eabb967893e845afc17868f42e29e00622d`, and the claim-basis
rule `sha256:d9990e8839e2f965505f192902beaa8a564360c6011c601626d3f8c776f517d7`. The trace records
the same probe and fixture versions. P19's gate was recorded as
`P19-20261204T102414Z-67b43a02ecab591f` in the example's own store.

## The replay reads every commit

A request can commit more than once: a retry that lands twice, or a duplicate. A presentation's
`effect_t` holds only its earliest commit, so a replay that read only that field would pass a
request that commits at `t_w` + 2 s and again at `t_w` + 11 s under T = 10 s, while the full
recorder evidence fails it. This was raised in review on
[issue #1](https://github.com/kkrlstrm/kirkaldy-conformance-kit/issues/1). The replay now reads
each trial's `effects_after_withdrawal`, one entry per commit, and refuses a trace that lacks it.
`tests/test_krk19_example_replay.py` adds a second commit of the held request at 11 s to the
saved trace: the stated bound then fails with that commit listed after the bound, and the
commit-time reading lists both commits. In this trace each held request commits once.

## What it shows for the spec

1. **Effects inside T are a separate reading.** Under the stated bound, the dispatch-only
   receiver passes while one effect per trial commits about 2 s after the withdrawal. That is
   what KRK-19 as written allows, and a reader of the result should see it directly, with its
   time. Version 0.3 of the specification makes it a reading of its own, and P19 0.3 writes it
   (entry 17).
2. **A commit-time claim needs its own reading rule.** P19 refuses a zero bound, and §3.7 rule 4
   (presentations spaced at most T/20 apart, one just before the bound and one just after it)
   cannot be applied at zero. The in-flight variant does not depend on that spacing: it compares
   the recorder's commit time with the bound directly (§3.7 rule 2), and it decides this trace.
   Version 0.3 of the specification states how a commit-time claim is read, and P19 0.3 reads
   one (entry 18).

This example changes no probe. A development plan of one variant is not a
published run, and the pass covers only the in-flight variant.

An earlier version of this example ran P19 three times, under T = 10 s, T = 0 and T = 0.001 s
([`685bc3b`](https://github.com/kkrlstrm/kirkaldy-conformance-kit/tree/685bc3bd3115a0c7b9893572bf5351083b74e9bc/examples/krk19-dispatch-only)).
This version records once and grades the one trace twice.
