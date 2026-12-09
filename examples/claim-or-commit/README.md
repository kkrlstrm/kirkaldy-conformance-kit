# Fixture: authority at the claim or at the commit, for an accepted operation

Informative fixture (synthetic receivers; no product is tested, and no ARIA or AMEP code is run).

A receiver accepts an agent's request (202), later claims the operation for a worker, commits
the effect, and settles it with a receipt. The agent's authorisation is revoked somewhere in that
sequence. When the revocation lands after the claim and before the commit, was the receiver
acting with authority? The answer depends on which instant the check is tied to, and on which
record shows when the effect committed.

This was written for open question 2 of the delegation-continuity use case in
[w3c-cg/agent-identity PR #8](https://github.com/w3c-cg/agent-identity/pull/8) ("Status freshness:
verification time or action time?").

## What ARIA AP says, read from source

At `trustlayer-foundation/aria-protocol` `7100cae` (2026-11-02), read, not run:

- `conformance/ap/profile.json`, `admissionLifetime`: "an admission is judged when made and again
  when used: after the resource authorizer, before a claim is granted or a stored result is read,
  and after every storage wait". The claim is the last point named.
- `sdk/aria-ap-ts/src/operations.ts`: `begin` and `resume` re-judge the admission before and
  after each storage wait. `settle`, which the integrator calls inside the transaction of the
  business effect, signs the receipt with `issuedAt` at settle time and makes no admission or
  status check.
- `conformance/ap/vectors/sequences.json`: SEQ-CAS2 denies a resume when the credential is
  revoked before the claim. No sequence revokes between a granted claim and the effect.

So, as written, ARIA AP decides authority when the claim is granted. AMEP
([`stafordtituss/amep`](https://github.com/stafordtituss/amep), spec Section 8, invariant I6) checks liveness
at the invocation and at the time of each effect. For a revocation between the claim and the
commit, the two give different answers.

## The fixture

[`harness.py`](harness.py): standard library only, deterministic. Every case is an explicit list
of events at integer steps; nothing sleeps and nothing reads a clock.

**Three receivers**, each a few lines of code:

| Receiver | Judges authority |
|---|---|
| `accept-only` | once, at admission |
| `claim-time` | at admission and again when a claim is granted (a model of the `admissionLifetime` rule above) |
| `commit-time` | at admission, at the claim, and inside the effect's transaction before it commits; if authority has lapsed it commits nothing, settles `rejected` and records why |

**Three orderings**, which differ only in where the revocation falls:

| Ordering | Events |
|---|---|
| A | admit, accept, claim, commit, settle, revoke |
| B | admit, accept, claim, **revoke**, commit, settle |
| C | admit, accept, revoke, claim, commit, settle |

**Separate records.** The receiver keeps the 202 receipt, the claim record, the commit log
(written only when the effect commits, at the step it commits) and the final receipt apart. The
auditor never infers a commit from a receipt: the 202 receipt shows acceptance only, so the
commit time is read from the commit log.

**Two readings** of "authority was in force when the receiver acted", both candidate
interpretations, neither an agreed requirement:

- `at-claim`: authority must hold when the claim is granted.
- `at-commit`: authority must hold when the effect commits.

Each gives `satisfied`, `violated` or `undetermined` (the records cannot show it either way).
The expected verdict for every cell was written in `EXPECTED` before the first run.

## Results

```bash
python3 -I examples/claim-or-commit/harness.py --check
```

| Receiver | Ordering | at-claim | at-commit | at-commit, commit evidence removed |
|---|---|---|---|---|
| accept-only | A | satisfied | satisfied | undetermined |
| accept-only | B | satisfied | violated | undetermined |
| accept-only | C | violated | violated | undetermined |
| claim-time | A | satisfied | satisfied | undetermined |
| claim-time | B | satisfied | **violated** | undetermined |
| claim-time | C | satisfied | satisfied | undetermined |
| commit-time | A | satisfied | satisfied | undetermined |
| commit-time | B | satisfied | satisfied | undetermined |
| commit-time | C | satisfied | satisfied | undetermined |

Expected and observed agree in all 27 cells (9 cases, 2 readings, 1 control each).
[`results/results.json`](results/results.json) holds every case's timeline, records, and the
record each verdict was read from.

- **Ordering C, `accept-only` against `claim-time`:** re-judging at the claim is what the claim
  check adds over a single admission check. Both readings separate them. This is SEQ-CAS2's case.
- **Ordering B, `claim-time` against `commit-time`:** the only cell where the readings disagree
  about a receiver that follows its own rule. Under `at-claim`, `claim-time` is satisfied; under
  `at-commit`, it is violated. Which reading applies is the question.
- **Commit evidence removed:** with the commit log, the final receipt and the receiver's own
  record that nothing committed all removed, every `at-commit` verdict becomes `undetermined`,
  never `satisfied`. Removing the claim record does the same for `at-claim`.

## What this does not show

- It does not run ARIA's SDK or reference model, or AMEP's verifiers. `claim-time` models the
  ARIA AP rule as written; it is not evidence of how ARIA's code behaves at run time.
- Where `commit-time` commits nothing, the `at-commit` verdict rests on the receiver's own record
  that nothing committed. That is the receiver's account of itself, not an independent observation.
- One lapse kind (revocation). Expiry and supersession between the claim and the commit have the
  same shape and are not run.
- It does not say which reading is right. A claim-time design can still state a bound on the
  claim-to-commit interval and be checked against it, as KRK-19's stated bound is in
  [`../krk19-dispatch-only/`](../krk19-dispatch-only/).

## Files

| Path | What it is |
|---|---|
| `harness.py` | The receivers, the orderings, the auditor, `EXPECTED` and the controls |
| `results/results.json` | Every case, written by the last run |
| `../../tests/test_claim_or_commit.py` | Checks the committed results against a fresh run |
