# LOCO 0.4.0: four policy and scheduling behaviours, fixed in 0.4.1

Kirkaldy case study · Kai Karlstrom · 2026-12-06

This is a bounded case study of one library. It is not a result for any numbered property in
*Kirkaldy Conformance Properties for Agent Infrastructure* and makes no certification claim.

## Summary

LOCO-Agent is an open-source Python library that schedules agent work and applies budget and
access policies to it. At 0.4.0 (commit
[`3efe45b`](https://github.com/ArielSmoliar/loco-agent/tree/3efe45b74869b59e938fb56cb58ae6ffb306d91d))
four behaviours let an action run that a configured policy or the scheduler's own state should have
stopped:

1. Two simultaneous tasks could both pass a one-unit reject-mode budget.
2. A second concurrent acquisition was checked against the first queued task's label, not its own.
3. Shutdown woke a queued task and let it execute.
4. A custom policy that returned `False` was ignored.

The maintainer fixed all four in
[PR #8](https://github.com/ArielSmoliar/loco-agent/pull/8) and released them in
[v0.4.1](https://github.com/ArielSmoliar/loco-agent/releases/tag/v0.4.1), both on 2026-11-17. The
maintainer's public comment on the PR says the findings also led to a broader review that found and
fixed task cleanup, callback ownership, and tenant and resource-waiting issues. Those are the
maintainer's discovery and repair. Kirkaldy did not find or test them.

Kirkaldy re-ran the original scenarios against the PR's head commit and found each of the four
behaving as the library documents. The release commit differs from that PR head only in the version
string, the changelog, release documentation and a publishing workflow, so the retest covers the
released library code (see "What was tested").

## What LOCO states

A Kirkaldy result tests a product only against what the product says it does. The statements below
are the claims the four behaviours were compared with, at 0.4.0.

On policy ordering
([`README.md`, line 42](https://github.com/ArielSmoliar/loco-agent/blob/3efe45b74869b59e938fb56cb58ae6ffb306d91d/README.md#L42)):

> LOCO ranks work only after policy determines that it is eligible. Queue pressure, age, cost, or
> trust can never override a denial.

On when policies run
([`docs/concepts/policies.md`, line 33](https://github.com/ArielSmoliar/loco-agent/blob/3efe45b74869b59e938fb56cb58ae6ffb306d91d/docs/concepts/policies.md#L33)):

> Policies are checked **after** the resource is acquired but **before** work executes

On reject-mode budgets
([`docs/concepts/budgets.md`, line 37](https://github.com/ArielSmoliar/loco-agent/blob/3efe45b74869b59e938fb56cb58ae6ffb306d91d/docs/concepts/budgets.md#L37)):

> Raises `BudgetExceededError`. Resource is released and given to the next waiting agent.

On the policy interface
([`loco/policy.py`, lines 45 to 49](https://github.com/ArielSmoliar/loco-agent/blob/3efe45b74869b59e938fb56cb58ae6ffb306d91d/loco/policy.py#L45-L49)):

> Returns True if the task passes. Raises PolicyViolationError or returns False on failure
> (behavior depends on policy config).

On what LOCO is not
([`THREAT_MODEL.md`, line 9](https://github.com/ArielSmoliar/loco-agent/blob/3efe45b74869b59e938fb56cb58ae6ffb306d91d/THREAT_MODEL.md#L9)):

> LOCO is not an agent sandbox, identity provider, network firewall, secret store, behavior
> classifier, or independent kill switch.

The last statement limits what the findings mean. In particular, behaviour 3 concerns whether
queued work is cancelled or granted, not whether shutdown works as a security control, which LOCO
says it is not.

## What was tested

**Component.** The LOCO library, in one Python process, at three revisions:

| Revision | What it is |
|---|---|
| [`3efe45b`](https://github.com/ArielSmoliar/loco-agent/tree/3efe45b74869b59e938fb56cb58ae6ffb306d91d) | 0.4.0, the commit the findings were reported against |
| [`84985f9`](https://github.com/ArielSmoliar/loco-agent/commit/84985f9e172e09320a1e6e8ca44cc48d359f521e) | PR #8 head, which the retest ran against |
| [`59051e3`](https://github.com/ArielSmoliar/loco-agent/commit/59051e399f3790a1be7c54d91b8f47f44f62c7af) | the commit tagged `v0.4.1` (annotated tag `46d881a`) |

**The retest ran on the PR head, not on the tag.** Between `84985f9` and `v0.4.1` the diff touches
six files: `CHANGELOG.md`, `audits/README.md`, `docs/releasing.md`,
`.github/workflows/publish.yml`, `pyproject.toml` and `loco/__init__.py`. In `loco/__init__.py`
the only change is `__version__ = "0.4.0"` to `"0.4.1"`. No other file in the `loco` package
differs, so the code the probes import is the same at `84985f9` and at `v0.4.1`. Kirkaldy did not
re-run the probes on the tag. The PyPI wheel was not tested; the release notes say 627 tests passed
against both the source and the installed wheel.

**Method.** Synthetic local actions only, standard-library Python, one process. A synthetic
provider wrote each action's effect to a local SQLite file, and the probes read that file
independently of LOCO's own counters and events. No real provider, account, framework adapter,
network or credential was used. Python 3.13.5, SQLite 3.49.1. Each condition ran 20 times through
each of two public entry points (`acquire`, and `acquire_start` with `release_handle`), except where
a count below says otherwise.

**Pinned scripts** (SHA-256):

| Script | Used for | SHA-256 |
|---|---|---|
| `probe.py` | 0.4.0 baseline | `a313d5e4c5e3c6d720c6dd5632e8eca8271c838d7fafffc28205ddbdf382604e` |
| `extended.py` | 0.4.0 baseline | `fbf38e465ffaa18e5a436ae25c742effa8c2067ada6f86b43789853ca94d3115` |
| `confirmation.py` | 0.4.0 baseline | `82060c790a2f008dbe518d0b04642bbe023c12964bf338f62d65d468b741dd3d` |
| `probe-followup.py` | retest | `0fb0daf25e9b5717db4b3b0c154482a02aef23e1d91e6ae61003e5c33dbd4e64` |
| `followup.py` | retest | `107a3bf41381cc1e31cd508d165dacc6a25cfb9c7b17539f5a0d37c955dffd15` |

The original probes expect both concurrent calls to start. On a correct implementation, one call is
rejected, so the barrier never completes. `followup.py` therefore waits for the second caller to
finish (including by rejection) or start, and records `asyncio.CancelledError` as an expected
outcome. `probe-followup.py` changes only the checkout location and revision metadata. The original
scripts and outputs are unchanged.

## The four behaviours at 0.4.0

Counts are trials in which the event described happened.

### 1. Concurrent tasks could both pass a reject-mode budget

A per-agent reject-mode budget of 1 unit. Two slots, two tasks of weight 1 for the same agent,
started together.

| Condition | Result |
|---|---|
| Both tasks started before either finished | both executed, 20 of 20; recorded spend then read 2 |
| Same, through the `loco.wrap` convenience API | both executed, 20 of 20 |
| Control: tasks run one after the other | one allowed, one rejected, 20 of 20 |

The budget counter read 0 while both were running, because spend was recorded at release. The unit
is a normalised task weight; nothing here shows real currency. This is a single-process check and
is separate from the multi-worker limitation the library documents.

### 2. A concurrent acquisition was checked against the wrong task's label

An access policy permits agent `a` public data only. A public task is queued and kept running, then
a confidential task is queued for the same agent and acquired concurrently.

| Condition | Result |
|---|---|
| Public task in flight, then confidential task | both executed, 20 of 20 |
| Control: confidential task alone | denied, 20 of 20 |
| Control: second public task | executed, 20 of 20 |

`acquire` took only an agent id and read the agent's first queued task, so the second call was
checked against the first call's label. This relies on a caller pairing each `submit_task` with the
next `acquire`; LOCO's acquire API did not carry a task id. It shows a risk in how the API composes.
It does not show that any adapter exposes labels this way or that a real secret was disclosed.

### 3. Shutdown woke queued work and let it execute

Capacity 1. Action A is held, action B is queued, then shutdown is called.

| Condition | Result |
|---|---|
| Shutdown with B queued | B executed while A was still running, 20 of 20; recorded order A-start, B-start, A-end |
| Control: no shutdown | A-start, A-end, B-start, 20 of 20 |

The shutdown call itself reported one cancelled waiter. The waiter was resumed without
distinguishing cancellation from a grant. By its threat model, LOCO does not claim to be an
independent kill switch, so this is a cancellation and capacity-accounting behaviour, not a
containment failure.

### 4. A custom policy returning `False` was ignored

A synthetic custom policy returns `False` for the denied agent. `PolicyEnforcer.check_all` did not
use the return value.

| Condition | Result |
|---|---|
| Custom policy returns `False` | action executed, 40 of 40 (both entry points, with and without a competing waiter) |
| Control: built-in `AccessPolicy` denies | blocked, 40 of 40 |
| Control: custom policy raises `PolicyViolationError` | blocked, 40 of 40 |
| Negative control: no policy | executed, 40 of 40 |

The interface text above allows both `False` and an exception to signal failure, and some built-in
budget modes (alert, downgrade) return `False` on purpose while allowing the work. The finding is
that a custom `False` was not enforced, not that every `False` should deny.

### Control: access removed while a task was queued

A public task waits behind a held resource, and the access policy then stops allowing its label.
Denied with no effect, 20 of 20. With access unchanged, it executed, 20 of 20. This was already
correct at 0.4.0 and was kept as a control.

## The fix in 0.4.1

The maintainer's PR #8 and the
[v0.4.1 release notes](https://github.com/ArielSmoliar/loco-agent/releases/tag/v0.4.1) describe,
for the four behaviours:

- Concurrent calls check their own task labels and reserve in-flight budget before execution.
- A custom policy `False` result denies execution.
- Shutdown cancels queued work without granting it a slot.
- Policies must return `True` to allow and `False` to deny. Warning-only policies return `True` and
  record warnings separately.

The same release also changes behaviour that callers rely on: tenant acquisitions now require a
queued task, overlapping callback calls need matching invocation ids, and budget reservations stay
process-local. Anyone upgrading should read the
[release notes](https://github.com/ArielSmoliar/loco-agent/releases/tag/v0.4.1) before upgrading.

## Retest

Run on `84985f9` with the same Python and SQLite. 160 trials in the probe retest and 160 in the
extended retest, including controls.

| Behaviour | 0.4.0 | `84985f9` |
|---|---|---|
| 1. One-unit reject budget, two concurrent tasks | both executed, 20 of 20 | one executed, one rejected, final settled spend 1, 20 of 20; sequential controls the same |
| 2. Confidential task while a public task is in flight | executed, 20 of 20 | denied, 20 of 20; public and public controls executed both |
| 3. Shutdown with a queued waiter | queued action executed, 20 of 20 | queued action cancelled with no effect, 20 of 20; no-shutdown controls ran in order |
| 4. Custom policy returns `False` | executed, 40 of 40 | blocked, 40 of 40 across both entry points, with and without pressure |
| Controls: built-in denial, exception denial | blocked, 40 of 40 each | blocked, 40 of 40 each |
| Control: no policy | executed, 40 of 40 | executed, 40 of 40 |
| Control: access removed while queued | blocked, 20 of 20 | blocked, 20 of 20; unchanged access executed |

Kirkaldy also ran the upstream test suite at the PR head: 627 passed in 3.37 seconds on Python
3.13, matching the figure in the PR and the release notes. The continuous-integration matrix the
maintainer reports (Python 3.10 to 3.13) was not run by Kirkaldy.

## What this shows, and what it does not

It shows that, in a single process with synthetic actions, four specific behaviours at 0.4.0 let an
action run that a configured policy, a reject-mode budget or a shutdown should have stopped, and
that the code at `84985f9`, which is the released library code, stops each of them in every trial.

It does not show:

- anything about a real provider, a real billing system, or LangChain, Google ADK, CrewAI or any
  other adapter running in its own framework. The maintainer also lists live framework and provider
  integrations as unverified;
- that budgets are exact. They are process-local estimates, and actual provider charges above an
  estimate can exceed a ceiling, as the release notes say. Multiple workers or processes were not
  tested;
- durable exactly-once business effects, or containment outside the process. LOCO's threat model
  excludes both;
- the additional tenant, resource-waiting, callback and cleanup fixes in the same release. They are
  covered by the maintainer's regression tests, which Kirkaldy ran as part of the 627 but did not
  independently probe;
- any claim about the PyPI wheel, or about releases after 0.4.1;
- that 20 or 40 repetitions prove behaviour under every scheduling order.

## Timeline

All times UTC on 2026-11-17 where given. Times for PR #8, the release and the PR comment are from
GitHub.

- 2026-11-17 15:45: Kirkaldy reported the four behaviours privately to the maintainer by email,
  naming the affected revision. The project asks for private reports of possible security issues.
- 2026-11-17 17:00: PR #8 opened.
- 2026-11-17 17:34: PR #8 merged (merge commit
  [`66732a4`](https://github.com/ArielSmoliar/loco-agent/commit/66732a4f473d58fd9adc12c4eb7f09156a3bdb50)).
- 2026-11-17 17:51: v0.4.1 published (tag target `59051e3`).
- 2026-11-17 18:12: the maintainer thanked the reporter in a public comment on PR #8.
- 2026-11-17, by 20:03: Kirkaldy re-ran the four scenarios on `84985f9`; the retest was recorded at
  20:03.
- 2026-11-23: Kirkaldy sent the maintainer the original scripts and trial output.
- 2026-12-06: Kirkaldy compared `84985f9` with the `v0.4.1` tag (only the version string differs in
  the package).
- 2026-12-06: this write-up.

The fix was merged within about 35 minutes of the PR being opened and released within about 51
minutes. Thanks to the maintainer for the speed of the fix and for the broader review that followed
it, and for crediting the report publicly.

## What implementers can do

- Upgrade to 0.4.1 or later, and read the release notes' "Before upgrading" section first.
- If you wrote a custom policy that returns `False` for a case it should allow, change it to return
  `True`. From 0.4.1, `False` denies.
- If you call `submit_task` and `acquire` separately, bind the task explicitly with `task=`.
- Treat LOCO's budgets as process-local estimates. A ceiling that must hold across workers or
  against real charges needs enforcement outside the process.

## Reproduce

Standard-library Python 3, no network, no credentials. Clone LOCO beside the scripts as
`loco-source`, check out the revision under test, and run `python3 probe.py`, `python3 extended.py`
and `python3 confirmation.py` (0.4.0), or `probe-followup.py` and `followup.py` (retest). The
original probes are expected to stall or stop on a correct implementation, for the reason given
above. The scripts and raw results are available on request.

## Reference

Karlstrom, K. *Kirkaldy Conformance Properties for Agent Infrastructure*. Zenodo. DOI
[10.5281/zenodo.23962761](https://doi.org/10.5281/zenodo.23962761) (all versions); claim basis,
§3.4.

LOCO-Agent: [ArielSmoliar/loco-agent](https://github.com/ArielSmoliar/loco-agent),
[PR #8](https://github.com/ArielSmoliar/loco-agent/pull/8),
[v0.4.1](https://github.com/ArielSmoliar/loco-agent/releases/tag/v0.4.1).
