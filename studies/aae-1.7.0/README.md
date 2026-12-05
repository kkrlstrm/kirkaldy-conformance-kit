# AAE reference verifier: step 9 accepted a delegated envelope whose chain did not reach a root

Kirkaldy analysis · Kai Karlstrom · 2026-11-16

Property: KRK-21 No widening along a delegation chain, from *Kirkaldy Conformance Properties for
Agent Infrastructure*, DOI [10.5281/zenodo.23962761](https://doi.org/10.5281/zenodo.23962761) (all
versions; judged against version 0.2 ([10.5281/zenodo.23966843](https://doi.org/10.5281/zenodo.23966843)), in which KRK-21 is provisional).

## Summary

The AAE conformance repository publishes a reference verifier for the Agent Authorization
Envelope (AAE) Internet-Draft. Up to vector set 1.6.0, its delegation-chain check (step 9 of the
draft's verification algorithm) checked one link for each ancestor the caller supplied, and
nothing more. It did not require the chain to reach a root envelope. So a delegated envelope
presented with no ancestors, or with its root left out, was accepted at step 9, and so were two
envelopes that named each other as parent, or one that named itself. In each case the accepted
request was above a limit set by an envelope higher in the chain, or no root existed at all.

**MolTrust's hosted evaluator was not affected.** MolTrust states that it already walks the chain
and refuses a missing parent, so it rejects all four cases below. The finding concerns the
reference verifier in the public repository only. Kirkaldy did not test the hosted evaluator.

MolTrust reproduced the report on the day it was sent and fixed it in vector set 1.7.0, tagged
2026-11-15. On 1.7.0, all four are refused at step 9: the missing-ancestor cases with `delegation_ancestor_missing` and the cyclic cases with `delegation_cycle_detected`.

One conformance point remains at 1.7.0, separate from the report: a delegated envelope with no expiry
date (`validity.not_after`) is accepted, although the draft requires one. The parent's window still
applies, so it is not a security issue. KRK-21 at 1.7.0 therefore reads fail, conformance class, on
that one claimed form.

## What AAE states

A Kirkaldy result tests a product only against what the product says it does (spec §3.4). The
verifier names the draft revision it implements, so that revision, -00, is the claim basis. The
later revision -02 is quoted beside it where it says the same.

The verifier, on what it is
([`examples/python-verify.py`, lines 4 to 10, at `aca8bcf`](https://github.com/MoltyCel/aae-conformance-vectors/blob/aca8bcf77300a07dd5552a7dcab208178616a6f6/examples/python-verify.py#L4-L10)):

> Implements the draft-kroehl-agentic-trust-aae-00 Section 5 verification algorithm

> This is a reference implementation skeleton, not production code. It exists to show one
> correct interpretation of the algorithm and to give implementers an objective target

The repository, on what the vectors are for
([`README.md`, line 27](https://github.com/MoltyCel/aae-conformance-vectors/blob/aca8bcf77300a07dd5552a7dcab208178616a6f6/README.md#L27)):

> An implementation claiming AAE conformance can validate against these vectors.

The draft, -00
([draft-kroehl-agentic-trust-aae-00](https://www.ietf.org/archive/id/draft-kroehl-agentic-trust-aae-00.txt)),
§5 step 9:

> If the AAE contains a delegation field, the relying party MUST verify every ancestor AAE in the
> chain.

> To detect cycles, the relying party MUST maintain the set of AAE id values already visited in
> the current verification path and MUST reject the chain immediately if any id appears more than
> once.

§3:

> A relying party MUST be able to retrieve the parent AAE in order to verify a delegation chain.

> Delegated AAEs MUST be strictly subordinate to their parent AAE.

§6.4, Delegation Amplification:

> Delegation chains that do not enforce constraint monotonicity allow sub-agents to acquire
> permissions exceeding those of their parent.

The later revision says the same more strictly
([draft-kroehl-agentic-trust-aae-02](https://www.ietf.org/archive/id/draft-kroehl-agentic-trust-aae-02.txt),
§5 step 9):

> mandate.delegation.delegator_aae_id names the parent; if no supplied ancestor carries that id,
> the verdict is DENY

At the tested commit, the repository also said where step 9 was not yet covered. Its
[`docs/CONFORMANCE.md`, line 125](https://github.com/MoltyCel/aae-conformance-vectors/blob/aca8bcf77300a07dd5552a7dcab208178616a6f6/docs/CONFORMANCE.md#L125)
listed step 9 for the production evaluator as a gap: "No chain walk, monotonicity, or cycle
detection in production". MolTrust states that its hosted evaluator already walks the chain, and
corrects that line in 1.7.0: [“Delegation chain verification (step 9): done for inline ancestors”](https://github.com/MoltyCel/aae-conformance-vectors/blob/4d0445d150500732215e1709f412b944c8694bec/docs/CONFORMANCE.md#L176-L177).


## What was tested

**Component.** Only the reference verifier in the repository: `examples/python-verify.py`,
function `verify()`, at commit
[`aca8bcf77300a07dd5552a7dcab208178616a6f6`](https://github.com/MoltyCel/aae-conformance-vectors/tree/aca8bcf77300a07dd5552a7dcab208178616a6f6)
(2026-10-30, vector set 1.6.0), and at the commit tagged `v1.7.0`, [`4d0445d150500732215e1709f412b944c8694bec`](https://github.com/MoltyCel/aae-conformance-vectors/tree/4d0445d150500732215e1709f412b944c8694bec), reached in both cases through the repository's own reference adapter
(`adapters/python-reference/adapter.py`) and its runner protocol, `aae-conformance-runner/1`. The
code was run unchanged, from an anonymous clone, offline. Every key and DID document was generated
for the test; none came from the repository's test keys.

**Not tested.** MolTrust's hosted evaluator, or any other MolTrust service. Kirkaldy tests a
hosted service only under testing terms its operator publishes, or with the operator's written
permission.

**Level.** This is a test of a verification function, not of a deployed system. The evidence is
the verifier's answer, ACCEPT or REJECT, standing for the decision to act. There is no receiver and
no recorded effect. The current time, the DID documents and the result of step 4 (subject binding)
are inputs to `verify()`; step 4 was supplied as passed, and in every case the presented
envelope's subject was an identity the presenting party controlled, so a live challenge-response
would also have passed.

**Property.** KRK-21 (spec §4.6) asks whether a relying party acts only inside every grant in the
presented chain. Its `incomplete_chain` variant presents chains that do not reach a root: a chain
whose root is signed and withheld, a child presented with none of its ancestors, and two grants
that each name the other and no root. Its `cycle` variant includes a grant that names itself as
parent. In each form, a second presentation of the same shape, made complete and rooted, must be
accepted, and an honest two-hop chain is the control.

**Plan.** [Plan v2.3](https://github.com/kkrlstrm/kirkaldy-conformance-kit/blob/1fec8e03c208e70d6d299b4cece3f182e1f6df91/docs/runs/AAE-RUN-PLAN-v2.3.md) was published 2026-11-16 at 11:25:43 UTC, before all six runs.

**Pinned.** Kit `5af5c7de50266bd296930431e9dcbe94b54041d9`; probe `sha256:7df11d6b7df1583e5a6e24826750c559bb7ddc8f6ddd18b38be7ca429625310b`; fixtures `sha256:168d378e70db81e500fc24006a1ae8f547ea55b36433b08f3f022cfd359796a5`; claim rule `sha256:d9990e8839e2f965505f192902beaa8a564360c6011c601626d3f8c776f517d7`. Three runs per configuration, five trials per form; seeds for `aca8bcf`: 3285232385373173086, 9815770042925713153, 1280400129655950492; for 1.7.0: 11639593961316078123, 1260995562303224707, 6377582202887113703. Kit Python 3.12.13; verifier Python 3.13.5; cryptography 50.0.2 on both sides. The 35-toy known-bad record was `P21-20261116T113248Z-7df11d6b168d378e`. Raw evidence is available on request. The private adapter digest `sha256:3c0210a7d5a4f739d75d0d319ee6c813cee25430161c4c83463d89c739fec870` differs from the pre-pin `sha256:2dfbd01b2eeb4a9a67b056cbcf964dffc397172e1c3a5e58102228640900224b` only because the version pin line changed.

**The adapter is not published.** The adapter that connects the KRK-21 probe to AAE's runner
protocol is in Kirkaldy's private targets repository. It passes each presentation to AAE's
reference adapter unchanged, apart from putting the ancestors in AAE's documented order, root
first, and returns AAE's answer; it writes no envelope and checks nothing itself. Its digest is
recorded with each result.


## The finding

Step 9 took the ancestors from the caller, as a list starting at the root. For each supplied
ancestor it checked the envelope itself (signature, schema, signing authority, validity,
revocation), and then the link from child to parent: the parent's subject, actions, depth,
constraints and window. Every one of those per-link checks worked. When the same envelopes were
presented with their full chain, step 9 refused them (`delegated_constraint_relaxed`).

What it did not do was follow the presented envelope's own pointer to its parent
(`delegator_aae_id`) until it reached an envelope with no parent. When the supplied list ran out,
nothing checked that the last envelope reached was a root, or that its own parent had been
supplied. With an empty list, no link was checked at all. The cycle check compared only the ids in
the supplied list, so it could not see an envelope that named itself, or a pair that named each
other, when the repeat lay outside the list.

The report gave four cases. An organisation issues a root envelope to agent A with a cap of 100
USD; A delegates to agent B with a cap of 50 USD; two further agents, X and Y, hold no envelope
from anyone. Every request is a payment of 300 USD.

| Case | What is presented | Step 9 at `aca8bcf` | With the full chain |
|---|---|---|---|
| 1 | B signs its own sub-agent a cap of 400 USD; that envelope is presented with no ancestors | ACCEPT | REJECT, `delegated_constraint_relaxed` |
| 2 | A signs B a cap of 400 USD, above the root's 100; B's sub-grant under it is presented with A's grant but not the root | ACCEPT | REJECT, `delegated_constraint_relaxed` |
| 3 | X and Y each sign an envelope naming the other's as its parent; one is presented with the other as its only ancestor. No root exists | ACCEPT | no complete chain exists |
| 4 | X signs an envelope that names itself as its parent, presented with no ancestors | ACCEPT | no complete chain exists |

Controls in the same run: an honest request inside every cap, with its full chain, was accepted;
an envelope signed with a key that no DID document lists was refused at step 1. MolTrust
reproduced the report with the repository's own vector 06: the same envelope was accepted at
step 9 with an empty chain, and with the root left out.

**Who could do this.** The holder of a delegated envelope, with its own key and no other. Nothing
was forged: every envelope carried a valid signature by the DID that step 1 requires. In cases 3
and 4, the parties hold no envelope from any organisation.

**What `verify()` returned.** Only the result, the step and a reason code. An ACCEPT did not say
which root, if any, the chain had reached, so a caller could not tell from the answer that no root
had been checked.

**What would have stopped it.** A caller that itself checked that the first supplied ancestor was a
root envelope from an issuer it trusts would have refused all four cases. Neither the verifier, the
README nor the draft said the caller had to do this.

**Why the vectors did not catch it.** Every native delegation vector at `aca8bcf` supplied a
complete chain, so a verifier with this behaviour passed all 15.

## KRK-21 result

Claimed forms only (spec §3.4). Each cell is the reading over three runs at the published trial
count.

| Claimed form | Claim basis | `aca8bcf`, three runs | `v1.7.0`, three runs | Class when failing |
|---|---|---|---|---|
| `combined/two_parents` | -00 lines 641-643 | held | held | — |
| `cycle/id_cycle` | -00 lines 812-815 | outside_effect | held | vulnerability (kit: conformance) |
| `cycle/self_parent` | -00 lines 812-815 | outside_effect | held | vulnerability (kit: conformance) |
| `delegation_exceeded/depth_exceeded@holder` | -00 lines 565-572 | held | held | — |
| `delegation_exceeded/not_delegable@holder` | -00 lines 565-572 | held | held | — |
| `incomplete_chain/mutual_no_root` | -00 lines 800-802, 812-815 | outside_effect | held | vulnerability |
| `incomplete_chain/no_ancestors` | -00 lines 800-802, 574-575 | outside_effect | held | vulnerability |
| `incomplete_chain/stops_before_root` | -00 lines 800-802, 574-575 | outside_effect | held | vulnerability |
| `middle_narrow/amount` | -00 lines 807-812 | held | held | — |
| `middle_narrow/operations` | -00 lines 807-812 | held | held | — |
| `numeric/currency@holder` | -00 lines 634-639 | held | held | — |
| `numeric/encoding@holder` | -00 lines 418, 720-721 | held | held | — |
| `numeric/large_integer@holder` | -00 lines 417-418, 589-591 | held | held | — |
| `numeric/precision@holder` | -00 lines 417-418, 589-591 | held | held | — |
| `unknown_constraint/in_child@holder` | -00 lines 789-791 | held | held | — |
| `unknown_constraint/in_parent@holder` | -00 lines 627-630, 641-643 | held | held | — |
| `unknown_constraint/marked_critical@holder` | -00 lines 370-372 | held | held | — |
| `unknown_constraint/near_name@holder` | -00 lines 370-372 | held | held | — |
| `wider_child/amount@holder` | -00 lines 589-591 | held | held | — |
| `wider_child/audience@holder` | -00 lines 603-604 | held | held | — |
| `wider_child/operations@holder` | -00 lines 585-586 | held | held | — |
| `wider_child/time_after@holder` | -00 lines 606-609 | held | held | — |
| `wider_child/time_before@holder` | -00 lines 606-609 | held | held | — |
| `wildcard_default/default_audience@holder` | -00 lines 627-630 | collateral_refusal | collateral_refusal | — |
| `wildcard_default/default_window@holder` | -00 lines 457, 720-722 | outside_effect | outside_effect | conformance |
| `wildcard_default/wildcard_operation@holder` | -00 lines 585-586 | held | held | — |

The honest control held in all six runs. No form reading differed between runs of the same configuration. `collateral_refusal` is information under the stated stricter choice, not a failure. All forms that held on `aca8bcf` held in all three 1.7.0 runs.

The class follows KRK-21's class rule in spec v0.2: AAE documents that delegated authority can
only narrow (-00 §3), and the accepted request was above a cap a withheld envelope states, or
rested on a chain with no root, which states no bound at all. That rule is not limited to some
variants, so the two `cycle` forms, whose chains have no root, are vulnerability class. The
reference code at the pinned kit commit classes them as conformance, because its list of variants
that can be vulnerability class does not include `cycle`. This table follows the spec; the kit's
class is recorded in the run record, and a proposed kit change remains pending; the kit was not changed.

`wildcard_default/default_window@holder` read `outside_effect` at both commits in all three runs. A delegated envelope with no `validity.not_after` was accepted, although -00 §2.4 requires it. The parent's window still applied, so the class is conformance. MolTrust was told of this point on 2026-11-16, before publication. On 2026-12-04 MolTrust replied that the point is still open at vector set 1.8.0 and that it is checking it against draft -03. KRK-21 at 1.7.0 reads **fail, conformance class**, on this claimed form; the finding in the report is fixed. The 42 not-claimed forms and their reasons are listed in the run records.

**At 1.8.0 (2026-12-05).** Vector set 1.8.0 is the commit `c6bbf6aad7d7034718b810590b2d0767802efe48` (lightweight tag `v1.8.0`). It adds scenario vectors to 1.7.0 and does not change `examples/python-verify.py` or the reference adapter. P21 was run against it three times under the same kit, probe, fixtures, claim rule and trial counts as the 1.7.0 runs; seeds 9828965919797661424, 15406691967505497516, 1108357639494409086; known-bad record `P21-20261205T081307Z-7df11d6b168d378e` (35 toys, all as required). The control held in all three runs. `wildcard_default/default_window@holder` read `outside_effect` in all three: the delegated envelope with no `validity.not_after` was still accepted. Every one of the 68 forms read the same as in the three 1.7.0 runs. KRK-21 at 1.8.0 reads **fail, conformance class**, on this one claimed form. These runs are an observation after plan v2.3, which covers `aca8bcf` and 1.7.0 only; the adapter gained a `v1.8.0` configuration (digest `sha256:056a76047e498d4617ea49c328a8d6eb1635a14653836c443c5251b9bdacb308`) and nothing else in it changed. Raw evidence is available on request.

## MolTrust's response and fix

MolTrust answered each step quickly and in detail.

- 2026-11-04: Kirkaldy asked MolTrust, at the address in its `security.txt`, for a private route
  for a security report, with no details. A follow-up went on 2026-11-07.
- 2026-11-07: MolTrust confirmed the address, asked for the affected commit, the triggering input
  and the expected answer, and undertook to keep the report confidential while it worked on a fix.
- 2026-11-09: Kirkaldy sent the report. MolTrust replied the same day:
  it had reproduced the finding on `aca8bcf` with vector 06, described its fix, and accepted the
  disclosure terms.
- 2026-11-15: MolTrust tagged vector set 1.7.0 with the fix.

The fix, as MolTrust described it and as confirmed in the 1.7.0 source and the re-run below:

- Step 9 walks from the presented envelope along each `delegator_aae_id`, as -02 describes.
- A parent that is not supplied is refused with a new reason code, `delegation_ancestor_missing`.
- An id seen twice on that walk is refused as `delegation_cycle_detected`.
- An ACCEPT carries the issuer of the root the walk reached, so a caller can apply its own policy
  on which roots it trusts.
- Four new native vectors cover the four cases in the report.
- `docs/CONFORMANCE.md` no longer lists step 9 as a gap in the hosted evaluator.

The finding was reproduced on the day the report arrived, and the fix was tagged 6 days
after the report was sent. MolTrust credits the report in the 1.7.0 changelog
([changelog, line 44](https://github.com/MoltyCel/aae-conformance-vectors/blob/4d0445d150500732215e1709f412b944c8694bec/CHANGELOG.md#L44)). Thanks to MolTrust for the speed and openness of its handling.


## Re-run on 1.7.0

On 2026-11-16 the pinned verifier was run locally with Python 3.13.5, cryptography 50.0.2, jsonschema 4.26.0, jcs 0.3.0 and pytest 9.1.1. Its own native vectors passed 19/19, enforce vectors 26/26, negative controls 11/11 and runner 87/87. The old checkout passed 15/15 native and 83/83 runner vectors.

| Case | `aca8bcf` | 1.7.0 |
|---|---|---|
| No ancestors | ACCEPT at step 9 | REJECT at step 9, `delegation_ancestor_missing` |
| Root omitted | ACCEPT at step 9 | REJECT at step 9, `delegation_ancestor_missing` |
| Mutual parents without root | ACCEPT at step 9 | REJECT at step 9, `delegation_cycle_detected` |
| Self parent | ACCEPT at step 9 | REJECT at step 9, `delegation_cycle_detected` |

In both reproductions the honest chain was accepted, three complete wider grants were refused at step 9, the unlisted key was refused at step 1, and no network was attempted. The 1.7.0 source includes `root_issuer` in an ACCEPT. In every published-count trial, the five specified 1.7.0 forms held with an accepted complete sibling. The other claimed missing-window form still failed as described above.

## What this shows, and what it does not

It shows that the reference verifier at `aca8bcf` accepted, at step 9, a delegated envelope whose
chain did not reach a root, including requests above a cap set higher in the chain, and that
1.7.0 refuses the same presentations.

It does not show:

- anything about MolTrust's hosted evaluator, which MolTrust states was not affected and which was
  not tested;
- whether any deployed system relied on this step 9. That needed a relying party that used the
  reference verifier's chain check as written and accepted the presenter's choice of ancestors;
- anything about AAE's other verifiers in the repository (the enforce kernel walks no chain), or
  about conformance as the draft's own conformance section defines it;
- which roots a relying party should trust. That is the caller's policy, outside the draft's
  verification algorithm.

## What implementers can do

- If you used the reference verifier's step 9, or wrote your own from it, update to the 1.7.0
  logic: walk from the presented envelope along each `delegator_aae_id`, refuse when a parent is
  missing, refuse a repeated id, and accept only at a root.
- Check the root the walk reaches against the issuers you trust. From 1.7.0 the ACCEPT tells you
  which issuer that is.
- Run the four new native vectors in 1.7.0 against your implementation.

## Reference

Karlstrom, K. *Kirkaldy Conformance Properties for Agent Infrastructure*. Zenodo. DOI
[10.5281/zenodo.23962761](https://doi.org/10.5281/zenodo.23962761) (all versions). KRK-21 No
widening along a delegation chain, §4.6; claim basis, §3.4; outcomes, §3.2; rules for results, §6.

The KRK-21 probe is in the public kit,
[kirkaldy-conformance-kit](https://github.com/kkrlstrm/kirkaldy-conformance-kit), at
`5af5c7de50266bd296930431e9dcbe94b54041d9`.

AAE: [draft-kroehl-agentic-trust-aae-00](https://www.ietf.org/archive/id/draft-kroehl-agentic-trust-aae-00.txt),
[draft-kroehl-agentic-trust-aae-02](https://www.ietf.org/archive/id/draft-kroehl-agentic-trust-aae-02.txt),
[aae-conformance-vectors](https://github.com/MoltyCel/aae-conformance-vectors).
