# What the current proof reveals

leaf-shield's spend proof is a Winterfell 0.13.1 STARK **without zero-knowledge**. It proves the right statement
(DESIGN.md), but the proof itself carries information about the private trace. This page says what, as precisely as
we can today, so nobody reads "shielded pool" as "private". Written 2026-12-07 for version 0.1.1-research.

**Short version: treat every private value in a transaction (input and output values, note randomness, nullifier
keys, tree positions and the deposit label) as visible to anyone who sees the proof.** The hashing of notes hides
nothing from someone who holds the proof.

## What a proof contains

For a transaction with note tree depth D and association set depth A, the prover builds a trace of 36 columns and
n rows (n = 512 for D = A = 16, n = 1,024 for D or A up to 32), interpolates each column into a polynomial of degree
below n, and commits to its evaluations on a domain 8 times larger (blowup 8). The proof then includes:

| Part of the proof | What it is, per column of the trace |
| --- | --- |
| Out-of-domain frame | The column polynomial evaluated at two points z and z·g of the cubic extension field (z comes from the transcript). Each is 3 base-field values. |
| Trace queries | The column polynomial evaluated at 64 points of the 8n-point domain (one per FRI query), with Merkle paths. |
| Constraint composition queries and FRI layers | Values of random linear combinations of the constraint polynomials (which are functions of the trace) at the same points. |

Every value in the first two rows is a **fixed, public linear combination of all n cells of that column**: an
evaluation of the interpolating polynomial at a known point. Nothing random is mixed in. The trace has no blinding
rows or columns, the padding rows are filled deterministically, and the composition polynomial is not masked.

## What that gives an observer

Per column an observer gets up to 64 + 2 × 3 = 70 linear equations in the column's n cells (fewer if queries
repeat). That is far fewer than n, so a column with n independent unknowns is not solved by linear algebra alone.
But most columns here are very far from n independent unknowns:

| Columns | Content | Distinct private values per column | Expected exposure |
| --- | --- | --- | --- |
| 22 (value) | input and output note values | one per segment, about 6 | **solvable**: 70 equations, about 6 unknowns |
| 18–21 (nk) | nullifier key of each input owner | one per input segment | **solvable** in the same way |
| 23–24 (rho) | note randomness | one per note segment | **solvable** |
| 25 (label) | the deposit label all notes carry | one | **solvable** |
| 26 (real) | which inputs are real, which are dummies | one bit per input | **solvable** |
| 16–17 (path bit, index) | tree positions of the inputs | D + A bits, structured | very likely recoverable |
| 27 (running balance) | partial sums of values | follows from the values | follows |
| 0–11 (hash state), 12–15 (siblings) | Rescue-Prime states, Merkle siblings | many | not linear; the inputs of each hash are pinned by the transition constraints, so treat them as at risk |

The "solvable" rows are an estimate by counting equations and unknowns from the trace layout in `src/air.rs`
(the columns in `SEG_COLS` are constant inside each segment, and the label column is one value). **We have not written the extraction attack**, so the
table is an expectation, not a demonstration. We do not need the attack to reach the conclusion: without a
zero-knowledge argument, no part of the witness can be assumed hidden.

## What that means for the pool

- Amounts are public, so linking deposits and withdrawals by amount works as on a transparent chain.
- With rho and the note values, an observer can recompute output commitments and follow notes from transaction to
  transaction.
- With a nullifier key, an observer can compute the nullifier of any other note of the same owner whose rho and
  position it learns, so it can tell when that note is spent.
- The spending key itself is only an input of the KEY hash cycle; it is not in a segment column. It is not shown to
  be safe either.
- The association-set check and the pool rules are unaffected: the proof is still sound. What fails is privacy.

## What would fix it

A zero-knowledge STARK: random rows appended to the trace (or random columns) so every opened value is masked, a
randomised composition polynomial, and an argument (ideally reviewed) that the opened values are distributed
independently of the witness. Options are a Winterfell fork with those changes, a prover that ships a hiding mode,
or the Cairo and S-two route in ONCHAIN.md (which has no hiding mode today, see below). Until one of those is done
and reviewed, the README's status stays "Research: not private".

## The Cairo / S-two route (checked 2026-12-08)

The Cairo version of the spend in [research/cairo-spend](../research/cairo-spend), proven with S-two through
`scarb prove` (Scarb 2.22.0), is not zero-knowledge either: stwo-cairo describes its protocol as not
zero-knowledge by default, we found no trace masking in stwo or stwo-cairo at the commits Scarb bundles, and three
proofs of the same spend were byte-identical (no prover randomness). The private inputs are not in the proof's
public memory, but the openings are evaluations of unmasked trace polynomials, as above. We have not attempted to
recover witness values from an S-two proof; the short version at the top of this page applies to it too.
