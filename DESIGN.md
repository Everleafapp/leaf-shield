# Design

Research, not deployed. This describes what the code in `src/` does.

## Hash

Everything is Rescue-Prime Rp64_256 over the Goldilocks field (p = 2^64 − 2^32 + 1): one permutation of a
12-element state, capacity `[tag, 0, 0, 0]`, 8 rate elements in, digest = state[4..8] (256 bits) out. Rescue was
chosen because the same hash is cheap inside the STARK (7 rounds, one 8-row cycle per hash). The tag separates
uses:

| tag | name | input | output |
|---|---|---|---|
| 11 | key | sk(4), 0, 0, 0, 0 | owner = state[4..8], nk = state[8..12] |
| 12 | note | owner(4), value, label, rho(2) | commitment |
| 13 | node | left(4), right(4) | Merkle node |
| 14 | nf | nk(4), rho(2), position, 0 | nullifier |
| 15 | label | label, 0 × 7 | association-set leaf |

On Starknet the natural hash is Poseidon over the Stark field; see [ONCHAIN.md](ONCHAIN.md) for what that changes.

## Keys

* **Spending key** `sk`: 4 random field elements (about 256 bits). Kept on the user's device.
* **Owner address** `owner` and **nullifier key** `nk`: both from one key hash of `sk`. The owner address is what
  others send notes to. Knowing `owner` and `nk` does not give `sk` (preimage resistance), so neither can spend.
* **View key** = `(owner, nk)`. With the note openings it lets an auditor check each note is in the pool and
  compute its nullifier to see whether it was spent.

Note delivery (telling the recipient `value`, `label`, `rho` and the position) is outside this repository. The
plan is to send it encrypted with the hybrid X25519 + ML-KEM-768 channel from Everleafapp/pq-channel, so that
delivery is not the classical weak point of an otherwise hash-based pool.

## Notes, tree, nullifiers

* `cm = H_note(owner, value, label, rho)`, `rho` = 2 random field elements (128 bits) that hide the note and make
  it unique.
* The pool appends every commitment to an append-only Merkle tree of depth 20 (empty leaves are the zero digest,
  which no commitment can equal). Proofs may use any of the last 32 roots.
* `nf = H_nf(nk, rho, position)`. Deterministic per note, so a second spend publishes the same nullifier and is
  refused. Including the position means two notes with equal contents at different positions have different
  nullifiers.

## Labels

A deposit's label is its sequence number in the pool (1, 2, 3, …), assigned by the pool and public. Every note made
from a deposit, and every note made from those, carries the same label; a transaction's inputs and outputs must
all share one label. So value never mixes across deposits, and a withdrawal can always be traced to *some* deposit
in the association set it names, but not to which one.

## The transaction proof (`src/air.rs`)

Public inputs: hash of the public transaction, depths, mode, ragequit label, note root, association-set root, 2
nullifiers, 2 output commitments, amount leaving the pool.

The trace is a fixed schedule of hash cycles (8 rows each), padded to a power of two:

```
input i (i = 0, 1):   KEY   NOTE_IN   NODE × 20   NF
output j (j = 0, 1):  OUT
association set:      LABEL   NODE × 20
```

Constraints (36 columns, 62 transition constraints, 3 boundary assertions):

* Rescue rounds on rows 0..6 of every non-padding cycle.
* KEY: input `[11 | sk, 0, 0, 0, 0]`; its output's second half is copied into the `nk` columns.
* NOTE_IN: input `[12 | owner from KEY, value, label, rho]`.
* NODE: input is the previous digest and the sibling, ordered by the path bit; the bits add up to the position.
* After the last NODE of an input: digest = note root, **only if the input is real**. A dummy input must have
  value 0.
* NF: input `[14 | nk, rho, position, 0]`, output = the public nullifier.
* OUT: input `[12 | owner', value', label, rho']`, output = the public commitment.
* LABEL and its NODEs: the label's leaf is in the association set (mode 0); in mode 1 the label must equal the
  public ragequit label instead.
* The label column is constant over the whole trace.
* Every value (inputs and outputs) is decomposed into 49 bits: in [0, 2^49).
* A running balance adds input values and subtracts output values; it starts at 0 and must end at the public
  amount leaving the pool. With every term below 2^49 and the withdrawal below 2^62, no sum wraps the field.

`src/prover.rs` tests evaluate the constraints directly: the honest trace satisfies all of them, and changing any
single constrained cell breaks one.

Proof parameters: 64 FRI queries, blowup 8, 16 grinding bits, cubic extension, BLAKE3 for the proof's own Merkle
commitments. The verifier gates on **proven** security (Winterfell's list-decoding or unique-decoding bound,
whichever is higher) and rejects anything below 100 bits; these parameters give the figures in the README table.
Version 0.1.0 used 32 queries and quoted 111 bits of *conjectured* security, which rests on FRI proximity-gap
conjectures that were disproved in 2025 (ePrint 2025/2046, Crites and Stewart; ePrint 2025/2010, Diamond and Gruen);
its proven security was 63 bits (measured with the bench on 2026-12-07).

## Statement binding

`TxPublic` (pool id, depths, mode, label, roots, nullifiers, commitments, amount, recipient, relayer, fee) is hashed
(BLAKE3 over canonical JSON) and the hash is a public input. Changing the recipient or fee after proving makes the
proof fail.

## The pool (`src/pool.rs`)

| Rule | Where |
|---|---|
| deposit > 0, ≤ per-deposit cap | `deposit` |
| per depositor, per UTC day ≤ cap | `deposit` |
| commitment computed by the pool from (owner, rho) and the transferred value | `deposit` |
| root among the last 32 | `transact` |
| association-set root published by the operator (mode 0) | `transact` |
| ragequit: recipient = the label's depositor, no fee, no relayer | `transact` |
| relayers off by default; without one the recipient sends and pays gas | `transact` |
| nullifiers distinct and unseen | `transact` |
| pool-wide outflow per UTC day ≤ cap | `transact` |
| STARK valid | `transact` |

Every check runs before any state changes.

## Known gaps

* **Not zero-knowledge** (Winterfell has no ZK mode). The single biggest gap.
* No note encryption in this repository.
* The association set is a list of labels; how a provider decides is policy, not code.
* No fee market or gas model; the reference pool is a state machine, not a contract.
* Proofs are ~48 KB; on-chain verification cost is unknown (see ONCHAIN.md).
