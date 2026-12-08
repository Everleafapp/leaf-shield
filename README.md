# leaf-shield

**Research, not deployed. Not for real funds.**

A design and reference implementation of a shielded pool that uses only hash functions: note commitments,
nullifiers and Merkle trees built from Rescue-Prime, and STARK proofs (Winterfell) that a spend is valid. No
elliptic curves and no pairings anywhere, so there is no discrete-log or pairing assumption for a quantum computer
to break. Compliance is part of the design from the start: association sets (Privacy Pools style), view keys,
per-deposit and per-day caps, and no hidden relayers unless the pool owner turns them on.

> **Status.** Research code. Not audited, not deployed on any chain, and switched off in the Everleaf app until a
> lawyer has reviewed it ([COMPLIANCE.md](COMPLIANCE.md)). **The proofs are not zero-knowledge yet**: Winterfell
> has no zero-knowledge mode, so a proof can leak information about the notes it spends (see
> [What is private](#what-is-private-today)). Do not use this to hide anything.

## What it does

* **Notes.** A note is `(owner, value, label, rho)`. Its commitment `cm = Rescue(owner, value, label, rho)` goes into
  an append-only Merkle tree of depth 20 (about one million notes).
* **Keys.** A spending key `sk` (4 field elements) hashes to an owner address (public, notes are sent to it) and a
  nullifier key `nk`. A **view key** is `(owner, nk)`: it lets an auditor confirm notes and see when they are
  spent, not spend them.
* **Nullifiers.** Spending a note publishes `nf = Rescue(nk, rho, position)`. The pool refuses a nullifier it has
  seen, so a note spends once.
* **Labels and association sets.** Every deposit gets a public label (its id). Every note descending from it
  carries the same label. A spend proves its label is in an **association set** (a Merkle tree of approved
  deposit labels published by an association-set provider). A deposit dropped from the set can still leave the
  pool, but only by **ragequit**: to the account that deposited it, in public.
* **Transactions.** One proof spends 2 input notes (either may be a zero-value dummy) and creates 2 output notes,
  with `in_0 + in_1 = out_0 + out_1 + withdrawn`. Every value is range-checked below 2^49 so no negative value
  can mint money. The public part of the transaction (recipient, fee, relayer, pool id) is hashed into the proof,
  so nobody can redirect a withdrawal.
* **Pool rules** (in the reference state machine): per-deposit cap, per-depositor per-day deposit cap, pool-wide
  per-day withdrawal cap, recent-root window, association-set roots only from the named operator, no relayer
  unless switched on (without one, the recipient sends the withdrawal and pays its own gas).

The design in detail: [DESIGN.md](DESIGN.md). How it could run on Starknet: [ONCHAIN.md](ONCHAIN.md). Compliance:
[COMPLIANCE.md](COMPLIANCE.md).

## What is private today

| | |
|---|---|
| Public | deposits (who, how much, label), withdrawals (recipient, amount), the label in a ragequit, every nullifier and output commitment, which roots were used |
| Hidden by hashing | note owners, values, randomness, which note a nullifier belongs to, the link between inputs and outputs |
| **Not hidden** | **whatever the STARK leaks.** Winterfell opens the trace's low-degree extension at 64 query points and two out-of-domain points; each opening is a fixed linear combination of a whole trace column (keys, values, positions, path bits), and several columns hold so few distinct values that they can likely be solved for. That is not zero-knowledge, and for a privacy pool it is the gap that matters most. Details: [docs/LEAKAGE.md](docs/LEAKAGE.md). |

Closing that gap needs trace randomisation and a masked composition polynomial (or a prover with a ZK mode).
Until then this repository shows that the statements are right and the pool rules work; it does not give
privacy.

## Measured

`cargo run --release --example bench`, Intel Core i9-9980HK (8 cores), 2026-12-07, 2 inputs + 2 outputs, 64 FRI
queries, blowup 8, 16 grinding bits, cubic extension. The verifier gates on **proven** security (at least 100 bits):

| note tree depth | association set depth | trace | proven bits | conjectured bits | prove (median of 5) | verify (median of 20) | proof bytes |
|---|---|---|---|---|---|---|---|
| 16 | 16 | 36×512 | 111 | 128 | 251 ms | 6.07 ms | 76,589 |
| 20 | 20 | 36×1,024 | 111 | 128 | 431 ms | 34.36 ms | 87,911 |
| 32 | 20 | 36×1,024 | 111 | 128 | 282 ms | 28.89 ms | 85,720 |
| 32 | 32 | 36×1,024 | 111 | 128 | 166 ms | 27.29 ms | 86,468 |

Version 0.1.0 used 32 queries: the same bench on the same day gave 63 proven bits (111 conjectured) and 44,946 to
49,690-byte proofs. The 0.1.0 README quoted only the conjectured 111 bits; the conjectures behind that figure were
disproved in 2025 (see DESIGN.md). **The times above were taken while the machine was busy with other builds**, so
they are upper bounds; the 0.1.0 times on an idle machine were 35–44 ms to prove and 1.4–5.8 ms to verify. Proofs
are ~77–88 KB. For comparison, a Groth16 proof is about 200 bytes, but rests on pairings.

## Cairo / S-two prototype

[`research/cairo-spend`](research/cairo-spend) is the same spend statement as a Cairo program (Poseidon notes,
Merkle membership, nullifiers, range checks, value balance, association set or ragequit), with 18 tests covering
the cheat cases above, proven with S-two through `scarb prove`. Measured on 2026-12-08 on the same laptop (busy, so
upper bounds): 7,953 Cairo steps, 22–27 s and about 16 GB to prove, a 13.5 MB JSON proof (2.0 MB gzipped), 0.11 s
to verify. **It is not zero-knowledge either**: stwo-cairo describes its protocol as not zero-knowledge by default,
we found no masking code and no prover randomness (proofs are byte-identical across runs). The witness does not
appear in the proof's public memory, but the proof's openings are unmasked. Details, sources and what was not
measured: [research/cairo-spend/README.md](research/cairo-spend/README.md) and [runs/](runs).

## Use

```sh
cargo test --release            # constraint coverage, end-to-end pool, cheating provers
cargo run --release --example bench
```

```rust
use leaf_shield::{hash::*, pool::*, proof::*, prover::Witness, wallet::*};

let mut pool = Pool::new(PoolConfig::research("reference"));
let alice = SpendingKey::from_seed(b"use real randomness");
let d = pool.deposit("0xalice", alice.parts().owner, rho, 400_000_000, now)?;   // label d.label
let mut asp = AssociationSet::new(20);
asp.approve(d.label)?;
pool.publish_asp_root("asp-operator", asp.root())?;

let (asp_pos, asp_path) = asp.proof(d.label).unwrap();
let note = Note { owner: alice.parts().owner, value: 400_000_000, label: d.label, rho };
let w = Witness {
    inputs: [real_input(&pool, alice, note)?, dummy_input(20, fresh_rho, d.label)],
    outputs: [to_bob, change],
    label: d.label, asp_position: asp_pos, asp_path,
};
let tx = prove(&w, public_for(&pool, &asp.root(), 0, 0, withdraw, "0xalice", None, 0))?;
pool.transact(&tx, "0xalice", now)?;
```

Randomness (`sk`, `rho`) must come from a cryptographic random source; the seeds in tests are for tests only.

## Tests

* **Constraint coverage**: the honest trace satisfies every constraint, and changing any single constrained cell
  of it breaks at least one.
* **Cheating provers** (proof bytes are produced, the verifier rejects them): inflation by one unit, a "negative"
  output that balances in the field, a note not in the tree, a dummy input with value, spending someone else's
  note, a label outside the association set, a nullifier computed for the wrong position.
* **Pool**: deposit → transfer → withdraw, double spend refused, deposit caps, daily withdrawal cap, relayer rules,
  recipient bound into the proof, ragequit only to the depositor after a label is removed, view-key audit.

## Layout

```
src/hash.rs      Rescue-Prime commitments, keys, nullifiers, view keys
src/tree.rs      append-only Merkle tree
src/air.rs       the transact AIR (schedule of hash cycles, constraints, periodic columns)
src/prover.rs    trace builder and prover
src/proof.rs     public part, statement binding, prove / verify
src/pool.rs      reference pool state machine, association sets, audit
src/wallet.rs    helpers to build transactions
tests/           end-to-end and cheating-prover tests
examples/        benchmark
research/cairo-spend/  the spend statement in Cairo, proven with S-two (research)
runs/            recorded measurement runs
ci/              CI workflow (copy to .github/workflows/ to enable)
```

## License

MIT. See [LICENSE](LICENSE).
