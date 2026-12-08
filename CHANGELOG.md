# Changelog

## 0.1.2-research (2026-12-08)

Research, not deployed, not private (no zero-knowledge, in either prover).

- `research/cairo-spend`: the spend statement as a Cairo executable (Poseidon note commitments, depth-20 Merkle
  membership, nullifiers, 49-bit range checks, value balance, association set or ragequit, statement hash), with a
  fixture generator and 18 `cairo-test` tests for the honest spend and the cheat cases.
- Proven with S-two via `scarb prove` (Scarb 2.22.0) and measured: 7,953 steps, 22–27 s and about 16 GB to prove,
  13.5 MB JSON proof, 0.11 s to verify, on a busy 8-core laptop (`runs/2026-12-08-cairo-spend-s-two.md`).
- The zero-knowledge question for S-two, answered with sources and checks: not zero-knowledge (project README, no
  masking code at the bundled commits, deterministic proofs); the witness is not in the proof's public memory
  (`check-public-memory.py`). ONCHAIN.md and the README updated.

## 0.1.1-research (2026-12-07)

Research, not deployed, not private (no zero-knowledge yet).

- **Security level fixed.** The verifier now gates on proven security (Winterfell's list-decoding or
  unique-decoding bound) of at least 100 bits, not on the conjectured figure. Proofs use 64 FRI queries (was 32):
  111 proven bits (0.1.0 proofs: 63 proven bits; their quoted 111 bits were conjectured, and the conjectures were
  disproved in 2025). `verify_bits` returns both figures. Proofs are about 77–88 KB (was 44–50 KB).
- `docs/LEAKAGE.md`: what the current non-zero-knowledge proof reveals, column by column.
- Bench prints proven and conjectured bits.

## 0.1.0 (2026-12-07)

First public version. Research, not deployed.

- Rescue-Prime (Goldilocks) commitments, key derivation (owner + nullifier key), nullifiers, view keys.
- Append-only Merkle tree for notes and association sets.
- Transact AIR (Winterfell 0.13.1): 2 inputs, 2 outputs, dummy inputs, Merkle membership, nullifiers, 49-bit range
  checks, value conservation, shared deposit label, association-set membership or public ragequit label, statement
  binding.
- Reference pool: per-deposit, per-depositor-day and pool-day caps, root window, association-set roots from an
  operator, ragequit to the depositor, relayers off by default, view-key audit.
- Tests: constraint coverage, cheating provers, end-to-end pool.
- Measured prove/verify times and proof sizes.
- DESIGN.md, COMPLIANCE.md, ONCHAIN.md.
