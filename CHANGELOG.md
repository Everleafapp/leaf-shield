# Changelog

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
