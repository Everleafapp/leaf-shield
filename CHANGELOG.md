# Changelog

## Unreleased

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
