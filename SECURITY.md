# Security

Please report vulnerabilities to **leaf@everleaf-app.xyz**. Do not open a public issue for a vulnerability.

## Status

**Research, not deployed. Not for real funds. Not audited.** The circuit, pool rules and helpers were written and
tested by us (constraint coverage, cheating provers, end-to-end pool tests); no third party has reviewed them.

## Known limitations

- **Not zero-knowledge.** Winterfell has no zero-knowledge mode; proofs open linear combinations of the witness
  trace. Do not rely on this code for privacy.
- No note encryption here; note openings must be delivered by other means.
- The reference pool is an in-memory state machine, not a contract. There is no on-chain verifier.
- Test seeds and fixed `rho` values are for tests. Real keys and note randomness must come from a cryptographic
  random source; a repeated `rho` for the same owner and position gives the same nullifier.
- "Quantum-resistant" here means only hash functions are used (Rescue-Prime, BLAKE3); hash-based constructions are
  believed to resist known quantum attacks, which is not the same as proven.

## Scope

In scope: `src/`. Tests, examples and documents are not.
