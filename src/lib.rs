//! leaf-shield: research code for a shielded pool that uses only hash functions.
//!
//! Research, not deployed. Not for real funds. See README.md, DESIGN.md and COMPLIANCE.md.
//!
//! * `hash`: Rescue-Prime commitments, key derivation, nullifiers, view keys.
//! * `tree`: append-only Merkle trees (notes, association sets).
//! * `air`, `prover`, `proof`: the STARK that a transaction spends notes in the tree with correct
//!   nullifiers, conserves value and stays inside an association set.
//! * `pool`: the reference pool state machine (caps, roots, nullifiers, ragequit, audit).

pub mod air;
pub mod hash;
pub mod pool;
pub mod proof;
pub mod prover;
pub mod tree;
pub mod wallet;
