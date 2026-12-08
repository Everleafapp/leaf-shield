//! Small helpers to build transactions against the reference pool (tests, examples).

use winter_math::{fields::f64::BaseElement as Felt, FieldElement};

use crate::hash::{hex_of, Note, SpendingKey};
use crate::pool::Pool;
use crate::proof::TxPublic;
use crate::prover::InputWitness;

/// A dummy input: value 0, a throwaway key, never checked against the tree. Its nullifier is
/// still published, so `rho` must be fresh randomness.
pub fn dummy_input(depth: usize, rho: [u64; 2], label: u64) -> InputWitness {
    let sk = SpendingKey::from_seed(format!("dummy:{}:{}", rho[0], rho[1]).as_bytes());
    InputWitness {
        sk,
        note: Note {
            owner: sk.parts().owner,
            value: 0,
            label,
            rho,
        },
        position: 0,
        path: vec![[Felt::ZERO; 4]; depth],
        real: false,
    }
}

/// A real input: finds the note in the pool and takes its current path.
pub fn real_input(pool: &Pool, sk: SpendingKey, note: Note) -> Result<InputWitness, String> {
    let pos = pool
        .notes()
        .position_of(&note.commitment())
        .ok_or("note not in the pool")?;
    Ok(InputWitness {
        sk,
        note,
        position: pos,
        path: pool.notes().path(pos),
        real: true,
    })
}

/// Public part with the pool's current root; nullifiers and commitments are filled by `prove`.
#[allow(clippy::too_many_arguments)] // one argument per public field of the transaction
pub fn public_for(
    pool: &Pool,
    asp_root: &crate::hash::Digest,
    mode: u64,
    label: u64,
    pub_out: u64,
    recipient: &str,
    relayer: Option<&str>,
    fee: u64,
) -> TxPublic {
    TxPublic {
        pool: pool.cfg.id.clone(),
        depth: pool.cfg.depth,
        asp_depth: pool.cfg.asp_depth,
        mode,
        label,
        root: hex_of(&pool.root()),
        asp_root: hex_of(asp_root),
        nullifiers: [String::new(), String::new()],
        commitments: [String::new(), String::new()],
        pub_out,
        recipient: recipient.into(),
        relayer: relayer.map(String::from),
        fee,
    }
}
