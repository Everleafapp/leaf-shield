//! Hashes, keys and notes. Everything is Rescue-Prime (Rp64_256) over the Goldilocks field
//! p = 2^64 - 2^32 + 1: one permutation of a 12-element state, capacity [tag, 0, 0, 0], 8 rate
//! elements in, digest = state[4..8] out. The tag separates the uses below, so a value made for
//! one purpose can never be read as another.
//!
//! | tag | name    | rate input                                 | output                        |
//! |-----|---------|--------------------------------------------|-------------------------------|
//! | 11  | key     | sk(4), 0, 0, 0, 0                          | owner = s[4..8], nk = s[8..12] |
//! | 12  | note    | owner(4), value, label, rho(2)             | commitment cm                 |
//! | 13  | node    | left(4), right(4)                          | inner Merkle node             |
//! | 14  | nf      | nk(4), rho(2), position, 0                 | nullifier                     |
//! | 15  | label   | label, 0 x 7                               | association-set leaf          |

use serde::{Deserialize, Serialize};
use winter_crypto::hashers::Rp64_256;
use winter_math::{fields::f64::BaseElement as Felt, FieldElement, StarkField};

pub const STATE: usize = 12;
pub const TAG_KEY: u64 = 11;
pub const TAG_NOTE: u64 = 12;
pub const TAG_NODE: u64 = 13;
pub const TAG_NF: u64 = 14;
pub const TAG_LABEL: u64 = 15;

pub const P: u64 = Felt::MODULUS;

pub type Digest = [Felt; 4];

pub fn permute(tag: u64, rate: [Felt; 8]) -> [Felt; STATE] {
    let mut s = [Felt::ZERO; STATE];
    s[0] = Felt::new(tag);
    s[4..12].copy_from_slice(&rate);
    Rp64_256::apply_permutation(&mut s);
    s
}

fn digest(s: &[Felt; STATE]) -> Digest {
    [s[4], s[5], s[6], s[7]]
}

pub fn hash_node(l: &Digest, r: &Digest) -> Digest {
    digest(&permute(
        TAG_NODE,
        [l[0], l[1], l[2], l[3], r[0], r[1], r[2], r[3]],
    ))
}

pub fn label_leaf(label: u64) -> Digest {
    let z = Felt::ZERO;
    digest(&permute(TAG_LABEL, [Felt::new(label), z, z, z, z, z, z, z]))
}

pub fn felts(w: [u64; 4]) -> Digest {
    [
        Felt::new(w[0]),
        Felt::new(w[1]),
        Felt::new(w[2]),
        Felt::new(w[3]),
    ]
}

pub fn words(d: &Digest) -> [u64; 4] {
    [d[0].as_int(), d[1].as_int(), d[2].as_int(), d[3].as_int()]
}

pub fn hex_of(d: &Digest) -> String {
    let mut b = Vec::with_capacity(32);
    for e in d {
        b.extend_from_slice(&e.as_int().to_le_bytes());
    }
    hex::encode(b)
}

pub fn parse_hex(h: &str) -> Result<Digest, String> {
    let b = hex::decode(h.trim()).map_err(|_| "not hex".to_string())?;
    if b.len() != 32 {
        return Err("a digest is 64 hex chars".into());
    }
    let mut w = [0u64; 4];
    for (i, o) in w.iter_mut().enumerate() {
        *o = u64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().unwrap());
        if *o >= P {
            return Err("digest word is not a field element".into());
        }
    }
    Ok(felts(w))
}

/// The spending key: 4 random field elements. Whoever holds it can spend the notes it owns.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpendingKey(pub [u64; 4]);

/// What the key hash gives: the public owner address and the nullifier key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyParts {
    /// Public: notes are sent to this.
    pub owner: Digest,
    /// Secret, shareable as part of a view key: lets the holder compute the nullifiers of the
    /// owner's notes (see when they are spent) but not spend them.
    pub nk: Digest,
}

impl SpendingKey {
    pub fn from_seed(seed: &[u8]) -> SpendingKey {
        let h = blake3::hash(&[b"leaf-shield-sk-v1:".as_slice(), seed].concat());
        let b = h.as_bytes();
        let mut w = [0u64; 4];
        for (i, o) in w.iter_mut().enumerate() {
            let mut buf = [0u8; 8];
            buf[..7].copy_from_slice(&b[i * 7..i * 7 + 7]);
            *o = u64::from_le_bytes(buf);
        }
        SpendingKey(w)
    }
    pub fn parts(&self) -> KeyParts {
        let z = Felt::ZERO;
        let s = permute(
            TAG_KEY,
            [
                Felt::new(self.0[0]),
                Felt::new(self.0[1]),
                Felt::new(self.0[2]),
                Felt::new(self.0[3]),
                z,
                z,
                z,
                z,
            ],
        );
        KeyParts {
            owner: [s[4], s[5], s[6], s[7]],
            nk: [s[8], s[9], s[10], s[11]],
        }
    }
    pub fn view_key(&self) -> ViewKey {
        let p = self.parts();
        ViewKey {
            owner: hex_of(&p.owner),
            nk: hex_of(&p.nk),
        }
    }
}

/// A view key: the owner address and the nullifier key. Given the note openings (delivered
/// separately, see DESIGN.md), the holder can confirm every note is in the pool and see whether
/// it is spent. It cannot spend: spending needs the spending key behind the owner address.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewKey {
    pub owner: String,
    pub nk: String,
}

/// A note: `value` units of the pool's asset, owned by `owner`, descending from the deposit
/// with id `label`, made unique and hiding by `rho` (2 random field elements).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Note {
    pub owner: Digest,
    pub value: u64,
    pub label: u64,
    pub rho: [u64; 2],
}

impl Note {
    pub fn commitment(&self) -> Digest {
        let o = self.owner;
        digest(&permute(
            TAG_NOTE,
            [
                o[0],
                o[1],
                o[2],
                o[3],
                Felt::new(self.value),
                Felt::new(self.label),
                Felt::new(self.rho[0]),
                Felt::new(self.rho[1]),
            ],
        ))
    }
    pub fn nullifier(&self, nk: &Digest, position: u64) -> Digest {
        digest(&permute(
            TAG_NF,
            [
                nk[0],
                nk[1],
                nk[2],
                nk[3],
                Felt::new(self.rho[0]),
                Felt::new(self.rho[1]),
                Felt::new(position),
                Felt::ZERO,
            ],
        ))
    }
}

/// What an owner hands to an auditor for one note (over an encrypted channel).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoteOpening {
    pub position: u64,
    pub value: u64,
    pub label: u64,
    pub rho: [u64; 2],
}

#[inline(always)]
pub fn pow7<E: FieldElement>(x: E) -> E {
    let x2 = x.square();
    let x4 = x2.square();
    x4 * x2 * x
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tags_separate_uses() {
        let sk = SpendingKey::from_seed(b"a");
        let p = sk.parts();
        assert_ne!(p.owner, p.nk);
        let n = Note {
            owner: p.owner,
            value: 5,
            label: 1,
            rho: [1, 2],
        };
        assert_ne!(n.commitment(), n.nullifier(&p.nk, 0));
        assert_ne!(n.nullifier(&p.nk, 0), n.nullifier(&p.nk, 1));
        assert_eq!(parse_hex(&hex_of(&p.owner)).unwrap(), p.owner);
    }
}
