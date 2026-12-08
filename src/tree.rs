//! Append-only Merkle tree of fixed depth. Empty leaves are the zero digest; empty subtrees
//! hash up from there. Used for the pool's note commitments and for association sets.

use winter_math::{fields::f64::BaseElement as Felt, FieldElement};

use crate::hash::{hash_node, Digest};

#[derive(Clone, Debug)]
pub struct MerkleTree {
    depth: usize,
    /// levels[0] = leaves; levels[l] holds the filled nodes of level l.
    levels: Vec<Vec<Digest>>,
    /// zeros[l] = root of an empty subtree of height l.
    zeros: Vec<Digest>,
}

impl MerkleTree {
    pub fn new(depth: usize) -> MerkleTree {
        assert!((1..=32).contains(&depth));
        let mut zeros = vec![[Felt::ZERO; 4]];
        for l in 0..depth {
            zeros.push(hash_node(&zeros[l], &zeros[l]));
        }
        MerkleTree {
            depth,
            levels: vec![Vec::new(); depth + 1],
            zeros,
        }
    }

    pub fn depth(&self) -> usize {
        self.depth
    }

    pub fn len(&self) -> u64 {
        self.levels[0].len() as u64
    }

    pub fn is_empty(&self) -> bool {
        self.levels[0].is_empty()
    }

    fn node(&self, level: usize, i: usize) -> Digest {
        self.levels[level]
            .get(i)
            .copied()
            .unwrap_or(self.zeros[level])
    }

    /// Appends a leaf; returns its position.
    pub fn append(&mut self, leaf: Digest) -> Result<u64, String> {
        let pos = self.levels[0].len();
        if pos as u64 >= 1u64 << self.depth {
            return Err("tree is full".into());
        }
        self.levels[0].push(leaf);
        let mut i = pos;
        for l in 0..self.depth {
            let parent = i / 2;
            let h = hash_node(&self.node(l, parent * 2), &self.node(l, parent * 2 + 1));
            if self.levels[l + 1].len() == parent {
                self.levels[l + 1].push(h);
            } else {
                self.levels[l + 1][parent] = h;
            }
            i = parent;
        }
        Ok(pos as u64)
    }

    pub fn root(&self) -> Digest {
        self.node(self.depth, 0)
    }

    pub fn leaf(&self, pos: u64) -> Option<Digest> {
        self.levels[0].get(pos as usize).copied()
    }

    /// Sibling digests from the leaf level up.
    pub fn path(&self, pos: u64) -> Vec<Digest> {
        let mut i = pos as usize;
        (0..self.depth)
            .map(|l| {
                let s = self.node(l, i ^ 1);
                i >>= 1;
                s
            })
            .collect()
    }

    pub fn position_of(&self, leaf: &Digest) -> Option<u64> {
        self.levels[0]
            .iter()
            .position(|l| l == leaf)
            .map(|p| p as u64)
    }
}

pub fn root_from_path(leaf: Digest, pos: u64, path: &[Digest]) -> Digest {
    let mut cur = leaf;
    for (l, s) in path.iter().enumerate() {
        cur = if (pos >> l) & 1 == 1 {
            hash_node(s, &cur)
        } else {
            hash_node(&cur, s)
        };
    }
    cur
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::label_leaf;
    #[test]
    fn incremental_matches_paths() {
        let mut t = MerkleTree::new(5);
        let empty = t.root();
        for i in 0..11u64 {
            t.append(label_leaf(i)).unwrap();
        }
        assert_ne!(t.root(), empty);
        for i in 0..11u64 {
            assert_eq!(root_from_path(label_leaf(i), i, &t.path(i)), t.root());
        }
        // an empty slot's path proves the zero leaf
        assert_eq!(root_from_path([Felt::ZERO; 4], 20, &t.path(20)), t.root());
    }
}
