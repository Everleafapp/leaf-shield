//! Builds a consistent sample spend (two real notes that are siblings in a depth-20 tree, a label in a depth-20
//! association set) and returns it serialised, ready to be the argument list of the `spend` executable.
//! Every secret here is derived from `seed`: sample data, not keys.
use core::poseidon::poseidon_hash_span;
use super::spend::{InputNote, OutputNote, Spend, DEPTH, asp_leaf, commitment, node, owner_of};

fn sample(seed: felt252, i: felt252) -> felt252 {
    poseidon_hash_span([seed, i].span())
}

/// Two input notes worth `v_0` and `v_1`, outputs `o_0` and the change, `pub_out` leaving the pool.
pub fn build(seed: felt252, v_0: u64, v_1: u64, o_0: u64, pub_out: u64, mode: u8) -> Spend {
    let label = sample(seed, 1);
    let sk_0 = sample(seed, 2);
    let sk_1 = sample(seed, 3);
    let rho_0 = sample(seed, 4);
    let rho_1 = sample(seed, 5);
    let position: u32 = 0x5a5a4; // even, so the two notes are siblings at positions p and p + 1
    let cm_0 = commitment(owner_of(sk_0), v_0, label, rho_0);
    let cm_1 = commitment(owner_of(sk_1), v_1, label, rho_1);
    let mut path_0: Array<felt252> = array![cm_1];
    let mut path_1: Array<felt252> = array![cm_0];
    let mut cur = node(cm_0, cm_1);
    let mut pos = position / 2;
    let mut i: u32 = 1;
    while i < DEPTH {
        let sib = sample(seed, 100 + i.into());
        path_0.append(sib);
        path_1.append(sib);
        cur = if pos % 2 == 0 {
            node(cur, sib)
        } else {
            node(sib, cur)
        };
        pos = pos / 2;
        i += 1;
    }
    let root = cur;

    let asp_position: u32 = 0x31337;
    let mut asp_path: Array<felt252> = array![];
    let mut a = asp_leaf(label);
    let mut apos = asp_position;
    let mut j: u32 = 0;
    while j < DEPTH {
        let sib = sample(seed, 200 + j.into());
        asp_path.append(sib);
        a = if apos % 2 == 0 {
            node(a, sib)
        } else {
            node(sib, a)
        };
        apos = apos / 2;
        j += 1;
    }

    let change = v_0 + v_1 - o_0 - pub_out;
    Spend {
        root,
        asp_root: a,
        label,
        mode,
        asp_position,
        asp_path,
        in_0: InputNote { sk: sk_0, value: v_0, rho: rho_0, position, real: true, path: path_0 },
        in_1: InputNote { sk: sk_1, value: v_1, rho: rho_1, position: position + 1, real: true, path: path_1 },
        out_0: OutputNote { owner: sample(seed, 6), value: o_0, rho: sample(seed, 7) },
        out_1: OutputNote { owner: owner_of(sk_0), value: change, rho: sample(seed, 8) },
        pub_out,
        statement_hash: sample(seed, 9),
    }
}

#[executable]
fn main(seed: felt252) -> Array<felt252> {
    let s = build(seed, 400_000_000, 250_000_000, 300_000_000, 100_000_000, 0);
    let mut out = array![];
    s.serialize(ref out);
    out
}
