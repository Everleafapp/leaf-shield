//! One shielded spend: 2 input notes, 2 output notes, one public amount leaving the pool.
//!
//! Hash: Poseidon over the Stark field, domain-separated by a tag in the first position:
//!   owner = H(11, sk)            nk = H(16, sk)
//!   cm    = H(12, owner, value, label, rho)
//!   node  = H(13, left, right)   nf = H(14, nk, rho, position)
//!   asp leaf = H(15, label)
//!
//! What a valid run shows, for the public output
//!   [root, asp_root, nf_0, nf_1, cm_0, cm_1, pub_out, mode, label_pub, statement_hash]:
//! * each real input is a note owned by the key sk_i, sitting at position_i of the note tree with root `root`;
//!   a dummy input has value 0 (and needs no path);
//! * nf_i = H(nk_i, rho_i, position_i), and nf_0 != nf_1 (one note can't be spent twice in one transaction);
//! * cm_j = H(owner'_j, value'_j, label, rho'_j) for the outputs;
//! * every value, and pub_out, is below 2^49, and in_0 + in_1 = out_0 + out_1 + pub_out;
//! * all four notes carry the same label; mode 0: H(15, label) is in the association set with root `asp_root`
//!   and label_pub = 0; mode 1 (ragequit): label_pub = label, no association-set check.
//! `statement_hash` (recipient, fee, relayer, pool, chain) is passed through so the proof is bound to it.
use core::poseidon::poseidon_hash_span;

pub const TAG_OWNER: felt252 = 11;
pub const TAG_NOTE: felt252 = 12;
pub const TAG_NODE: felt252 = 13;
pub const TAG_NF: felt252 = 14;
pub const TAG_LABEL: felt252 = 15;
pub const TAG_NK: felt252 = 16;
/// Note tree and association-set depth.
pub const DEPTH: u32 = 20;
/// Values are below 2^49.
pub const VALUE_LIMIT: u64 = 0x2000000000000;

#[derive(Drop, Serde, Clone)]
pub struct InputNote {
    pub sk: felt252,
    pub value: u64,
    pub rho: felt252,
    pub position: u32,
    pub real: bool,
    /// DEPTH siblings, leaf level first (ignored for a dummy input).
    pub path: Array<felt252>,
}

#[derive(Drop, Serde, Clone)]
pub struct OutputNote {
    pub owner: felt252,
    pub value: u64,
    pub rho: felt252,
}

#[derive(Drop, Serde, Clone)]
pub struct Spend {
    pub root: felt252,
    pub asp_root: felt252,
    pub label: felt252,
    /// 0 = normal (label in the association set), 1 = ragequit (label public).
    pub mode: u8,
    pub asp_position: u32,
    pub asp_path: Array<felt252>,
    pub in_0: InputNote,
    pub in_1: InputNote,
    pub out_0: OutputNote,
    pub out_1: OutputNote,
    pub pub_out: u64,
    pub statement_hash: felt252,
}

pub fn owner_of(sk: felt252) -> felt252 {
    poseidon_hash_span([TAG_OWNER, sk].span())
}

pub fn nk_of(sk: felt252) -> felt252 {
    poseidon_hash_span([TAG_NK, sk].span())
}

pub fn commitment(owner: felt252, value: u64, label: felt252, rho: felt252) -> felt252 {
    poseidon_hash_span([TAG_NOTE, owner, value.into(), label, rho].span())
}

pub fn nullifier(nk: felt252, rho: felt252, position: u32) -> felt252 {
    poseidon_hash_span([TAG_NF, nk, rho, position.into()].span())
}

pub fn node(left: felt252, right: felt252) -> felt252 {
    poseidon_hash_span([TAG_NODE, left, right].span())
}

pub fn asp_leaf(label: felt252) -> felt252 {
    poseidon_hash_span([TAG_LABEL, label].span())
}

/// The root reached from `leaf` at `position` with `path` (DEPTH siblings, leaf level first).
pub fn root_of(leaf: felt252, position: u32, path: Span<felt252>) -> felt252 {
    assert(path.len() == DEPTH, 'path length');
    let mut cur = leaf;
    let mut pos = position;
    let mut i = 0;
    while i < DEPTH {
        let sib = *path.at(i);
        cur = if pos % 2 == 0 {
            node(cur, sib)
        } else {
            node(sib, cur)
        };
        pos = pos / 2;
        i += 1;
    }
    assert(pos == 0, 'position out of range');
    cur
}

/// Checks one input and returns (nullifier, value).
fn check_input(n: @InputNote, label: felt252, root: felt252) -> (felt252, u64) {
    let value = *n.value;
    assert(value < VALUE_LIMIT, 'value out of range');
    let owner = owner_of(*n.sk);
    let cm = commitment(owner, value, label, *n.rho);
    if *n.real {
        assert(root_of(cm, *n.position, n.path.span()) == root, 'note not in tree');
    } else {
        assert(value == 0, 'dummy input has value');
        assert(*n.position < 0x100000, 'position out of range');
    }
    (nullifier(nk_of(*n.sk), *n.rho, *n.position), value)
}

/// Checks a spend and returns the public output.
pub fn check(s: @Spend) -> Array<felt252> {
    let label = *s.label;
    let (nf_0, v_0) = check_input(s.in_0, label, *s.root);
    let (nf_1, v_1) = check_input(s.in_1, label, *s.root);
    assert(nf_0 != nf_1, 'same note twice');

    let o0 = s.out_0;
    let o1 = s.out_1;
    assert(*o0.value < VALUE_LIMIT, 'value out of range');
    assert(*o1.value < VALUE_LIMIT, 'value out of range');
    assert(*s.pub_out < VALUE_LIMIT, 'value out of range');
    let cm_0 = commitment(*o0.owner, *o0.value, label, *o0.rho);
    let cm_1 = commitment(*o1.owner, *o1.value, label, *o1.rho);

    let ins: u128 = v_0.into() + v_1.into();
    let outs: u128 = (*o0.value).into() + (*o1.value).into() + (*s.pub_out).into();
    assert(ins == outs, 'values do not balance');

    let mode = *s.mode;
    let label_pub = if mode == 0 {
        assert(root_of(asp_leaf(label), *s.asp_position, s.asp_path.span()) == *s.asp_root, 'label not in set');
        0
    } else {
        assert(mode == 1, 'bad mode');
        label
    };

    array![*s.root, *s.asp_root, nf_0, nf_1, cm_0, cm_1, (*s.pub_out).into(), mode.into(), label_pub, *s.statement_hash]
}

#[executable]
fn main(s: Spend) -> Array<felt252> {
    check(@s)
}
