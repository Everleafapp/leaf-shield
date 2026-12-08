//! Prove/verify times and proof sizes of the transact STARK at several tree depths.
//!   cargo run --release --example bench

use std::time::Instant;

use leaf_shield::hash::{label_leaf, Note, SpendingKey};
use leaf_shield::proof::{prove, verify, TxPublic};
use leaf_shield::prover::{InputWitness, Witness};
use leaf_shield::tree::MerkleTree;
use leaf_shield::wallet::dummy_input;

fn main() {
    println!("| note tree depth | association set depth | trace | proven bits | conjectured bits | prove (median of 5) | verify (median of 20) | proof bytes |");
    println!("|---|---|---|---|---|---|---|---|");
    for (d, a) in [(16usize, 16usize), (20, 20), (32, 20), (32, 32)] {
        let sk = SpendingKey::from_seed(b"bench");
        let owner = sk.parts().owner;
        let label = 1;
        let note = Note {
            owner,
            value: 400_000_000,
            label,
            rho: [1, 2],
        };
        let mut t = MerkleTree::new(d);
        for i in 0..5u64 {
            t.append(label_leaf(1000 + i)).unwrap();
        }
        let pos = t.append(note.commitment()).unwrap();
        let mut asp = MerkleTree::new(a);
        asp.append(label_leaf(label)).unwrap();
        let w = Witness {
            inputs: [
                InputWitness {
                    sk,
                    note,
                    position: pos,
                    path: t.path(pos),
                    real: true,
                },
                dummy_input(d, [3, 4], label),
            ],
            outputs: [
                Note {
                    owner,
                    value: 300_000_000,
                    label,
                    rho: [5, 6],
                },
                Note {
                    owner,
                    value: 50_000_000,
                    label,
                    rho: [7, 8],
                },
            ],
            label,
            asp_position: 0,
            asp_path: asp.path(0),
        };
        let public = TxPublic {
            pool: "bench".into(),
            depth: d,
            asp_depth: a,
            mode: 0,
            label: 0,
            root: leaf_shield::hash::hex_of(&t.root()),
            asp_root: leaf_shield::hash::hex_of(&asp.root()),
            nullifiers: [String::new(), String::new()],
            commitments: [String::new(), String::new()],
            pub_out: 50_000_000,
            recipient: "0xrecipient".into(),
            relayer: None,
            fee: 0,
        };
        let mut pt = Vec::new();
        let mut tx = None;
        for _ in 0..5 {
            let s = Instant::now();
            tx = Some(prove(&w, public.clone()).unwrap());
            pt.push(s.elapsed().as_secs_f64());
        }
        let tx = tx.unwrap();
        let mut vt = Vec::new();
        for _ in 0..20 {
            let s = Instant::now();
            assert!(verify(&tx).unwrap() >= 100);
            vt.push(s.elapsed().as_secs_f64());
        }
        let bits = leaf_shield::proof::verify_bits(&tx).unwrap();
        pt.sort_by(|x, y| x.partial_cmp(y).unwrap());
        vt.sort_by(|x, y| x.partial_cmp(y).unwrap());
        let n = leaf_shield::air::trace_len(d, a);
        println!(
            "| {d} | {a} | {}x{n} | {} | {} | {:.0} ms | {:.2} ms | {} |",
            leaf_shield::air::WIDTH,
            bits.proven,
            bits.conjectured,
            pt[2] * 1e3,
            vt[10] * 1e3,
            tx.proof_bytes
        );
    }
}
