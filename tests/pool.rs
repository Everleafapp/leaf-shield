//! End-to-end tests of the reference pool with the real parameters (2^20 notes, 2^20 labels).

use leaf_shield::hash::{hex_of, Note, NoteOpening, SpendingKey};
use leaf_shield::pool::{AssociationSet, Pool, PoolConfig, DAY};
use leaf_shield::proof::{
    prove, prove_unchecked, verify, verify_bits, Transaction, MIN_SECURITY_BITS,
};
use leaf_shield::prover::Witness;
use leaf_shield::wallet::{dummy_input, public_for, real_input};

const NOW: u64 = 1_796_601_600; // 2026-12-07T00:00:00Z
const USD: u64 = 1_000_000;

struct World {
    pool: Pool,
    asp: AssociationSet,
    alice: SpendingKey,
    bob: SpendingKey,
    alice_note: Note,
}

/// Alice deposits 400 from her account "0xalice"; the provider approves her label.
fn world() -> World {
    let mut pool = Pool::new(PoolConfig::research("reference"));
    let alice = SpendingKey::from_seed(b"alice");
    let bob = SpendingKey::from_seed(b"bob");
    let d = pool
        .deposit("0xalice", alice.parts().owner, [101, 102], 400 * USD, NOW)
        .unwrap();
    let alice_note = Note {
        owner: alice.parts().owner,
        value: 400 * USD,
        label: d.label,
        rho: [101, 102],
    };
    let mut asp = AssociationSet::new(20);
    asp.approve(d.label).unwrap();
    pool.publish_asp_root("asp-operator", asp.root()).unwrap();
    World {
        pool,
        asp,
        alice,
        bob,
        alice_note,
    }
}

/// Alice sends `to_bob` to Bob inside the pool and withdraws `out` to her own account.
fn alice_spends(w: &World, to_bob: u64, out: u64, recipient: &str) -> (Transaction, Note, Note) {
    let label = w.alice_note.label;
    let (asp_pos, asp_path) = w.asp.proof(label).unwrap();
    let bob_note = Note {
        owner: w.bob.parts().owner,
        value: to_bob,
        label,
        rho: [201, 202],
    };
    let change = Note {
        owner: w.alice.parts().owner,
        value: w.alice_note.value - to_bob - out,
        label,
        rho: [203, 204],
    };
    let wit = Witness {
        inputs: [
            real_input(&w.pool, w.alice, w.alice_note).unwrap(),
            dummy_input(20, [301, 302], label),
        ],
        outputs: [bob_note, change],
        label,
        asp_position: asp_pos,
        asp_path,
    };
    let public = public_for(&w.pool, &w.asp.root(), 0, 0, out, recipient, None, 0);
    (prove(&wit, public).unwrap(), bob_note, change)
}

#[test]
fn deposit_transfer_withdraw_and_no_double_spend() {
    let mut w = world();
    let (tx, bob_note, change) = alice_spends(&w, 150 * USD, 50 * USD, "0xalice");
    assert!(verify(&tx).unwrap() >= 100);
    let r = w.pool.transact(&tx, "0xalice", NOW + 60).unwrap();
    assert_eq!(r.paid, vec![("0xalice".to_string(), 50 * USD)]);
    assert_eq!(w.pool.held, 350 * USD);
    // the same transaction again: nullifier already spent
    assert!(w
        .pool
        .transact(&tx, "0xalice", NOW + 61)
        .unwrap_err()
        .contains("spent"));

    // Bob spends his note: withdraws all 150 to his account, two outputs of 0
    let label = bob_note.label;
    let (ap, apath) = w.asp.proof(label).unwrap();
    let wit = Witness {
        inputs: [
            real_input(&w.pool, w.bob, bob_note).unwrap(),
            dummy_input(20, [401, 402], label),
        ],
        outputs: [
            Note {
                owner: w.bob.parts().owner,
                value: 0,
                label,
                rho: [403, 404],
            },
            Note {
                owner: w.bob.parts().owner,
                value: 0,
                label,
                rho: [405, 406],
            },
        ],
        label,
        asp_position: ap,
        asp_path: apath,
    };
    let public = public_for(&w.pool, &w.asp.root(), 0, 0, 150 * USD, "0xbob", None, 0);
    let tx = prove(&wit, public).unwrap();
    w.pool.transact(&tx, "0xbob", NOW + 120).unwrap();
    assert_eq!(w.pool.held, 200 * USD);
    // Alice's change note is still in the pool and unspent
    assert!(w.pool.notes().position_of(&change.commitment()).is_some());
}

#[test]
fn deposit_caps() {
    let mut w = world();
    let o = w.alice.parts().owner;
    assert!(w
        .pool
        .deposit("0xc", o, [1, 2], 501 * USD, NOW)
        .unwrap_err()
        .contains("per-deposit"));
    w.pool.deposit("0xc", o, [1, 3], 500 * USD, NOW).unwrap();
    w.pool.deposit("0xc", o, [1, 4], 500 * USD, NOW).unwrap();
    assert!(w
        .pool
        .deposit("0xc", o, [1, 5], 1, NOW)
        .unwrap_err()
        .contains("per-day"));
    w.pool.deposit("0xc", o, [1, 6], 1, NOW + DAY).unwrap(); // next UTC day
}

#[test]
fn withdrawal_rules_relayer_and_daily_cap() {
    let mut w = world();
    // without a relayer only the recipient may send a withdrawal
    let (tx, _, _) = alice_spends(&w, 0, 10 * USD, "0xalice");
    assert!(w
        .pool
        .transact(&tx, "0xsomeone", NOW)
        .unwrap_err()
        .contains("recipient sends"));
    // a stranger cannot redirect the withdrawal: the recipient is bound into the proof
    let mut stolen = tx.clone();
    stolen.public.recipient = "0xthief".into();
    assert!(w
        .pool
        .transact(&stolen, "0xthief", NOW)
        .unwrap_err()
        .contains("STARK"));
    // the pool's daily outflow cap
    w.pool.cfg.max_withdraw_per_day = 5 * USD;
    assert!(w
        .pool
        .transact(&tx, "0xalice", NOW)
        .unwrap_err()
        .contains("daily"));
    w.pool.cfg.max_withdraw_per_day = 5_000 * USD;
    w.pool.transact(&tx, "0xalice", NOW).unwrap();
}

#[test]
fn removed_label_can_only_ragequit_to_the_depositor() {
    let mut w = world();
    // the provider drops Alice's deposit from the association set
    w.asp.remove(w.alice_note.label).unwrap();
    w.pool
        .publish_asp_root("asp-operator", w.asp.root())
        .unwrap();
    assert!(w.asp.proof(w.alice_note.label).is_none());
    let label = w.alice_note.label;
    let wit = Witness {
        inputs: [
            real_input(&w.pool, w.alice, w.alice_note).unwrap(),
            dummy_input(20, [7, 8], label),
        ],
        outputs: [
            Note {
                owner: w.alice.parts().owner,
                value: 0,
                label,
                rho: [9, 10],
            },
            Note {
                owner: w.alice.parts().owner,
                value: 0,
                label,
                rho: [11, 12],
            },
        ],
        label,
        asp_position: 0,
        asp_path: vec![[Default::default(); 4]; 20],
    };
    // normal mode is impossible now: the honest prover refuses
    let public = public_for(&w.pool, &w.asp.root(), 0, 0, 400 * USD, "0xalice", None, 0);
    assert!(prove(&wit, public).is_err());
    // ragequit to someone else is refused by the pool
    let public = public_for(
        &w.pool,
        &w.asp.root(),
        1,
        label,
        400 * USD,
        "0xother",
        None,
        0,
    );
    let tx = prove(&wit, public).unwrap();
    assert!(w
        .pool
        .transact(&tx, "0xother", NOW)
        .unwrap_err()
        .contains("original depositor"));
    // ragequit to the depositor works
    let public = public_for(
        &w.pool,
        &w.asp.root(),
        1,
        label,
        400 * USD,
        "0xalice",
        None,
        0,
    );
    let tx = prove(&wit, public).unwrap();
    let r = w.pool.transact(&tx, "0xalice", NOW).unwrap();
    assert_eq!(r.paid, vec![("0xalice".to_string(), 400 * USD)]);
}

#[test]
fn view_key_audit() {
    let mut w = world();
    let (tx, bob_note, change) = alice_spends(&w, 150 * USD, 0, "0xalice");
    let r = w.pool.transact(&tx, "0xalice", NOW).unwrap();
    let vk = w.alice.view_key();
    let rows = w
        .pool
        .audit(
            &vk,
            &[
                NoteOpening {
                    position: 0,
                    value: 400 * USD,
                    label: 1,
                    rho: [101, 102],
                },
                NoteOpening {
                    position: r.positions[1],
                    value: change.value,
                    label: 1,
                    rho: change.rho,
                },
                NoteOpening {
                    position: r.positions[1],
                    value: change.value + 1,
                    label: 1,
                    rho: change.rho,
                },
            ],
        )
        .unwrap();
    assert!(rows[0].in_pool && rows[0].spent);
    assert!(rows[1].in_pool && !rows[1].spent);
    assert!(!rows[2].in_pool, "a wrong value must not match");
    // Alice's view key says nothing about Bob's note
    let rows = w
        .pool
        .audit(
            &vk,
            &[NoteOpening {
                position: r.positions[0],
                value: bob_note.value,
                label: 1,
                rho: bob_note.rho,
            }],
        )
        .unwrap();
    assert!(!rows[0].in_pool);
    let _ = hex_of(&bob_note.commitment());
}

// ---- cheating provers: the STARK itself must reject ----

fn cheat(w: &World, mutate: impl FnOnce(&mut Witness)) -> Transaction {
    let label = w.alice_note.label;
    let (ap, apath) = w.asp.proof(label).unwrap();
    let mut wit = Witness {
        inputs: [
            real_input(&w.pool, w.alice, w.alice_note).unwrap(),
            dummy_input(20, [5, 6], label),
        ],
        outputs: [
            Note {
                owner: w.bob.parts().owner,
                value: 400 * USD,
                label,
                rho: [1, 1],
            },
            Note {
                owner: w.alice.parts().owner,
                value: 0,
                label,
                rho: [2, 2],
            },
        ],
        label,
        asp_position: ap,
        asp_path: apath,
    };
    mutate(&mut wit);
    let mut public = public_for(&w.pool, &w.asp.root(), 0, 0, 0, "0xalice", None, 0);
    prove_unchecked(&wit, &mut public).unwrap()
}

#[test]
fn honest_unchecked_baseline_verifies() {
    let w = world();
    assert!(verify(&cheat(&w, |_| {})).is_ok());
}

#[test]
fn inflation_fails() {
    let w = world();
    let tx = cheat(&w, |x| x.outputs[0].value += 1);
    assert!(verify(&tx).is_err());
}

#[test]
fn negative_output_value_fails() {
    // 400 in, outputs 800 and "-400" (p - 400): balances in the field, but out of range
    let w = world();
    let tx = cheat(&w, |x| {
        x.outputs[0].value = 800 * USD;
        x.outputs[1].value = leaf_shield::hash::P - 400 * USD;
    });
    assert!(verify(&tx).is_err());
}

#[test]
fn note_not_in_tree_fails() {
    let w = world();
    let tx = cheat(&w, |x| x.inputs[0].note.value = 900 * USD);
    assert!(verify(&tx).is_err());
}

#[test]
fn dummy_input_with_value_fails() {
    let w = world();
    let tx = cheat(&w, |x| {
        x.inputs[1].note.value = 100 * USD;
        x.outputs[0].value += 100 * USD;
    });
    assert!(verify(&tx).is_err());
}

#[test]
fn someone_elses_note_fails() {
    // Bob tries to spend Alice's note with his own key
    let w = world();
    let bob = w.bob;
    let tx = cheat(&w, |x| x.inputs[0].sk = bob);
    assert!(verify(&tx).is_err());
}

#[test]
fn label_outside_association_set_fails() {
    let w = world();
    let tx = cheat(&w, |x| {
        x.label = 77;
        x.inputs[0].note.label = 77;
        x.outputs[0].label = 77;
        x.outputs[1].label = 77;
    });
    assert!(verify(&tx).is_err());
}

#[test]
fn wrong_position_in_nullifier_fails() {
    // claim the note sits at another position (to get a fresh nullifier for a spent note)
    let w = world();
    let tx = cheat(&w, |x| x.inputs[0].position = 5);
    assert!(verify(&tx).is_err());
}

#[test]
fn proofs_gate_on_proven_security() {
    let w = world();
    let (tx, _, _) = alice_spends(&w, 150 * USD, 50 * USD, "0xalice");
    let b = verify_bits(&tx).unwrap();
    assert!(b.proven >= MIN_SECURITY_BITS, "proven {}", b.proven);
    assert_eq!(verify(&tx).unwrap(), b.proven);
    // the conjectured figure is higher and is not what the verifier reports
    assert!(b.conjectured >= b.proven);
}
