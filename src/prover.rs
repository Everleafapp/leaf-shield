//! Trace builder and Winterfell prover for the transact AIR.

use winter_air::{AuxRandElements, PartitionOptions, ProofOptions, TraceInfo};
use winter_crypto::{
    hashers::{Blake3_256, Rp64_256},
    DefaultRandomCoin, MerkleTree,
};
use winter_math::{fields::f64::BaseElement as Felt, FieldElement};
use winter_prover::{
    matrix::ColMatrix, CompositionPoly, CompositionPolyTrace, ConstraintCompositionCoefficients,
    DefaultConstraintCommitment, DefaultConstraintEvaluator, DefaultTraceLde, Prover, StarkDomain,
    TracePolyTable, TraceTable,
};

use crate::air::*;
use crate::hash::{
    Digest, Note, SpendingKey, STATE, TAG_KEY, TAG_LABEL, TAG_NF, TAG_NODE, TAG_NOTE,
};

pub type Hasher = Blake3_256<Felt>;

/// One input of a transaction. A dummy input (`real: false`) must have value 0; its path is
/// not checked.
#[derive(Clone, Debug)]
pub struct InputWitness {
    pub sk: SpendingKey,
    pub note: Note,
    pub position: u64,
    pub path: Vec<Digest>,
    pub real: bool,
}

/// Everything the prover knows. Never leaves the user's device.
#[derive(Clone, Debug)]
pub struct Witness {
    pub inputs: [InputWitness; 2],
    pub outputs: [Note; 2],
    pub label: u64,
    pub asp_position: u64,
    pub asp_path: Vec<Digest>,
}

/// Builds the trace. It checks nothing: a witness that breaks a rule gives a trace that
/// violates some constraint, and the proof does not verify.
pub fn build_trace(w: &Witness, pi: &TransactInputs) -> TraceTable<Felt> {
    let sch = schedule(pi.depth, pi.asp_depth);
    let n = sch.len() * CYCLE;
    let z = Felt::ZERO;
    let mut cols = vec![vec![z; n]; WIDTH];
    let fe = Felt::new;

    let mut digest = [z; 4]; // output of the previous hashing cycle
    let mut owner = [z; 4];
    let mut idx = 0u64;
    let mut bal = z;
    // segment values: nk, val, rho, real
    let mut seg = ([z; 4], z, [z; 2], z);

    for (cy, kind) in sch.iter().enumerate() {
        let mut state = [z; STATE];
        let mut sib = [z; 4];
        let mut bit = 0u64;
        let mut rc_val: Option<u64> = None;
        match *kind {
            Kind::Key(i) => {
                let inp = &w.inputs[i];
                let nk = inp.sk.parts().nk;
                seg = (
                    nk,
                    fe(inp.note.value),
                    [fe(inp.note.rho[0]), fe(inp.note.rho[1])],
                    fe(inp.real as u64),
                );
                idx = 0;
                state[0] = fe(TAG_KEY);
                for k in 0..4 {
                    state[4 + k] = fe(inp.sk.0[k]);
                }
            }
            Kind::NoteIn(i) => {
                let note = &w.inputs[i].note;
                bal += fe(note.value);
                state[0] = fe(TAG_NOTE);
                state[4..8].copy_from_slice(&owner);
                state[8] = fe(note.value);
                state[9] = fe(w.label);
                state[10] = fe(note.rho[0]);
                state[11] = fe(note.rho[1]);
                rc_val = Some(note.value);
            }
            Kind::NodeIn(_, l) | Kind::NodeAsp(l) => {
                let (path, pos) = match *kind {
                    Kind::NodeIn(i, _) => (&w.inputs[i].path, w.inputs[i].position),
                    _ => (&w.asp_path, w.asp_position),
                };
                sib = path.get(l).copied().unwrap_or([z; 4]);
                bit = (pos >> l) & 1;
                if matches!(kind, Kind::NodeIn(..)) {
                    idx += bit << l;
                }
                state[0] = fe(TAG_NODE);
                let (lft, rgt) = if bit == 1 {
                    (sib, digest)
                } else {
                    (digest, sib)
                };
                state[4..8].copy_from_slice(&lft);
                state[8..12].copy_from_slice(&rgt);
            }
            Kind::Nf(_) => {
                state[0] = fe(TAG_NF);
                state[4..8].copy_from_slice(&seg.0);
                state[8] = seg.2[0];
                state[9] = seg.2[1];
                state[10] = fe(idx);
            }
            Kind::Out(j) => {
                let note = &w.outputs[j];
                seg = (
                    [z; 4],
                    fe(note.value),
                    [fe(note.rho[0]), fe(note.rho[1])],
                    Felt::ONE,
                );
                idx = 0;
                bal -= fe(note.value);
                state[0] = fe(TAG_NOTE);
                state[4..8].copy_from_slice(&note.owner);
                state[8] = fe(note.value);
                state[9] = fe(w.label);
                state[10] = fe(note.rho[0]);
                state[11] = fe(note.rho[1]);
                rc_val = Some(note.value);
            }
            Kind::Label => {
                seg = ([z; 4], z, [z; 2], z);
                idx = 0;
                state[0] = fe(TAG_LABEL);
                state[4] = fe(w.label);
            }
            Kind::Pad => {}
        }
        for r in 0..CYCLE {
            let row = cy * CYCLE + r;
            for k in 0..STATE {
                cols[k][row] = state[k];
            }
            if *kind != Kind::Pad && r < ROUNDS {
                Rp64_256::apply_round(&mut state, r);
            }
            for k in 0..4 {
                cols[COL_SIB + k][row] = sib[k];
                cols[COL_NK + k][row] = seg.0[k];
            }
            cols[COL_B][row] = fe(bit);
            cols[COL_IDX][row] = fe(idx);
            cols[COL_VAL][row] = seg.1;
            cols[COL_RHO][row] = seg.2[0];
            cols[COL_RHO + 1][row] = seg.2[1];
            cols[COL_REAL][row] = seg.3;
            cols[COL_L][row] = fe(w.label);
            cols[COL_BAL][row] = bal;
            if let Some(v) = rc_val {
                let x = v & ((1u64 << 56) - 1);
                let shift = RC_BITS * (CYCLE - 1 - r);
                let chunk = (x >> shift) & 0x7f;
                for j in 0..RC_BITS {
                    cols[COL_RC + j][row] = fe((chunk >> (RC_BITS - 1 - j)) & 1);
                }
                cols[COL_RC + RC_BITS][row] = fe(x >> shift);
            }
        }
        if *kind != Kind::Pad {
            digest = [state[4], state[5], state[6], state[7]];
            if matches!(kind, Kind::Key(_)) {
                owner = digest;
            }
        }
    }
    TraceTable::init(cols)
}

pub struct TransactProver {
    options: ProofOptions,
    pi: TransactInputs,
}

impl TransactProver {
    pub fn new(options: ProofOptions, pi: TransactInputs) -> Self {
        Self { options, pi }
    }
}

impl Prover for TransactProver {
    type BaseField = Felt;
    type Air = TransactAir;
    type Trace = TraceTable<Felt>;
    type HashFn = Hasher;
    type VC = MerkleTree<Hasher>;
    type RandomCoin = DefaultRandomCoin<Hasher>;
    type TraceLde<E: FieldElement<BaseField = Self::BaseField>> =
        DefaultTraceLde<E, Self::HashFn, Self::VC>;
    type ConstraintCommitment<E: FieldElement<BaseField = Self::BaseField>> =
        DefaultConstraintCommitment<E, Self::HashFn, Self::VC>;
    type ConstraintEvaluator<'a, E: FieldElement<BaseField = Self::BaseField>> =
        DefaultConstraintEvaluator<'a, Self::Air, E>;

    fn get_pub_inputs(&self, _trace: &Self::Trace) -> TransactInputs {
        self.pi.clone()
    }

    fn options(&self) -> &ProofOptions {
        &self.options
    }

    fn new_trace_lde<E: FieldElement<BaseField = Self::BaseField>>(
        &self,
        trace_info: &TraceInfo,
        main_trace: &ColMatrix<Self::BaseField>,
        domain: &StarkDomain<Self::BaseField>,
        partition_option: PartitionOptions,
    ) -> (Self::TraceLde<E>, TracePolyTable<E>) {
        DefaultTraceLde::new(trace_info, main_trace, domain, partition_option)
    }

    fn build_constraint_commitment<E: FieldElement<BaseField = Self::BaseField>>(
        &self,
        composition_poly_trace: CompositionPolyTrace<E>,
        num_constraint_composition_columns: usize,
        domain: &StarkDomain<Self::BaseField>,
        partition_options: PartitionOptions,
    ) -> (Self::ConstraintCommitment<E>, CompositionPoly<E>) {
        DefaultConstraintCommitment::new(
            composition_poly_trace,
            num_constraint_composition_columns,
            domain,
            partition_options,
        )
    }

    fn new_evaluator<'a, E: FieldElement<BaseField = Self::BaseField>>(
        &self,
        air: &'a Self::Air,
        aux_rand_elements: Option<AuxRandElements<E>>,
        composition_coefficients: ConstraintCompositionCoefficients<E>,
    ) -> Self::ConstraintEvaluator<'a, E> {
        DefaultConstraintEvaluator::new(air, aux_rand_elements, composition_coefficients)
    }
}

#[cfg(test)]
mod tests {
    //! Direct constraint evaluation: the honest trace satisfies every constraint, and changing
    //! any single constrained cell breaks at least one constraint or assertion.
    use super::*;
    use crate::hash::{hex_of, label_leaf};
    use crate::tree::MerkleTree;
    use winter_air::{Air, EvaluationFrame};
    use winter_prover::Trace;

    const D: usize = 4;
    const A: usize = 3;

    fn setup() -> (Witness, TransactInputs) {
        let sk = SpendingKey::from_seed(b"alice");
        let owner = sk.parts().owner;
        let label = 7;
        let n0 = Note {
            owner,
            value: 300,
            label,
            rho: [11, 12],
        };
        let n1 = Note {
            owner,
            value: 200,
            label,
            rho: [13, 14],
        };
        let mut t = MerkleTree::new(D);
        t.append(label_leaf(99)).unwrap();
        let p0 = t.append(n0.commitment()).unwrap();
        let p1 = t.append(n1.commitment()).unwrap();
        let mut asp = MerkleTree::new(A);
        asp.append(label_leaf(3)).unwrap();
        let ap = asp.append(label_leaf(label)).unwrap();
        let bob = SpendingKey::from_seed(b"bob").parts().owner;
        let w = Witness {
            inputs: [
                InputWitness {
                    sk,
                    note: n0,
                    position: p0,
                    path: t.path(p0),
                    real: true,
                },
                InputWitness {
                    sk,
                    note: n1,
                    position: p1,
                    path: t.path(p1),
                    real: true,
                },
            ],
            outputs: [
                Note {
                    owner: bob,
                    value: 350,
                    label,
                    rho: [21, 22],
                },
                Note {
                    owner,
                    value: 100,
                    label,
                    rho: [23, 24],
                },
            ],
            label,
            asp_position: ap,
            asp_path: asp.path(ap),
        };
        let nk = sk.parts().nk;
        let pi = TransactInputs {
            statement_hash: [9; 32],
            depth: D,
            asp_depth: A,
            mode: 0,
            label_pub: 0,
            root: t.root(),
            asp_root: asp.root(),
            nullifiers: [n0.nullifier(&nk, p0), n1.nullifier(&nk, p1)],
            commitments: [w.outputs[0].commitment(), w.outputs[1].commitment()],
            pub_out: 50,
        };
        let _ = hex_of(&pi.root);
        (w, pi)
    }

    fn violations(trace: &TraceTable<Felt>, pi: &TransactInputs) -> usize {
        let n = trace.length();
        let air = TransactAir::new(
            TraceInfo::new(WIDTH, n),
            pi.clone(),
            crate::proof::proof_options(),
        );
        let periodic = periodic_columns(pi);
        let row = |i: usize| (0..WIDTH).map(|c| trace.get(c, i)).collect::<Vec<Felt>>();
        let mut res = vec![Felt::ZERO; NUM_CONSTRAINTS];
        let mut bad = 0;
        for i in 0..n - 1 {
            let frame = EvaluationFrame::from_rows(row(i), row(i + 1));
            let p: Vec<Felt> = periodic.iter().map(|c| c[i % c.len()]).collect();
            air.evaluate_transition(&frame, &p, &mut res);
            bad += res.iter().filter(|v| **v != Felt::ZERO).count();
        }
        for a in air.get_assertions() {
            if trace.get(a.column(), a.first_step()) != a.values()[0] {
                bad += 1;
            }
        }
        bad
    }

    #[test]
    fn honest_trace_satisfies_all_constraints() {
        let (w, pi) = setup();
        assert_eq!(violations(&build_trace(&w, &pi), &pi), 0);
    }

    #[test]
    fn every_constrained_cell_is_bound() {
        let (w, pi) = setup();
        let t = build_trace(&w, &pi);
        let sch = schedule(D, A);
        for (cy, kind) in sch.iter().enumerate() {
            if *kind == Kind::Pad {
                continue;
            }
            for r in 0..CYCLE {
                let row = cy * CYCLE + r;
                for col in 0..WIDTH {
                    // free by design: range-check bits outside the value cycles, and the
                    // state on row 7 of NF, OUT and the last ASP node (their digests are
                    // checked there, but nothing reads the capacity and second half of the
                    // rate)
                    let rc_cycle = matches!(kind, Kind::NoteIn(_) | Kind::Out(_));
                    if col >= COL_RC && !rc_cycle {
                        continue;
                    }
                    let feeds_next = matches!(
                        kind,
                        Kind::Key(_) | Kind::NoteIn(_) | Kind::NodeIn(..) | Kind::Label
                    ) || matches!(kind, Kind::NodeAsp(l) if l + 1 < A);
                    if col < STATE && r == 7 && !feeds_next {
                        continue;
                    }
                    let mut m = t.clone();
                    let v = m.get(col, row);
                    m.set(col, row, v + Felt::ONE);
                    assert!(
                        violations(&m, &pi) > 0,
                        "cycle {cy} ({kind:?}) row {r} col {col} is unconstrained"
                    );
                }
            }
        }
    }
}
