//! The transact AIR: 2 input notes, 2 output notes, one public withdrawal amount.
//!
//! What a valid proof shows, for the public (root, asp_root, nf_0, nf_1, cm_0, cm_1, pub_out,
//! mode, label_pub, statement hash):
//!
//! * for each input i: the prover knows a spending key sk_i; owner_i and nk_i are its key hash;
//!   the note (owner_i, v_i, L, rho_i) has commitment cm at position pos_i of the tree with root
//!   `root` (only if the input is real; a dummy input must have value 0); its nullifier is
//!   nf_i = H(nk_i, rho_i, pos_i);
//! * for each output j: cm_j = H(owner'_j, v'_j, L, rho'_j) for some owner'_j and rho'_j;
//! * every value is in [0, 2^49), and v_0 + v_1 = v'_0 + v'_1 + pub_out;
//! * all notes carry the same label L (the deposit they descend from), and
//!   - mode 0: L is a leaf of the association set with root `asp_root`;
//!   - mode 1 (ragequit): L = label_pub (public), no association set check.
//!
//! Field: Goldilocks, cubic extension for challenges. Hash: Rp64_256, one permutation per
//! 8-row cycle (rows 0..6 apply rounds, row 7 holds the output).
//!
//! Cycle schedule (D = note tree depth, A = association set depth):
//!   input i:  KEY, NOTE_IN, NODE x D, NF          (i = 0, 1)
//!   output j: OUT                                  (j = 0, 1)
//!   asp:      LABEL, NODE x A
//!   padding up to a power of two (unconstrained)
//!
//! Columns: 0..12 state | 12..16 sibling | 16 path bit | 17 idx (position) | 18..22 nk |
//! 22 value | 23, 24 rho | 25 label | 26 real | 27 running balance | 28..36 range check.

use winter_air::{
    Air, AirContext, Assertion, EvaluationFrame, ProofOptions, TraceInfo,
    TransitionConstraintDegree,
};
use winter_crypto::hashers::Rp64_256;
use winter_math::{fields::f64::BaseElement as Felt, FieldElement, ToElements};

use crate::hash::{pow7, Digest, STATE, TAG_KEY, TAG_LABEL, TAG_NF, TAG_NODE, TAG_NOTE};

pub const CYCLE: usize = 8;
pub const ROUNDS: usize = 7;
pub const VALUE_BITS: usize = 49;
pub const RC_BITS: usize = 7;

pub const COL_SIB: usize = 12;
pub const COL_B: usize = 16;
pub const COL_IDX: usize = 17;
pub const COL_NK: usize = 18;
pub const COL_VAL: usize = 22;
pub const COL_RHO: usize = 23;
pub const COL_L: usize = 25;
pub const COL_REAL: usize = 26;
pub const COL_BAL: usize = 27;
pub const COL_RC: usize = 28;
pub const WIDTH: usize = 36;

/// Columns that are constant inside a segment and may change at a segment start.
pub const SEG_COLS: [usize; 8] = [
    COL_NK,
    COL_NK + 1,
    COL_NK + 2,
    COL_NK + 3,
    COL_VAL,
    COL_RHO,
    COL_RHO + 1,
    COL_REAL,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Key(usize),
    NoteIn(usize),
    NodeIn(usize, usize),
    Nf(usize),
    Out(usize),
    Label,
    NodeAsp(usize),
    Pad,
}

pub fn schedule(depth: usize, asp_depth: usize) -> Vec<Kind> {
    let mut s = Vec::new();
    for i in 0..2 {
        s.push(Kind::Key(i));
        s.push(Kind::NoteIn(i));
        for l in 0..depth {
            s.push(Kind::NodeIn(i, l));
        }
        s.push(Kind::Nf(i));
    }
    s.push(Kind::Out(0));
    s.push(Kind::Out(1));
    s.push(Kind::Label);
    for l in 0..asp_depth {
        s.push(Kind::NodeAsp(l));
    }
    let n = s.len().next_power_of_two().max(8);
    s.resize(n, Kind::Pad);
    s
}

pub fn trace_len(depth: usize, asp_depth: usize) -> usize {
    schedule(depth, asp_depth).len() * CYCLE
}

fn starts_segment(k: Kind) -> bool {
    matches!(k, Kind::Key(_) | Kind::Out(_) | Kind::Label)
}

#[derive(Clone, Debug)]
pub struct TransactInputs {
    pub statement_hash: [u8; 32],
    pub depth: usize,
    pub asp_depth: usize,
    /// 0 = normal (association set enforced), 1 = ragequit (label public).
    pub mode: u64,
    pub label_pub: u64,
    pub root: Digest,
    pub asp_root: Digest,
    pub nullifiers: [Digest; 2],
    pub commitments: [Digest; 2],
    pub pub_out: u64,
}

impl ToElements<Felt> for TransactInputs {
    fn to_elements(&self) -> Vec<Felt> {
        let h = &self.statement_hash;
        let mut out = Vec::new();
        for i in 0..5 {
            let mut buf = [0u8; 8];
            let end = (i * 7 + 7).min(32);
            buf[..end - i * 7].copy_from_slice(&h[i * 7..end]);
            out.push(Felt::new(u64::from_le_bytes(buf)));
        }
        for v in [
            self.depth as u64,
            self.asp_depth as u64,
            self.mode,
            self.label_pub,
            self.pub_out,
        ] {
            out.push(Felt::new(v));
        }
        for d in [
            &self.root,
            &self.asp_root,
            &self.nullifiers[0],
            &self.nullifiers[1],
        ] {
            out.extend_from_slice(d);
        }
        for d in &self.commitments {
            out.extend_from_slice(d);
        }
        out
    }
}

// periodic columns
pub const P_ARK1: usize = 0;
pub const P_ARK2: usize = STATE;
pub const P_ROUND: usize = 2 * STATE;
pub const P_TNODE: usize = P_ROUND + 1;
pub const P_TNOTE: usize = P_ROUND + 2;
pub const P_KEY0: usize = P_ROUND + 3;
pub const P_OUT0: usize = P_ROUND + 4;
pub const P_NF0: usize = P_ROUND + 5;
pub const P_LAB0: usize = P_ROUND + 6;
pub const P_SEG: usize = P_ROUND + 7;
pub const P_POW: usize = P_ROUND + 8;
pub const P_CEND: usize = P_ROUND + 9;
pub const P_KOUT: usize = P_ROUND + 10;
pub const P_CHK: usize = P_ROUND + 11; // plain check flag
pub const P_CHKR: usize = P_ROUND + 12; // check flag gated by `real`
pub const P_EXP: usize = P_ROUND + 13; // 4 columns: P_CHK * expected digest
pub const P_EXPR: usize = P_EXP + 4; // 4 columns: P_CHKR * expected digest
pub const P_RC0: usize = P_EXPR + 4;
pub const P_RCRUN: usize = P_RC0 + 1;
pub const P_RCCMP: usize = P_RC0 + 2;
pub const P_DELTA: usize = P_RC0 + 3;
pub const P_Z0: usize = P_RC0 + 4;
pub const NUM_PERIODIC: usize = P_Z0 + 1;

pub const NUM_CONSTRAINTS: usize = STATE // hash
    + STATE // cycle-start inputs
    + 5 + 1 // sibling / bit
    + 1 // idx
    + SEG_COLS.len()
    + 1 + 1 // label constant, ragequit label
    + 2 // real
    + 1 // balance
    + 4 // nk capture
    + 4 // digest checks
    + RC_BITS + 3;

pub struct TransactAir {
    context: AirContext<Felt>,
    pi: TransactInputs,
}

impl Air for TransactAir {
    type BaseField = Felt;
    type PublicInputs = TransactInputs;

    fn new(trace_info: TraceInfo, pi: Self::PublicInputs, options: ProofOptions) -> Self {
        assert_eq!(trace_info.width(), WIDTH);
        let n = trace_len(pi.depth, pi.asp_depth);
        assert_eq!(trace_info.length(), n);
        let deg = |b: usize, c: &[usize]| TransitionConstraintDegree::with_cycles(b, c.to_vec());
        let mut d = Vec::with_capacity(NUM_CONSTRAINTS);
        for _ in 0..STATE {
            d.push(deg(7, &[n]));
        }
        for _ in 0..STATE {
            d.push(deg(1, &[n]));
        }
        for _ in 0..5 {
            d.push(deg(1, &[CYCLE]));
        }
        d.push(TransitionConstraintDegree::new(2));
        d.push(deg(1, &[n]));
        for _ in SEG_COLS {
            d.push(deg(1, &[n]));
        }
        d.push(TransitionConstraintDegree::new(1));
        d.push(TransitionConstraintDegree::new(1));
        d.push(TransitionConstraintDegree::new(2));
        d.push(TransitionConstraintDegree::new(2));
        d.push(deg(1, &[n]));
        for _ in 0..4 {
            d.push(deg(1, &[n]));
        }
        for _ in 0..4 {
            d.push(deg(2, &[n]));
        }
        for _ in 0..RC_BITS {
            d.push(deg(2, &[CYCLE]));
        }
        for _ in 0..3 {
            d.push(deg(1, &[n]));
        }
        assert_eq!(d.len(), NUM_CONSTRAINTS);
        TransactAir {
            context: AirContext::new(trace_info, d, 3, options),
            pi,
        }
    }

    fn context(&self) -> &AirContext<Felt> {
        &self.context
    }

    fn evaluate_transition<E: FieldElement + From<Felt>>(
        &self,
        frame: &EvaluationFrame<E>,
        p: &[E],
        result: &mut [E],
    ) {
        let c = frame.current();
        let x = frame.next();
        let one = E::ONE;
        let f = |v: u64| E::from(Felt::new(v));
        let mut i = 0;

        // ---- hash: rounds, node absorption, note-in absorption ----
        let mut s7 = [E::ZERO; STATE];
        for (k, v) in s7.iter_mut().enumerate() {
            *v = pow7(c[k]);
        }
        let b = x[COL_B];
        for k in 0..STATE {
            let mut mid = p[P_ARK1 + k];
            let mut w = E::ZERO;
            for j in 0..STATE {
                mid += E::from(Rp64_256::MDS[k][j]) * s7[j];
                w += E::from(Rp64_256::INV_MDS[k][j]) * (x[j] - p[P_ARK2 + j]);
            }
            let round = pow7(w) - mid;
            let (node, notein) = match k {
                0 => (f(TAG_NODE), f(TAG_NOTE)),
                1..=3 => (E::ZERO, E::ZERO),
                4..=7 => (c[k] + b * (x[COL_SIB + k - 4] - c[k]), c[k]),
                8 => (x[COL_SIB] + b * (c[4] - x[COL_SIB]), x[COL_VAL]),
                9 => (x[COL_SIB + 1] + b * (c[5] - x[COL_SIB + 1]), x[COL_L]),
                10 => (x[COL_SIB + 2] + b * (c[6] - x[COL_SIB + 2]), x[COL_RHO]),
                _ => (x[COL_SIB + 3] + b * (c[7] - x[COL_SIB + 3]), x[COL_RHO + 1]),
            };
            result[i] =
                p[P_ROUND] * round + p[P_TNODE] * (x[k] - node) + p[P_TNOTE] * (x[k] - notein);
            i += 1;
        }

        // ---- hash inputs on row 0 of KEY, OUT, NF and LABEL cycles ----
        let (fk, fo, fnf, fl) = (p[P_KEY0], p[P_OUT0], p[P_NF0], p[P_LAB0]);
        let any = fk + fo + fnf + fl;
        for k in 0..STATE {
            result[i] = match k {
                0 => {
                    fk * (c[0] - f(TAG_KEY))
                        + fo * (c[0] - f(TAG_NOTE))
                        + fnf * (c[0] - f(TAG_NF))
                        + fl * (c[0] - f(TAG_LABEL))
                }
                1..=3 => any * c[k],
                4 => fnf * (c[4] - c[COL_NK]) + fl * (c[4] - c[COL_L]),
                5..=7 => fnf * (c[k] - c[COL_NK + k - 4]) + fl * c[k],
                8 => fk * c[8] + fo * (c[8] - c[COL_VAL]) + fnf * (c[8] - c[COL_RHO]) + fl * c[8],
                9 => fk * c[9] + fo * (c[9] - c[COL_L]) + fnf * (c[9] - c[COL_RHO + 1]) + fl * c[9],
                10 => {
                    fk * c[10] + fo * (c[10] - c[COL_RHO]) + fnf * (c[10] - c[COL_IDX]) + fl * c[10]
                }
                _ => fk * c[11] + fo * (c[11] - c[COL_RHO + 1]) + fnf * c[11] + fl * c[11],
            };
            i += 1;
        }

        // ---- sibling and path bit constant in a cycle; bit binary ----
        let not_cend = one - p[P_CEND];
        for col in COL_SIB..=COL_B {
            result[i] = not_cend * (x[col] - c[col]);
            i += 1;
        }
        result[i] = c[COL_B] * (c[COL_B] - one);
        i += 1;

        // ---- position: path bits accumulated, reset at segment starts ----
        let seg = p[P_SEG];
        result[i] = x[COL_IDX] - (one - seg) * c[COL_IDX] - p[P_POW] * x[COL_B];
        i += 1;

        // ---- segment-constant columns ----
        for col in SEG_COLS {
            result[i] = (one - seg) * (x[col] - c[col]);
            i += 1;
        }

        // ---- label: constant everywhere; public in ragequit mode ----
        result[i] = x[COL_L] - c[COL_L];
        result[i + 1] = f(self.pi.mode) * (c[COL_L] - f(self.pi.label_pub));
        i += 2;

        // ---- real flag; a dummy input has value 0 ----
        let real = c[COL_REAL];
        result[i] = real * (real - one);
        result[i + 1] = (one - real) * c[COL_VAL];
        i += 2;

        // ---- running balance: + input values, - output values ----
        result[i] = x[COL_BAL] - c[COL_BAL] - p[P_DELTA] * x[COL_VAL];
        i += 1;

        // ---- nk = second half of the key hash (row 7 of KEY) ----
        for k in 0..4 {
            result[i] = p[P_KOUT] * (x[COL_NK + k] - x[8 + k]);
            i += 1;
        }

        // ---- digest checks: root (real inputs), nullifiers, output commitments, asp root ----
        for k in 0..4 {
            result[i] =
                p[P_CHK] * x[4 + k] - p[P_EXP + k] + real * (p[P_CHKR] * x[4 + k] - p[P_EXPR + k]);
            i += 1;
        }

        // ---- value range check on NOTE_IN and OUT cycles ----
        for j in 0..RC_BITS {
            let v = c[COL_RC + j];
            result[i] = v * (v - one + p[P_Z0]);
            i += 1;
        }
        let acc = COL_RC + RC_BITS;
        result[i] = p[P_RC0] * (c[acc] - byte(c));
        result[i + 1] = p[P_RCRUN] * (x[acc] - f(1 << RC_BITS) * c[acc] - byte(x));
        result[i + 2] = p[P_RCCMP] * (x[acc] - x[COL_VAL]);
        i += 3;
        debug_assert_eq!(i, NUM_CONSTRAINTS);
    }

    fn get_assertions(&self) -> Vec<Assertion<Felt>> {
        let n = self.trace_length();
        vec![
            Assertion::single(COL_IDX, 0, Felt::ZERO),
            Assertion::single(COL_BAL, 0, Felt::ZERO),
            Assertion::single(COL_BAL, n - 1, Felt::new(self.pi.pub_out)),
        ]
    }

    fn get_periodic_column_values(&self) -> Vec<Vec<Felt>> {
        periodic_columns(&self.pi)
    }
}

pub fn byte<E: FieldElement>(r: &[E]) -> E {
    let mut acc = E::ZERO;
    for j in 0..RC_BITS {
        acc = acc.double() + r[COL_RC + j];
    }
    acc
}

pub fn periodic_columns(pi: &TransactInputs) -> Vec<Vec<Felt>> {
    let z = Felt::ZERO;
    let o = Felt::ONE;
    let sch = schedule(pi.depth, pi.asp_depth);
    let n = sch.len() * CYCLE;
    let mut cols = Vec::with_capacity(NUM_PERIODIC);
    for k in 0..STATE {
        cols.push(
            (0..CYCLE)
                .map(|r| if r < ROUNDS { Rp64_256::ARK1[r][k] } else { z })
                .collect(),
        );
    }
    for k in 0..STATE {
        cols.push(
            (0..CYCLE)
                .map(|r| if r < ROUNDS { Rp64_256::ARK2[r][k] } else { z })
                .collect(),
        );
    }
    let kind = |row: usize| sch[row / CYCLE];
    let next_kind = |row: usize| sch.get(row / CYCLE + 1).copied().unwrap_or(Kind::Pad);
    let on = |g: &dyn Fn(usize, usize) -> bool| -> Vec<Felt> {
        (0..n)
            .map(|row| if g(row, row % CYCLE) { o } else { z })
            .collect()
    };
    let last_in = |k: Kind| matches!(k, Kind::NodeIn(_, l) if l + 1 == pi.depth);
    let last_asp = |k: Kind| matches!(k, Kind::NodeAsp(l) if l + 1 == pi.asp_depth);
    cols.push(on(&|row, r| r < ROUNDS && kind(row) != Kind::Pad));
    cols.push(on(&|row, r| {
        r == 7 && matches!(next_kind(row), Kind::NodeIn(..) | Kind::NodeAsp(_))
    }));
    cols.push(on(&|row, r| r == 7 && matches!(kind(row), Kind::Key(_))));
    cols.push(on(&|row, r| r == 0 && matches!(kind(row), Kind::Key(_))));
    cols.push(on(&|row, r| r == 0 && matches!(kind(row), Kind::Out(_))));
    cols.push(on(&|row, r| r == 0 && matches!(kind(row), Kind::Nf(_))));
    cols.push(on(&|row, r| r == 0 && kind(row) == Kind::Label));
    cols.push(on(&|row, r| r == 7 && starts_segment(next_kind(row))));
    cols.push(
        (0..n)
            .map(|row| match (row % CYCLE, next_kind(row)) {
                (7, Kind::NodeIn(_, l)) => Felt::new(1u64 << l),
                _ => z,
            })
            .collect(),
    );
    cols.push((0..CYCLE).map(|r| if r == 7 { o } else { z }).collect());
    cols.push(on(&|row, r| r == 6 && matches!(kind(row), Kind::Key(_))));
    // checks
    let expected = |row: usize| -> Option<(Digest, bool)> {
        if row % CYCLE != 6 {
            return None;
        }
        match kind(row) {
            k if last_in(k) => Some((pi.root, true)),
            Kind::Nf(i) => Some((pi.nullifiers[i], false)),
            Kind::Out(j) => Some((pi.commitments[j], false)),
            k if last_asp(k) && pi.mode == 0 => Some((pi.asp_root, false)),
            _ => None,
        }
    };
    let exp: Vec<Option<(Digest, bool)>> = (0..n).map(expected).collect();
    cols.push(
        exp.iter()
            .map(|e| if matches!(e, Some((_, false))) { o } else { z })
            .collect(),
    );
    cols.push(
        exp.iter()
            .map(|e| if matches!(e, Some((_, true))) { o } else { z })
            .collect(),
    );
    for k in 0..4 {
        cols.push(
            exp.iter()
                .map(|e| match e {
                    Some((d, false)) => d[k],
                    _ => z,
                })
                .collect(),
        );
    }
    for k in 0..4 {
        cols.push(
            exp.iter()
                .map(|e| match e {
                    Some((d, true)) => d[k],
                    _ => z,
                })
                .collect(),
        );
    }
    let rc_cycle = |row: usize| matches!(kind(row), Kind::NoteIn(_) | Kind::Out(_));
    cols.push(on(&|row, r| r == 0 && rc_cycle(row)));
    cols.push(on(&|row, r| r < 7 && rc_cycle(row)));
    cols.push(on(&|row, r| r == 6 && rc_cycle(row)));
    cols.push(
        (0..n)
            .map(|row| match (row % CYCLE, kind(row), next_kind(row)) {
                (7, Kind::Key(_), _) => o,
                (7, _, Kind::Out(_)) => -o,
                _ => z,
            })
            .collect(),
    );
    cols.push((0..CYCLE).map(|r| if r == 0 { o } else { z }).collect());
    debug_assert_eq!(cols.len(), NUM_PERIODIC);
    cols
}
