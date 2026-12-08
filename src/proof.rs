//! Transactions: the public part, its binding to the proof, proving and verifying.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::{Deserialize, Serialize};
use winter_air::{proof::Proof, BatchingMethod, FieldExtension, ProofOptions};
use winter_crypto::{DefaultRandomCoin, MerkleTree};
use winter_verifier::AcceptableOptions;

use crate::air::{trace_len, TransactAir, TransactInputs, WIDTH};
use crate::hash::{hex_of, parse_hex};
use crate::prover::{build_trace, Hasher, TransactProver, Witness};

/// The verifier refuses proofs below this many bits of *proven* security (Winterfell's
/// list-decoding or unique-decoding bound, whichever is higher). The conjectured figure is not
/// used: the proximity-gap conjectures it rests on were disproved in 2025 (ePrint 2025/2046,
/// 2025/2010).
pub const MIN_SECURITY_BITS: u32 = 100;

/// Number of FRI queries. 64 queries with blowup 8, 16 grinding bits and the cubic extension
/// give 111 proven bits for the trace lengths used here (32 queries gave 63).
pub const NUM_QUERIES: usize = 64;

pub fn proof_options() -> ProofOptions {
    ProofOptions::new(
        NUM_QUERIES,
        8,
        16,
        FieldExtension::Cubic,
        8,
        31,
        BatchingMethod::Linear,
        BatchingMethod::Linear,
    )
}

/// Proven and conjectured security of a proof, in bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecurityBits {
    /// max(list-decoding bound, unique-decoding bound): the number the verifier gates on.
    pub proven: u32,
    /// Information only.
    pub conjectured: u32,
}

/// The public part of a transaction. Its BLAKE3 hash (canonical JSON, keys sorted) is a public
/// input of the proof, so a relayer or anyone watching the mempool cannot change the recipient,
/// the fee or anything else without invalidating the proof.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TxPublic {
    /// Which pool this is for (chain + contract, or "reference" for the Rust pool).
    pub pool: String,
    pub depth: usize,
    pub asp_depth: usize,
    /// 0 = normal, 1 = ragequit.
    pub mode: u64,
    /// Ragequit: the deposit label being exited; 0 in normal mode.
    pub label: u64,
    pub root: String,
    pub asp_root: String,
    pub nullifiers: [String; 2],
    pub commitments: [String; 2],
    /// Units leaving the pool (withdrawal + fee).
    pub pub_out: u64,
    pub recipient: String,
    pub relayer: Option<String>,
    pub fee: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Transaction {
    pub public: TxPublic,
    /// Winterfell proof bytes, base64.
    pub proof: String,
    pub proof_bytes: usize,
}

impl TxPublic {
    pub fn statement_hash(&self) -> [u8; 32] {
        let v = serde_json::to_value(self).expect("serialisable");
        let s = serde_json::to_string(&v).expect("serialisable"); // serde_json maps are sorted
        *blake3::hash(s.as_bytes()).as_bytes()
    }

    pub fn inputs(&self) -> Result<TransactInputs, String> {
        Ok(TransactInputs {
            statement_hash: self.statement_hash(),
            depth: self.depth,
            asp_depth: self.asp_depth,
            mode: self.mode,
            label_pub: self.label,
            root: parse_hex(&self.root)?,
            asp_root: parse_hex(&self.asp_root)?,
            nullifiers: [
                parse_hex(&self.nullifiers[0])?,
                parse_hex(&self.nullifiers[1])?,
            ],
            commitments: [
                parse_hex(&self.commitments[0])?,
                parse_hex(&self.commitments[1])?,
            ],
            pub_out: self.pub_out,
        })
    }
}

/// Fills the nullifiers and commitments of `public` from the witness and proves.
/// Checks the witness first; use `prove_unchecked` only in tests.
pub fn prove(w: &Witness, mut public: TxPublic) -> Result<Transaction, String> {
    let ins = &w.inputs;
    for (i, inp) in ins.iter().enumerate() {
        let parts = inp.sk.parts();
        if inp.real {
            if inp.note.owner != parts.owner {
                return Err(format!(
                    "input {i}: the spending key does not own this note"
                ));
            }
            if inp.note.label != w.label {
                return Err(format!(
                    "input {i}: label differs from the transaction's label"
                ));
            }
            let root = crate::tree::root_from_path(inp.note.commitment(), inp.position, &inp.path);
            if hex_of(&root) != public.root {
                return Err(format!(
                    "input {i}: note is not in the tree with the stated root"
                ));
            }
        } else if inp.note.value != 0 {
            return Err(format!("input {i}: a dummy input must have value 0"));
        }
    }
    for (j, o) in w.outputs.iter().enumerate() {
        if o.label != w.label {
            return Err(format!(
                "output {j}: label differs from the transaction's label"
            ));
        }
    }
    let max = 1u64 << crate::air::VALUE_BITS;
    let vals = [
        ins[0].note.value,
        ins[1].note.value,
        w.outputs[0].value,
        w.outputs[1].value,
    ];
    if vals.iter().any(|v| *v >= max) {
        return Err("a note value is not below 2^49".into());
    }
    let sum_in = vals[0] as u128 + vals[1] as u128;
    let sum_out = vals[2] as u128 + vals[3] as u128 + public.pub_out as u128;
    if sum_in != sum_out {
        return Err(format!("values do not balance: in {sum_in}, out {sum_out}"));
    }
    if public.mode == 0 {
        let leaf = crate::hash::label_leaf(w.label);
        let r = crate::tree::root_from_path(leaf, w.asp_position, &w.asp_path);
        if hex_of(&r) != public.asp_root {
            return Err("the label is not in the association set".into());
        }
    } else if public.label != w.label {
        return Err("ragequit label differs".into());
    }
    prove_unchecked(w, &mut public)
}

#[doc(hidden)]
pub fn prove_unchecked(w: &Witness, public: &mut TxPublic) -> Result<Transaction, String> {
    use winter_prover::Prover;
    for i in 0..2 {
        let inp = &w.inputs[i];
        public.nullifiers[i] = hex_of(&inp.note.nullifier(&inp.sk.parts().nk, inp.position));
        public.commitments[i] = hex_of(&w.outputs[i].commitment());
    }
    let pi = public.inputs()?;
    let trace = build_trace(w, &pi);
    let proof = TransactProver::new(proof_options(), pi)
        .prove(trace)
        .map_err(|e| format!("prover error: {e}"))?;
    let bytes = proof.to_bytes();
    Ok(Transaction {
        public: public.clone(),
        proof_bytes: bytes.len(),
        proof: B64.encode(&bytes),
    })
}

/// Verifies the STARK of a transaction against its public part. Returns the proven security in
/// bits (at least MIN_SECURITY_BITS). Pool rules (known root, unspent nullifiers, caps) are
/// checked by the pool.
pub fn verify(tx: &Transaction) -> Result<u32, String> {
    verify_bits(tx).map(|b| b.proven)
}

/// Like `verify`, returning both the proven and the conjectured figure.
pub fn verify_bits(tx: &Transaction) -> Result<SecurityBits, String> {
    let bytes = B64
        .decode(tx.proof.trim())
        .map_err(|_| "proof is not base64")?;
    let proof = Proof::from_bytes(&bytes).map_err(|e| format!("malformed proof: {e}"))?;
    let p = &tx.public;
    if p.depth == 0 || p.depth > 32 || p.asp_depth == 0 || p.asp_depth > 32 || p.mode > 1 {
        return Err("bad parameters".into());
    }
    if proof.trace_info().length() != trace_len(p.depth, p.asp_depth)
        || proof.trace_info().main_trace_width() != WIDTH
        || proof.options().field_extension() != FieldExtension::Cubic
    {
        return Err("proof shape does not match".into());
    }
    let ps = proof.proven_security::<Hasher>();
    let bits = SecurityBits {
        proven: ps.ldr_bits().max(ps.udr_bits()),
        conjectured: proof.conjectured_security::<Hasher>().bits(),
    };
    if bits.proven < MIN_SECURITY_BITS {
        return Err(format!(
            "proof has {} bits of proven security, below {MIN_SECURITY_BITS}",
            bits.proven
        ));
    }
    let pi = p.inputs()?;
    let min = AcceptableOptions::MinProvenSecurity(MIN_SECURITY_BITS);
    winter_verifier::verify::<TransactAir, Hasher, DefaultRandomCoin<Hasher>, MerkleTree<Hasher>>(
        proof, pi, &min,
    )
    .map_err(|e| format!("STARK verification failed: {e}"))?;
    Ok(bits)
}
