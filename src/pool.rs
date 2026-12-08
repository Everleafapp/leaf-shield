//! The reference pool: a plain Rust state machine with the rules an on-chain pool would
//! enforce. Research code; nothing here holds real funds.

use std::collections::{HashMap, HashSet, VecDeque};

use crate::hash::{hex_of, label_leaf, parse_hex, words, Digest, Note, NoteOpening, ViewKey};
use crate::proof::{verify, Transaction};
use crate::tree::MerkleTree;

pub const DAY: u64 = 86_400;
/// Withdrawals above this would not fit the field arithmetic margin.
pub const MAX_PUB_OUT: u64 = 1 << 62;

#[derive(Clone, Debug)]
pub struct PoolConfig {
    /// Must match `TxPublic::pool`.
    pub id: String,
    pub depth: usize,
    pub asp_depth: usize,
    /// Largest single deposit, in units.
    pub max_deposit: u64,
    /// Largest total one depositor may deposit per UTC day.
    pub max_deposit_per_day: u64,
    /// Largest total that may leave the pool per UTC day.
    pub max_withdraw_per_day: u64,
    /// false: no relayers; whoever withdraws sends the transaction (and pays its gas) from the
    /// recipient account, and the fee must be 0.
    pub allow_relayer: bool,
    /// How many recent roots a proof may use.
    pub root_history: usize,
    /// Account allowed to publish association-set roots.
    pub asp_operator: String,
}

impl PoolConfig {
    /// Defaults for tests and examples: 2^20 notes, 2^20 labels, 500-unit (x 10^6) deposits.
    pub fn research(id: &str) -> PoolConfig {
        PoolConfig {
            id: id.into(),
            depth: 20,
            asp_depth: 20,
            max_deposit: 500_000_000,
            max_deposit_per_day: 1_000_000_000,
            max_withdraw_per_day: 5_000_000_000,
            allow_relayer: false,
            root_history: 32,
            asp_operator: "asp-operator".into(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Deposit {
    pub label: u64,
    pub depositor: String,
    pub value: u64,
    pub commitment: Digest,
    pub position: u64,
    pub day: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    Deposit {
        label: u64,
        position: u64,
        commitment: String,
        value: u64,
        depositor: String,
    },
    AspRoot {
        root: String,
    },
    Transact {
        nullifiers: [String; 2],
        positions: [u64; 2],
        pub_out: u64,
        recipient: String,
        mode: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub positions: [u64; 2],
    /// (account, units) transfers out of the pool.
    pub paid: Vec<(String, u64)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditRow {
    pub position: u64,
    pub value: u64,
    pub label: u64,
    /// The opening matches the commitment at that position.
    pub in_pool: bool,
    /// The note's nullifier has been published.
    pub spent: bool,
}

pub struct Pool {
    pub cfg: PoolConfig,
    notes: MerkleTree,
    roots: VecDeque<Digest>,
    nullifiers: HashSet<[u64; 4]>,
    pub deposits: Vec<Deposit>,
    asp_roots: VecDeque<Digest>,
    deposited: HashMap<(String, u64), u64>,
    withdrawn: HashMap<u64, u64>,
    /// Units the pool holds.
    pub held: u64,
    pub events: Vec<Event>,
}

impl Pool {
    pub fn new(cfg: PoolConfig) -> Pool {
        let notes = MerkleTree::new(cfg.depth);
        let mut roots = VecDeque::new();
        roots.push_back(notes.root());
        Pool {
            cfg,
            notes,
            roots,
            nullifiers: HashSet::new(),
            deposits: Vec::new(),
            asp_roots: VecDeque::new(),
            deposited: HashMap::new(),
            withdrawn: HashMap::new(),
            held: 0,
            events: Vec::new(),
        }
    }

    pub fn root(&self) -> Digest {
        self.notes.root()
    }
    pub fn notes(&self) -> &MerkleTree {
        &self.notes
    }
    pub fn is_spent(&self, nf: &Digest) -> bool {
        self.nullifiers.contains(&words(nf))
    }

    fn push_root(&mut self) {
        self.roots.push_back(self.notes.root());
        while self.roots.len() > self.cfg.root_history {
            self.roots.pop_front();
        }
    }

    /// A public deposit. The depositor names the note's owner address and randomness; the pool
    /// assigns the label (the deposit's id) and computes the commitment itself, so the deposited
    /// value is exactly the value in the note.
    pub fn deposit(
        &mut self,
        depositor: &str,
        owner: Digest,
        rho: [u64; 2],
        value: u64,
        now: u64,
    ) -> Result<Deposit, String> {
        if value == 0 {
            return Err("deposit must be positive".into());
        }
        if value > self.cfg.max_deposit {
            return Err(format!(
                "deposit above the per-deposit cap of {}",
                self.cfg.max_deposit
            ));
        }
        if rho.iter().any(|r| *r >= crate::hash::P) {
            return Err("rho is not a field element".into());
        }
        let day = now / DAY;
        let key = (depositor.to_string(), day);
        let today = self.deposited.get(&key).copied().unwrap_or(0);
        if today + value > self.cfg.max_deposit_per_day {
            return Err("deposit above the per-day cap for this depositor".into());
        }
        let label = self.deposits.len() as u64 + 1;
        let cm = Note {
            owner,
            value,
            label,
            rho,
        }
        .commitment();
        let position = self.notes.append(cm)?;
        self.push_root();
        self.deposited.insert(key, today + value);
        self.held += value;
        let d = Deposit {
            label,
            depositor: depositor.into(),
            value,
            commitment: cm,
            position,
            day,
        };
        self.deposits.push(d.clone());
        self.events.push(Event::Deposit {
            label,
            position,
            commitment: hex_of(&cm),
            value,
            depositor: depositor.into(),
        });
        Ok(d)
    }

    /// The association-set provider publishes the root of the labels it approves.
    pub fn publish_asp_root(&mut self, caller: &str, root: Digest) -> Result<(), String> {
        if caller != self.cfg.asp_operator {
            return Err("only the association-set operator publishes roots".into());
        }
        self.asp_roots.push_back(root);
        while self.asp_roots.len() > self.cfg.root_history {
            self.asp_roots.pop_front();
        }
        self.events.push(Event::AspRoot {
            root: hex_of(&root),
        });
        Ok(())
    }

    /// Applies a transaction sent by `caller` at time `now`. Checks every pool rule, then the
    /// STARK, then updates the state. On any error nothing changes.
    pub fn transact(
        &mut self,
        tx: &Transaction,
        caller: &str,
        now: u64,
    ) -> Result<Receipt, String> {
        let p = &tx.public;
        if p.pool != self.cfg.id || p.depth != self.cfg.depth || p.asp_depth != self.cfg.asp_depth {
            return Err("transaction is for another pool".into());
        }
        let root = parse_hex(&p.root)?;
        if !self.roots.contains(&root) {
            return Err("unknown or expired root".into());
        }
        match p.mode {
            0 => {
                if !self.asp_roots.contains(&parse_hex(&p.asp_root)?) {
                    return Err("association-set root not published".into());
                }
                if p.label != 0 {
                    return Err("label must be 0 in normal mode".into());
                }
            }
            1 => {
                let d = self
                    .deposits
                    .get((p.label as usize).wrapping_sub(1))
                    .ok_or("ragequit: unknown deposit label")?;
                if p.recipient != d.depositor || p.fee != 0 || p.relayer.is_some() {
                    return Err(
                        "ragequit pays only the original depositor, without fee or relayer".into(),
                    );
                }
            }
            _ => return Err("unknown mode".into()),
        }
        if p.fee > p.pub_out {
            return Err("fee above the amount leaving the pool".into());
        }
        match (&p.relayer, self.cfg.allow_relayer) {
            (Some(_), false) => return Err("relayers are switched off in this pool".into()),
            (Some(r), true) if r != caller => return Err("only the named relayer may send".into()),
            (None, _) if p.fee != 0 => return Err("a fee needs a relayer".into()),
            (None, _) if p.pub_out > 0 && caller != p.recipient => {
                return Err("without a relayer, the recipient sends the withdrawal".into())
            }
            _ => {}
        }
        let nf0 = parse_hex(&p.nullifiers[0])?;
        let nf1 = parse_hex(&p.nullifiers[1])?;
        if nf0 == nf1 {
            return Err("the two nullifiers are equal".into());
        }
        if self.is_spent(&nf0) || self.is_spent(&nf1) {
            return Err("note already spent".into());
        }
        if p.pub_out > MAX_PUB_OUT || p.pub_out > self.held {
            return Err("withdrawal too large".into());
        }
        let day = now / DAY;
        let out_today = self.withdrawn.get(&day).copied().unwrap_or(0);
        if out_today + p.pub_out > self.cfg.max_withdraw_per_day {
            return Err("pool's daily withdrawal cap reached".into());
        }
        let cm0 = parse_hex(&p.commitments[0])?;
        let cm1 = parse_hex(&p.commitments[1])?;
        verify(tx)?;

        // effects
        self.nullifiers.insert(words(&nf0));
        self.nullifiers.insert(words(&nf1));
        let pos0 = self.notes.append(cm0)?;
        let pos1 = self.notes.append(cm1)?;
        self.push_root();
        self.withdrawn.insert(day, out_today + p.pub_out);
        self.held -= p.pub_out;
        let mut paid = Vec::new();
        if p.pub_out - p.fee > 0 {
            paid.push((p.recipient.clone(), p.pub_out - p.fee));
        }
        if p.fee > 0 {
            paid.push((p.relayer.clone().unwrap_or_default(), p.fee));
        }
        self.events.push(Event::Transact {
            nullifiers: p.nullifiers.clone(),
            positions: [pos0, pos1],
            pub_out: p.pub_out,
            recipient: p.recipient.clone(),
            mode: p.mode,
        });
        Ok(Receipt {
            positions: [pos0, pos1],
            paid,
        })
    }

    /// What an auditor holding a view key learns from note openings the owner handed over:
    /// whether each note really is in the pool, and whether it has been spent.
    pub fn audit(&self, vk: &ViewKey, openings: &[NoteOpening]) -> Result<Vec<AuditRow>, String> {
        let owner = parse_hex(&vk.owner)?;
        let nk = parse_hex(&vk.nk)?;
        Ok(openings
            .iter()
            .map(|o| {
                let note = Note {
                    owner,
                    value: o.value,
                    label: o.label,
                    rho: o.rho,
                };
                let in_pool = self.notes.leaf(o.position) == Some(note.commitment());
                let spent = self.is_spent(&note.nullifier(&nk, o.position));
                AuditRow {
                    position: o.position,
                    value: o.value,
                    label: o.label,
                    in_pool,
                    spent,
                }
            })
            .collect())
    }
}

/// An association-set provider's list of approved deposit labels, as a Merkle tree.
pub struct AssociationSet {
    tree: MerkleTree,
    labels: Vec<u64>,
}

impl AssociationSet {
    pub fn new(depth: usize) -> AssociationSet {
        AssociationSet {
            tree: MerkleTree::new(depth),
            labels: Vec::new(),
        }
    }
    pub fn approve(&mut self, label: u64) -> Result<(), String> {
        if self.labels.contains(&label) {
            return Ok(());
        }
        self.tree.append(label_leaf(label))?;
        self.labels.push(label);
        Ok(())
    }
    /// Removes a label: the provider rebuilds the tree without it and publishes the new root.
    /// Notes descending from that deposit can then only leave by ragequit, to the depositor.
    pub fn remove(&mut self, label: u64) -> Result<(), String> {
        let keep: Vec<u64> = self
            .labels
            .iter()
            .copied()
            .filter(|l| *l != label)
            .collect();
        let mut fresh = AssociationSet::new(self.tree.depth());
        for l in keep {
            fresh.approve(l)?;
        }
        *self = fresh;
        Ok(())
    }
    pub fn root(&self) -> Digest {
        self.tree.root()
    }
    /// (position, path) of an approved label.
    pub fn proof(&self, label: u64) -> Option<(u64, Vec<Digest>)> {
        let pos = self.labels.iter().position(|l| *l == label)? as u64;
        Some((pos, self.tree.path(pos)))
    }
}
