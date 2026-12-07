# On-chain design (not built)

Research. No contract in this repository is deployed. We looked at shipping a Cairo pool on a Starknet devnet in
this first version and decided against it, for the reasons below; this page records the design instead.

## Why there is no Cairo contract yet

1. **Proof verification.** The pool must verify the transaction STARK on-chain. There is no Cairo verifier for
   Winterfell proofs (Goldilocks field, Rescue-Prime, BLAKE3 commitments); writing and auditing one is a large
   project. A contract that skipped verification would be misleading, so we did not write one.
2. **Hash.** The pool computes deposit commitments and keeps the note tree root on-chain. Rescue over Goldilocks is
   not native to Cairo; every tree insertion would cost 20 permutations of emulated 64-bit field arithmetic.
   Poseidon over the Stark field is a builtin.

## The route we would take on Starknet

Rewrite the statement in Cairo and prove it with S-two, so that Starknet's own verifier stack checks it:

* **Hash**: Poseidon (Stark field) everywhere: `cm = Poseidon(12, owner, value, label, rho)`,
  `nf = Poseidon(14, nk, rho, position)`, nodes `Poseidon(13, l, r)`, keys `Poseidon(11, sk)` (owner) and
  `Poseidon(16, sk)` (nk). One field element per value instead of four.
* **Spend program** (Cairo executable): the same checks as `src/air.rs` (two Merkle paths, two nullifiers, two
  output commitments, range checks, value balance, label in the association set or public in ragequit), with
  `[root, asp_root, nf_0, nf_1, cm_0, cm_1, pub_out, mode, label, statement_hash]` as the program output.
  Proven off-chain with S-two in the user's wallet.
* **Pool contract** (Cairo, Starknet): stores the note tree frontier (20 Poseidon hashes per insertion with the
  builtin), the last 32 roots, the nullifier set (`Map<felt252, bool>`), the deposit list (label → depositor,
  value), association-set roots from the operator, caps per deposit / per depositor-day / per pool-day, and the
  relayer switch. `deposit` pulls the token and computes the commitment; `transact` checks the pool rules, asks the
  verifier whether a valid proof exists for the program hash and the exact output, then writes the nullifiers,
  appends the commitments and pays out.
* **Verifier**: a fact-registry style verifier (the contract checks that a proof of "program P produced output O"
  was verified) or a direct S-two verifier contract. Which one is available on Starknet Sepolia for S-two proofs,
  and at what cost, is the first thing to measure.
* **Statement hash**: `Poseidon` of (pool address, chain id, recipient, relayer, fee, pub_out, roots), checked by
  the contract against the program output.

## Measured so far

The Everleafapp/stark-reserves RESEARCH.md prototype (a 256-leaf Poseidon Merkle tree with range checks and a sum,
in Cairo) runs in 71,125 Cairo steps and proves with `scarb prove` (S-two) in 18 s wall time and 16 GB of memory on
an 8-core 2019 laptop, with a 13 MB JSON proof. A spend is a few dozen Poseidon hashes and should be much smaller;
that has not been measured.

## Open questions

* On-chain verification cost of an S-two proof on Starknet, and whether a recursive wrapping step is needed.
* Whether the S-two prover as shipped hides the witness (zero-knowledge). Without it, the Cairo route has the same
  privacy gap as the Winterfell one.
* Proving time on a phone for the wallet.
* EVM: a pool on EVM chains would need a STARK verifier contract (hundreds of thousands to millions of gas for
  FRI-based proofs, to be measured) or a wrapped proof.
