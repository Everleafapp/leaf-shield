# Cairo spend program, proven with S-two

**Research, not for use.** Not deployed, not audited, and **not zero-knowledge** (see below).

The leaf-shield spend statement written as a Cairo executable, so it can be proven with S-two (`scarb prove`) and,
later, checked by Starknet's verifier stack instead of a custom Winterfell verifier. It is the route
[ONCHAIN.md](../../ONCHAIN.md) describes; this folder is the first measured step.

## The statement

`src/spend.cairo`. Poseidon over the Stark field, a domain tag in the first position:

```
owner = H(11, sk)              nk = H(16, sk)
cm    = H(12, owner, value, label, rho)
node  = H(13, left, right)     nf = H(14, nk, rho, position)
asp leaf = H(15, label)
```

Two input notes, two output notes, one public amount leaving the pool. A valid run shows that each real input is a
note owned by its key and sits at its position in the depth-20 note tree with root `root`; a dummy input has value 0;
the two nullifiers are computed from the notes and differ; the outputs commit to the same label; every value and
`pub_out` is below 2^49; inputs equal outputs plus `pub_out`; and the label is in the depth-20 association set
(mode 0) or is made public (mode 1, ragequit). The program output is

```
[root, asp_root, nf_0, nf_1, cm_0, cm_1, pub_out, mode, label_pub, statement_hash]
```

`statement_hash` (recipient, fee, relayer, pool, chain) is passed through so a proof is bound to one transaction.
These are the same checks as the Winterfell AIR in `src/air.rs`, with Poseidon in place of Rescue-Prime and one field
element per value.

## Run it

Scarb 2.22.0 and python3.

```sh
scarb test                       # 18 tests: an honest spend and the cheat cases
python3 gen-args.py 7 > args.json
scarb prove --execute --executable-name spend --arguments-file args.json
scarb verify --proof-file target/execute/cairo_spend/execution1/proof/proof.json
scarb execute --executable-name spend --arguments-file args.json --print-program-output --print-resource-usage
./measure.sh                     # all of the above, timed, as recorded in ../../runs/
```

Each `scarb execute` or `scarb prove --execute` writes to the next free `target/execute/cairo_spend/executionN`
folder, so the proof path above holds for a clean `target/` (`measure.sh` clears it before every run).

`gen-args.py` runs the `fixture` executable (`src/fixture.cairo`), which builds a consistent sample spend from a
seed (two real notes that are siblings in the tree, a label in the association set) and serialises it. The values
are sample data, not keys.

The tests (`src/tests.cairo`) re-run the cheat cases of `tests/pool.rs` against the Cairo statement: inflation by
one unit, withdrawing more than the inputs, a "negative" value (it can't even be encoded as a u64), values at 2^49,
a wrong root, someone else's note, another position, a position outside the tree, a dummy input with value, the same
note twice, a changed label, a label outside the association set, an unknown mode and a short path; plus a dummy
input with zero value and a ragequit, which must pass. They use Scarb's `cairo-test` runner (`snforge` refuses
packages with gas accounting off, which Cairo executables need); Scarb prints a deprecation warning for it.

## Measured (2026-12-08)

Intel Core i9-9980HK (8 cores, 16 threads), 64 GB RAM, macOS. Scarb 2.22.0, whose `scarb prove` bundles stwo
`aeceb74` and stwo-cairo `467d5c6`, with default prover settings. The machine was also running other builds
(load average 9 to 14), so the times are upper bounds. Full log: [runs/2026-12-08-cairo-spend-s-two.md](../../runs/2026-12-08-cairo-spend-s-two.md).

| | Cairo + S-two, one spend (depth 20 + 20) |
|---|---|
| execution | 7,953 Cairo steps; 148 Poseidon, 503 range-check and 11 output builtin calls; 0.22 s |
| prove (`scarb prove --execute`, 3 runs) | 22.3 s, 23.2 s, 26.7 s wall; 16.2 to 16.3 GB peak memory |
| proof | 13,508,378 bytes of JSON (1,962,679 bytes gzipped) |
| verify (`scarb verify`, 3 runs, process start included) | 0.11 s each |
| prover settings | 70 FRI queries, blowup 2, 26 proof-of-work bits |

For comparison, the Winterfell proof of the same statement in this repository is 76 to 88 KB and takes well under a
second to prove (README table). The card-float prototype in Everleafapp/stark-reserves (71,125 Cairo steps) took
18.3 s and 16 GB on the same machine (its RESEARCH.md, one run); this spend has about 9 times fewer steps and costs
about the same, so the cost here is mostly the fixed overhead of proving the Cairo VM, not the statement. A proof
for on-chain verification would go through a recursive or bootloader step; that was not measured.

**Security level.** stwo-cairo's README (rewritten 2026-05-13, read 2026-12-08) says its default parameters "target
96 bits of conjectured soundness". That is a conjectured figure, below the 100 *proven* bits the Winterfell verifier
in this repository requires (see DESIGN.md for why conjectured figures are not used). The proven bound for these
settings was not computed.

## Is it zero-knowledge? No.

What we checked, on 2026-12-08:

1. **The project says so.** stwo-cairo's README: "Stwo Cairo is a transparent STARK; the protocol is not
   zero-knowledge by default." (Same README, commit `2b1fb4d`.) It adds that the proof reveals no execution data
   beyond the declared public input; we did not find or run an analysis that shows this.
2. **No hiding code.** We searched stwo at the bundled commit `aeceb74` and on its `dev` branch (2026-11-30), and
   stwo-cairo at `467d5c6` and on `main` (2026-08-13), for zero-knowledge, blinding, masking or hiding code, and
   found none (the only hit was a copied paper summary that mentions a non-zero-knowledge variant).
3. **No prover randomness.** Three proofs of the same spend were byte-identical (same SHA-256). Zero-knowledge
   STARKs mask the trace with fresh randomness; a deterministic prover does not.
4. **The witness is not published in the clear.** `check-public-memory.py` decodes the proof's public memory (the
   program bytecode and the output cells): none of the 15 private inputs (keys, note randomness, values, positions,
   owners, the label in mode 0) and none of the 60 Merkle siblings appear there; the public outputs do.

So the proof does not hand out the witness directly, but its openings are evaluations of unmasked trace
polynomials built from it, as with the Winterfell proof ([docs/LEAKAGE.md](../../docs/LEAKAGE.md)). We did not try to
recover witness values from an S-two proof. Until a prover with a zero-knowledge mode is used, **treat every private
value of a spend as visible to anyone who holds the proof**. Moving to Cairo does not fix the privacy gap; it only
changes which verifier could check the statement.
