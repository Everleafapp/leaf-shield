# Cairo spend program, S-two proving run (2026-12-08)

Program: `research/cairo-spend` (the spend statement in Cairo, depth-20 note tree, depth-20 association set, two
real inputs, two outputs, sample witness from `gen-args.py 7`).

Machine: Intel Core i9-9980HK (8 cores, 16 threads), 64 GB RAM, macOS (Darwin 25.5). The machine was running other
builds at the same time (load averages below), so times are upper bounds.

Tools: Scarb 2.22.0 (`scarb prove` bundles stwo `aeceb74` and stwo-cairo `467d5c6`), default prover settings,
`/usr/bin/time -l` for wall time and peak memory.

Command: `RUNS=3 ./measure.sh` in `research/cairo-spend`.

## Summary

| | |
|---|---|
| tests | 18 passed (honest spend, cheat cases) |
| execution | 7,953 steps; builtins: poseidon 148, range_check 503, output 11; 0.22 s for `scarb execute` |
| prove, run 1 / 2 / 3 | 22.29 s / 23.19 s / 26.69 s wall; peak RSS 16.16 / 16.25 / 16.29 GB |
| proof | 13,508,378 bytes JSON, 1,962,679 bytes with gzip -9; identical SHA-256 prefix `8e301a94d4cc5746` in all 3 runs |
| verify | 0.11 s, 0.11 s, 0.11 s (`scarb verify`, process start included); "Verified proof successfully" |
| prover config (from the proof) | n_queries 70, log_blowup_factor 1, pow_bits 26, channel_salt 0 |
| public memory | 3,169 program cells, 14 output cells; 0 of 15 private inputs and 0 of 60 Merkle siblings found there |

Not measured: on-chain verification cost, a recursive or bootloader proof, proving on a phone, the proven (not
conjectured) security bound of these settings.

## Log

```
== versions
scarb 2.22.0 (5452a2aff 2026-11-25)
cairo: 2.22.0 (https://crates.io/crates/cairo-lang-compiler/2.22.0)
== tests
running 18 tests
test result: ok. 18 passed; 0 failed; 0 ignored; 0 filtered out;
== arguments
args.json: 86 felts
== execute
Program output:
10
1788461623476714385663049142309128412553145842028926637768672993185251364419
-582202353011148713520708706343319600978622101456612474537079114191897574955
1166838524346327738426413074359484131245231768689761649000649463793051994402
-1674069376799096556745420911276401035372510178616428775776419221672550743123
1774023307984540558902810746799091772135128959352217689128680105372243836497
-1345108300761888494557229638865266570735692793954975303449225855642559454841
100000000
0
0
743372922922347874319785182522613262313196850941537882432234673154513802251
Resources:
	steps: 7,953
	max memory address: 10,345
	memory holes: 202
	builtins:
		range_check_builtin: 503
		poseidon_builtin: 148
		output_builtin: 11
	memory segments:
		execution: 6,332
		poseidon: 888
		range_check: 503
		output: 11
== prove run 1 (load: 9.23 8.34 6.55)
       22.29 real       182.57 user        18.73 sys
         16157589504  maximum resident set size
proof.json bytes: 13508378, gzip -9 bytes: 1962679, sha256: 8e301a94d4cc5746
== prove run 2 (load: 12.05 9.05 6.85)
       23.19 real       189.69 user        20.24 sys
         16245751808  maximum resident set size
proof.json bytes: 13508378, gzip -9 bytes: 1962679, sha256: 8e301a94d4cc5746
== prove run 3 (load: 13.71 9.69 7.16)
       26.69 real       231.45 user        22.73 sys
         16285765632  maximum resident set size
proof.json bytes: 13508378, gzip -9 bytes: 1962679, sha256: 8e301a94d4cc5746
== verify (3 runs, process start included)
        0.11 real         0.07 user         0.03 sys
        0.11 real         0.07 user         0.02 sys
        0.11 real         0.07 user         0.02 sys
== public memory
public memory: 3169 program cells, 14 output cells
private inputs found in public memory: 0 of 15 
Merkle siblings found in public memory: 0 of 60
public outputs present (root, asp_root, pub_out, statement_hash): True
prover config: n_queries 70, log_blowup_factor 1, pow_bits 26, channel_salt 0
```
