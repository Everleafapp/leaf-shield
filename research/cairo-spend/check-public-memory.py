#!/usr/bin/env python3
"""Checks which spend inputs appear in a proof's public memory (the program bytecode and the output segment).
Usage: python3 check-public-memory.py args.json target/execute/cairo_spend/execution1/proof/proof.json

This answers one narrow question: does the proof publish the witness in the clear? It does not show that the
proof hides the witness (zero-knowledge); see the README for that."""
import json, sys

args = [int(x, 16) for x in json.load(open(sys.argv[1]))]
proof = json.load(open(sys.argv[2]))
pm = proof["claim"]["public_data"]["public_memory"]


def value(limbs):  # a memory value is 8 little-endian u32 limbs
    v = 0
    for i, limb in enumerate(limbs):
        v |= limb << (32 * i)
    return v


public = {value(e[1]) for e in pm["program"] + pm["output"]}

# Argument layout (Serde of `Spend`): root, asp_root, label, mode, asp_position, asp_path (len + 20),
# in_0 {sk, value, rho, position, real, path (len + 20)}, in_1 {...}, out_0 {owner, value, rho}, out_1 {...},
# pub_out, statement_hash.
root, asp_root, label = args[0], args[1], args[2]
i = 5
asp_path = args[i + 1 : i + 21]
i += 21
inputs = []
for _ in range(2):
    sk, val, rho, pos, _real = args[i : i + 5]
    inputs.append({"sk": sk, "value": val, "rho": rho, "position": pos, "path": args[i + 6 : i + 26]})
    i += 26
outs = [args[i : i + 3], args[i + 3 : i + 6]]
pub_out, statement_hash = args[i + 6], args[i + 7]
assert i + 8 == len(args), "unexpected argument layout"

private = {"label (mode 0)": label}
for n, x in enumerate(inputs):
    for k in ("sk", "value", "rho", "position"):
        private[f"input {n} {k}"] = x[k]
for n, o in enumerate(outs):
    for k, v in zip(("owner", "value", "rho"), o):
        private[f"output {n} {k}"] = v

found = [k for k, v in private.items() if v in public]
siblings = sum(1 for s in inputs[0]["path"] + inputs[1]["path"] + asp_path if s in public)
print(f"public memory: {len(pm['program'])} program cells, {len(pm['output'])} output cells")
print(f"private inputs found in public memory: {len(found)} of {len(private)} {found if found else ''}")
print(f"Merkle siblings found in public memory: {siblings} of 60")
print(f"public outputs present (root, asp_root, pub_out, statement_hash): {all(x in public for x in (root, asp_root, pub_out, statement_hash))}")
cfg = proof["stark_proof"]["config"]
print(f"prover config: n_queries {cfg['fri_config']['n_queries']}, log_blowup_factor {cfg['fri_config']['log_blowup_factor']}, pow_bits {cfg['pow_bits']}, channel_salt {proof.get('channel_salt')}")
