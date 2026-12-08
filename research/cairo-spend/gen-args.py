#!/usr/bin/env python3
"""Writes args.json for the `spend` executable: runs the `fixture` executable (a consistent sample spend built
from SEED, two real notes in a depth-20 tree), reads its program output and turns it into an argument list.
Usage: python3 gen-args.py [SEED] > args.json"""
import json, subprocess, sys

P = 2**251 + 17 * 2**192 + 1  # the Stark field
seed = sys.argv[1] if len(sys.argv) > 1 else "7"
out = subprocess.run(
    ["scarb", "--quiet", "execute", "--executable-name", "fixture", "--arguments", seed, "--print-program-output"],
    check=True, capture_output=True, text=True,
).stdout
values = [int(x) % P for x in out.split("Program output:")[1].split()]
n, felts = values[0], values[1:]
assert n == len(felts), "unexpected fixture output"
print(json.dumps(["0x%x" % v for v in felts]))
