#!/usr/bin/env python3
"""Writes args.json for the `spend` executable: runs the `fixture` executable (a consistent sample spend built
from SEED, two real notes in a depth-20 tree), reads its program output and turns it into an argument list.
Usage: python3 gen-args.py [SEED] > args.json"""
import json, os, shutil, subprocess, sys

P = 2**251 + 17 * 2**192 + 1  # the Stark field
seed = sys.argv[1] if len(sys.argv) > 1 else "7"
runs = "target/execute/cairo_spend"
before = set(os.listdir(runs)) if os.path.isdir(runs) else set()
out = subprocess.run(
    ["scarb", "--quiet", "execute", "--executable-name", "fixture", "--arguments", seed, "--print-program-output"],
    check=True, capture_output=True, text=True,
).stdout
# remove the fixture's own execution folder, so the spend's next run is written where the README says
for d in (set(os.listdir(runs)) if os.path.isdir(runs) else set()) - before:
    if d.startswith("execution"):
        shutil.rmtree(os.path.join(runs, d))
values = [int(x) % P for x in out.split("Program output:")[1].split()]
n, felts = values[0], values[1:]
assert n == len(felts), "unexpected fixture output"
print(json.dumps(["0x%x" % v for v in felts]))
