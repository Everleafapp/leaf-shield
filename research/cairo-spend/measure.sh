#!/bin/sh
# Builds, tests, executes, proves (S-two via `scarb prove`) and verifies the spend program, and prints the
# numbers recorded in ../../runs/. Needs Scarb 2.22.0 and python3. RUNS sets the number of proving runs.
set -eu
RUNS="${RUNS:-3}"
timer() { if [ "$(uname)" = Darwin ]; then /usr/bin/time -l "$@"; else /usr/bin/time -v "$@"; fi; }

echo "== versions"; scarb --version | head -2
echo "== tests"; scarb --quiet test 2>&1 | grep -E "^test result|^running"
echo "== arguments"; python3 gen-args.py 7 > args.json; echo "args.json: $(python3 -c 'import json;print(len(json.load(open("args.json"))))') felts"
echo "== execute"; scarb --quiet execute --executable-name spend --arguments-file args.json --print-program-output --print-resource-usage
P=target/execute/cairo_spend/execution1/proof/proof.json
n=1
while [ "$n" -le "$RUNS" ]; do
  echo "== prove run $n (load: $(uptime | sed 's/.*load average[s]*: //'))"
  rm -rf target/execute
  timer scarb --quiet prove --execute --executable-name spend --arguments-file args.json 2>&1 | grep -E "real|maximum resident|Maximum resident|Elapsed" || true
  echo "proof.json bytes: $(wc -c < "$P" | tr -d ' '), gzip -9 bytes: $(gzip -9c "$P" | wc -c | tr -d ' '), sha256: $(shasum -a 256 "$P" | cut -c1-16)"
  n=$((n + 1))
done
echo "== verify (3 runs, process start included)"
for _ in 1 2 3; do timer scarb --quiet verify --proof-file "$P" 2>&1 | grep -E "real|Elapsed" || true; done
echo "== public memory"; python3 check-public-memory.py args.json "$P"
