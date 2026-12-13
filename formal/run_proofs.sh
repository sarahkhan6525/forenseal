#!/usr/bin/env bash
# Prove every lemma of the Forenseal model and re-find the attacks on the weakened variants.
#   bash formal/run_proofs.sh          (about 1-3 minutes)
# Needs tamarin-prover 1.8 or newer and a Maude version it supports, on the PATH:
#   macOS:  brew install tamarin-prover/tap/tamarin-prover
#   other:  https://tamarin-prover.com/manual/master/book/002_installation.html
set -uo pipefail
cd "$(dirname "$0")"
command -v tamarin-prover >/dev/null || { echo "tamarin-prover is not installed (see the comment at the top of this script)"; exit 1; }
mkdir -p results
echo "== Forenseal model: every lemma must say 'verified'"
tamarin-prover --prove forenseal.spthy --output=results/forenseal-proved.spthy 2>&1 \
  | sed -n '/summary of summaries/,$p' | tee results/forenseal-summary.txt
python3 make_variants.py >/dev/null
for v in variants/*.spthy; do
  n=$(basename "$v" .spthy)
  echo "== $n: each attack_* lemma must say 'verified' (= the attack was found)"
  tamarin-prover --prove "$v" --output="results/$n-proved.spthy" 2>&1 \
    | sed -n '/summary of summaries/,$p' | tee "results/$n-summary.txt"
done
