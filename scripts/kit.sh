#!/usr/bin/env bash
# Move attestors to other laptops (stop the backend first):  bash scripts/kit.sh 2 3
# Writes kits/attestor-2.pqkit and kits/attestor-3.pqkit and deletes those attestors'
# key shares from this computer. See README "Running on several laptops".
set -euo pipefail
cd "$(dirname "$0")/.."
[ -f data/config.json ] || { echo "Run bash scripts/setup.sh (or demo.sh) first."; exit 1; }
cd backend && exec ../.venv/bin/python -m pqcoc.kit "$@"
