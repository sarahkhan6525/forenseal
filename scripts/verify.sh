#!/usr/bin/env bash
# Offline court verifier.  ./scripts/verify.sh bundle.json [evidence-file]
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUNDLE="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
ARGS=(--bundle "$BUNDLE")
if [ $# -ge 2 ]; then ARGS+=(--file "$(cd "$(dirname "$2")" && pwd)/$(basename "$2")"); fi
cd "$ROOT/backend" && ../.venv/bin/python -m pqcoc.verify_cli "${ARGS[@]}"
