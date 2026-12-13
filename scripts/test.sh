#!/usr/bin/env bash
# Runs the end-to-end tests (starts its own backend on ports 9500+).
set -euo pipefail
cd "$(dirname "$0")/../backend"
../.venv/bin/python -m pytest -v
