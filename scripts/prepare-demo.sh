#!/usr/bin/env bash
# Everything before the viva demo, in one go:
#   1. install the libraries        2. run the 43 tests
#   3. download the 31 NIST files   4. make the two suspect pictures from NIST files
#   5. check every file at once     6. (optional) run the benchmarks
#
#   bash scripts/prepare-demo.sh            steps 1-5 (a few minutes)
#   bash scripts/prepare-demo.sh --bench    steps 1-6 (adds 20-40 minutes)
#
# Your own secret note: save it as ~/Desktop/note.txt first and it is used;
# otherwise a sample note is written to test-images/suspect/note.txt.
set -euo pipefail
cd "$(dirname "$0")/.."
[ -d .venv ] || { echo "Run bash scripts/setup.sh first."; exit 1; }
PY=../.venv/bin/python

echo "== 1. Installing libraries"
.venv/bin/pip install --quiet -r backend/requirements.txt

echo "== 2. Running the tests"
bash scripts/test.sh -q | tail -1

echo "== 3. Downloading the NIST test files"
bash scripts/get-nist-images.sh | tail -3

echo "== 4. Making the suspect pictures"
mkdir -p test-images/suspect
NOTE="$HOME/Desktop/note.txt"
if [ ! -s "$NOTE" ]; then
  NOTE=test-images/suspect/note.txt
  for i in $(seq 1 300); do echo "Meet at the ATM vestibule at 21:40 on Saturday. Card pins 4417 and 9902. Delete this message."; done > "$NOTE"
  echo "   (no ~/Desktop/note.txt found, using a sample note)"
fi
(cd backend && $PY -m pqcoc.stegotool hide   ../test-images/nist/images/000_0021.png "$( [[ $NOTE = /* ]] && echo "$NOTE" || echo "../$NOTE")" ../test-images/suspect/suspect-wallpaper.png)
(cd backend && $PY -m pqcoc.stegotool append ../test-images/nist/images/02010026.jpg ../test-images/nist/archives/arc7.zip ../test-images/suspect/holiday-photo.jpg)

echo "== 5. Checking every file for hidden data"
(cd backend && $PY -m pqcoc.stegotool scan ../test-images)

if [ "${1:-}" = "--bench" ]; then
  echo "== 6. Benchmarks"
  bash scripts/bench-stego.sh
  bash scripts/bench.sh
fi
echo
echo "Ready. Suspect pictures: test-images/suspect/   NIST files: test-images/nist/"
echo "Start the demo lab with:  bash scripts/demo.sh"
