#!/usr/bin/env bash
# Download real NIST test files (images, videos, documents, audio, archives) for demos and benchmarks.
#
#   bash scripts/get-nist-images.sh            all NIST CFReDS File Carving test files (31 files)
#   bash scripts/get-nist-images.sh --rhino    also the DFRWS 2005 "Rhino Hunt" USB image (larger)
#
# Source: NIST Computer Forensic Reference Data Sets (CFReDS), File Carving test files
#   https://cfreds-archive.nist.gov/FileCarving/TestFiles/index.html
# and the Rhino Hunt case: https://cfreds-archive.nist.gov/dfrws/Rhino_Hunt.html
#
# Files go to test-images/nist/<kind>/ :
#   images/     PNG, TIFF, GIF, BMP, PCX, JPEG   (also used by bench-stego.sh)
#   videos/     MP4, AVI, MOV, FLV, MPG, WMV
#   documents/  PDF, XLSX, DOCX, PPTX
#   audio/      MP3, WAV, AU, WMA
#   archives/   7Z, BZ2, GZ, TAR, WIM, RAR, ZIP
set -euo pipefail
cd "$(dirname "$0")/.."
BASE="https://cfreds-archive.nist.gov/FileCarving/TestFiles"

fetch() {   # fetch <folder on NIST> <local folder> <file>...
  local remote="$1" local_dir="test-images/nist/$2"
  shift 2
  mkdir -p "$local_dir"
  for f in "$@"; do
    if [ -s "$local_dir/$f" ]; then
      echo "  have        $2/$f"
    else
      echo "  downloading $2/$f"
      curl -fsSL --retry 2 -o "$local_dir/$f" "$BASE/$remote/$f" || { echo "    could not download $f"; rm -f "$local_dir/$f"; }
    fi
  done
}

fetch Graphic  images    000_0021.png 100_0018.tif 100_0183.gif 100_0304crop.bmp 02010025.pcx 02010026.jpg 09260002.jpg
fetch Video    videos    vid1.mp4 vid2.avi vid3.mov vid4.flv vid5.mpg vid6.wmv
fetch Document documents D1.pdf D2.pdf D3.xlsx D4.xlsx D5.docx D6.docx D7.pptx
fetch Audio    audio     audio1.mp3 audio2.wav audio3.au audio4.wma
fetch Archive  archives  arc1.7z arc2.bz2 arc3.gz arc4.tar arc5.wim arc6.rar arc7.zip

echo
echo "NIST CFReDS test files (SHA-256, to compare with what Forenseal shows):"
for d in images videos documents audio archives; do
  echo " $d/"
  for f in test-images/nist/$d/*; do
    [ -f "$f" ] || continue
    printf "   %-20s %12s bytes  %s\n" "$(basename "$f")" "$(wc -c < "$f" | tr -d ' ')" "$(shasum -a 256 "$f" | cut -c1-64)"
  done
done

if [ "${1:-}" = "--rhino" ]; then
  mkdir -p test-images/rhino
  if [ ! -s test-images/rhino/DFRWS2005-RODEO.zip ]; then
    echo; echo "Downloading the Rhino Hunt evidence (this can take a few minutes)…"
    curl -fL --retry 2 -o test-images/rhino/DFRWS2005-RODEO.zip https://cfreds-archive.nist.gov/dfrws/DFRWS2005-RODEO.zip
  fi
  (cd test-images/rhino && unzip -o -q DFRWS2005-RODEO.zip)
  dd=$(find test-images/rhino -iname 'RHINOUSB.dd' | head -1)
  if [ -n "$dd" ]; then
    echo; echo "RHINOUSB.dd MD5 (NIST publishes 80348c58eec4c328ef1f7709adc56a54):"
    md5 -q "$dd" 2>/dev/null || md5sum "$dd" | cut -d' ' -f1
    echo "Register $dd as evidence in Forenseal: the MD5 on the item page must match NIST's value."
  fi
fi
echo
echo "Done. Open the folder with:  open test-images/nist"
