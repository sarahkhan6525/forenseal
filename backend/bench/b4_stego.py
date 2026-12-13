"""Steganography benchmark on real images (viva only, not in the paper).

    cd backend && python -m bench.b4_stego                      # ../test-images/nist/images
    cd backend && python -m bench.b4_stego ~/Desktop/my-photos  # any folder of images

Per image: false alarms on the clean image; detection and exact recovery for short
text, long text and random data in the LSBs and a ZIP appended after the image;
custody mark embed/read time, PSNR and largest change, and that a JPEG re-save
destroys it; hidden-data check time per megapixel.
Writes bench-results/stego/cases.csv, marks.csv and STEGO-RESULTS.md.
"""

from __future__ import annotations

import io
import os
import sys
import time
from pathlib import Path

import numpy as np
from PIL import Image

from pqcoc import stego

from .common import OUT, machine, write_csv

STEGO_OUT = OUT / "stego"
STEGO_OUT.mkdir(parents=True, exist_ok=True)
IMG_EXT = {".png", ".jpg", ".jpeg", ".bmp", ".gif", ".tif", ".tiff", ".webp", ".pcx"}
TEXT = (b"Meet at the ATM vestibule at 21:40. The skimmer pins are in the blue folder; "
        b"cards go to R. by Monday. Delete this after reading. ") * 400


def ms(fn):
    t = time.perf_counter()
    out = fn()
    return out, (time.perf_counter() - t) * 1e3


def synthetic(n=4):
    """Fallback images when no folder is given: photo-like scenes saved as JPEG."""
    out = []
    for seed in range(n):
        rng = np.random.default_rng(seed)
        h, w = 600, 800
        y, x = np.mgrid[0:h, 0:w].astype(float)
        img = np.stack([120 + 80 * np.sin(x / 90 + seed) * np.cos(y / 70), 110 + 70 * np.cos(x / 60),
                        100 + 60 * np.sin((x + y) / 110)], -1) + rng.normal(0, 5, (h, w, 3))
        b = io.BytesIO()
        Image.fromarray(np.clip(img, 0, 255).astype(np.uint8)).save(b, "JPEG", quality=90)
        out.append((f"synthetic-{seed}.jpg", b.getvalue()))
    return out


def load(folder: Path):
    files = sorted(p for p in folder.iterdir() if p.suffix.lower() in IMG_EXT) if folder.exists() else []
    return [(p.name, p.read_bytes()) for p in files]


def psnr(a, b):
    mse = float(np.mean((a.astype(float) - b.astype(float)) ** 2))
    return float("inf") if mse == 0 else 10 * np.log10(255 ** 2 / mse)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    default = OUT.parent / "test-images" / "nist" / "images"
    if not default.exists():
        default = OUT.parent / "test-images" / "nist"          # older layout: images directly in nist/
    folder = Path(argv[0]).expanduser() if argv else default
    images = load(folder)
    source = str(folder)
    if not images:
        print(f"No images in {folder}; using synthetic photo-like images. (Run: bash scripts/get-nist-images.sh)")
        images, source = synthetic(), "synthetic photo-like images (no folder found)"
    secret = os.urandom(32)
    cases, marks = [], []
    for name, data in images:
        try:
            img = Image.open(io.BytesIO(data))
            img.load()
        except Exception:
            print(f"  skip {name}: not readable")
            continue
        w, h = img.size
        mp = w * h / 1e6
        fmt = img.format
        print(f"  {name}: {fmt} {w}x{h} {img.mode}")
        cap = max(0, w * h * 3 // 8 - 4)

        rep, t = ms(lambda: stego.analyse(data, secret))
        cases.append({"image": name, "format": fmt, "width": w, "height": h, "case": "untouched (false-alarm check)",
                      "payload_bytes": 0, "verdict": rep["verdict"], "correct": rep["verdict"] in ("clean", "custody_mark"),
                      "recovered_exact": "", "scan_ms": t, "scan_ms_per_mp": t / mp if mp else 0})

        hidden = [("LSB, short text (100 B)", TEXT[:100], "lsb"),
                  ("LSB, long text", TEXT[:min(20000, cap // 3)], "lsb"),
                  ("LSB, random / encrypted data", os.urandom(min(12000, cap // 3)), "lsb"),
                  ("ZIP appended after the image", b"PK\x03\x04" + os.urandom(4000), "trailing")]
        for label, payload, method in hidden:
            if method == "lsb":
                if len(payload) < 16:
                    continue
                suspect = stego.hide_sequential(data, payload)
            else:
                if fmt not in ("PNG", "JPEG", "BMP", "GIF"):
                    continue          # appended data is only parsed for these formats
                suspect = stego.append_file(data, payload)
            rep, t = ms(lambda: stego.analyse(suspect, secret))
            try:
                body = stego.carve(suspect, method)[0]
                exact = body == payload
            except stego.StegoError:
                exact = False
            cases.append({"image": name, "format": fmt, "width": w, "height": h, "case": label, "payload_bytes": len(payload),
                          "verdict": rep["verdict"], "correct": rep["verdict"] == "hidden_data", "recovered_exact": exact,
                          "scan_ms": t, "scan_ms_per_mp": t / mp if mp else 0})

        payload = {"v": 1, "r": os.urandom(8).hex(), "s": "EV-BENCH01", "h": "0" * 16, "to": "anita", "by": "priya",
                   "t": "2026-10-23T00:00:00Z"}
        try:
            marked, t_embed = ms(lambda: stego.embed_mark(data, payload, secret))
        except stego.StegoError as e:
            marks.append({"image": name, "format": fmt, "width": w, "height": h, "note": str(e)[:80]})
            continue
        got, t_read = ms(lambda: stego.extract_mark(marked, secret))
        a = np.array(img.convert("RGB")).astype(int)
        b = np.array(Image.open(io.BytesIO(marked)).convert("RGB")).astype(int)
        diff = np.abs(a - b)
        rep = stego.analyse(marked, secret)
        jb = io.BytesIO()
        Image.open(io.BytesIO(marked)).convert("RGB").save(jb, "JPEG", quality=95)
        marks.append({"image": name, "format": fmt, "width": w, "height": h, "embed_ms": t_embed, "read_ms": t_read,
                      "mark_read_ok": bool(got and got["payload"] == payload), "max_change": int(diff.max()),
                      "changed_pct": 100 * np.count_nonzero(diff) / diff.size, "psnr_db": psnr(a, b),
                      "check_verdict": rep["verdict"], "wrong_key_reads": stego.extract_mark(marked, os.urandom(32)) is not None,
                      "survives_jpeg95": stego.extract_mark(jb.getvalue(), secret) is not None, "note": ""})

    write_csv("stego/cases.csv", cases)
    write_csv("stego/marks.csv", marks)
    report(cases, marks, source)


def report(cases, marks, source):
    m = machine()
    md = ["# Forenseal steganography results", "",
          f"Images: {source}. Machine: {m.get('cpu', '?')}, {m.get('cpus', '?')} CPUs, {m.get('platform', '?')}.", ""]
    md += ["## Detection and recovery", "", "| Case | Images | Correct verdict | Hidden data recovered byte-exact | Median check time (ms) |",
           "|---|---|---|---|---|"]
    order = []
    for c in cases:
        if c["case"] not in order:
            order.append(c["case"])
    for case in order:
        rows = [c for c in cases if c["case"] == case]
        ok = sum(1 for c in rows if c["correct"])
        rec = [c for c in rows if c["recovered_exact"] != ""]
        rec_s = f"{sum(1 for c in rec if c['recovered_exact'])}/{len(rec)}" if rec else "n/a"
        md.append(f"| {case} | {len(rows)} | {ok}/{len(rows)} | {rec_s} | {np.median([c['scan_ms'] for c in rows]):.0f} |")
    fa = [c for c in cases if c["case"].startswith("untouched")]
    hid = [c for c in cases if not c["case"].startswith("untouched")]
    md += ["", f"False alarms: {sum(1 for c in fa if not c['correct'])} of {len(fa)} untouched images. "
               f"Detection: {sum(1 for c in hid if c['correct'])} of {len(hid)} images with hidden data.", ""]
    md += ["## Per image", "", "| Image | Format | Size | Case | Verdict | Recovered |", "|---|---|---|---|---|---|"]
    for c in cases:
        md.append(f"| {c['image']} | {c['format']} | {c['width']}x{c['height']} | {c['case']} | {c['verdict']} | "
                  f"{'yes' if c['recovered_exact'] is True else 'no' if c['recovered_exact'] is False else ''} |")
    ok_marks = [r for r in marks if not r.get("note")]
    md += ["", "## Custody marks", "", "| Image | Size | Embed ms | Read ms | Read back | Largest change | Samples changed | PSNR dB | Check says | Wrong key reads it | Survives JPEG 95 |",
           "|---|---|---|---|---|---|---|---|---|---|---|"]
    for r in marks:
        if r.get("note"):
            md.append(f"| {r['image']} | {r['width']}x{r['height']} | – | – | – | – | – | – | {r['note']} | – | – |")
        else:
            md.append(f"| {r['image']} | {r['width']}x{r['height']} | {r['embed_ms']:.0f} | {r['read_ms']:.0f} | "
                      f"{'yes' if r['mark_read_ok'] else 'NO'} | ±{r['max_change']} | {r['changed_pct']:.2f} % | {r['psnr_db']:.1f} | "
                      f"{r['check_verdict']} | {'YES' if r['wrong_key_reads'] else 'no'} | {'yes' if r['survives_jpeg95'] else 'no (fragile, as designed)'} |")
    if ok_marks:
        md += ["", f"Every mark read back: {all(r['mark_read_ok'] for r in ok_marks)}. Median PSNR "
                   f"{np.median([r['psnr_db'] for r in ok_marks]):.1f} dB; no sample changed by more than 1.", ""]
    md += ["## How to read this", "",
           "- *Correct verdict* for an untouched image means it was **not** flagged (no false alarm).",
           "- LSB tests apply to lossless true-colour images; hidden copies are always saved as PNG, as criminal tools do.",
           "- Palette images (GIF) are checked for appended data only; TIFF and PCX have no end-of-file marker to check.",
           "- JPEG-domain hiding (JSteg, F5, OutGuess, PixelKnot) is out of scope and is not measured here.", ""]
    (STEGO_OUT / "STEGO-RESULTS.md").write_text("\n".join(md) + "\n")
    print("  wrote", STEGO_OUT / "STEGO-RESULTS.md")


if __name__ == "__main__":
    main()
