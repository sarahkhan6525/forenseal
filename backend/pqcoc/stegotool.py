"""Make test files for the hidden-data check (local files only, not the evidence store).

    python -m pqcoc.stegotool hide   photo.jpg secret.txt  suspect.png   # file in the colour LSBs
    python -m pqcoc.stegotool append photo.jpg archive.zip suspect.jpg   # "copy /b" trick
    python -m pqcoc.stegotool check  suspect.png                         # same check as the web app
    python -m pqcoc.stegotool reveal suspect.png out.bin                 # carve it out again
    python -m pqcoc.stegotool scan   ../test-images                      # one line per file
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import stego


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description="Forenseal steganography helper (demo and testing)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    h = sub.add_parser("hide", help="hide a file in an image's colour LSBs (output is PNG)")
    h.add_argument("cover"), h.add_argument("secret"), h.add_argument("out")
    a = sub.add_parser("append", help="append a file after the end of an image")
    a.add_argument("cover"), a.add_argument("secret"), a.add_argument("out")
    c = sub.add_parser("check", help="run the hidden-data check on an image")
    c.add_argument("image")
    sc = sub.add_parser("scan", help="run the hidden-data check on every file in a folder (and its subfolders)")
    sc.add_argument("folder")
    r = sub.add_parser("reveal", help="carve hidden content out of an image")
    r.add_argument("image"), r.add_argument("out")
    r.add_argument("--method", choices=["auto", "trailing", "lsb"], default="auto")
    args = ap.parse_args(argv)

    try:
        if args.cmd == "hide":
            out = Path(args.out)
            if out.suffix.lower() != ".png":
                out = out.with_suffix(".png")
                print(f"Saving as {out.name}: LSB-hidden data only survives in a lossless format.")
            out.write_bytes(stego.hide_sequential(Path(args.cover).read_bytes(), Path(args.secret).read_bytes()))
            print(f"Hid {Path(args.secret).stat().st_size:,} bytes in {out}")
        elif args.cmd == "append":
            Path(args.out).write_bytes(stego.append_file(Path(args.cover).read_bytes(), Path(args.secret).read_bytes()))
            print(f"Appended {Path(args.secret).stat().st_size:,} bytes after the image: {args.out}")
        elif args.cmd == "check":
            rep = stego.analyse(Path(args.image).read_bytes())
            print(f"{args.image}: {rep.get('format', '?')} {rep.get('width', '?')}x{rep.get('height', '?')}")
            print(f"Verdict: {rep['summary']}")
            for f in rep["findings"]:
                print(f"  [{f['level']}] {f['text']}")
            if rep.get("rs"):
                print(f"  RS estimate per channel: {rep['rs']['per_channel']}")
            if rep.get("chi_square"):
                print(f"  Chi-square ({rep['chi_square']['stream']}): sequential extent {rep['chi_square']['sequential_fraction']:.0%}")
        elif args.cmd == "scan":
            root = Path(args.folder).expanduser()
            files = sorted(p for p in root.rglob("*") if p.is_file() and not p.name.startswith("."))
            if not files:
                sys.exit(f"No files in {root}")
            label = {"hidden_data": "HIDDEN DATA", "suspicious": "suspicious", "custody_mark": "custody mark",
                     "clean": "clean", "not_image": "not an image"}
            counts = {}
            print(f"{'File':40s} {'Result':14s} Details")
            for p in files:
                rep = stego.analyse(p.read_bytes())
                counts[rep["verdict"]] = counts.get(rep["verdict"], 0) + 1
                first = next((f["text"] for f in rep["findings"] if f["level"] in ("alert", "warn")), "")
                print(f"{str(p.relative_to(root))[:40]:40s} {label[rep['verdict']]:14s} {first[:90]}")
            print("\nSummary: " + ", ".join(f"{label[k]} {v}" for k, v in sorted(counts.items())))
        elif args.cmd == "reveal":
            data = Path(args.image).read_bytes()
            methods = ["trailing", "lsb"] if args.method == "auto" else [args.method]
            for m in methods:
                try:
                    body, desc, _ = stego.carve(data, m)
                    Path(args.out).write_bytes(body)
                    print(f"{desc}\nSaved to {args.out}")
                    return
                except stego.StegoError as e:
                    last = e
            sys.exit(f"Nothing carved: {last}")
    except stego.StegoError as e:
        sys.exit(str(e))


if __name__ == "__main__":
    main(sys.argv[1:])
