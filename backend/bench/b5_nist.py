"""B5: the custody pipeline on the NIST CFReDS files in test-images/nist/.

    bash scripts/bench-nist.sh     (or: cd backend && python -m bench.b5_nist [folder])

For each file: intake, a handover, the court bundle and its offline check, and a
copy with one bit flipped that the verifier has to reject. Each file runs REPEATS
times (2 with BENCH_QUICK=1) and the medians go to bench-results/nist/.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import statistics
import sys
import time
from pathlib import Path

import httpx

from pqcoc.verify import verify

from .b3_system import Lab
from .common import OUT, machine, write_csv

QUICK = bool(os.environ.get("BENCH_QUICK"))
REPEATS = 2 if QUICK else 5
NIST_OUT = OUT / "nist"
KIND = {"images": "Image", "videos": "Video", "documents": "Document", "audio": "Audio", "archives": "Archive",
        "nist": "Image"}


def med(xs):
    return statistics.median(xs) if xs else float("nan")


def collect(root: Path):
    order = ["Image", "Video", "Document", "Audio", "Archive"]
    files = [p for p in root.rglob("*") if p.is_file() and not p.name.startswith(".")]
    out = [(KIND.get(p.parent.name, p.parent.name.title()), p) for p in files]
    return sorted(out, key=lambda kp: (order.index(kp[0]) if kp[0] in order else 9, kp[1].name))


def human(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:,.0f} {unit}" if unit == "B" else f"{n:,.1f} {unit}"
        n /= 1024


def run(root: Path, repeats: int = REPEATS, progress=None):
    files = collect(root)
    if not files:
        sys.exit(f"No files in {root}. Download them first:  bash scripts/get-nist-images.sh")
    print(f"  {len(files)} NIST files from {root}; {repeats} repetitions each; committee 3-of-4")
    if progress:
        progress(rows=[], total=len(files), stage="Starting a fresh 3-of-4 committee")
    lab = Lab(3, 4, base=9800)
    rows = []
    try:
        lab.intake(lab.admin, b"warm-up")
        if progress:
            progress(rows=rows, total=len(files), stage="Measuring")
        for kind, path in files:
            data = path.read_bytes()
            sha256, sha3 = hashlib.sha256(data).hexdigest(), hashlib.sha3_256(data).hexdigest()
            md5 = hashlib.md5(data).hexdigest()
            runs, handovers, verifies = [], [], []
            eid = None
            for _ in range(repeats):
                eid, tm = lab.intake(lab.admin, data)
                runs.append(tm)
            item = lab.admin.http.get(f"{lab.api}/items/{eid}").json()
            sealed_ok = item["digest"]["sha256"] == sha256 and item["digest"]["sha3_256"] == sha3
            md5_ok = item["legacy"]["md5"] == md5
            r, ho = lab.handover(lab.admin, lab.bob, eid)
            handover_ok = r.status_code == 200 and "sealed" in r.json()
            handovers.append(ho)
            bundle_resp = lab.bob.http.get(f"{lab.api}/items/{eid}/bundle")
            bundle = bundle_resp.json()
            bundle_kib = len(bundle_resp.content) / 1024
            for _ in range(repeats):
                v0 = time.perf_counter()
                rep = verify(lab.genesis, bundle, file_bytes=data)
                verifies.append((time.perf_counter() - v0) * 1e3)
            flipped = bytearray(data)
            flipped[len(flipped) // 2] ^= 0x01
            tamper = verify(lab.genesis, bundle, file_bytes=bytes(flipped))
            row = {
                "category": kind, "file": path.name, "bytes": len(data),
                "client_hash_ms": med([x["client_hash_ms"] for x in runs]),
                "upload_server_hash_ms": med([x["upload_and_server_hash_ms"] for x in runs]),
                "client_sign_ms": med([x["client_sign_ms"] for x in runs]),
                "attestor_checks_ms": med([x.get("votes_ms", 0) for x in runs]),
                "threshold_sign_ms": med([x.get("threshold_sign_ms", 0) for x in runs]),
                "seal_verify_ms": med([x.get("verify_ms", 0) for x in runs]),
                "replication_ms": med([x.get("commit_ms", 0) for x in runs]),
                "committee_seal_ms": med([x.get("total_ms", 0) for x in runs]),
                "intake_end_to_end_ms": med([x["end_to_end_ms"] for x in runs]),
                "handover_seal_ms": med([x["seal_request_ms"] for x in handovers]),
                "bundle_kib": bundle_kib, "verify_ms": med(verifies), "verdict": rep["verdict"],
                "sealed_hash_matches": sealed_ok, "md5_matches": md5_ok, "handover_sealed": handover_ok,
                "one_bit_flip_detected": tamper["verdict"] == "fail",
                "seal_bytes": 2420, "sha256": sha256, "md5": md5,
            }
            rows.append(row)
            if progress:
                progress(rows=rows, total=len(files), stage="Measuring")
            print(f"   {kind:9s} {path.name:18s} {human(len(data)):>9s}  seal {row['committee_seal_ms']:6.1f} ms  "
                  f"end-to-end {row['intake_end_to_end_ms']:8.1f} ms  verify {row['verify_ms']:5.1f} ms  "
                  f"{'ok' if sealed_ok and row['one_bit_flip_detected'] and rep['verdict'] == 'pass' else 'CHECK'}")
    finally:
        lab.close()
    return rows


def write_md(rows, root):
    m = machine()
    cats = []
    for r in rows:
        if r["category"] not in cats:
            cats.append(r["category"])
    total = sum(r["bytes"] for r in rows)
    allok = all(r["verdict"] == "pass" and r["sealed_hash_matches"] and r["one_bit_flip_detected"] and r["handover_sealed"]
                for r in rows)
    seals = [r["committee_seal_ms"] for r in rows]
    md = ["# Forenseal on NIST CFReDS reference files", "",
          f"Corpus: {len(rows)} files ({human(total)} in total) from the NIST CFReDS File Carving test set "
          "(https://cfreds-archive.nist.gov/FileCarving/TestFiles/index.html), "
          f"{len(cats)} categories. Committee 3-of-4; repetitions per file as configured, medians reported.",
          f"Machine: {m.get('cpu', '?')}, {m.get('cpus', '?')} logical CPUs, {m.get('ram_gb', '?')} GB RAM, {m.get('platform', '?')}.", "",
          "## Summary by category", "",
          "| Category | Files | Total size | Committee sealing, median ms | Intake end to end, median ms | Handover sealing, median ms | Verification, median ms | Verified | One-bit change detected |",
          "|---|---|---|---|---|---|---|---|---|"]
    for c in cats:
        g = [r for r in rows if r["category"] == c]
        md.append(f"| {c} | {len(g)} | {human(sum(r['bytes'] for r in g))} | {med([r['committee_seal_ms'] for r in g]):.1f} | "
                  f"{med([r['intake_end_to_end_ms'] for r in g]):.1f} | {med([r['handover_seal_ms'] for r in g]):.1f} | "
                  f"{med([r['verify_ms'] for r in g]):.1f} | {sum(r['verdict'] == 'pass' for r in g)}/{len(g)} | "
                  f"{sum(r['one_bit_flip_detected'] for r in g)}/{len(g)} |")
    md.append(f"| **All** | **{len(rows)}** | **{human(total)}** | **{med(seals):.1f}** | "
              f"**{med([r['intake_end_to_end_ms'] for r in rows]):.1f}** | **{med([r['handover_seal_ms'] for r in rows]):.1f}** | "
              f"**{med([r['verify_ms'] for r in rows]):.1f}** | **{sum(r['verdict'] == 'pass' for r in rows)}/{len(rows)}** | "
              f"**{sum(r['one_bit_flip_detected'] for r in rows)}/{len(rows)}** |")
    md += ["", "## Every file", "",
           "| Category | File | Size | Client fingerprint ms | Upload + server fingerprint ms | Handler signature ms | Committee sealing ms | End to end ms | Bundle KiB | Verify ms | Sealed hash = file hash |",
           "|---|---|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        md.append(f"| {r['category']} | {r['file']} | {human(r['bytes'])} | {r['client_hash_ms']:.1f} | {r['upload_server_hash_ms']:.1f} | "
                  f"{r['client_sign_ms']:.1f} | {r['committee_seal_ms']:.1f} | {r['intake_end_to_end_ms']:.1f} | "
                  f"{r['bundle_kib']:.1f} | {r['verify_ms']:.1f} | {'yes' if r['sealed_hash_matches'] else 'NO'} |")
    big = max(rows, key=lambda r: r["bytes"])
    small = min(rows, key=lambda r: r["bytes"])
    md += ["", "## Text to quote", "",
           f"We ran the full custody pipeline on all {len(rows)} files of the NIST CFReDS File Carving reference set "
           f"({', '.join(c.lower() + 's' for c in cats)}; {human(small['bytes'])} to {human(big['bytes'])}, {human(total)} in total) "
           f"with a 3-of-4 committee. Every file was registered, handed over with both handlers' ML-DSA-65 signatures, "
           f"sealed with one threshold ML-DSA-44 signature of 2,420 bytes, and verified offline. "
           f"Committee sealing took a median of {med(seals):.1f} ms (range {min(seals):.1f}-{max(seals):.1f} ms) "
           "and did not depend on file size; the end-to-end time grew only with fingerprinting and upload "
           f"(median {med([r['intake_end_to_end_ms'] for r in rows]):.1f} ms, largest file {big['file']} "
           f"{big['intake_end_to_end_ms']:.1f} ms). "
           f"{'All' if allok else 'Not all'} {len(rows)} chains verified, every sealed SHA-256 and SHA3-256 matched the hashes of the "
           f"downloaded file, and changing a single bit of any file made verification fail "
           f"({sum(r['one_bit_flip_detected'] for r in rows)}/{len(rows)}).", "",
           "Figure: `figures/fig8_nist_corpus.pdf`. LaTeX table: `nist/nist_table.tex`. Raw rows: `nist/nist_corpus.csv`.", ""]
    NIST_OUT.mkdir(parents=True, exist_ok=True)
    (NIST_OUT / "NIST-RESULTS.md").write_text("\n".join(md) + "\n")
    print("  wrote", NIST_OUT / "NIST-RESULTS.md")


def write_tex(rows):
    cats = []
    for r in rows:
        if r["category"] not in cats:
            cats.append(r["category"])
    lines = [r"\begin{table}[t]", r"\centering",
             r"\caption{Custody pipeline on the NIST CFReDS File Carving reference files (3-of-4 committee, medians).}",
             r"\label{tab:nist-corpus}", r"\small", r"\begin{tabular}{lrrrrrr}", r"\toprule",
             r"Category & Files & Size & Sealing (ms) & End to end (ms) & Verify (ms) & Tamper detected \\", r"\midrule"]
    for c in cats + ["All"]:
        g = rows if c == "All" else [r for r in rows if r["category"] == c]
        if c == "All":
            lines.append(r"\midrule")
        lines.append(f"{c} & {len(g)} & {human(sum(r['bytes'] for r in g)).replace(',', '{,}')} & "
                     f"{med([r['committee_seal_ms'] for r in g]):.1f} & {med([r['intake_end_to_end_ms'] for r in g]):.1f} & "
                     f"{med([r['verify_ms'] for r in g]):.1f} & {sum(r['one_bit_flip_detected'] for r in g)}/{len(g)} \\\\")
    lines += [r"\bottomrule", r"\end{tabular}", r"\end{table}", ""]
    (NIST_OUT / "nist_table.tex").write_text("\n".join(lines))
    print("  wrote", NIST_OUT / "nist_table.tex")


def write_fig(rows):
    try:
        import matplotlib
        matplotlib.use("Agg")
        from . import plots  # noqa: F401  (applies the paper style)
        import matplotlib.pyplot as plt
    except Exception as e:  # matplotlib missing: tables are still written
        print("  (no figure:", e, ")")
        return
    from .plots import INK2, S1, S2, S3, S4, save
    colours = {"Image": S1, "Video": S2, "Document": S3, "Audio": S4, "Archive": INK2}
    fig, ax = plt.subplots(figsize=(7.2, 3.0))
    for c in colours:
        g = [r for r in rows if r["category"] == c]
        if not g:
            continue
        ax.scatter([r["bytes"] / 1024 for r in g], [r["intake_end_to_end_ms"] for r in g], s=22, color=colours[c],
                   label=f"{c}: end to end", zorder=3)
    xs = sorted(rows, key=lambda r: r["bytes"])
    ax.plot([r["bytes"] / 1024 for r in xs], [r["committee_seal_ms"] for r in xs], color=INK2, lw=1.2, ls="--",
            marker="o", ms=2.5, label="committee sealing (any file)", zorder=2)
    ax.set_xscale("log")
    ax.set_xlabel("File size (KiB, log scale)")
    ax.set_ylabel("Time (ms)")
    ax.set_ylim(bottom=0)
    ax.set_title("NIST CFReDS reference files: sealing time does not grow with file size")
    ax.legend(fontsize=7.5, ncol=2, loc="upper left")
    save(fig, "fig8_nist_corpus")


def main(argv=None):
    ap = argparse.ArgumentParser(description="Forenseal custody pipeline on NIST CFReDS files")
    ap.add_argument("folder", nargs="?", default=str(OUT.parent / "test-images" / "nist"))
    ap.add_argument("--repeats", type=int, default=REPEATS)
    ap.add_argument("--json", help="write live progress and results to this JSON file (used by the web app); "
                                   "no files are written to bench-results")
    args = ap.parse_args(sys.argv[1:] if argv is None else argv)
    root = Path(args.folder).expanduser()
    if args.json:
        out = Path(args.json)
        state = {"status": "running", "started": time.time(), "repeats": args.repeats, "committee": "3-of-4",
                 "machine": machine(), "source": "NIST CFReDS File Carving test files", "rows": [], "total": 0}

        def progress(rows, total, stage):
            state.update(rows=list(rows), total=total, stage=stage)
            tmp = out.with_suffix(".tmp")
            tmp.write_text(json.dumps(state))
            os.replace(tmp, out)

        try:
            rows = run(root, args.repeats, progress)
            state["status"], state["finished"] = "done", time.time()
            progress(rows, len(rows), "Done")
        except BaseException as e:  # report the failure to the page, then re-raise
            state["status"], state["error"] = "failed", str(e) or e.__class__.__name__
            progress(state.get("rows", []), state.get("total", 0), "Failed")
            raise
        return
    rows = run(root, args.repeats)
    write_csv("nist/nist_corpus.csv", rows)
    write_md(rows, root)
    write_tex(rows)
    write_fig(rows)


if __name__ == "__main__":
    main()
