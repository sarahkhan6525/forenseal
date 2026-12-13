"""Draw figures from the benchmark CSVs into bench-results/figures/.

    cd backend && python -m bench.plots      (needs matplotlib)
"""

from __future__ import annotations

import csv
import statistics
from collections import defaultdict

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

from .common import OUT  # noqa: E402

FIG = OUT / "figures"
FIG.mkdir(exist_ok=True)
SURFACE, INK, INK2, GRID = "#fcfcfb", "#0b0b0b", "#52514e", "#e4e3df"
S1, S2, S3, S4 = "#2a78d6", "#eb6834", "#1baf7a", "#eda100"   # series colours, in order

plt.rcParams.update({
    "font.family": "DejaVu Sans", "font.size": 9, "axes.titlesize": 10, "axes.labelsize": 9,
    "axes.edgecolor": GRID, "axes.labelcolor": INK2, "axes.titleweight": "bold", "axes.titlecolor": INK,
    "xtick.color": INK2, "ytick.color": INK2, "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.6,
    "axes.axisbelow": True, "axes.spines.top": False, "axes.spines.right": False,
    "figure.facecolor": SURFACE, "axes.facecolor": SURFACE, "legend.frameon": False, "savefig.dpi": 300,
})


def load(name):
    p = OUT / name
    return list(csv.DictReader(open(p))) if p.exists() else []


def save(fig, name):
    fig.tight_layout()
    for ext in ("pdf", "png"):
        fig.savefig(FIG / f"{name}.{ext}", facecolor=SURFACE)
    plt.close(fig)
    print("  figure", name)


def f(x):
    return float(x)


def fig_threshold():
    rows = [r for r in load("b2_threshold_summary.csv") if f(r["delay_ms"]) == 0]
    if not rows:
        return
    labels = [f'{r["t"]}-of-{r["n"]}' for r in rows]
    med = [f(r["median_ms"]) for r in rows]
    p95 = [f(r["p95_ms"]) for r in rows]
    kib = [f(r["mean_kib"]) for r in rows]
    fig, (a, b) = plt.subplots(1, 2, figsize=(7.2, 2.8))
    a.bar(labels, med, color=S1, width=0.6)
    a.errorbar(labels, med, yerr=[[0] * len(med), [p - m for p, m in zip(p95, med)]], fmt="none", ecolor=INK2, capsize=3, lw=0.8)
    for x, m, top in zip(labels, med, p95):
        a.annotate(f"{m:.0f}", (x, top), textcoords="offset points", xytext=(0, 4), ha="center", fontsize=7.5, color=INK)
    a.set_ylim(top=max(p95) * 1.15)
    a.set_title("Threshold ML-DSA-44 signing time")
    a.set_ylabel("ms (median, whisker = p95)")
    a.set_xlabel("committee (t-of-n)")
    b.bar(labels, kib, color=S1, width=0.6)
    b.set_yscale("log")
    b.set_title("Traffic between signers per signature")
    b.set_ylabel("KiB (log scale)")
    b.set_xlabel("committee (t-of-n)")
    for x, k in zip(labels, kib):
        b.annotate(f"{k:,.0f}", (x, k), textcoords="offset points", xytext=(0, 3), ha="center", fontsize=7.5, color=INK)
    save(fig, "fig1_threshold_signing")


def fig_delay():
    rows = load("b2_threshold_summary.csv")
    fig, ax = plt.subplots(figsize=(3.6, 2.8))
    for (t, n), col in (((3, 4), S1), ((4, 6), S2)):
        rs = sorted([r for r in rows if int(r["t"]) == t and int(r["n"]) == n], key=lambda r: f(r["delay_ms"]))
        if not rs:
            continue
        x = [f(r["delay_ms"]) for r in rs]
        y = [f(r["median_ms"]) for r in rs]
        ax.plot(x, y, color=col, lw=2, marker="o", ms=4, label=f"{t}-of-{n}")
        ax.annotate(f"{t}-of-{n}", (x[-1], y[-1]), textcoords="offset points", xytext=(4, -2), fontsize=8, color=INK)
    ax.set_title("Signing time vs. network delay")
    ax.set_xlabel("emulated one-way delay per message (ms)")
    ax.set_ylabel("median signing time (ms)")
    ax.set_xlim(right=ax.get_xlim()[1] * 1.12)
    ax.legend(loc="upper left")
    save(fig, "fig2_network_delay")


def fig_breakdown():
    rows = load("b3_e1_latency.csv")
    if not rows:
        return
    groups = defaultdict(list)
    for r in rows:
        groups[(int(r["t"]), int(r["n"]), r["operation"])].append(r)
    keys = sorted(groups)
    parts = [("votes_ms", "attestor checks", S1), ("threshold_sign_ms", "threshold signing", S2),
             ("verify_ms", "seal verification", S3), ("commit_ms", "log replication", S4)]
    labels = [f"{t}-of-{n} {op}" for t, n, op in keys]
    fig, ax = plt.subplots(figsize=(7.2, 3.2))
    left = [0.0] * len(keys)
    for col, name, color in parts:
        vals = [statistics.median(f(r[col]) for r in groups[k]) for k in keys]
        ax.barh(labels, vals, left=left, color=color, height=0.62, label=name, edgecolor=SURFACE, linewidth=1)
        left = [l + v for l, v in zip(left, vals)]
    for i, k in enumerate(keys):
        e2e = statistics.median(f(r["seal_request_ms"]) for r in groups[k])
        ax.annotate(f"{e2e:.0f} ms request", (left[i], i), textcoords="offset points", xytext=(4, -3), fontsize=7.5, color=INK2)
    ax.invert_yaxis()
    ax.set_xlabel("median time inside the committee (ms)")
    ax.set_title("Where sealing time goes")
    ax.set_xlim(right=max(left) * 1.3)
    ax.legend(ncol=4, loc="lower center", bbox_to_anchor=(0.5, -0.38), fontsize=8)
    save(fig, "fig3_seal_breakdown")


def fig_filesize():
    rows = load("b3_e2_filesize.csv")
    if not rows:
        return
    by = defaultdict(list)
    for r in rows:
        by[int(r["size_bytes"])].append(r)
    sizes = sorted(by)
    mb = [s / 2**20 for s in sizes]
    fig, ax = plt.subplots(figsize=(4.6, 3.0))
    for col, name, color in (("client_hash_ms", "fingerprint in client", S1),
                             ("upload_and_server_hash_ms", "upload + server fingerprint", S2),
                             ("total_ms", "committee sealing", S3)):
        y = [max(0.01, statistics.median(f(r[col]) for r in by[s])) for s in sizes]
        ax.plot(mb, y, color=color, lw=2, marker="o", ms=4, label=name)
    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.set_xlabel("evidence file size (MiB, log)")
    ax.set_ylabel("median time (ms, log)")
    ax.set_title("Time vs. evidence file size")
    ax.legend(fontsize=7.5, loc="upper left")
    save(fig, "fig4_file_size")


def fig_concurrency():
    rows = load("b3_e3_concurrency.csv")
    if not rows:
        return
    k = [int(r["clients"]) for r in rows]
    fig, (a, b) = plt.subplots(1, 2, figsize=(7.2, 2.7))
    a.plot(k, [f(r["records_per_s"]) for r in rows], color=S1, lw=2, marker="o", ms=4)
    a.set_title("Throughput")
    a.set_ylim(bottom=0, top=max(f(r["records_per_s"]) for r in rows) * 1.25)
    a.set_xlabel("concurrent clients")
    a.set_ylabel("sealed records per second")
    a.set_xscale("log", base=2)
    a.set_xticks(k, [str(x) for x in k])
    b.plot(k, [f(r["median_latency_ms"]) for r in rows], color=S1, lw=2, marker="o", ms=4, label="median")
    b.plot(k, [f(r["p95_latency_ms"]) for r in rows], color=S2, lw=2, marker="o", ms=4, label="p95")
    b.set_title("Latency per record (end to end)")
    b.set_xlabel("concurrent clients")
    b.set_ylabel("ms")
    b.set_xscale("log", base=2)
    b.set_xticks(k, [str(x) for x in k])
    b.legend()
    save(fig, "fig5_concurrency")


def fig_bundle():
    rows = load("b3_e4_bundle.csv")
    if not rows:
        return
    L = [int(r["chain_length"]) for r in rows]
    fig, (a, b) = plt.subplots(1, 2, figsize=(7.2, 2.7))
    a.plot(L, [f(r["bundle_kib"]) for r in rows], color=S1, lw=2, marker="o", ms=4)
    a.set_title("Custody-bundle size")
    a.set_xlabel("records in the chain")
    a.set_ylabel("KiB")
    b.plot(L, [f(r["verify_median_ms"]) for r in rows], color=S1, lw=2, marker="o", ms=4)
    b.set_title("Offline court verification time")
    b.set_xlabel("records in the chain")
    b.set_ylabel("ms (median)")
    save(fig, "fig6_bundle")


def fig_baseline():
    rows = load("b1_quorum_certificate.csv")
    if not rows:
        return
    labels = [f'{r["t"]}-of-{r["n"]}' for r in rows]
    x = range(len(labels))
    w = 0.38
    fig, (a, b) = plt.subplots(1, 2, figsize=(7.2, 2.7))
    a.bar([i - w / 2 for i in x], [f(r["threshold_sig_bytes"]) / 1024 for r in rows], w, color=S1, label="threshold seal (ours)")
    a.bar([i + w / 2 for i in x], [f(r["quorum_cert_bytes"]) / 1024 for r in rows], w, color=S2, label="t separate signatures")
    a.set_xticks(list(x), labels)
    a.set_title("Seal size per record")
    a.set_ylabel("KiB")
    a.legend(fontsize=7.5, loc="upper left")
    b.bar([i - w / 2 for i in x], [f(r["threshold_verify_ms"]) for r in rows], w, color=S1, label="threshold seal (ours)")
    b.bar([i + w / 2 for i in x], [f(r["quorum_cert_verify_ms"]) for r in rows], w, color=S2, label="t separate signatures")
    b.set_xticks(list(x), labels)
    b.set_title("Verification time per record")
    b.set_ylabel("ms")
    b.legend(fontsize=7.5, loc="upper left")
    save(fig, "fig7_baseline")


def main():
    for fn in (fig_threshold, fig_delay, fig_breakdown, fig_filesize, fig_concurrency, fig_bundle, fig_baseline):
        fn()


if __name__ == "__main__":
    main()
