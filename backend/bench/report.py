"""Write bench-results/RESULTS.md from the benchmark CSVs.

    cd backend && python -m bench.report
"""

from __future__ import annotations

import csv
import json
import statistics
from collections import defaultdict

from .common import OUT


def load(name):
    p = OUT / name
    return list(csv.DictReader(open(p))) if p.exists() else []


def f(x, d=1):
    return f"{float(x):,.{d}f}"


def table(head, rows):
    out = ["| " + " | ".join(head) + " |", "|" + "|".join("---" for _ in head) + "|"]
    out += ["| " + " | ".join(str(c) for c in r) + " |" for r in rows]
    return "\n".join(out)


def med(rows, col):
    vals = [float(r[col]) for r in rows if r.get(col) not in (None, "")]
    return statistics.median(vals) if vals else float("nan")


def main():
    m = json.loads((OUT / "machine.json").read_text()) if (OUT / "machine.json").exists() else {}
    md = ["# Forenseal benchmark results", "",
          f"Machine: {m.get('cpu', '?')}, {m.get('cpus', '?')} logical CPUs, {m.get('ram_gb', '?')} GB RAM, {m.get('platform', '?')}; "
          f"Python {m.get('python', '?')}, pqcrypto {m.get('pqcrypto', '?')}, cryptography {m.get('cryptography', '?')}.",
          "All committee members, signers and the coordinator ran on this one machine and shared its CPUs, "
          "so multi-party numbers are conservative. Network delay was emulated by delaying every protocol message.", ""]

    rows = load("b1_primitives.csv")
    sizes = {r["scheme"]: r for r in load("b1_sizes.csv")}
    if rows:
        by = defaultdict(dict)
        for r in rows:
            by[r["scheme"]][r["op"]] = r
        md += ["## Table 1. Signature primitives (median ms; sizes in bytes)", "",
               table(["Scheme", "Keygen", "Sign", "Verify", "Public key", "Signature"],
                     [[s, f(o["keygen"]["median_ms"], 3), f(o["sign"]["median_ms"], 3), f(o["verify"]["median_ms"], 3),
                       sizes.get(s, {}).get("public_key_bytes", ""), sizes.get(s, {}).get("signature_bytes", "")]
                      for s, o in by.items()]), "",
               "pqcrypto uses portable reference (PQClean \"clean\") code without vector instructions; optimised "
               "implementations sign several times faster.", ""]
    h = load("b1_hashing.csv")
    if h:
        md += ["## Table 2. Fingerprinting throughput", "",
               table(["Hash", "MB/s"], [[r["hash"], f(r["MB_per_s"], 0)] for r in h]), ""]
    q = load("b1_quorum_certificate.csv")
    if q:
        md += ["## Table 3. Threshold seal vs. t separate signatures (quorum certificate)", "",
               table(["Committee", "Threshold seal bytes", "Threshold verify ms", "Keys a court must trust",
                      "t signatures bytes", "t signatures verify ms", "Keys a court must trust"],
                     [[f'{r["t"]}-of-{r["n"]}', r["threshold_sig_bytes"], f(r["threshold_verify_ms"], 3), r["threshold_public_keys_to_trust"],
                       r["quorum_cert_bytes"], f(r["quorum_cert_verify_ms"], 3), r["quorum_cert_public_keys_to_trust"]] for r in q]), ""]
    t = load("b2_threshold_summary.csv")
    if t:
        md += ["## Table 4. Threshold ML-DSA-44 signing on the Go signers", "",
               table(["Committee", "Delay (ms, one-way)", "Runs", "Median ms", "p95 ms", "Mean attempts", "Messages", "Traffic KiB"],
                     [[f'{r["t"]}-of-{r["n"]}', f(r["delay_ms"], 0), r["runs"], f(r["median_ms"]), f(r["p95_ms"]),
                       f(r["mean_attempts"], 2), f(r["mean_messages"], 0), f(r["mean_kib"], 0)] for r in t]), "",
               "An attempt runs the interactive protocol once; the library runs several rejection-sampling tries in "
               "parallel inside each attempt, which is why few attempts are needed but traffic grows quickly with t and n.", ""]
    e1 = load("b3_e1_latency.csv")
    if e1:
        g = defaultdict(list)
        for r in e1:
            g[(int(r["t"]), int(r["n"]), r["operation"])].append(r)
        md += ["## Table 5. End-to-end sealing (median ms)", "",
               table(["Committee", "Operation", "Runs", "Attestor checks", "Threshold signing", "Seal verification",
                      "Log replication", "Inside committee", "Seal request", "Client end to end"],
                     [[f"{k[0]}-of-{k[1]}", k[2], len(v), f(med(v, "votes_ms")), f(med(v, "threshold_sign_ms")), f(med(v, "verify_ms")),
                       f(med(v, "commit_ms")), f(med(v, "total_ms")), f(med(v, "seal_request_ms")), f(med(v, "end_to_end_ms"))]
                      for k, v in sorted(g.items())]), ""]
    e2 = load("b3_e2_filesize.csv")
    if e2:
        g = defaultdict(list)
        for r in e2:
            g[(int(r["size_bytes"]), r["size_label"])].append(r)
        md += ["## Table 6. Evidence file size (3-of-4, median ms)", "",
               table(["File", "Client fingerprint", "Upload + server fingerprint", "Client signature", "Committee sealing",
                      "Storing file + MD5/SHA-1 for forms", "End to end"],
                     [[k[1], f(med(v, "client_hash_ms"), 2), f(med(v, "upload_and_server_hash_ms")), f(med(v, "client_sign_ms")),
                       f(med(v, "total_ms")), f(statistics.median(float(r["seal_request_ms"]) - float(r["total_ms"]) for r in v)),
                       f(med(v, "end_to_end_ms"))] for k, v in sorted(g.items())]), "",
               "Committee sealing (attestor checks, threshold signing, verification, replication) does not depend on file size; "
               "only fingerprinting, upload and storage grow with it.", ""]
    e3 = load("b3_e3_concurrency.csv")
    if e3:
        md += ["## Table 7. Concurrent users (3-of-4)", "",
               table(["Clients", "Records", "Records/s", "Median latency ms", "p95 latency ms"],
                     [[r["clients"], r["records"], f(r["records_per_s"], 2), f(r["median_latency_ms"]), f(r["p95_latency_ms"])] for r in e3]), "",
               "Sealing is serialised so every attestor sees the same log order; throughput is bounded by one seal at a time.", ""]
    e4 = load("b3_e4_bundle.csv")
    if e4:
        md += ["## Table 8. Custody bundle and offline court verification (3-of-4)", "",
               table(["Records in chain", "Bundle KiB", "Verification ms (median)", "Verdict"],
                      [[r["chain_length"], f(r["bundle_kib"]), f(r["verify_median_ms"]), r["verdict"]] for r in e4]), ""]
    e5 = load("b3_e5_cases.csv")
    if e5:
        g = defaultdict(list)
        for r in e5:
            g[r["case"]].append(r)
        md += ["## Table 9. Degraded and adversarial cases (3-of-4)", "",
               table(["Case", "Runs", "Median ms", "Outcome"],
                     [[c, len(v), f(med(v, "seal_request_ms")),
                       ", ".join(sorted({("HTTP " + r["status"]) if r.get("status") else "sealed" for r in v}))] for c, v in g.items()]), ""]
    md += ["## Reading these results (for the paper)", "",
           "- **Constant-size seal.** One threshold ML-DSA-44 signature (2,420 bytes, one verification) whatever the committee; "
           "t separate signatures grow linearly in size and verification time, and a court must trust n keys instead of one (Table 3, fig7).",
           "- **Practical latency at 3-of-4.** Threshold signing is tens of milliseconds and a custody step is sealed within a few "
           "hundred milliseconds end to end (Tables 4-5, fig1, fig3).",
           "- **Committee size has a real cost.** Time and traffic grow steeply beyond 3-of-5 with the threshold library used "
           "(Table 4, fig1); 3-of-4 tolerates one faulty attestor (2t - n >= f + 1) at low cost.",
           "- **Network.** Signing time grows by about three one-way delays at 3-of-4, i.e. about three message rounds (fig2).",
           "- **File size does not affect sealing**; fingerprinting, upload and storage do (Table 6, fig4).",
           "- **Throughput** is bounded because seals are serialised to keep one log order (Table 7, fig5). This is well above "
           "the custody-event rate of a forensic laboratory, but it is a limit to state.",
           "- **Verification** is offline, linear in chain length and fast (Table 8, fig6).",
           "- **Failure cases** behave as designed: one attestor offline still seals; with two offline, or for a fork, the record "
           "is refused quickly; SLH-DSA archive anchors take seconds by design and run in the background (Table 9).", "",
           "## Limitations to state", "",
           "- One machine with few CPUs ran every party; real deployments put each attestor on its own computer.",
           "- Network delay was emulated per message; no real WAN was used.",
           "- pqcrypto uses portable reference code; optimised ML-DSA would be faster.",
           "- The threshold scheme is an academic prototype (trusted-dealer key generation, at most 6 parties).",
           "- Client-side fingerprinting and signing were measured in Python as a stand-in for the browser.",
           "- Blockchain-based custody systems were not re-implemented; compare with them qualitatively or with published numbers.", ""]
    (OUT / "RESULTS.md").write_text("\n".join(md) + "\n")
    print("  wrote", OUT / "RESULTS.md")


if __name__ == "__main__":
    main()
