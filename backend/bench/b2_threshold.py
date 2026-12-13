"""B2: threshold ML-DSA-44 signing time for several committee sizes and network delays.

    cd backend && python -m bench.b2_threshold
    BENCH_QUICK=1 python -m bench.b2_threshold      # fewer runs
"""

from __future__ import annotations

import base64
import json
import os
import secrets
import shutil
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx
from pqcrypto.sign import ml_dsa_44

from pqcoc.config import signer_bin
from .common import machine, stats, write_csv

CONFIGS = [(2, 3), (3, 4), (3, 5), (4, 5), (4, 6), (5, 6)]
DELAYS = [0, 1, 10, 25, 50]          # emulated one-way delay per protocol message, ms
TOKEN = secrets.token_hex(16)
BASE = 7600
QUICK = bool(os.environ.get("BENCH_QUICK"))


class Committee:
    def __init__(self, t, n, delay_ms=0):
        self.t, self.n = t, n
        self.dir = Path(tempfile.mkdtemp(prefix=f"bench-{t}of{n}-"))
        subprocess.run([str(signer_bin()), "dealer", "-t", str(t), "-n", str(n), "-period", "1", "-out", str(self.dir)],
                       check=True, capture_output=True)
        self.pk = base64.b64decode(json.loads((self.dir / "public.json").read_text())["public_key_b64"])
        self.urls = {str(i): f"http://127.0.0.1:{BASE + i}" for i in range(n)}
        self.procs = [subprocess.Popen([str(signer_bin()), "serve", "-id", str(i), "-key", str(self.dir / f"share-{i}.json"),
                                        "-listen", f"127.0.0.1:{BASE + i}", "-token", TOKEN, "-delay-ms", str(delay_ms)],
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) for i in range(n)]
        self.http = httpx.Client(timeout=120, headers={"X-Internal-Token": TOKEN})
        self.pool = ThreadPoolExecutor(max_workers=n)
        for u in self.urls.values():
            for _ in range(100):
                try:
                    self.http.get(u + "/health", timeout=1)
                    break
                except Exception:
                    time.sleep(0.1)

    def sign(self, msg: bytes, ctx: bytes):
        session, ids = secrets.token_hex(12), list(range(self.t))
        attempts = msgs = nbytes = 0
        t0 = time.perf_counter()
        attempt_ms = []
        while True:
            body = {"session_id": session, "attempt": attempts, "signer_ids": ids, "peers": self.urls,
                    "message_b64": base64.b64encode(msg).decode(), "context_b64": base64.b64encode(ctx).decode(),
                    "timeout_ms": 60000}
            a0 = time.perf_counter()
            resps = list(self.pool.map(lambda i: self.http.post(f"{self.urls[str(i)]}/sign", json=body), ids))
            attempt_ms.append((time.perf_counter() - a0) * 1e3)
            attempts += 1
            for r in resps:
                j = r.json()
                msgs += j.get("messages_sent", 0)
                nbytes += j.get("bytes_sent", 0)
            if all(r.status_code == 200 for r in resps):
                sig = base64.b64decode(resps[0].json()["signature_b64"])
                total = (time.perf_counter() - t0) * 1e3
                ml_dsa_44.verify(self.pk, msg, sig, context=ctx)  # a standard FIPS 204 signature
                return total, attempts, msgs, nbytes, attempt_ms, len(sig)
            if not all(r.status_code in (200, 409) for r in resps):
                raise RuntimeError([r.text for r in resps])
            if attempts > 200:
                raise RuntimeError("too many attempts")

    def close(self):
        for p in self.procs:
            p.terminate()
        for p in self.procs:
            p.wait(5)
        shutil.rmtree(self.dir, ignore_errors=True)


def run(t, n, delay, runs):
    c = Committee(t, n, delay)
    rows = []
    try:
        c.sign(b"warm-up", b"bench")
        for i in range(runs):
            total, attempts, msgs, nbytes, att, siglen = c.sign(secrets.token_bytes(64), b"Forenseal/bench")
            rows.append({"t": t, "n": n, "delay_ms": delay, "run": i, "total_ms": total, "attempts": attempts,
                         "messages_total": msgs, "bytes_total": nbytes, "ms_per_attempt": sum(att) / len(att),
                         "signature_bytes": siglen})
    finally:
        c.close()
    return rows


def summarise(rows):
    out = []
    keys = sorted({(r["t"], r["n"], r["delay_ms"]) for r in rows})
    for t, n, d in keys:
        rs = [r for r in rows if (r["t"], r["n"], r["delay_ms"]) == (t, n, d)]
        tot, att = stats([r["total_ms"] for r in rs]), stats([r["attempts"] for r in rs])
        per = stats([r["ms_per_attempt"] for r in rs])
        out.append({"t": t, "n": n, "delay_ms": d, "runs": len(rs), "median_ms": tot["median"], "mean_ms": tot["mean"],
                    "p95_ms": tot["p95"], "ci95_ms": tot["ci95"], "mean_attempts": att["mean"], "max_attempts": att["max"],
                    "median_ms_per_attempt": per["median"],
                    "mean_messages": stats([r["messages_total"] for r in rs])["mean"],
                    "mean_kib": stats([r["bytes_total"] for r in rs])["mean"] / 1024,
                    "kib_per_attempt": stats([r["bytes_total"] / r["attempts"] for r in rs])["mean"] / 1024})
    return out


def main():
    print("B2 threshold signing on", machine().get("cpu"))
    rows = []
    runs = 10 if QUICK else 40
    for t, n in CONFIGS:
        print(f"  {t}-of-{n}, no added delay ({runs} signatures)")
        rows += run(t, n, 0, runs)
    for d in DELAYS[1:]:
        for t, n in ((3, 4), (4, 6)):
            print(f"  {t}-of-{n}, {d} ms one-way delay")
            rows += run(t, n, d, 5 if QUICK else 15)
    write_csv("b2_threshold_runs.csv", rows)
    write_csv("b2_threshold_summary.csv", summarise(rows))


if __name__ == "__main__":
    main()
