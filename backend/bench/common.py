"""Stats, CSV output and machine info for the benchmarks."""

from __future__ import annotations

import csv
import json
import math
import os
import platform
import statistics
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
OUT = Path(os.environ.get("BENCH_OUT", ROOT / "bench-results"))
OUT.mkdir(parents=True, exist_ok=True)


def stats(xs):
    xs = sorted(xs)
    n = len(xs)
    mean = statistics.fmean(xs)
    sd = statistics.stdev(xs) if n > 1 else 0.0
    p = lambda q: xs[min(n - 1, max(0, math.ceil(q * n) - 1))]
    return {"n": n, "mean": mean, "sd": sd, "median": statistics.median(xs), "p95": p(0.95),
            "min": xs[0], "max": xs[-1], "ci95": 1.96 * sd / math.sqrt(n) if n > 1 else 0.0}


def timeit_ms(fn, n, warmup=3):
    for _ in range(warmup):
        fn()
    out = []
    for _ in range(n):
        t = time.perf_counter()
        fn()
        out.append((time.perf_counter() - t) * 1e3)
    return out


def write_csv(name, rows):
    if not rows:
        return
    path = OUT / name
    keys = list(rows[0].keys())
    for r in rows[1:]:
        for k in r:
            if k not in keys:
                keys.append(k)
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=keys)
        w.writeheader()
        for r in rows:
            w.writerow({k: (round(v, 4) if isinstance(v, float) else v) for k, v in r.items()})
    print(f"  wrote {path}")


def machine():
    info = {"platform": platform.platform(), "python": platform.python_version(), "cpus": os.cpu_count()}
    try:
        if platform.system() == "Darwin":
            info["cpu"] = subprocess.run(["sysctl", "-n", "machdep.cpu.brand_string"], capture_output=True, text=True).stdout.strip()
            info["ram_gb"] = round(int(subprocess.run(["sysctl", "-n", "hw.memsize"], capture_output=True, text=True).stdout) / 2**30, 1)
        else:
            for line in open("/proc/cpuinfo"):
                if line.startswith("model name"):
                    info["cpu"] = line.split(":", 1)[1].strip()
                    break
            for line in open("/proc/meminfo"):
                if line.startswith("MemTotal"):
                    info["ram_gb"] = round(int(line.split()[1]) / 2**20, 1)
    except Exception:
        pass
    for pkg in ("pqcrypto", "cryptography", "fastapi"):
        try:
            from importlib.metadata import version
            info[pkg] = version(pkg)
        except Exception:
            pass
    (OUT / "machine.json").write_text(json.dumps(info, indent=2))
    return info
