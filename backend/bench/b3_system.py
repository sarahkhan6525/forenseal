"""B3: end-to-end measurements with the coordinator, attestors and Go signers.

    cd backend && python -m bench.b3_system      (BENCH_QUICK=1 for a short run)

E1 intake and handover sealing time per committee size
E2 file size
E3 concurrent users
E4 bundle size and offline verify time
E5 attestor down, fork attempt, anchor, key rotation
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

import httpx

from pqcoc import pqsig
from pqcoc.canonical import b64e
from pqcoc.verify import verify

from .common import machine, stats, write_csv

QUICK = bool(os.environ.get("BENCH_QUICK"))
BACKEND = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PW = "bench-pass-1"


class Person:
    def __init__(self, api, username, role):
        self.api, self.username = api, username
        pk, self.sk = pqsig.handler_keygen()
        r = httpx.post(f"{api}/auth/register", timeout=120, json={"username": username, "name": username.title(),
                                                                   "role": role, "password": PW, "public_key": b64e(pk)})
        r.raise_for_status()
        self.h = {"Authorization": f"Bearer {r.json()['token']}"}
        self.http = httpx.Client(timeout=600, headers=self.h)

    def sign(self, d):
        return b64e(pqsig.handler_sign(self.sk, base64.b64decode(d["sign_bytes_b64"])))


class Lab:
    def __init__(self, t, n, base=9700):
        self.t, self.n = t, n
        self.dir = tempfile.mkdtemp(prefix=f"lab-{t}of{n}-")
        self.env = dict(os.environ, PQCOC_DATA=self.dir)
        subprocess.run([sys.executable, "-m", "pqcoc.setup", "--t", str(t), "--n", str(n), "--base-port", str(base),
                        "--operator-approval", "none"], cwd=BACKEND, env=self.env, check=True, capture_output=True)
        self.proc = subprocess.Popen([sys.executable, "-m", "pqcoc.run_all"], cwd=BACKEND, env=self.env,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.api = f"http://127.0.0.1:{base}/api"
        for _ in range(200):
            try:
                if httpx.get(self.api + "/meta", timeout=1).status_code == 200:
                    break
            except Exception:
                time.sleep(0.2)
        self.cfg = json.load(open(os.path.join(self.dir, "config.json")))
        self.genesis = json.load(open(os.path.join(self.dir, "genesis.json")))
        try:
            self._wait_ready()
        except Exception:
            self.close()
            raise
        self.admin = Person(self.api, "alice", "Seizing officer")      # first account = administrator
        self.bob = Person(self.api, "bob", "Forensic analyst")
        self.extra = [Person(self.api, f"user{i}", "Forensic analyst") for i in range(4)]

    def _wait_ready(self, seconds=60):
        """All attestors answer and their signers have a share loaded."""
        end = time.time() + seconds
        while time.time() < end:
            try:
                ok = all((httpx.get(a["url"] + "/health", timeout=1).json().get("signer") or {}).get("loaded")
                         for a in self.cfg["attestors"])
                if ok:
                    return
            except Exception:
                pass
            time.sleep(0.3)
        raise RuntimeError("committee did not become ready")

    def close(self):
        self.proc.terminate()
        self.proc.wait(15)
        shutil.rmtree(self.dir, ignore_errors=True)

    # one intake: returns timings
    def intake(self, p, data: bytes):
        t0 = time.perf_counter()
        h0 = time.perf_counter()
        hashlib.sha3_256(data).digest(); hashlib.sha256(data).digest()        # what the browser does first
        client_hash = (time.perf_counter() - h0) * 1e3
        u0 = time.perf_counter()
        r = p.http.post(f"{self.api}/items/intake", files={"file": ("e.bin", data)}, data={"title": "bench item"})
        r.raise_for_status()
        d = r.json()
        upload = (time.perf_counter() - u0) * 1e3
        s0 = time.perf_counter()
        sig = p.sign(d)
        client_sign = (time.perf_counter() - s0) * 1e3
        q0 = time.perf_counter()
        r = p.http.post(f"{self.api}/drafts/{d['id']}/sign", json={"sig": sig})
        r.raise_for_status()
        seal = (time.perf_counter() - q0) * 1e3
        j = r.json()
        return d["eid"], {"client_hash_ms": client_hash, "upload_and_server_hash_ms": upload, "client_sign_ms": client_sign,
                          "seal_request_ms": seal, "end_to_end_ms": (time.perf_counter() - t0) * 1e3, **(j.get("timing") or {})}

    def handover(self, a, b, eid):
        t0 = time.perf_counter()
        d = a.http.post(f"{self.api}/items/{eid}/transfer", json={"to": b.username, "purpose": "bench"}).json()
        a.http.post(f"{self.api}/drafts/{d['id']}/sign", json={"sig": a.sign(d)}).raise_for_status()
        q0 = time.perf_counter()
        r = b.http.post(f"{self.api}/drafts/{d['id']}/accept", json={"sig": b.sign(d)})
        seal = (time.perf_counter() - q0) * 1e3
        return r, {"seal_request_ms": seal, "end_to_end_ms": (time.perf_counter() - t0) * 1e3, **((r.json() or {}).get("timing") or {})}


def e1_latency():
    rows = []
    runs = 8 if QUICK else 30
    for t, n in ((2, 3), (3, 4), (3, 5), (4, 6)):
        print(f"  E1 {t}-of-{n}")
        lab = Lab(t, n)
        try:
            lab.intake(lab.admin, b"warm-up")
            for i in range(runs):
                eid, tm = lab.intake(lab.admin, os.urandom(1024))
                rows.append({"t": t, "n": n, "operation": "intake", "run": i, **tm})
                r, tm = lab.handover(lab.admin, lab.bob, eid)
                r.raise_for_status()
                rows.append({"t": t, "n": n, "operation": "handover", "run": i, **tm})
        finally:
            lab.close()
    return rows


def e2_filesize(lab):
    rows = []
    sizes = [(1, "1 KB", 2**10), (1, "1 MB", 2**20), (1, "10 MB", 10 * 2**20), (1, "100 MB", 100 * 2**20)]
    if not QUICK:
        sizes.append((1, "500 MB", 500 * 2**20))
    for _, label, size in sizes:
        data = os.urandom(size)
        reps = 5 if size <= 10 * 2**20 else 3
        for i in range(reps):
            _, tm = lab.intake(lab.admin, data)
            rows.append({"size_label": label, "size_bytes": size, "run": i, **tm})
        print(f"  E2 {label}")
        del data
    return rows


def e3_concurrency(lab):
    rows = []
    users = [lab.admin, lab.bob] + lab.extra
    per = 4 if QUICK else 10
    for k in (1, 2, 4, 8, 16):
        lat = []

        def worker(i):
            p = users[i % len(users)]
            out = []
            for _ in range(per):
                _, tm = lab.intake(p, os.urandom(1024))
                out.append(tm["end_to_end_ms"])
            return out

        t0 = time.perf_counter()
        with ThreadPoolExecutor(max_workers=k) as ex:
            for res in ex.map(worker, range(k)):
                lat += res
        wall = time.perf_counter() - t0
        s = stats(lat)
        rows.append({"clients": k, "records": len(lat), "wall_s": wall, "records_per_s": len(lat) / wall,
                     "median_latency_ms": s["median"], "p95_latency_ms": s["p95"]})
        print(f"  E3 {k} clients: {len(lat) / wall:.1f} records/s")
    return rows


def e4_bundle(lab):
    rows = []
    data = os.urandom(4096)
    eid, _ = lab.intake(lab.admin, data)
    holders = [lab.admin, lab.bob]
    length, cur = 1, 0
    targets = [1, 5, 10, 25, 50] + ([] if QUICK else [100])
    for target in targets:
        while length < target:
            r, _ = lab.handover(holders[cur], holders[1 - cur], eid)
            r.raise_for_status()
            cur, length = 1 - cur, length + 1
        b = lab.admin.http.get(f"{lab.api}/items/{eid}/bundle").json()
        raw = json.dumps(b, separators=(",", ":")).encode()
        times = []
        for _ in range(5):
            v0 = time.perf_counter()
            rep = verify(lab.genesis, b, file_bytes=data)
            times.append((time.perf_counter() - v0) * 1e3)
        assert rep["verdict"] == "pass", rep
        rows.append({"chain_length": length, "bundle_bytes": len(raw), "bundle_kib": len(raw) / 1024,
                     "verify_median_ms": stats(times)["median"], "verdict": rep["verdict"]})
        print(f"  E4 chain {length}: {len(raw) / 1024:.0f} KiB, verify {stats(times)['median']:.0f} ms")
    return rows


def e5_cases(lab):
    rows = []
    a, b = lab.admin, lab.bob
    # one attestor down (3 of 4 still available)
    httpx.post(f"{lab.api}/admin/attestors/0/pause", headers=a.h, json={"paused": True}).raise_for_status()
    for i in range(5 if QUICK else 20):
        _, tm = lab.intake(a, os.urandom(1024))
        rows.append({"case": "one attestor offline", "run": i, **tm})
    httpx.post(f"{lab.api}/admin/attestors/0/pause", headers=a.h, json={"paused": False}).raise_for_status()
    # two down: refused
    for aid in (0, 1):
        httpx.post(f"{lab.api}/admin/attestors/{aid}/pause", headers=a.h, json={"paused": True}).raise_for_status()
    for i in range(5):
        d = a.http.post(f"{lab.api}/items/intake", files={"file": ("e.bin", os.urandom(512))}, data={"title": "x"}).json()
        q0 = time.perf_counter()
        r = a.http.post(f"{lab.api}/drafts/{d['id']}/sign", json={"sig": a.sign(d)})
        rows.append({"case": "two attestors offline (refused)", "run": i, "seal_request_ms": (time.perf_counter() - q0) * 1e3,
                     "status": r.status_code})
    for aid in (0, 1):
        httpx.post(f"{lab.api}/admin/attestors/{aid}/pause", headers=a.h, json={"paused": False}).raise_for_status()
    # fork attempt: the second conflicting handover is refused
    for i in range(5):
        eid, _ = lab.intake(a, os.urandom(1024))
        d1 = a.http.post(f"{lab.api}/items/{eid}/transfer", json={"to": "bob", "purpose": "x"}).json()
        d2 = a.http.post(f"{lab.api}/items/{eid}/transfer", json={"to": "user0", "purpose": "x"}).json()
        a.http.post(f"{lab.api}/drafts/{d1['id']}/sign", json={"sig": a.sign(d1)})
        a.http.post(f"{lab.api}/drafts/{d2['id']}/sign", json={"sig": a.sign(d2)})
        b.http.post(f"{lab.api}/drafts/{d1['id']}/accept", json={"sig": b.sign(d1)}).raise_for_status()
        c = lab.extra[0]
        q0 = time.perf_counter()
        r = c.http.post(f"{lab.api}/drafts/{d2['id']}/accept", json={"sig": c.sign(d2)})
        rows.append({"case": "fork attempt (refused)", "run": i, "seal_request_ms": (time.perf_counter() - q0) * 1e3,
                     "status": r.status_code})
    # archive anchor (every attestor stamps with SLH-DSA in parallel)
    for i in range(2 if QUICK else 3):
        lab.intake(a, os.urandom(256))
        q0 = time.perf_counter()
        r = a.http.post(f"{lab.api}/admin/anchor")
        rows.append({"case": "archive anchor (SLH-DSA, all attestors)", "run": i,
                     "seal_request_ms": (time.perf_counter() - q0) * 1e3, "status": r.status_code})
    # key rotation (dealer + handover certificate + share destruction)
    for i in range(2 if QUICK else 3):
        q0 = time.perf_counter()
        r = a.http.post(f"{lab.api}/admin/rotate")
        rows.append({"case": "key-period rotation", "run": i, "seal_request_ms": (time.perf_counter() - q0) * 1e3,
                     "status": r.status_code})
    return rows


def main():
    print("B3 system on", machine().get("cpu"))
    write_csv("b3_e1_latency.csv", e1_latency())
    lab = Lab(3, 4)
    try:
        lab.intake(lab.admin, b"warm-up")
        write_csv("b3_e2_filesize.csv", e2_filesize(lab))
        write_csv("b3_e3_concurrency.csv", e3_concurrency(lab))
        write_csv("b3_e4_bundle.csv", e4_bundle(lab))
        write_csv("b3_e5_cases.csv", e5_cases(lab))
    finally:
        lab.close()


if __name__ == "__main__":
    main()
