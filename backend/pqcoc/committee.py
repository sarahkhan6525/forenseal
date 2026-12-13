"""Run one record through the committee (Committee.seal).

Every attestor checks it and votes; with fewer than t approvals nothing is
signed. Otherwise t approvers sign through their Go signers (a new attempt on
rejection, other approvers if one fails), the result is checked as an ordinary
ML-DSA-44 signature, and the record goes to the log and to every attestor.
A lock keeps the log order the same everywhere.
"""

from __future__ import annotations

import itertools
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, List, Optional

import httpx

from . import pqsig, rules
from .canonical import b64d, b64e, now_iso, obj_hash
from . import merkle
from .db import DB, dumps, loads


class SealRefused(Exception):
    def __init__(self, message: str, reasons: List[dict]):
        super().__init__(message)
        self.reasons = reasons


class SealPending(SealRefused):
    """Rules passed, but too many attestors are still waiting for their operator."""

    def __init__(self, message: str, votes: List[dict]):
        super().__init__(message, [v for v in votes if v["state"] == "refused"])
        self.votes = votes


class Committee:
    def __init__(self, cfg: dict, db: DB):
        self.cfg, self.db = cfg, db
        self.t, self.n = cfg["t"], cfg["n"]
        self.lock = threading.Lock()
        self.http = httpx.Client(timeout=httpx.Timeout(30, connect=3))
        self.pool = ThreadPoolExecutor(max_workers=12)
        self.headers = {"X-Internal-Token": cfg["internal_token"]}
        # Per-record timing breakdown of the last seals (used by the benchmarks).
        self.timings: Dict[str, dict] = {}

    def paused(self) -> set:
        return {r["attestor"] for r in self.db.q("SELECT attestor FROM paused")}

    def current_period(self) -> int:
        return self.db.one("SELECT MAX(period) AS p FROM periods")["p"]

    def period_key(self, period: int) -> bytes:
        return b64d(self.db.one("SELECT public_key FROM periods WHERE period=?", (period,))["public_key"])

    def attestors(self) -> List[dict]:
        """Attestors with their current address (announced if they run on another computer)."""
        known = {r["attestor"]: r for r in self.db.q("SELECT * FROM nodes")}
        out = []
        for a in self.cfg["attestors"]:
            a = dict(a)
            n = known.get(a["id"])
            if n:
                a.update(url=n["url"], signer_url=n["signer_url"], host=n["host"], seen=n["updated"])
            a["remote"] = bool(a.get("remote"))
            out.append(a)
        return out

    def attestor(self, aid: int) -> dict:
        return self.attestors()[aid]

    def _post(self, attestor: dict, path: str, body: dict, timeout: float = 30) -> httpx.Response:
        return self.http.post(attestor["url"] + path, json=body, headers=self.headers, timeout=timeout)

    def health(self) -> List[dict]:
        paused = self.paused()

        def one(a):
            info = {"id": a["id"], "name": a["name"], "online": False, "paused": a["id"] in paused,
                    "remote": a["remote"], "address": a["url"].split("//")[1].rsplit(":", 1)[0],
                    "console_url": a["url"] + "/console", "host": a.get("host")}
            try:
                info.update(self.http.get(a["url"] + "/health", timeout=2).json())
                info["online"] = True
            except Exception:
                pass
            return info

        return list(self.pool.map(one, self.attestors()))

    def seal(self, kind: str, record: dict, label: str = "") -> dict:
        with self.lock:
            rh = rules.record_hash(record)
            existing = self.db.one("SELECT * FROM sealed WHERE record_hash=?", (rh,))
            if existing:
                return existing
            period = self.current_period()
            t0 = time.perf_counter()
            approvals, reasons, votes = self._collect_votes(kind, record, rh, label)
            t1 = time.perf_counter()
            waiting = [v for v in votes if v["state"] == "waiting"]
            if len(approvals) < self.t and len(approvals) + len(waiting) >= self.t:
                raise SealPending(
                    f"Waiting for attestor operators: {len(approvals)} of {self.t} approvals so far.", votes)
            if len(approvals) < self.t:
                raise SealRefused(
                    f"Refused: {len(approvals)} of {self.n} attestors approved, {self.t} needed.", reasons)
            sig, signers, stats = self._threshold_sign(rh, approvals)
            t2 = time.perf_counter()
            msg = rules.seal_message(kind, rh)
            if not pqsig.committee_verify(self.period_key(period), msg, sig, rules.SEAL_CONTEXT[kind]):
                raise SealRefused("Combined signature did not verify.", reasons)
            t3 = time.perf_counter()
            seal = {"period": period, "signers": sorted(signers), "alg": pqsig.COMMITTEE_ALG, "sig": b64e(sig)}
            idx = (self.db.one("SELECT MAX(idx) AS m FROM sealed")["m"])
            idx = 0 if idx is None else idx + 1
            eid = record["body"]["eid"] if kind == "event" else None
            ehash = rules.event_hash(record["body"]) if kind == "event" else None
            self.db.x("INSERT INTO sealed VALUES (?,?,?,?,?,?,?,?,?)",
                      (idx, kind, rh, dumps(record), dumps(seal), period, eid, ehash, now_iso()))
            self._broadcast_commit(kind, record, seal, idx)
            t4 = time.perf_counter()
            self.timings[rh] = {"votes_ms": (t1 - t0) * 1e3, "threshold_sign_ms": (t2 - t1) * 1e3,
                                "verify_ms": (t3 - t2) * 1e3, "commit_ms": (t4 - t3) * 1e3, "total_ms": (t4 - t0) * 1e3,
                                "t": self.t, "n": self.n, **stats}
            if len(self.timings) > 500:
                self.timings.pop(next(iter(self.timings)))
            return self.db.one("SELECT * FROM sealed WHERE idx=?", (idx,))

    def _collect_votes(self, kind, record, rh, label):
        paused = self.paused()

        def ask(a):
            if a["id"] in paused:
                return a["id"], "refused", "attestor is offline (paused for the demo)"
            try:
                r = self._post(a, "/check", {"kind": kind, "record": record}, timeout=10).json()
                state = "approved" if r["approve"] else "waiting" if r.get("awaiting") else "refused"
                return a["id"], state, r.get("reason", "")
            except Exception as e:
                return a["id"], "refused", f"unreachable ({type(e).__name__})"

        results = list(self.pool.map(ask, self.attestors()))
        approvals, reasons, votes = [], [], []
        # Keep only the latest round of votes for a record that is retried.
        self.db.x("DELETE FROM decisions WHERE record_hash=?", (rh,))
        for aid, state, reason in results:
            code = {"refused": 0, "approved": 1, "waiting": 2}[state]
            self.db.x("INSERT INTO decisions (record_hash, kind, label, attestor, approve, reason, created) VALUES (?,?,?,?,?,?,?)",
                      (rh, kind, label, aid, code, reason, now_iso()))
            name = self.cfg["attestors"][aid]["name"]
            votes.append({"attestor": aid, "name": name, "state": state, "reason": reason})
            if state == "approved":
                approvals.append(aid)
            else:
                reasons.append({"attestor": aid, "name": name, "reason": reason})
        return approvals, reasons, votes

    def _threshold_sign(self, rh: str, approvals: List[int]):
        current = self.attestors()
        peers = {str(a["id"]): a["signer_url"] for a in current}
        last_error = "signing failed"
        attempts, msgs, nbytes = 0, 0, 0

        def count(resps):
            nonlocal msgs, nbytes
            for r in resps:
                if isinstance(r, httpx.Response):
                    try:
                        j = r.json()
                        j = j.get("detail", j) if isinstance(j.get("detail"), dict) else j
                        msgs += int(j.get("messages_sent", 0))
                        nbytes += int(j.get("bytes_sent", 0))
                    except Exception:
                        pass

        for signers in itertools.combinations(sorted(approvals), self.t):
            for attempt in range(48):
                body = {"record_hash": rh, "session_id": rh[:24], "attempt": attempt,
                        "signer_ids": list(signers), "peers": peers}

                def call(aid):
                    try:
                        return self._post(current[aid], "/sign", body, timeout=40)
                    except Exception as e:
                        return e

                resps = list(self.pool.map(call, signers))
                attempts += 1
                count(resps)
                if all(isinstance(r, httpx.Response) and r.status_code == 200 for r in resps):
                    sigs = {r.json()["signature_b64"] for r in resps}
                    if len(sigs) == 1:
                        return b64d(sigs.pop()), list(signers), {"attempts": attempts, "messages": msgs, "bytes": nbytes}
                    last_error = "signers returned different signatures"
                    break
                if any(isinstance(r, httpx.Response) and r.status_code == 409 and "all_tries_rejected" in r.text for r in resps):
                    continue  # normal for lattice signatures: retry with a fresh attempt
                last_error = "; ".join(
                    (r.text[:120] if isinstance(r, httpx.Response) else type(r).__name__) for r in resps)
                break  # a signer failed: try another set of approvers
        raise SealRefused(f"Threshold signing failed: {last_error}", [])

    def _broadcast_commit(self, kind, record, seal, idx):
        paused = self.paused()

        def send(a):
            if a["id"] in paused:
                return
            try:
                self._post(a, "/commit", {"kind": kind, "record": record, "seal": seal, "log_index": idx}, timeout=20)
            except Exception:
                pass  # the attestor catches up from /internal/log on its next commit

        list(self.pool.map(send, self.attestors()))

    def anchor(self) -> Optional[dict]:
        with self.lock:
            hashes = [r["record_hash"] for r in self.db.q("SELECT record_hash FROM sealed ORDER BY idx")]
            last = self.db.one("SELECT * FROM anchors ORDER BY idx DESC LIMIT 1")
            if last and loads(last["anchor"])["size"] == len(hashes):
                return None  # nothing new to anchor
            anchor = {"index": 0 if not last else last["idx"] + 1, "root": merkle.root(hashes), "size": len(hashes),
                      "prev_anchor": last["hash"] if last else None, "alg": pqsig.ANCHOR_ALG,
                      "issued_at": now_iso(), "renews": None}
            paused = self.paused()

            def ask(a):
                if a["id"] in paused:
                    return None
                try:
                    r = self._post(a, "/anchor-sign", {"anchor": anchor}, timeout=60)
                    return r.json() if r.status_code == 200 else None
                except Exception:
                    return None

            sigs = [s for s in self.pool.map(ask, self.attestors()) if s]
            if len(sigs) < self.t:
                raise SealRefused(f"Only {len(sigs)} attestors stamped the anchor, {self.t} needed.", [])
            self.db.x("INSERT INTO anchors VALUES (?,?,?,?,?)",
                      (anchor["index"], dumps(anchor), dumps(sigs), obj_hash(anchor), now_iso()))
            return {"anchor": anchor, "sigs": sigs}
