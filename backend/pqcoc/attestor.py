"""One attestor of the committee.

Checks each record the coordinator sends and votes on it. Its Go signer only joins
a signing round for records it approved, and it never approves two different next
steps from the same custody state. It keeps its own copy of the log, stamps
anchors with its SLH-DSA key and swaps shares when the key period changes.
Sensitive steps can be set to wait for the operator in /console.

    python -m pqcoc.attestor --id 0
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import socket
import sqlite3
import threading
import time
from datetime import datetime, timezone
from typing import Dict, List, Optional

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from . import merkle, pqsig, rules
from .canonical import b64d, b64e, now_iso, obj_hash, parse_iso
from .config import GENESIS_PATH, attestor_dir, load_config, port_of, share_path
from .console_page import CONSOLE_HTML

POLICY_TITLES = {"court": "Court submission", "release": "Release from the evidence room", "key-change": "Committee key change"}


class AwaitingOperator(Exception):
    """Passed every rule, but this attestor's operator hasn't approved it yet."""


class CheckReq(BaseModel):
    kind: str
    record: dict


class SignReq(BaseModel):
    record_hash: str
    session_id: str
    attempt: int
    signer_ids: List[int]
    peers: Dict[str, str]


class CommitReq(BaseModel):
    kind: str
    record: dict
    seal: dict
    log_index: int


class AnchorReq(BaseModel):
    anchor: dict


class ShareReq(BaseModel):
    period: int
    share: dict


class LoginReq(BaseModel):
    password: str


class DecideReq(BaseModel):
    key: str
    approve: bool
    reason: str = ""


SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS periods (period INTEGER PRIMARY KEY, public_key TEXT);
CREATE TABLE IF NOT EXISTS handlers (handler_id TEXT PRIMARY KEY, public_key TEXT, name TEXT, role TEXT);
CREATE TABLE IF NOT EXISTS titles (eid TEXT PRIMARY KEY, title TEXT, case_id TEXT);
CREATE TABLE IF NOT EXISTS pending (key TEXT PRIMARY KEY, kind TEXT, policy TEXT, summary TEXT, status TEXT,
  reason TEXT, created TEXT, decided TEXT);
CREATE TABLE IF NOT EXISTS history (id INTEGER PRIMARY KEY AUTOINCREMENT, record_hash TEXT, summary TEXT, outcome TEXT,
  reason TEXT, by TEXT, created TEXT, UNIQUE (record_hash, outcome));
CREATE TABLE IF NOT EXISTS items (eid TEXT PRIMARY KEY, holder TEXT, head TEXT, seq INTEGER, digest TEXT);
CREATE TABLE IF NOT EXISTS votes (fork_key TEXT PRIMARY KEY, record_hash TEXT, created TEXT);
CREATE TABLE IF NOT EXISTS approved (record_hash TEXT PRIMARY KEY, kind TEXT, period INTEGER, created TEXT, locked INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS log (idx INTEGER PRIMARY KEY, record_hash TEXT UNIQUE, kind TEXT, period INTEGER);
CREATE TABLE IF NOT EXISTS anchors (idx INTEGER PRIMARY KEY, anchor TEXT, hash TEXT);
"""


class Attestor:
    def __init__(self, attestor_id: int):
        self.cfg = load_config()
        self.id = attestor_id
        self.me = self.cfg["attestors"][attestor_id]
        self.dir = attestor_dir(attestor_id)
        self.lock = threading.RLock()
        self.db = sqlite3.connect(self.dir / "state.db", check_same_thread=False, isolation_level=None)
        self.db.executescript(SCHEMA)
        for col in ("name", "role"):  # databases from older versions
            try:
                self.db.execute(f"ALTER TABLE handlers ADD COLUMN {col} TEXT")
            except sqlite3.OperationalError:
                pass
        key = json.loads((self.dir / "anchor_key.json").read_text())
        self.anchor_sk = b64d(key["secret_key"])
        self.http = httpx.Client(timeout=60, headers={"X-Internal-Token": self.cfg["internal_token"]})
        # This attestor's own signer always runs on the same computer.
        self.signer = f"http://127.0.0.1:{port_of(self.me['signer_url'])}"
        self.policies = set(self.cfg.get("operator_approval", []))
        self.sessions: Dict[str, float] = {}
        self.failed: List[float] = []
        if self.get_meta("period") is None:
            genesis = json.loads(GENESIS_PATH.read_text())
            self.set_meta("period", "1")
            self.db.execute("INSERT INTO periods VALUES (1, ?)", (genesis["committee_public_key"],))

    def get_meta(self, key: str) -> Optional[str]:
        row = self.db.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return row[0] if row else None

    def set_meta(self, key: str, value: str) -> None:
        self.db.execute("INSERT OR REPLACE INTO meta VALUES (?, ?)", (key, value))

    @property
    def period(self) -> int:
        return int(self.get_meta("period"))

    def period_key(self, period: int) -> bytes:
        row = self.db.execute("SELECT public_key FROM periods WHERE period=?", (period,)).fetchone()
        if not row:
            raise rules.RuleError(f"unknown key period {period}")
        return b64d(row[0])

    def handler_keys(self) -> Dict[str, bytes]:
        return {h: b64d(pk) for h, pk in self.db.execute("SELECT handler_id, public_key FROM handlers")}

    def people(self) -> Dict[str, tuple]:
        """Name and role of every certified handler."""
        return {h: (n or h, r or "") for h, n, r in self.db.execute("SELECT handler_id, name, role FROM handlers")}

    def items(self, eids) -> Dict[str, rules.ItemState]:
        out = {}
        for eid in eids:
            row = self.db.execute("SELECT eid, holder, head, seq, digest FROM items WHERE eid=?", (eid,)).fetchone()
            if row:
                out[eid] = rules.ItemState(row[0], row[1], row[2], row[3], json.loads(row[4]))
        return out

    def save_items(self, items: Dict[str, rules.ItemState]) -> None:
        for st in items.values():
            self.db.execute("INSERT OR REPLACE INTO items VALUES (?,?,?,?,?)",
                            (st.eid, st.holder, st.head, st.seq, json.dumps(st.digest)))

    def log_hashes(self, period: Optional[int] = None, exclude_handover=False, limit: Optional[int] = None) -> List[str]:
        q, args = "SELECT record_hash FROM log", []
        conds = []
        if period is not None:
            conds.append("period=?")
            args.append(period)
        if exclude_handover:
            conds.append("kind!='handover'")
        if limit is not None:
            conds.append("idx<?")
            args.append(limit)
        if conds:
            q += " WHERE " + " AND ".join(conds)
        q += " ORDER BY idx"
        return [r[0] for r in self.db.execute(q, args)]

    def log_size(self) -> int:
        return self.db.execute("SELECT COUNT(*) FROM log").fetchone()[0]

    def check(self, kind: str, record: dict) -> str:
        """Check a proposed record and store the vote if it passes."""
        with self.lock:
            rh = rules.record_hash(record)
            if self.db.execute("SELECT 1 FROM log WHERE record_hash=?", (rh,)).fetchone():
                raise rules.RuleError("record is already sealed")
            if kind == "event":
                self._check_event(record)
                self._operator_gate(kind, record, rh)
                self._vote(rules.fork_key(record["body"]), rh,
                           "already signed a different next step for this custody state (fork refused)")
            elif kind == "handler_cert":
                rules.check_handler_cert(record)
                if record["period"] != self.period:
                    raise rules.RuleError("certificate is for a different key period")
                if self.db.execute("SELECT 1 FROM handlers WHERE handler_id=?", (record["handler_id"],)).fetchone():
                    raise rules.RuleError("handler id is already certified")
                self._vote(f"handler:{record['handler_id']}", rh, "already signed a different key for this handler")
            elif kind == "handover":
                self._check_handover(record)
                self._operator_gate(kind, record, rh)
                self._vote(f"handover:{record['from_period']}", rh, "already signed a different handover for this period")
            else:
                raise rules.RuleError(f"unknown record kind {kind}")
            self.db.execute("INSERT OR IGNORE INTO approved (record_hash, kind, period, created) VALUES (?,?,?,?)",
                            (rh, kind, self.period, now_iso()))
            self._history(rh, self.summary(kind, record), "approved", "", "rules checked automatically"
                          if not self.policy_for(kind, record) else "rules checked, operator approved")
            return rh

    def policy_for(self, kind: str, record: dict) -> Optional[str]:
        """The approval policy that makes this record wait for the operator, if any."""
        if kind == "handover":
            return "key-change" if "key-change" in self.policies else None
        if kind != "event" or record["body"]["type"] != "TRANSFER":
            return None
        b, people = record["body"], self.people()
        if "court" in self.policies and people.get(b["to"], ("", ""))[1] == "Court expert":
            return "court"
        if "release" in self.policies and people.get(b["from"], ("", ""))[1] == "Evidence-room officer":
            return "release"
        return None

    @staticmethod
    def approval_key(kind: str, record: dict, rh: str) -> str:
        # Key changes are keyed by "k -> k+1 with this key", not by record hash, because
        # the closing root can change while the operators decide.
        if kind == "handover":
            return "handover:%d:%s" % (record["from_period"], hashlib.sha3_256(record["new_public_key"].encode()).hexdigest()[:16])
        return rh

    def summary(self, kind: str, record: dict) -> dict:
        if kind == "handover":
            return {"title": "Committee key change", "detail": f"Key period {record['from_period']} → {record['to_period']}",
                    "policy": "key-change"}
        if kind == "handler_cert":
            return {"title": "Certify a person's signing key", "detail": f"{record['name']} ({record['role']})"}
        b, people = record["body"], self.people()

        def who(h):
            if not h:
                return None
            n, r = people.get(h, (h, ""))
            return f"{n} ({r})" if r else n

        eid = b["eid"]
        row = self.db.execute("SELECT title, case_id FROM titles WHERE eid=?", (eid,)).fetchone()
        title = (b.get("meta") or {}).get("title") or (row[0] if row else "")
        case = (b.get("meta") or {}).get("case_id") or (row[1] if row else "")
        names = {"INTAKE": "Evidence intake", "TRANSFER": "Handover", "DERIVE": "Extraction"}
        policy = self.policy_for(kind, record)
        return {"title": POLICY_TITLES.get(policy) or names.get(b["type"], b["type"]), "type": b["type"], "item": eid,
                "item_title": title, "case": case, "from": who(b["from"]), "to": who(b["to"]),
                "purpose": (b.get("meta") or {}).get("purpose", ""), "policy": policy}

    def _operator_gate(self, kind: str, record: dict, rh: str) -> None:
        policy = self.policy_for(kind, record)
        if not policy:
            return
        key = self.approval_key(kind, record, rh)
        row = self.db.execute("SELECT status, reason FROM pending WHERE key=?", (key,)).fetchone()
        if row and row[0] == "approved":
            return
        if row and row[0] == "refused":
            raise rules.RuleError(f"refused by this attestor's operator: {row[1] or 'no reason given'}")
        if not row:
            self.db.execute("INSERT INTO pending VALUES (?,?,?,?,?,?,?,NULL)",
                            (key, kind, policy, json.dumps(self.summary(kind, record)), "waiting", "", now_iso()))
        raise AwaitingOperator(f"waiting for the operator's approval ({POLICY_TITLES[policy].lower()})")

    def _history(self, rh: str, summary: dict, outcome: str, reason: str, by: str) -> None:
        self.db.execute("INSERT OR IGNORE INTO history (record_hash, summary, outcome, reason, by, created) VALUES (?,?,?,?,?,?)",
                        (rh, json.dumps(summary), outcome, reason, by, now_iso()))

    def decide(self, key: str, approve: bool, reason: str) -> dict:
        with self.lock:
            row = self.db.execute("SELECT status, summary FROM pending WHERE key=?", (key,)).fetchone()
            if not row:
                raise HTTPException(404, "Nothing with that id is waiting.")
            if row[0] != "waiting":
                raise HTTPException(409, f"Already {row[0]}.")
            status = "approved" if approve else "refused"
            self.db.execute("UPDATE pending SET status=?, reason=?, decided=? WHERE key=?",
                            (status, reason[:300], now_iso(), key))
            self._history(key, json.loads(row[1]), f"operator {status}", reason[:300], "operator")
        threading.Thread(target=self.nudge, daemon=True).start()
        return {"key": key, "status": status}

    def nudge(self) -> None:
        """Ask the coordinator to retry waiting records now."""
        try:
            self.http.post(f"{self.cfg['coordinator_url']}/internal/nudge", timeout=3)
        except Exception:
            pass

    def operator_ok(self, password: str) -> bool:
        path = self.dir / "operator.json"
        if not path.exists():
            return False
        op = json.loads(path.read_text())
        got = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(op["salt"]), op["iterations"]).hex()
        return secrets.compare_digest(got, op["hash"])

    def login(self, password: str) -> str:
        now = time.time()
        self.failed = [t for t in self.failed if now - t < 300]
        if len(self.failed) >= 5:
            raise HTTPException(429, "Too many wrong passwords. Try again in 5 minutes.")
        if not self.operator_ok(password):
            self.failed.append(now)
            raise HTTPException(401, "Wrong operator password.")
        token = secrets.token_urlsafe(24)
        self.sessions[token] = now + 12 * 3600
        return token

    def console_state(self) -> dict:
        h = self.health()
        share = share_path(self.period, self.id)
        coord_ok = False
        try:
            coord_ok = self.http.get(f"{self.cfg['coordinator_url']}/api/meta", timeout=2).status_code == 200
        except Exception:
            pass
        pend = [{"key": k, "kind": kd, "policy": p, "summary": json.loads(sm), "status": st, "reason": r,
                 "created": c, "decided": d}
                for k, kd, p, sm, st, r, c, d in self.db.execute(
                    "SELECT * FROM pending ORDER BY (status='waiting') DESC, created DESC LIMIT 30")]
        hist = [{"record_hash": rh, "summary": json.loads(sm), "outcome": o, "reason": r, "by": b, "created": c}
                for rh, sm, o, r, b, c in self.db.execute(
                    "SELECT record_hash, summary, outcome, reason, by, created FROM history ORDER BY id DESC LIMIT 40")]
        return {**h, "t": self.cfg["t"], "n": self.cfg["n"], "lab_name": self.cfg.get("lab_name", ""),
                "computer": socket.gethostname(), "remote": os.environ.get("PQCOC_OWN_COMPUTER") == "1",
                "address": os.environ.get("PQCOC_ADVERTISE") or "127.0.0.1",
                "share_file": str(share) if share.exists() else None,
                "share_sha256": hashlib.sha256(share.read_bytes()).hexdigest() if share.exists() else None,
                "coordinator": self.cfg["coordinator_url"], "coordinator_online": coord_ok,
                "policies": sorted(self.policies), "pending": pend, "history": hist,
                "anchors": self.db.execute("SELECT COUNT(*) FROM anchors").fetchone()[0]}

    def receive_share(self, period: int, share: dict) -> dict:
        if share.get("id") != self.id:
            raise HTTPException(400, "share is for another attestor")
        path = share_path(period, self.id)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(share))
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return {"ok": True}

    def announce_forever(self, address: str) -> None:
        """On another computer: keep telling the coordinator where we listen."""
        body = {"id": self.id, "url": f"http://{address}:{port_of(self.me['url'])}",
                "signer_url": f"http://{address}:{port_of(self.me['signer_url'])}", "host": socket.gethostname()}
        while True:
            try:
                self.http.post(f"{self.cfg['coordinator_url']}/internal/announce", json=body, timeout=3)
            except Exception:
                pass
            time.sleep(10)

    def _vote(self, fork_key: str, rh: str, refusal: str) -> None:
        """Vote for rh as the only next step for fork_key.

        Once this attestor has signed for a custody state, the vote is locked.
        An unsigned vote (e.g. the record was refused for lack of quorum) can be
        replaced, and the replaced record is never signed here afterwards.
        With 2t - n >= f + 1 two records can't both get t signatures, since the
        two signer sets would share an honest attestor.
        """
        prior = self.db.execute("SELECT record_hash FROM votes WHERE fork_key=?", (fork_key,)).fetchone()
        if prior and prior[0] != rh:
            locked = self.db.execute("SELECT locked FROM approved WHERE record_hash=?", (prior[0],)).fetchone()
            if locked and locked[0]:
                raise rules.RuleError(refusal)
            self.db.execute("DELETE FROM approved WHERE record_hash=?", (prior[0],))
            self.db.execute("DELETE FROM votes WHERE fork_key=?", (fork_key,))
        self.db.execute("INSERT OR IGNORE INTO votes VALUES (?,?,?)", (fork_key, rh, now_iso()))

    def _check_event(self, record: dict) -> None:
        if not isinstance(record, dict) or set(record) != {"body", "consents"}:
            raise rules.RuleError("event record must contain body and consents")
        body = record["body"]
        rules.check_event_shape(body)
        if body["period"] != self.period:
            raise rules.RuleError(f"event names key period {body['period']}, current is {self.period}")
        skew = abs((datetime.now(timezone.utc) - parse_iso(body["time"])).total_seconds())
        if skew > self.cfg["max_clock_skew_seconds"]:
            raise rules.RuleError("event time is too far from the attestor's clock (possible back-dating)")
        rules.check_consents(body, record["consents"], self.handler_keys())
        eids = [body["eid"]] + [p["eid"] for p in body["parents"]]
        rules.check_event_against_state(body, self.items(eids))

    def _check_handover(self, record: dict) -> None:
        rules.check_handover(record)
        if record["from_period"] != self.period:
            raise rules.RuleError("handover must start from the current period")
        mine = self.log_hashes(period=self.period, exclude_handover=True)
        if record["closing_size"] != len(mine) or record["closing_root"] != merkle.root(mine):
            raise rules.RuleError("closing root does not match this attestor's own log")
        path = share_path(record["to_period"], self.id)
        if not path.exists():
            raise rules.RuleError("this attestor has not received its share for the new period")
        share = json.loads(path.read_text())
        if share.get("public_key_b64") != record["new_public_key"] or share.get("t") != record["t"] or share.get("n") != record["n"]:
            raise rules.RuleError("new public key does not match this attestor's new share")

    def sign(self, req: SignReq) -> dict:
        with self.lock:
            row = self.db.execute("SELECT kind FROM approved WHERE record_hash=?", (req.record_hash,)).fetchone()
            if not row:
                raise HTTPException(403, "this attestor did not approve that record (or has since voted for another)")
            # From now on this vote can never be replaced (see _vote).
            self.db.execute("UPDATE approved SET locked=1 WHERE record_hash=?", (req.record_hash,))
        msg = rules.seal_message(row[0], req.record_hash)
        r = self.http.post(f"{self.signer}/sign", json={
            "session_id": req.session_id, "attempt": req.attempt, "signer_ids": req.signer_ids,
            "peers": req.peers, "message_b64": b64e(msg), "context_b64": b64e(rules.SEAL_CONTEXT[row[0]]),
            "timeout_ms": 20000,
        })
        if r.status_code != 200:
            j = r.json()
            # keep message counters from rejected attempts for the benchmarks
            raise HTTPException(r.status_code, j if j.get("error") == "all_tries_rejected" else j.get("error", r.text))
        return r.json()

    def commit(self, req: CommitReq) -> dict:
        with self.lock:
            size = self.log_size()
            if req.log_index < size:
                return {"ok": True, "already": True}
            if req.log_index > size:
                self._catch_up(size, req.log_index)
            self._apply(req.kind, req.record, req.seal, req.log_index)
            return {"ok": True, "log_size": self.log_size(), "period": self.period}

    def _apply(self, kind: str, record: dict, seal: dict, log_index: int) -> None:
        rh = rules.record_hash(record)
        pk = self.period_key(seal["period"])
        if not pqsig.committee_verify(pk, rules.seal_message(kind, rh), b64d(seal["sig"]), rules.SEAL_CONTEXT[kind]):
            raise HTTPException(400, "committee seal does not verify")
        if kind == "event":
            body = record["body"]
            eids = [body["eid"]] + [p["eid"] for p in body["parents"]]
            items = self.items(eids)
            rules.apply_event(body, items)
            self.save_items(items)
            if body["type"] in ("INTAKE", "DERIVE"):
                meta = body.get("meta") or {}
                case = meta.get("case_id", "")
                if not case and body["parents"]:
                    row = self.db.execute("SELECT case_id FROM titles WHERE eid=?", (body["parents"][0]["eid"],)).fetchone()
                    case = row[0] if row else ""
                self.db.execute("INSERT OR REPLACE INTO titles VALUES (?,?,?)", (body["eid"], meta.get("title", ""), case))
        elif kind == "handler_cert":
            self.db.execute("INSERT OR REPLACE INTO handlers VALUES (?,?,?,?)",
                            (record["handler_id"], record["public_key"], record["name"], record["role"]))
        self.db.execute("INSERT INTO log VALUES (?,?,?,?)", (log_index, rh, kind, seal["period"]))
        # A sensitive step can be sealed by other operators' approvals; close it here too.
        self.db.execute("UPDATE pending SET status='sealed', decided=? WHERE key=? AND status='waiting'",
                        (now_iso(), self.approval_key(kind, record, rh)))
        if kind == "handover":
            self._switch_period(record)

    def _switch_period(self, record: dict) -> None:
        new = record["to_period"]
        self.db.execute("INSERT OR REPLACE INTO periods VALUES (?,?)", (new, record["new_public_key"]))
        self.set_meta("period", str(new))
        # Destroy the old share (memory and file), then load the new one.
        try:
            self.http.post(f"{self.signer}/destroy", json={"delete_file": True})
            self.http.post(f"{self.signer}/load", json={"key_path": str(share_path(new, self.id))})
        except httpx.HTTPError:
            pass  # the signer reloads the right share at its next start

    def _catch_up(self, frm: int, to: int) -> None:
        r = self.http.get(f"{self.cfg['coordinator_url']}/internal/log", params={"start": frm, "end": to})
        r.raise_for_status()
        for entry in r.json():
            self._apply(entry["kind"], entry["record"], entry["seal"], entry["log_index"])

    def sign_anchor(self, anchor: dict) -> dict:
        with self.lock:
            rules.check_anchor(anchor)
            if anchor["renews"] is not None:
                raise rules.RuleError("algorithm renewal of anchors is not implemented yet")
            mine = self.log_hashes(limit=anchor["size"])
            if len(mine) != anchor["size"] or merkle.root(mine) != anchor["root"]:
                raise rules.RuleError("anchor root does not match this attestor's own log")
            last = self.db.execute("SELECT idx, hash FROM anchors ORDER BY idx DESC LIMIT 1").fetchone()
            if last and anchor["index"] <= last[0]:
                raise rules.RuleError("anchor index is not new (replay)")
            if last and anchor["index"] == last[0] + 1 and anchor["prev_anchor"] != last[1]:
                raise rules.RuleError("anchor does not continue this attestor's anchor chain")
            if not last and anchor["index"] == 0 and anchor["prev_anchor"] is not None:
                raise rules.RuleError("first anchor cannot have a predecessor")
            sig = pqsig.anchor_sign(self.anchor_sk, rules.anchor_message(anchor))
            self.db.execute("INSERT OR REPLACE INTO anchors VALUES (?,?,?)", (anchor["index"], json.dumps(anchor), obj_hash(anchor)))
            return {"attestor": self.id, "sig": b64e(sig)}

    def health(self) -> dict:
        signer = None
        try:
            signer = self.http.get(f"{self.signer}/health", timeout=2).json()
        except Exception:
            pass
        return {"id": self.id, "name": self.me["name"], "period": self.period, "log_size": self.log_size(),
                "handlers": self.db.execute("SELECT COUNT(*) FROM handlers").fetchone()[0],
                "items": self.db.execute("SELECT COUNT(*) FROM items").fetchone()[0],
                "signer": signer,
                "waiting_for_operator": self.db.execute("SELECT COUNT(*) FROM pending WHERE status='waiting'").fetchone()[0],
                "computer": socket.gethostname()}


def create_app(attestor_id: int) -> FastAPI:
    node = Attestor(attestor_id)
    app = FastAPI(title=f"Forenseal attestor {attestor_id}")

    def internal(x_internal_token: str = Header(default="")):
        if not secrets.compare_digest(x_internal_token, node.cfg["internal_token"]):
            raise HTTPException(401, "internal endpoint")

    def operator(authorization: str = Header(default="")):
        token = authorization.removeprefix("Bearer ").strip()
        if node.sessions.get(token, 0) < time.time():
            raise HTTPException(401, "Sign in to the attestor console.")

    @app.get("/health")
    def health():
        return node.health()

    @app.post("/check", dependencies=[Depends(internal)])
    def check(req: CheckReq):
        try:
            rh = node.check(req.kind, req.record)
            return {"approve": True, "record_hash": rh, "attestor": node.id}
        except AwaitingOperator as e:
            return {"approve": False, "awaiting": True, "reason": str(e), "attestor": node.id}
        except rules.RuleError as e:
            try:
                node._history(rules.record_hash(req.record), node.summary(req.kind, req.record), "refused", str(e), "rules")
            except Exception:
                pass
            return {"approve": False, "reason": str(e), "attestor": node.id}

    @app.post("/sign", dependencies=[Depends(internal)])
    def sign(req: SignReq):
        return node.sign(req)

    @app.post("/commit", dependencies=[Depends(internal)])
    def commit(req: CommitReq):
        return node.commit(req)

    @app.post("/anchor-sign", dependencies=[Depends(internal)])
    def anchor_sign(req: AnchorReq):
        try:
            return node.sign_anchor(req.anchor)
        except rules.RuleError as e:
            raise HTTPException(409, str(e))

    @app.post("/internal/receive-share", dependencies=[Depends(internal)])
    def receive_share(req: ShareReq):
        return node.receive_share(req.period, req.share)

    @app.get("/", response_class=HTMLResponse)
    @app.get("/console", response_class=HTMLResponse)
    def console():
        return HTMLResponse(CONSOLE_HTML, headers={"Cache-Control": "no-store", "X-Frame-Options": "DENY"})

    @app.get("/console/api/whoami")
    def console_whoami():
        return {"id": node.id, "name": node.me["name"], "lab_name": node.cfg.get("lab_name", "")}

    @app.post("/console/api/login")
    def console_login(req: LoginReq):
        return {"token": node.login(req.password), "name": node.me["name"], "id": node.id}

    @app.get("/console/api/state", dependencies=[Depends(operator)])
    def console_state():
        return node.console_state()

    @app.post("/console/api/decide", dependencies=[Depends(operator)])
    def console_decide(req: DecideReq):
        return node.decide(req.key, req.approve, req.reason)

    @app.post("/console/api/logout")
    def console_logout(authorization: str = Header(default="")):
        node.sessions.pop(authorization.removeprefix("Bearer ").strip(), None)
        return {"ok": True}

    advertise = os.environ.get("PQCOC_ADVERTISE")
    if advertise:
        threading.Thread(target=node.announce_forever, args=(advertise,), daemon=True).start()
    return app


def main() -> None:
    import uvicorn
    ap = argparse.ArgumentParser()
    ap.add_argument("--id", type=int, required=True)
    args = ap.parse_args()
    cfg = load_config()
    port = port_of(cfg["attestors"][args.id]["url"])
    host = os.environ.get("PQCOC_BIND", "127.0.0.1")  # 0.0.0.0 when this attestor runs on its own computer
    uvicorn.run(create_app(args.id), host=host, port=port, log_level="warning")


if __name__ == "__main__":
    main()
