"""Coordinator: the API behind the web app.

Prepares records for handlers to sign, sends them to the committee, stores
sealed records and files, exports bundles and runs the verifier. It holds no
signing key.

    python -m pqcoc.coordinator      (or python -m pqcoc.run_all)
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import List, Optional

from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import bundle as bundle_mod
from . import merkle, pqsig, rules, stego
from .canonical import b64d, b64e, canonical, file_digests, legacy_digests, now_iso, parse_iso, sha3
from .committee import Committee, SealPending, SealRefused
from .config import BACKEND_DIR, DATA_DIR, FILES_DIR, GENESIS_PATH, PROJECT_DIR, load_config, share_path
from .db import DB, dumps, loads
from .setup import run_dealer
from .verify import verify as run_verify

ROLES = ["Seizing officer", "Forensic analyst", "Evidence-room officer", "Court expert", "Lab administrator"]
EVIDENCE_TYPES = ["Mobile phone", "Computer disk image", "Memory dump", "Removable media", "CCTV / video",
                  "Network or cloud capture", "Document or export", "Other"]
SESSION_HOURS = 12
# Web app permissions only. The custody guarantees come from the signatures and the committee.
CAN_REGISTER = {"Seizing officer", "Forensic analyst", "Lab administrator"}
CAN_EXTRACT = {"Forensic analyst", "Lab administrator"}
# who may issue marked copies and trace them
CAN_MARK = CAN_EXTRACT
CAN_TRACE = {"Forensic analyst", "Lab administrator", "Court expert"}
MAX_FAILED_LOGINS = 5


class RegisterReq(BaseModel):
    username: str
    name: str
    role: str
    password: str
    public_key: str


class LoginReq(BaseModel):
    username: str
    password: str


class TransferReq(BaseModel):
    to: str
    purpose: str = ""


class SigReq(BaseModel):
    sig: str


class DeclineReq(BaseModel):
    reason: str = ""


class MarkReq(BaseModel):
    to: str
    purpose: str = ""


class CarveReq(BaseModel):
    method: str


class EvalReq(BaseModel):
    repeats: int = 3


class PauseReq(BaseModel):
    paused: bool


class KeyBackupReq(BaseModel):
    backup: dict


class AnnounceReq(BaseModel):
    id: int
    url: str
    signer_url: str
    host: str = ""


def hash_pw(password: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 200_000).hex()


def new_eid() -> str:
    return "EV-" + secrets.token_hex(5).upper()


def draft_view(d: dict) -> dict:
    body = loads(d["body"])
    return {"id": d["id"], "type": d["type"], "eid": d["eid"], "title": d["title"], "status": d["status"],
            "creator": d["creator"], "from": d["from_user"], "to": d["to_user"], "body": body,
            "sign_bytes_b64": b64e(canonical(body)), "consents": loads(d["consents"]) or [],
            "reason": loads(d["reason"]), "created": d["created"], "updated": d["updated"]}


def create_app() -> FastAPI:
    cfg = load_config()
    db = DB()
    committee = Committee(cfg, db)
    genesis = json.loads(GENESIS_PATH.read_text())
    if not db.one("SELECT 1 FROM periods"):
        db.x("INSERT INTO periods VALUES (1, ?, ?, ?, ?, NULL)", (genesis["committee_public_key"], cfg["t"], cfg["n"], now_iso()))
    staging = FILES_DIR / "staging"
    staging.mkdir(parents=True, exist_ok=True)

    app = FastAPI(title="Forenseal coordinator")
    app.add_middleware(CORSMiddleware, allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
                       allow_methods=["*"], allow_headers=["*"])
    lab_name = cfg.get("lab_name", "Digital Forensics Laboratory")
    failed_logins = defaultdict(list)

    @app.middleware("http")
    async def security_headers(request, call_next):
        resp = await call_next(request)
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        if request.url.path.startswith("/api/"):
            resp.headers["Cache-Control"] = "no-store"
        return resp

    def log_access(eid: str, user: dict, action: str) -> None:
        db.x("INSERT INTO access_log (eid, username, action, created) VALUES (?,?,?,?)", (eid, user["username"], action, now_iso()))

    def current_user(authorization: str = Header(default="")) -> dict:
        token = authorization.removeprefix("Bearer ").strip()
        s = db.one("SELECT username, created FROM sessions WHERE token=?", (token,)) if token else None
        if not s:
            raise HTTPException(401, "Please sign in.")
        if datetime.now(timezone.utc) - parse_iso(s["created"]) > timedelta(hours=SESSION_HOURS):
            db.x("DELETE FROM sessions WHERE token=?", (token,))
            raise HTTPException(401, "Your session expired. Please sign in again.")
        return db.one("SELECT * FROM users WHERE username=?", (s["username"],))

    def admin_user(user: dict = Depends(current_user)) -> dict:
        if not user["is_admin"]:
            raise HTTPException(403, "Only the lab administrator can do this.")
        return user

    def internal(x_internal_token: str = Header(default="")):
        if not hmac.compare_digest(x_internal_token, cfg["internal_token"]):
            raise HTTPException(401, "internal endpoint")

    def public_user(u: dict) -> dict:
        return {"username": u["username"], "name": u["name"], "role": u["role"], "is_admin": bool(u["is_admin"]),
                "public_key": u["public_key"]}

    def refused(e: SealRefused):
        return JSONResponse(status_code=409, content={"detail": str(e), "reasons": e.reasons})

    retry_now = threading.Event()

    @app.get("/api/meta")
    def meta():
        return {"t": cfg["t"], "n": cfg["n"], "roles": ROLES, "evidence_types": EVIDENCE_TYPES, "lab_name": lab_name,
                "can_register": sorted(CAN_REGISTER), "can_extract": sorted(CAN_EXTRACT),
                "can_mark": sorted(CAN_MARK), "can_trace": sorted(CAN_TRACE),
                "period": committee.current_period(),
                "has_users": bool(db.one("SELECT 1 FROM users")),
                "attestors": [{"id": a["id"], "name": a["name"], "console_url": a["url"] + "/console"}
                              for a in committee.attestors()]}

    @app.post("/api/auth/register")
    def register(req: RegisterReq):
        username = req.username.strip().lower()
        if not rules.HANDLER_ID.match(username):
            raise HTTPException(400, "Username: 2-32 characters, lowercase letters, digits, dot, dash or underscore.")
        if db.one("SELECT 1 FROM users WHERE username=?", (username,)):
            raise HTTPException(400, "That username is taken.")
        if len(req.password) < 8:
            raise HTTPException(400, "Password must be at least 8 characters.")
        if req.role not in ROLES:
            raise HTTPException(400, "Unknown role.")
        is_admin = 0 if db.one("SELECT 1 FROM users") else 1
        if not is_admin and req.role == "Lab administrator":
            raise HTTPException(403, "This lab already has its administrator. Choose your own role.")
        cert = {"handler_id": username, "name": req.name.strip()[:100], "role": req.role[:60], "alg": pqsig.HANDLER_ALG,
                "public_key": req.public_key, "period": committee.current_period(), "issued_at": now_iso()}
        try:
            rules.check_handler_cert(cert)
        except rules.RuleError as e:
            raise HTTPException(400, str(e))
        try:
            sealed = committee.seal("handler_cert", cert, label=f"Certify {username}")
        except SealRefused as e:
            return refused(e)
        salt = secrets.token_hex(16)
        db.x("INSERT INTO users VALUES (?,?,?,?,?,?,?,?,?)", (username, cert["name"], cert["role"], is_admin,
                                                            hash_pw(req.password, salt), salt, req.public_key,
                                                            sealed["record_hash"], now_iso()))
        token = secrets.token_urlsafe(32)
        db.x("INSERT INTO sessions VALUES (?,?,?)", (token, username, now_iso()))
        return {"token": token, "user": public_user(db.one("SELECT * FROM users WHERE username=?", (username,)))}

    @app.post("/api/auth/login")
    def login(req: LoginReq):
        name = req.username.strip().lower()
        recent = [t for t in failed_logins[name] if time.time() - t < 300]
        failed_logins[name] = recent
        if len(recent) >= MAX_FAILED_LOGINS:
            raise HTTPException(429, "Too many failed attempts. Wait five minutes and try again.")
        u = db.one("SELECT * FROM users WHERE username=?", (name,))
        if not u or not hmac.compare_digest(u["pw_hash"], hash_pw(req.password, u["salt"])):
            failed_logins[name].append(time.time())
            raise HTTPException(401, "Wrong username or password.")
        failed_logins.pop(name, None)
        token = secrets.token_urlsafe(32)
        db.x("INSERT INTO sessions VALUES (?,?,?)", (token, u["username"], now_iso()))
        return {"token": token, "user": public_user(u)}

    @app.post("/api/auth/logout")
    def logout(authorization: str = Header(default="")):
        db.x("DELETE FROM sessions WHERE token=?", (authorization.removeprefix("Bearer ").strip(),))
        return {"ok": True}

    @app.get("/api/me")
    def me(user: dict = Depends(current_user)):
        return public_user(user)

    @app.get("/api/handlers")
    def handlers(user: dict = Depends(current_user)):
        return [public_user(u) for u in db.q("SELECT * FROM users ORDER BY name")]

    def make_body(etype, eid, seq, prev, digest, frm, to, parents, tool, meta_):
        return {"v": 1, "type": etype, "eid": eid, "seq": seq, "prev": prev, "digest": digest, "from": frm, "to": to,
                "parents": parents, "tool": tool, "meta": meta_, "period": committee.current_period(), "time": now_iso()}

    def save_draft(etype, eid, body, creator, frm, to, staged, title):
        did = secrets.token_hex(8)
        db.x("INSERT INTO drafts VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
             (did, etype, eid, dumps(body), creator, frm, to, "awaiting_signature", dumps([]), None, staged, title,
              now_iso(), now_iso()))
        return draft_view(db.one("SELECT * FROM drafts WHERE id=?", (did,)))

    def stage_upload(upload: UploadFile) -> tuple:
        path = staging / secrets.token_hex(8)
        with open(path, "wb") as f:
            shutil.copyfileobj(upload.file, f)
        return str(path), file_digests(str(path))

    @app.post("/api/items/intake")
    def intake(file: UploadFile = File(...), title: str = Form(...), case_id: str = Form(""),
               location: str = Form(""), description: str = Form(""), evidence_type: str = Form("Other"),
               seal_no: str = Form(""), acquisition_tool: str = Form(""), user: dict = Depends(current_user)):
        if user["role"] not in CAN_REGISTER:
            raise HTTPException(403, f"A {user['role']} cannot register new evidence.")
        if evidence_type not in EVIDENCE_TYPES:
            raise HTTPException(400, "Unknown evidence type.")
        staged, digest = stage_upload(file)
        eid = new_eid()
        meta_ = {"title": title[:200], "case_id": case_id[:100], "evidence_type": evidence_type, "location": location[:200],
                 "seal_no": seal_no[:100], "acquisition_tool": acquisition_tool[:200],
                 "description": description[:2000], "file_name": (file.filename or "evidence.bin")[:200]}
        body = make_body("INTAKE", eid, 0, None, digest, None, user["username"], [], None, meta_)
        return save_draft("INTAKE", eid, body, user["username"], None, user["username"], staged, title)

    @app.post("/api/items/{eid}/derive")
    def derive(eid: str, file: UploadFile = File(...), title: str = Form(...), tool_name: str = Form(...),
               tool_version: str = Form(...), description: str = Form(""), extra_parents: str = Form(""),
               user: dict = Depends(current_user)):
        if user["role"] not in CAN_EXTRACT:
            raise HTTPException(403, f"Only forensic analysts record extractions (you are a {user['role']}).")
        parent_ids = [eid] + [p.strip() for p in extra_parents.split(",") if p.strip() and p.strip() != eid]
        parents = []
        for pid in parent_ids:
            item = db.one("SELECT * FROM items WHERE eid=?", (pid,))
            if not item:
                raise HTTPException(404, f"Unknown item {pid}")
            if item["holder"] != user["username"]:
                raise HTTPException(400, f"You do not currently hold {pid}.")
            parents.append({"eid": pid, "event_hash": item["head"]})
        staged, digest = stage_upload(file)
        new = new_eid()
        meta_ = {"title": title[:200], "description": description[:2000], "file_name": (file.filename or "derived.bin")[:200]}
        body = make_body("DERIVE", new, 0, None, digest, None, user["username"], parents,
                         {"name": tool_name[:100], "version": tool_version[:50]}, meta_)
        return save_draft("DERIVE", new, body, user["username"], None, user["username"], staged, title)

    @app.post("/api/items/{eid}/transfer")
    def transfer(eid: str, req: TransferReq, user: dict = Depends(current_user)):
        item = db.one("SELECT * FROM items WHERE eid=?", (eid,))
        if not item:
            raise HTTPException(404, "Unknown item.")
        if item["holder"] != user["username"]:
            raise HTTPException(400, "You are not the current holder of this item.")
        if not db.one("SELECT 1 FROM users WHERE username=?", (req.to,)) or req.to == user["username"]:
            raise HTTPException(400, "Choose another registered person.")
        body = make_body("TRANSFER", eid, item["seq"] + 1, item["head"], loads(item["digest"]), user["username"], req.to,
                         [], None, {"purpose": req.purpose[:500]})
        return save_draft("TRANSFER", eid, body, user["username"], user["username"], req.to, None, item["title"])

    @app.get("/api/drafts")
    def drafts(user: dict = Depends(current_user)):
        rows = db.q("SELECT * FROM drafts WHERE creator=? OR to_user=? ORDER BY created DESC LIMIT 100",
                    (user["username"], user["username"]))
        return [draft_view(d) for d in rows]

    def get_draft(did: str) -> dict:
        d = db.one("SELECT * FROM drafts WHERE id=?", (did,))
        if not d:
            raise HTTPException(404, "Unknown draft.")
        return d

    @app.get("/api/drafts/{did}")
    def draft(did: str, user: dict = Depends(current_user)):
        d = get_draft(did)
        if user["username"] not in (d["creator"], d["to_user"]) and not user["is_admin"]:
            raise HTTPException(403, "This draft belongs to someone else.")
        return draft_view(d)

    def set_status(did, status, consents=None, reason=None):
        d = db.one("SELECT * FROM drafts WHERE id=?", (did,))
        db.x("UPDATE drafts SET status=?, consents=?, reason=?, updated=? WHERE id=?",
             (status, dumps(consents if consents is not None else loads(d["consents"])),
              dumps(reason) if reason is not None else d["reason"], now_iso(), did))

    def check_sig(user: dict, body: dict, sig_b64: str) -> None:
        try:
            ok = pqsig.handler_verify(b64d(user["public_key"]), rules.consent_message(body), b64d(sig_b64))
        except Exception:
            ok = False
        if not ok:
            raise HTTPException(400, "Your signature does not verify with your registered key.")

    def seal_draft(d: dict, consents: list) -> dict:
        body = loads(d["body"])
        record = {"body": body, "consents": consents}
        set_status(d["id"], "sealing", consents)
        try:
            sealed = committee.seal("event", record, label=f"{body['type']} {body['eid']}")
        except SealPending as e:
            # Sensitive step: waits for t operators, then retry_waiting seals it.
            set_status(d["id"], "awaiting_committee", consents, {"message": str(e), "votes": e.votes})
            return {"draft": draft_view(db.one("SELECT * FROM drafts WHERE id=?", (d["id"],))), "pending": True}
        except SealRefused as e:
            set_status(d["id"], "refused", consents, {"message": str(e), "reasons": e.reasons})
            raise
        ehash = rules.event_hash(body)
        if body["type"] in ("INTAKE", "DERIVE"):
            dest = FILES_DIR / f"{body['digest']['sha3_256']}.bin"
            if d["staged_file"] and os.path.exists(d["staged_file"]):
                shutil.move(d["staged_file"], dest)
            db.x("INSERT INTO items VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                 (body["eid"], d["title"], dumps(body["digest"]), body["meta"].get("file_name"), str(dest), body["to"],
                  ehash, 0, dumps([p["eid"] for p in body["parents"]]), body["to"], now_iso()))
            case_id, etype = body["meta"].get("case_id", ""), body["meta"].get("evidence_type", "")
            if body["type"] == "DERIVE":
                parent = db.one("SELECT case_id FROM item_extra WHERE eid=?", (body["parents"][0]["eid"],))
                case_id, etype = (parent["case_id"] if parent else ""), "Extracted file"
            legacy = legacy_digests(str(dest)) if dest.exists() else {"md5": "", "sha1": ""}
            db.x("INSERT OR REPLACE INTO item_extra VALUES (?,?,?,?,?)", (body["eid"], legacy["md5"], legacy["sha1"], case_id, etype))
        else:
            db.x("UPDATE items SET holder=?, head=?, seq=? WHERE eid=?", (body["to"], ehash, body["seq"], body["eid"]))
        set_status(d["id"], "sealed", consents)
        return {"draft": draft_view(db.one("SELECT * FROM drafts WHERE id=?", (d["id"],))),
                "sealed": {"log_index": sealed["idx"], "signers": loads(sealed["seal"])["signers"],
                           "period": sealed["period"], "record_hash": sealed["record_hash"]},
                "timing": committee.timings.get(sealed["record_hash"])}

    @app.post("/api/drafts/{did}/sign")
    def sign_draft(did: str, req: SigReq, user: dict = Depends(current_user)):
        d = get_draft(did)
        if d["creator"] != user["username"] or d["status"] != "awaiting_signature":
            raise HTTPException(400, "This draft is not waiting for your signature.")
        body = loads(d["body"])
        check_sig(user, body, req.sig)
        role = "from" if d["type"] == "TRANSFER" else "to"
        consents = [{"handler": user["username"], "role": role, "sig": req.sig}]
        if d["type"] == "TRANSFER":
            set_status(did, "awaiting_receiver", consents)
            return {"draft": draft_view(db.one("SELECT * FROM drafts WHERE id=?", (did,)))}
        try:
            return seal_draft(d, consents)
        except SealRefused as e:
            return refused(e)

    @app.post("/api/drafts/{did}/accept")
    def accept_draft(did: str, req: SigReq, user: dict = Depends(current_user)):
        d = get_draft(did)
        if d["to_user"] != user["username"] or d["status"] != "awaiting_receiver":
            raise HTTPException(400, "This handover is not waiting for you.")
        body = loads(d["body"])
        check_sig(user, body, req.sig)
        consents = loads(d["consents"]) + [{"handler": user["username"], "role": "to", "sig": req.sig}]
        try:
            return seal_draft(d, consents)
        except SealRefused as e:
            return refused(e)

    @app.post("/api/drafts/{did}/decline")
    def decline_draft(did: str, req: DeclineReq, user: dict = Depends(current_user)):
        d = get_draft(did)
        if user["username"] not in (d["to_user"], d["creator"]) or d["status"] not in ("awaiting_signature", "awaiting_receiver"):
            raise HTTPException(400, "Nothing to decline.")
        set_status(did, "declined", None, {"message": req.reason or "Declined", "by": user["username"]})
        return {"ok": True}

    def item_view(item: dict) -> dict:
        events = db.q("SELECT * FROM sealed WHERE kind='event' AND eid=? ORDER BY idx", (item["eid"],))
        chain = []
        for r in events:
            rec, seal = loads(r["record"]), loads(r["seal"])
            b = rec["body"]
            chain.append({"log_index": r["idx"], "type": b["type"], "seq": b["seq"], "from": b["from"], "to": b["to"],
                          "time": b["time"], "period": seal["period"], "signers": seal["signers"], "meta": b["meta"],
                          "tool": b["tool"], "parents": [p["eid"] for p in b["parents"]],
                          "event_hash": r["event_hash"], "record_hash": r["record_hash"]})
        children = [c["eid"] for c in db.q("SELECT eid, parents FROM items") if item["eid"] in (loads(c["parents"]) or [])]
        extra = db.one("SELECT * FROM item_extra WHERE eid=?", (item["eid"],)) or {}
        return {"eid": item["eid"], "title": item["title"], "digest": loads(item["digest"]), "file_name": item["file_name"],
                "case_id": extra.get("case_id", ""), "evidence_type": extra.get("evidence_type", ""),
                "legacy": {"md5": extra.get("md5", ""), "sha1": extra.get("sha1", "")},
                "intake_meta": chain[0]["meta"] if chain else {},
                "holder": item["holder"], "seq": item["seq"], "parents": loads(item["parents"]), "children": children,
                "created_by": item["created_by"], "created": item["created"], "chain": chain}

    @app.get("/api/items")
    def items(user: dict = Depends(current_user)):
        rows = db.q("SELECT i.*, x.case_id, x.evidence_type FROM items i LEFT JOIN item_extra x ON x.eid=i.eid ORDER BY i.created DESC")
        last = {r["eid"]: r for r in db.q("SELECT eid, MAX(idx) AS idx, record FROM sealed WHERE kind='event' GROUP BY eid")}
        out = []
        for r in rows:
            lr = last.get(r["eid"])
            body = loads(lr["record"])["body"] if lr else {}
            intake_meta = {}
            first = db.one("SELECT record FROM sealed WHERE kind='event' AND eid=? ORDER BY idx LIMIT 1", (r["eid"],))
            if first:
                intake_meta = loads(first["record"])["body"]["meta"]
            out.append({"eid": r["eid"], "title": r["title"], "holder": r["holder"], "seq": r["seq"], "file_name": r["file_name"],
                        "parents": loads(r["parents"]), "created": r["created"], "size": loads(r["digest"])["size"],
                        "case_id": r["case_id"] or "", "evidence_type": r["evidence_type"] or "",
                        "sha256": loads(r["digest"])["sha256"], "created_by": r["created_by"],
                        "seal_no": intake_meta.get("seal_no", ""), "location": intake_meta.get("location", ""),
                        "last_event": body.get("type", ""), "last_time": body.get("time", r["created"]),
                        "last_from": body.get("from")})
        return out

    @app.get("/api/items/{eid}")
    def item(eid: str, user: dict = Depends(current_user)):
        it = db.one("SELECT * FROM items WHERE eid=?", (eid,))
        if not it:
            raise HTTPException(404, "Unknown item.")
        return item_view(it)

    @app.get("/api/items/{eid}/file")
    def item_file(eid: str, user: dict = Depends(current_user)):
        it = db.one("SELECT * FROM items WHERE eid=?", (eid,))
        if not it or not os.path.exists(it["stored_path"]):
            raise HTTPException(404, "File not found.")
        log_access(eid, user, "Downloaded evidence file")
        return FileResponse(it["stored_path"], filename=it["file_name"] or f"{eid}.bin")

    @app.get("/api/items/{eid}/bundle")
    def item_bundle(eid: str, user: dict = Depends(current_user)):
        try:
            b = bundle_mod.export(db, eid)
            log_access(eid, user, "Exported custody bundle")
            return b
        except KeyError:
            raise HTTPException(404, "Unknown item.")

    @app.get("/api/items/{eid}/verify")
    def item_verify(eid: str, user: dict = Depends(current_user)):
        it = db.one("SELECT * FROM items WHERE eid=?", (eid,))
        if not it:
            raise HTTPException(404, "Unknown item.")
        b = bundle_mod.export(db, eid)
        return run_verify(genesis, b, file_digest=file_digests(it["stored_path"]))

    @app.post("/api/verify")
    async def verify_upload(bundle: UploadFile = File(...), evidence: Optional[UploadFile] = File(None),
                            genesis_file: Optional[UploadFile] = File(None)):
        try:
            b = json.loads(await bundle.read())
            g = json.loads(await genesis_file.read()) if genesis_file else genesis
        except ValueError:
            raise HTTPException(400, "The bundle (or genesis) is not valid JSON.")
        data = await evidence.read() if evidence else None
        try:
            return run_verify(g, b, file_bytes=data)
        except Exception as e:  # malformed bundles must produce a clear answer, not a crash
            return {"verdict": "fail", "subject": b.get("subject") if isinstance(b, dict) else None,
                    "checks": [{"id": "FORMAT", "title": "Bundle format", "status": "fail", "details": [f"Unreadable bundle: {e}"]}],
                    "timeline": [], "periods": []}

    @app.get("/api/items/{eid}/access")
    def item_access(eid: str, user: dict = Depends(current_user)):
        return db.q("SELECT username, action, created FROM access_log WHERE eid=? ORDER BY id DESC LIMIT 100", (eid,))

    @app.get("/api/items/{eid}/report")
    def item_report(eid: str, user: dict = Depends(current_user)):
        it = db.one("SELECT * FROM items WHERE eid=?", (eid,))
        if not it:
            raise HTTPException(404, "Unknown item.")
        view = item_view(it)
        people = {u["username"]: {"name": u["name"], "role": u["role"]} for u in db.q("SELECT username, name, role FROM users")}
        b = bundle_mod.export(db, eid)
        report = run_verify(genesis, b, file_digest=file_digests(it["stored_path"]))
        periods = db.q("SELECT period, public_key, started, ended FROM periods ORDER BY period")
        log_access(eid, user, "Generated chain-of-custody report")
        return {"lab_name": lab_name, "generated_at": now_iso(), "generated_by": people.get(user["username"]),
                "item": view, "people": people, "verification": report,
                "committee": {"t": cfg["t"], "n": cfg["n"], "attestors": [a["name"] for a in cfg["attestors"]],
                              "genesis_fingerprint": sha3(b64d(genesis["committee_public_key"])),
                              "periods": [{"period": p["period"], "started": p["started"], "ended": p["ended"],
                                           "key_fingerprint": sha3(b64d(p["public_key"]))} for p in periods]},
                "parents": [item_view(db.one("SELECT * FROM items WHERE eid=?", (p,))) for p in view["parents"]
                            if db.one("SELECT 1 FROM items WHERE eid=?", (p,))]}

    # steganography: hidden-data check, carving, marked copies, tracing
    stego_key = stego.stego_secret(DATA_DIR)
    scan_cache: dict = {}

    def held_item(eid: str, user: dict, action: str) -> dict:
        it = db.one("SELECT * FROM items WHERE eid=?", (eid,))
        if not it:
            raise HTTPException(404, "Unknown item.")
        if user["role"] not in CAN_EXTRACT:
            raise HTTPException(403, f"Only forensic analysts {action} (you are a {user['role']}).")
        if it["holder"] != user["username"]:
            raise HTTPException(400, f"You must hold {eid} to {action}. Ask the current holder to hand it over first.")
        if not os.path.exists(it["stored_path"]):
            raise HTTPException(404, "Evidence file not found.")
        return it

    def stage_bytes(data: bytes) -> tuple:
        path = staging / secrets.token_hex(8)
        path.write_bytes(data)
        return str(path), file_digests(str(path))

    @app.get("/api/items/{eid}/stego-scan")
    def stego_scan(eid: str, user: dict = Depends(current_user)):
        it = db.one("SELECT * FROM items WHERE eid=?", (eid,))
        if not it or not os.path.exists(it["stored_path"]):
            raise HTTPException(404, "Unknown item or file missing.")
        key = loads(it["digest"])["sha3_256"]
        if key not in scan_cache:
            with open(it["stored_path"], "rb") as f:
                scan_cache[key] = stego.analyse(f.read(), stego_key)
        log_access(eid, user, "Ran hidden-data check (steganalysis)")
        return scan_cache[key]

    @app.post("/api/items/{eid}/stego-extract")
    def stego_extract(eid: str, req: CarveReq, user: dict = Depends(current_user)):
        it = held_item(eid, user, "record hidden content")
        with open(it["stored_path"], "rb") as f:
            data = f.read()
        try:
            body_bytes, desc, ext = stego.carve(data, req.method)
        except stego.StegoError as e:
            raise HTTPException(400, str(e))
        staged, digest = stage_bytes(body_bytes)
        new = new_eid()
        title = f"Hidden content carved from {eid}"
        meta_ = {"title": title, "description": desc[:2000], "file_name": f"{eid}-hidden.{ext}",
                 "stego_method": "appended data" if req.method == "trailing" else "least-significant bits",
                 "source_sha256": loads(it["digest"])["sha256"]}
        body = make_body("DERIVE", new, 0, None, digest, None, user["username"], [{"eid": eid, "event_hash": it["head"]}],
                         {"name": "Forenseal hidden-data carver", "version": stego.VERSION}, meta_)
        return save_draft("DERIVE", new, body, user["username"], None, user["username"], staged, title)

    @app.post("/api/items/{eid}/marked-copy")
    def marked_copy(eid: str, req: MarkReq, user: dict = Depends(current_user)):
        it = held_item(eid, user, "issue marked working copies")
        to = db.one("SELECT * FROM users WHERE username=?", (req.to,))
        if not to:
            raise HTTPException(400, "Choose a registered person to issue the copy to.")
        with open(it["stored_path"], "rb") as f:
            data = f.read()
        if stego.extract_mark(data, stego_key):
            raise HTTPException(400, "This item is itself a marked working copy. Issue new copies from the original evidence.")
        release = secrets.token_hex(8)
        src = loads(it["digest"])
        payload = {"v": 1, "r": release, "s": eid, "h": src["sha256"][:16], "to": to["username"],
                   "by": user["username"], "t": now_iso()}
        try:
            marked = stego.embed_mark(data, payload, stego_key)
        except stego.StegoError as e:
            raise HTTPException(400, str(e))
        staged, digest = stage_bytes(marked)
        new = new_eid()
        title = f"Marked working copy of {it['title']} for {to['name']}"[:200]
        base = os.path.splitext(it["file_name"] or eid)[0]
        meta_ = {"title": title, "file_name": f"{base}-copy-{release[:6]}.png",
                 "description": f"Working copy for {to['name']} ({to['role']}). Carries an encrypted Forenseal custody mark "
                                f"(release {release}); the original evidence {eid} is unchanged.",
                 "release_id": release, "issued_to": to["username"], "purpose": req.purpose[:500],
                 "mark": "AES-256-GCM payload, keyed pseudo-random LSB matching, 3x repetition",
                 "source_sha256": src["sha256"]}
        body = make_body("DERIVE", new, 0, None, digest, None, user["username"], [{"eid": eid, "event_hash": it["head"]}],
                         {"name": "Forenseal custody mark", "version": stego.VERSION}, meta_)
        return save_draft("DERIVE", new, body, user["username"], None, user["username"], staged, title)

    @app.post("/api/stego/trace")
    async def stego_trace(file: UploadFile = File(...), user: dict = Depends(current_user)):
        if user["role"] not in CAN_TRACE:
            raise HTTPException(403, f"A {user['role']} cannot trace copies.")
        data = await file.read()
        found = stego.extract_mark(data, stego_key)
        sha256 = hashlib.sha256(data).hexdigest()
        out = {"file_name": file.filename, "size": len(data), "sha256": sha256, "found": bool(found)}
        if not found:
            out["message"] = ("No Forenseal custody mark in this file. Either it was never issued by this lab, or the "
                              "copy was re-encoded (for example saved as JPEG, resized or screenshotted), which destroys the mark.")
            return out
        p = found["payload"]
        out["mark"] = {"release_id": p.get("r"), "source": p.get("s"), "issued_to": p.get("to"), "issued_by": p.get("by"),
                       "issued_at": p.get("t"), "uncertain_bits": found["uncertain_bits"]}
        people = {u["username"]: {"name": u["name"], "role": u["role"]} for u in db.q("SELECT username, name, role FROM users")}
        out["people"] = {k: people.get(k) for k in (p.get("to"), p.get("by")) if k}
        rel = None
        for r in db.q("SELECT * FROM sealed WHERE kind='event' AND record LIKE ?", (f"%{p.get('r')}%",)):
            body = loads(r["record"])["body"]
            if body["type"] == "DERIVE" and body["meta"].get("release_id") == p.get("r"):
                rel = (r, body)
                break
        if not rel:
            out["release"] = None
            out["message"] = ("The mark was written with this lab's key, but no sealed release matches it: the copy was "
                              "prepared and never signed, so it is not an authorised working copy.")
            return out
        r, body = rel
        seal = loads(r["seal"])
        it = db.one("SELECT * FROM items WHERE eid=?", (body["eid"],))
        issued = loads(it["digest"]) if it else body["digest"]
        verification = item_verify(body["eid"], user) if it else None
        out["release"] = {"copy_eid": body["eid"], "source_eid": body["parents"][0]["eid"], "log_index": r["idx"],
                          "period": seal["period"], "signers": seal["signers"], "time": body["time"],
                          "purpose": body["meta"].get("purpose", ""), "issued_sha256": issued["sha256"],
                          "identical": issued["sha256"] == sha256,
                          "verdict": verification["verdict"] if verification else None}
        log_access(body["eid"], user, "Traced a copy back to this release")
        out["message"] = ("This file is exactly the working copy issued in this release." if out["release"]["identical"] else
                          "The custody mark matches this release, but the file differs from the issued copy: it was "
                          "edited or re-saved after release (for example cropped, retouched or metadata changed).")
        return out

    # NIST CFReDS runs use their own temporary 3-of-4 committee (own data and ports),
    # so the lab's evidence and log are never touched.
    eval_dir = DATA_DIR / "evaluation"
    eval_dir.mkdir(exist_ok=True)
    nist_root = PROJECT_DIR / "test-images" / "nist"
    eval_proc = {"p": None, "id": None}
    EVAL_KIND = {"images": "Image", "videos": "Video", "documents": "Document", "audio": "Audio", "archives": "Archive"}
    CAN_RUN_EVAL = {"Lab administrator", "Forensic analyst"}

    def eval_files():
        if not nist_root.exists():
            return []
        out = []
        for p in sorted(nist_root.rglob("*")):
            if p.is_file() and not p.name.startswith("."):
                out.append({"category": EVAL_KIND.get(p.parent.name, p.parent.name.title()), "file": p.name,
                            "bytes": p.stat().st_size})
        return out

    def eval_run(rid: str):
        p = eval_dir / f"{rid}.json"
        if not p.exists():
            return None
        try:
            return json.loads(p.read_text())
        except ValueError:
            return None

    def eval_summary(rid: str, r: dict) -> dict:
        rows = r.get("rows", [])
        med_ = lambda xs: sorted(xs)[len(xs) // 2] if xs else None
        return {"id": rid, "status": r.get("status"), "started": r.get("started"), "finished": r.get("finished"),
                "repeats": r.get("repeats"), "files": len(rows), "total": r.get("total"),
                "median_seal_ms": med_([x["committee_seal_ms"] for x in rows]),
                "median_end_to_end_ms": med_([x["intake_end_to_end_ms"] for x in rows]),
                "verified": sum(1 for x in rows if x.get("verdict") == "pass"),
                "tamper_detected": sum(1 for x in rows if x.get("one_bit_flip_detected"))}

    @app.get("/api/eval")
    def eval_state():
        running = eval_proc["p"] is not None and eval_proc["p"].poll() is None
        runs = []
        for p in sorted(eval_dir.glob("run-*.json")):
            r = eval_run(p.stem)
            if r:
                if r.get("status") == "running" and not (running and eval_proc["id"] == p.stem):
                    r["status"] = "failed"
                    r.setdefault("error", "The evaluation stopped before it finished (server restarted?).")
                runs.append(eval_summary(p.stem, r))
        return {"files": eval_files(), "running": eval_proc["id"] if running else None, "runs": runs,
                "can_run": True,
                "download_hint": "bash scripts/get-nist-images.sh"}

    @app.get("/api/eval/runs/{rid}")
    def eval_get(rid: str):
        if not rid.startswith("run-") or not rid[4:].replace("-", "").isalnum():
            raise HTTPException(404, "Unknown run.")
        r = eval_run(rid)
        if not r:
            raise HTTPException(404, "Unknown run.")
        running = eval_proc["p"] is not None and eval_proc["p"].poll() is None and eval_proc["id"] == rid
        if r.get("status") == "running" and not running:
            r["status"] = "failed"
            r.setdefault("error", "The evaluation stopped before it finished.")
        return {"id": rid, **r}

    @app.post("/api/eval/run")
    def eval_start(req: EvalReq):
        # No account needed since it uses its own committee. One run at a time.
        if eval_proc["p"] is not None and eval_proc["p"].poll() is None:
            raise HTTPException(409, "An evaluation is already running.")
        if not eval_files():
            raise HTTPException(400, "No NIST files found. Download them first:  bash scripts/get-nist-images.sh")
        repeats = max(1, min(10, req.repeats))
        rid = "run-" + datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        out = eval_dir / f"{rid}.json"
        out.write_text(json.dumps({"status": "running", "started": time.time(), "repeats": repeats, "rows": [],
                                   "total": len(eval_files()), "stage": "Starting"}))
        env = dict(os.environ)
        env.pop("PQCOC_DATA", None)
        log = open(eval_dir / f"{rid}.log", "w")
        eval_proc["p"] = subprocess.Popen([sys.executable, "-m", "bench.b5_nist", str(nist_root), "--repeats", str(repeats),
                                           "--json", str(out)], cwd=str(BACKEND_DIR), env=env, stdout=log, stderr=subprocess.STDOUT)
        eval_proc["id"] = rid
        return {"id": rid}

    @app.delete("/api/eval/runs/{rid}")
    def eval_delete(rid: str, user: dict = Depends(current_user)):
        if user["role"] not in CAN_RUN_EVAL and not user["is_admin"]:
            raise HTTPException(403, "Not allowed.")
        if not rid.startswith("run-") or not rid[4:].replace("-", "").isalnum():
            raise HTTPException(404, "Unknown run.")
        if eval_proc["id"] == rid and eval_proc["p"] is not None and eval_proc["p"].poll() is None:
            raise HTTPException(409, "This run is still going.")
        for ext in (".json", ".log"):
            p = eval_dir / f"{rid}{ext}"
            if p.exists() and p.parent == eval_dir:
                p.unlink()
        return {"ok": True}

    formal_dir = PROJECT_DIR / "formal"
    formal_proc = {"p": None, "started": None}
    LEMMA_RE = re.compile(r"^\s*(\w+) \((all-traces|exists-trace)\): (verified|falsified[^(]*|analysis incomplete[^(]*?)\s*\((\d+) steps\)")

    def parse_summary(p: Path) -> dict:
        text = p.read_text(errors="replace") if p.exists() else ""
        lemmas = []
        for line in text.splitlines():
            m = LEMMA_RE.match(line)
            if m:
                lemmas.append({"name": m.group(1), "kind": m.group(2), "result": m.group(3).strip(" -"), "steps": int(m.group(4))})
        t = re.search(r"processing time:\s*([\d.]+)s", text)
        return {"file": p.name.replace("-summary.txt", ""), "lemmas": lemmas, "seconds": float(t.group(1)) if t else None,
                "updated": p.stat().st_mtime if p.exists() else None}

    @app.get("/api/formal")
    def formal_state():
        res = formal_dir / "results"
        main = parse_summary(res / "forenseal-summary.txt")
        variants = [parse_summary(p) for p in sorted(res.glob("v*-summary.txt"))]
        running = formal_proc["p"] is not None and formal_proc["p"].poll() is None
        log = DATA_DIR / "evaluation" / "formal.log"
        tail = log.read_text(errors="replace").splitlines()[-6:] if log.exists() else []
        return {"model": main, "variants": variants, "tamarin": shutil.which("tamarin-prover"),
                "running": running, "started": formal_proc["started"], "log": tail,
                "exit_code": None if running or formal_proc["p"] is None else formal_proc["p"].returncode}

    @app.get("/api/formal/model")
    def formal_model():
        p = formal_dir / "forenseal.spthy"
        if not p.exists():
            raise HTTPException(404, "Model file not found.")
        return {"name": p.name, "text": p.read_text(errors="replace")}

    @app.post("/api/formal/run")
    def formal_run():
        if not shutil.which("tamarin-prover"):
            raise HTTPException(400, "The Tamarin prover is not installed on this computer.")
        if formal_proc["p"] is not None and formal_proc["p"].poll() is None:
            raise HTTPException(409, "The proofs are already running.")
        log = open(DATA_DIR / "evaluation" / "formal.log", "w")
        formal_proc["p"] = subprocess.Popen(["bash", str(formal_dir / "run_proofs.sh")], cwd=str(PROJECT_DIR),
                                            stdout=log, stderr=subprocess.STDOUT)
        formal_proc["started"] = time.time()
        return {"ok": True}

    @app.get("/api/lookup")
    def lookup(q: str, user: dict = Depends(current_user)):
        q = q.strip().lower()
        if len(q) < 4:
            raise HTTPException(400, "Type at least 4 characters.")
        out = []
        rows = db.q("SELECT i.eid, i.title, i.digest, i.holder, x.md5, x.sha1, x.case_id FROM items i LEFT JOIN item_extra x ON x.eid=i.eid")
        for r in rows:
            d = loads(r["digest"])
            fields = {"SHA3-256": d["sha3_256"], "SHA-256": d["sha256"], "MD5": r["md5"] or "", "SHA-1": r["sha1"] or ""}
            hit = next((k for k, v in fields.items() if v and len(q) >= 8 and v.startswith(q)), None)
            if not hit and (q in r["eid"].lower() or (r["case_id"] or "").lower() == q):
                hit = "Item or case number"
            if hit:
                out.append({"eid": r["eid"], "title": r["title"], "holder": r["holder"], "matched": hit, "case_id": r["case_id"] or ""})
        return out[:50]

    @app.get("/api/stats")
    def stats(user: dict = Depends(current_user)):
        me_ = user["username"]
        health = committee.health()
        return {"items": db.one("SELECT COUNT(*) AS c FROM items")["c"],
                "held_by_me": db.one("SELECT COUNT(*) AS c FROM items WHERE holder=?", (me_,))["c"],
                "pending_for_me": db.one("SELECT COUNT(*) AS c FROM drafts WHERE (to_user=? AND status='awaiting_receiver') OR (creator=? AND status='awaiting_signature')", (me_, me_))["c"],
                "sealed": db.one("SELECT COUNT(*) AS c FROM sealed")["c"],
                "refused": db.one("SELECT COUNT(DISTINCT record_hash) AS c FROM decisions WHERE record_hash NOT IN (SELECT record_hash FROM sealed) AND record_hash NOT IN (SELECT record_hash FROM decisions WHERE approve=2)")["c"],
                "awaiting_committee": db.one("SELECT COUNT(*) AS c FROM drafts WHERE status='awaiting_committee'")["c"],
                "cases": db.one("SELECT COUNT(DISTINCT case_id) AS c FROM item_extra WHERE case_id != ''")["c"],
                "attestors_up": sum(1 for a in health if a["online"] and not a["paused"]), "t": cfg["t"], "n": cfg["n"],
                "period": committee.current_period()}

    @app.put("/api/me/key-backup")
    def put_key_backup(req: KeyBackupReq, user: dict = Depends(current_user)):
        """Optional: keep the person's PASSWORD-ENCRYPTED key on the server so they can sign
        from another computer. The server never sees the private key in clear."""
        b = req.backup
        if not isinstance(b, dict) or b.get("username") != user["username"] or b.get("publicKey") != user["public_key"] or "enc" not in b:
            raise HTTPException(400, "This is not an encrypted key backup for your account.")
        db.x("INSERT OR REPLACE INTO key_backups VALUES (?,?,?)", (user["username"], dumps(b), now_iso()))
        return {"ok": True}

    @app.get("/api/me/key-backup")
    def get_key_backup(user: dict = Depends(current_user)):
        row = db.one("SELECT backup FROM key_backups WHERE username=?", (user["username"],))
        if not row:
            raise HTTPException(404, "No key copy stored on the server.")
        return loads(row["backup"])

    @app.get("/api/admin/users")
    def admin_users(user: dict = Depends(admin_user)):
        out = []
        for u in db.q("SELECT * FROM users ORDER BY created"):
            out.append({**public_user(u), "created": u["created"], "cert_hash": u["cert_hash"],
                        "holding": db.one("SELECT COUNT(*) AS c FROM items WHERE holder=?", (u["username"],))["c"],
                        "registered_items": db.one("SELECT COUNT(*) AS c FROM items WHERE created_by=?", (u["username"],))["c"],
                        "server_key_copy": bool(db.one("SELECT 1 FROM key_backups WHERE username=?", (u["username"],))),
                        "last_seen": (db.one("SELECT MAX(created) AS m FROM sessions WHERE username=?", (u["username"],)) or {}).get("m")})
        return out

    @app.get("/api/genesis")
    def get_genesis():
        return genesis

    @app.get("/api/committee")
    def committee_view(user: dict = Depends(current_user)):
        rows = db.q("SELECT * FROM decisions ORDER BY id DESC LIMIT 200")
        grouped, order = {}, []
        for r in rows:
            g = grouped.get(r["record_hash"])
            if not g:
                g = grouped[r["record_hash"]] = {"record_hash": r["record_hash"], "kind": r["kind"], "label": r["label"],
                                                 "time": r["created"], "votes": []}
                order.append(r["record_hash"])
            g["votes"].append({"attestor": r["attestor"], "approve": r["approve"] == 1, "waiting": r["approve"] == 2,
                               "reason": r["reason"]})
        sealed = {r["record_hash"] for r in db.q("SELECT record_hash FROM sealed")}
        decisions = []
        for h in order[:30]:
            g = grouped[h]
            g["votes"].sort(key=lambda v: v["attestor"])
            g["sealed"] = h in sealed
            decisions.append(g)
        anchors = db.q("SELECT idx, anchor, sigs, created FROM anchors ORDER BY idx DESC LIMIT 5")
        return {"t": cfg["t"], "n": cfg["n"], "period": committee.current_period(),
                "periods": db.q("SELECT period, public_key, started, ended FROM periods ORDER BY period"),
                "attestors": committee.health(), "decisions": decisions,
                "operator_approval": cfg.get("operator_approval", []),
                "pending_rotation": (lambda op: {"status": op["status"], "created": op["created"]} if op else None)(
                    db.one("SELECT * FROM pending_ops WHERE kind='rotate'")),
                "log_size": db.one("SELECT COUNT(*) AS c FROM sealed")["c"],
                "anchors": [{"index": a["idx"], "size": loads(a["anchor"])["size"], "root": loads(a["anchor"])["root"],
                             "stamps": len(loads(a["sigs"])), "created": a["created"]} for a in anchors]}

    @app.post("/api/admin/attestors/{aid}/pause")
    def pause(aid: int, req: PauseReq, user: dict = Depends(admin_user)):
        if req.paused:
            db.x("INSERT OR IGNORE INTO paused VALUES (?)", (aid,))
        else:
            db.x("DELETE FROM paused WHERE attestor=?", (aid,))
        return {"paused": sorted(committee.paused())}

    @app.post("/api/admin/anchor")
    def make_anchor(user: dict = Depends(admin_user)):
        try:
            a = committee.anchor()
        except SealRefused as e:
            return refused(e)
        return {"anchor": a["anchor"] if a else None, "stamps": len(a["sigs"]) if a else 0,
                "message": "Anchor created." if a else "Nothing new to anchor."}

    def deliver_new_shares(period: int) -> None:
        """Send new shares to attestors on other computers, then delete the lab's copy."""
        for a in committee.attestors():
            if not a["remote"]:
                continue
            path = share_path(period, a["id"])
            if not path.exists():
                continue
            r = committee.http.post(a["url"] + "/internal/receive-share", headers=committee.headers, timeout=10,
                                    json={"period": period, "share": json.loads(path.read_text())})
            r.raise_for_status()
            path.unlink()

    def try_rotation(k: int, pub: dict) -> dict:
        closing = [r["record_hash"] for r in db.q("SELECT record_hash FROM sealed WHERE period=? AND kind!='handover' ORDER BY idx", (k,))]
        record = {"from_period": k, "to_period": k + 1, "new_public_key": pub["public_key_b64"], "t": cfg["t"],
                  "n": cfg["n"], "closing_root": merkle.root(closing), "closing_size": len(closing), "issued_at": now_iso()}
        committee.seal("handover", record, label=f"Key handover {k} to {k + 1}")
        db.x("UPDATE periods SET ended=? WHERE period=?", (now_iso(), k))
        db.x("INSERT INTO periods VALUES (?,?,?,?,?,NULL)", (k + 1, pub["public_key_b64"], cfg["t"], cfg["n"], now_iso()))
        db.x("DELETE FROM pending_ops WHERE kind='rotate'")
        return {"period": k + 1, "closing_root": record["closing_root"], "closing_size": len(closing)}

    @app.post("/api/admin/rotate")
    def rotate(user: dict = Depends(admin_user)):
        k = committee.current_period()
        op = db.one("SELECT * FROM pending_ops WHERE kind='rotate'")
        if op:
            pub = loads(op["data"])["pub"]
        else:
            pub = run_dealer(cfg["t"], cfg["n"], k + 1)
            try:
                deliver_new_shares(k + 1)
            except Exception as e:
                raise HTTPException(503, f"Could not deliver the new share to an attestor on another computer: {e}")
        try:
            return try_rotation(k, pub)
        except SealPending as e:
            db.x("INSERT OR REPLACE INTO pending_ops VALUES ('rotate', ?, 'waiting', ?)", (dumps({"k": k, "pub": pub}), now_iso()))
            return JSONResponse(status_code=202, content={"pending": True, "detail": str(e), "votes": e.votes})
        except SealRefused as e:
            return refused(e)

    @app.get("/api/log")
    def log(limit: int = 50, user: dict = Depends(current_user)):
        out = []
        for r in db.q("SELECT * FROM sealed ORDER BY idx DESC LIMIT ?", (min(limit, 500),)):
            rec, seal = loads(r["record"]), loads(r["seal"])
            if r["kind"] == "event":
                b = rec["body"]
                label = f"{b['type']} {b['eid']}" + (f" {b['from']} → {b['to']}" if b["from"] else f" by {b['to']}")
            elif r["kind"] == "handler_cert":
                label = f"Certified {rec['handler_id']} ({rec['role']})"
            else:
                label = f"Key handover {rec['from_period']} → {rec['to_period']}"
            out.append({"log_index": r["idx"], "kind": r["kind"], "label": label, "period": seal["period"],
                        "signers": seal["signers"], "record_hash": r["record_hash"], "time": r["created"]})
        return out

    @app.get("/internal/log", dependencies=[Depends(internal)])
    def internal_log(start: int, end: int):
        rows = db.q("SELECT * FROM sealed WHERE idx>=? AND idx<? ORDER BY idx", (start, end))
        return [{"kind": r["kind"], "record": loads(r["record"]), "seal": loads(r["seal"]), "log_index": r["idx"]} for r in rows]

    @app.post("/internal/announce", dependencies=[Depends(internal)])
    def announce(req: AnnounceReq):
        """An attestor running on another computer reports where it listens."""
        if not 0 <= req.id < cfg["n"]:
            raise HTTPException(400, "unknown attestor")
        db.x("INSERT OR REPLACE INTO nodes VALUES (?,?,?,?,?)", (req.id, req.url, req.signer_url, req.host[:100], now_iso()))
        return {"ok": True}

    @app.post("/internal/nudge", dependencies=[Depends(internal)])
    def nudge():
        retry_now.set()
        return {"ok": True}

    def retry_waiting():
        """Seal records that were waiting for attestor operators once enough have approved."""
        while True:
            retry_now.wait(3)
            retry_now.clear()
            for d in db.q("SELECT * FROM drafts WHERE status='awaiting_committee' ORDER BY created"):
                try:
                    seal_draft(d, loads(d["consents"]))
                except Exception:
                    pass  # seal_draft already recorded the refusal on the draft
            op = db.one("SELECT * FROM pending_ops WHERE kind='rotate'")
            if op:
                data = loads(op["data"])
                try:
                    try_rotation(data["k"], data["pub"])
                except SealPending:
                    pass
                except Exception as e:
                    db.x("UPDATE pending_ops SET status=? WHERE kind='rotate'", (f"refused: {e}",))

    threading.Thread(target=retry_waiting, daemon=True).start()

    def auto_anchor():
        minutes = cfg.get("auto_anchor_minutes") or 0
        while minutes > 0:
            time.sleep(minutes * 60)
            try:
                committee.anchor()
            except Exception:
                pass

    threading.Thread(target=auto_anchor, daemon=True).start()

    # Serve the built web app if it exists (npm run build).
    dist = PROJECT_DIR / "web" / "dist"
    if dist.exists():
        app.mount("/", StaticFiles(directory=dist, html=True), name="web")
    return app


def main() -> None:
    import uvicorn
    cfg = load_config()
    # Attestors on other computers must reach the coordinator, so it then listens on the network.
    default = "0.0.0.0" if any(a.get("remote") for a in cfg["attestors"]) else "127.0.0.1"
    host = os.environ.get("PQCOC_HOST", default)
    uvicorn.run(create_app(), host=host, port=cfg["coordinator_port"], log_level="warning")


if __name__ == "__main__":
    main()
