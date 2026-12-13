"""End-to-end tests with real signers, attestors and coordinator.

    cd backend && python -m pytest -v

Setup runs in a temp folder on separate ports. Handler keys come from pqcrypto,
the same scheme the browser uses through @noble/post-quantum.
"""

from __future__ import annotations

import base64
import concurrent.futures as cf
import copy
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest

from pqcoc import pqsig, rules
from pqcoc.canonical import b64e, canonical
from pqcoc.verify import verify

BACKEND = Path(__file__).resolve().parent.parent
BASE_PORT = 9500
API = f"http://127.0.0.1:{BASE_PORT}/api"


@pytest.fixture(scope="session")
def env(tmp_path_factory):
    data = tmp_path_factory.mktemp("pqcoc-data")
    e = dict(os.environ, PQCOC_DATA=str(data))
    subprocess.run([sys.executable, "-m", "pqcoc.setup", "--base-port", str(BASE_PORT), "--operator-approval", "none"],
                   cwd=BACKEND, env=e, check=True, capture_output=True)
    proc = subprocess.Popen([sys.executable, "-m", "pqcoc.run_all"], cwd=BACKEND, env=e,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    deadline = time.time() + 40
    while time.time() < deadline:
        try:
            if httpx.get(API + "/meta", timeout=1).status_code == 200:
                break
        except Exception:
            time.sleep(0.5)
    else:
        proc.terminate()
        raise RuntimeError("backend did not start")
    cfg = json.loads((data / "config.json").read_text())
    genesis = json.loads((data / "genesis.json").read_text())
    yield {"data": data, "cfg": cfg, "genesis": genesis}
    proc.terminate()
    proc.wait(10)


class Person:
    def __init__(self, username, role, token, sk):
        self.username, self.role, self.token, self.sk = username, role, token, sk

    @property
    def h(self):
        return {"Authorization": f"Bearer {self.token}"}

    def sign(self, draft):
        return b64e(pqsig.handler_sign(self.sk, base64.b64decode(draft["sign_bytes_b64"])))


def register(username, role):
    pk, sk = pqsig.handler_keygen()
    r = httpx.post(API + "/auth/register", json={"username": username, "name": username.title(), "role": role,
                                                 "password": "secret123", "public_key": b64e(pk)}, timeout=60)
    assert r.status_code == 200, r.text
    return Person(username, role, r.json()["token"], sk)


@pytest.fixture(scope="session")
def people(env):
    return {name: register(name, role) for name, role in [
        ("alice", "Seizing officer"), ("bob", "Forensic analyst"), ("carol", "Evidence-room officer"),
        ("dave", "Court expert"), ("mallory", "Forensic analyst")]}


def intake(p, content=b"disk image bytes", title="Phone image"):
    r = httpx.post(API + "/items/intake", headers=p.h, files={"file": ("phone.img", content)},
                   data={"title": title, "case_id": "CASE-2026-114", "location": "Nagpur"}, timeout=60)
    assert r.status_code == 200, r.text
    d = r.json()
    r = httpx.post(API + f"/drafts/{d['id']}/sign", headers=p.h, json={"sig": p.sign(d)}, timeout=120)
    assert r.status_code == 200, r.text
    return d["eid"]


def start_transfer(sender, eid, receiver):
    r = httpx.post(API + f"/items/{eid}/transfer", headers=sender.h, json={"to": receiver.username, "purpose": "analysis"})
    assert r.status_code == 200, r.text
    d = r.json()
    r = httpx.post(API + f"/drafts/{d['id']}/sign", headers=sender.h, json={"sig": sender.sign(d)})
    assert r.status_code == 200, r.text
    return d


def accept(receiver, d):
    return httpx.post(API + f"/drafts/{d['id']}/accept", headers=receiver.h, json={"sig": receiver.sign(d)}, timeout=120)


def admin(people):
    return people["alice"]  # first registered user is the lab administrator


def pause(people, aid, on=True):
    r = httpx.post(API + f"/admin/attestors/{aid}/pause", headers=admin(people).h, json={"paused": on})
    assert r.status_code == 200


def bundle(p, eid):
    return httpx.get(API + f"/items/{eid}/bundle", headers=p.h).json()


def test_full_custody_flow_and_verifier(env, people):
    a, b = people["alice"], people["bob"]
    eid = intake(a, b"evidence-1")
    d = start_transfer(a, eid, b)
    r = accept(b, d)
    assert r.status_code == 200, r.text
    assert len(r.json()["sealed"]["signers"]) == env["cfg"]["t"]

    item = httpx.get(API + f"/items/{eid}", headers=a.h).json()
    assert item["holder"] == "bob" and [e["type"] for e in item["chain"]] == ["INTAKE", "TRANSFER"]

    rep = verify(env["genesis"], bundle(a, eid), file_bytes=b"evidence-1")
    assert rep["verdict"] == "pass", rep
    status = {c["id"]: c["status"] for c in rep["checks"]}
    assert status["P0"] == status["P1"] == status["P2"] == status["P3"] == "pass"


def test_derived_artifact_provenance(env, people):
    a, b = people["alice"], people["bob"]
    eid = intake(a, b"evidence-2")
    accept(b, start_transfer(a, eid, b))
    r = httpx.post(API + f"/items/{eid}/derive", headers=b.h, files={"file": ("chats.db", b"chat logs")},
                   data={"title": "Chat logs", "tool_name": "Autopsy", "tool_version": "4.21"}, timeout=60)
    assert r.status_code == 200, r.text
    d = r.json()
    r = httpx.post(API + f"/drafts/{d['id']}/sign", headers=b.h, json={"sig": b.sign(d)}, timeout=120)
    assert r.status_code == 200, r.text
    rep = verify(env["genesis"], bundle(b, d["eid"]), file_bytes=b"chat logs")
    assert rep["verdict"] == "pass", rep
    assert {t["eid"] for t in rep["timeline"]} == {eid, d["eid"]}


def test_tampered_file_is_detected(env, people):
    a = people["alice"]
    eid = intake(a, b"original bytes")
    rep = verify(env["genesis"], bundle(a, eid), file_bytes=b"original byteZ")
    assert rep["verdict"] == "fail"
    assert next(c for c in rep["checks"] if c["id"] == "P0")["status"] == "fail"


def test_fork_is_refused_sequential(env, people):
    """P3: two handovers from the same custody state; only the first is sealed."""
    a, c, m = people["alice"], people["carol"], people["mallory"]
    eid = intake(a, b"fork test")
    d1 = start_transfer(a, eid, c)
    d2 = start_transfer(a, eid, m)
    assert accept(c, d1).status_code == 200
    r = accept(m, d2)
    assert r.status_code == 409
    assert "Refused" in r.json()["detail"]


def test_fork_is_refused_concurrent(env, people):
    """P3 under a race: two conflicting handovers submitted at the same time."""
    a, c, m = people["alice"], people["carol"], people["mallory"]
    eid = intake(a, b"race test")
    d1, d2 = start_transfer(a, eid, c), start_transfer(a, eid, m)
    with cf.ThreadPoolExecutor(2) as ex:
        results = list(ex.map(lambda pair: accept(*pair), [(c, d1), (m, d2)]))
    assert sorted(r.status_code for r in results) == [200, 409]


def test_fewer_than_t_attestors_cannot_seal(env, people):
    """P1: with only 2 of 4 attestors available, nothing can be sealed."""
    a, b = people["alice"], people["bob"]
    eid = intake(a, b"quorum test")
    d = start_transfer(a, eid, b)
    pause(people, 2), pause(people, 3)
    try:
        r = accept(b, d)
        assert r.status_code == 409 and "2 of 4" in r.json()["detail"]
    finally:
        pause(people, 2, False), pause(people, 3, False)
    # The refused record was never signed, so a fresh handover can still go through.
    r = accept(b, start_transfer(a, eid, b))
    assert r.status_code == 200, r.text


def test_vote_is_locked_once_signed(env, people):
    """An attestor may change an unsigned vote, but never a vote it has signed."""
    cfg = env["cfg"]
    a, b, c = people["alice"], people["bob"], people["carol"]
    eid = intake(a, b"lock test")
    item = httpx.get(API + f"/items/{eid}", headers=a.h).json()
    now = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")

    def record(to):
        body = {"v": 1, "type": "TRANSFER", "eid": eid, "seq": 1, "prev": item["chain"][-1]["event_hash"],
                "digest": item["digest"], "from": "alice", "to": to.username, "parents": [], "tool": None,
                "meta": {}, "period": item["chain"][-1]["period"], "time": now}
        msg = rules.consent_message(body)
        return {"body": body, "consents": [
            {"handler": "alice", "role": "from", "sig": b64e(pqsig.handler_sign(a.sk, msg))},
            {"handler": to.username, "role": "to", "sig": b64e(pqsig.handler_sign(to.sk, msg))}]}

    x, y = record(b), record(c)
    hdr = {"X-Internal-Token": cfg["internal_token"]}
    att = cfg["attestors"][0]["url"]
    check = lambda rec: httpx.post(att + "/check", json={"kind": "event", "record": rec}, headers=hdr).json()
    assert check(x)["approve"] and check(y)["approve"] and check(x)["approve"]  # unsigned votes can move
    # Take part in signing x (the round itself fails here, but the vote is now locked).
    httpx.post(att + "/sign", headers=hdr, json={"record_hash": rules.record_hash(x), "session_id": "lock",
                                                 "attempt": 0, "signer_ids": [0], "peers": {}})
    r = check(y)
    assert r["approve"] is False and "fork refused" in r["reason"]


def test_one_attestor_down_is_tolerated(env, people):
    """Liveness: 3 of 4 is enough."""
    a, b = people["alice"], people["bob"]
    pause(people, 0)
    try:
        eid = intake(a, b"liveness test")
        assert accept(b, start_transfer(a, eid, b)).status_code == 200
    finally:
        pause(people, 0, False)


def test_attestor_refuses_forged_and_backdated_events(env, people):
    """Attestors check rules themselves, even if the coordinator is hacked."""
    cfg = env["cfg"]
    a, m = people["alice"], people["mallory"]
    eid = intake(a, b"direct attestor test")
    item = httpx.get(API + f"/items/{eid}", headers=a.h).json()
    head = item["chain"][-1]["event_hash"]
    now = datetime.now(timezone.utc).replace(microsecond=0)
    body = {"v": 1, "type": "TRANSFER", "eid": eid, "seq": 1, "prev": head, "digest": item["digest"], "from": "alice",
            "to": "mallory", "parents": [], "tool": None, "meta": {}, "period": 1,
            "time": now.isoformat().replace("+00:00", "Z")}
    msg = rules.consent_message(body)
    forged = {"body": body, "consents": [
        {"handler": "alice", "role": "from", "sig": b64e(pqsig.handler_sign(m.sk, msg))},  # mallory forges alice
        {"handler": "mallory", "role": "to", "sig": b64e(pqsig.handler_sign(m.sk, msg))}]}
    hdr = {"X-Internal-Token": cfg["internal_token"]}
    att = cfg["attestors"][0]["url"]
    r = httpx.post(att + "/check", json={"kind": "event", "record": forged}, headers=hdr).json()
    assert r["approve"] is False and "alice" in r["reason"]

    old = dict(body, time=(now - timedelta(hours=3)).isoformat().replace("+00:00", "Z"))
    backdated = {"body": old, "consents": []}
    r = httpx.post(att + "/check", json={"kind": "event", "record": backdated}, headers=hdr).json()
    assert r["approve"] is False and "back-dating" in r["reason"]


def test_signer_only_signs_what_its_attestor_approved(env, people):
    """A hacked coordinator cannot get arbitrary data signed."""
    cfg = env["cfg"]
    hdr = {"X-Internal-Token": cfg["internal_token"]}
    peers = {str(x["id"]): x["signer_url"] for x in cfg["attestors"]}
    r = httpx.post(cfg["attestors"][0]["url"] + "/sign", headers=hdr, json={
        "record_hash": "ab" * 32, "session_id": "evil", "attempt": 0, "signer_ids": [0, 1, 2], "peers": peers})
    assert r.status_code == 403


def test_tampered_bundles_fail_verification(env, people):
    a, b = people["alice"], people["bob"]
    eid = intake(a, b"bundle tamper")
    accept(b, start_transfer(a, eid, b))
    good = bundle(a, eid)
    assert verify(env["genesis"], good)["verdict"] == "pass"

    def status(bad, cid):
        rep = verify(env["genesis"], bad)
        return rep["verdict"], next(c for c in rep["checks"] if c["id"] == cid)["status"]

    # Rewrite who received the item: the committee seal no longer matches.
    bad = copy.deepcopy(good)
    ev = next(r for r in bad["records"] if r["kind"] == "event" and r["record"]["body"]["type"] == "TRANSFER")
    ev["record"]["body"]["to"] = "mallory"
    assert status(bad, "P1") == ("fail", "fail")

    # Strip the receiver's consent signature.
    bad = copy.deepcopy(good)
    ev = next(r for r in bad["records"] if r["kind"] == "event" and r["record"]["body"]["type"] == "TRANSFER")
    ev["record"]["consents"] = ev["record"]["consents"][:1]
    assert status(bad, "P2")[1] == "fail"

    # Hide the intake record: the history no longer starts properly.
    bad = copy.deepcopy(good)
    bad["records"] = [r for r in bad["records"] if not (r["kind"] == "event" and r["record"]["body"]["type"] == "INTAKE")]
    assert status(bad, "P3")[1] == "fail"


def test_anchor_and_key_rotation(env, people):
    """P5 anchors, then P4: rotate the key, old shares are deleted, old records stay verifiable."""
    a, b = people["alice"], people["bob"]
    eid = intake(a, b"rotation test")

    r = httpx.post(API + "/admin/anchor", headers=a.h, timeout=120)
    assert r.status_code == 200 and r.json()["stamps"] >= env["cfg"]["t"], r.text

    r = httpx.post(API + "/admin/rotate", headers=a.h, timeout=120)
    assert r.status_code == 200, r.text
    assert r.json()["period"] == 2
    time.sleep(1)
    old_shares = list((env["data"] / "keys" / "period-1").glob("share-*.json"))
    assert old_shares == [], "old key shares must be deleted after the handover"

    # New events are sealed with the period-2 key.
    r = accept(b, start_transfer(a, eid, b))
    assert r.status_code == 200, r.text
    assert r.json()["sealed"]["period"] == 2

    rep = verify(env["genesis"], bundle(a, eid), file_bytes=b"rotation test")
    assert rep["verdict"] == "pass", rep
    st = {c["id"]: c for c in rep["checks"]}
    assert st["P4"]["status"] in ("pass", "warning") and "Closed periods checked: [1]" in st["P4"]["details"]
    assert rep["periods"] == [1, 2]


def test_cli_verifier(env, people, tmp_path):
    a = people["alice"]
    eid = intake(a, b"cli test")
    (tmp_path / "b.json").write_text(json.dumps(bundle(a, eid)))
    (tmp_path / "f.bin").write_bytes(b"cli test")
    e = dict(os.environ, PQCOC_DATA=str(env["data"]))
    ok = subprocess.run([sys.executable, "-m", "pqcoc.verify_cli", "--bundle", str(tmp_path / "b.json"),
                         "--file", str(tmp_path / "f.bin")], cwd=BACKEND, env=e, capture_output=True, text=True)
    assert ok.returncode == 0, ok.stdout + ok.stderr
    (tmp_path / "f.bin").write_bytes(b"cli tesT")
    bad = subprocess.run([sys.executable, "-m", "pqcoc.verify_cli", "--bundle", str(tmp_path / "b.json"),
                          "--file", str(tmp_path / "f.bin")], cwd=BACKEND, env=e, capture_output=True, text=True)
    assert bad.returncode == 1 and "FAIL" in bad.stdout


def test_lab_features_report_lookup_access_log(env, people):
    a = people["alice"]
    eid = intake(a, b"report test bytes")
    import hashlib
    sha256 = hashlib.sha256(b"report test bytes").hexdigest()
    hits = httpx.get(API + "/lookup", params={"q": sha256[:16]}, headers=a.h).json()
    assert [h["eid"] for h in hits] == [eid] and hits[0]["matched"] == "SHA-256"
    md5 = hashlib.md5(b"report test bytes").hexdigest()
    assert httpx.get(API + "/lookup", params={"q": md5}, headers=a.h).json()[0]["matched"] == "MD5"
    rep = httpx.get(API + f"/items/{eid}/report", headers=a.h).json()
    assert rep["verification"]["verdict"] == "pass"
    assert rep["item"]["legacy"]["md5"] == md5 and rep["item"]["case_id"] == "CASE-2026-114"
    actions = [x["action"] for x in httpx.get(API + f"/items/{eid}/access", headers=a.h).json()]
    assert "Generated chain-of-custody report" in actions
    stats = httpx.get(API + "/stats", headers=a.h).json()
    assert stats["items"] >= 1 and stats["attestors_up"] >= 3


def test_login_throttling(env, people):
    for _ in range(5):
        assert httpx.post(API + "/auth/login", json={"username": "dave", "password": "wrong"}).status_code == 401
    assert httpx.post(API + "/auth/login", json={"username": "dave", "password": "secret123"}).status_code == 429


def test_role_permissions_and_key_copy(env, people):
    dave, carol, bob = people["dave"], people["carol"], people["bob"]
    r = httpx.post(API + "/items/intake", headers=dave.h, files={"file": ("x.bin", b"x")}, data={"title": "t"})
    assert r.status_code == 403 and "Court expert" in r.json()["detail"]
    eid = intake(people["alice"], b"role test")
    accept(carol, start_transfer(people["alice"], eid, carol))
    r = httpx.post(API + f"/items/{eid}/derive", headers=carol.h, files={"file": ("y.bin", b"y")},
                   data={"title": "t", "tool_name": "x", "tool_version": "1"})
    assert r.status_code == 403
    # Encrypted key copy: only accepted for the caller's own public key.
    me = httpx.get(API + "/me", headers=bob.h).json()
    good = {"username": "bob", "publicKey": me["public_key"], "alg": "ML-DSA-65", "enc": {"ct": "x"}}
    assert httpx.put(API + "/me/key-backup", headers=bob.h, json={"backup": good}).status_code == 200
    assert httpx.get(API + "/me/key-backup", headers=bob.h).json()["publicKey"] == me["public_key"]
    assert httpx.put(API + "/me/key-backup", headers=bob.h, json={"backup": dict(good, username="carol")}).status_code == 400
    assert httpx.get(API + "/me/key-backup", headers=carol.h).status_code == 404


def test_only_the_first_account_is_administrator(env, people):
    pk, _ = pqsig.handler_keygen()
    body = {"username": "eve", "name": "Eve", "password": "secret123", "public_key": b64e(pk)}
    r = httpx.post(API + "/auth/register", json={**body, "role": "Lab administrator"}, timeout=60)
    assert r.status_code == 403
    r = httpx.post(API + "/auth/register", json={**body, "role": "Supreme commander"}, timeout=60)
    assert r.status_code == 400
    assert all("console_url" in a for a in httpx.get(API + "/meta").json()["attestors"])
