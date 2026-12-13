"""An attestor moved to a second laptop (its own data folder and processes,
on 127.0.0.1), and operator approval."""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest

from pqcoc import pqsig
from pqcoc.canonical import b64e

BACKEND = Path(__file__).resolve().parent.parent
BASE = 9600
API = f"http://127.0.0.1:{BASE}/api"
LOCAL_PW = "Attestor@2026"
KIT_PW = "Kit-Pass-2026"


def wait(url, seconds=40):
    end = time.time() + seconds
    while time.time() < end:
        try:
            if httpx.get(url, timeout=1).status_code == 200:
                return True
        except Exception:
            pass
        time.sleep(0.4)
    return False


@pytest.fixture(scope="module")
def lab(tmp_path_factory):
    root = tmp_path_factory.mktemp("deploy")
    data, kits, nodes = root / "lab", root / "kits", root / "laptop-2"
    e = dict(os.environ, PQCOC_DATA=str(data))
    subprocess.run([sys.executable, "-m", "pqcoc.setup", "--base-port", str(BASE), "--operator-approval", "court,key-change"],
                   cwd=BACKEND, env=e, check=True, capture_output=True)
    r = subprocess.run([sys.executable, "-m", "pqcoc.kit", "3", "--password", KIT_PW, "--out", str(kits)],
                       cwd=BACKEND, env=e, capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    procs = [subprocess.Popen([sys.executable, "-m", "pqcoc.run_all"], cwd=BACKEND, env=e,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)]
    ne = dict(os.environ, PQCOC_NODES_DIR=str(nodes), PQCOC_OPERATOR_PASSWORD=KIT_PW)
    ne.pop("PQCOC_DATA", None)
    procs.append(subprocess.Popen([sys.executable, "-m", "pqcoc.node", str(kits / "attestor-3.pqkit"), "127.0.0.1"],
                                  cwd=BACKEND, env=ne, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    cfg = json.loads((data / "config.json").read_text())
    assert wait(API + "/meta") and wait(cfg["attestors"][3]["url"] + "/health")
    yield {"data": data, "kits": kits, "nodes": nodes / "attestor-3", "cfg": cfg}
    for p in procs:
        p.terminate()
    for p in procs:
        p.wait(10)


class Person:
    def __init__(self, username, token, sk):
        self.username, self.token, self.sk = username, token, sk
        self.h = {"Authorization": f"Bearer {token}"}

    def sign(self, d):
        return b64e(pqsig.handler_sign(self.sk, base64.b64decode(d["sign_bytes_b64"])))


@pytest.fixture(scope="module")
def people(lab):
    out = {}
    for name, role in [("alice", "Seizing officer"), ("bob", "Forensic analyst"), ("dave", "Court expert")]:
        pk, sk = pqsig.handler_keygen()
        r = httpx.post(API + "/auth/register", timeout=60, json={"username": name, "name": name.title(), "role": role,
                                                                  "password": "secret123", "public_key": b64e(pk)})
        assert r.status_code == 200, r.text
        out[name] = Person(name, r.json()["token"], sk)
    return out


def intake(p, content):
    r = httpx.post(API + "/items/intake", headers=p.h, files={"file": ("x.img", content)}, data={"title": "Disk"}, timeout=60)
    d = r.json()
    r = httpx.post(API + f"/drafts/{d['id']}/sign", headers=p.h, json={"sig": p.sign(d)}, timeout=120)
    assert r.status_code == 200, r.text
    return d["eid"], r.json()


def handover(a, b, eid):
    d = httpx.post(API + f"/items/{eid}/transfer", headers=a.h, json={"to": b.username, "purpose": "Court"}).json()
    assert httpx.post(API + f"/drafts/{d['id']}/sign", headers=a.h, json={"sig": a.sign(d)}).status_code == 200
    r = httpx.post(API + f"/drafts/{d['id']}/accept", headers=b.h, json={"sig": b.sign(d)}, timeout=120)
    assert r.status_code == 200, r.text
    return d["id"], r.json()


def console(lab, aid):
    url = lab["cfg"]["attestors"][aid]["url"]
    pw = KIT_PW if aid == 3 else LOCAL_PW
    tok = httpx.post(url + "/console/api/login", json={"password": pw}).json()["token"]
    return url, {"Authorization": f"Bearer {tok}"}


def decide_all(lab, aid, approve, reason=""):
    url, h = console(lab, aid)
    state = httpx.get(url + "/console/api/state", headers=h).json()
    n = 0
    for p in state["pending"]:
        if p["status"] == "waiting":
            r = httpx.post(url + "/console/api/decide", headers=h, json={"key": p["key"], "approve": approve, "reason": reason})
            assert r.status_code == 200, r.text
            n += 1
    return n


def draft_status(p, did, want, seconds=40):
    end = time.time() + seconds
    while time.time() < end:
        d = httpx.get(API + f"/drafts/{did}", headers=p.h).json()
        if d["status"] in want:
            return d
        time.sleep(0.4)
    return d


def pause(people, aid, on):
    assert httpx.post(API + f"/admin/attestors/{aid}/pause", headers=people["alice"].h, json={"paused": on}).status_code == 200


def test_kit_moves_the_share_off_the_lab_computer(lab):
    assert not list((lab["data"] / "keys").glob("period-*/share-3.json")), "lab computer must not keep attestor 3's share"
    assert not (lab["data"] / "attestor-3").exists()
    assert (lab["nodes"] / "keys" / "period-1" / "share-3.json").exists()
    assert (lab["kits"] / "attestor-3.pqkit").read_bytes()[:6] == b"PQKIT1"
    from pqcoc.kit import open_kit
    with pytest.raises(ValueError):
        open_kit((lab["kits"] / "attestor-3.pqkit").read_bytes(), "wrong password")


def test_attestor_on_other_computer_signs(lab, people):
    """With attestor 0 offline, records can only be sealed if the moved attestor 3 takes part."""
    end = time.time() + 30
    while time.time() < end:
        c = httpx.get(API + "/committee", headers=people["alice"].h).json()
        a3 = c["attestors"][3]
        if a3["online"] and a3.get("signer", {}).get("loaded"):
            break
        time.sleep(0.5)
    assert a3["remote"] and a3["online"], a3
    pause(people, 0, True)
    try:
        _, r = intake(people["alice"], b"seized on laptop one")
        assert 3 in r["sealed"]["signers"], r
    finally:
        pause(people, 0, False)


def test_signer_refuses_calls_without_committee_token(lab):
    r = httpx.post(lab["cfg"]["attestors"][0]["signer_url"] + "/sign", json={})
    assert r.status_code == 401


def test_console_login(lab):
    url = lab["cfg"]["attestors"][1]["url"]
    assert httpx.post(url + "/console/api/login", json={"password": "nope-nope"}).status_code == 401
    assert httpx.get(url + "/console/api/state").status_code == 401
    assert "Attestor console" in httpx.get(url + "/console").text


def test_court_submission_waits_for_operators(lab, people):
    a, d = people["alice"], people["dave"]
    eid, _ = intake(a, b"phone for court")
    did, r = handover(a, d, eid)
    assert r.get("pending") and r["draft"]["status"] == "awaiting_committee"
    assert decide_all(lab, 0, True) == 1
    assert decide_all(lab, 3, True) == 1          # the operator on the other laptop
    time.sleep(2)
    assert draft_status(d, did, {"sealed"}, 3)["status"] == "awaiting_committee", "2 of 3 approvals must not seal"
    assert decide_all(lab, 1, True) == 1
    final = draft_status(d, did, {"sealed", "refused"})
    assert final["status"] == "sealed", final
    item = httpx.get(API + f"/items/{eid}", headers=d.h).json()
    assert item["holder"] == "dave"
    time.sleep(1)
    url, h = console(lab, 2)   # this operator never voted: the request is closed, not left waiting
    st = httpx.get(url + "/console/api/state", headers=h).json()
    assert not [p for p in st["pending"] if p["status"] == "waiting" and p["summary"]["item"] == eid]


def test_operators_can_refuse(lab, people):
    a, d = people["alice"], people["dave"]
    eid, _ = intake(a, b"second phone")
    did, r = handover(a, d, eid)
    assert r.get("pending")
    decide_all(lab, 0, False, "seal number on the bag does not match the form")
    decide_all(lab, 1, False, "same concern")
    final = draft_status(d, did, {"sealed", "refused"})
    assert final["status"] == "refused", final
    assert "refused by this attestor's operator" in json.dumps(final["reason"])


def test_routine_handover_is_automatic(lab, people):
    eid, _ = intake(people["alice"], b"routine")
    _, r = handover(people["alice"], people["bob"], eid)
    assert "sealed" in r, r


def test_key_change_delivers_new_share_to_other_computer(lab, people):
    r = httpx.post(API + "/admin/rotate", headers=people["alice"].h, timeout=120)
    assert r.status_code == 202 and r.json()["pending"], r.text
    assert not (lab["data"] / "keys" / "period-2" / "share-3.json").exists(), "delivered share must not stay on the lab computer"
    assert (lab["nodes"] / "keys" / "period-2" / "share-3.json").exists()
    for aid in (0, 1, 3):
        decide_all(lab, aid, True)
    end = time.time() + 40
    while time.time() < end:
        if httpx.get(API + "/committee", headers=people["alice"].h).json()["period"] == 2:
            break
        time.sleep(0.5)
    assert httpx.get(API + "/committee", headers=people["alice"].h).json()["period"] == 2
    time.sleep(1)
    assert not (lab["nodes"] / "keys" / "period-1" / "share-3.json").exists(), "old share destroyed on the other laptop"
    pause(people, 0, True)
    try:
        _, r = intake(people["alice"], b"after the key change")
        assert r["sealed"]["period"] == 2 and 3 in r["sealed"]["signers"]
    finally:
        pause(people, 0, False)
