"""Custody marks and the hidden-data check.

Unit tests use a photo-like JPEG. The end-to-end tests run the real backend: an
analyst issues a marked copy, a court expert traces it, and hidden data in a
seized picture is carved into a sealed extracted file.
"""

from __future__ import annotations

import base64
import io
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import httpx
import numpy as np
import pytest
from PIL import Image

from pqcoc import pqsig, stego
from pqcoc.canonical import b64e

BACKEND = Path(__file__).resolve().parent.parent
BASE = 9700
API = f"http://127.0.0.1:{BASE}/api"
SECRET_TEXT = (b"Meet at the ATM vestibule at 21:40. Skimmer pins are in the blue folder. " * 40)[:2500]


def photo(seed=7, w=640, h=480) -> bytes:
    """A photo-like JPEG: gradients, a few shapes, sensor noise, JPEG compression."""
    rng = np.random.default_rng(seed)
    y, x = np.mgrid[0:h, 0:w].astype(float)
    img = np.stack([120 + 80 * np.sin(x / 90 + seed) * np.cos(y / 70),
                    110 + 70 * np.cos(x / 60) + 30 * np.sin(y / 40),
                    100 + 60 * np.sin((x + y) / 110)], axis=-1)
    for _ in range(12):
        cx, cy, r = rng.integers(0, w), rng.integers(0, h), rng.integers(20, 90)
        img[(x - cx) ** 2 + (y - cy) ** 2 < r * r] += rng.normal(0, 40, 3)
    img += rng.normal(0, 4, img.shape)
    buf = io.BytesIO()
    Image.fromarray(np.clip(img, 0, 255).astype(np.uint8)).save(buf, "JPEG", quality=90)
    return buf.getvalue()


def as_png(data: bytes) -> bytes:
    buf = io.BytesIO()
    Image.open(io.BytesIO(data)).save(buf, "PNG")
    return buf.getvalue()


def test_custody_mark_round_trip_and_key():
    secret = os.urandom(32)
    payload = {"v": 1, "r": "0123456789abcdef", "s": "EV-1", "to": "anita", "by": "priya", "t": "2026-10-23T00:00:00Z"}
    marked = stego.embed_mark(photo(), payload, secret)
    assert Image.open(io.BytesIO(marked)).format == "PNG"
    got = stego.extract_mark(marked, secret)
    assert got and got["payload"] == payload and got["uncertain_bits"] == 0
    assert stego.extract_mark(marked, os.urandom(32)) is None, "wrong key must not read the mark"
    assert stego.extract_mark(as_png(photo()), secret) is None, "clean image has no mark"


def test_custody_mark_is_invisible_and_sparse():
    src = np.array(Image.open(io.BytesIO(photo())).convert("RGB")).astype(int)
    out = np.array(Image.open(io.BytesIO(stego.embed_mark(photo(), {"r": "x" * 16}, os.urandom(32))))).astype(int)
    diff = np.abs(out - src)
    assert diff.max() <= 1, "LSB matching changes a sample by at most 1"
    assert np.count_nonzero(diff) / diff.size < stego.MAX_RATE
    psnr = 10 * np.log10(255 ** 2 / max(1e-9, float(np.mean((out - src) ** 2))))
    assert psnr > 55


def test_mark_survives_small_retouch_by_majority_vote():
    secret = os.urandom(32)
    marked = stego.embed_mark(photo(), {"r": "abcdabcdabcdabcd"}, secret)
    arr = np.array(Image.open(io.BytesIO(marked)))
    arr[200:230, 300:340] = 255 - arr[200:230, 300:340]      # a small retouched patch
    buf = io.BytesIO()
    Image.fromarray(arr).save(buf, "PNG")
    assert stego.extract_mark(buf.getvalue(), secret)["payload"]["r"] == "abcdabcdabcdabcd"


def test_mark_is_destroyed_by_jpeg_reencode():
    secret = os.urandom(32)
    marked = stego.embed_mark(photo(), {"r": "abcdabcdabcdabcd"}, secret)
    buf = io.BytesIO()
    Image.open(io.BytesIO(marked)).save(buf, "JPEG", quality=95)
    assert stego.extract_mark(buf.getvalue(), secret) is None


def test_mark_refuses_tiny_images():
    buf = io.BytesIO()
    Image.new("RGB", (60, 60), (90, 90, 90)).save(buf, "PNG")
    with pytest.raises(stego.StegoError):
        stego.embed_mark(buf.getvalue(), {"r": "x" * 16}, os.urandom(32))


def test_clean_photo_is_clean():
    for seed in (1, 2, 3):
        rep = stego.analyse(as_png(photo(seed)), os.urandom(32))
        assert rep["verdict"] == "clean", rep["findings"]
        assert rep["rs"]["mean"] < 0.08
    assert stego.analyse(photo(), os.urandom(32))["verdict"] == "clean"


def test_marked_copy_reports_only_the_custody_mark():
    secret = os.urandom(32)
    rep = stego.analyse(stego.embed_mark(photo(), {"r": "abcdabcdabcdabcd", "s": "EV-9", "to": "anita"}, secret), secret)
    assert rep["verdict"] == "custody_mark", rep["findings"]


@pytest.mark.parametrize("payload", [SECRET_TEXT, SECRET_TEXT[:100], os.urandom(12000)])
def test_detects_and_carves_lsb_hiding(payload):
    suspect = stego.hide_sequential(photo(), payload)
    rep = stego.analyse(suspect, os.urandom(32))
    assert rep["verdict"] == "hidden_data", rep["findings"]
    assert "lsb" in rep["carvable"]
    body, desc, _ = stego.carve(suspect, "lsb")
    assert body == payload, desc


def test_detects_spread_lsb_replacement():
    arr = np.array(Image.open(io.BytesIO(photo())).convert("RGB"))
    flat = arr.reshape(-1).copy()
    rng = np.random.default_rng(5)
    sel = rng.random(flat.size) < 0.5
    flat[sel] = (flat[sel] & 0xFE) | rng.integers(0, 2, int(sel.sum())).astype(np.uint8)
    buf = io.BytesIO()
    Image.fromarray(flat.reshape(arr.shape)).save(buf, "PNG")
    rep = stego.analyse(buf.getvalue())
    assert rep["verdict"] == "hidden_data" and rep["rs"]["mean"] > 0.2


def test_detects_and_carves_appended_archive():
    archive = b"PK\x03\x04" + os.urandom(4000)
    suspect = stego.append_file(photo(), archive)
    rep = stego.analyse(suspect)
    assert rep["verdict"] == "hidden_data" and rep["trailing"]["kind"].startswith("ZIP")
    body, _, ext = stego.carve(suspect, "trailing")
    assert body == archive and ext == "zip"
    png = stego.append_file(as_png(photo()), b"%PDF-1.7 hidden")
    assert stego.analyse(png)["trailing"]["kind"] == "PDF document"


def test_non_image_is_reported_not_crashed():
    rep = stego.analyse(b"just some bytes, not a picture")
    assert rep["verdict"] == "not_image"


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
    data = tmp_path_factory.mktemp("stego-lab")
    e = dict(os.environ, PQCOC_DATA=str(data))
    subprocess.run([sys.executable, "-m", "pqcoc.setup", "--base-port", str(BASE), "--operator-approval", "none"],
                   cwd=BACKEND, env=e, check=True, capture_output=True)
    proc = subprocess.Popen([sys.executable, "-m", "pqcoc.run_all"], cwd=BACKEND, env=e,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    assert wait(API + "/meta")
    yield data
    proc.terminate()
    proc.wait(10)


class P:
    def __init__(self, username, token, sk):
        self.username, self.sk = username, sk
        self.h = {"Authorization": f"Bearer {token}"}

    def sign(self, d):
        return b64e(pqsig.handler_sign(self.sk, base64.b64decode(d["sign_bytes_b64"])))


@pytest.fixture(scope="module")
def people(lab):
    out = {}
    for name, role in [("meera", "Lab administrator"), ("priya", "Forensic analyst"), ("anita", "Court expert"),
                       ("sunil", "Evidence-room officer")]:
        pk, sk = pqsig.handler_keygen()
        r = httpx.post(API + "/auth/register", timeout=60, json={"username": name, "name": name.title(), "role": role,
                                                                  "password": "secret123", "public_key": b64e(pk)})
        assert r.status_code == 200, r.text
        out[name] = P(name, r.json()["token"], sk)
    return out


def seal(p, draft):
    r = httpx.post(API + f"/drafts/{draft['id']}/sign", headers=p.h, json={"sig": p.sign(draft)}, timeout=120)
    assert r.status_code == 200 and "sealed" in r.json(), r.text
    return r.json()


def intake(p, data, name="seized.png"):
    d = httpx.post(API + "/items/intake", headers=p.h, files={"file": (name, data)},
                   data={"title": "Suspect phone wallpaper", "evidence_type": "Mobile phone"}, timeout=60).json()
    seal(p, d)
    return d["eid"]


def test_marked_copy_is_sealed_and_traceable(lab, people):
    priya, anita = people["priya"], people["anita"]
    src = intake(priya, photo(11), "cctv-still.jpg")
    r = httpx.post(API + f"/items/{src}/marked-copy", headers=priya.h, json={"to": "anita", "purpose": "Court exhibit"}, timeout=60)
    assert r.status_code == 200, r.text
    draft = r.json()
    assert draft["body"]["tool"]["name"] == "Forenseal custody mark" and draft["body"]["parents"][0]["eid"] == src
    release = draft["body"]["meta"]["release_id"]
    seal(priya, draft)
    copy = httpx.get(API + f"/items/{draft['eid']}/file", headers=priya.h).content
    original = httpx.get(API + f"/items/{src}/file", headers=priya.h).content
    assert original == photo(11), "the original evidence is never modified"

    t = httpx.post(API + "/stego/trace", headers=anita.h, files={"file": ("found.png", copy)}, timeout=60).json()
    assert t["found"] and t["mark"]["release_id"] == release and t["mark"]["issued_to"] == "anita"
    assert t["release"]["identical"] and t["release"]["source_eid"] == src and t["release"]["verdict"] == "pass"
    assert len(t["release"]["signers"]) >= 3

    arr = np.array(Image.open(io.BytesIO(copy)))
    arr[10:20, 10:20] = 0
    buf = io.BytesIO()
    Image.fromarray(arr).save(buf, "PNG")
    t2 = httpx.post(API + "/stego/trace", headers=anita.h, files={"file": ("edited.png", buf.getvalue())}, timeout=60).json()
    assert t2["found"] and not t2["release"]["identical"]

    t3 = httpx.post(API + "/stego/trace", headers=anita.h, files={"file": ("other.jpg", photo(12))}, timeout=60).json()
    assert not t3["found"]


def test_unsigned_release_is_not_authorised(lab, people):
    priya, anita = people["priya"], people["anita"]
    src = intake(priya, photo(21))
    draft = httpx.post(API + f"/items/{src}/marked-copy", headers=priya.h, json={"to": "anita"}, timeout=60).json()
    staged = lab / "files" / "staging"
    leaked = max(staged.iterdir(), key=lambda p: p.stat().st_mtime).read_bytes()   # copy taken before signing
    t = httpx.post(API + "/stego/trace", headers=anita.h, files={"file": ("x.png", leaked)}, timeout=60).json()
    assert t["found"] and t["release"] is None and draft["status"] == "awaiting_signature"


def test_roles_for_marking_and_tracing(lab, people):
    sunil, priya = people["sunil"], people["priya"]
    src = intake(priya, photo(31))
    assert httpx.post(API + f"/items/{src}/marked-copy", headers=sunil.h, json={"to": "anita"}).status_code == 403
    assert httpx.post(API + "/stego/trace", headers=sunil.h, files={"file": ("x.png", photo())}).status_code == 403
    assert httpx.post(API + f"/items/{src}/marked-copy", headers=people["meera"].h, json={"to": "anita"}).status_code == 400, \
        "only the current holder may issue a copy"


def test_seized_image_scan_and_carve_into_sealed_item(lab, people):
    priya = people["priya"]
    suspect = stego.hide_sequential(photo(41), SECRET_TEXT)
    eid = intake(priya, suspect, "wallpaper.png")
    rep = httpx.get(API + f"/items/{eid}/stego-scan", headers=people["anita"].h, timeout=60).json()
    assert rep["verdict"] == "hidden_data" and "lsb" in rep["carvable"] and rep["lsb_plane"].startswith("data:image/png")
    d = httpx.post(API + f"/items/{eid}/stego-extract", headers=priya.h, json={"method": "lsb"}, timeout=60).json()
    assert d["body"]["tool"]["name"] == "Forenseal hidden-data carver"
    seal(priya, d)
    assert httpx.get(API + f"/items/{d['eid']}/file", headers=priya.h).content == SECRET_TEXT
    item = httpx.get(API + f"/items/{d['eid']}", headers=priya.h).json()
    assert item["parents"] == [eid] and item["chain"][0]["type"] == "DERIVE"
    access = httpx.get(API + f"/items/{eid}/access", headers=priya.h).json()
    assert any("hidden-data check" in a["action"] for a in access)


def test_marked_copy_cannot_be_marked_again(lab, people):
    priya = people["priya"]
    src = intake(priya, photo(51))
    d = httpx.post(API + f"/items/{src}/marked-copy", headers=priya.h, json={"to": "anita"}, timeout=60).json()
    seal(priya, d)
    r = httpx.post(API + f"/items/{d['eid']}/marked-copy", headers=priya.h, json={"to": "sunil"}, timeout=60)
    assert r.status_code == 400 and "marked working copy" in r.json()["detail"]
