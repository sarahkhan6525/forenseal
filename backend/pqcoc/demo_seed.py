"""Fill a fresh install with a demo lab.

    bash scripts/demo.sh          (reset, start, seed, open the web app)
    python -m pqcoc.demo_seed     (seed only; the backend must be running)

Seven users (password Demo@2026), three cases, handovers, extractions, a handover
waiting for its receiver, a refused fork attempt, court submissions with and
without operator approval, reports and an anchor, all really signed and sealed.
The files are synthetic and go to data/demo-files/, with one tampered copy.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import sys
import time

import httpx
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import pqsig
from .canonical import b64e
from .config import DATA_DIR, load_config

PASSWORD = "Demo@2026"
OPERATOR_PASSWORD = "Attestor@2026"
KDF_ITERATIONS = 310_000

PEOPLE = [
    ("meera", "Dr. Meera Kulkarni", "Lab administrator"),
    ("rajesh", "Insp. Rajesh Patil", "Seizing officer"),
    ("ayesha", "SI Ayesha Shaikh", "Seizing officer"),
    ("imran", "Dr. Imran Qureshi", "Forensic analyst"),
    ("priya", "Priya Deshmukh", "Forensic analyst"),
    ("sunil", "Sunil Wankhede", "Evidence-room officer"),
    ("anita", "Dr. Anita Rao", "Court expert"),
]


def stored_key(username: str, pk: bytes, sk: bytes, password: str) -> dict:
    """Same format the browser writes (web/src/lib/keys.ts): PBKDF2-SHA256 + AES-256-GCM."""
    salt, iv = os.urandom(16), os.urandom(12)
    key = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, KDF_ITERATIONS, 32)
    aad = f"{username}|{b64e(pk)}".encode()
    ct = AESGCM(key).encrypt(iv, sk, aad)
    return {"username": username, "publicKey": b64e(pk), "alg": "ML-DSA-65",
            "enc": {"kdf": "PBKDF2-SHA256", "iterations": KDF_ITERATIONS, "salt": b64e(salt), "iv": b64e(iv), "ct": b64e(ct)}}


class Person:
    def __init__(self, api: str, username: str, name: str, role: str):
        self.api, self.username, self.name, self.role = api, username, name, role
        pk, self.sk = pqsig.handler_keygen()
        r = httpx.post(f"{api}/auth/register", json={"username": username, "name": name, "role": role,
                                                      "password": PASSWORD, "public_key": b64e(pk)}, timeout=60)
        if r.status_code != 200:
            raise SystemExit(f"Could not register {username}: {r.text}")
        self.h = {"Authorization": f"Bearer {r.json()['token']}"}
        backup = stored_key(username, pk, self.sk, PASSWORD)
        httpx.put(f"{api}/me/key-backup", json={"backup": backup}, headers=self.h).raise_for_status()
        keys_dir = DATA_DIR / "demo-keys"
        keys_dir.mkdir(exist_ok=True)
        (keys_dir / f"forenseal-key-{username}.json").write_text(json.dumps(backup, indent=2))

    def sign(self, draft: dict) -> str:
        return b64e(pqsig.handler_sign(self.sk, base64.b64decode(draft["sign_bytes_b64"])))

    def post(self, path, **kw):
        r = httpx.post(f"{self.api}{path}", headers=self.h, timeout=300, **kw)
        return r

    def ok(self, r):
        if r.status_code != 200:
            raise SystemExit(f"{self.username}: {r.request.url.path} failed: {r.text}")
        return r.json()


def make_file(name: str, size: int) -> bytes:
    """Deterministic synthetic evidence bytes with a recognisable header."""
    header = f"Forenseal DEMO EVIDENCE :: {name}\n".encode()
    out, block = bytearray(header), hashlib.sha3_256(name.encode()).digest()
    while len(out) < size:
        block = hashlib.sha3_256(block).digest()
        out += block * 32
    data = bytes(out[:size])
    folder = DATA_DIR / "demo-files"
    folder.mkdir(exist_ok=True)
    (folder / name).write_bytes(data)
    return data


def intake(p: Person, fname: str, size: int, **fields) -> str:
    data = make_file(fname, size)
    d = p.ok(p.post("/items/intake", files={"file": (fname, data)}, data=fields))
    p.ok(p.post(f"/drafts/{d['id']}/sign", json={"sig": p.sign(d)}))
    print(f"  sealed intake  {d['eid']}  {fields['title']}")
    return d["eid"]


def derive(p: Person, eid: str, fname: str, size: int, title: str, tool: str, version: str) -> str:
    data = make_file(fname, size)
    d = p.ok(p.post(f"/items/{eid}/derive", files={"file": (fname, data)},
                    data={"title": title, "tool_name": tool, "tool_version": version}))
    p.ok(p.post(f"/drafts/{d['id']}/sign", json={"sig": p.sign(d)}))
    print(f"  sealed extract {d['eid']}  {title}")
    return d["eid"]


def start_handover(a: Person, b: Person, eid: str, purpose: str) -> dict:
    d = a.ok(a.post(f"/items/{eid}/transfer", json={"to": b.username, "purpose": purpose}))
    a.ok(a.post(f"/drafts/{d['id']}/sign", json={"sig": a.sign(d)}))
    return d


def operators_approve(cfg: dict, how_many: int) -> None:
    """Log in to the attestor consoles and approve whatever is waiting."""
    done = 0
    for a in cfg["attestors"]:
        if done >= how_many:
            break
        try:
            tok = httpx.post(f"{a['url']}/console/api/login", json={"password": OPERATOR_PASSWORD}, timeout=10).json()["token"]
            h = {"Authorization": f"Bearer {tok}"}
            state = httpx.get(f"{a['url']}/console/api/state", headers=h, timeout=10).json()
            for p in state["pending"]:
                if p["status"] == "waiting":
                    httpx.post(f"{a['url']}/console/api/decide", headers=h, timeout=10,
                               json={"key": p["key"], "approve": True, "reason": ""}).raise_for_status()
            done += 1
            print(f"    operator of A{a['id']} ({a['name']}) approved in the attestor console")
        except Exception as e:
            print(f"    could not reach the console of A{a['id']}: {e}")


def wait_sealed(p: "Person", did: str, seconds: int = 60) -> None:
    end = time.time() + seconds
    while time.time() < end:
        d = httpx.get(f"{p.api}/drafts/{did}", headers=p.h, timeout=10).json()
        if d["status"] == "sealed":
            return
        if d["status"] == "refused":
            raise SystemExit(f"handover {did} was refused: {d['reason']}")
        time.sleep(0.5)
    raise SystemExit(f"handover {did} was not sealed in time")


def handover(a: Person, b: Person, eid: str, purpose: str, cfg: dict = None) -> None:
    d = start_handover(a, b, eid, purpose)
    r = b.ok(b.post(f"/drafts/{d['id']}/accept", json={"sig": b.sign(d)}))
    if r.get("pending"):
        print(f"  waiting        {eid}  {a.username} -> {b.username}: sensitive step, needs attestor operators")
        operators_approve(cfg, cfg["t"])
        wait_sealed(b, d["id"])
    print(f"  sealed handover {eid}  {a.username} -> {b.username} ({purpose})")


def main() -> None:
    cfg = load_config()
    api = cfg["coordinator_url"] + "/api"
    try:
        meta = httpx.get(f"{api}/meta", timeout=5).json()
    except Exception:
        raise SystemExit("The backend is not running. Start it first (bash scripts/start.sh) or use bash scripts/demo.sh.")
    if meta["has_users"]:
        raise SystemExit("This installation already has accounts. Demo data needs a fresh setup: bash scripts/demo.sh")

    print("Registering people (password for all: Demo@2026)")
    P = {u: Person(api, u, n, r) for u, n, r in PEOPLE}
    for u, n, r in PEOPLE:
        print(f"  {u:<8} {n:<22} {r}")

    print("\nCase FIR 114/2026 — online investment fraud, Sadar PS")
    e1 = intake(P["rajesh"], "SM-S911B_UFED_FFS.zip", 2_400_000, title="Accused's Samsung Galaxy S23, full file-system extraction",
                evidence_type="Mobile phone", case_id="FIR 114/2026", location="Sadar, Nagpur", seal_no="NGP-SB-00231",
                acquisition_tool="Cellebrite UFED 7.69", description="Seized switched on, placed in Faraday bag at 14:20.")
    e2 = intake(P["rajesh"], "Latitude5420_NVMe.E01", 3_100_000, title="Dell Latitude 5420, E01 image of 512 GB NVMe",
                evidence_type="Computer disk image", case_id="FIR 114/2026", location="Sadar, Nagpur", seal_no="NGP-SB-00232",
                acquisition_tool="FTK Imager 4.7.1, Tableau T356789iu write-blocker")
    handover(P["rajesh"], P["imran"], e1, "Examination")
    chats = derive(P["imran"], e1, "msgstore_decrypted.db", 640_000, "WhatsApp msgstore.db (decrypted)", "Autopsy", "4.21.0")
    calls = derive(P["imran"], e1, "call_log.csv", 48_000, "Call log export (CSV)", "ALEAPP", "3.2.1")
    handover(P["imran"], P["sunil"], e1, "Storage after examination")
    handover(P["imran"], P["anita"], chats, "Court submission", cfg)
    pending = start_handover(P["rajesh"], P["priya"], e2, "Examination")
    print(f"  waiting        {e2}  rajesh -> priya (priya has not accepted yet)")

    print("\nCase FIR 207/2026 — ATM skimming, Sitabuldi PS")
    e3 = intake(P["ayesha"], "ATM_0412_CAM2_2100-2330.mp4", 2_800_000, title="ATM vestibule CCTV, 14 Oct 21:00–23:30",
                evidence_type="CCTV / video", case_id="FIR 207/2026", location="Sitabuldi, Nagpur", seal_no="NGP-SB-00410",
                acquisition_tool="Hikvision DVR native export")
    e4 = intake(P["ayesha"], "skimmer_sd_16GB.dd", 1_600_000, title="Skimmer SD card, 16 GB, raw image",
                evidence_type="Removable media", case_id="FIR 207/2026", location="Sitabuldi, Nagpur", seal_no="NGP-SB-00411",
                acquisition_tool="Tableau TX1 + FTK Imager 4.7.1")
    handover(P["ayesha"], P["priya"], e3, "Video analysis")
    frames = derive(P["priya"], e3, "frames_2142-2144.zip", 900_000, "Frames 21:42–21:44, suspect at keypad", "Amped FIVE", "2025 Update 1")
    handover(P["priya"], P["sunil"], e3, "Storage after examination")

    print("  fork attempt: SD card handed to two people from the same state")
    d1 = start_handover(P["ayesha"], P["priya"], e4, "Data recovery")
    d2 = start_handover(P["ayesha"], P["imran"], e4, "Data recovery (duplicate)")
    P["priya"].ok(P["priya"].post(f"/drafts/{d1['id']}/accept", json={"sig": P["priya"].sign(d1)}))
    r = P["imran"].post(f"/drafts/{d2['id']}/accept", json={"sig": P["imran"].sign(d2)})
    print(f"  second handover {'REFUSED by the committee (as designed)' if r.status_code == 409 else 'unexpectedly accepted!'}")

    print("\nCase FIR 033/2026 — ransomware on a file server, MIDC Hingna")
    e5 = intake(P["imran"], "fileserver_ram_64GB.raw", 2_000_000, title="File server RAM capture (64 GB), live acquisition",
                evidence_type="Memory dump", case_id="FIR 033/2026", location="MIDC Hingna, Nagpur", seal_no="LAB-ACQ-0907",
                acquisition_tool="WinPmem 4.0.rc1")
    derive(P["imran"], e5, "vol3_pslist.txt", 36_000, "Volatility 3 process list", "Volatility 3", "2.7.0")

    if cfg.get("operator_approval"):
        d = start_handover(P["priya"], P["anita"], frames, "Court submission")
        P["anita"].ok(P["anita"].post(f"/drafts/{d['id']}/accept", json={"sig": P["anita"].sign(d)}))
        print(f"  waiting        {frames}  priya -> anita: court submission waiting for the attestor operators")

    print("\nCourt expert reviews, archive anchor")
    for eid in (e1, chats):
        httpx.get(f"{api}/items/{eid}/report", headers=P["anita"].h, timeout=60).raise_for_status()
    httpx.get(f"{api}/items/{e1}/bundle", headers=P["anita"].h, timeout=60).raise_for_status()
    a = P["meera"].ok(P["meera"].post("/admin/anchor"))
    print(f"  anchor stamped by {a['stamps']} attestors")

    tampered = DATA_DIR / "demo-files" / "TAMPERED_Latitude5420_NVMe.E01"
    data = bytearray((DATA_DIR / "demo-files" / "Latitude5420_NVMe.E01").read_bytes())
    data[4096] ^= 0x01
    tampered.write_bytes(bytes(data))

    print(f"""
Demo ready. Sign in at http://localhost:5173 with any of these (password Demo@2026):
  meera  (administrator)   rajesh / ayesha (seizing officers)   imran / priya (analysts)
  sunil  (evidence room)   anita (court expert)
Try: sign in as priya and accept the waiting laptop handover using
  data/demo-files/Latitude5420_NVMe.E01  (and first the TAMPERED_ copy to see it refused).
Attestor consoles (operator password {OPERATOR_PASSWORD}):""" + "".join(
        f"\n  A{a['id']} {a['name']:<24} {a['url']}/console" for a in cfg["attestors"]) + """
  The CCTV frames court submission (priya -> anita) waits there for 3 of 4 operators.
""")


if __name__ == "__main__":
    sys.exit(main())
