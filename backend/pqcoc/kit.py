"""Move attestors to other laptops.

    python -m pqcoc.kit 2 3      (on the lab computer, backend stopped)

Packs each named attestor's share, log database, anchor key and operator login
into kits/attestor-<id>.pqkit, encrypted with the operator's password
(PBKDF2-SHA256, 310,000 rounds, AES-256-GCM), and deletes them here.

On the other laptop: bash scripts/attestor.sh attestor-2.pqkit <lab address>
Running the same command here brings an attestor back.
"""

from __future__ import annotations

import argparse
import getpass
import io
import json
import os
import shutil
import sys
import zipfile

import httpx
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .config import (CONFIG_PATH, DATA_DIR, GENESIS_PATH, KEYS_DIR, PROJECT_DIR, attestor_dir,
                     hash_operator_password, load_config)
from .setup import DEMO_OPERATOR_PASSWORD

MAGIC = b"PQKIT1"
ITERATIONS = 310_000


def _key(password: str, salt: bytes) -> bytes:
    import hashlib
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERATIONS, 32)


def seal_kit(raw: bytes, password: str, aid: int) -> bytes:
    salt, nonce = os.urandom(16), os.urandom(12)
    return MAGIC + salt + nonce + AESGCM(_key(password, salt)).encrypt(nonce, raw, f"PQ-CoC kit attestor-{aid}".encode())


def open_kit(blob: bytes, password: str) -> tuple:
    """Return (attestor id, zip bytes). Raises ValueError on a wrong password or a damaged file."""
    if not blob.startswith(MAGIC):
        raise ValueError("this is not a Forenseal attestor kit")
    salt, nonce, ct = blob[6:22], blob[22:34], blob[34:]
    for aid in range(6):
        try:
            return aid, AESGCM(_key(password, salt)).decrypt(nonce, ct, f"PQ-CoC kit attestor-{aid}".encode())
        except Exception:
            continue
    raise ValueError("wrong password, or the kit file is damaged")


def pack(aid: int, cfg: dict, password: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        node_cfg = dict(cfg)
        node_cfg["attestors"] = [dict(a, remote=True) if a["id"] == aid else a for a in cfg["attestors"]]
        z.writestr("config.json", json.dumps(node_cfg, indent=2))
        z.write(GENESIS_PATH, "genesis.json")
        d = attestor_dir(aid)
        for f in d.iterdir():
            if f.is_file() and f.name != "operator.json":
                z.write(f, f"attestor-{aid}/{f.name}")
        z.writestr(f"attestor-{aid}/operator.json", json.dumps(hash_operator_password(password)))
        for share in sorted(KEYS_DIR.glob(f"period-*/share-{aid}.json")):
            z.write(share, f"keys/{share.parent.name}/{share.name}")
        z.writestr("KIT.txt", f"Forenseal attestor kit for attestor {aid} ({cfg['attestors'][aid]['name']}).\n")
    return seal_kit(buf.getvalue(), password, aid)


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description="Move attestors (with their key shares) to other laptops")
    ap.add_argument("ids", type=int, nargs="+", help="attestor ids to move, e.g. 2 3")
    ap.add_argument("--password", help=f"operator password that protects each kit (demo default {DEMO_OPERATOR_PASSWORD})")
    ap.add_argument("--out", default=str(PROJECT_DIR / "kits"))
    args = ap.parse_args(argv)

    cfg = load_config()
    try:
        httpx.get(cfg["coordinator_url"] + "/api/meta", timeout=1.5)
        sys.exit("The backend is running. Stop it first (Ctrl+C in its terminal), then run this again.")
    except httpx.HTTPError:
        pass
    for aid in args.ids:
        if not 0 <= aid < cfg["n"]:
            sys.exit(f"There is no attestor {aid} (this committee has 0 to {cfg['n'] - 1}).")
        if cfg["attestors"][aid].get("remote") or not attestor_dir(aid).exists():
            sys.exit(f"Attestor {aid} is already on another laptop.")
    password = args.password
    if password is None:
        password = getpass.getpass(f"Operator password for the kit(s) [Enter = {DEMO_OPERATOR_PASSWORD}]: ") or DEMO_OPERATOR_PASSWORD
    if len(password) < 8:
        sys.exit("Use at least 8 characters.")

    out = os.path.abspath(args.out)
    os.makedirs(out, exist_ok=True)
    for aid in args.ids:
        path = os.path.join(out, f"attestor-{aid}.pqkit")
        with open(path, "wb") as f:
            f.write(pack(aid, cfg, password))
        # The lab computer must no longer hold this attestor's secrets.
        shutil.rmtree(attestor_dir(aid))
        for share in KEYS_DIR.glob(f"period-*/share-{aid}.json"):
            share.unlink()
        cfg["attestors"][aid]["remote"] = True
        CONFIG_PATH.write_text(json.dumps(cfg, indent=2))
        print(f"  Attestor {aid} ({cfg['attestors'][aid]['name']}): kit written to {path}")
        print(f"    its key share and database were deleted from this computer ({DATA_DIR})")
    local = [a["id"] for a in cfg["attestors"] if not a.get("remote")]
    print(f"\nOn this computer now: attestors {local or 'none'}.  Committee needs {cfg['t']} of {cfg['n']}.")
    print("Next:")
    print("  1. Copy the pq-coc folder (without data/) and the .pqkit file to each other laptop.")
    print("  2. There, once:   bash scripts/setup-node.sh")
    print("  3. Start here:    bash scripts/start.sh    (it prints this computer's network address)")
    print("  4. Start there:   bash scripts/attestor.sh attestor-<id>.pqkit <that address>")


if __name__ == "__main__":
    main(sys.argv[1:])
