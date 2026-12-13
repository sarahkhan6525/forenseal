"""Paths and settings. Runtime data lives in pq-coc/data (made by python -m pqcoc.setup)."""

from __future__ import annotations

import json
import os
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent
PROJECT_DIR = BACKEND_DIR.parent
DATA_DIR = Path(os.environ.get("PQCOC_DATA", PROJECT_DIR / "data"))
CONFIG_PATH = DATA_DIR / "config.json"
GENESIS_PATH = DATA_DIR / "genesis.json"
KEYS_DIR = DATA_DIR / "keys"
FILES_DIR = DATA_DIR / "files"

DEFAULT_ATTESTOR_NAMES = [
    "Lab director",
    "QA officer",
    "Evidence-room manager",
    "Independent auditor",
    "Court-appointed node",
    "Senior analyst",
]


def signer_bin() -> Path:
    if os.environ.get("PQCOC_SIGNER"):
        return Path(os.environ["PQCOC_SIGNER"])
    name = "signer.exe" if os.name == "nt" else "signer"
    return PROJECT_DIR / "bin" / name


def port_of(url: str) -> int:
    return int(url.rsplit(":", 1)[1].split("/")[0])


def hash_operator_password(password: str) -> dict:
    """Stored form of an attestor operator's console password."""
    import hashlib
    import secrets
    salt = secrets.token_hex(16)
    return {"salt": salt, "iterations": 200_000,
            "hash": hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 200_000).hex()}


def load_config() -> dict:
    if not CONFIG_PATH.exists():
        raise SystemExit("No configuration found. Run:  python -m pqcoc.setup")
    return json.loads(CONFIG_PATH.read_text())


def attestor_dir(attestor_id: int) -> Path:
    return DATA_DIR / f"attestor-{attestor_id}"


def share_path(period: int, attestor_id: int) -> Path:
    return KEYS_DIR / f"period-{period}" / f"share-{attestor_id}.json"


def public_path(period: int) -> Path:
    return KEYS_DIR / f"period-{period}" / "public.json"
