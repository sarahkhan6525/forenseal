"""Protocol rules, shared by the attestors and the verifier.

Record kinds: event (INTAKE, TRANSFER, DERIVE), handler_cert and handover.
An event is {"body": ..., "consents": [...]}. event_hash = H(body), and the next
event of the item points to it in body.prev. record_hash = H(record) also covers
the consent signatures. The seal is a threshold ML-DSA-44 signature over
seal_message(kind, record_hash).
"""

from __future__ import annotations

import re
from typing import Dict, List, Optional, Tuple

from .canonical import b64d, canonical, obj_hash
from . import pqsig

EVENT_TYPES = ("INTAKE", "TRANSFER", "DERIVE")
ROLES_BY_TYPE = {
    "INTAKE": ("to",),
    "TRANSFER": ("from", "to"),
    "DERIVE": ("to",),
}
SEAL_CONTEXT = {
    "event": pqsig.CTX_EVENT,
    "handler_cert": pqsig.CTX_HANDLER_CERT,
    "handover": pqsig.CTX_HANDOVER,
}
HEX64 = re.compile(r"^[0-9a-f]{64}$")
EID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{2,63}$")
HANDLER_ID = re.compile(r"^[a-z0-9][a-z0-9_.-]{1,31}$")


class RuleError(ValueError):
    """A record breaks a protocol rule. The message says which one."""


def seal_message(kind: str, record_hash: str) -> bytes:
    return canonical({"kind": kind, "record_hash": record_hash, "system": "PQ-CoC/v1"})


def consent_message(body: dict) -> bytes:
    """What a handler signs: the canonical event body."""
    return canonical(body)


def record_hash(record: dict) -> str:
    return obj_hash(record)


def event_hash(body: dict) -> str:
    return obj_hash(body)



def _req(cond: bool, msg: str) -> None:
    if not cond:
        raise RuleError(msg)


def _is_str(v, max_len=500) -> bool:
    return isinstance(v, str) and len(v) <= max_len


def check_digest(d) -> None:
    _req(isinstance(d, dict) and set(d) == {"sha3_256", "sha256", "size"}, "digest must have sha3_256, sha256 and size")
    _req(isinstance(d["sha3_256"], str) and HEX64.match(d["sha3_256"]), "bad sha3_256 digest")
    _req(isinstance(d["sha256"], str) and HEX64.match(d["sha256"]), "bad sha256 digest")
    _req(isinstance(d["size"], int) and d["size"] >= 0, "bad size")


def check_event_shape(body: dict) -> None:
    keys = {"v", "type", "eid", "seq", "prev", "digest", "from", "to", "parents", "tool", "meta", "period", "time"}
    _req(isinstance(body, dict) and set(body) == keys, "event body has missing or unknown fields")
    _req(body["v"] == 1, "unsupported event version")
    _req(body["type"] in EVENT_TYPES, "unknown event type")
    _req(isinstance(body["eid"], str) and EID.match(body["eid"]), "bad item id")
    _req(isinstance(body["seq"], int) and body["seq"] >= 0, "bad seq")
    _req(isinstance(body["period"], int) and body["period"] >= 1, "bad key period")
    _req(_is_str(body["time"], 40), "bad time")
    check_digest(body["digest"])
    _req(isinstance(body["to"], str) and HANDLER_ID.match(body["to"]), "bad receiving handler")
    meta = body["meta"]
    _req(isinstance(meta, dict) and all(_is_str(k, 40) and _is_str(v, 2000) for k, v in meta.items()), "meta must map short keys to strings")
    t = body["type"]
    if t == "INTAKE":
        _req(body["seq"] == 0 and body["prev"] is None and body["from"] is None, "INTAKE starts a new item: seq 0, no prev, no sender")
        _req(body["parents"] == [] and body["tool"] is None, "INTAKE has no parents or tool")
    elif t == "TRANSFER":
        _req(body["seq"] >= 1 and isinstance(body["prev"], str) and HEX64.match(body["prev"]), "TRANSFER must point to the previous event")
        _req(isinstance(body["from"], str) and HANDLER_ID.match(body["from"]), "TRANSFER needs a sender")
        _req(body["from"] != body["to"], "sender and receiver must differ")
        _req(body["parents"] == [] and body["tool"] is None, "TRANSFER has no parents or tool")
    elif t == "DERIVE":
        _req(body["seq"] == 0 and body["prev"] is None and body["from"] is None, "DERIVE starts a new derived item")
        parents = body["parents"]
        _req(isinstance(parents, list) and 1 <= len(parents) <= 16, "DERIVE needs 1-16 parent items")
        for p in parents:
            _req(isinstance(p, dict) and set(p) == {"eid", "event_hash"}, "bad parent reference")
            _req(isinstance(p["eid"], str) and EID.match(p["eid"]), "bad parent id")
            _req(isinstance(p["event_hash"], str) and HEX64.match(p["event_hash"]), "bad parent hash")
        _req(len({p["eid"] for p in parents}) == len(parents), "duplicate parent")
        tool = body["tool"]
        _req(isinstance(tool, dict) and set(tool) == {"name", "version"} and _is_str(tool["name"], 100) and _is_str(tool["version"], 50),
             "DERIVE must name the tool and version used")


def check_consents(body: dict, consents: list, handler_keys: Dict[str, bytes]) -> None:
    """Every required handler signed the exact body with a certified key."""
    _req(isinstance(consents, list), "consents must be a list")
    required = ROLES_BY_TYPE[body["type"]]
    _req(len(consents) == len(required), f"{body['type']} needs exactly {len(required)} handler signature(s)")
    msg = consent_message(body)
    for role, c in zip(required, consents):
        _req(isinstance(c, dict) and set(c) == {"handler", "role", "sig"}, "bad consent entry")
        _req(c["role"] == role, f"expected a '{role}' signature")
        expected = body["from"] if role == "from" else body["to"]
        _req(c["handler"] == expected, f"'{role}' signature must come from {expected}")
        pk = handler_keys.get(c["handler"])
        _req(pk is not None, f"handler {c['handler']} has no certified key")
        try:
            sig = b64d(c["sig"])
        except Exception:
            raise RuleError("signature is not base64")
        _req(pqsig.handler_verify(pk, msg, sig), f"signature of {c['handler']} is invalid")



def check_handler_cert(cert: dict) -> None:
    keys = {"handler_id", "name", "role", "alg", "public_key", "period", "issued_at"}
    _req(isinstance(cert, dict) and set(cert) == keys, "handler certificate has missing or unknown fields")
    _req(isinstance(cert["handler_id"], str) and HANDLER_ID.match(cert["handler_id"]), "bad handler id")
    _req(_is_str(cert["name"], 100) and _is_str(cert["role"], 60), "bad name or role")
    _req(cert["alg"] == pqsig.HANDLER_ALG, "handler keys must be ML-DSA-65")
    try:
        pk = b64d(cert["public_key"])
    except Exception:
        raise RuleError("public key is not base64")
    _req(len(pk) == 1952, "ML-DSA-65 public keys are 1952 bytes")
    _req(isinstance(cert["period"], int) and cert["period"] >= 1, "bad key period")


def check_handover(h: dict) -> None:
    keys = {"from_period", "to_period", "new_public_key", "t", "n", "closing_root", "closing_size", "issued_at"}
    _req(isinstance(h, dict) and set(h) == keys, "handover certificate has missing or unknown fields")
    _req(isinstance(h["from_period"], int) and h["to_period"] == h["from_period"] + 1, "handover must go to the next period")
    _req(isinstance(h["closing_root"], str) and HEX64.match(h["closing_root"]), "bad closing root")
    _req(isinstance(h["closing_size"], int) and h["closing_size"] >= 0, "bad closing size")
    try:
        pk = b64d(h["new_public_key"])
    except Exception:
        raise RuleError("new public key is not base64")
    _req(len(pk) == 1312, "ML-DSA-44 public keys are 1312 bytes")


def anchor_message(anchor: dict) -> bytes:
    return canonical({"anchor": anchor, "system": "PQ-CoC/v1"})


def check_anchor(a: dict) -> None:
    keys = {"index", "root", "size", "prev_anchor", "alg", "issued_at", "renews"}
    _req(isinstance(a, dict) and set(a) == keys, "anchor has missing or unknown fields")
    _req(isinstance(a["root"], str) and HEX64.match(a["root"]), "bad anchor root")
    _req(isinstance(a["size"], int) and a["size"] >= 0, "bad anchor size")



class ItemState:
    """What an attestor (or the verifier) knows about one evidence item."""

    __slots__ = ("eid", "holder", "head", "seq", "digest")

    def __init__(self, eid: str, holder: str, head: str, seq: int, digest: dict):
        self.eid, self.holder, self.head, self.seq, self.digest = eid, holder, head, seq, digest


def check_event_against_state(body: dict, items: Dict[str, ItemState]) -> None:
    """Custody rules that depend on what has already been sealed."""
    t = body["type"]
    if t in ("INTAKE", "DERIVE"):
        _req(body["eid"] not in items, f"item {body['eid']} already exists")
    if t == "TRANSFER":
        st = items.get(body["eid"])
        _req(st is not None, f"unknown item {body['eid']}")
        _req(body["prev"] == st.head, "not the latest record of this item (stale or forked history)")
        _req(body["seq"] == st.seq + 1, "sequence number does not follow the latest record")
        _req(body["from"] == st.holder, f"{body['from']} is not the current holder ({st.holder})")
        _req(body["digest"] == st.digest, "file fingerprint differs from the sealed fingerprint")
    if t == "DERIVE":
        for p in body["parents"]:
            st = items.get(p["eid"])
            _req(st is not None, f"unknown parent item {p['eid']}")
            _req(p["event_hash"] == st.head, f"parent {p['eid']} reference is not its latest record")
            _req(st.holder == body["to"], f"{body['to']} does not currently hold parent {p['eid']}")


def apply_event(body: dict, items: Dict[str, ItemState]) -> None:
    h = event_hash(body)
    if body["type"] in ("INTAKE", "DERIVE"):
        items[body["eid"]] = ItemState(body["eid"], body["to"], h, body["seq"], body["digest"])
    else:
        st = items[body["eid"]]
        st.holder, st.head, st.seq = body["to"], h, body["seq"]


def fork_key(body: dict) -> str:
    """The custody state this event extends. An honest attestor votes once per fork key."""
    if body["type"] == "TRANSFER":
        return f"{body['eid']}:{body['prev']}"
    return f"{body['eid']}:new"


def quorum_ok(t: int, n: int, f: int) -> Tuple[bool, bool]:
    """(fork-free, live) for given threshold t, committee size n, f corrupt."""
    return (2 * t - n >= f + 1, n - f >= t)
