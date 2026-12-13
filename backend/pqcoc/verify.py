"""Court verifier.

Takes the published genesis file, a bundle and optionally the evidence file, and
trusts nothing else.
P0 the file matches the fingerprint sealed at intake
P1 every record has a valid seal under its period's key
P2 every event is signed by the handlers involved
P3 one unbroken chain per item, no forks
P4 records of closed periods are inside that period's closing root
P5 records are inside an anchor stamped by at least t attestors
"""

from __future__ import annotations

from typing import Dict, List, Optional

from . import merkle, pqsig, rules
from .canonical import b64d, bytes_digests

PASS, FAIL, WARN, NA = "pass", "fail", "warning", "not_applicable"


class Check:
    def __init__(self, cid: str, title: str):
        self.id, self.title, self.status, self.details = cid, title, PASS, []

    def fail(self, msg: str):
        self.status = FAIL
        self.details.append(msg)

    def warn(self, msg: str):
        if self.status == PASS:
            self.status = WARN
        self.details.append(msg)

    def info(self, msg: str):
        self.details.append(msg)

    def as_dict(self):
        return {"id": self.id, "title": self.title, "status": self.status, "details": self.details}


def verify(genesis: dict, bundle: dict, file_bytes: Optional[bytes] = None, file_digest: Optional[dict] = None) -> dict:
    c0 = Check("P0", "File matches the sealed fingerprint")
    c1 = Check("P1", "Every record has a valid committee seal")
    c2 = Check("P2", "Every handover was signed by both people")
    c3 = Check("P3", "One unbroken history, no forks")
    c4 = Check("P4", "Closed key periods are sealed")
    c5 = Check("P5", "Archive anchors stamped by the committee")
    checks = [c0, c1, c2, c3, c4, c5]

    records = bundle.get("records", [])
    proofs = bundle.get("proofs", {})
    t = genesis["t"]

    # key chain from genesis
    period_keys: Dict[int, bytes] = {1: b64d(genesis["committee_public_key"])}
    handovers = sorted((r for r in records if r["kind"] == "handover"), key=lambda r: r["record"]["from_period"])
    handover_by_period = {}
    for h in handovers:
        rec, seal = h["record"], h["seal"]
        k = rec["from_period"]
        try:
            rules.check_handover(rec)
        except rules.RuleError as e:
            c1.fail(f"Handover {k}->{k + 1}: {e}")
            continue
        if k not in period_keys:
            c1.fail(f"Handover {k}->{k + 1} does not connect to the genesis key")
            continue
        ok = seal["period"] == k and pqsig.committee_verify(
            period_keys[k], rules.seal_message("handover", rules.record_hash(rec)), b64d(seal["sig"]), pqsig.CTX_HANDOVER)
        if not ok:
            c1.fail(f"Handover {k}->{k + 1} is not signed by the period-{k} committee key")
            continue
        period_keys[k + 1] = b64d(rec["new_public_key"])
        handover_by_period[k] = rec
    c1.info(f"Key periods reached from the genesis key: {sorted(period_keys)}")

    def seal_ok(entry) -> bool:
        kind, rec, seal = entry["kind"], entry["record"], entry["seal"]
        pk = period_keys.get(seal.get("period"))
        if pk is None:
            return False
        try:
            sig = b64d(seal["sig"])
        except Exception:
            return False
        return pqsig.committee_verify(pk, rules.seal_message(kind, rules.record_hash(rec)), sig, rules.SEAL_CONTEXT[kind])

    # handler certificates
    handler_keys: Dict[str, bytes] = {}
    cert_index: Dict[str, int] = {}
    for r in records:
        if r["kind"] != "handler_cert":
            continue
        rec = r["record"]
        try:
            rules.check_handler_cert(rec)
        except rules.RuleError as e:
            c2.fail(f"Certificate of {rec.get('handler_id')}: {e}")
            continue
        if not seal_ok(r) or r["seal"]["period"] != rec["period"]:
            c1.fail(f"Certificate of {rec['handler_id']} has no valid committee seal")
            continue
        if rec["handler_id"] in handler_keys and handler_keys[rec["handler_id"]] != b64d(rec["public_key"]):
            c2.fail(f"Two different certified keys for {rec['handler_id']}")
            continue
        handler_keys[rec["handler_id"]] = b64d(rec["public_key"])
        cert_index[rec["handler_id"]] = r["log_index"]

    # events
    events = sorted((r for r in records if r["kind"] == "event"), key=lambda r: r["log_index"])
    items: Dict[str, rules.ItemState] = {}
    timeline = []
    for r in events:
        body, consents = r["record"]["body"], r["record"]["consents"]
        label = f"{body.get('type')} #{body.get('seq')} of {body.get('eid')}"
        try:
            rules.check_event_shape(body)
        except rules.RuleError as e:
            c3.fail(f"{label}: {e}")
            continue
        if not seal_ok(r) or r["seal"]["period"] != body["period"]:
            c1.fail(f"{label}: committee seal is missing or invalid")
        known = {h: k for h, k in handler_keys.items() if cert_index.get(h, 1 << 62) < r["log_index"]}
        try:
            rules.check_consents(body, consents, known)
        except rules.RuleError as e:
            c2.fail(f"{label}: {e}")
        try:
            rules.check_event_against_state(body, items)
            rules.apply_event(body, items)
        except rules.RuleError as e:
            c3.fail(f"{label}: {e}")
        timeline.append({"log_index": r["log_index"], "type": body["type"], "eid": body["eid"], "seq": body["seq"],
                         "from": body["from"], "to": body["to"], "time": body["time"], "period": body["period"],
                         "signers": r["seal"].get("signers"), "event_hash": rules.event_hash(body),
                         "tool": body["tool"], "parents": [p["eid"] for p in body["parents"]]})

    subject = bundle.get("subject")
    if subject not in items:
        c3.fail(f"The bundle has no valid intake record for {subject}")
    else:
        st = items[subject]
        c3.info(f"{subject}: {st.seq + 1} record(s), current holder {st.holder}")

    # file
    if file_bytes is not None:
        file_digest = bytes_digests(file_bytes)
    if file_digest is None:
        c0.status = NA
        c0.info("No evidence file supplied; only the records were checked.")
    elif subject in items:
        sealed = items[subject].digest
        if file_digest == sealed:
            c0.info(f"SHA3-256 {sealed['sha3_256'][:16]}... and SHA-256 match ({sealed['size']} bytes).")
        else:
            c0.fail("The file's fingerprint differs from the one sealed at intake: the file was changed or swapped.")
            c0.info(f"sealed SHA3-256 {sealed['sha3_256'][:16]}..., supplied {file_digest['sha3_256'][:16]}...")

    # period closing proofs
    for r in records:
        if r["kind"] == "handover":
            continue
        k = r["seal"]["period"]
        if k not in handover_by_period:
            continue
        p = proofs.get(rules.record_hash(r["record"]), {}).get("period_closing")
        h = handover_by_period[k]
        if not p or not merkle.verify(rules.record_hash(r["record"]), p["index"], p["size"], p["path"], h["closing_root"]) \
                or p["size"] != h["closing_size"]:
            c4.fail(f"Record {r['log_index']} (period {k}) is not inside that period's closing root")
    open_periods = sorted(set(r["seal"]["period"] for r in records if r["kind"] != "handover") - set(handover_by_period))
    if handover_by_period:
        c4.info(f"Closed periods checked: {sorted(handover_by_period)}")
    if open_periods:
        c4.warn(f"Period(s) {open_periods} are still open; their records will be sealed at the next key change.")

    # archive anchor
    anchor = bundle.get("anchor")
    if not anchor:
        c5.warn("No archive anchor yet.")
    else:
        a = anchor["anchor"]
        attestor_keys = {x["id"]: b64d(x["anchor_public_key"]) for x in genesis["attestors"]}
        good = set()
        for s in anchor.get("sigs", []):
            pk = attestor_keys.get(s.get("attestor"))
            if pk and pqsig.anchor_verify(pk, rules.anchor_message(a), b64d(s["sig"])):
                good.add(s["attestor"])
        if len(good) < t:
            c5.fail(f"Anchor {a['index']} has {len(good)} valid SLH-DSA stamps, {t} needed")
        else:
            c5.info(f"Anchor {a['index']} stamped by {len(good)} attestors ({pqsig.ANCHOR_ALG}), covers {a['size']} records")
            later = 0
            for r in records:
                p = proofs.get(rules.record_hash(r["record"]), {}).get("anchor")
                if r["log_index"] >= a["size"]:
                    later += 1
                    continue
                if not p or not merkle.verify(rules.record_hash(r["record"]), p["index"], p["size"], p["path"], a["root"]):
                    c5.fail(f"Record {r['log_index']} is not inside anchor {a['index']}")
            if later:
                c5.warn(f"{later} record(s) are newer than the latest anchor.")

    overall = FAIL if any(c.status == FAIL for c in checks) else PASS
    return {"verdict": overall, "subject": subject, "checks": [c.as_dict() for c in checks], "timeline": timeline,
            "periods": sorted(period_keys)}
