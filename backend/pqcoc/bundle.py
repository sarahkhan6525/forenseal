"""Export a custody bundle: what a court needs to check one item offline.

It has the item's sealed events (and those of the items it came from), the
handler certificates, the key-period handover certificates, Merkle proofs and
the latest anchor. Check it with: python -m pqcoc.verify_cli
"""

from __future__ import annotations

from typing import Dict, List

from . import merkle
from .canonical import now_iso
from .db import DB, loads


def _sealed_entry(row: dict) -> dict:
    return {"kind": row["kind"], "record": loads(row["record"]), "seal": loads(row["seal"]), "log_index": row["idx"]}


def export(db: DB, eid: str) -> dict:
    all_rows = db.q("SELECT * FROM sealed ORDER BY idx")
    by_eid: Dict[str, List[dict]] = {}
    for r in all_rows:
        if r["kind"] == "event":
            by_eid.setdefault(r["eid"], []).append(r)
    if eid not in by_eid:
        raise KeyError(eid)

    # Collect the item and all its ancestors (through DERIVE parents).
    wanted, queue = set(), [eid]
    while queue:
        cur = queue.pop()
        if cur in wanted:
            continue
        wanted.add(cur)
        for r in by_eid.get(cur, []):
            body = loads(r["record"])["body"]
            queue.extend(p["eid"] for p in body["parents"])

    events = [r for r in all_rows if r["kind"] == "event" and r["eid"] in wanted]
    handlers = set()
    for r in events:
        body = loads(r["record"])["body"]
        handlers.update(h for h in (body["from"], body["to"]) if h)
    certs = [r for r in all_rows if r["kind"] == "handler_cert" and loads(r["record"])["handler_id"] in handlers]
    handovers = [r for r in all_rows if r["kind"] == "handover"]
    included = sorted(events + certs + handovers, key=lambda r: r["idx"])

    # Period closing proofs.
    closed = {loads(h["record"])["from_period"]: loads(h["record"]) for h in handovers}
    period_lists: Dict[int, List[str]] = {}
    for r in all_rows:
        if r["kind"] != "handover":
            period_lists.setdefault(r["period"], []).append(r["record_hash"])

    # Latest anchor.
    anchor_row = db.one("SELECT * FROM anchors ORDER BY idx DESC LIMIT 1")
    anchor = None
    anchor_hashes: List[str] = []
    if anchor_row:
        anchor = {"anchor": loads(anchor_row["anchor"]), "sigs": loads(anchor_row["sigs"])}
        anchor_hashes = [r["record_hash"] for r in all_rows[: anchor["anchor"]["size"]]]

    proofs = {}
    for r in included:
        p = {}
        if r["kind"] != "handover" and r["period"] in closed:
            lst = period_lists[r["period"]]
            i = lst.index(r["record_hash"])
            p["period_closing"] = {"period": r["period"], "index": i, "size": len(lst), "path": merkle.proof(lst, i)}
        if anchor and r["idx"] < anchor["anchor"]["size"]:
            p["anchor"] = {"anchor_index": anchor["anchor"]["index"], "index": r["idx"], "size": anchor["anchor"]["size"],
                           "path": merkle.proof(anchor_hashes, r["idx"])}
        proofs[r["record_hash"]] = p

    item = db.one("SELECT * FROM items WHERE eid=?", (eid,))
    return {
        "format": "pq-coc-bundle/1",
        "subject": eid,
        "subject_title": item["title"] if item else None,
        "subject_file_name": item["file_name"] if item else None,
        "exported_at": now_iso(),
        "records": [_sealed_entry(r) for r in included],
        "proofs": proofs,
        "anchor": anchor,
    }
