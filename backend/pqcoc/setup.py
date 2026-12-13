"""One-time setup.

    python -m pqcoc.setup               3-of-4 committee
    python -m pqcoc.setup --t 4 --n 6
    python -m pqcoc.setup --reset       wipe data/ and start again

Runs the trusted dealer for key period 1, gives each attestor an SLH-DSA key and
a console password, and writes data/config.json and data/genesis.json. The
genesis file is the verifier's only root of trust and should be published once.
"""

from __future__ import annotations

import argparse
import json
import secrets
import shutil
import subprocess
import sys

from . import pqsig, rules
from .canonical import b64e, now_iso
from .config import (CONFIG_PATH, DATA_DIR, DEFAULT_ATTESTOR_NAMES, FILES_DIR, GENESIS_PATH, KEYS_DIR,
                     attestor_dir, hash_operator_password, public_path, signer_bin)

POLICIES = ("court", "release", "key-change")
DEMO_OPERATOR_PASSWORD = "Attestor@2026"


def run_dealer(t: int, n: int, period: int) -> dict:
    binary = signer_bin()
    if not binary.exists():
        raise SystemExit(f"Signer binary not found at {binary}. Build it first:  cd signer && go build -o ../bin/signer .")
    out = KEYS_DIR / f"period-{period}"
    subprocess.run([str(binary), "dealer", "-t", str(t), "-n", str(n), "-period", str(period), "-out", str(out)],
                   check=True, capture_output=True, text=True)
    return json.loads(public_path(period).read_text())


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description="Forenseal setup ceremony")
    ap.add_argument("--t", type=int, default=3, help="threshold (default 3)")
    ap.add_argument("--n", type=int, default=4, help="committee size, 2-6 (default 4)")
    ap.add_argument("--reset", action="store_true", help="delete existing data first")
    ap.add_argument("--base-port", type=int, default=8000)
    ap.add_argument("--lab-name", default="Digital Forensics Laboratory", help="shown on reports")
    ap.add_argument("--operator-approval", default="court,release,key-change",
                    help="steps that wait for attestor operators: any of court,release,key-change, or none")
    ap.add_argument("--operator-password", default=DEMO_OPERATOR_PASSWORD,
                    help="initial console password for every attestor operator (change it for real use)")
    args = ap.parse_args(argv)
    policies = [] if args.operator_approval.strip() in ("", "none") else [p.strip() for p in args.operator_approval.split(",")]
    if any(p not in POLICIES for p in policies):
        raise SystemExit(f"--operator-approval takes any of {', '.join(POLICIES)} or none")

    if not (2 <= args.t <= args.n <= 6):
        raise SystemExit("Need 2 <= t <= n <= 6 (limit of the threshold ML-DSA library).")
    if DATA_DIR.exists() and any(DATA_DIR.iterdir()):
        if not args.reset:
            raise SystemExit(f"{DATA_DIR} already exists. Use --reset to start again (this deletes all records).")
        shutil.rmtree(DATA_DIR)
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    FILES_DIR.mkdir()

    fork_free, live = rules.quorum_ok(args.t, args.n, 1)
    print(f"Committee: {args.t} of {args.n}.  Tolerates 1 corrupt attestor: "
          f"fork-free={'yes' if fork_free else 'NO'}, live={'yes' if live else 'NO'}")

    pub = run_dealer(args.t, args.n, 1)
    print(f"Key period 1 created: {args.n} shares, public key {pub['public_key_b64'][:24]}...")

    attestors = []
    for i in range(args.n):
        d = attestor_dir(i)
        d.mkdir(parents=True)
        pk, sk = pqsig.anchor_keygen()
        (d / "anchor_key.json").write_text(json.dumps({"alg": pqsig.ANCHOR_ALG, "public_key": b64e(pk), "secret_key": b64e(sk)}))
        (d / "operator.json").write_text(json.dumps(hash_operator_password(args.operator_password)))
        attestors.append({
            "id": i,
            "name": DEFAULT_ATTESTOR_NAMES[i],
            "url": f"http://127.0.0.1:{args.base_port + 100 + i}",
            "signer_url": f"http://127.0.0.1:{args.base_port - 900 + i}",
            "anchor_public_key": b64e(pk),
        })

    genesis = {
        "system": "PQ-CoC/v1",
        "created_at": now_iso(),
        "period": 1,
        "t": args.t,
        "n": args.n,
        "committee_alg": pqsig.COMMITTEE_ALG,
        "committee_public_key": pub["public_key_b64"],
        "anchor_alg": pqsig.ANCHOR_ALG,
        "attestors": [{"id": a["id"], "name": a["name"], "anchor_public_key": a["anchor_public_key"]} for a in attestors],
    }
    GENESIS_PATH.write_text(json.dumps(genesis, indent=2))

    config = {
        "lab_name": args.lab_name,
        "t": args.t,
        "n": args.n,
        "coordinator_url": f"http://127.0.0.1:{args.base_port}",
        "coordinator_port": args.base_port,
        "internal_token": secrets.token_hex(24),
        "attestors": attestors,
        "max_clock_skew_seconds": 3600,
        "auto_anchor_minutes": 5,
        "operator_approval": policies,
    }
    CONFIG_PATH.write_text(json.dumps(config, indent=2))
    print(f"Wrote {GENESIS_PATH} (publish this: it is the verifier's root of trust)")
    print(f"Wrote {CONFIG_PATH}")
    print(f"Operator approval needed for: {', '.join(policies) or 'nothing (all automatic)'}")
    for a in attestors:
        print(f"  Attestor console A{a['id']} ({a['name']}): {a['url']}/console")
    if args.operator_password == DEMO_OPERATOR_PASSWORD:
        print(f"  Operator password for every console: {DEMO_OPERATOR_PASSWORD}  (demo default; change it for real use)")
    print("Done. Start everything with:  python -m pqcoc.run_all")


if __name__ == "__main__":
    main(sys.argv[1:])
