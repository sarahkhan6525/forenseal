"""Offline court verifier. Exits 0 if every check passes, 1 otherwise.

    python -m pqcoc.verify_cli --bundle bundle.json --file evidence.img
    python -m pqcoc.verify_cli --bundle bundle.json --genesis genesis.json
"""

from __future__ import annotations

import argparse
import json
import sys

from .config import GENESIS_PATH
from .verify import verify

SYMBOL = {"pass": "PASS", "fail": "FAIL", "warning": "WARN", "not_applicable": " -- "}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Forenseal court verifier")
    ap.add_argument("--bundle", required=True)
    ap.add_argument("--genesis", default=str(GENESIS_PATH))
    ap.add_argument("--file", help="the evidence file (optional)")
    ap.add_argument("--json", action="store_true", help="print the full report as JSON")
    args = ap.parse_args(argv)

    genesis = json.load(open(args.genesis))
    bundle = json.load(open(args.bundle))
    data = open(args.file, "rb").read() if args.file else None
    report = verify(genesis, bundle, file_bytes=data)

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"Subject: {report['subject']}")
        for c in report["checks"]:
            print(f"[{SYMBOL[c['status']]}] {c['id']} {c['title']}")
            for d in c["details"]:
                print(f"         {d}")
        print(f"\nVERDICT: {report['verdict'].upper()}")
    return 0 if report["verdict"] == "pass" else 1


if __name__ == "__main__":
    sys.exit(main())
