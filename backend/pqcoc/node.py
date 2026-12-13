"""Run one attestor and its signer on its own laptop.

    python -m pqcoc.node attestor-2.pqkit 192.168.1.10

The address is the lab computer's (scripts/start.sh prints it). The first run
unpacks the kit into pq-coc/nodes/attestor-<id>/. Console: http://localhost:81xx/console
"""

from __future__ import annotations

import argparse
import getpass
import io
import json
import os
import signal
import socket
import sqlite3
import subprocess
import sys
import time
import zipfile
from pathlib import Path

import httpx

PROJECT_DIR = Path(__file__).resolve().parent.parent.parent
DEMO_PASSWORD = "Attestor@2026"


def own_address(towards: str) -> str:
    """Our address as seen from the lab computer."""
    if towards in ("127.0.0.1", "localhost"):
        return "127.0.0.1"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((towards, 9))
        return s.getsockname()[0]
    finally:
        s.close()


def unpack(kit: Path, password: str) -> Path:
    from .kit import open_kit
    aid, raw = open_kit(kit.read_bytes(), password)
    target = Path(os.environ.get("PQCOC_NODES_DIR") or PROJECT_DIR / "nodes") / f"attestor-{aid}"
    if (target / "config.json").exists():
        return target
    target.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        for name in z.namelist():
            if name.startswith("/") or ".." in Path(name).parts:
                raise SystemExit("kit contains an unsafe path")
        z.extractall(target)
    for share in target.glob("keys/period-*/share-*.json"):
        try:
            os.chmod(share, 0o600)
        except OSError:
            pass
    return target


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description="Run one Forenseal attestor on this laptop")
    ap.add_argument("kit", help="the attestor-<id>.pqkit file from the lab computer")
    ap.add_argument("lab", help="the lab computer's network address, e.g. 192.168.1.10")
    ap.add_argument("--password", help="operator password that protects the kit")
    args = ap.parse_args(argv)

    kit = Path(args.kit).expanduser().resolve()
    if not kit.exists():
        sys.exit(f"No kit file at {kit}")
    password = args.password or os.environ.get("PQCOC_OPERATOR_PASSWORD")
    if not password:
        password = getpass.getpass(f"Operator password for this attestor [Enter = {DEMO_PASSWORD}]: ") or DEMO_PASSWORD
    try:
        home = unpack(kit, password)
    except ValueError as e:
        sys.exit(f"Could not open the kit: {e}")

    cfg = json.loads((home / "config.json").read_text())
    aid = next(a["id"] for a in cfg["attestors"] if a.get("remote") and (home / f"attestor-{a['id']}").exists())
    me = cfg["attestors"][aid]
    lab = args.lab.replace("http://", "").split(":")[0].strip("/")
    cfg["coordinator_url"] = f"http://{lab}:{cfg['coordinator_port']}"
    (home / "config.json").write_text(json.dumps(cfg, indent=2))

    address = own_address(lab)
    bind = "127.0.0.1" if address == "127.0.0.1" else "0.0.0.0"
    aport = int(me["url"].rsplit(":", 1)[1])
    sport = int(me["signer_url"].rsplit(":", 1)[1])
    env = dict(os.environ, PQCOC_DATA=str(home), PQCOC_BIND=bind, PQCOC_ADVERTISE=address,
               PQCOC_INTERNAL_TOKEN=cfg["internal_token"], PQCOC_OWN_COMPUTER="1")

    period = 1
    db = home / f"attestor-{aid}" / "state.db"
    if db.exists():
        row = sqlite3.connect(db).execute("SELECT value FROM meta WHERE key='period'").fetchone()
        period = int(row[0]) if row else 1
    share = home / "keys" / f"period-{period}" / f"share-{aid}.json"

    name = "signer.exe" if os.name == "nt" else "signer"
    binary = Path(os.environ.get("PQCOC_SIGNER") or PROJECT_DIR / "bin" / name)
    if not binary.exists():
        sys.exit(f"Signer binary missing at {binary}. Run once:  bash scripts/setup-node.sh")
    logs = home / "logs"
    logs.mkdir(exist_ok=True)
    procs = []
    sargs = [str(binary), "serve", "-id", str(aid), "-listen", f"{bind}:{sport}"]
    if share.exists():
        sargs += ["-key", str(share)]
    procs.append(subprocess.Popen(sargs, env=env, stdout=open(logs / "signer.log", "a"), stderr=subprocess.STDOUT))
    procs.append(subprocess.Popen([sys.executable, "-m", "pqcoc.attestor", "--id", str(aid)], env=env,
                                  cwd=str(PROJECT_DIR / "backend"), stdout=open(logs / "attestor.log", "a"),
                                  stderr=subprocess.STDOUT))

    up = False
    for _ in range(60):
        try:
            httpx.get(f"http://127.0.0.1:{aport}/health", timeout=1)
            up = True
            break
        except Exception:
            time.sleep(0.4)
    lab_ok = False
    try:
        lab_ok = httpx.get(cfg["coordinator_url"] + "/api/meta", timeout=3).status_code == 200
    except Exception:
        pass

    print(f"\nAttestor {aid} ({me['name']}) {'is running' if up else 'did not start (see ' + str(logs) + ')'} on this computer")
    print(f"  Key share       : {'period ' + str(period) + ', ' + str(share) if share.exists() else 'none for the current period'}")
    print(f"  Operator console: http://localhost:{aport}/console" + (f"   (other devices: http://{address}:{aport}/console)" if bind != "127.0.0.1" else ""))
    print(f"  Lab computer    : {cfg['coordinator_url']}  {'reachable' if lab_ok else 'NOT reachable yet (is it running? same Wi-Fi? firewall?)'}")
    print("Press Ctrl+C to stop this attestor.\n")

    def stop(*_):
        for p in procs:
            p.terminate()
        for p in procs:
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                p.kill()
        sys.exit(0)

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    while True:
        time.sleep(1)
        for p in procs:
            if p.poll() is not None:
                print(f"A process stopped (exit {p.returncode}); see {logs}")
                stop()


if __name__ == "__main__":
    main(sys.argv[1:])
