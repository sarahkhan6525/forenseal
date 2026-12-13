"""Start the backend on one computer: Go signers, attestors and the coordinator.

    python -m pqcoc.run_all

Ctrl+C stops everything; logs go to data/logs/. Attestors moved to other
laptops are started there with python -m pqcoc.node.
"""

from __future__ import annotations

import os
import signal
import socket
import sqlite3
import subprocess
import sys
import time

import httpx

from .config import DATA_DIR, attestor_dir, load_config, port_of, share_path, signer_bin


def lan_address() -> str:
    """This computer's address on the local network (for attestors on other laptops)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def attestor_period(i: int) -> int:
    db = attestor_dir(i) / "state.db"
    if db.exists():
        try:
            row = sqlite3.connect(db).execute("SELECT value FROM meta WHERE key='period'").fetchone()
            if row:
                return int(row[0])
        except sqlite3.Error:
            pass
    return 1


def wait_for(url: str, seconds: float = 20) -> bool:
    end = time.time() + seconds
    while time.time() < end:
        try:
            httpx.get(url, timeout=1)
            return True
        except Exception:
            time.sleep(0.3)
    return False


def main() -> None:
    cfg = load_config()
    logs = DATA_DIR / "logs"
    logs.mkdir(exist_ok=True)
    procs = []

    env = dict(os.environ, PQCOC_INTERNAL_TOKEN=cfg["internal_token"])
    local = [a for a in cfg["attestors"] if not a.get("remote")]
    remote = [a for a in cfg["attestors"] if a.get("remote")]
    bind, ip = "127.0.0.1", None
    if remote:
        # Signers on other laptops talk to ours directly, so listen on the network.
        ip = lan_address()
        bind = "0.0.0.0"
        env.update(PQCOC_BIND=bind, PQCOC_ADVERTISE=ip)

    def start(name, args):
        log = open(logs / f"{name}.log", "a")
        procs.append((name, subprocess.Popen(args, stdout=log, stderr=subprocess.STDOUT, env=env)))

    binary = signer_bin()
    if not binary.exists():
        sys.exit(f"Signer binary missing at {binary}. Build it:  cd signer && go build -o ../bin/signer .")

    for a in local:
        port = port_of(a["signer_url"])
        key = share_path(attestor_period(a["id"]), a["id"])
        args = [str(binary), "serve", "-id", str(a["id"]), "-listen", f"{bind}:{port}"]
        if key.exists():
            args += ["-key", str(key)]
        start(f"signer-{a['id']}", args)
    for a in local:
        start(f"attestor-{a['id']}", [sys.executable, "-m", "pqcoc.attestor", "--id", str(a["id"])])
    start("coordinator", [sys.executable, "-m", "pqcoc.coordinator"])

    ok = all(wait_for(a["url"] + "/health") for a in local) and wait_for(cfg["coordinator_url"] + "/api/meta")
    print("\nForenseal backend " + ("is running" if ok else "started with errors (see data/logs)"))
    print(f"  Coordinator API : {cfg['coordinator_url']}/api   (web app: cd web && npm run dev)")
    for a in local:
        print(f"  Attestor {a['id']} ({a['name']}) on this computer: console {a['url']}/console")
    if remote:
        print(f"\n  This computer's network address: {ip}")
        for a in remote:
            print(f"  Attestor {a['id']} ({a['name']}) runs on another laptop. Start it there with:")
            print(f"      bash scripts/attestor.sh attestor-{a['id']}.pqkit {ip}")
        print("  Sealing works as soon as enough attestors (here and on the other laptops) are online.")
    print("Press Ctrl+C to stop.\n")

    def stop(*_):
        for _, p in procs:
            p.terminate()
        for _, p in procs:
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                p.kill()
        sys.exit(0)

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    while True:
        time.sleep(1)
        for name, p in procs:
            if p.poll() is not None:
                print(f"{name} stopped (exit {p.returncode}); see data/logs/{name}.log")
                procs.remove((name, p))
                break


if __name__ == "__main__":
    main()
