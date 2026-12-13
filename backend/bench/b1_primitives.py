"""B1: signature speed and sizes, hashing speed, and one threshold seal vs t signatures.

    cd backend && python -m bench.b1_primitives
"""

from __future__ import annotations

import hashlib
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from pqcrypto.sign import ml_dsa_44, ml_dsa_65, slh_dsa_sha2_128s

from .common import machine, stats, timeit_ms, write_csv

MSG = os.urandom(600)  # about the size of a canonical custody record
CTX = b"bench"


def pq(name, mod, n_sign, n_other):
    pk, sk = mod.keygen()
    sig = mod.sign(sk, MSG, context=CTX)
    rows = []
    for op, fn, n in (("keygen", mod.keygen, n_other),
                      ("sign", lambda: mod.sign(sk, MSG, context=CTX), n_sign),
                      ("verify", lambda: mod.verify(pk, MSG, sig, context=CTX), n_other)):
        s = stats(timeit_ms(fn, n, warmup=1))
        rows.append({"scheme": name, "op": op, **{f"{k}_ms" if k not in ("n",) else k: v for k, v in s.items()}})
    return rows, {"scheme": name, "public_key_bytes": len(pk), "secret_key_bytes": len(sk), "signature_bytes": len(sig)}


def classical():
    rows, sizes = [], []
    k = ec.generate_private_key(ec.SECP256R1())
    sig = k.sign(MSG, ec.ECDSA(hashes.SHA256()))
    pkb = k.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint)
    for op, fn in (("keygen", lambda: ec.generate_private_key(ec.SECP256R1())),
                   ("sign", lambda: k.sign(MSG, ec.ECDSA(hashes.SHA256()))),
                   ("verify", lambda: k.public_key().verify(sig, MSG, ec.ECDSA(hashes.SHA256())))):
        s = stats(timeit_ms(fn, 500))
        rows.append({"scheme": "ECDSA P-256 (classical)", "op": op, **{f"{a}_ms" if a != "n" else a: v for a, v in s.items()}})
    sizes.append({"scheme": "ECDSA P-256 (classical)", "public_key_bytes": len(pkb), "secret_key_bytes": 32, "signature_bytes": len(sig)})
    e = ed25519.Ed25519PrivateKey.generate()
    esig = e.sign(MSG)
    for op, fn in (("keygen", ed25519.Ed25519PrivateKey.generate), ("sign", lambda: e.sign(MSG)),
                   ("verify", lambda: e.public_key().verify(esig, MSG))):
        s = stats(timeit_ms(fn, 500))
        rows.append({"scheme": "Ed25519 (classical)", "op": op, **{f"{a}_ms" if a != "n" else a: v for a, v in s.items()}})
    sizes.append({"scheme": "Ed25519 (classical)", "public_key_bytes": 32, "secret_key_bytes": 32, "signature_bytes": 64})
    return rows, sizes


def hashing():
    buf = os.urandom(64 * 2**20)
    rows = []
    for name, ctor in (("SHA3-256", hashlib.sha3_256), ("SHA-256", hashlib.sha256), ("SHA-1", hashlib.sha1), ("MD5", hashlib.md5)):
        s = stats(timeit_ms(lambda: ctor(buf).digest(), 5, warmup=1))
        rows.append({"hash": name, "MB_per_s": 64 / (s["median"] / 1e3), "median_ms_per_64MB": s["median"]})
    return rows


def quorum_certificate(rounds=15, per_round=100):
    """t separate ML-DSA-44 signatures vs one threshold signature.
    Runs are interleaved so CPU noise hits both the same way."""
    keys = [ml_dsa_44.keygen() for _ in range(6)]
    sigs = [ml_dsa_44.sign(sk, MSG, context=CTX) for _, sk in keys]
    configs = ((2, 3), (3, 4), (3, 5), (4, 6))
    samples = {c: [] for c in configs}
    single = []
    for _ in range(rounds):
        single += timeit_ms(lambda: ml_dsa_44.verify(keys[0][0], MSG, sigs[0], context=CTX), per_round, warmup=5)
        for t, n in configs:
            def verify_all(t=t):
                for i in range(t):
                    ml_dsa_44.verify(keys[i][0], MSG, sigs[i], context=CTX)
            samples[(t, n)] += timeit_ms(verify_all, per_round, warmup=5)
    one = stats(single)["median"]
    rows = []
    for t, n in configs:
        rows.append({"t": t, "n": n,
                     "threshold_sig_bytes": len(sigs[0]), "threshold_verify_ms": one, "threshold_public_keys_to_trust": 1,
                     "quorum_cert_bytes": t * len(sigs[0]) + t,  # t signatures + t one-byte signer ids
                     "quorum_cert_verify_ms": stats(samples[(t, n)])["median"], "quorum_cert_public_keys_to_trust": n})
    return rows


def main():
    print("B1 primitives on", machine().get("cpu"))
    rows, sizes = [], []
    for name, mod, n_sign, n_other in (("ML-DSA-44", ml_dsa_44, 300, 300), ("ML-DSA-65", ml_dsa_65, 300, 300),
                                       ("SLH-DSA-SHA2-128s", slh_dsa_sha2_128s, 10, 30)):
        r, s = pq(name, mod, n_sign, n_other)
        rows += r
        sizes.append(s)
    r, s = classical()
    write_csv("b1_primitives.csv", rows + r)
    write_csv("b1_sizes.csv", sizes + s)
    write_csv("b1_hashing.csv", hashing())
    write_csv("b1_quorum_certificate.csv", quorum_certificate())


if __name__ == "__main__":
    main()
