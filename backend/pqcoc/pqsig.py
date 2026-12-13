"""Signatures: ML-DSA-65 for handlers, threshold ML-DSA-44 for the committee (made
by the Go signer, verified here as plain FIPS 204) and SLH-DSA for anchors.
Each use has its own context string, so a signature can't be reused for another.
"""

from __future__ import annotations

from pqcrypto.sign import ml_dsa_44, ml_dsa_65, slh_dsa_sha2_128s

CTX_HANDLER = b"PQ-CoC/v1/handler-consent"
CTX_EVENT = b"PQ-CoC/v1/custody-event"
CTX_HANDLER_CERT = b"PQ-CoC/v1/handler-certificate"
CTX_HANDOVER = b"PQ-CoC/v1/key-handover"
CTX_ANCHOR = b"PQ-CoC/v1/archive-anchor"

HANDLER_ALG = "ML-DSA-65"
COMMITTEE_ALG = "ML-DSA-44 (threshold)"
ANCHOR_ALG = "SLH-DSA-SHA2-128s"


def _verify(mod, pk: bytes, msg: bytes, sig: bytes, ctx: bytes) -> bool:
    try:
        mod.verify(pk, msg, sig, context=ctx)
        return True
    except Exception:
        return False


# handler keys

def handler_keygen() -> tuple[bytes, bytes]:
    return ml_dsa_65.keygen()


def handler_sign(sk: bytes, msg: bytes) -> bytes:
    return ml_dsa_65.sign(sk, msg, context=CTX_HANDLER)


def handler_verify(pk: bytes, msg: bytes, sig: bytes) -> bool:
    return _verify(ml_dsa_65, pk, msg, sig, CTX_HANDLER)


# committee (threshold) key

def committee_verify(pk: bytes, msg: bytes, sig: bytes, ctx: bytes) -> bool:
    return _verify(ml_dsa_44, pk, msg, sig, ctx)


# archive anchor keys

def anchor_keygen() -> tuple[bytes, bytes]:
    return slh_dsa_sha2_128s.keygen()


def anchor_sign(sk: bytes, msg: bytes) -> bytes:
    return slh_dsa_sha2_128s.sign(sk, msg, context=CTX_ANCHOR)


def anchor_verify(pk: bytes, msg: bytes, sig: bytes) -> bool:
    return _verify(slh_dsa_sha2_128s, pk, msg, sig, CTX_ANCHOR)
