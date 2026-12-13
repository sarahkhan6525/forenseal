"""Merkle tree with inclusion proofs (RFC 6962 style, SHA3-256).

Used for key-period closing roots and archive anchors. Leaves and inner nodes
get different prefixes so one can't pass for the other.
"""

from __future__ import annotations

import hashlib
from typing import List

EMPTY_ROOT = hashlib.sha3_256(b"").hexdigest()


def _leaf(h: str) -> bytes:
    return hashlib.sha3_256(b"\x00" + bytes.fromhex(h)).digest()


def _node(a: bytes, b: bytes) -> bytes:
    return hashlib.sha3_256(b"\x01" + a + b).digest()


def _split(n: int) -> int:
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def _root(leaves: List[bytes]) -> bytes:
    if len(leaves) == 1:
        return leaves[0]
    k = _split(len(leaves))
    return _node(_root(leaves[:k]), _root(leaves[k:]))


def root(hashes: List[str]) -> str:
    """Merkle root over a list of hex hashes (in order)."""
    if not hashes:
        return EMPTY_ROOT
    return _root([_leaf(h) for h in hashes]).hex()


def _path(index: int, leaves: List[bytes]) -> List[bytes]:
    if len(leaves) == 1:
        return []
    k = _split(len(leaves))
    if index < k:
        return _path(index, leaves[:k]) + [_root(leaves[k:])]
    return _path(index - k, leaves[k:]) + [_root(leaves[:k])]


def proof(hashes: List[str], index: int) -> List[str]:
    """Inclusion proof for ``hashes[index]``."""
    return [p.hex() for p in _path(index, [_leaf(h) for h in hashes])]


def verify(leaf_hash: str, index: int, size: int, proof_hex: List[str], expected_root: str) -> bool:
    """Check that ``leaf_hash`` sits at ``index`` in a tree of ``size`` leaves."""
    if index < 0 or index >= size:
        return False
    try:
        path = [bytes.fromhex(p) for p in proof_hex]
        node = _leaf(leaf_hash)
    except ValueError:
        return False

    def walk(i: int, n: int, path: List[bytes], node: bytes):
        if n == 1:
            return node if not path else None
        k = _split(n)
        if not path:
            return None
        sibling, rest = path[-1], path[:-1]
        if i < k:
            left = walk(i, k, rest, node)
            return None if left is None else _node(left, sibling)
        right = walk(i - k, n - k, rest, node)
        return None if right is None else _node(sibling, right)

    out = walk(index, size, path, node)
    return out is not None and out.hex() == expected_root
