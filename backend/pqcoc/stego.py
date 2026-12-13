"""Steganography on evidence images.

Custody marks: a working copy of an image gets an encrypted mark in its pixels
(source item, issuer, recipient, release number), and the release is sealed as a
DERIVE event. The payload is AES-256-GCM ("FSM1" | nonce | ciphertext+tag),
written by LSB matching at keyed pseudo-random positions (BLAKE2b, at most 2 % of
samples), each bit 3 times. The copy is a new PNG; the evidence is never changed.

Hidden-data check: data appended after the image end (PNG IEND, JPEG EOI, BMP
size), chi-square attack (Westfeld & Pfitzmann 1999), RS analysis (Fridrich,
Goljan & Du 2001), an LSB-plane picture, and whether one of our marks is there.
Anything found can be carved into a sealed extracted file.

Demo helper: python -m pqcoc.stegotool --help
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import io
import json
import math
import os
from pathlib import Path
from typing import Optional

import numpy as np
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from PIL import Image

VERSION = "1.0"
MARK_MAGIC = b"FSM1"
REPEAT = 3
MAX_RATE = 0.02            # a mark may use at most 2 % of the colour samples
LOSSLESS = {"PNG", "BMP", "TIFF", "GIF", "PPM", "TGA", "PCX"}
Image.MAX_IMAGE_PIXELS = 120_000_000


class StegoError(ValueError):
    pass


def stego_secret(data_dir: Path) -> bytes:
    """The lab's stego secret (32 random bytes in data/stego.key, created on first use)."""
    p = Path(data_dir) / "stego.key"
    if not p.exists():
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(os.urandom(32))
        try:
            os.chmod(p, 0o600)
        except OSError:
            pass
    return p.read_bytes()


def _subkey(secret: bytes, label: bytes) -> bytes:
    return hmac.new(secret, b"Forenseal stego v1 " + label, hashlib.sha256).digest()


def _positions(key: bytes, n: int, count: int) -> np.ndarray:
    """First `count` distinct sample indices of a keyed pseudo-random stream over range(n)."""
    if count > n:
        raise StegoError("image too small")
    out, seen, ctr = [], set(), 0
    while len(out) < count:
        block = hashlib.blake2b(ctr.to_bytes(8, "big"), key=key, digest_size=64).digest()
        ctr += 1
        for v in np.frombuffer(block, dtype=">u8"):
            i = int(v % n)
            if i not in seen:
                seen.add(i)
                out.append(i)
                if len(out) == count:
                    break
    return np.array(out, dtype=np.int64)


def _open(data: bytes) -> Image.Image:
    try:
        img = Image.open(io.BytesIO(data))
        img.load()
        return img
    except Exception:
        raise StegoError("This file is not an image Forenseal can read (PNG, JPEG, BMP, TIFF, GIF, WebP).")


def _rgb(img: Image.Image):
    """(H x W x 3 uint8 array, alpha band or None)."""
    alpha = None
    if img.mode in ("RGBA", "LA") or (img.mode == "P" and "transparency" in img.info):
        rgba = img.convert("RGBA")
        alpha = rgba.getchannel("A")
        rgb = rgba.convert("RGB")
    else:
        rgb = img.convert("RGB")
    return np.array(rgb, dtype=np.uint8), alpha


def _bits(data: bytes) -> np.ndarray:
    return np.unpackbits(np.frombuffer(data, dtype=np.uint8))


def _bytes(bits: np.ndarray) -> bytes:
    return np.packbits(bits.astype(np.uint8)).tobytes()


def _png(arr: np.ndarray, alpha, icc=None) -> bytes:
    img = Image.fromarray(arr, "RGB")
    if alpha is not None:
        img.putalpha(alpha)
    buf = io.BytesIO()
    kw = {"icc_profile": icc} if icc else {}
    img.save(buf, "PNG", optimize=False, **kw)
    return buf.getvalue()


def mark_capacity(width: int, height: int) -> int:
    """Largest payload frame (bytes) a mark may carry in an image of this size."""
    usable = int(width * height * 3 * MAX_RATE) // REPEAT
    return max(0, (usable - 16) // 8)


def embed_mark(image: bytes, payload: dict, secret: bytes) -> bytes:
    """Return a PNG copy of `image` carrying the encrypted custody mark."""
    img = _open(image)
    icc = img.info.get("icc_profile")
    arr, alpha = _rgb(img)
    flat = arr.reshape(-1).astype(np.int16)
    pt = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
    nonce = os.urandom(12)
    frame = MARK_MAGIC + nonce + AESGCM(_subkey(secret, b"aead")).encrypt(nonce, pt, MARK_MAGIC)
    if len(frame) > mark_capacity(arr.shape[1], arr.shape[0]):
        raise StegoError(f"The image is too small to carry a custody mark ({arr.shape[1]}x{arr.shape[0]}). "
                         "Use an image of at least about 300 x 300 pixels.")
    logical = np.concatenate([_bits(len(frame).to_bytes(2, "big")), _bits(frame)])
    bits = np.repeat(logical, REPEAT)
    pos = _positions(_subkey(secret, b"positions"), flat.size, bits.size)
    vals = flat[pos]
    need = (vals & 1) != bits
    rng = np.random.default_rng(int.from_bytes(os.urandom(8), "big"))
    step = np.where(rng.random(bits.size) < 0.5, -1, 1)
    step[vals == 0] = 1
    step[vals == 255] = -1
    flat[pos[need]] = vals[need] + step[need]
    return _png(flat.astype(np.uint8).reshape(arr.shape), alpha, icc)


def _read_logical(flat: np.ndarray, pos: np.ndarray) -> tuple:
    votes = (flat[pos] & 1).reshape(-1, REPEAT)
    s = votes.sum(axis=1)
    bits = (s * 2 > REPEAT).astype(np.uint8)
    disagree = int(np.count_nonzero((s != 0) & (s != REPEAT)))
    return bits, disagree


def extract_mark(image: bytes, secret: bytes) -> Optional[dict]:
    """The custody mark in `image`, or None if there is none (or it was destroyed)."""
    try:
        arr, _ = _rgb(_open(image))
    except StegoError:
        return None
    flat = arr.reshape(-1)
    key = _subkey(secret, b"positions")
    try:
        hdr_pos = _positions(key, flat.size, 16 * REPEAT)
    except StegoError:
        return None
    hbits, _ = _read_logical(flat, hdr_pos)
    length = int.from_bytes(_bytes(hbits), "big")
    if length < len(MARK_MAGIC) + 12 + 16 or length > mark_capacity(arr.shape[1], arr.shape[0]):
        return None
    pos = _positions(key, flat.size, (16 + 8 * length) * REPEAT)
    bits, disagree = _read_logical(flat, pos)
    frame = _bytes(bits[16:])
    if frame[:4] != MARK_MAGIC:
        return None
    try:
        pt = AESGCM(_subkey(secret, b"aead")).decrypt(frame[4:16], frame[16:], MARK_MAGIC)
        payload = json.loads(pt)
    except Exception:
        return None
    return {"payload": payload, "bits": int(bits.size), "uncertain_bits": disagree}


def _gammq(a: float, x: float) -> float:
    """Regularised upper incomplete gamma Q(a, x) (Numerical Recipes)."""
    if x <= 0:
        return 1.0
    gln = math.lgamma(a)
    if x < a + 1:
        ap, s, d = a, 1.0 / a, 1.0 / a
        for _ in range(1000):
            ap += 1
            d *= x / ap
            s += d
            if abs(d) < abs(s) * 1e-12:
                break
        return max(0.0, 1.0 - s * math.exp(-x + a * math.log(x) - gln))
    b, c, d = x + 1 - a, 1e300, 1.0 / (x + 1 - a)
    h = d
    for i in range(1, 1000):
        an = -i * (i - a)
        b += 2
        d = an * d + b
        d = 1e-300 if abs(d) < 1e-300 else d
        c = b + an / c
        c = 1e-300 if abs(c) < 1e-300 else c
        d = 1.0 / d
        de = d * c
        h *= de
        if abs(de - 1) < 1e-12:
            break
    return min(1.0, math.exp(-x + a * math.log(x) - gln) * h)


def chi_square_p(hist: np.ndarray) -> float:
    """Probability that LSB replacement equalised the pairs of values (2k, 2k+1)."""
    even, odd = hist[0::2].astype(float), hist[1::2].astype(float)
    tot = even + odd
    keep = tot >= 10
    k = int(keep.sum())
    if k < 4:
        return 0.0
    exp = tot[keep] / 2
    chi = float((((even[keep] - exp) ** 2) / exp).sum())
    return _gammq((k - 1) / 2, chi / 2)


def chi_square_curve(stream: np.ndarray, points: int = 40) -> list:
    """p-value for growing prefixes (1/points, 2/points, ... of the stream)."""
    n = stream.size
    if n < points * 64:
        points = max(1, n // 64)
    edges = np.linspace(0, n, points + 1).astype(np.int64)
    hist = np.zeros(256, dtype=np.int64)
    curve = []
    for i in range(points):
        hist += np.bincount(stream[edges[i]:edges[i + 1]], minlength=256)
        curve.append(round(chi_square_p(hist), 4))
    return curve


def _flip_pos(x):
    return x ^ 1


def _flip_neg(x):
    return ((x + 1) ^ 1) - 1


def _rs_counts(g: np.ndarray) -> tuple:
    f0 = np.abs(np.diff(g, axis=1)).sum(axis=1)
    out = []
    for flip in (_flip_pos, _flip_neg):
        h = g.copy()
        h[:, 1:3] = flip(h[:, 1:3])
        f1 = np.abs(np.diff(h, axis=1)).sum(axis=1)
        out.append((float(np.mean(f1 > f0)), float(np.mean(f1 < f0))))
    return out  # [(R_M, S_M), (R_-M, S_-M)]


def rs_rate(channel: np.ndarray, max_groups: int = 1_500_000) -> float:
    """RS-analysis estimate of the LSB embedding rate (0 = none, 1 = every sample)."""
    h, w = channel.shape
    w4 = (w // 4) * 4
    if w4 == 0 or h == 0:
        return 0.0
    g = channel[:, :w4].astype(np.int16).reshape(-1, 4)
    if g.shape[0] > max_groups:
        g = g[np.linspace(0, g.shape[0] - 1, max_groups).astype(np.int64)]
    (rm0, sm0), (rn0, sn0) = _rs_counts(g)
    (rm1, sm1), (rn1, sn1) = _rs_counts(g ^ 1)
    d0, d1, dn0, dn1 = rm0 - sm0, rm1 - sm1, rn0 - sn0, rn1 - sn1
    a = 2 * (d1 + d0)
    b = dn0 - dn1 - d1 - 3 * d0
    c = d0 - dn0
    if abs(a) < 1e-12:
        x = -c / b if abs(b) > 1e-12 else 0.0
    else:
        disc = b * b - 4 * a * c
        if disc < 0:
            return 0.0
        r = [(-b + math.sqrt(disc)) / (2 * a), (-b - math.sqrt(disc)) / (2 * a)]
        x = min(r, key=abs)
    if abs(x - 0.5) < 1e-12:
        return 1.0
    return float(min(1.0, max(0.0, x / (x - 0.5))))


SIGNATURES = [
    (b"PK\x03\x04", "ZIP archive (or DOCX/XLSX/APK)", "zip"),
    (b"Rar!\x1a\x07", "RAR archive", "rar"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip archive", "7z"),
    (b"%PDF", "PDF document", "pdf"),
    (b"\xff\xd8\xff", "JPEG image", "jpg"),
    (b"\x89PNG\r\n\x1a\n", "PNG image", "png"),
    (b"GIF8", "GIF image", "gif"),
    (b"\x1f\x8b", "GZIP data", "gz"),
    (b"SQLite format 3\x00", "SQLite database", "sqlite"),
    (b"-----BEGIN PGP", "PGP block", "asc"),
]


def identify(blob: bytes) -> tuple:
    """(description, file extension) of a byte blob."""
    for sig, desc, ext in SIGNATURES:
        if blob.startswith(sig):
            return desc, ext
    sample = blob[:512]
    if sample and sum(32 <= b < 127 or b in (9, 10, 13) for b in sample) / len(sample) > 0.9:
        return "Text", "txt"
    return "Unrecognised binary data", "bin"


def _jpeg_end(data: bytes) -> Optional[int]:
    if not data.startswith(b"\xff\xd8"):
        return None
    i, n = 2, len(data)
    while i + 4 <= n:
        if data[i] != 0xFF:
            return None
        m = data[i + 1]
        if m == 0xD9:
            return i + 2
        if m == 0xFF:
            i += 1
            continue
        if 0xD0 <= m <= 0xD7 or m == 0x01:
            i += 2
            continue
        seg = int.from_bytes(data[i + 2:i + 4], "big")
        i += 2 + seg
        if m == 0xDA:  # entropy-coded data follows: scan to the next real marker
            while i + 1 < n:
                if data[i] == 0xFF and data[i + 1] != 0 and not (0xD0 <= data[i + 1] <= 0xD7):
                    break
                i += 1
    return None


def _png_end(data: bytes) -> Optional[int]:
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        return None
    i = 8
    while i + 12 <= len(data):
        ln = int.from_bytes(data[i:i + 4], "big")
        typ = data[i + 4:i + 8]
        i += 12 + ln
        if typ == b"IEND":
            return i
    return None


def _bmp_end(data: bytes) -> Optional[int]:
    if data[:2] != b"BM" or len(data) < 6:
        return None
    size = int.from_bytes(data[2:6], "little")
    return size if 0 < size <= len(data) else None


def _gif_end(data: bytes) -> Optional[int]:
    if data[:4] != b"GIF8" or len(data) < 13:
        return None
    i = 13
    if data[10] & 0x80:
        i += 3 * (2 << (data[10] & 7))

    def skip_subblocks(j):
        while j < len(data):
            n = data[j]
            j += 1
            if n == 0:
                return j
            j += n
        return None

    while i < len(data):
        b = data[i]
        if b == 0x3B:
            return i + 1
        if b == 0x21:
            i = skip_subblocks(i + 2)
        elif b == 0x2C:
            if i + 10 > len(data):
                return None
            flags = data[i + 9]
            i += 10
            if flags & 0x80:
                i += 3 * (2 << (flags & 7))
            i = skip_subblocks(i + 1)
        else:
            return None
        if i is None:
            return None
    return None


def trailing_data(data: bytes, fmt: str) -> Optional[dict]:
    end = {"PNG": _png_end, "JPEG": _jpeg_end, "MPO": _jpeg_end, "BMP": _bmp_end,
           "GIF": _gif_end}.get(fmt, lambda d: None)(data)
    if end is None or end >= len(data):
        return None
    tail = data[end:]
    if not tail.strip(b"\x00"):
        return {"offset": end, "bytes": len(tail), "kind": "Zero padding", "ext": "bin", "preview": ""}
    kind, ext = identify(tail)
    preview = tail[:160].decode("utf-8", "replace") if ext == "txt" else ""
    return {"offset": end, "bytes": len(tail), "kind": kind, "ext": ext, "preview": preview}


def lsb_picture(arr: np.ndarray, max_side: int = 520) -> str:
    """PNG (data URL) of the least-significant-bit plane, scaled with nearest-neighbour."""
    plane = ((arr & 1) * 255).astype(np.uint8)
    img = Image.fromarray(plane, "RGB")
    scale = max(img.width, img.height) / max_side
    if scale > 1:
        img = img.resize((max(1, int(img.width / scale)), max(1, int(img.height / scale))), Image.NEAREST)
    buf = io.BytesIO()
    img.save(buf, "PNG")
    return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode()


def _streams(arr: np.ndarray) -> dict:
    return {"RGB interleaved": arr.reshape(-1), "Red": arr[:, :, 0].reshape(-1),
            "Green": arr[:, :, 1].reshape(-1), "Blue": arr[:, :, 2].reshape(-1)}


def _sequential_extent(curve: list) -> float:
    """Fraction of the stream, from the start, where the chi-square p stays high.
    Sequential embedding gives high p and then a clear drop where the message ends;
    a curve that never drops is just a smooth histogram and isn't counted."""
    if not curve or curve[-1] >= 0.2:
        return 0.0
    k = 0
    for p in curve:
        if p < 0.5:
            break
        k += 1
    return k / len(curve) if curve else 0.0


def band_profile(arr: np.ndarray, bands: int = 32) -> list:
    """RS embedding-rate estimate for horizontal bands, top to bottom.
    Simple tools write from the first pixel, so the top bands light up."""
    h = arr.shape[0]
    bands = max(1, min(bands, h // 4))
    edges = np.linspace(0, h, bands + 1).astype(int)
    out = []
    for i in range(bands):
        part = arr[edges[i]:edges[i + 1]]
        out.append(round(sum(rs_rate(part[:, :, c]) for c in range(3)) / 3, 3))
    return out


def probe_header(stream: np.ndarray, expected: int = 0, region=None) -> Optional[dict]:
    """Does the LSB stream start with a payload (32-bit length + data, or plain text)?
    A length header that agrees with `expected` (the size the statistics suggest) is
    accepted even when the payload looks random (encrypted or compressed)."""
    head = _bytes((stream[:8 * 4100] & 1).astype(np.uint8))
    n = int.from_bytes(head[:4], "big")
    cap = stream.size // 8 - 4
    if 4 <= n <= cap:
        body = _bytes((stream[32:32 + 8 * min(n, 4096)] & 1).astype(np.uint8))
        kind, ext = identify(body)
        if ext == "bin" and ((expected and 0.4 * expected <= n <= 1.5 * expected + 1024)
                             or (region is not None and region(32 + 8 * n))):
            kind, ext = "Unrecognised binary data (likely encrypted or compressed)", "dat"
        if ext != "bin":
            return {"layout": "32-bit length header", "bytes": n, "kind": kind,
                    "preview": body[:160].decode("utf-8", "replace") if ext == "txt" else ""}
    kind, ext = identify(head[:256])
    if ext != "bin":
        return {"layout": "no header", "bytes": None, "kind": kind,
                "preview": head[:160].decode("utf-8", "replace") if ext == "txt" else ""}
    return None


def _region_check(arr: np.ndarray, name: str):
    """For a payload of `nbits` written from the first pixel: do the rows it would fill
    show clearly more LSB embedding (RS) than the same number of rows after them?"""
    per_row = arr.shape[1] * (3 if name == "RGB interleaved" else 1)

    def check(nbits: int) -> bool:
        rows = -(-nbits // per_row)
        if rows < 2 or 2 * rows > arr.shape[0]:
            return False
        inside = arr[:rows]
        after = arr[rows:2 * rows]
        # RS can read 0 on flat or saturated areas, so one clearly embedded channel is enough.
        for c in range(3):
            r_in, r_out = rs_rate(inside[:, :, c]), rs_rate(after[:, :, c])
            if r_in >= 0.3 and r_in - r_out >= 0.2:
                return True
        return False

    return check


def _expected(name: str, streams: dict, curves: dict, band_bytes: int) -> int:
    chi_bytes = int(_sequential_extent(curves[name]) * streams[name].size / 8)
    return max(chi_bytes, band_bytes if name == "RGB interleaved" else 0)


def _top_extent(profile: list) -> int:
    """Number of leading bands clearly more embedded than the rest of the image
    (RS by band is noisy, so a running mean from the top is used)."""
    if not profile:
        return 0
    base = float(np.median(profile))
    best, total = 0, 0.0
    for k, v in enumerate(profile, start=1):
        total += v
        if total / k >= max(0.25, base + 0.2) and v >= base + 0.1:
            best = k
        elif total / k < max(0.25, base + 0.2):
            break
    return best


def _bands_confirm(profile: list, fraction: float) -> bool:
    """Do the RS band estimates over the first `fraction` of the image confirm embedding?"""
    if not profile or fraction <= 0:
        return False
    k = max(1, int(round(fraction * len(profile))))
    return float(np.mean(profile[:k])) >= float(np.median(profile)) + 0.1


def analyse(data: bytes, secret: Optional[bytes] = None) -> dict:
    """Hidden-data check of one file. Returns findings and a verdict."""
    rep = {"tool": f"Forenseal hidden-data check {VERSION}", "size": len(data),
           "sha256": hashlib.sha256(data).hexdigest(), "findings": []}
    try:
        img = _open(data)
    except StegoError as e:
        rep.update(image=False, verdict="not_image", summary=str(e), carvable=[])
        return rep
    fmt = (img.format or "").upper()
    rep.update(image=True, format=fmt, width=img.width, height=img.height, mode=img.mode)
    find = rep["findings"]

    tail = trailing_data(data, fmt)
    rep["trailing"] = tail
    if tail and tail["kind"] != "Zero padding" and tail["bytes"] >= 16:
        find.append({"level": "alert", "text": f"{tail['bytes']:,} bytes hidden after the end of the {fmt} image "
                                              f"(at offset {tail['offset']:,}): {tail['kind']}."})

    arr, _ = _rgb(img)
    lossless = fmt in LOSSLESS
    palette = img.mode in ("P", "PA", "1")
    rep["lossless"] = lossless
    rep["palette"] = palette
    rep["lsb_plane"] = lsb_picture(arr)
    mark = extract_mark(data, secret) if secret else None
    rep["custody_mark"] = mark
    if mark:
        p = mark["payload"]
        find.append({"level": "info", "text": f"Forenseal custody mark present: release {p.get('r')} of {p.get('s')}, "
                                             f"issued to {p.get('to')}. This is a working copy issued by this lab."})
    rep["chi_square"] = rep["rs"] = rep["bands"] = rep["header"] = None
    if lossless and palette:
        find.append({"level": "info", "text": f"{fmt} with a colour palette: hidden bits would sit in the palette indices, "
                                             "not in the colours, so pixel-LSB tests do not apply. Appended data was checked."})
    elif lossless:
        streams = _streams(arr)
        curves = {name: chi_square_curve(s) for name, s in streams.items()}
        best = max(curves, key=lambda k: (_sequential_extent(curves[k]), sum(curves[k])))
        chi_extent = _sequential_extent(curves[best])
        rep["chi_square"] = {"stream": best, "curve": curves[best], "sequential_fraction": round(chi_extent, 3)}
        rs = {name: round(rs_rate(arr[:, :, i]), 4) for i, name in enumerate(("Red", "Green", "Blue"))}
        rs_mean = round(sum(rs.values()) / 3, 4)
        rep["rs"] = {"per_channel": rs, "mean": rs_mean, "max": max(rs.values())}
        profile = band_profile(arr)
        top = _top_extent(profile)
        rows = arr.shape[0] / len(profile)
        est = int(sum(profile[:top]) * rows * arr.shape[1] * 3 / 8)
        rep["bands"] = {"profile": profile, "top_bands": top, "estimated_bytes": est}
        header = None
        for name in ("RGB interleaved", "Red", "Green", "Blue"):
            header = probe_header(streams[name], _expected(name, streams, curves, est), _region_check(arr, name))
            if header:
                header["stream"] = name
                break
        rep["header"] = header
        if header:
            size = f"{header['bytes']:,} bytes, " if header["bytes"] else ""
            find.append({"level": "alert", "text": f"A hidden payload decodes directly from the {header['stream'].lower()} "
                                                  f"least-significant bits ({header['layout']}, {size}{header['kind']})."})
        if top:
            find.append({"level": "alert", "text": f"RS analysis by band: the top {top / len(profile):.0%} of the image carries "
                                                  f"LSB changes far above the rest (about {est:,} bytes written from the first pixel on)."})
        # Each stream runs row by row, so a prefix of it is the same fraction of the image's rows.
        if chi_extent >= 0.05 and (_bands_confirm(profile, chi_extent) or header):
            find.append({"level": "alert", "text": f"Chi-square attack: the first {chi_extent:.0%} of the {best.lower()} sample "
                                                  "stream shows the equalised value pairs that LSB replacement leaves."})
        elif chi_extent >= 0.05:
            rep["chi_square"]["sequential_fraction"] = 0.0
            find.append({"level": "info", "text": "Chi-square shows evened-out value pairs at the top of the image, but RS "
                                                 "analysis does not confirm embedding there; smooth image areas cause this."})
        if top:
            pass  # top-heavy: already reported, the global average would mislead
        elif rs_mean >= 0.2:
            find.append({"level": "alert", "text": f"RS analysis estimates that {rs_mean:.0%} of all colour samples carry "
                                                  "embedded bits (spread across the whole image)."})
        elif rs_mean >= 0.12:
            find.append({"level": "warn", "text": f"RS analysis estimates {rs_mean:.0%} embedding across the image "
                                                 "(clean photographs usually measure below 8 %). Examine further."})
    else:
        find.append({"level": "info", "text": f"{fmt or 'This format'} is lossy, so pixel-LSB tests do not apply. "
                                             "Appended data was checked; JPEG-domain tools (JSteg, F5, OutGuess) "
                                             "need a coefficient-level analyser."})

    alerts = [f for f in find if f["level"] == "alert"]
    warns = [f for f in find if f["level"] == "warn"]
    if alerts:
        rep["verdict"], rep["summary"] = "hidden_data", "Hidden data is very likely present."
    elif warns:
        rep["verdict"], rep["summary"] = "suspicious", "Some signs of hidden data; examine further."
    elif mark:
        rep["verdict"], rep["summary"] = "custody_mark", "Only this lab's own custody mark was found."
    else:
        rep["verdict"], rep["summary"] = "clean", "No sign of hidden data was found by these tests."
    lsb_found = bool(lossless and not palette and (rep["header"] or (rep["bands"] and rep["bands"]["top_bands"])
                                    or (rep["chi_square"] and rep["chi_square"]["sequential_fraction"] >= 0.05)))
    rep["carvable"] = ([("trailing")] if tail and tail["kind"] != "Zero padding" else []) + (["lsb"] if lsb_found else [])
    return rep


def carve(data: bytes, method: str) -> tuple:
    """(content bytes, description, extension) of hidden content found by `method`."""
    img = _open(data)
    fmt = (img.format or "").upper()
    if method == "trailing":
        t = trailing_data(data, fmt)
        if not t or t["kind"] == "Zero padding":
            raise StegoError("No data was appended after the end of this image.")
        return data[t["offset"]:], f"{t['bytes']} bytes appended after the end of the {fmt} image ({t['kind']})", t["ext"]
    if method != "lsb":
        raise StegoError("Unknown method.")
    if fmt not in LOSSLESS or img.mode in ("P", "PA", "1"):
        raise StegoError("LSB carving needs a lossless true-colour image (PNG, BMP, TIFF).")
    arr, _ = _rgb(img)
    streams = _streams(arr)
    curves = {k: chi_square_curve(v) for k, v in streams.items()}
    profile = band_profile(arr)
    top = _top_extent(profile)
    est = int(sum(profile[:top]) * arr.shape[0] / len(profile) * arr.shape[1] * 3 / 8)
    for name in ("RGB interleaved", "Red", "Green", "Blue"):
        h = probe_header(streams[name], _expected(name, streams, curves, est), _region_check(arr, name))
        if not h:
            continue
        raw = _bytes((streams[name] & 1).astype(np.uint8))
        if h["bytes"]:
            body = raw[4:4 + h["bytes"]]
        else:
            body = raw[:65536]
            for stop in (b"\x00", b"#####"):
                cut = body.find(stop)
                if cut > 0:
                    body = body[:cut]
                    break
        kind, ext = identify(body)
        return body, f"{len(body):,} bytes from the {name.lower()} least-significant bits ({h['layout']}): {kind}", ext
    best = max(curves, key=lambda k: _sequential_extent(curves[k]))
    extent = _sequential_extent(curves[best])
    chi_bytes = int(extent * streams[best].size / 8) if _bands_confirm(profile, extent) else 0
    if not top and chi_bytes < 64:
        raise StegoError("No sequential LSB payload was detected.")
    if chi_bytes > est:
        raw = _bytes((streams[best] & 1).astype(np.uint8))[:chi_bytes]
        kind, ext = identify(raw)
        return raw, f"{len(raw):,} bytes (estimated) from the start of the {best.lower()} least-significant bits: {kind}", ext
    raw = _bytes((streams["RGB interleaved"] & 1).astype(np.uint8))[:est]
    kind, ext = identify(raw)
    return raw, f"{len(raw):,} bytes (estimated) from the start of the RGB least-significant bits: {kind}", ext


def hide_sequential(cover: bytes, secret_file: bytes) -> bytes:
    """Hide a file like simple stego apps do: 32-bit length + bytes in the RGB LSBs from the first pixel."""
    img = _open(cover)
    arr, alpha = _rgb(img)
    flat = arr.reshape(-1).copy()
    bits = _bits(len(secret_file).to_bytes(4, "big") + secret_file)
    if bits.size > flat.size:
        raise StegoError(f"The cover image is too small: it holds at most {flat.size // 8 - 4:,} bytes.")
    flat[:bits.size] = (flat[:bits.size] & 0xFE) | bits
    return _png(flat.reshape(arr.shape), alpha)


def append_file(cover: bytes, secret_file: bytes) -> bytes:
    """Hide a file by appending it after the end of the image (copy /b cover.jpg+secret.zip)."""
    _open(cover)
    return cover + secret_file
