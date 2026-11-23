"""Offline OpenPGP v4 cryptographic verification against pinned release keys.

Uses only the Python standard library (RFC 4880, RFC 9580, RSA PKCS#1 v1.5 and Ed25519
per RFC 8032). No external processes, no key servers, no network, no user keyring.
"""
from __future__ import annotations

import base64
import hashlib
import re
import struct
from typing import Iterator

from .models import PinnedKeyAnchor, RecipeGenerationError, sha256_hex

DIGEST_INFO = {
    8: bytes.fromhex("3031300d060960864801650304020105000420"),
    10: bytes.fromhex("3051300d060960864801650304020305000440"),
}
HASHES = {8: hashlib.sha256, 10: hashlib.sha512}
ED25519_OID = bytes.fromhex("2b06010401da470f01")

_FINGERPRINT_RE = re.compile(r"\A[0-9A-F]{40}\Z")
_SHA256_RE = re.compile(r"\A[0-9a-f]{64}\Z")

# Ed25519 group constants (RFC 8032 section 5.1)
_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)


def _ed_add(
    a: tuple[int, int, int, int], b: tuple[int, int, int, int]
) -> tuple[int, int, int, int]:
    cap_a = (a[1] - a[0]) * (b[1] - b[0]) % _P
    cap_b = (a[1] + a[0]) * (b[1] + b[0]) % _P
    cap_c = 2 * a[3] * b[3] * _D % _P
    cap_e = 2 * a[2] * b[2] % _P
    return (
        (cap_b - cap_a) * (cap_e - cap_c) % _P,
        (cap_e + cap_c) * (cap_b + cap_a) % _P,
        (cap_e - cap_c) * (cap_e + cap_c) % _P,
        (cap_b - cap_a) * (cap_b + cap_a) % _P,
    )


def _ed_mul(scalar: int, point: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    result = (0, 1, 1, 0)
    while scalar > 0:
        if scalar & 1:
            result = _ed_add(result, point)
        point, scalar = _ed_add(point, point), scalar >> 1
    return result


def _ed_recover_x(y: int, sign: int) -> int | None:
    if y >= _P:
        return None
    x2 = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P)
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = x * _SQRT_M1 % _P
    if (x * x - x2) % _P != 0:
        return None
    return _P - x if (x & 1) != sign else x


def _ed_decompress(data: bytes) -> tuple[int, int, int, int] | None:
    if len(data) != 32:
        return None
    y = int.from_bytes(data, "little")
    sign, y = y >> 255, y & ((1 << 255) - 1)
    x = _ed_recover_x(y, sign)
    return None if x is None else (x, y, 1, x * y % _P)


_GY = 4 * pow(5, _P - 2, _P) % _P
_GX = _ed_recover_x(_GY, 0)
assert _GX is not None
_G = (_GX, _GY, 1, _GX * _GY % _P)


def ed25519_verify(public: bytes, message: bytes, sig: bytes) -> bool:
    if len(public) != 32 or len(sig) != 64:
        return False
    pt_a = _ed_decompress(public)
    pt_r = _ed_decompress(sig[:32])
    s = int.from_bytes(sig[32:], "little")
    if pt_a is None or pt_r is None or s >= _L:
        return False
    h = int.from_bytes(hashlib.sha512(sig[:32] + public + message).digest(), "little") % _L
    left = _ed_mul(s, _G)
    right = _ed_add(pt_r, _ed_mul(h, pt_a))
    return (
        (left[0] * right[2] - right[0] * left[2]) % _P == 0
        and (left[1] * right[2] - right[1] * left[2]) % _P == 0
    )


def dearmor(text: str) -> bytes:
    lines = text.strip().splitlines()
    if "" not in lines or len(lines) < 3:
        raise ValueError("invalid ASCII armor block")
    blank = lines.index("")
    body_lines = [line for line in lines[blank + 1 : -1] if not line.startswith("=")]
    if not body_lines:
        raise ValueError("empty ASCII armor payload")
    return base64.b64decode("".join(body_lines), validate=True)


def packets(data: bytes) -> Iterator[tuple[int, bytes]]:
    if not data:
        raise ValueError("empty OpenPGP packet stream")
    i = 0
    while i < len(data):
        tag = data[i]
        i += 1
        if tag & 0xC0 == 0xC0 and i < len(data) and data[i] < 192:
            kind, length, i = tag & 0x3F, data[i], i + 1
        elif tag & 0xC0 == 0xC0 and i + 1 < len(data) and data[i] < 224:
            kind, length, i = tag & 0x3F, ((data[i] - 192) << 8) + data[i + 1] + 192, i + 2
        elif tag & 0xC0 == 0xC0 and i + 4 < len(data) and data[i] == 255:
            kind, length, i = tag & 0x3F, struct.unpack(">I", data[i + 1 : i + 5])[0], i + 5
        elif tag & 0xC0 == 0x80 and (tag & 3) < 3:
            width = 1 << (tag & 3)
            if i + width > len(data):
                raise ValueError("truncated old-format packet length")
            kind, length, i = (tag >> 2) & 0x0F, int.from_bytes(data[i : i + width], "big"), i + width
        else:
            raise ValueError(f"packet form {tag:#x} not accepted")
        if i + length > len(data):
            raise ValueError("truncated OpenPGP packet body")
        yield kind, data[i : i + length]
        i += length


def _mpi(blob: bytes, offset: int) -> tuple[int, int]:
    if offset + 2 > len(blob):
        raise ValueError("truncated MPI header")
    bits = struct.unpack(">H", blob[offset : offset + 2])[0]
    size = (bits + 7) // 8
    if offset + 2 + size > len(blob):
        raise ValueError("truncated MPI payload")
    return int.from_bytes(blob[offset + 2 : offset + 2 + size], "big"), offset + 2 + size


def extract_primary_key(armored: str) -> tuple[str, int, Any]:
    pkt_list = list(packets(dearmor(armored)))
    primary_count = sum(1 for kind, _ in pkt_list if kind == 6)
    if primary_count != 1:
        raise ValueError(f"expected exactly 1 primary key packet, found {primary_count}")
    kind, body = pkt_list[0]
    if kind != 6 or len(body) < 6 or body[0] != 4:
        raise ValueError("first packet is not a v4 primary public key")
    fingerprint = hashlib.sha1(b"\x99" + struct.pack(">H", len(body)) + body).hexdigest().upper()
    algo = body[5]
    if algo == 1:
        n, offset = _mpi(body, 6)
        e, _ = _mpi(body, offset)
        return fingerprint, 1, (n, e)
    if algo == 22 and len(body) >= 7 + body[6] and body[7 : 7 + body[6]] == ED25519_OID:
        raw_pt, _ = _mpi(body, 7 + body[6])
        return fingerprint, 22, raw_pt.to_bytes(33, "big")[1:]
    raise ValueError(f"unsupported OpenPGP public key algorithm: {algo}")


def parse_v4_signature(body: bytes) -> dict[str, Any]:
    if len(body) < 10 or body[0] != 4:
        raise ValueError("not a v4 signature packet")
    sig_type = body[1]
    algo = body[2]
    hash_id = body[3]
    if hash_id not in HASHES:
        raise ValueError(f"unsupported OpenPGP hash algorithm: {hash_id}")
    hashed_len = struct.unpack(">H", body[4:6])[0]
    hashed_end = 6 + hashed_len
    if hashed_end + 2 > len(body):
        raise ValueError("truncated hashed subpackets")
    unhashed_len = struct.unpack(">H", body[hashed_end : hashed_end + 2])[0]
    offset = hashed_end + 2 + unhashed_len + 2
    if offset > len(body):
        raise ValueError("truncated signature packet")
    values: list[int] = []
    while offset < len(body):
        val, offset = _mpi(body, offset)
        values.append(val)
    if not values:
        raise ValueError("signature packet carries no MPIs")
    if algo == 1:
        if len(values) != 1:
            raise ValueError("RSA signature must have 1 MPI")
        material: Any = values[0]
    elif algo == 22:
        if len(values) != 2:
            raise ValueError("Ed25519 signature must have 2 MPIs")
        material = b"".join(v.to_bytes(32, "big") for v in values)
    else:
        raise ValueError(f"unsupported signature algorithm: {algo}")
    return {
        "sig_type": sig_type,
        "algorithm": algo,
        "hash": hash_id,
        "hashed_part": body[:hashed_end],
        "material": material,
    }


def compute_signed_digest(data: bytes, sig: dict[str, Any]) -> bytes:
    part = sig["hashed_part"]
    hasher = HASHES[sig["hash"]]
    return hasher(data + part + b"\x04\xff" + struct.pack(">I", len(part))).digest()


def verify_public_key_signature(
    algorithm: int, key: Any, hash_id: int, digest: bytes, material: Any
) -> bool:
    if algorithm == 22:
        if not isinstance(material, bytes):
            return False
        return ed25519_verify(key, digest, material)
    if algorithm == 1:
        if not isinstance(material, int):
            return False
        n, e = key
        if material <= 0 or material >= n:
            return False
        size = (n.bit_length() + 7) // 8
        prefix = DIGEST_INFO[hash_id]
        pad_len = size - 3 - len(prefix) - len(digest)
        if pad_len < 8:
            return False
        expected = b"\x00\x01" + (b"\xff" * pad_len) + b"\x00" + prefix + digest
        return pow(material, e, n).to_bytes(size, "big") == expected
    return False


def verify_key_self_certifications(armored_key: str) -> int:
    pkt_list = list(packets(dearmor(armored_key)))
    key_body = pkt_list[0][1]
    _, algorithm, material = extract_primary_key(armored_key)
    certified_count = 0
    uid: bytes | None = None
    for kind, body in pkt_list[1:]:
        if kind == 2 and len(body) >= 4 and body[0] == 4 and body[1] == 0x20:
            raise ValueError("primary key carries a key revocation signature (0x20)")
        if kind in (13, 14, 17):
            uid = body if kind == 13 else None
        elif kind == 2 and uid is not None and len(body) >= 6 and 0x10 <= body[1] <= 0x13 and body[3] in HASHES:
            sig = parse_v4_signature(body)
            digest = compute_signed_digest(
                b"\x99"
                + struct.pack(">H", len(key_body))
                + key_body
                + b"\xb4"
                + struct.pack(">I", len(uid))
                + uid,
                sig,
            )
            if sig["algorithm"] == algorithm and verify_public_key_signature(
                algorithm, material, sig["hash"], digest, sig["material"]
            ):
                certified_count += 1
    return certified_count


def verify_detached_signature(
    document: bytes,
    detached_signature: bytes,
    armored_key: str,
) -> bool:
    try:
        raw_sig = (
            dearmor(detached_signature.decode("utf-8"))
            if detached_signature.lstrip().startswith(b"-----BEGIN ")
            else detached_signature
        )
        sig_packets = [pkt for pkt in packets(raw_sig) if pkt[0] == 2]
        if len(sig_packets) != 1:
            return False
        sig = parse_v4_signature(sig_packets[0][1])
        if sig["sig_type"] != 0x00:
            return False
        _, algorithm, key_material = extract_primary_key(armored_key)
        if sig["algorithm"] != algorithm:
            return False
        digest = compute_signed_digest(document, sig)
        return verify_public_key_signature(
            algorithm, key_material, sig["hash"], digest, sig["material"]
        )
    except Exception:
        return False


def validate_pinned_keyring_and_signature(
    *,
    pinned_keys: tuple[PinnedKeyAnchor, ...],
    signer_fingerprint: str,
    manifest_bytes: bytes,
    signature_bytes: bytes,
) -> str:
    """Validate the pinned keyring and verify the detached OpenPGP signature.

    Returns the verified signer fingerprint or raises RecipeGenerationError.
    """
    if not pinned_keys:
        raise RecipeGenerationError(
            "SIGNATURE_UNPROVABLE_HOLD",
            "pinned keyring is empty; mandatory signature cannot be verified",
            status="HOLD",
            hold_required=True,
        )

    seen_fingerprints: set[str] = set()
    keys_by_fingerprint: dict[str, PinnedKeyAnchor] = {}

    for anchor in pinned_keys:
        if not _FINGERPRINT_RE.fullmatch(anchor.fingerprint):
            raise RecipeGenerationError(
                "INVALID_KEY_ANCHOR",
                f"key fingerprint '{anchor.fingerprint}' is not a 40-char uppercase hex v4 fingerprint",
            )
        if not _SHA256_RE.fullmatch(anchor.file_sha256):
            raise RecipeGenerationError(
                "INVALID_KEY_ANCHOR",
                f"key file_sha256 '{anchor.file_sha256}' is not a 64-char lowercase hex SHA-256",
            )
        if anchor.filename != f"{anchor.fingerprint}.asc":
            raise RecipeGenerationError(
                "INVALID_KEY_ANCHOR",
                f"key filename '{anchor.filename}' does not match '{anchor.fingerprint}.asc'",
            )
        if anchor.fingerprint in seen_fingerprints:
            raise RecipeGenerationError(
                "INVALID_KEY_ANCHOR",
                f"duplicate key fingerprint '{anchor.fingerprint}' in PINNED keyring",
            )
        actual_sha = sha256_hex(anchor.armored_public_key)
        if actual_sha != anchor.file_sha256:
            raise RecipeGenerationError(
                "INVALID_KEY_ANCHOR",
                f"key file hash mismatch for {anchor.filename}: actual {actual_sha}, pinned {anchor.file_sha256}",
            )
        try:
            computed_fpr, _, _ = extract_primary_key(anchor.armored_public_key)
            cert_count = verify_key_self_certifications(anchor.armored_public_key)
        except Exception as exc:
            raise RecipeGenerationError(
                "INVALID_KEY_ANCHOR",
                f"malformed or revoked key {anchor.filename}: {exc}",
            ) from exc
        if computed_fpr != anchor.fingerprint:
            raise RecipeGenerationError(
                "INVALID_KEY_ANCHOR",
                f"primary key fingerprint {computed_fpr} does not match pinned {anchor.fingerprint}",
            )
        if cert_count < 1:
            raise RecipeGenerationError(
                "INVALID_KEY_ANCHOR",
                f"key {anchor.filename} has no valid primary self-certification",
            )
        seen_fingerprints.add(anchor.fingerprint)
        keys_by_fingerprint[anchor.fingerprint] = anchor

    if not _FINGERPRINT_RE.fullmatch(signer_fingerprint):
        raise RecipeGenerationError(
            "INVALID_SIGNATURE",
            f"signer fingerprint '{signer_fingerprint}' is malformed",
        )
    if signer_fingerprint not in keys_by_fingerprint:
        raise RecipeGenerationError(
            "INVALID_SIGNATURE",
            f"signer '{signer_fingerprint}' is not in the pinned keyring",
        )

    signer_anchor = keys_by_fingerprint[signer_fingerprint]
    if not verify_detached_signature(manifest_bytes, signature_bytes, signer_anchor.armored_public_key):
        raise RecipeGenerationError(
            "INVALID_SIGNATURE",
            f"detached signature failed cryptographic verification against pinned key {signer_fingerprint}",
        )

    return signer_fingerprint
