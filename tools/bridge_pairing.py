"""Cryptography for Host pairing (docs/BRIDGE_PROTOCOL.md section 4.5).

Pure Python, standard library only:

  * X25519 (RFC 7748 section 5): scalar clamping and the Montgomery ladder.
  * HKDF-SHA256 (RFC 5869) on top of ``hmac`` / ``hashlib``.
  * ``derive_psk``: the section 4.5 key derivation that turns the X25519 shared secret
    into the new PSK string (64 lower-case hex characters).

This is test-tool code.  The ladder is written with ordinary Python integers and an
``if`` on the swap bit, so it is NOT constant-time: its timing depends on the private
key.  That is acceptable for a test client / mock bridge on a trusted machine, not for
production use (the firmware and the iPadOS app use real crypto libraries).
"""

from __future__ import annotations

import hashlib
import hmac
import os
from typing import Tuple

KEY_LEN = 32                     # X25519 private / public key and shared secret length
PAIR_LABEL = b"EBRG1 pair"       # section 4.5: HKDF info prefix (10 ASCII bytes)
PSK_OKM_LEN = 32                 # HKDF output length L; the PSK is its hex text (64 chars)

_P = 2 ** 255 - 19
_A24 = 121665
BASE_POINT = (9).to_bytes(KEY_LEN, "little")


# ---------------------------------------------------------------------------
# X25519 (RFC 7748)
# ---------------------------------------------------------------------------

def clamp_scalar(k: bytes) -> int:
    """RFC 7748 section 5 decodeScalar25519: clear bits 0-2 and 255, set bit 254."""
    if len(k) != KEY_LEN:
        raise ValueError("X25519 scalar must be 32 bytes")
    b = bytearray(k)
    b[0] &= 248
    b[31] &= 127
    b[31] |= 64
    return int.from_bytes(b, "little")


def decode_u(u: bytes) -> int:
    """RFC 7748 section 5 decodeUCoordinate: mask the top bit; non-canonical values are reduced mod p."""
    if len(u) != KEY_LEN:
        raise ValueError("X25519 u-coordinate must be 32 bytes")
    b = bytearray(u)
    b[31] &= 127
    return int.from_bytes(b, "little") % _P


def encode_u(u: int) -> bytes:
    return (u % _P).to_bytes(KEY_LEN, "little")


def x25519(k: bytes, u: bytes) -> bytes:
    """X25519(k, u) as in RFC 7748 section 5 (not constant-time, see the module docstring)."""
    scalar = clamp_scalar(k)
    x1 = decode_u(u)
    x2, z2, x3, z3 = 1, 0, x1, 1
    swap = 0
    p = _P
    for t in range(254, -1, -1):
        bit = (scalar >> t) & 1
        swap ^= bit
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = bit
        a = (x2 + z2) % p
        aa = a * a % p
        b = (x2 - z2) % p
        bb = b * b % p
        e = (aa - bb) % p
        c = (x3 + z3) % p
        d = (x3 - z3) % p
        da = d * a % p
        cb = c * b % p
        x3 = (da + cb) % p
        x3 = x3 * x3 % p
        z3 = (da - cb) % p
        z3 = x1 * (z3 * z3 % p) % p
        x2 = aa * bb % p
        z2 = e * ((aa + _A24 * e) % p) % p
    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    return encode_u(x2 * pow(z2, p - 2, p))


def public_key(private_key: bytes) -> bytes:
    """The X25519 public key of ``private_key`` (scalar times the base point u = 9)."""
    return x25519(private_key, BASE_POINT)


def generate_keypair() -> Tuple[bytes, bytes]:
    """A fresh ephemeral key pair (private, public) from os.urandom."""
    private = os.urandom(KEY_LEN)
    return private, public_key(private)


def is_all_zero(data: bytes) -> bool:
    """True for an all-zero shared secret (section 4.5: the exchange must be aborted).  Not constant-time."""
    return not any(data)


# ---------------------------------------------------------------------------
# HKDF-SHA256 (RFC 5869)
# ---------------------------------------------------------------------------

def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    if not salt:
        salt = bytes(hashlib.sha256().digest_size)        # RFC 5869 section 2.2: HashLen zero bytes
    return hmac.new(bytes(salt), bytes(ikm), hashlib.sha256).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    hash_len = hashlib.sha256().digest_size
    if not 0 <= length <= 255 * hash_len:
        raise ValueError("HKDF-SHA256 output length must be 0..%d" % (255 * hash_len))
    out = bytearray()
    block = b""
    counter = 1
    while len(out) < length:
        block = hmac.new(bytes(prk), block + bytes(info) + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return bytes(out[:length])


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    return hkdf_expand(hkdf_extract(salt, ikm), info, length)


# ---------------------------------------------------------------------------
# Section 4.5 key derivation
# ---------------------------------------------------------------------------

def pairing_salt(client_nonce: bytes, server_nonce: bytes) -> bytes:
    if len(client_nonce) != 16 or len(server_nonce) != 16:
        raise ValueError("nonces must be 16 bytes each")
    return bytes(client_nonce) + bytes(server_nonce)


def pairing_info(host_pub: bytes, bridge_pub: bytes) -> bytes:
    if len(host_pub) != KEY_LEN or len(bridge_pub) != KEY_LEN:
        raise ValueError("public keys must be 32 bytes each")
    return PAIR_LABEL + bytes(host_pub) + bytes(bridge_pub)


def derive_okm(shared: bytes, client_nonce: bytes, server_nonce: bytes, host_pub: bytes,
               bridge_pub: bytes) -> bytes:
    """okm = HKDF-SHA256(IKM = shared, salt = client_nonce || server_nonce,
    info = "EBRG1 pair" || host_pub || bridge_pub, L = 32)."""
    if len(shared) != KEY_LEN:
        raise ValueError("shared secret must be 32 bytes")
    if is_all_zero(shared):
        raise ValueError("all-zero X25519 shared secret: the exchange must be aborted")
    return hkdf_sha256(shared, pairing_salt(client_nonce, server_nonce), pairing_info(host_pub, bridge_pub),
                       PSK_OKM_LEN)


def derive_psk(shared: bytes, client_nonce: bytes, server_nonce: bytes, host_pub: bytes, bridge_pub: bytes) -> str:
    """The new PSK of section 4.5: the lower-case hex text of okm (64 ASCII characters).
    Raises ValueError for an all-zero ``shared`` (the caller must abort the exchange)."""
    return derive_okm(shared, client_nonce, server_nonce, host_pub, bridge_pub).hex()
