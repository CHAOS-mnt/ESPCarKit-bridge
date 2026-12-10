"""Session encryption for the Bridge Protocol (docs/BRIDGE_PROTOCOL.md section 4.6).

Pure Python, standard library only:

  * ChaCha20 (RFC 8439 section 2.3 / 2.4), Poly1305 (section 2.5) and the ChaCha20-Poly1305 AEAD
    (section 2.8): ``aead_seal`` / ``aead_open`` (also exported as ``seal`` / ``open``).
  * The section 4.6 key derivation: ``derive_session_keys`` (HKDF-SHA256 from ``bridge_pairing``).
  * ``FrameCipher``: one direction of an encrypted session (key + frame counter) that seals plaintext
    frames for the wire and opens received wire frames.

Speed: ChaCha20 runs all blocks of one message in parallel, "SIMD within a big integer": word ``j`` of
every block lives in one Python int, block ``i`` in bits ``64 i .. 64 i + 31`` (the upper 32 bits of each
64-bit lane stay zero, so carries and rotations never leak into the next lane after masking).  One
quarter-round step is then a handful of big-int operations for the whole message instead of a Python
loop per block.  Poly1305 uses Python's arbitrary-precision integers directly.

This is test-tool code: big-int arithmetic in CPython is not constant-time (the timing depends on the
data).  That is acceptable for a test client / mock bridge on a trusted machine, not for production use
(the firmware and the iPadOS app use real crypto libraries).  The tag comparison does use
``hmac.compare_digest``.
"""

from __future__ import annotations

import array
import hmac
import os
import struct
import sys
from typing import Dict, Tuple, Union

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bridge_pairing as BP  # noqa: E402
import bridge_protocol as P  # noqa: E402

KEY_LEN = 32
NONCE_LEN = 12
TAG_LEN = 16
BLOCK_LEN = 64

ENC_LABEL_H2B = b"EBRG1 enc h2b"        # section 4.6: HKDF info labels (13 ASCII bytes each)
ENC_LABEL_B2H = b"EBRG1 enc b2h"
SESSION_KEY_LEN = 32
COUNTER_LIMIT = 1 << 64                 # the 64-bit frame counter must never wrap

_M32 = 0xFFFFFFFF
_SIGMA = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)     # "expand 32-byte k"
_P1305 = (1 << 130) - 5
_R_CLAMP = 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
_M128 = (1 << 128) - 1


class AuthenticationFailed(ValueError):
    """``aead_open``: the tag does not verify (or the input is shorter than a tag)."""


# ---------------------------------------------------------------------------
# ChaCha20 (RFC 8439 section 2.3 / 2.4)
# ---------------------------------------------------------------------------

def _qr_source(a: str, b: str, c: str, d: str) -> str:
    """One quarter round on lane-packed words (section 2.1), masked so every lane stays 32 bits."""
    return (
        "    {a} = ({a} + {b}) & M; {d} ^= {a}; {d} = (({d} << 16) | ({d} >> 16)) & M\n"
        "    {c} = ({c} + {d}) & M; {b} ^= {c}; {b} = (({b} << 12) | ({b} >> 20)) & M\n"
        "    {a} = ({a} + {b}) & M; {d} ^= {a}; {d} = (({d} << 8) | ({d} >> 24)) & M\n"
        "    {c} = ({c} + {d}) & M; {b} ^= {c}; {b} = (({b} << 7) | ({b} >> 25)) & M\n"
    ).format(a=a, b=b, c=c, d=d)


def _build_rounds():
    """Generate the fully unrolled 20-round function (10 double rounds, section 2.3) once at import.

    The generated code only names local variables x0..x15 and the mask M; unrolling avoids list indexing
    and function calls in the hot loop.
    """
    names = ["x%d" % i for i in range(16)]
    body = "def _rounds(s, M):\n"
    body += "    %s = s\n" % ", ".join(names)
    body += "    for _ in range(10):\n"
    double_round = (
        # column rounds
        (0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
        # diagonal rounds
        (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14),
    )
    for q in double_round:
        body += "    " + _qr_source(*(names[i] for i in q)).replace("\n    ", "\n        ").rstrip(" ")
    body += "    return (%s)\n" % ", ".join("(%s + s[%d]) & M" % (n, i) for i, n in enumerate(names))
    scope: dict = {}
    exec(compile(body, "<chacha20 rounds>", "exec"), scope)       # noqa: S102 - generated from constants above
    return scope["_rounds"]


_rounds = _build_rounds()
_LANES: Dict[int, Tuple[int, int, int]] = {}


def _lanes(n: int) -> Tuple[int, int, int]:
    """(replicate, mask, ramp) for ``n`` 64-bit lanes: ``v * replicate`` puts the 32-bit value ``v`` in every
    lane, ``mask`` keeps the low 32 bits of each lane, ``ramp`` has ``i`` in lane ``i``."""
    v = _LANES.get(n)
    if v is None:
        rep = int.from_bytes(b"\x01\x00\x00\x00\x00\x00\x00\x00" * n, "little")
        ramp = int.from_bytes(b"".join(struct.pack("<Q", i) for i in range(n)), "little")
        v = (rep, rep * _M32, ramp)
        if n <= 128:
            _LANES[n] = v
    return v


def _check_key_nonce(key: bytes, nonce: bytes) -> None:
    if len(key) != KEY_LEN:
        raise ValueError("ChaCha20 key must be 32 bytes")
    if len(nonce) != NONCE_LEN:
        raise ValueError("ChaCha20 nonce must be 12 bytes")


def chacha20_blocks(key: bytes, counter: int, nonce: bytes, nblocks: int) -> bytes:
    """``nblocks`` consecutive ChaCha20 blocks (64 bytes each) starting at block ``counter``."""
    _check_key_nonce(key, nonce)
    if nblocks <= 0:
        return b""
    if counter < 0 or counter + nblocks - 1 > _M32:
        raise ValueError("ChaCha20 block counter out of range")
    rep, mask, ramp = _lanes(nblocks)
    kw = struct.unpack("<8I", key)
    nw = struct.unpack("<3I", nonce)
    state = ([c * rep for c in _SIGMA] + [k * rep for k in kw] + [counter * rep + ramp]
             + [w * rep for w in nw])
    words = _rounds(state, mask)
    # Serialise: pair words 2m, 2m+1 into one 64-bit lane each, then scatter the 8-byte groups so that
    # block i = words 0..15 of lane i (little endian).  array('Q') is only used to move raw 8-byte groups
    # (no arithmetic on them), so the host byte order does not matter.
    out = array.array("Q", bytes(BLOCK_LEN * nblocks))
    size = 8 * nblocks
    for m in range(8):
        pair = words[2 * m] | (words[2 * m + 1] << 32)
        lane = array.array("Q")
        lane.frombytes(pair.to_bytes(size, "little"))
        out[m::8] = lane
    return out.tobytes()


def chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    """The ChaCha20 block function (section 2.3): 64 bytes of key stream."""
    return chacha20_blocks(key, counter, nonce, 1)


def _xor(data: bytes, stream: bytes) -> bytes:
    n = len(data)
    if not n:
        return b""
    return (int.from_bytes(data, "little") ^ int.from_bytes(stream[:n], "little")).to_bytes(n, "little")


def chacha20_xor(key: bytes, counter: int, nonce: bytes, data: bytes) -> bytes:
    """ChaCha20 encryption / decryption (section 2.4) starting at block ``counter``."""
    data = bytes(data)
    nblocks = (len(data) + BLOCK_LEN - 1) // BLOCK_LEN
    return _xor(data, chacha20_blocks(key, counter, nonce, nblocks))


# ---------------------------------------------------------------------------
# Poly1305 (RFC 8439 section 2.5)
# ---------------------------------------------------------------------------

def poly1305(key: bytes, msg: bytes) -> bytes:
    """The Poly1305 one-time authenticator: 16-byte tag of ``msg`` under the 32-byte one-time ``key``."""
    if len(key) != 32:
        raise ValueError("Poly1305 key must be 32 bytes")
    r = int.from_bytes(key[:16], "little") & _R_CLAMP
    s = int.from_bytes(key[16:], "little")
    p = _P1305
    acc = 0
    mv = memoryview(bytes(msg))
    n = len(mv)
    full = n - n % 16
    hibit = 1 << 128
    frombytes = int.from_bytes
    for i in range(0, full, 16):
        acc = (acc + frombytes(mv[i:i + 16], "little") + hibit) * r % p
    if full < n:
        tail = mv[full:]
        acc = (acc + frombytes(tail, "little") + (1 << (8 * len(tail)))) * r % p
    return ((acc + s) & _M128).to_bytes(16, "little")


# ---------------------------------------------------------------------------
# AEAD_CHACHA20_POLY1305 (RFC 8439 section 2.8)
# ---------------------------------------------------------------------------

def _pad16(n: int) -> bytes:
    return bytes(-n % 16)


def _mac_data(aad: bytes, ciphertext: bytes) -> bytes:
    return b"".join((aad, _pad16(len(aad)), ciphertext, _pad16(len(ciphertext)),
                     struct.pack("<QQ", len(aad), len(ciphertext))))


def _otk_and_stream(key: bytes, nonce: bytes, n: int) -> Tuple[bytes, bytes]:
    """Block 0 (Poly1305 one-time key, section 2.6) and the key stream from block 1, in one call."""
    blocks = chacha20_blocks(key, 0, nonce, 1 + (n + BLOCK_LEN - 1) // BLOCK_LEN)
    return blocks[:32], blocks[BLOCK_LEN:]


def aead_seal(key: bytes, nonce: bytes, aad: bytes, plaintext: bytes) -> bytes:
    """ChaCha20-Poly1305 encryption: returns ciphertext || 16-byte tag."""
    _check_key_nonce(key, nonce)
    plaintext, aad = bytes(plaintext), bytes(aad)
    otk, stream = _otk_and_stream(key, nonce, len(plaintext))
    ct = _xor(plaintext, stream)
    return ct + poly1305(otk, _mac_data(aad, ct))


def aead_open(key: bytes, nonce: bytes, aad: bytes, sealed: bytes) -> bytes:
    """ChaCha20-Poly1305 decryption: verifies the tag (constant-time compare) before decrypting.
    Raises ``AuthenticationFailed``."""
    _check_key_nonce(key, nonce)
    sealed, aad = bytes(sealed), bytes(aad)
    if len(sealed) < TAG_LEN:
        raise AuthenticationFailed("sealed message shorter than the 16-byte tag")
    ct, tag = sealed[:-TAG_LEN], sealed[-TAG_LEN:]
    otk, stream = _otk_and_stream(key, nonce, len(ct))
    if not hmac.compare_digest(poly1305(otk, _mac_data(aad, ct)), tag):
        raise AuthenticationFailed("ChaCha20-Poly1305 tag does not verify")
    return _xor(ct, stream)


seal = aead_seal
open = aead_open          # noqa: A001 - the name the module's users expect; the builtin is not used here


# ---------------------------------------------------------------------------
# Section 4.6 key derivation
# ---------------------------------------------------------------------------

def session_salt(client_nonce: bytes, server_nonce: bytes) -> bytes:
    return BP.pairing_salt(client_nonce, server_nonce)          # client_nonce || server_nonce (32 bytes)


def session_info(label: bytes, hello_flags: int, hello_ack_flags: int) -> bytes:
    """info = 13-byte label || HELLO.flags || HELLO_ACK.flags (both as on the wire): 15 bytes."""
    if not (0 <= hello_flags <= 0xFF and 0 <= hello_ack_flags <= 0xFF):
        raise ValueError("flags must be bytes")
    return bytes(label) + bytes([hello_flags, hello_ack_flags])


def session_prk(psk: Union[str, bytes], client_nonce: bytes, server_nonce: bytes) -> bytes:
    """HKDF-Extract(salt = client_nonce || server_nonce, IKM = PSK) (shared by both directions)."""
    return BP.hkdf_extract(session_salt(client_nonce, server_nonce), P.psk_bytes(psk))


def derive_session_keys(psk: Union[str, bytes], client_nonce: bytes, server_nonce: bytes,
                        hello_flags: int, hello_ack_flags: int) -> Tuple[bytes, bytes]:
    """Section 4.6: (key_h2b, key_b2h), each HKDF-SHA256(ikm = PSK, salt, info = label || flags, L = 32)."""
    prk = session_prk(psk, client_nonce, server_nonce)
    return (BP.hkdf_expand(prk, session_info(ENC_LABEL_H2B, hello_flags, hello_ack_flags), SESSION_KEY_LEN),
            BP.hkdf_expand(prk, session_info(ENC_LABEL_B2H, hello_flags, hello_ack_flags), SESSION_KEY_LEN))


# ---------------------------------------------------------------------------
# Section 4.6 frames
# ---------------------------------------------------------------------------

class DecryptError(P.ProtocolError):
    """A received frame of an encrypted session is shorter than 16 bytes or its tag does not verify:
    fatal ``DECRYPT_FAILED`` (section 4.6)."""

    def __init__(self, message: str):
        super().__init__(message, P.ErrorCode.DECRYPT_FAILED)


def frame_nonce(counter: int) -> bytes:
    """nonce = 00 00 00 00 || counter (64-bit big endian)."""
    if not 0 <= counter < COUNTER_LIMIT:
        raise ValueError("frame counter out of range")
    return b"\x00\x00\x00\x00" + counter.to_bytes(8, "big")


class FrameCipher:
    """One direction of an encrypted session: the key and the next frame counter.

    The sender calls ``seal_frame`` exactly when the frame is committed to the wire in order (the counter
    advances on every call); the receiver calls ``open_frame`` for every received frame (the counter
    advances only when the tag verifies; after a failure the session is dead anyway).
    """

    __slots__ = ("key", "counter")

    def __init__(self, key: bytes, counter: int = 0):
        if len(key) != SESSION_KEY_LEN:
            raise ValueError("session key must be 32 bytes")
        self.key = bytes(key)
        self.counter = counter

    def seal_frame(self, type_: int, id_: int = 0, payload: bytes = b"", flags: int = 0) -> bytes:
        """Plaintext frame fields -> complete wire frame H' || C || T.  Payload limit 4080 bytes."""
        payload = bytes(payload)
        if len(payload) > P.ENCRYPTED_MAX_PAYLOAD:
            raise ValueError("payload of %d bytes exceeds the encrypted limit of %d"
                             % (len(payload), P.ENCRYPTED_MAX_PAYLOAD))
        if not (0 <= type_ <= 0xFF and 0 <= flags <= 0xFF and 0 <= id_ <= 0xFFFF):
            raise ValueError("header field out of range")
        header = P.encode_header(type_, id_, len(payload) + TAG_LEN, flags)
        wire = header + aead_seal(self.key, frame_nonce(self.counter), header, payload)
        self.counter += 1
        return wire

    def seal(self, frame: P.Frame) -> bytes:
        return self.seal_frame(frame.type, frame.id, frame.payload, frame.flags)

    def seal_encoded(self, data: bytes) -> bytes:
        """A buffer of complete, well-formed plaintext frames -> the same frames sealed, in order."""
        out = []
        for f in split_frames(data):
            out.append(self.seal(f))
        return b"".join(out)

    def open_frame(self, frame: P.Frame) -> P.Frame:
        """A frame as parsed from the wire (``payload`` = C || T) -> the plaintext frame (length n)."""
        wire = frame.payload
        if len(wire) < TAG_LEN:
            raise DecryptError("encrypted frame %s shorter than the 16-byte tag (%d bytes)"
                               % (frame.type_name, len(wire)))
        header = P.encode_header(frame.type, frame.id, len(wire), frame.flags)
        try:
            plain = aead_open(self.key, frame_nonce(self.counter), header, wire)
        except AuthenticationFailed:
            raise DecryptError("frame %s id=%d len=%d does not verify (counter %d)"
                               % (frame.type_name, frame.id, len(wire), self.counter)) from None
        self.counter += 1
        return P.Frame(frame.type, frame.id, plain, frame.flags)


def split_frames(data: bytes):
    """Split a buffer of complete plaintext frames (magic checked, no size limit besides 0xFFFF)."""
    parser = P.FrameParser(max_payload=0xFFFF)
    frames = parser.feed(bytes(data))
    if parser.buffered:
        raise ValueError("buffer ends with an incomplete frame (%d bytes left)" % parser.buffered)
    return frames
