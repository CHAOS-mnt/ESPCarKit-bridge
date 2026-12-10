#!/usr/bin/env python3
"""Generate the "encryption" section of tools/tests/vectors.json (docs/BRIDGE_PROTOCOL.md section 4.6).

    python tools/tests/gen_encryption_vectors.py           # rewrite the "encryption" key in place
    python tools/tests/gen_encryption_vectors.py --check   # exit 1 if vectors.json differs from the generator

The values come from tools/bridge_crypto.py, whose ChaCha20 / Poly1305 / AEAD primitives are checked against
the RFC 8439 test vectors in test_encryption.py, and HKDF (tools/bridge_pairing.py) against RFC 5869.  They are
therefore self-generated, not independent: they pin the section 4.6 construction (key derivation, nonce, AAD,
framing) so other implementations (firmware C code, the iPadOS app) can be compared with this one.

Only the "encryption" key is touched; every other key of vectors.json is left byte-for-byte unchanged (the file
round-trips through ``json.dumps(indent=1, ensure_ascii=False)``).
"""

from __future__ import annotations

import json
import os
import sys

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
TOOLS_DIR = os.path.dirname(TESTS_DIR)
if TOOLS_DIR not in sys.path:
    sys.path.insert(0, TOOLS_DIR)

import bridge_crypto as BC  # noqa: E402
import bridge_protocol as P  # noqa: E402

VECTORS_PATH = os.path.join(TESTS_DIR, "vectors.json")

# Fixed handshake parameters of section 11 (the frames "hello" / "hello_ack").
CLIENT_NONCE = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
SERVER_NONCE = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
PSK64 = "3c1e9a5b7d2f4e6a8c0b1d3f5e7a9c2b4d6f8e0a1c3e5b7d9f2a4c6e8b0d1f3a"

ENC = P.HELLO_FLAG_ENCRYPTION
AUTH, PSUP, POPEN, ENCD = (P.HELLO_ACK_FLAG_AUTH_REQUIRED, P.HELLO_ACK_FLAG_PAIRING_SUPPORTED,
                           P.HELLO_ACK_FLAG_PAIRING_OPEN, P.HELLO_ACK_FLAG_ENCRYPTED)


def _status(**kw) -> P.StatusBody:
    base = dict(bt_state=P.BtState.WORKING, flags=P.StatusFlag.CONNECTABLE, local_addr="24:0A:C4:00:00:01",
                server_channel=1, uptime_s=42, free_heap=152000, min_free_heap=150000, b2h_capacity=8192,
                h2b_capacity=8192, wifi_rssi=-55, name="ESP32 Bridge")
    base.update(kw)
    return P.StatusBody(**base)


def _ready() -> P.Frame:
    return P.Frame(P.MsgType.BRIDGE_READY, 0, _status().encode())        # BRIDGE_READY payload = Status Body


def _response(id_: int) -> P.Frame:
    return P.Frame(P.MsgType.RESPONSE, id_, P.Response(P.ErrorCode.OK, 0, _status(uptime_s=43).encode()).encode())


class _Case:
    """Builds one case: frames are sealed in the order they are added, with per-direction counters."""

    def __init__(self, name: str, psk: str, client_nonce: bytes, server_nonce: bytes, hello_flags: int,
                 hello_ack_flags: int, extra=None):
        self.name, self.psk = name, psk
        self.cn, self.sn = client_nonce, server_nonce
        self.hf, self.af = hello_flags, hello_ack_flags
        self.extra = extra or {}
        self.key_h2b, self.key_b2h = BC.derive_session_keys(psk, client_nonce, server_nonce, hello_flags,
                                                             hello_ack_flags)
        self.ciphers = {"h2b": BC.FrameCipher(self.key_h2b), "b2h": BC.FrameCipher(self.key_b2h)}
        self.frames = []
        self.negative = []
        self.wire = {}                 # (dir, counter) -> wire bytes, for building negatives

    def add(self, direction: str, frame: P.Frame) -> None:
        c = self.ciphers[direction]
        counter = c.counter
        plain = frame.encode()
        wire = c.seal(frame)
        self.wire[(direction, counter)] = wire
        self.frames.append({
            "dir": direction, "counter": counter, "plain_hex": plain.hex(), "wire_hex": wire.hex(),
            "nonce_hex": BC.frame_nonce(counter).hex(), "aad_hex": wire[:P.HEADER_SIZE].hex(),
            "tag_hex": wire[-BC.TAG_LEN:].hex()})

    def neg(self, name: str, direction: str, counter: int, wire: bytes, reason: str) -> None:
        self.negative.append({"name": name, "dir": direction, "counter": counter, "wire_hex": bytes(wire).hex(),
                              "reason": reason})

    def to_json(self) -> dict:
        prk = BC.session_prk(self.psk, self.cn, self.sn)
        out = {
            "name": self.name,
            "psk": self.psk,
            "client_nonce_hex": self.cn.hex(),
            "server_nonce_hex": self.sn.hex(),
            "key_h2b_hex": self.key_h2b.hex(),
            "key_b2h_hex": self.key_b2h.hex(),
            "hello_flags": self.hf,
            "hello_ack_flags": self.af,
            "prk_hex": prk.hex(),
            "info_h2b_hex": BC.session_info(BC.ENC_LABEL_H2B, self.hf, self.af).hex(),
            "info_b2h_hex": BC.session_info(BC.ENC_LABEL_B2H, self.hf, self.af).hex(),
        }
        out.update(self.extra)
        out["frames"] = self.frames
        out["negative"] = self.negative
        return out


def _flip(data: bytes, index: int, mask: int = 0x01) -> bytes:
    b = bytearray(data)
    b[index] ^= mask
    return bytes(b)


def build() -> list:
    cases = []

    # 1. 64-hex-character PSK, a typical session in both directions.
    c = _Case("psk64_session", PSK64, CLIENT_NONCE, SERVER_NONCE, ENC, AUTH | PSUP | ENCD)
    c.add("b2h", _ready())                                                      # first frame after AUTH_OK
    c.add("h2b", P.Frame(P.MsgType.GET_STATUS, 1))                              # empty payload: wire length 16
    c.add("b2h", _response(1))
    c.add("h2b", P.Frame(P.MsgType.DATA, 1, b"iAP2 bytes \xff\x5a\x00"))
    c.add("h2b", P.Frame(P.MsgType.DATA, 1, P.pattern_bytes(0, P.ENCRYPTED_MAX_PAYLOAD)))   # 4080 -> wire 4096
    c.add("b2h", P.Frame(P.MsgType.DATA, 1, P.pattern_bytes(1000, 990)))
    c.add("h2b", P.Frame(P.MsgType.PING, 2, b"ping"))
    c.add("b2h", P.Frame(P.MsgType.PONG, 2, b"ping"))
    c.add("h2b", P.Frame(P.MsgType.ERROR, 0, P.ErrorMsg(P.ErrorCode.DECRYPT_FAILED, 0,
                                                         "frame does not verify").encode()))   # Host ERROR
    c.add("b2h", P.Frame(P.MsgType.ERROR, 0, P.ErrorMsg(P.ErrorCode.SESSION_REPLACED, 0,
                                                         "replaced by a new authenticated host").encode()))
    h1 = c.wire[("h2b", 1)]
    c.neg("tag_bit_flipped", "h2b", 1, _flip(h1, len(h1) - 1), "tag_mismatch")
    c.neg("ciphertext_bit_flipped", "b2h", 1, _flip(c.wire[("b2h", 1)], P.HEADER_SIZE + 5, 0x80), "tag_mismatch")
    c.neg("header_id_changed", "h2b", 1, _flip(h1, 5), "tag_mismatch")              # id 0x0001 -> 0x0000 in H'
    c.neg("header_flags_changed", "h2b", 1, _flip(h1, 3, 0x80), "tag_mismatch")     # reserved header flags byte
    c.neg("header_type_changed", "b2h", 2, _flip(c.wire[("b2h", 2)], 2, 0x10),
          "tag_mismatch")                                                        # DATA 0x50 -> 0x40 (BRIDGE_READY)
    short = P.encode_header(P.MsgType.DATA, 1, BC.TAG_LEN - 1) + bytes(BC.TAG_LEN - 1)
    c.neg("wire_length_15", "h2b", 1, short, "too_short")
    c.neg("wire_length_0", "b2h", 1, P.encode_header(P.MsgType.PING, 1, 0), "too_short")
    c.neg("replay_previous_frame", "h2b", 1, c.wire[("h2b", 0)], "wrong_counter")    # valid frame, counter 0 at 1
    c.neg("frame_from_the_future", "b2h", 1, c.wire[("b2h", 2)], "wrong_counter")     # skipping one frame
    c.neg("other_direction_key", "h2b", 1, BC.FrameCipher(c.key_b2h, 1).seal_frame(P.MsgType.DATA, 1, b"x"),
          "tag_mismatch")
    # A man in the middle flips PAIRING_OPEN in HELLO_ACK: the Host derives keys from the flags it received,
    # so the Bridge's first sealed frame (BRIDGE_READY) cannot be opened by the Host (section 4.6 key binding).
    tampered = BC.derive_session_keys(PSK64, CLIENT_NONCE, SERVER_NONCE, ENC, AUTH | PSUP | POPEN | ENCD)[1]
    c.neg("keys_from_tampered_hello_ack_flags", "b2h", 0, BC.FrameCipher(tampered).seal(_ready()), "tag_mismatch")
    cases.append(c)

    # 2. Short (human-typed) PSK, the "test-psk" of section 11.
    c = _Case("short_psk", "test-psk", CLIENT_NONCE, SERVER_NONCE, ENC, AUTH | ENCD)
    c.add("b2h", _ready())
    c.add("h2b", P.Frame(P.MsgType.PING, 1, b"abcd"))
    c.add("b2h", P.Frame(P.MsgType.PONG, 1, b"abcd"))
    c.add("h2b", P.Frame(P.MsgType.GET_STATUS, 2))
    c.add("b2h", _response(2))
    h1 = c.wire[("h2b", 1)]
    c.neg("tag_bit_flipped", "h2b", 1, _flip(h1, len(h1) - 16), "tag_mismatch")
    c.neg("replay_previous_frame", "b2h", 2, c.wire[("b2h", 1)], "wrong_counter")
    cases.append(c)

    # 3. PSK from the "pairing" vector: pairing -> PSK -> session keys in one handshake (section 4.5 + 4.6).
    with open(VECTORS_PATH, "r", encoding="utf-8") as fh:
        pv = json.load(fh)["pairing"]
    c = _Case("paired_psk", pv["psk"], bytes.fromhex(pv["client_nonce"]), bytes.fromhex(pv["server_nonce"]),
              ENC, AUTH | PSUP | POPEN | ENCD, extra={"psk_from_pairing_vector": "pairing"})
    c.add("b2h", _ready())
    c.add("h2b", P.Frame(P.MsgType.GET_STATUS, 1))
    c.add("b2h", _response(1))
    c.add("h2b", P.Frame(P.MsgType.DATA, 7, b"after pairing"))
    c.neg("tag_bit_flipped", "b2h", 1, _flip(c.wire[("b2h", 0)], len(c.wire[("b2h", 0)]) - 1), "tag_mismatch")
    # Same frame sealed with the keys of the PSK *before* pairing (here: "test-psk"): must not open.
    old = BC.derive_session_keys("test-psk", c.cn, c.sn, ENC, AUTH | PSUP | POPEN | ENCD)[0]
    c.neg("sealed_with_old_psk", "h2b", 0, BC.FrameCipher(old).seal_frame(P.MsgType.GET_STATUS, 1), "tag_mismatch")
    cases.append(c)

    # 4. Flags bytes with bits the peer does not know: they are bound into the keys exactly as on the wire.
    c = _Case("reserved_flag_bits", PSK64, CLIENT_NONCE, SERVER_NONCE, ENC | 0x80, AUTH | PSUP | ENCD | 0x80)
    c.add("b2h", _ready())
    c.add("h2b", P.Frame(P.MsgType.GET_STATUS, 1))
    c.add("b2h", _response(1))
    c.add("h2b", P.Frame(P.MsgType.PING, 2, b""))
    plain_keys = BC.derive_session_keys(PSK64, CLIENT_NONCE, SERVER_NONCE, ENC, AUTH | PSUP | ENCD)[0]
    c.neg("sealed_with_unknown_bits_dropped", "h2b", 0,
          BC.FrameCipher(plain_keys).seal_frame(P.MsgType.GET_STATUS, 1), "tag_mismatch")
    cases.append(c)
    return cases


def generate() -> list:
    return [c.to_json() for c in build()]


def main(argv) -> int:
    with open(VECTORS_PATH, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    new = generate()
    if "--check" in argv:
        same = data.get("encryption") == new
        print("vectors.json 'encryption' is %s" % ("up to date" if same else "OUT OF DATE"))
        return 0 if same else 1
    data["encryption"] = new
    with open(VECTORS_PATH, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(data, indent=1, ensure_ascii=False) + "\n")
    print("wrote %d encryption cases to %s" % (len(new), VECTORS_PATH))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
