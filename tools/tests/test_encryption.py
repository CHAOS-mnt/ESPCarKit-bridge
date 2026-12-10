"""Session encryption (docs/BRIDGE_PROTOCOL.md section 4.6): primitives against RFC 8439, key derivation,
frame sealing, the "encryption" vectors, negotiation, client + mock end to end, raw-socket checks."""

import hashlib
import hmac
import json
import os
import random
import socket
import struct
import subprocess
import sys
import threading
import time
import unittest

from helpers import PHONE, PSK, FAST, TOOLS_DIR, MockTestCase, Raw, poll, with_mock  # noqa: F401

import bridge_crypto as BC
import bridge_pairing as BP
import bridge_protocol as P
from bridge_client import (BridgeClient, ConnectionClosed, DecryptFailed, EncryptionUnavailable,  # noqa: F401
                           HandshakeError, is_fatal_config_error)
from mock_bridge import MockBridge, MockConfig

import gen_encryption_vectors as GEN

T = P.MsgType
h = bytes.fromhex

with open(os.path.join(TOOLS_DIR, "tests", "vectors.json"), "r", encoding="utf-8") as _fh:
    VECTORS = json.load(_fh)
ENC_VECTORS = VECTORS["encryption"]

SUNSCREEN = (b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, "
             b"sunscreen would be it.")


# ---------------------------------------------------------------------------
# Independent scalar ChaCha20 (straight from RFC 8439 section 2.1-2.3) to cross-check the lane-parallel one
# ---------------------------------------------------------------------------

def _ref_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    m = 0xFFFFFFFF

    def rotl(v, c):
        return ((v << c) & m) | (v >> (32 - c))

    def qr(s, a, b, c, d):
        s[a] = (s[a] + s[b]) & m
        s[d] = rotl(s[d] ^ s[a], 16)
        s[c] = (s[c] + s[d]) & m
        s[b] = rotl(s[b] ^ s[c], 12)
        s[a] = (s[a] + s[b]) & m
        s[d] = rotl(s[d] ^ s[a], 8)
        s[c] = (s[c] + s[d]) & m
        s[b] = rotl(s[b] ^ s[c], 7)

    state = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574] + list(struct.unpack("<8I", key)) + [counter] \
        + list(struct.unpack("<3I", nonce))
    w = list(state)
    for _ in range(10):
        qr(w, 0, 4, 8, 12)
        qr(w, 1, 5, 9, 13)
        qr(w, 2, 6, 10, 14)
        qr(w, 3, 7, 11, 15)
        qr(w, 0, 5, 10, 15)
        qr(w, 1, 6, 11, 12)
        qr(w, 2, 7, 8, 13)
        qr(w, 3, 4, 9, 14)
    return struct.pack("<16I", *[(w[i] + state[i]) & m for i in range(16)])


def _ref_xor(key, counter, nonce, data):
    out = bytearray()
    for i in range(0, len(data), 64):
        ks = _ref_block(key, counter + i // 64, nonce)
        out += bytes(a ^ b for a, b in zip(data[i:i + 64], ks))
    return bytes(out)


def _hkdf_ref(ikm: bytes, salt: bytes, info: bytes) -> bytes:
    """HKDF-SHA256 with L = 32 written out (RFC 5869: one expand block)."""
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()


# ---------------------------------------------------------------------------
# Primitives
# ---------------------------------------------------------------------------

class TestRfc8439(unittest.TestCase):
    """Test vectors typed from RFC 8439; none was adjusted to match the code."""

    def test_quarter_round_2_1_1_via_reference(self):
        # The lane-parallel implementation has no scalar quarter round; check the reference used below against
        # section 2.1.1 so the cross-check rests on a verified reference.
        s = [0] * 16
        s[0], s[1], s[2], s[3] = 0x11111111, 0x01020304, 0x9B8D6F43, 0x01234567
        m = 0xFFFFFFFF
        a, b, c, d = s[0], s[1], s[2], s[3]

        def rotl(v, n):
            return ((v << n) & m) | (v >> (32 - n))
        a = (a + b) & m; d = rotl(d ^ a, 16); c = (c + d) & m; b = rotl(b ^ c, 12)    # noqa: E702
        a = (a + b) & m; d = rotl(d ^ a, 8); c = (c + d) & m; b = rotl(b ^ c, 7)      # noqa: E702
        self.assertEqual((a, b, c, d), (0xEA2A92F4, 0xCB1CF8CE, 0x4581472E, 0x5881C4BB))

    def test_block_function_2_3_2(self):
        out = BC.chacha20_block(bytes(range(32)), 1, h("000000090000004a00000000"))
        self.assertEqual(out.hex(), "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
                                    "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e")

    def test_block_function_a_1_vector_1(self):
        out = BC.chacha20_block(bytes(32), 0, bytes(12))
        self.assertEqual(out.hex(), "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7"
                                    "da41597c5157488d7724e03fb8d84a376a43b8f41518a11cc387b669b2ee6586")

    def test_encryption_2_4_2(self):
        ct = BC.chacha20_xor(bytes(range(32)), 1, h("000000000000004a00000000"), SUNSCREEN)
        self.assertEqual(ct.hex(),
                         "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0bf91b65c5524733ab8f593dabcd62b357"
                         "1639d624e65152ab8f530c359f0861d807ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736"
                         "5af90bbf74a35be6b40b8eedf2785e42874d")
        self.assertEqual(BC.chacha20_xor(bytes(range(32)), 1, h("000000000000004a00000000"), ct), SUNSCREEN)

    def test_poly1305_2_5_2(self):
        tag = BC.poly1305(h("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b"),
                          b"Cryptographic Forum Research Group")
        self.assertEqual(tag.hex(), "a8061dc1305136c6c22b8baf0c0127a9")

    def test_poly1305_a_3_vector_1(self):
        self.assertEqual(BC.poly1305(bytes(32), bytes(64)), bytes(16))

    def test_poly1305_key_generation_2_6_2(self):
        otk = BC.chacha20_block(bytes(range(0x80, 0xA0)), 0, h("000000000001020304050607"))[:32]
        self.assertEqual(otk.hex(), "8ad5a08b905f81cc815040274ab29471a833b637e3fd0da508dbb8e2fdd1a646")

    AEAD_KEY = bytes(range(0x80, 0xA0))
    AEAD_NONCE = h("070000004041424344454647")
    AEAD_AAD = h("50515253c0c1c2c3c4c5c6c7")
    AEAD_CT = ("d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b"
               "1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
               "3ff4def08e4b7a9de576d26586cec64b6116")
    AEAD_TAG = "1ae10b594f09e26a7e902ecbd0600691"

    def test_aead_2_8_2(self):
        sealed = BC.seal(self.AEAD_KEY, self.AEAD_NONCE, self.AEAD_AAD, SUNSCREEN)
        self.assertEqual(sealed.hex(), self.AEAD_CT + self.AEAD_TAG)
        self.assertEqual(BC.open(self.AEAD_KEY, self.AEAD_NONCE, self.AEAD_AAD, sealed), SUNSCREEN)

    def test_aead_decryption_a_5(self):
        key = h("1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0")
        nonce = h("000000000102030405060708")
        aad = h("f33388860000000000004e91")
        ct = h("64a0861575861af460f062c79be643bd5e805cfd345cf389f108670ac76c8cb24c6cfc18755d43eea09ee94e382d26b0"
               "bdb7b73c321b0100d4f03b7f355894cf332f830e710b97ce98c8a84abd0b948114ad176e008d33bd60f982b1ff37c855"
               "9797a06ef4f0ef61c186324e2b3506383606907b6a7c02b0f9f6157b53c867e4b9166c767b804d46a59b5216cde7a4e9"
               "9040c5a40433225ee282a1b0a06c523eaf4534d7f83fa1155b0047718cbc546a0d072b04b3564eea1b422273f548271a"
               "0bb2316053fa76991955ebd63159434ecebb4e466dae5a1073a6727627097a1049e617d91d361094fa68f0ff77987130"
               "305beaba2eda04df997b714d6c6f2c29a6ad5cb4022b02709b")
        tag = h("eead9d67890cbb22392336fea1851f38")
        plain = BC.open(key, nonce, aad, ct + tag)
        self.assertEqual(plain, ("Internet-Drafts are draft documents valid for a maximum of six months and may be "
                                 "updated, replaced, or obsoleted by other documents at any time. It is "
                                 "inappropriate to use Internet-Drafts as reference material or to cite them other "
                                 "than as /“work in progress./”").encode("utf-8"))
        self.assertEqual(BC.seal(key, nonce, aad, plain), ct + tag)

    def test_aead_rejects_modifications(self):
        sealed = bytearray(h(self.AEAD_CT + self.AEAD_TAG))
        for where in (0, len(sealed) // 2, len(sealed) - 17, len(sealed) - 16, len(sealed) - 1):
            bad = bytearray(sealed)
            bad[where] ^= 0x01
            with self.assertRaises(BC.AuthenticationFailed):
                BC.open(self.AEAD_KEY, self.AEAD_NONCE, self.AEAD_AAD, bytes(bad))
        with self.assertRaises(BC.AuthenticationFailed):
            BC.open(self.AEAD_KEY, self.AEAD_NONCE, self.AEAD_AAD[:-1] + b"\x00", bytes(sealed))
        with self.assertRaises(BC.AuthenticationFailed):
            BC.open(self.AEAD_KEY, h("070000004041424344454648"), self.AEAD_AAD, bytes(sealed))
        with self.assertRaises(BC.AuthenticationFailed):
            BC.open(self.AEAD_KEY, self.AEAD_NONCE, self.AEAD_AAD, bytes(15))

    def test_empty_plaintext_and_argument_checks(self):
        sealed = BC.seal(bytes(32), bytes(12), b"", b"")
        self.assertEqual(len(sealed), 16)
        self.assertEqual(BC.open(bytes(32), bytes(12), b"", sealed), b"")
        with self.assertRaises(ValueError):
            BC.seal(bytes(31), bytes(12), b"", b"x")
        with self.assertRaises(ValueError):
            BC.seal(bytes(32), bytes(8), b"", b"x")
        with self.assertRaises(ValueError):
            BC.chacha20_blocks(bytes(32), 0xFFFFFFFF, bytes(12), 2)     # 32-bit block counter would wrap

    def test_lane_parallel_chacha_matches_scalar_reference(self):
        rng = random.Random(8439)
        for nblocks in (1, 2, 3, 7, 16, 17, 65, 66):
            key, nonce = rng.randbytes(32), rng.randbytes(12)
            counter = rng.choice((0, 1, 0xFFFFFFFF - nblocks + 1, rng.randrange(1 << 31)))
            with self.subTest(nblocks=nblocks, counter=counter):
                self.assertEqual(BC.chacha20_blocks(key, counter, nonce, nblocks),
                                 b"".join(_ref_block(key, counter + i, nonce) for i in range(nblocks)))
        for n in (0, 1, 63, 64, 65, 1000, 4080):
            key, nonce = rng.randbytes(32), rng.randbytes(12)
            data = rng.randbytes(n)
            self.assertEqual(BC.chacha20_xor(key, 1, nonce, data), _ref_xor(key, 1, nonce, data))


# ---------------------------------------------------------------------------
# Section 4.6 key derivation and frames
# ---------------------------------------------------------------------------

CN = h("000102030405060708090a0b0c0d0e0f")
SN = h("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")


class TestKeyDerivation(unittest.TestCase):
    def test_labels_and_info(self):
        self.assertEqual(BC.ENC_LABEL_H2B, b"EBRG1 enc h2b")
        self.assertEqual(BC.ENC_LABEL_B2H, b"EBRG1 enc b2h")
        self.assertEqual(len(BC.ENC_LABEL_H2B), 13)
        info = BC.session_info(BC.ENC_LABEL_H2B, 0x01, 0x0B)
        self.assertEqual(info, b"EBRG1 enc h2b\x01\x0b")
        self.assertEqual(len(info), 15)

    def test_matches_written_out_hkdf(self):
        for psk in ("test-psk", "a" * 64, "été"):
            for hf, af in ((1, 0x09), (1, 0x0F), (0x81, 0x8B)):
                k1, k2 = BC.derive_session_keys(psk, CN, SN, hf, af)
                fl = bytes([hf, af])
                self.assertEqual(k1, _hkdf_ref(psk.encode("utf-8"), CN + SN, b"EBRG1 enc h2b" + fl))
                self.assertEqual(k2, _hkdf_ref(psk.encode("utf-8"), CN + SN, b"EBRG1 enc b2h" + fl))
                self.assertEqual(k1, BP.hkdf_sha256(psk.encode(), CN + SN, b"EBRG1 enc h2b" + fl, 32))
                self.assertNotEqual(k1, k2)

    def test_every_input_changes_the_keys(self):
        base = BC.derive_session_keys("psk", CN, SN, 1, 0x09)
        variants = [BC.derive_session_keys("psk2", CN, SN, 1, 0x09),
                    BC.derive_session_keys("psk", SN, CN, 1, 0x09),
                    BC.derive_session_keys("psk", CN, SN, 0x81, 0x09),
                    BC.derive_session_keys("psk", CN, SN, 1, 0x0D),          # PAIRING_OPEN flipped
                    BC.derive_session_keys("psk", CN, SN, 1, 0x89)]          # unknown bit
        for v in variants:
            self.assertNotEqual(v[0], base[0])
            self.assertNotEqual(v[1], base[1])


class TestFrameCipher(unittest.TestCase):
    def setUp(self):
        self.k1, self.k2 = BC.derive_session_keys("frame-test", CN, SN, 1, 0x09)

    def pair(self):
        return BC.FrameCipher(self.k1), BC.FrameCipher(self.k1)

    def parse(self, wire: bytes) -> P.Frame:
        frames = P.FrameParser().feed(wire)
        self.assertEqual(len(frames), 1)
        return frames[0]

    def test_format_and_counter_progression(self):
        tx, rx = self.pair()
        for counter, payload in enumerate((b"", b"x", bytes(range(200)), bytes(P.ENCRYPTED_MAX_PAYLOAD))):
            wire = tx.seal_frame(T.DATA, 0x1234, payload, 0)
            self.assertEqual(tx.counter, counter + 1)
            self.assertEqual(len(wire), 8 + len(payload) + 16)
            self.assertEqual(wire[:6], P.encode_header(T.DATA, 0x1234, 0)[:6])
            self.assertEqual(struct.unpack(">H", wire[6:8])[0], len(payload) + 16)
            nonce = b"\x00" * 4 + counter.to_bytes(8, "big")
            self.assertEqual(BC.frame_nonce(counter), nonce)
            self.assertEqual(wire[8:], BC.seal(self.k1, nonce, wire[:8], payload))
            f = rx.open_frame(self.parse(wire))
            self.assertEqual((f.type, f.id, f.payload, f.flags), (T.DATA, 0x1234, payload, 0))
            self.assertEqual(rx.counter, counter + 1)
        wire = tx.seal_frame(T.DATA, 1, bytes(4080))
        self.assertEqual(struct.unpack(">H", wire[6:8])[0], P.MAX_PAYLOAD)          # wire length field 4096 ...
        self.assertEqual(len(P.FrameParser().feed(wire)[0].payload), 4096)          # ... accepted by the parser

    def test_payload_limit(self):
        tx = BC.FrameCipher(self.k1)
        with self.assertRaises(ValueError):
            tx.seal_frame(T.DATA, 1, bytes(P.ENCRYPTED_MAX_PAYLOAD + 1))
        self.assertEqual(tx.counter, 0)                     # a refused frame takes no counter
        self.assertEqual(P.ENCRYPTED_MAX_PAYLOAD, 4080)
        self.assertEqual(P.ENCRYPTION_TAG_LEN, BC.TAG_LEN)

    def expect_fail(self, rx: BC.FrameCipher, wire: bytes):
        before = rx.counter
        with self.assertRaises(BC.DecryptError) as cm:
            rx.open_frame(self.parse(wire))
        self.assertEqual(cm.exception.code, P.ErrorCode.DECRYPT_FAILED)
        self.assertEqual(rx.counter, before)

    def test_aad_binding_and_tampering(self):
        tx, _ = self.pair()
        w0 = tx.seal_frame(T.GET_STATUS, 1)
        w1 = tx.seal_frame(T.DATA, 3, b"payload bytes")
        for index in (2, 3, 4, 5, 8, len(w1) - 17, len(w1) - 16, len(w1) - 1):     # type, flags, id, C, tag
            bad = bytearray(w1)
            bad[index] ^= 0x01
            rx = BC.FrameCipher(self.k1, 1)
            with self.subTest(index=index):
                self.expect_fail(rx, bytes(bad))
        # Length field: a changed length is a different frame boundary; with a consistent re-framing the AAD
        # still differs.
        rx = BC.FrameCipher(self.k1, 1)
        self.expect_fail(rx, P.encode_header(T.DATA, 3, len(w1) - 9) + w1[8:-1])
        # Swapped order, replay, skipped frame, other direction's key.
        rx = BC.FrameCipher(self.k1)
        self.expect_fail(rx, w1)                             # w1 presented first (swap)
        rx.open_frame(self.parse(w0))
        self.expect_fail(rx, w0)                             # replay of frame 0 at counter 1
        rx.open_frame(self.parse(w1))
        self.expect_fail(BC.FrameCipher(self.k2, 1), w1)     # opened with the other direction's key
        # Wire length < 16.
        for n in (0, 1, 15):
            self.expect_fail(BC.FrameCipher(self.k1), P.encode_header(T.DATA, 1, n) + bytes(n))

    def test_seal_encoded_and_split(self):
        frames = [P.Frame(T.PING, 1, b"a"), P.Frame(T.GET_STATUS, 2), P.Frame(T.DATA, 5, bytes(4080))]
        tx, rx = self.pair()
        wire = tx.seal_encoded(b"".join(f.encode() for f in frames))
        got = [rx.open_frame(f) for f in P.FrameParser().feed(wire)]
        self.assertEqual(got, frames)
        with self.assertRaises(ValueError):
            BC.split_frames(frames[0].encode()[:-1])


# ---------------------------------------------------------------------------
# vectors.json "encryption"
# ---------------------------------------------------------------------------

CASE_KEYS = {"name", "psk", "client_nonce_hex", "server_nonce_hex", "key_h2b_hex", "key_b2h_hex", "hello_flags",
             "hello_ack_flags", "prk_hex", "info_h2b_hex", "info_b2h_hex", "frames", "negative"}
FRAME_KEYS = {"dir", "counter", "plain_hex", "wire_hex", "nonce_hex", "aad_hex", "tag_hex"}
NEG_KEYS = {"name", "dir", "counter", "wire_hex", "reason"}


class TestEncryptionVectors(unittest.TestCase):
    def test_generator_is_up_to_date(self):
        self.assertEqual(ENC_VECTORS, GEN.generate(), "run python tools/tests/gen_encryption_vectors.py")

    def test_schema(self):
        self.assertGreaterEqual(len(ENC_VECTORS), 2)
        for case in ENC_VECTORS:
            with self.subTest(case["name"]):
                self.assertEqual(set(case) - {"psk_from_pairing_vector"}, CASE_KEYS)
                for f in case["frames"]:
                    self.assertEqual(set(f), FRAME_KEYS)
                    self.assertIn(f["dir"], ("h2b", "b2h"))
                for n in case["negative"]:
                    self.assertEqual(set(n), NEG_KEYS)
                    self.assertIn(n["reason"], ("tag_mismatch", "too_short", "wrong_counter"))
                for d in ("h2b", "b2h"):        # counters per direction: 0, 1, 2, ... in order
                    self.assertEqual([f["counter"] for f in case["frames"] if f["dir"] == d],
                                     list(range(sum(1 for f in case["frames"] if f["dir"] == d))))

    def test_required_content(self):
        by_name = {c["name"]: c for c in ENC_VECTORS}
        self.assertTrue(any(len(c["psk"]) == 64 for c in ENC_VECTORS))
        self.assertTrue(any(len(c["psk"]) < 16 for c in ENC_VECTORS))
        frames = [f for c in ENC_VECTORS for f in c["frames"]]
        self.assertTrue(any(len(f["plain_hex"]) == 16 and len(f["wire_hex"]) == 48 for f in frames))   # empty payload
        big = [f for f in frames if len(f["plain_hex"]) == 2 * (8 + 4080)]
        self.assertTrue(big and all(len(f["wire_hex"]) == 2 * (8 + 4096) for f in big))
        self.assertTrue(any(int(f["plain_hex"][4:6], 16) == T.DATA for f in frames))
        for c in ENC_VECTORS:
            for d in ("h2b", "b2h"):
                self.assertTrue({0, 1} <= {f["counter"] for f in c["frames"] if f["dir"] == d}, c["name"])
        reasons = {n["reason"] for c in ENC_VECTORS for n in c["negative"]}
        self.assertEqual(reasons, {"tag_mismatch", "too_short", "wrong_counter"})
        names = {n["name"] for c in ENC_VECTORS for n in c["negative"]}
        self.assertTrue({"tag_bit_flipped", "header_id_changed", "wire_length_15", "replay_previous_frame"} <= names)
        paired = [c for c in ENC_VECTORS if "psk_from_pairing_vector" in c]
        self.assertEqual(len(paired), 1)
        pv = VECTORS[paired[0]["psk_from_pairing_vector"]]
        self.assertEqual(paired[0]["psk"], pv["psk"])
        self.assertEqual((paired[0]["client_nonce_hex"], paired[0]["server_nonce_hex"]),
                         (pv["client_nonce"], pv["server_nonce"]))
        self.assertIn("short_psk", by_name)

    def test_keys(self):
        for c in ENC_VECTORS:
            with self.subTest(c["name"]):
                cn, sn = h(c["client_nonce_hex"]), h(c["server_nonce_hex"])
                psk = c["psk"].encode("utf-8")
                fl = bytes([c["hello_flags"], c["hello_ack_flags"]])
                self.assertEqual(c["prk_hex"], hmac.new(cn + sn, psk, hashlib.sha256).hexdigest())
                self.assertEqual(c["info_h2b_hex"], (b"EBRG1 enc h2b" + fl).hex())
                self.assertEqual(c["info_b2h_hex"], (b"EBRG1 enc b2h" + fl).hex())
                self.assertEqual(c["key_h2b_hex"], _hkdf_ref(psk, cn + sn, b"EBRG1 enc h2b" + fl).hex())
                self.assertEqual(c["key_b2h_hex"], _hkdf_ref(psk, cn + sn, b"EBRG1 enc b2h" + fl).hex())
                self.assertEqual((c["key_h2b_hex"], c["key_b2h_hex"]),
                                 tuple(k.hex() for k in BC.derive_session_keys(c["psk"], cn, sn, c["hello_flags"],
                                                                              c["hello_ack_flags"])))

    def test_frames(self):
        for c in ENC_VECTORS:
            keys = {"h2b": h(c["key_h2b_hex"]), "b2h": h(c["key_b2h_hex"])}
            for f in c["frames"]:
                with self.subTest(case=c["name"], dir=f["dir"], counter=f["counter"]):
                    plain, wire = h(f["plain_hex"]), h(f["wire_hex"])
                    pf = P.FrameParser().feed(plain)[0]
                    self.assertEqual(BC.FrameCipher(keys[f["dir"]], f["counter"]).seal(pf), wire)
                    opened = BC.FrameCipher(keys[f["dir"]], f["counter"]).open_frame(P.FrameParser().feed(wire)[0])
                    self.assertEqual(opened.encode(), plain)
                    self.assertEqual(f["nonce_hex"], BC.frame_nonce(f["counter"]).hex())
                    self.assertEqual(f["aad_hex"], wire[:8].hex())
                    self.assertEqual(h(f["aad_hex"])[:6], plain[:6])
                    self.assertEqual(struct.unpack(">H", h(f["aad_hex"])[6:8])[0], len(plain) - 8 + 16)
                    self.assertEqual(f["tag_hex"], wire[-16:].hex())
                    # The AEAD alone (independent of FrameCipher): C || T = Seal(key, nonce, aad, P).
                    self.assertEqual(BC.seal(keys[f["dir"]], h(f["nonce_hex"]), h(f["aad_hex"]), plain[8:]), wire[8:])
                    self.assertEqual(wire[8:-16], _ref_xor(keys[f["dir"]], 1, h(f["nonce_hex"]), plain[8:]))

    def test_negative(self):
        for c in ENC_VECTORS:
            keys = {"h2b": h(c["key_h2b_hex"]), "b2h": h(c["key_b2h_hex"])}
            for n in c["negative"]:
                with self.subTest(case=c["name"], name=n["name"]):
                    wire = h(n["wire_hex"])
                    frames = P.FrameParser().feed(wire)          # framing itself is valid
                    self.assertEqual(len(frames), 1)
                    self.assertEqual((len(wire) - 8 < 16), n["reason"] == "too_short")
                    with self.assertRaises(BC.DecryptError):
                        BC.FrameCipher(keys[n["dir"]], n["counter"]).open_frame(frames[0])
                    self.assertNotIn(n["wire_hex"], [f["wire_hex"] for f in c["frames"]
                                                     if f["dir"] == n["dir"] and f["counter"] == n["counter"]])
                    if n["reason"] == "wrong_counter":           # a genuine frame of this direction, wrong position
                        self.assertIn(n["wire_hex"], [f["wire_hex"] for f in c["frames"] if f["dir"] == n["dir"]])


# ---------------------------------------------------------------------------
# Codec additions (§4.1, §4.2, §10)
# ---------------------------------------------------------------------------

class TestCodec(unittest.TestCase):
    def test_hello_flags(self):
        old = P.Hello(1, 1, CN, "x").encode()
        self.assertEqual(old[6:8], b"\x00\x00")           # default flags 0: bytes identical to the former reserved
        self.assertNotIn("flags", P.message_to_fields(P.Hello.decode(old)))
        enc = P.Hello(1, 1, CN, "x", P.HELLO_FLAG_ENCRYPTION).encode()
        self.assertEqual(enc[6], 0x01)
        d = P.Hello.decode(enc)
        self.assertTrue(d.encryption_requested)
        self.assertEqual(P.message_to_fields(d)["flags"], 1)
        self.assertEqual(P.message_from_fields(P.Hello, P.message_to_fields(d)), d)
        self.assertEqual(P.Hello.decode(old[:6] + b"\x80" + old[7:]).flags, 0x80)    # reserved bits kept
        self.assertFalse(P.Hello.decode(old[:6] + b"\x80" + old[7:]).encryption_requested)

    def test_hello_ack_encrypted(self):
        self.assertEqual(P.HELLO_ACK_FLAG_ENCRYPTED, 0x08)
        self.assertTrue(P.HelloAck(flags=0x09).encrypted)
        self.assertFalse(P.HelloAck(flags=0xF7).encrypted)

    def test_error_codes(self):
        self.assertEqual(P.ErrorCode.ENCRYPTION_REQUIRED, 0x010B)
        self.assertEqual(P.ErrorCode.DECRYPT_FAILED, 0x010C)


# ---------------------------------------------------------------------------
# A TCP relay between client and bridge: records (and optionally tampers with) both byte streams
# ---------------------------------------------------------------------------

class Relay:
    def __init__(self, target_port: int, tamper=None):
        """``tamper``: {"h2b" | "b2h": {stream offset: xor mask}}."""
        self.target = target_port
        self.tamper = tamper or {}
        self.log = {"h2b": bytearray(), "b2h": bytearray()}
        self.lsock = socket.socket()
        self.lsock.bind(("127.0.0.1", 0))
        self.lsock.listen(1)
        self.port = self.lsock.getsockname()[1]
        self.socks = []
        self.threads = [threading.Thread(target=self._accept, daemon=True)]
        self.threads[0].start()

    def _accept(self):
        try:
            down, _ = self.lsock.accept()
        except OSError:
            return
        up = socket.create_connection(("127.0.0.1", self.target))
        for s in (down, up):
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.socks += [down, up]
        for args in ((down, up, "h2b"), (up, down, "b2h")):
            t = threading.Thread(target=self._pump, args=args, daemon=True)
            t.start()
            self.threads.append(t)

    def _pump(self, src, dst, direction):
        off = 0
        marks = self.tamper.get(direction, {})
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                data = bytearray(data)
                for o, m in marks.items():
                    if off <= o < off + len(data):
                        data[o - off] ^= m
                off += len(data)
                self.log[direction] += data
                dst.sendall(data)
        except OSError:
            pass
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    def close(self):
        for s in self.socks + [self.lsock]:
            try:
                s.close()
            except OSError:
                pass
        for t in self.threads:
            t.join(2)


# ---------------------------------------------------------------------------
# Raw-socket handshakes against the mock
# ---------------------------------------------------------------------------

def raw_hello(r: Raw, flags: int = P.HELLO_FLAG_ENCRYPTION):
    cn = os.urandom(16)
    r.send(P.Hello(1, 1, cn, "raw", flags).frame())
    f = r.recv_frame()
    return cn, f


def raw_encrypted_session(r: Raw, psk: str = PSK, hello_flags: int = P.HELLO_FLAG_ENCRYPTION):
    """Full encrypted handshake on a raw socket; returns (tx, rx) ciphers after BRIDGE_READY was opened."""
    cn, f = raw_hello(r, hello_flags)
    assert f is not None and f.type == T.HELLO_ACK, f
    ack = P.HelloAck.decode(f.payload)
    assert ack.encrypted
    k1, k2 = BC.derive_session_keys(psk, cn, ack.server_nonce, hello_flags, f.payload[1])
    r.send(P.Auth(P.mac_host(psk, cn, ack.server_nonce)).frame())
    ok = r.expect(T.AUTH_OK)                                       # plaintext
    assert P.macs_equal(ok.payload, P.mac_bridge(psk, cn, ack.server_nonce))
    tx, rx = BC.FrameCipher(k1), BC.FrameCipher(k2)
    ready = rx.open_frame(r.expect(T.BRIDGE_READY))
    P.BridgeReady.decode(ready.payload)
    return tx, rx


class TestMockRaw(MockTestCase):
    def ack_flags(self, hello_flags):
        r = self.raw()
        _, f = raw_hello(r, hello_flags)
        r.close()                       # §4.4: only one connection may be handshaking at a time
        self.assertEqual(f.type, T.HELLO_ACK)
        self.assertTrue(self.wait_mock(lambda s: not s["handshaking"]))
        return f.payload[1]

    def test_hello_ack_flag_only_on_request(self):
        self.assertEqual(self.ack_flags(0x01) & P.HELLO_ACK_FLAG_ENCRYPTED, P.HELLO_ACK_FLAG_ENCRYPTED)
        self.assertEqual(self.ack_flags(0x00) & P.HELLO_ACK_FLAG_ENCRYPTED, 0)
        self.assertEqual(self.ack_flags(0x80) & P.HELLO_ACK_FLAG_ENCRYPTED, 0)    # reserved bit is not a request
        self.assertEqual(self.ack_flags(0x81) & P.HELLO_ACK_FLAG_ENCRYPTED, P.HELLO_ACK_FLAG_ENCRYPTED)

    @with_mock(encryption=False)
    def test_no_encryption_ignores_flags(self):
        self.assertEqual(self.ack_flags(0x01), 0x03)

    @with_mock(auth=False, psk=None)
    def test_auth_disabled_never_encrypts(self):
        self.assertEqual(self.ack_flags(0x01), 0x00)

    @with_mock(require_encryption=True)
    def test_require_encryption_refuses_plain_hello(self):
        r = self.raw()
        r.send(P.Hello(1, 1, CN, "raw").frame())
        err = r.expect_error(P.ErrorCode.ENCRYPTION_REQUIRED)        # plaintext ERROR, then close
        self.assertEqual(err.code, 0x010B)
        r.close()
        self.assertEqual(self.ack_flags(0x01) & 0x08, 0x08)
        # Version errors come first.
        r = self.raw()
        r.send(P.Hello(2, 3, CN, "raw").frame())
        r.expect_error(P.ErrorCode.UNSUPPORTED_VERSION)

    def test_config_validation(self):
        with self.assertRaises(ValueError):
            MockConfig(require_encryption=True, auth=False).validate()
        with self.assertRaises(ValueError):
            MockConfig(psk="x", require_encryption=True, encryption=False).validate()

    def test_raw_encrypted_session_and_decrypt_failures(self):
        cases = {
            "unsealed frame": lambda tx: P.encode_frame(T.PING, 1, bytes(16)),
            "short frame": lambda tx: P.encode_frame(T.GET_STATUS, 1, bytes(15)),
            "empty frame": lambda tx: P.encode_frame(T.GET_STATUS, 1),
            "tag flipped": lambda tx: (lambda w: w[:-1] + bytes([w[-1] ^ 1]))(tx.seal_frame(T.GET_STATUS, 1)),
            "replay": None,
        }
        for name, build in cases.items():
            with self.subTest(name):
                r = self.raw()
                tx, rx = raw_encrypted_session(r)
                if build is None:                               # replay: a frame that was accepted once
                    w = tx.seal_frame(T.PING, 1, b"a")
                    r.send(w)
                    pong = rx.open_frame(r.expect(T.PONG))
                    self.assertEqual(pong.payload, b"a")
                    r.send(w)
                else:
                    r.send(build(tx))
                frames = []
                while True:
                    f = r.recv_frame()
                    if f is None:
                        break
                    frames.append(rx.open_frame(f))           # every bridge frame opens, the ERROR too
                err = P.ErrorMsg.decode(frames[-1].payload)
                self.assertEqual((frames[-1].type, err.code), (T.ERROR, P.ErrorCode.DECRYPT_FAILED))
        self.assertGreaterEqual(self.mock.status()["stats"]["decrypt_failures"], 5)

    def test_framing_errors_come_before_decryption(self):
        r = self.raw()
        tx, rx = raw_encrypted_session(r)
        r.send(P.encode_header(T.DATA, 1, 4097))
        err = P.ErrorMsg.decode(rx.open_frame(r.expect(T.ERROR)).payload)
        self.assertEqual(err.code, P.ErrorCode.FRAME_TOO_LARGE)
        r = self.raw()
        tx, rx = raw_encrypted_session(r)
        r.send(b"XB" + bytes(6))
        self.assertEqual(P.ErrorMsg.decode(rx.open_frame(r.expect(T.ERROR)).payload).code, P.ErrorCode.BAD_MAGIC)

    def test_wire_length_4096_accepted(self):
        r = self.raw()
        tx, rx = raw_encrypted_session(r)
        r.send(tx.seal_frame(T.DATA, 0x7777, bytes(4080)) + tx.seal_frame(T.PING, 9, b"ok"))   # stale DATA: dropped
        pong = rx.open_frame(r.expect(T.PONG))
        self.assertEqual((pong.id, pong.payload), (9, b"ok"))
        self.assertEqual(self.mock.status()["dropped_bytes"], 4080)

    def test_auth_ok_discarded_means_plaintext_error(self):
        """AUTH and a bad frame in one segment: the mock queues AUTH_OK + BRIDGE_READY, then discards both
        unsent for the final ERROR.  No AUTH_OK reached the wire, so the ERROR is plaintext (section 4.6)."""
        r = self.raw()
        cn, f = raw_hello(r)
        ack = P.HelloAck.decode(f.payload)
        self.assertTrue(ack.encrypted)
        r.send(P.Auth(P.mac_host(PSK, cn, ack.server_nonce)).frame() + P.encode_frame(T.PING, 1, bytes(16)))
        err = r.expect_error(P.ErrorCode.DECRYPT_FAILED)
        self.assertEqual(err.msg[:9], "frame PIN")             # the plaintext message is readable
        self.assertEqual([x.type for x in r.frames], [T.HELLO_ACK, T.ERROR])
        self.assertGreaterEqual(self.mock.status()["stats"]["frames_discarded"], 2)


# ---------------------------------------------------------------------------
# Client + mock
# ---------------------------------------------------------------------------

MATRIX = {
    # (mock variant, auth): {client policy: expected}  expected = True (encrypted), False (plaintext),
    # "unavailable" (EncryptionUnavailable, no AUTH sent), "required" (bridge ERROR ENCRYPTION_REQUIRED)
    ("default", True): {"auto": True, "require": True, "off": False},
    ("no-encryption", True): {"auto": False, "require": "unavailable", "off": False},
    ("require-encryption", True): {"auto": True, "require": True, "off": "required"},
    ("default", False): {"auto": False, "require": "unavailable", "off": False},
    ("no-encryption", False): {"auto": False, "require": "unavailable", "off": False},
}
MOCK_VARIANTS = {"default": {}, "no-encryption": {"encryption": False}, "require-encryption": {"require_encryption": True}}


class TestNegotiationMatrix(unittest.TestCase):
    def test_matrix(self):
        for (variant, auth), expectations in MATRIX.items():
            cfg = dict(FAST, psk=PSK if auth else None, auth=auth, **MOCK_VARIANTS[variant])
            with MockBridge(MockConfig(**cfg)) as mock:
                for policy, expected in expectations.items():
                    with self.subTest(mock=variant, auth=auth, client=policy):
                        auth_before = mock.status()["stats"].get("auth_frames", 0)
                        c = BridgeClient("127.0.0.1", mock.port, PSK if auth else None, encryption=policy,
                                         request_timeout=3.0)
                        try:
                            if expected == "unavailable":
                                with self.assertRaises(EncryptionUnavailable) as cm:
                                    c.connect()
                                self.assertTrue(is_fatal_config_error(cm.exception))
                                self.assertFalse(c.encrypted)
                                time.sleep(0.05)
                                self.assertEqual(mock.status()["stats"].get("auth_frames", 0), auth_before,
                                                 "the mock saw an AUTH frame")
                            elif expected == "required":
                                with self.assertRaises(HandshakeError) as cm:
                                    c.connect()
                                self.assertEqual(cm.exception.code, P.ErrorCode.ENCRYPTION_REQUIRED)
                                self.assertTrue(is_fatal_config_error(cm.exception))
                            else:
                                c.connect()
                                self.assertEqual(c.encrypted, expected)
                                self.assertEqual(c.hello_ack.encrypted, expected)
                                self.assertEqual(c.max_payload, 4080 if expected else 4096)
                                self.assertEqual(c.hello_flags, 1 if policy != "off" and auth else 0)
                                self.assertEqual(mock.status()["host"]["encrypted"], expected)
                                self.assertEqual(c.get_status().bt_state, P.BtState.WORKING)
                                c.ping(b"matrix")
                        finally:
                            c.close()

    def test_invalid_policy(self):
        with self.assertRaises(ValueError):
            BridgeClient("127.0.0.1", 1, PSK, encryption="maybe")


class TestEncryptedSession(MockTestCase):
    def test_echo_around_the_4080_boundary(self):
        c = self.client(record_frames=True)
        self.assertTrue(c.encrypted)
        self.open_session(c)
        sizes = [1, 15, 16, 17, 4079, 4080, 4081, 8160, 8161, 12000]
        for n in sizes:
            data = os.urandom(n)
            c.send_data(data)
            self.assertEqual(c.read_exact(n, 10), data, "size %d" % n)
        for n in (4080, 4081, 4096):
            data = os.urandom(n)
            c.send_data(data, chunk=n)                 # one frame requested: capped at 4080 when encrypted
            self.assertEqual(c.read_exact(n, 10), data)
        tx = [n for d, t, _, n in c.frames if d == "TX" and t == T.DATA]
        self.assertEqual(max(tx), 4080)
        self.assertIn(4080, tx)
        with self.assertRaises(ValueError):
            c.send_frame(T.DATA, c.session_id, bytes(4081))
        c.ping(b"still in sync")                       # a refused frame left no gap in the counters
        st = c.get_status()
        self.assertEqual(st.dropped_bytes, 0)
        self.assertEqual(self.mock.status()["stats"].get("decrypt_failures", 0), 0)

    def test_no_plaintext_on_the_wire(self):
        marker = b"MARKER-wifi-passphrase-0123456789"
        for policy, expect_visible in (("auto", False), ("off", True)):
            with self.subTest(policy=policy):
                relay = Relay(self.port)
                try:
                    c = self.client(connect=False, encryption=policy)
                    c.port = relay.port
                    c.connect()
                    self.open_session(c)
                    c.send_data(marker * 3)
                    self.assertEqual(c.read_exact(len(marker) * 3, 5), marker * 3)
                    c.ping(marker[:16])
                    st = c.get_status()
                    c.close()
                    self.assertTrue(poll(lambda: self.mock.status()["host"] is None, 3))
                    for d in ("h2b", "b2h"):
                        self.assertEqual(marker[:16] in bytes(relay.log[d]), expect_visible, d)
                    # The Status Body (BRIDGE_READY, RESPONSE) is encrypted too; its heap figure is a 4-byte marker.
                    self.assertEqual(struct.pack(">I", st.free_heap) in bytes(relay.log["b2h"]), expect_visible)
                    # The handshake itself stays readable: the HELLO name is there in both modes.
                    self.assertIn(b"unittest", bytes(relay.log["h2b"]))
                finally:
                    relay.close()

    def test_tampered_flags_fail_the_first_frame(self):
        """§4.6: a man in the middle flips a flags bit but leaves ENCRYPTED set -> different keys -> the first
        sealed frame (BRIDGE_READY) does not open; the client fails with DECRYPT_FAILED."""
        for name, tamper in (("HELLO_ACK PAIRING_OPEN", {"b2h": {P.HEADER_SIZE + 1: P.HELLO_ACK_FLAG_PAIRING_OPEN}}),
                             ("HELLO reserved bit", {"h2b": {P.HEADER_SIZE + 6: 0x80}})):
            with self.subTest(name):
                relay = Relay(self.port, tamper)
                try:
                    c = self.client(connect=False)
                    c.port = relay.port
                    with self.assertRaises(DecryptFailed) as cm:
                        c.connect()
                    self.assertEqual(cm.exception.code, P.ErrorCode.DECRYPT_FAILED)
                    self.assertTrue(c.encrypted)
                    self.assertIsNotNone(c.decrypt_error)
                    # The client's sealed ERROR does not open on the mock either (other keys): DECRYPT_FAILED.
                    self.assertTrue(poll(lambda: "DECRYPT_FAILED" in self.mock.status()["errors_sent"], 3))
                finally:
                    relay.close()
                self.mock.status()

    @with_mock(pair_window_open=True)
    def test_pairing_and_encryption_in_one_handshake(self):
        c = self.client(psk=None, pair=True)
        self.assertTrue(c.encrypted)
        self.assertEqual(c.hello_flags, P.HELLO_FLAG_ENCRYPTION)
        self.assertEqual(c.hello_ack.flags, 0x0F)
        self.assertEqual(c.paired_psk, self.mock.current_psk())
        c.ping(b"paired")
        self.open_session(c)
        c.send_data(b"after pairing" * 400)
        self.assertEqual(c.read_exact(13 * 400, 5), b"after pairing" * 400)
        c.close()
        c2 = self.client(psk=c.paired_psk, encryption="require")      # the paired PSK keys the next sessions
        self.assertTrue(c2.encrypted)
        c2.ping()

    def test_preemption_error_sealed_with_old_keys(self):
        for first_policy, second_policy in (("auto", "auto"), ("auto", "off"), ("off", "auto")):
            with self.subTest(first=first_policy, second=second_policy):
                first = self.client(encryption=first_policy)
                self.open_session(first)
                second = self.client(encryption=second_policy)
                self.assertTrue(first.wait_closed(3))
                self.assertIsNotNone(first.error)
                self.assertEqual(first.error.code, P.ErrorCode.SESSION_REPLACED)
                self.assertIsNone(first.decrypt_error)
                self.assertEqual(second.encrypted, second_policy == "auto")
                second.ping()
                second.close()
                self.assertTrue(poll(lambda: self.mock.status()["host"] is None, 3))

    def test_encrypted_host_error(self):
        c = self.client()
        self.assertTrue(c.encrypted)
        c.ping()
        c.close(P.ErrorMsg(P.ErrorCode.UNEXPECTED_MESSAGE, 0, "host gives up"))
        st = self.wait_mock(lambda s: s["host"] is None)
        self.assertEqual(st["last_close_reason"], "host sent ERROR")
        self.assertEqual(st["stats"].get("decrypt_failures", 0), 0)
        self.assertNotIn("DECRYPT_FAILED", st["errors_sent"])

    def test_unsealed_raw_bytes_get_decrypt_failed(self):
        c = self.client()
        c.send_raw(P.encode_frame(T.PING, 1, b"plain"))
        self.assertTrue(c.wait_closed(3))
        self.assertEqual(c.error.code, P.ErrorCode.DECRYPT_FAILED)        # the mock's sealed ERROR opened fine
        self.assertIsNone(c.decrypt_error)

    def test_send_raw_seal_keeps_order_with_fragmentation(self):
        c = self.client()
        pings = [c.alloc_request(T.PING) for _ in range(5)]
        blob = b"".join(P.encode_frame(T.PING, p.id, b"%d" % i) for i, p in enumerate(pings))
        c.send_raw(blob, chunk_size=3, seal=True)
        self.assertEqual([c.wait_pending(p) for p in pings], [b"%d" % i for i in range(5)])
        with self.assertRaises(ValueError):
            c.send_raw(P.encode_frame(T.DATA, 1, bytes(4081)), seal=True)
        c.ping()

    @with_mock(tcp_sndbuf=4096, phone_mode="source", write_stall_timeout=5.0)
    def test_discarded_frames_take_no_counter(self):
        """§4.6 counter rule with _drop: unsent queued frames are discarded before the final ERROR; the ERROR
        must still open with the next counter on the host."""
        c = self.client(rcvbuf=4096)
        self.assertTrue(c.encrypted)
        self.open_session(c)
        c.pause_reading()
        st = self.wait_mock(lambda s: s["b2h_used"] >= 3000, 5)            # queued, unsent DATA frames
        self.assertGreater(st["b2h_used"], 0)
        self.mock.long_press()                                             # ERROR(AUTH_FAILED) to the host
        st = self.mock.status()
        self.assertGreater(st["stats"].get("frames_discarded", 0), 0)
        c.resume_reading()
        self.assertTrue(c.wait_closed(5))
        self.assertIsNone(c.decrypt_error, "the final ERROR did not open: counter gap")
        self.assertIsNotNone(c.error)
        self.assertEqual(c.error.code, P.ErrorCode.AUTH_FAILED)


# ---------------------------------------------------------------------------
# Client against a scripted bridge (client-side checks)
# ---------------------------------------------------------------------------

class ScriptedBridge:
    """One connection: encrypted handshake, then ``mode``:
    "bad_ready": BRIDGE_READY with a flipped tag;  "bad_later": good BRIDGE_READY, then a frame with a flipped
    tag;  "unrequested": HELLO_ACK sets ENCRYPTED even when the HELLO did not ask."""

    def __init__(self, mode: str, psk: str = PSK):
        self.mode, self.psk = mode, psk
        self.lsock = socket.socket()
        self.lsock.bind(("127.0.0.1", 0))
        self.lsock.listen(1)
        self.port = self.lsock.getsockname()[1]
        self.received = []                  # opened frames from the client after AUTH
        self.raw_after_auth = []
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        conn, _ = self.lsock.accept()
        conn.settimeout(5)
        parser = P.FrameParser()

        def read():
            while True:
                f = parser.next_frame()
                if f:
                    return f
                data = conn.recv(65536)
                if not data:
                    return None
                parser.append(data)
        try:
            hello_frame = read()
            hello = P.Hello.decode(hello_frame.payload)
            sn = os.urandom(16)
            flags = 0x01 | 0x08
            conn.sendall(P.HelloAck(1, flags, 4096, 15, (9, 9, 9), sn, "scripted").frame())
            if self.mode == "unrequested":
                read()
                return
            read()                                                   # AUTH
            k1, k2 = BC.derive_session_keys(self.psk, hello.client_nonce, sn, hello_frame.payload[6], flags)
            tx, rx = BC.FrameCipher(k2), BC.FrameCipher(k1)
            conn.sendall(P.AuthOk(P.mac_bridge(self.psk, hello.client_nonce, sn)).frame())
            ready = tx.seal(P.Frame(T.BRIDGE_READY, 0, P.BridgeReady(bt_state=2, name="scripted").encode()))
            if self.mode == "bad_ready":
                ready = ready[:-1] + bytes([ready[-1] ^ 0x01])
            conn.sendall(ready)
            if self.mode == "bad_later":
                bad = tx.seal(P.Frame(T.BT_STATE, 0, P.BtStateEvent(2, 0, P.ZERO_ADDR, 0).encode()))
                conn.sendall(bad[:-1] + bytes([bad[-1] ^ 0x01]))
            while True:
                f = read()
                if f is None:
                    break
                self.raw_after_auth.append(f)
                self.received.append(rx.open_frame(f))
        except (OSError, AttributeError, BC.DecryptError):
            pass
        finally:
            conn.close()

    def stop(self):
        self.thread.join(5)
        self.lsock.close()


class TestClientDecryptFailures(unittest.TestCase):
    def check_error_sent(self, sb: ScriptedBridge):
        sb.stop()
        self.assertTrue(sb.received, "client sent no (openable) frame")
        last = sb.received[-1]
        self.assertEqual(last.type, T.ERROR)
        self.assertEqual(P.ErrorMsg.decode(last.payload).code, P.ErrorCode.DECRYPT_FAILED)

    def test_bad_bridge_ready(self):
        sb = ScriptedBridge("bad_ready")
        c = BridgeClient("127.0.0.1", sb.port, PSK)
        with self.assertRaises(DecryptFailed) as cm:
            c.connect()
        self.assertIsInstance(cm.exception, HandshakeError)
        self.assertFalse(is_fatal_config_error(cm.exception))
        self.check_error_sent(sb)

    def test_bad_frame_after_ready(self):
        sb = ScriptedBridge("bad_later")
        c = BridgeClient("127.0.0.1", sb.port, PSK)
        c.connect()
        self.assertTrue(c.encrypted)
        self.assertTrue(c.wait_closed(3))
        self.assertIsNotNone(c.decrypt_error)
        self.assertIn("DECRYPT_FAILED", c.close_reason)
        with self.assertRaises(DecryptFailed):
            c.ping()
        c.close()
        self.check_error_sent(sb)

    def test_encrypted_without_request_is_refused(self):
        sb = ScriptedBridge("unrequested")
        c = BridgeClient("127.0.0.1", sb.port, PSK, encryption="off")
        with self.assertRaises(HandshakeError) as cm:
            c.connect()
        self.assertIn("ENCRYPTED", str(cm.exception))
        self.assertFalse(c.encrypted)
        sb.stop()


# ---------------------------------------------------------------------------
# Command lines
# ---------------------------------------------------------------------------

def run(args, timeout=60):
    env = dict(os.environ)
    env.pop("EBRIDGE_PSK", None)
    return subprocess.run([sys.executable] + args, capture_output=True, text=True, encoding="utf-8",
                          timeout=timeout, env=env)


HOST_TEST = os.path.join(TOOLS_DIR, "host_test.py")
MOCK = os.path.join(TOOLS_DIR, "mock_bridge.py")


class TestCli(MockTestCase):
    def host_test(self, *args):
        return run([HOST_TEST, "--port", str(self.port), "--psk", PSK] + list(args))

    def test_status_shows_encryption(self):
        p = self.host_test("status")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("hello_flags     0x0B[auth-required,pairing-supported,encrypted]", p.stdout)
        self.assertIn("encryption      on (ChaCha20-Poly1305", p.stdout)
        p = self.host_test("--encryption", "off", "status")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("encryption      off (--encryption off)", p.stdout)

    @with_mock(encryption=False)
    def test_require_against_old_bridge(self):
        p = self.host_test("--encryption", "require", "status")
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        self.assertIn("encryption required", p.stderr)
        self.assertEqual(self.mock.status()["stats"].get("auth_frames", 0), 0)
        p = self.host_test("status")
        self.assertIn("encryption      off (bridge did not select it", p.stdout)

    def test_raw_frame_tests_in_both_modes(self):
        """bad-frames and fragmentation send hand-built frames: encrypted (the default, also run by test_cli's
        "test all") they seal them or expect DECRYPT_FAILED; with --encryption off they run as before."""
        p = self.host_test("test", "bad-frames")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("unsealed frame -> DECRYPT_FAILED", p.stdout)
        self.assertIn("(encrypted session)", p.stdout)
        p = self.host_test("--encryption", "off", "test", "bad-frames")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("DECRYPT_FAILED check skipped (session not encrypted)", p.stdout)
        for policy in ("auto", "off"):
            p = self.host_test("--encryption", policy, "test", "fragmentation", "--addr", PHONE)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            self.assertIn("PASS fragmentation", p.stdout)

    def test_mock_cli_options(self):
        p = run([MOCK, "--no-encryption", "--require-encryption", "--no-console"], timeout=20)
        self.assertEqual(p.returncode, 2)
        p = run([MOCK, "--no-auth", "--require-encryption", "--no-console", "--port", "0"], timeout=20)
        self.assertEqual(p.returncode, 2)
        self.assertIn("require_encryption", p.stderr)
        p = run([MOCK, "--help"], timeout=20)
        for text in ("--no-encryption", "--require-encryption", "Session encryption (section 4.6)"):
            self.assertIn(text, p.stdout)


if __name__ == "__main__":
    unittest.main()
