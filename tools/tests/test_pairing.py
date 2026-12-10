"""Host pairing (docs/BRIDGE_PROTOCOL.md §4.5): crypto, the KDF vector, client + mock, host_test.py pair."""

import io
import json
import os
import re
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from helpers import MockTestCase, PSK, Raw, TOOLS_DIR, poll, with_mock
import bridge_client
import bridge_pairing as BP
import bridge_protocol as P
from bridge_client import (AuthError, BridgeClient, HandshakeError, PairingError, PairingNotAllowed,
                           PairingNotSupported, PairingWindowClosed, is_fatal_config_error)

with open(os.path.join(TOOLS_DIR, "tests", "vectors.json"), "r", encoding="utf-8") as _fh:
    VECTORS = json.load(_fh)
PV = VECTORS["pairing"]
h = bytes.fromhex

HOST_TEST = os.path.join(TOOLS_DIR, "host_test.py")
MOCK = os.path.join(TOOLS_DIR, "mock_bridge.py")
HEX64 = re.compile(r"^[0-9a-f]{64}$")


# ---------------------------------------------------------------------------
# Crypto
# ---------------------------------------------------------------------------

class TestX25519(unittest.TestCase):
    """RFC 7748 §5.2 and §6.1."""

    def test_rfc7748_5_2_single(self):
        cases = [
            ("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
             "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
             "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"),
            ("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
             "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
             "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"),
        ]
        for k, u, out in cases:
            self.assertEqual(BP.x25519(h(k), h(u)).hex(), out)

    def test_rfc7748_5_2_iterated(self):
        # k = u = 9; repeat: k, u = X25519(k, u), k.  (The 1,000,000-iteration vector is skipped: too slow.)
        k = u = BP.BASE_POINT
        k, u = BP.x25519(k, u), k
        self.assertEqual(k.hex(), "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079")
        for _ in range(999):
            k, u = BP.x25519(k, u), k
        self.assertEqual(k.hex(), "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51")

    def test_rfc7748_6_1_alice_bob(self):
        a = h("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        b = h("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
        a_pub, b_pub = BP.public_key(a), BP.public_key(b)
        self.assertEqual(a_pub.hex(), "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        self.assertEqual(b_pub.hex(), "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
        shared = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
        self.assertEqual(BP.x25519(a, b_pub).hex(), shared)
        self.assertEqual(BP.x25519(b, a_pub).hex(), shared)

    def test_clamping_and_u_masking(self):
        self.assertEqual(BP.clamp_scalar(b"\xff" * 32), (2 ** 255 - 1) & ~7 & ~(1 << 255) | (1 << 254))
        self.assertEqual(BP.clamp_scalar(bytes(32)), 1 << 254)
        k = os.urandom(32)
        u = bytearray(BP.public_key(os.urandom(32)))
        masked = bytes(u[:31]) + bytes([u[31] | 0x80])                 # the top bit of u is ignored
        self.assertEqual(BP.x25519(k, bytes(u)), BP.x25519(k, masked))
        for bad in (b"", bytes(31), bytes(33)):
            with self.assertRaises(ValueError):
                BP.x25519(bad, BP.BASE_POINT)
            with self.assertRaises(ValueError):
                BP.x25519(bytes(32), bad)

    def test_keypair_and_agreement(self):
        a, a_pub = BP.generate_keypair()
        b, b_pub = BP.generate_keypair()
        self.assertNotEqual(a, b)
        self.assertEqual(BP.x25519(a, b_pub), BP.x25519(b, a_pub))

    def test_low_order_points_give_zero(self):
        self.assertGreaterEqual(len(PV["zero_shared_public_keys"]), 2)
        for u in PV["zero_shared_public_keys"]:
            for k in (PV["host_private_key"], PV["bridge_private_key"], os.urandom(32).hex()):
                self.assertTrue(BP.is_all_zero(BP.x25519(h(k), h(u))), u)


class TestHkdf(unittest.TestCase):
    """RFC 5869 appendix A, test cases 1-3 (SHA-256)."""

    def test_case_1(self):
        ikm, salt, info = b"\x0b" * 22, bytes(range(13)), bytes(range(0xF0, 0xFA))
        self.assertEqual(BP.hkdf_extract(salt, ikm).hex(),
                         "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
        self.assertEqual(BP.hkdf_sha256(ikm, salt, info, 42).hex(),
                         "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")

    def test_case_2(self):
        ikm, salt, info = bytes(range(0x50)), bytes(range(0x60, 0xB0)), bytes(range(0xB0, 0x100))
        self.assertEqual(BP.hkdf_extract(salt, ikm).hex(),
                         "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244")
        self.assertEqual(BP.hkdf_sha256(ikm, salt, info, 82).hex(),
                         "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c"
                         "59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71"
                         "cc30c58179ec3e87c14c01d5c1f3434f1d87")

    def test_case_3(self):
        ikm = b"\x0b" * 22
        self.assertEqual(BP.hkdf_extract(b"", ikm).hex(),
                         "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04")
        self.assertEqual(BP.hkdf_sha256(ikm, b"", b"", 42).hex(),
                         "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8")

    def test_length_limits(self):
        self.assertEqual(BP.hkdf_expand(bytes(32), b"", 0), b"")
        self.assertEqual(len(BP.hkdf_expand(bytes(32), b"", 255 * 32)), 255 * 32)
        with self.assertRaises(ValueError):
            BP.hkdf_expand(bytes(32), b"", 255 * 32 + 1)


class TestKdfVector(unittest.TestCase):
    """vectors.json "pairing": recomputed with bridge_pairing (X25519, HKDF) and bridge_protocol (MACs)."""

    def test_keys_and_shared_secret(self):
        self.assertEqual(BP.public_key(h(PV["host_private_key"])).hex(), PV["host_public_key"])
        self.assertEqual(BP.public_key(h(PV["bridge_private_key"])).hex(), PV["bridge_public_key"])
        self.assertEqual(BP.x25519(h(PV["host_private_key"]), h(PV["bridge_public_key"])).hex(), PV["shared_secret"])
        self.assertEqual(BP.x25519(h(PV["bridge_private_key"]), h(PV["host_public_key"])).hex(), PV["shared_secret"])

    def test_derivation(self):
        cn, sn = h(PV["client_nonce"]), h(PV["server_nonce"])
        self.assertEqual(PV["client_nonce"], VECTORS["auth"]["client_nonce"])     # the §11 fixed parameters
        self.assertEqual(PV["server_nonce"], VECTORS["auth"]["server_nonce"])
        hp, bp = h(PV["host_public_key"]), h(PV["bridge_public_key"])
        self.assertEqual(PV["label_pair"], "EBRG1 pair")
        self.assertEqual(BP.PAIR_LABEL, PV["label_pair"].encode("ascii"))
        self.assertEqual(BP.pairing_salt(cn, sn).hex(), PV["hkdf_salt"])
        self.assertEqual(BP.pairing_info(hp, bp).hex(), PV["hkdf_info"])
        self.assertEqual(len(h(PV["hkdf_info"])), 10 + 32 + 32)
        self.assertEqual(BP.hkdf_extract(h(PV["hkdf_salt"]), h(PV["shared_secret"])).hex(), PV["hkdf_prk"])
        psk = BP.derive_psk(h(PV["shared_secret"]), cn, sn, hp, bp)
        self.assertEqual(psk, PV["psk"])
        self.assertEqual(psk, PV["okm"])
        self.assertTrue(HEX64.match(psk))
        self.assertEqual(psk.encode("utf-8").hex(), PV["psk_hex"])
        self.assertEqual(P.mac_host(psk, cn, sn).hex(), PV["mac_host"])
        self.assertEqual(P.mac_bridge(psk, cn, sn).hex(), PV["mac_bridge"])

    def test_frames(self):
        self.assertEqual(P.PairRequest(h(PV["host_public_key"])).frame().hex(), PV["pair_request_frame"])
        self.assertEqual(P.PairResponse(h(PV["bridge_public_key"])).frame().hex(), PV["pair_response_frame"])
        self.assertEqual(P.Auth(h(PV["mac_host"])).frame().hex(), PV["auth_frame"])
        self.assertEqual(P.AuthOk(h(PV["mac_bridge"])).frame().hex(), PV["auth_ok_frame"])
        by_name = {v["name"]: v for v in VECTORS["frames"]}
        self.assertEqual(by_name["pair_request"]["frame"], PV["pair_request_frame"])
        self.assertEqual(by_name["pair_response"]["frame"], PV["pair_response_frame"])
        ack = P.HelloAck.decode(P.FrameParser().feed(h(by_name["hello_ack_pairing_open"]["frame"]))[0].payload)
        self.assertEqual(ack.server_nonce.hex(), PV["server_nonce"])
        self.assertTrue(ack.pairing_possible)
        hello = P.Hello.decode(P.FrameParser().feed(h(by_name["hello"]["frame"]))[0].payload)
        self.assertEqual(hello.client_nonce.hex(), PV["client_nonce"])

    def test_zero_secret_rejected(self):
        cn, sn, hp, bp = bytes(16), bytes(16), bytes(32), bytes(32)
        with self.assertRaises(ValueError):
            BP.derive_psk(bytes(32), cn, sn, hp, bp)
        for bad in ((bytes(31), cn, sn, hp, bp), (bytes([1]) * 32, bytes(15), sn, hp, bp),
                    (bytes([1]) * 32, cn, sn, bytes(31), bp)):
            with self.assertRaises(ValueError):
                BP.derive_psk(*bad)


# ---------------------------------------------------------------------------
# Client against a scripted bridge (failure paths the mock cannot produce)
# ---------------------------------------------------------------------------

class ScriptedBridge:
    """Single-connection server: HELLO_ACK with ``flags``, then reacts to PAIR_REQUEST according to ``mode``:

    "ok" (exchange, AUTH_OK, BRIDGE_READY), "bad_mac" (AUTH_OK with a wrong MAC), "zero" (all-zero PAIR_RESPONSE key),
    "unexpected" / "not_allowed" (ERROR), "silent" (no answer).
    """

    def __init__(self, flags: int = 0x07, mode: str = "ok", delay: float = 0.0, bridge_private=None,
                 server_nonce=None):
        self.flags, self.mode, self.delay = flags, mode, delay
        self.bridge_private = bridge_private
        self.server_nonce = server_nonce or os.urandom(16)
        self.psk = None
        self.received = []
        self.lsock = socket.socket()
        self.lsock.bind(("127.0.0.1", 0))
        self.lsock.listen(1)
        self.port = self.lsock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def types(self):
        return [f.type for f in self.received]

    def _run(self):
        try:
            conn, _ = self.lsock.accept()
        except OSError:
            return
        conn.settimeout(0.05)
        parser = P.FrameParser()

        def read_frame(timeout=5.0):
            deadline = time.monotonic() + timeout
            while not self._stop.is_set() and time.monotonic() < deadline:
                f = parser.next_frame()
                if f:
                    self.received.append(f)
                    return f
                try:
                    data = conn.recv(4096)
                except socket.timeout:
                    continue
                if not data:
                    return None
                parser.append(data)
            return None

        try:
            hello = P.Hello.decode(read_frame().payload)
            sn = self.server_nonce
            conn.sendall(P.HelloAck(1, self.flags, 4096, 15, (0, 1, 0), sn, "scripted").frame())
            f = read_frame()
            if f is None or f.type != P.MsgType.PAIR_REQUEST:
                return
            host_pub = P.PairRequest.decode(f.payload).public_key
            if self.mode == "unexpected":
                conn.sendall(P.ErrorMsg(P.ErrorCode.UNEXPECTED_MESSAGE, 0, "expected AUTH").frame())
                return
            if self.mode == "not_allowed":
                conn.sendall(P.ErrorMsg(P.ErrorCode.PAIRING_NOT_ALLOWED, 0, "pairing window closed").frame())
                return
            if self.mode == "silent":
                read_frame(10)
                return
            if self.mode == "short":
                conn.sendall(P.encode_frame(P.MsgType.PAIR_RESPONSE, 0, bytes(31)))
                while read_frame(2) is not None:
                    pass
                return
            if self.mode == "zero":
                conn.sendall(P.PairResponse(bytes(32)).frame())
                while read_frame(2) is not None:
                    pass
                return
            private = self.bridge_private or os.urandom(32)
            bridge_pub = BP.public_key(private)
            time.sleep(self.delay)
            conn.sendall(P.PairResponse(bridge_pub).frame())
            psk = BP.derive_psk(BP.x25519(private, host_pub), hello.client_nonce, sn, host_pub, bridge_pub)
            f = read_frame()
            if f is None or f.type != P.MsgType.AUTH:
                return
            if not P.macs_equal(f.payload[:32], P.mac_host(psk, hello.client_nonce, sn)):
                conn.sendall(P.ErrorMsg(P.ErrorCode.AUTH_FAILED, 0, "bad mac").frame())
                return
            self.psk = psk
            mac = bytes(range(32)) if self.mode == "bad_mac" else P.mac_bridge(psk, hello.client_nonce, sn)
            conn.sendall(P.AuthOk(mac).frame())
            conn.sendall(P.BridgeReady(bt_state=2, name="scripted").frame())
            while read_frame(0.5) is not None or not self._stop.is_set():
                if self._stop.wait(0.02):
                    break
        except (OSError, AttributeError, P.ProtocolError):
            pass
        finally:
            conn.close()

    def stop(self):
        self._stop.set()
        self._thread.join(3)
        self.lsock.close()


class TestClientPairing(unittest.TestCase):
    def run_client(self, fake: ScriptedBridge, timeout: float = 3.0) -> BridgeClient:
        self.addCleanup(fake.stop)
        c = BridgeClient("127.0.0.1", fake.port, None, pair=True, connect_timeout=timeout, keepalive=False)
        self.addCleanup(c.close)
        return c

    def test_success_against_scripted_bridge_with_reserved_flags(self):
        fake = ScriptedBridge(flags=0xF7)              # reserved bits set: ignored
        c = self.run_client(fake)
        c.connect()
        self.assertTrue(HEX64.match(c.paired_psk))
        self.assertEqual(c.paired_psk, fake.psk)
        self.assertEqual(c.psk, c.paired_psk)
        self.assertEqual(fake.types()[:3], [P.MsgType.HELLO, P.MsgType.PAIR_REQUEST, P.MsgType.AUTH])

    def test_kdf_vector_end_to_end(self):
        """Fixed nonces and keys (vectors.json "pairing"): the client's PAIR_REQUEST / AUTH and PSK match."""
        fake = ScriptedBridge(bridge_private=h(PV["bridge_private_key"]), server_nonce=h(PV["server_nonce"]))
        c = self.run_client(fake)
        real_urandom = os.urandom
        with mock.patch.object(bridge_client.os, "urandom",
                               lambda n: h(PV["client_nonce"]) if n == 16 else real_urandom(n)), \
                mock.patch.object(bridge_client.BP, "generate_keypair",
                                  lambda: (h(PV["host_private_key"]), h(PV["host_public_key"]))):
            c.connect()
        self.assertEqual(c.paired_psk, PV["psk"])
        sent = {f.type: f for f in fake.received}
        self.assertEqual(sent[P.MsgType.PAIR_REQUEST].encode().hex(), PV["pair_request_frame"])
        self.assertEqual(sent[P.MsgType.AUTH].encode().hex(), PV["auth_frame"])

    def test_pair_response_may_take_time(self):
        fake = ScriptedBridge(delay=1.0)
        c = self.run_client(fake, timeout=3.0)
        t0 = time.monotonic()
        c.connect()
        self.assertGreaterEqual(time.monotonic() - t0, 0.9)
        self.assertIsNotNone(c.paired_psk)

    def test_no_pair_response_times_out(self):
        fake = ScriptedBridge(mode="silent")
        c = self.run_client(fake, timeout=0.5)
        with self.assertRaises(HandshakeError) as cm:
            c.connect()
        self.assertIn("timed out", str(cm.exception))
        self.assertIsNone(c.paired_psk)

    def test_unexpected_message_means_old_firmware(self):
        c = self.run_client(ScriptedBridge(mode="unexpected"))
        with self.assertRaises(PairingNotSupported) as cm:
            c.connect()
        self.assertEqual(cm.exception.code, P.ErrorCode.UNEXPECTED_MESSAGE)
        self.assertIn("UNEXPECTED_MESSAGE", str(cm.exception))
        self.assertIsNone(c.paired_psk)
        self.assertTrue(is_fatal_config_error(cm.exception))

    def test_short_pair_response_aborts_and_closes(self):
        fake = ScriptedBridge(mode="short")
        c = self.run_client(fake, timeout=3.0)
        c.psk = "old-token"
        with self.assertRaises(PairingError):
            c.connect()
        self.assertIsNone(c.paired_psk)
        self.assertEqual(c.psk, "old-token")                   # untouched until mac_bridge verifies
        self.assertNotIn(P.MsgType.AUTH, fake.types())
        self.assertTrue(c.closed.is_set())

    def test_no_auto_pairing_without_pair_flag(self):
        fake = ScriptedBridge(flags=0x07)
        self.addCleanup(fake.stop)
        c = BridgeClient("127.0.0.1", fake.port, None, connect_timeout=2.0, keepalive=False)
        self.addCleanup(c.close)
        with self.assertRaises(AuthError):                    # no PSK, no pair=True: never pairs by itself
            c.connect()
        self.assertNotIn(P.MsgType.PAIR_REQUEST, fake.types())

    def test_pairing_not_allowed(self):
        c = self.run_client(ScriptedBridge(mode="not_allowed"))
        with self.assertRaises(PairingNotAllowed) as cm:
            c.connect()
        self.assertEqual(cm.exception.code, P.ErrorCode.PAIRING_NOT_ALLOWED)
        self.assertIsNone(c.paired_psk)

    def test_all_zero_shared_secret_aborts(self):
        fake = ScriptedBridge(mode="zero")
        c = self.run_client(fake)
        with self.assertRaises(PairingError) as cm:
            c.connect()
        self.assertIn("all-zero", str(cm.exception))
        self.assertIsNone(c.paired_psk)
        self.assertTrue(poll(lambda: P.MsgType.ERROR in fake.types()))
        self.assertNotIn(P.MsgType.AUTH, fake.types())
        err = P.ErrorMsg.decode([f for f in fake.received if f.type == P.MsgType.ERROR][0].payload)
        self.assertEqual(err.code, P.ErrorCode.UNEXPECTED_MESSAGE)

    def test_bad_bridge_mac_does_not_expose_psk(self):
        fake = ScriptedBridge(mode="bad_mac")
        c = self.run_client(fake)
        with self.assertRaises(AuthError):
            c.connect()
        self.assertIsNone(c.paired_psk)
        self.assertIsNone(c.psk)

    def test_flags_checked_before_sending(self):
        for flags, exc in ((0x01, PairingNotSupported), (0x05, PairingNotSupported), (0x06, PairingNotSupported),
                           (0x03, PairingWindowClosed), (0xFB, PairingWindowClosed)):
            with self.subTest(flags=flags):
                fake = ScriptedBridge(flags=flags)
                c = self.run_client(fake)
                with self.assertRaises(exc):
                    c.connect()
                self.assertTrue(c.closed.is_set())
                time.sleep(0.05)
                self.assertNotIn(P.MsgType.PAIR_REQUEST, fake.types())
                self.assertNotIn(P.MsgType.AUTH, fake.types())


# ---------------------------------------------------------------------------
# Client + mock
# ---------------------------------------------------------------------------

def hello_flags(port: int) -> int:
    r = Raw(port)
    try:
        r.send(P.Hello(1, 1, bytes(16), "flags").frame())
        return P.HelloAck.decode(r.expect(P.MsgType.HELLO_ACK).payload).flags
    finally:
        r.close()


class TestMockPairing(MockTestCase):
    def pair_client(self, **kw) -> BridgeClient:
        return self.client(psk=None, pair=True, **kw)

    def raw_hello(self):
        r = self.raw()
        cn = os.urandom(16)
        r.send(P.Hello(1, 1, cn, "raw").frame())
        ack = P.HelloAck.decode(r.expect(P.MsgType.HELLO_ACK).payload)
        return r, cn, ack

    def assert_unchanged(self, window_open=True):
        self.assertEqual(self.mock.current_psk(), PSK)
        self.assertEqual(self.mock.status()["pairing"]["window_open"], window_open)

    def test_hello_ack_flags_follow_the_window(self):
        self.assertEqual(hello_flags(self.port), 0x03)
        self.mock.open_pair_window()
        self.assertEqual(hello_flags(self.port), 0x07)
        st = self.mock.status()["pairing"]
        self.assertEqual((st["supported"], st["window_open"], st["bound"]), (True, True, True))
        self.assertTrue(55 <= st["window_remaining_s"] <= 60)
        self.mock.close_pair_window()
        self.assertEqual(hello_flags(self.port), 0x03)

    def test_pairing_replaces_psk_and_closes_window(self):
        self.mock.open_pair_window()
        c = self.pair_client()
        psk = c.paired_psk
        self.assertTrue(HEX64.match(psk))
        self.assertEqual(c.psk, psk)
        self.assertEqual(self.mock.current_psk(), psk)
        self.assertGreaterEqual(c.ping(), 0.0)                      # an ordinary host session
        st = self.mock.status()
        self.assertEqual(st["pairing"]["window_open"], False)
        self.assertEqual(st["pairing"]["bound"], True)
        self.assertEqual((st["stats"]["pairings"], st["stats"]["pair_exchanges"]), (1, 1))
        c.close()
        self.assertEqual(hello_flags(self.port), 0x03)
        old = self.client(connect=False, psk=PSK)
        with self.assertRaises(HandshakeError) as cm:
            old.connect()
        self.assertEqual(cm.exception.code, P.ErrorCode.AUTH_FAILED)
        again = self.client(psk=psk)                          # the next connection is a normal HELLO / AUTH
        self.assertEqual(again.ready.bt_state, P.BtState.WORKING)

    def test_client_does_not_send_pair_request_when_window_closed(self):
        c = self.client(connect=False, psk=None, pair=True)
        with self.assertRaises(PairingWindowClosed):
            c.connect()
        self.assertEqual(self.mock.status()["stats"].get("pair_requests", 0), 0)
        self.assert_unchanged(window_open=False)

    def test_pair_request_with_window_closed(self):
        r, _, ack = self.raw_hello()
        self.assertFalse(ack.pairing_open)
        r.send(P.PairRequest(BP.generate_keypair()[1]).frame())
        r.expect_error(P.ErrorCode.PAIRING_NOT_ALLOWED)
        self.assert_unchanged(window_open=False)

    def test_length_checked_before_window(self):
        r, _, ack = self.raw_hello()
        self.assertFalse(ack.pairing_open)
        r.send(P.encode_frame(P.MsgType.PAIR_REQUEST, 0, b"\x01" * 31))
        r.expect_error(P.ErrorCode.UNEXPECTED_MESSAGE)        # §4.5 order: length -> window

    def test_window_closing_after_hello_ack(self):
        self.mock.open_pair_window()
        r, _, ack = self.raw_hello()
        self.assertTrue(ack.pairing_open)
        self.mock.close_pair_window()
        r.send(P.PairRequest(BP.generate_keypair()[1]).frame())
        r.expect_error(P.ErrorCode.PAIRING_NOT_ALLOWED)

    def test_malformed_pair_request(self):
        self.mock.open_pair_window()
        key = BP.generate_keypair()[1]
        for body in (b"", key[:31], key + b"\x00"):
            with self.subTest(len=len(body)):
                r, _, _ = self.raw_hello()
                r.send(P.encode_frame(P.MsgType.PAIR_REQUEST, 0, body))
                r.expect_error(P.ErrorCode.UNEXPECTED_MESSAGE)
        self.assert_unchanged()

    def test_duplicate_pair_request(self):
        self.mock.open_pair_window()
        r, _, _ = self.raw_hello()
        key = BP.generate_keypair()[1]
        r.send(P.PairRequest(key).frame())
        r.expect(P.MsgType.PAIR_RESPONSE)
        r.send(P.PairRequest(key).frame())
        r.expect_error(P.ErrorCode.UNEXPECTED_MESSAGE)
        self.assert_unchanged()

    def test_pair_request_before_hello(self):
        self.mock.open_pair_window()
        r = self.raw()
        r.send(P.PairRequest(BP.generate_keypair()[1]).frame())
        r.expect_error(P.ErrorCode.UNEXPECTED_MESSAGE)
        self.assert_unchanged()

    def test_pair_request_after_ready_is_ignored(self):
        self.mock.open_pair_window()
        c = self.client()
        c.send_frame(P.MsgType.PAIR_REQUEST, 0, BP.generate_keypair()[1])
        self.assertGreaterEqual(c.ping(), 0.0)
        self.assertFalse(c.closed.is_set())
        self.assertGreaterEqual(self.mock.status()["stats"]["ignored_frames"], 1)
        self.assert_unchanged()

    def test_all_zero_shared_secret(self):
        self.mock.open_pair_window()
        for u in PV["zero_shared_public_keys"][:3]:
            with self.subTest(u=u):
                r, _, _ = self.raw_hello()
                r.send(P.PairRequest(h(u)).frame())
                r.expect_error(P.ErrorCode.UNEXPECTED_MESSAGE)
        self.assertEqual(self.mock.status()["stats"]["pair_zero_secret"], 3)
        self.assert_unchanged()

    def test_raw_exchange_matches_kdf(self):
        self.mock.open_pair_window()
        r, cn, ack = self.raw_hello()
        private, host_pub = BP.generate_keypair()
        r.send(P.PairRequest(host_pub).frame())
        bridge_pub = P.PairResponse.decode(r.expect(P.MsgType.PAIR_RESPONSE).payload).public_key
        psk = BP.derive_psk(BP.x25519(private, bridge_pub), cn, ack.server_nonce, host_pub, bridge_pub)
        self.assertEqual(self.mock.current_psk(), PSK)        # nothing saved before AUTH
        r.send(P.Auth(P.mac_host(psk, cn, ack.server_nonce)).frame())
        ok = P.AuthOk.decode(r.expect(P.MsgType.AUTH_OK).payload)
        self.assertEqual(ok.mac, P.mac_bridge(psk, cn, ack.server_nonce))
        r.expect(P.MsgType.BRIDGE_READY)
        self.assertEqual(self.mock.current_psk(), psk)

    def test_auth_failure_after_exchange_keeps_psk_and_window(self):
        self.mock.open_pair_window()
        r, cn, ack = self.raw_hello()
        r.send(P.PairRequest(BP.generate_keypair()[1]).frame())
        r.expect(P.MsgType.PAIR_RESPONSE)
        r.send(P.Auth(P.mac_host(PSK, cn, ack.server_nonce)).frame())     # old PSK: wrong for this exchange
        r.expect_error(P.ErrorCode.AUTH_FAILED)
        self.assert_unchanged()
        self.assertIsNotNone(self.pair_client().paired_psk)  # the window is still open

    def test_window_closing_during_exchange_does_not_cancel_it(self):
        # Mock choice (MOCK_CHOICES): an exchange started while the window was open completes.
        self.mock.open_pair_window()
        r, cn, ack = self.raw_hello()
        private, host_pub = BP.generate_keypair()
        r.send(P.PairRequest(host_pub).frame())
        bridge_pub = P.PairResponse.decode(r.expect(P.MsgType.PAIR_RESPONSE).payload).public_key
        self.mock.close_pair_window()
        psk = BP.derive_psk(BP.x25519(private, bridge_pub), cn, ack.server_nonce, host_pub, bridge_pub)
        r.send(P.Auth(P.mac_host(psk, cn, ack.server_nonce)).frame())
        r.expect(P.MsgType.AUTH_OK)
        self.assertEqual(self.mock.current_psk(), psk)

    def test_pairing_preempts_ready_session(self):
        old = self.client()
        self.mock.open_pair_window()
        new = self.pair_client()
        self.assertTrue(old.wait_closed(3))
        self.assertEqual(old.error.code, P.ErrorCode.SESSION_REPLACED)
        self.assertGreaterEqual(new.ping(), 0.0)
        self.assertEqual(self.mock.status()["host"]["name"], "unittest")
        self.assertEqual(self.mock.status()["stats"]["sessions_replaced"], 1)

    def test_window_times_out(self):
        self.mock.open_pair_window(0.3)
        self.assertEqual(hello_flags(self.port), 0x07)
        self.assertTrue(poll(lambda: not self.mock.status()["pairing"]["window_open"], 3))
        self.assertEqual(hello_flags(self.port), 0x03)

    @with_mock(pair_delay=0.4, handshake_timeout=3)
    def test_pair_response_delay(self):
        self.mock.open_pair_window()
        t0 = time.monotonic()
        c = self.pair_client()
        self.assertGreaterEqual(time.monotonic() - t0, 0.35)
        self.assertEqual(self.mock.current_psk(), c.paired_psk)

    @with_mock(pair_delay=1.0, handshake_timeout=0.5)
    def test_handshake_timeout_still_counts_from_connect(self):
        self.mock.open_pair_window()
        c = self.client(connect=False, psk=None, pair=True)
        with self.assertRaises(HandshakeError) as cm:
            c.connect()
        self.assertEqual(cm.exception.code, P.ErrorCode.HANDSHAKE_TIMEOUT)
        self.assert_unchanged()

    @with_mock(pair_delay=0.6)
    def test_auth_before_pair_response_is_unexpected(self):
        self.mock.open_pair_window()
        r, cn, ack = self.raw_hello()
        r.send(P.PairRequest(BP.generate_keypair()[1]).frame())
        r.send(P.Auth(P.mac_host(PSK, cn, ack.server_nonce)).frame())     # before PAIR_RESPONSE was sent
        r.expect_error(P.ErrorCode.UNEXPECTED_MESSAGE)
        self.assert_unchanged()
        self.assertTrue(poll(lambda: self.mock.loop.run_sync(lambda: self.mock.pairing_conn is None), 3))
        self.assertEqual(self.mock.status()["pairing"]["bound"], True)

    def test_pairing_lock_released_after_failure_and_success(self):
        self.mock.open_pair_window()
        r, cn, ack = self.raw_hello()
        r.send(P.PairRequest(BP.generate_keypair()[1]).frame())
        r.expect(P.MsgType.PAIR_RESPONSE)
        self.assertIsNotNone(self.mock.loop.run_sync(lambda: self.mock.pairing_conn))
        r.send(P.Auth(bytes(32)).frame())
        r.expect_error(P.ErrorCode.AUTH_FAILED)
        self.assertTrue(poll(lambda: self.mock.loop.run_sync(lambda: self.mock.pairing_conn is None), 3))
        self.pair_client()
        self.assertIsNone(self.mock.loop.run_sync(lambda: self.mock.pairing_conn))
        r2, _, _ = self.raw_hello()          # connection closing mid-exchange (window closed after the pairing)
        r2.close()

    def test_long_press_checks_mid_handshake_connection_against_new_token(self):
        r, cn, ack = self.raw_hello()
        token = self.mock.long_press()
        r.send(P.Auth(P.mac_host(token, cn, ack.server_nonce)).frame())
        ok = P.AuthOk.decode(r.expect(P.MsgType.AUTH_OK).payload)
        self.assertEqual(ok.mac, P.mac_bridge(token, cn, ack.server_nonce))

    def test_long_press_mid_handshake_old_token_fails(self):
        r, cn, ack = self.raw_hello()
        self.mock.long_press()
        r.send(P.Auth(P.mac_host(PSK, cn, ack.server_nonce)).frame())
        r.expect_error(P.ErrorCode.AUTH_FAILED)

    def test_long_press(self):
        c = self.client()
        token = self.mock.long_press()
        self.assertNotEqual(token, PSK)
        self.assertTrue(c.wait_closed(3))
        self.assertIsNotNone(c.error)                         # §4.5: ERROR(AUTH_FAILED), then closed
        self.assertEqual(c.error.code, P.ErrorCode.AUTH_FAILED)
        st = self.mock.status()["pairing"]
        self.assertEqual((st["window_open"], st["bound"]), (True, False))
        old = self.client(connect=False, psk=PSK)
        with self.assertRaises(HandshakeError) as cm:
            old.connect()
        self.assertEqual(cm.exception.code, P.ErrorCode.AUTH_FAILED)
        self.client(psk=token).close()
        paired = self.pair_client()
        self.assertEqual(self.mock.status()["pairing"]["bound"], True)
        self.assertEqual(self.mock.current_psk(), paired.paired_psk)

    def test_console_commands(self):
        m = self.mock
        self.assertIn("button long", m.execute("help"))
        self.assertEqual(m.execute("button"), "pairing window open (60 s)")
        self.assertTrue(m.status()["pairing"]["window_open"])
        self.assertEqual(m.execute("window close"), "pairing window closed")
        self.assertFalse(m.status()["pairing"]["window_open"])
        self.assertEqual(m.execute("window open 0"), "pairing window open (no time limit)")
        self.assertEqual(m.status()["pairing"]["window_remaining_s"], 0)
        self.assertEqual(m.execute("window open 5"), "pairing window open (5 s)")
        out = m.execute("button long")
        token = re.search(r"new random token ([0-9a-f]{32})", out).group(1)
        self.assertEqual(m.current_psk(), token)
        self.assertIn('"window_open": true', m.execute("status"))
        self.assertIn("error", m.execute("window open -1"))

    def test_non_pairing_client_is_unaffected(self):
        """Regression: a client that never pairs behaves exactly as before against a pairing-capable mock."""
        self.mock.open_pair_window()
        c = self.client(record_frames=True)
        self.assertTrue(c.hello_ack.pairing_possible)
        self.assertIsNone(c.paired_psk)
        self.assertEqual(c.psk, PSK)
        self.assertEqual([t for d, t, _, _ in c.frames if d == "TX"], [P.MsgType.HELLO, P.MsgType.AUTH])
        self.assertEqual(c.get_status().bt_state, P.BtState.WORKING)
        self.assertGreaterEqual(c.ping(), 0.0)
        self.assert_unchanged(window_open=True)
        self.assertEqual(self.mock.status()["stats"].get("pair_requests", 0), 0)


class TestMockStartOptions(MockTestCase):
    @with_mock(unbound=True, unbound_window_s=0.5)
    def test_unbound_bridge_opens_window_at_start(self):
        st = self.mock.status()["pairing"]
        self.assertEqual((st["window_open"], st["bound"]), (True, False))
        self.assertEqual(hello_flags(self.port), 0x07)
        self.assertTrue(poll(lambda: not self.mock.status()["pairing"]["window_open"], 3))

    @with_mock(unbound=True, unbound_window_s=30)
    def test_unbound_bridge_becomes_bound(self):
        self.client(psk=None, pair=True)
        st = self.mock.status()["pairing"]
        self.assertEqual((st["window_open"], st["bound"]), (False, True))

    @with_mock(unbound=True, unbound_window_s=30)
    def test_normal_auth_binds_and_closes_the_automatic_window(self):
        self.client().close()                    # AUTH with the stored token
        st = self.mock.status()["pairing"]
        self.assertEqual((st["window_open"], st["bound"]), (False, True))
        self.assertEqual(hello_flags(self.port), 0x03)

    @with_mock(unbound=True, unbound_window_s=30)
    def test_normal_auth_keeps_a_button_window_open(self):
        self.assertEqual(self.mock.execute("button"), "pairing window open (60 s)")   # replaces the automatic one
        self.client().close()
        st = self.mock.status()["pairing"]
        self.assertEqual((st["window_open"], st["bound"]), (True, True))
        self.assertTrue(55 <= st["window_remaining_s"] <= 60)
        self.client(psk=None, pair=True).close()                      # a pairing still works, then closes it
        self.assertFalse(self.mock.status()["pairing"]["window_open"])

    @with_mock(unbound=True, unbound_window_s=30)
    def test_failed_auth_keeps_the_automatic_window(self):
        bad = self.client(connect=False, psk="wrong-token-0123456789")
        with self.assertRaises(HandshakeError) as cm:
            bad.connect()
        self.assertEqual(cm.exception.code, P.ErrorCode.AUTH_FAILED)
        st = self.mock.status()["pairing"]
        self.assertEqual((st["window_open"], st["bound"]), (True, False))

    @with_mock(pair_window_open=True, pair_window_s=0)
    def test_start_with_window_open(self):
        st = self.mock.status()["pairing"]
        self.assertEqual((st["window_open"], st["window_remaining_s"], st["bound"]), (True, 0, True))


class TestMockWithoutPairing(MockTestCase):
    mock_overrides = dict(pairing_supported=False, pair_window_open=True)

    def test_old_firmware(self):
        self.assertEqual(hello_flags(self.port), 0x01)
        self.assertFalse(self.mock.status()["pairing"]["supported"])
        c = self.client(connect=False, psk=None, pair=True)
        with self.assertRaises(PairingNotSupported):
            c.connect()
        r = self.raw()
        r.send(P.Hello(1, 1, bytes(16), "x").frame())
        r.expect(P.MsgType.HELLO_ACK)
        r.send(P.PairRequest(BP.generate_keypair()[1]).frame())
        r.expect_error(P.ErrorCode.UNEXPECTED_MESSAGE)
        self.assertTrue(self.mock.execute("button").startswith("error"))
        self.assertTrue(self.mock.execute("button long").startswith("error"))
        self.assertGreaterEqual(self.client().ping(), 0.0)            # normal clients still work


class TestMockAuthDisabled(MockTestCase):
    mock_overrides = dict(auth=False, psk=None, pair_window_open=True, unbound=True)

    def test_pairing_unavailable_without_auth(self):
        self.assertEqual(hello_flags(self.port), 0x00)
        st = self.mock.status()["pairing"]
        self.assertEqual((st["supported"], st["window_open"]), (False, False))
        c = self.client(connect=False, psk=None, pair=True)
        with self.assertRaises(PairingNotSupported) as cm:
            c.connect()
        self.assertIn("AUTH_REQUIRED = 0", str(cm.exception))
        r = self.raw()
        r.send(P.Hello(1, 1, bytes(16), "x").frame())
        r.expect(P.MsgType.HELLO_ACK)
        r.send(P.PairRequest(BP.generate_keypair()[1]).frame())
        r.expect_error(P.ErrorCode.UNEXPECTED_MESSAGE)        # PAIRING_SUPPORTED = 0: unknown handshake frame
        with self.assertRaises(ValueError):
            self.mock.open_pair_window()
        self.client(psk=None).close()


# ---------------------------------------------------------------------------
# host_test.py pair / mock_bridge.py command lines
# ---------------------------------------------------------------------------

def run(args, timeout=60, **kw):
    env = dict(os.environ)
    env.pop("EBRIDGE_PSK", None)
    env["PYTHONIOENCODING"] = "utf-8"
    return subprocess.run([sys.executable] + args, capture_output=True, text=True, encoding="utf-8",
                          timeout=timeout, env=env, **kw)


class TestPairCli(MockTestCase):
    mock_overrides = dict(handshake_timeout=5)

    def setUp(self):
        super().setUp()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name
        self.path = os.path.join(self.tmp, "bridge.psk")

    def base(self):
        return [HOST_TEST, "--port", str(self.port)]

    def test_pair_writes_file_and_token_works(self):
        self.mock.open_pair_window()
        p = run(self.base() + ["--psk-file", self.path, "pair"])
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        psk = self.mock.current_psk()
        self.assertNotEqual(psk, PSK)
        with open(self.path, "r", encoding="utf-8") as fh:
            self.assertEqual(fh.read(), psk + "\n")
        self.assertNotIn(psk, p.stdout + p.stderr)
        self.assertIn("paired with 'ESP32 Bridge'", p.stdout)
        self.assertIn("written to", p.stdout)
        if os.name != "nt":
            self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o600)
        p = run(self.base() + ["--psk-file", self.path, "status"])
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("hello_flags     0x0B[auth-required,pairing-supported,encrypted]", p.stdout)
        p = run(self.base() + ["--psk", PSK, "status"])
        self.assertEqual(p.returncode, 2)
        self.assertIn("AUTH_FAILED", p.stderr)

    def test_pair_overwrites_existing_file_and_show_psk(self):
        with open(self.path, "w", encoding="utf-8") as fh:
            fh.write(PSK + "\n")
        self.mock.open_pair_window()
        # --psk-file after the subcommand; the old token in the file is not needed for pairing
        p = run(self.base() + ["pair", "--psk-file", self.path, "--show-psk"])
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        psk = self.mock.current_psk()
        self.assertIn("access token: %s" % psk, p.stdout)
        with open(self.path, "r", encoding="utf-8") as fh:
            self.assertEqual(fh.read().strip(), psk)

    def test_window_closed_leaves_file_untouched(self):
        with open(self.path, "w", encoding="utf-8") as fh:
            fh.write("previous-token\n")
        p = run(self.base() + ["--psk-file", self.path, "pair"])
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("pairing failed", p.stderr)
        self.assertIn("window is closed", p.stderr)
        self.assertIn("was not changed", p.stderr)
        with open(self.path, "r", encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "previous-token\n")
        self.assertEqual(os.listdir(self.tmp), ["bridge.psk"])           # no temporary files left
        self.assertEqual(self.mock.current_psk(), PSK)

    def test_old_firmware_and_usage_errors(self):
        self.mock.loop.run_sync(setattr, self.mock.cfg, "pairing_supported", False)
        p = run(self.base() + ["--psk-file", self.path, "pair"])
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("does not support pairing", p.stderr)
        self.assertFalse(os.path.exists(self.path))
        p = run(self.base() + ["pair"])
        self.assertEqual(p.returncode, 2)
        self.assertIn("--psk-file", p.stderr)
        p = run(self.base() + ["--psk-file", os.path.join(self.tmp, "no-such-dir", "x.psk"), "pair"])
        self.assertEqual(p.returncode, 2)
        self.assertIn("does not exist", p.stderr)
        self.assertNotIn("Traceback", p.stderr)
        self.assertEqual(self.mock.status()["stats"]["accepted"], 1)     # usage errors never connect

    def test_readonly_psk_file_fails_before_connecting(self):
        with open(self.path, "w", encoding="utf-8") as fh:
            fh.write("previous-token\n")
        os.chmod(self.path, stat.S_IREAD)
        self.addCleanup(os.chmod, self.path, stat.S_IREAD | stat.S_IWRITE)
        if os.access(self.path, os.W_OK):
            self.skipTest("file permissions are not enforced here (running as root?)")
        self.mock.open_pair_window()
        p = run(self.base() + ["--psk-file", self.path, "pair"])
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        self.assertIn("not writable", p.stderr)
        self.assertEqual(self.mock.status()["stats"].get("accepted", 0), 0)     # never connected
        self.assertEqual(self.mock.current_psk(), PSK)

    def test_replace_failure_writes_fallback_file_and_exit_3(self):
        import host_test
        self.mock.open_pair_window()
        real_replace = os.replace

        def failing_replace(src, dst):
            if os.path.abspath(dst) == os.path.abspath(self.path):
                raise PermissionError("simulated replace failure")
            return real_replace(src, dst)

        argv = ["--port", str(self.port), "--psk-file", self.path, "pair"]
        err = io.StringIO()
        with mock.patch.object(host_test.os, "replace", failing_replace), \
                mock.patch.object(sys, "stderr", err), mock.patch.object(sys, "stdout", io.StringIO()):
            rc = host_test.main(argv)
        self.assertEqual(rc, 3, err.getvalue())
        psk = self.mock.current_psk()
        self.assertNotEqual(psk, PSK)
        self.assertFalse(os.path.exists(self.path))
        with open(self.path + ".new", "r", encoding="utf-8") as fh:
            self.assertEqual(fh.read(), psk + "\n")
        self.assertIn("bridge.psk.new", err.getvalue())
        self.assertIn("SUCCEEDED", err.getvalue())
        self.assertNotIn(psk, err.getvalue())

    def test_help(self):
        p = run([HOST_TEST, "pair", "--help"])
        self.assertEqual(p.returncode, 0)
        for text in ("short-press", "never been paired", "--show-psk", "Exit code", "3 = pairing SUCCEEDED"):
            self.assertIn(text, p.stdout)


class TestMockPairingCli(unittest.TestCase):
    def test_help(self):
        p = run([MOCK, "--help"])
        self.assertEqual(p.returncode, 0)
        for text in ("--no-pairing", "--unbound", "--pair-window-open", "--pair-delay", "button long",
                     "window open", "no mDNS TXT", "no BLE carrier"):
            self.assertIn(text, p.stdout)

    def test_unbound_mock_and_pair_cli(self):
        env = dict(os.environ)
        env.pop("EBRIDGE_PSK", None)
        env["PYTHONIOENCODING"] = "utf-8"
        proc = subprocess.Popen([sys.executable, MOCK, "--port", "0", "--bind", "127.0.0.1", "--unbound",
                                 "--unbound-window-s", "30"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True, encoding="utf-8", env=env)
        try:
            self.assertIn("generated access token", proc.stdout.readline())
            port = int(re.search(r"listening on 127\.0\.0\.1:(\d+)", proc.stdout.readline()).group(1))
            self.assertIn("pairing window open (30 s)", proc.stdout.readline())
            with tempfile.TemporaryDirectory() as tmp:
                path = os.path.join(tmp, "t.psk")
                p = run([HOST_TEST, "--port", str(port), "pair", "--psk-file", path])
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                p = run([HOST_TEST, "--port", str(port), "--psk-file", path, "status"])
                self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
                p = run([HOST_TEST, "--port", str(port), "pair", "--psk-file", path])
                self.assertEqual(p.returncode, 1)                   # the window closed after the pairing
            out, _ = proc.communicate("status\nquit\n", timeout=10)
            self.assertIn('"bound": true', out)
            self.assertEqual(proc.returncode, 0)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.communicate()


if __name__ == "__main__":
    unittest.main()
