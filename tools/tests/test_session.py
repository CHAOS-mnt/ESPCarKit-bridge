"""Host session tests against the in-process mock: handshake, auth, versions, timeouts, pre-emption, reconnect."""

import io
import socket
import threading
import time
import unittest

from helpers import FakeBridge, MockTestCase, PHONE, PSK, poll
import bridge_protocol as P
from bridge_client import (REDACTED, AuthError, Backoff, BridgeClient, DowngradeRefused, FrameLogger, HandshakeError,
                           ReconnectingClient, connect_with_retry)


class TestHandshake(MockTestCase):
    def test_ready_snapshot(self):
        c = self.client()
        ack, r = c.hello_ack, c.ready
        self.assertEqual((ack.version, ack.auth_required, ack.max_payload, ack.idle_timeout_s, ack.fw_version),
                         (1, True, 4096, 15, (0, 1, 0)))
        self.assertEqual(ack.name, "ESP32 Bridge")
        self.assertEqual(r.bt_state, P.BtState.WORKING)
        self.assertEqual(r.flags, P.StatusFlag.CONNECTABLE)
        self.assertEqual((r.local_addr, r.server_channel, r.session_id), ("24:0A:C4:00:00:01", 1, 0))
        self.assertEqual((r.b2h_capacity, r.h2b_capacity, r.h2b_used, r.b2h_used), (8192, 8192, 0, 0))
        self.assertEqual(r.name, "ESP32 Bridge")
        self.assertEqual(c.rfcomm_state, "IDLE")
        self.assertEqual(self.mock.status()["host"]["name"], "unittest")

    def test_version_negotiation_picks_highest_common(self):
        c = self.client(min_version=1, max_version=9)
        self.assertEqual(c.hello_ack.version, 1)

    def test_version_mismatch(self):
        r = self.raw()
        r.send(P.Hello(2, 3, bytes(16), "v2").frame())
        err = r.expect_error(P.ErrorCode.UNSUPPORTED_VERSION)
        self.assertEqual(err.detail, 0x0101)                    # bridge min << 8 | max
        c = self.client(connect=False, min_version=2, max_version=2)
        with self.assertRaises(HandshakeError) as cm:
            c.connect()
        self.assertEqual(cm.exception.code, P.ErrorCode.UNSUPPORTED_VERSION)

    def test_empty_version_range(self):
        r = self.raw()
        r.send(P.Hello(1, 0, bytes(16), "").frame())
        r.expect_error(P.ErrorCode.UNSUPPORTED_VERSION)

    def test_wrong_psk(self):
        c = self.client(connect=False, psk=PSK + "x")
        with self.assertRaises(HandshakeError) as cm:
            c.connect()
        self.assertEqual(cm.exception.code, P.ErrorCode.AUTH_FAILED)
        self.assertEqual(cm.exception.error.msg, "bad mac")
        self.assertIsNone(self.mock.status()["host"])
        self.client()                                           # the slot is free again

    def test_missing_psk_when_auth_required(self):
        c = self.client(connect=False, psk=None)
        with self.assertRaises(AuthError):
            c.connect()

    def test_auth_ok_mac_is_correct(self):
        r = self.raw()
        cn, ack, ok, ready = r.handshake(PSK)
        self.assertEqual(ok.mac, P.mac_bridge(PSK, cn, ack.server_nonce))
        self.assertEqual(ready.session_id, 0)

    def test_handshake_timeout_without_hello(self):
        r = self.raw()
        t0 = time.monotonic()
        r.expect_error(P.ErrorCode.HANDSHAKE_TIMEOUT, timeout=3)
        self.assertGreaterEqual(time.monotonic() - t0, 0.4)

    def test_handshake_timeout_after_hello(self):
        r = self.raw()
        r.send(P.Hello(1, 1, bytes(16), "slow").frame())
        r.expect(P.MsgType.HELLO_ACK)
        r.expect_error(P.ErrorCode.HANDSHAKE_TIMEOUT, timeout=3)

    def test_unexpected_messages_during_handshake(self):
        cases = [
            P.encode_frame(P.MsgType.PING, 1, b"x"),
            P.Auth(bytes(32)).frame(),
            P.encode_frame(P.MsgType.DATA, 1, b"data"),
            P.encode_frame(P.MsgType.GET_STATUS, 1),
            P.encode_frame(0x7F, 0),                              # unknown types too
        ]
        for data in cases:
            with self.subTest(data[:8].hex()):
                r = self.raw()
                r.send(data)
                r.expect_error(P.ErrorCode.UNEXPECTED_MESSAGE)
        for second in (P.Hello(1, 1, bytes(16), "again").frame(), P.encode_frame(P.MsgType.PING, 1)):
            with self.subTest("authenticating " + second[:8].hex()):
                r = self.raw()
                r.send(P.Hello(1, 1, bytes(16), "x").frame())
                r.expect(P.MsgType.HELLO_ACK)
                r.send(second)
                r.expect_error(P.ErrorCode.UNEXPECTED_MESSAGE)

    def test_malformed_hello_and_auth(self):
        good = P.Hello(1, 1, bytes(16), "ok").encode()
        bad_magic = b"EBRX" + good[4:]
        long_name = good[:24] + bytes([33]) + b"n" * 33
        truncated_name = good[:24] + bytes([5]) + b"ab"
        for body in (bad_magic, good[:24], long_name, truncated_name):
            with self.subTest(body[:6].hex() + "/%d" % len(body)):
                r = self.raw()
                r.send(P.encode_frame(P.MsgType.HELLO, 0, body))
                r.expect_error(P.ErrorCode.UNEXPECTED_MESSAGE)
        r = self.raw()
        r.send(P.Hello(1, 1, bytes(16), "x").frame())
        r.expect(P.MsgType.HELLO_ACK)
        r.send(P.encode_frame(P.MsgType.AUTH, 0, bytes(31)))
        r.expect_error(P.ErrorCode.UNEXPECTED_MESSAGE)

    def test_hello_trailing_bytes_accepted(self):
        r = self.raw()
        r.send(P.encode_frame(P.MsgType.HELLO, 0, P.Hello(1, 1, bytes(16), "x").encode() + b"future"))
        r.expect(P.MsgType.HELLO_ACK)

    def test_framing_errors_during_handshake(self):
        r = self.raw()
        r.send(b"GET / HTTP/1.1\r\n\r\n")
        r.expect_error(P.ErrorCode.BAD_MAGIC)
        r = self.raw()
        r.send(P.encode_header(P.MsgType.HELLO, 0, 5000))
        r.expect_error(P.ErrorCode.FRAME_TOO_LARGE)

    def test_hello_after_ready_is_fatal(self):
        c = self.client()
        c.send_frame(P.MsgType.HELLO, 0, P.Hello(1, 1, bytes(16), "x").encode())
        self.assertTrue(c.wait_closed(3))
        self.assertEqual(c.error.code, P.ErrorCode.UNEXPECTED_MESSAGE)

    def test_error_from_host_closes_session(self):
        c = self.client()
        c.close(error=P.ErrorMsg(P.ErrorCode.AUTH_FAILED, 0, "host gives up"))
        self.wait_mock(lambda s: s["host"] is None and s["connections"] == 0)

    def test_bad_bridge_mac_rejected(self):
        fake = FakeBridge("bad_mac")
        try:
            c = BridgeClient("127.0.0.1", fake.port, PSK)
            with self.assertRaises(AuthError):
                c.connect()
            self.assertTrue(poll(lambda: fake.received and fake.received[-1].type == P.MsgType.ERROR),
                            "host did not report AUTH_FAILED")
            self.assertEqual(P.ErrorMsg.decode(fake.received[-1].payload).code, P.ErrorCode.AUTH_FAILED)
        finally:
            fake.stop()

    def test_version_outside_offered_range_rejected(self):
        fake = FakeBridge("silent", version=2)                      # client offers 1..1
        try:
            c = BridgeClient("127.0.0.1", fake.port, PSK, min_version=1, max_version=1)
            with self.assertRaises(HandshakeError) as cm:
                c.connect()
            self.assertIn("version 2", str(cm.exception))
            self.assertTrue(c.closed.is_set())
            self.assertTrue(poll(lambda: any(f.type == P.MsgType.ERROR for f in fake.received)))
            err = P.ErrorMsg.decode([f for f in fake.received if f.type == P.MsgType.ERROR][0].payload)
            self.assertEqual(err.code, P.ErrorCode.UNSUPPORTED_VERSION)
            self.assertNotIn(P.MsgType.AUTH, [f.type for f in fake.received])   # handshake stopped before AUTH
        finally:
            fake.stop()

    def test_client_detects_dead_bridge(self):
        fake = FakeBridge("silent", idle_timeout_s=1)
        try:
            c = BridgeClient("127.0.0.1", fake.port, PSK, keepalive=True)
            c.connect()
            t0 = time.monotonic()
            self.assertTrue(c.wait_closed(3))
            self.assertIn("presumed dead", c.close_reason)
            self.assertGreaterEqual(time.monotonic() - t0, 0.8)
            pings = [f for f in fake.received if f.type == P.MsgType.PING]
            self.assertTrue(pings, "no keepalive PING sent at idle_timeout_s / 3")
        finally:
            fake.stop()

    def test_idle_timeout_zero_means_no_keepalive_and_no_silence_rule(self):
        fake = FakeBridge("silent", idle_timeout_s=0)
        try:
            c = BridgeClient("127.0.0.1", fake.port, PSK, keepalive=True, dead_timeout=0.3)
            c.connect()
            self.assertFalse(c.wait_closed(1.0), "silence rule applied although idle_timeout_s = 0")
            self.assertEqual([f for f in fake.received if f.type == P.MsgType.PING], [])
            c.close()
        finally:
            fake.stop()

    def test_keepalive_interval_is_real_division(self):
        fake = FakeBridge("silent", idle_timeout_s=1)               # 1 / 3 s, not 0 s
        try:
            c = BridgeClient("127.0.0.1", fake.port, PSK, keepalive=True, dead_timeout=0)
            c.connect()
            time.sleep(1.0)
            n = len([f for f in fake.received if f.type == P.MsgType.PING])
            self.assertTrue(1 <= n <= 4, "expected a PING about every 0.33 s, got %d in 1 s" % n)
            c.close()
        finally:
            fake.stop()

    def test_liveness_check_suspended_while_send_in_progress(self):
        fake = FakeBridge("silent", idle_timeout_s=1)

        class BlockingSock:
            """Delegates to the real socket; sendall blocks until released (simulated TCP backpressure)."""
            def __init__(self, sock):
                self._sock, self.release = sock, threading.Event()

            def sendall(self, data):
                self.release.wait(30)
                return self._sock.sendall(data)

            def __getattr__(self, name):
                return getattr(self._sock, name)

        try:
            # keepalive=False: with keepalive on, the keepalive thread would block on the write lock behind the
            # stuck send and the liveness check under test would never run.  The check itself runs anyway
            # (idle_timeout_s = 1, dead_timeout defaults to it); see the dead declaration at the end.
            c = BridgeClient("127.0.0.1", fake.port, PSK, keepalive=False)
            c.connect()
            bs = BlockingSock(c.sock)
            c.sock = bs
            sender = threading.Thread(target=lambda: c.send_raw(P.Frame(P.MsgType.PING, 0, b"").encode()), daemon=True)
            t_send = time.monotonic()
            sender.start()
            time.sleep(0.3)
            self.assertTrue(c._sending())
            self.assertFalse(c.wait_closed(2.5), "declared dead (%s) while a send was blocked" % c.close_reason)
            bs.release.set()                                         # the send completes
            sender.join(5)
            t_done = time.monotonic()
            self.assertFalse(sender.is_alive())
            self.assertGreater(t_done - t_send, 2.5)
            # the silence timer restarted when the send completed: it needs a full idle_timeout_s again
            self.assertFalse(c.wait_closed(0.5), "declared dead right after the send completed")
            self.assertTrue(c.wait_closed(3), "bridge never declared dead after the send completed")
            self.assertIn("presumed dead", c.close_reason)
            self.assertGreaterEqual(time.monotonic() - t_done, 0.8)
        finally:
            fake.stop()


class TestNoAuth(MockTestCase):
    mock_overrides = {"auth": False, "psk": None}

    def test_no_auth_handshake(self):
        r = self.raw()
        cn, ack, ok, ready = r.handshake(PSK)
        self.assertFalse(ack.auth_required)
        self.assertEqual(ok.mac, bytes(32))
        c = self.client(psk=None)
        self.assertFalse(c.hello_ack.auth_required)
        c.ping()

    def test_downgrade_refused(self):
        c = self.client(connect=False, psk="configured")
        with self.assertRaises(DowngradeRefused):
            c.connect()
        self.assertIsNone(self.mock.status()["host"])


class TestTimeouts(MockTestCase):
    mock_overrides = {"idle_timeout_s": 1}

    def test_idle_timeout(self):
        c = self.client(keepalive=False, dead_timeout=0)
        self.assertEqual(c.hello_ack.idle_timeout_s, 1)
        t0 = time.monotonic()
        self.assertTrue(c.wait_closed(4))
        self.assertEqual(c.error.code, P.ErrorCode.IDLE_TIMEOUT)
        self.assertGreaterEqual(time.monotonic() - t0, 0.9)

    def test_keepalive_prevents_idle_timeout(self):
        c = self.client(keepalive=True)
        self.assertFalse(c.wait_closed(2.5))
        c.ping()

    def test_any_frame_counts_as_activity(self):
        c = self.client(keepalive=False, dead_timeout=0)
        for _ in range(8):
            time.sleep(0.3)
            c.get_status()
        self.assertFalse(c.closed.is_set())


class TestSingleHost(MockTestCase):
    def test_preemption(self):
        a = self.client()
        self.open_session(a)
        b = self.client()
        self.assertTrue(a.wait_closed(3))
        self.assertEqual(a.error.code, P.ErrorCode.SESSION_REPLACED)
        self.assertEqual(b.ready.session_id, 0)
        self.assertFalse(b.ready.flags & P.StatusFlag.RFCOMM_OPEN)
        self.assertTrue(b.ready.flags & P.StatusFlag.ACL_CONNECTED)   # ACL survives the host change
        st = self.mock.status()
        self.assertIsNone(st["session"])
        self.assertEqual(st["acl_peer"], PHONE)
        self.assertEqual(st["stats"]["sessions_replaced"], 1)
        opened = self.open_session(b)
        self.assertEqual(opened.session_id, 2)
        b.send_data(b"ping-pong")
        self.assertEqual(b.read_exact(9, 3), b"ping-pong")

    def test_handshake_in_progress_does_not_affect_ready_host(self):
        a = self.client()
        r = self.raw()
        r.send(P.Hello(1, 1, bytes(16), "second").frame())
        r.expect(P.MsgType.HELLO_ACK)
        a.ping()
        self.assertEqual(self.mock.status()["handshaking"], True)
        third = self.raw()                                     # only one handshaking connection allowed
        self.assertTrue(third.wait_eof(2))
        self.assertIsNone(third.recv_frame(0.1))
        self.assertEqual(self.mock.status()["stats"]["rejected_while_handshaking"], 1)
        r.close()
        self.wait_mock(lambda s: not s["handshaking"])
        a.ping()
        self.assertFalse(a.closed.is_set())

    def test_raw_handshake_replaces_client(self):
        a = self.client()
        r = self.raw()
        _, _, _, ready = r.handshake(PSK)
        self.assertTrue(a.wait_closed(3))
        self.assertEqual(a.error.code, P.ErrorCode.SESSION_REPLACED)
        self.assertEqual(ready.bt_state, P.BtState.WORKING)

    def test_failed_auth_does_not_affect_ready_host(self):
        a = self.client()
        bad = self.client(connect=False, psk="nope")
        with self.assertRaises(HandshakeError):
            bad.connect()
        a.ping()


class TestReconnect(MockTestCase):
    def test_backoff_sequence(self):
        b = Backoff()
        self.assertEqual([b.next() for _ in range(7)], [0.5, 1.0, 2.0, 4.0, 5.0, 5.0, 5.0])
        b.reset()
        self.assertEqual(b.next(), 0.5)

    def test_connect_with_retry(self):
        s = socket.socket()                     # find a port nobody listens on
        s.bind(("127.0.0.1", 0))
        unused_port = s.getsockname()[1]
        s.close()
        attempts = []

        def factory():
            attempts.append(1)
            port = unused_port if len(attempts) < 3 else self.port
            return BridgeClient("127.0.0.1", port, PSK, connect_timeout=1)

        c = connect_with_retry(factory, timeout=10, backoff=Backoff(0.01, 0.05))
        self.clients.append(c)
        self.assertEqual(len(attempts), 3)
        c.ping()

    def test_fatal_errors_not_retried(self):
        attempts = []

        def factory():
            attempts.append(1)
            return BridgeClient("127.0.0.1", self.port, "wrong")

        with self.assertRaises(HandshakeError) as cm:
            connect_with_retry(factory, timeout=5, backoff=Backoff(0.01, 0.05))
        self.assertEqual(cm.exception.code, P.ErrorCode.AUTH_FAILED)
        self.assertEqual(len(attempts), 1)

    def test_reconnecting_client(self):
        connected = []
        rc = ReconnectingClient(lambda: BridgeClient("127.0.0.1", self.port, PSK),
                                on_connected=lambda c: connected.append(c.ready.session_id),
                                backoff=Backoff(0.05, 0.2)).start()
        try:
            self.assertIsNotNone(rc.wait_connected(3))
            self.assertTrue(self.mock.kick())
            deadline = time.monotonic() + 5
            while rc.connections < 2 and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertEqual(rc.connections, 2)
            self.assertEqual(connected, [0, 0])
            rc.wait_connected(3).ping()
        finally:
            rc.stop()


class TestSessionReplacedNotRetried(MockTestCase):
    """§4.4 / §9.4: SESSION_REPLACED means another host is working; never reconnect automatically."""

    def test_is_fatal(self):
        from bridge_client import is_fatal_config_error
        for code in (P.ErrorCode.AUTH_FAILED, P.ErrorCode.UNSUPPORTED_VERSION, P.ErrorCode.SESSION_REPLACED):
            self.assertTrue(is_fatal_config_error(HandshakeError("x", P.ErrorMsg(code, 0, ""))))
        self.assertFalse(is_fatal_config_error(HandshakeError("x", P.ErrorMsg(P.ErrorCode.IDLE_TIMEOUT, 0, ""))))

    def test_connect_with_retry_does_not_retry(self):
        calls = []

        class Stub:
            def connect(self):
                calls.append(1)
                raise HandshakeError("replaced", P.ErrorMsg(P.ErrorCode.SESSION_REPLACED, 0, ""))

        with self.assertRaises(HandshakeError):
            connect_with_retry(Stub, timeout=5, backoff=Backoff(0.01, 0.02))
        self.assertEqual(len(calls), 1)

    def test_reconnecting_client_stops_after_session_replaced(self):
        rc = ReconnectingClient(lambda: BridgeClient("127.0.0.1", self.port, PSK, name="rc"),
                                backoff=Backoff(0.02, 0.05)).start()
        try:
            first = rc.wait_connected(3)
            self.assertIsNotNone(first)
            other = self.client()                                    # takes over the bridge
            self.assertTrue(first.wait_closed(3))
            self.assertEqual(first.error.code, P.ErrorCode.SESSION_REPLACED)
            time.sleep(0.5)                                          # many back-off periods
            self.assertEqual(rc.connections, 1)
            self.assertIsNotNone(rc.fatal_error)
            other.ping()                                             # the other host was not kicked out again
            self.assertFalse(other.closed.is_set())
        finally:
            rc.stop()


class TestFrameLogRedaction(MockTestCase):
    """The frame log must not contain what an offline attack on the PSK needs (nonces + MACs), nor DATA
    payloads unless payload logging is explicitly enabled."""

    CN = bytes(range(0xA0, 0xB0))
    SN = bytes(range(0xC0, 0xD0))
    MAC = bytes(range(0x40, 0x60))

    def _log_lines(self, frames, full_payload=False):
        buf = io.StringIO()
        log = FrameLogger(buf, full_payload=full_payload)
        for f in frames:
            log.frame("TX", P.FrameParser().feed(f)[0] if isinstance(f, bytes) else f)
        return buf.getvalue()

    def _assert_no_secrets(self, text, *secrets):
        for s in secrets:
            for form in (s.hex(" "), s.hex(), s[:4].hex(" ")):
                self.assertNotIn(form, text)

    def test_handshake_frames_redacted(self):
        hello = P.Hello(1, 3, self.CN, "abc").frame()
        ack = P.HelloAck(1, 1, 4096, 15, (1, 2, 3), self.SN, "br").frame()
        for full in (False, True):
            with self.subTest(full_payload=full):
                text = self._log_lines([hello, ack, P.Auth(self.MAC).frame(), P.AuthOk(self.MAC).frame()], full)
                self._assert_no_secrets(text, self.CN, self.SN, self.MAC)
                lines = text.splitlines()
                self.assertIn("45 42 52 47 01 03 00 00 %s 03 61 62 63" % REDACTED, lines[0])   # other fields stay
                self.assertIn("01 01 10 00 00 0f 01 02 03 00 %s 02 62 72" % REDACTED, lines[1])
                self.assertRegex(lines[2], r"TX AUTH\s+id=0\s+len=32\s*$")                 # length only
                self.assertRegex(lines[3], r"TX AUTH_OK\s+id=0\s+len=32\s*$")

    def test_truncated_hello_still_redacted(self):
        text = self._log_lines([P.Frame(P.MsgType.HELLO, 0, b"EBRG\x01\x01\x00\x00" + self.CN[:5])], True)
        self.assertNotIn(self.CN[:5].hex(" "), text)
        self.assertIn(REDACTED, text)

    def test_data_payload_only_with_full_payload(self):
        payload = bytes(range(0x10, 0x30)) * 4
        frame = P.Frame(P.MsgType.DATA, 7, payload)
        text = self._log_lines([frame])
        self.assertRegex(text, r"TX DATA\s+id=7\s+len=128\s*$")
        self.assertNotIn(payload[:4].hex(" "), text)
        self.assertIn(payload.hex(" "), self._log_lines([frame], full_payload=True))
        pong = self._log_lines([P.Frame(P.MsgType.PONG, 3, b"\x0a\x0b")])           # other frames unchanged
        self.assertRegex(pong, r"TX PONG\s+id=3\s+len=2\s+0a 0b")

    def test_raw_writes_length_only_by_default(self):
        buf = io.StringIO()
        FrameLogger(buf).raw("TX", P.encode_frame(P.MsgType.DATA, 1, b"secret-bytes"))
        self.assertNotIn(b"secret".hex(" "), buf.getvalue())
        self.assertIn("RAW len=20", buf.getvalue())

    def test_real_session_log(self):
        for full in (False, True):
            with self.subTest(full_payload=full):
                buf = io.StringIO()
                c = self.client(logger=FrameLogger(buf, full_payload=full))
                cn, sn = self.mock.loop.run_sync(lambda: (self.mock.host.client_nonce, self.mock.host.server_nonce))
                self.open_session(c)
                data = bytes(range(0x61, 0x7B))
                c.send_data(data)
                self.assertEqual(c.read_exact(len(data), 3), data)
                c.close()
                text = buf.getvalue()
                self._assert_no_secrets(text, cn, sn, P.mac_host(PSK, cn, sn), P.mac_bridge(PSK, cn, sn))
                self.assertEqual(text.count(REDACTED), 2)                    # HELLO and HELLO_ACK
                self.assertIn("unittest".encode().hex(" "), text)            # the HELLO name is still visible
                self.assertRegex(text, r"TX AUTH\s+id=0\s+len=32\s*\n")
                self.assertRegex(text, r"RX AUTH_OK\s+id=0\s+len=32\s*\n")
                self.assertRegex(text, r"RX BRIDGE_READY\s+id=0\s+len=\d+\s+[0-9a-f]{2} ")   # still previewed
                if full:
                    self.assertIn(data.hex(" "), text)
                else:
                    self.assertNotIn(data[:4].hex(" "), text)
                    self.assertRegex(text, r"TX DATA\s+id=\d+\s+len=26\s*\n")
                    self.assertRegex(text, r"RX DATA\s+id=\d+\s+len=\d+\s*\n")


if __name__ == "__main__":
    unittest.main()
