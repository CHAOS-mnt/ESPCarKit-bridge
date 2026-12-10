"""Shared helpers for the tools/ unit tests (in-process mock, raw sockets, fake servers)."""

from __future__ import annotations

import os
import socket
import sys
import threading
import time
import unittest

TOOLS_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO_DIR = os.path.dirname(TOOLS_DIR)
if TOOLS_DIR not in sys.path:
    sys.path.insert(0, TOOLS_DIR)

import bridge_protocol as P  # noqa: E402
from bridge_client import BridgeClient  # noqa: E402
from mock_bridge import MockBridge, MockConfig  # noqa: E402

PSK = "unit-test-psk"
PHONE = "AA:BB:CC:DD:EE:FF"

# Short timeouts so the suite stays fast; individual tests override what they exercise.
FAST = dict(handshake_timeout=0.5, confirm_timeout=0.5, connect_guard_timeout=0.6, tx_stall_timeout=0.5,
            write_stall_timeout=1.5, connect_delay=0.01, idle_timeout_s=15,
            teardown_delay=0)       # BUSY window off by default; TestTeardownBusyWindow turns it on


class Raw:
    """Raw TCP connection with a frame parser (for handshake-level and malformed-input tests)."""

    def __init__(self, port: int, timeout: float = 5.0):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=timeout)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.parser = P.FrameParser()
        self.frames = []

    def send(self, data: bytes) -> None:
        self.sock.sendall(data)

    def recv_frame(self, timeout: float = 3.0):
        """Next frame, or None on EOF / timeout."""
        deadline = time.monotonic() + timeout
        while True:
            f = self.parser.next_frame()
            if f is not None:
                self.frames.append(f)
                return f
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            self.sock.settimeout(remaining)
            try:
                data = self.sock.recv(65536)
            except socket.timeout:
                return None
            except OSError:
                return None
            if not data:
                return None
            self.parser.append(data)

    def expect(self, type_, timeout: float = 3.0) -> P.Frame:
        f = self.recv_frame(timeout)
        if f is None or f.type != type_:
            raise AssertionError("expected %s, got %s" % (P.type_name(type_), f and f.type_name))
        return f

    def expect_error(self, code: int, timeout: float = 3.0) -> P.ErrorMsg:
        while True:
            f = self.recv_frame(timeout)
            if f is None:
                raise AssertionError("connection closed / timed out without ERROR %s" % P.error_name(code))
            if f.type == P.MsgType.ERROR:
                err = P.ErrorMsg.decode(f.payload)
                if err.code != code:
                    raise AssertionError("expected ERROR %s, got %s" % (P.error_name(code), err.code_name))
                if not self.wait_eof(3.0):
                    raise AssertionError("connection not closed after ERROR")
                return err

    def wait_eof(self, timeout: float = 3.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            self.sock.settimeout(max(0.01, deadline - time.monotonic()))
            try:
                data = self.sock.recv(65536)
            except socket.timeout:
                continue
            except OSError:
                return True
            if not data:
                return True
            self.parser.append(data)
        return False

    def handshake(self, psk: str = PSK, min_v: int = 1, max_v: int = 1):
        cn = os.urandom(16)
        self.send(P.Hello(min_v, max_v, cn, "raw").frame())
        ack = P.HelloAck.decode(self.expect(P.MsgType.HELLO_ACK).payload)
        mac = P.mac_host(psk, cn, ack.server_nonce) if ack.auth_required else bytes(32)
        self.send(P.Auth(mac).frame())
        ok = P.AuthOk.decode(self.expect(P.MsgType.AUTH_OK).payload)
        ready = P.BridgeReady.decode(self.expect(P.MsgType.BRIDGE_READY).payload)
        return cn, ack, ok, ready

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


class FakeBridge:
    """Scripted single-connection server used to test client-side checks.

    mode "bad_mac": valid HELLO_ACK (auth required), AUTH_OK with a wrong MAC.
    mode "silent":  full valid handshake, then never sends anything again.
    ``version`` is the protocol version put into HELLO_ACK (whatever the client offered).
    """

    def __init__(self, mode: str, psk: str = PSK, idle_timeout_s: int = 15, version: int = 1):
        self.mode, self.psk, self.idle, self.version = mode, psk, idle_timeout_s, version
        self.lsock = socket.socket()
        self.lsock.bind(("127.0.0.1", 0))
        self.lsock.listen(1)
        self.port = self.lsock.getsockname()[1]
        self.received = []
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self):
        conn, _ = self.lsock.accept()
        conn.settimeout(5)
        parser = P.FrameParser()

        def read_frame():
            while True:
                f = parser.next_frame()
                if f:
                    self.received.append(f)
                    return f
                data = conn.recv(4096)
                if not data:
                    return None
                parser.append(data)
        try:
            hello = P.Hello.decode(read_frame().payload)
            sn = os.urandom(16)
            conn.sendall(P.HelloAck(self.version, 1, 4096, self.idle, (9, 9, 9), sn, "fake").frame())
            read_frame()
            if self.mode == "bad_mac":
                conn.sendall(P.AuthOk(bytes(range(32))).frame())
            else:
                conn.sendall(P.AuthOk(P.mac_bridge(self.psk, hello.client_nonce, sn)).frame())
                conn.sendall(P.BridgeReady(bt_state=2, name="fake").frame())
            while not self._stop.wait(0.05):
                conn.settimeout(0.05)
                try:
                    data = conn.recv(4096)
                except socket.timeout:
                    continue
                if not data:
                    break
                self.received += parser.feed(data)
        except (OSError, AttributeError):
            pass
        finally:
            conn.close()

    def stop(self):
        self._stop.set()
        self._thread.join(2)
        self.lsock.close()


class MockTestCase(unittest.TestCase):
    """Starts a fresh mock (ephemeral port, short timeouts) for every test."""

    mock_overrides: dict = {}

    def setUp(self):
        cfg = dict(FAST, psk=PSK)
        cfg.update(self.mock_overrides)
        cfg.update(getattr(getattr(self, self._testMethodName), "_mock_overrides", {}))
        self.mock = MockBridge(MockConfig(**cfg))
        self.port = self.mock.start()
        self.clients = []
        self.raws = []

    def tearDown(self):
        for c in self.clients:
            c.close()
        for r in self.raws:
            r.close()
        errors = self.mock.status()["internal_errors"]
        self.mock.stop()
        self.assertEqual(errors, 0, "mock event loop raised internal errors")

    def client(self, connect: bool = True, psk=PSK, **kw) -> BridgeClient:
        kw.setdefault("request_timeout", 3.0)
        c = BridgeClient("127.0.0.1", self.port, psk, name="unittest", **kw)
        self.clients.append(c)
        if connect:
            c.connect()
        return c

    def raw(self) -> Raw:
        r = Raw(self.port)
        self.raws.append(r)
        return r

    def event(self, c: BridgeClient, match, timeout: float = 3.0):
        ev = c.wait_event(match, timeout)
        self.assertIsNotNone(ev, "event %r not received (close reason: %s)" % (match, c.close_reason))
        return ev

    def no_event(self, c: BridgeClient, match, timeout: float = 0.3):
        self.assertIsNone(c.wait_event(match, timeout), "unexpected event %r" % (match,))

    def open_session(self, c: BridgeClient, **kw) -> P.RfcommOpened:
        if not kw:
            kw = {"uuid": P.IAP2_DEVICE_UUID}
        return c.open_session(PHONE, timeout=5, **kw)

    def wait_mock(self, pred, timeout: float = 3.0) -> dict:
        return self.mock.wait_for(pred, timeout)

    def rx_types(self, c: BridgeClient):
        """Ordered list of (type, id, length) received by a record_frames client."""
        return [(t, i, n) for d, t, i, n in list(c.frames) if d == "RX"]


def poll(pred, timeout: float = 2.0, interval: float = 0.01) -> bool:
    """Wait until ``pred()`` is true (returns True) or ``timeout`` expires (returns False)."""
    deadline = time.monotonic() + timeout
    while not pred():
        if time.monotonic() >= deadline:
            return False
        time.sleep(interval)
    return True


def with_mock(**overrides):
    """Decorator: per-test mock configuration overrides (applied by MockTestCase.setUp)."""
    def deco(fn):
        fn._mock_overrides = overrides
        return fn
    return deco
