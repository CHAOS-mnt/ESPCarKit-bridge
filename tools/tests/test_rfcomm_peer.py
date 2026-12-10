"""run_session over a local socketpair (platform independent) with a far side that pauses."""
import argparse
import os
import socket
import sys
import threading
import time
import unittest
import unittest.mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import bluez_rfcomm_peer as peer  # noqa: E402


def make_args(**kw):
    d = dict(rx_rate=None, tx_rate=None, chunk=990, duration=None, mode="echo", verify=False, quiet=True)
    d.update(kw)
    return argparse.Namespace(**d)


class EchoPause(unittest.TestCase):
    def test_echo_survives_far_side_pause(self):
        a, b = socket.socketpair()
        result = {}
        t = threading.Thread(target=lambda: result.update(st=peer.run_session(a, make_args())))
        t.start()
        payload = bytes(range(256)) * 400          # 100 KB, more than socket buffers hold on some systems
        b.sendall(payload[:1000])
        time.sleep(3)                              # far side pauses, peer must stay alive and blocking
        got = bytearray()
        sender = threading.Thread(target=lambda: b.sendall(payload[1000:]))
        sender.start()
        b.settimeout(10)
        while len(got) < len(payload):
            d = b.recv(65536)
            self.assertTrue(d)
            got += d
        sender.join()
        b.close()
        a.close()
        t.join(5)
        self.assertEqual(bytes(got), payload)
        self.assertEqual(result["st"].rx, len(payload))
        self.assertEqual(result["st"].tx, len(payload))

    def test_connect_error_text(self):
        msg = peer.describe_connect_error(OSError(0, "x"), "00:11:22:33:44:55", 1)
        self.assertIn("00:11:22:33:44:55", msg)


class ConnectTimeoutAndBlocking(unittest.TestCase):
    def test_non_positive_connect_timeout_rejected(self):
        import contextlib
        import io
        for bad in ("0", "-1", "-0.5", "nan", "inf"):
            err = io.StringIO()
            with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as cm:
                peer.main(["--connect", "00:11:22:33:44:55", "--channel", "1", "--connect-timeout", bad])
            self.assertEqual(cm.exception.code, 2, bad)
            self.assertIn("--connect-timeout", err.getvalue())

    def test_session_socket_blocking_on_entry(self):
        seen = {}

        class FakeSock:
            def __init__(self):
                self.timeout = 5.0                 # as left by the connect phase before the reset

            def settimeout(self, t):
                self.timeout = t

            def gettimeout(self):
                return self.timeout

            def close(self):
                seen["closed"] = True

        fake = FakeSock()

        def fake_run_session(sock, args):
            seen["timeout"] = sock.gettimeout()
            seen["is_fake"] = sock is fake
            return peer.Stats()

        fake.connect = lambda addr: None
        with unittest.mock.patch.object(peer, "require_bluetooth"), \
                unittest.mock.patch.object(peer.socket, "socket", create=True, return_value=fake), \
                unittest.mock.patch.object(peer.socket, "AF_BLUETOOTH", 32, create=True), \
                unittest.mock.patch.object(peer.socket, "BTPROTO_RFCOMM", 3, create=True), \
                unittest.mock.patch.object(peer, "run_session", fake_run_session), \
                unittest.mock.patch.object(peer, "shutdown_quietly"):
            rc = peer.main(["--connect", "00:11:22:33:44:55", "--channel", "1", "--quiet"])
        self.assertEqual(rc, 0)
        self.assertTrue(seen["is_fake"])
        self.assertIsNone(seen["timeout"])
        self.assertTrue(seen.get("closed"))


if __name__ == "__main__":
    unittest.main()
