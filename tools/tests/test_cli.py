"""End-to-end tests of the command-line tools (host_test.py, mock_bridge.py, bluez_rfcomm_peer.py)."""

import contextlib
import io
import os
import re
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

from helpers import MockTestCase, PHONE, PSK, TOOLS_DIR
import bridge_protocol as P
import host_test

HOST_TEST = os.path.join(TOOLS_DIR, "host_test.py")
MOCK = os.path.join(TOOLS_DIR, "mock_bridge.py")
PEER = os.path.join(TOOLS_DIR, "bluez_rfcomm_peer.py")


def run(args, timeout=120, env=None, **kw):
    full_env = dict(os.environ)
    full_env.pop("EBRIDGE_PSK", None)
    full_env["PYTHONIOENCODING"] = "utf-8"
    full_env.update(env or {})
    return subprocess.run([sys.executable] + args, capture_output=True, text=True, encoding="utf-8",
                          timeout=timeout, env=full_env, **kw)


@contextlib.contextmanager
def popen(args, drop_psk_env=True):
    env = dict(os.environ)
    if drop_psk_env:
        env.pop("EBRIDGE_PSK", None)
    env["PYTHONIOENCODING"] = "utf-8"
    proc = subprocess.Popen([sys.executable] + args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True, encoding="utf-8", env=env)
    try:
        yield proc
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.communicate()


class TestHostTestCli(MockTestCase):
    # Rate-limited phone and small socket buffers so the backpressure test really engages.
    mock_overrides = dict(phone_rx_rate=1_000_000, phone_tx_rate=1_000_000, tcp_sndbuf=16384, tcp_rcvbuf=16384,
                          handshake_timeout=5, connect_guard_timeout=5, write_stall_timeout=10,
                          tx_stall_timeout=10, confirm_timeout=5,
                          teardown_delay=0.3)      # host_test must retry the transient BUSY (§5.3)

    def base(self):
        return [HOST_TEST, "--port", str(self.port), "--psk", PSK]

    def test_test_all_against_mock(self):
        p = run(self.base() + ["--sock-buf", "16384", "test", "all", "--addr", PHONE, "--duration", "1",
                               "--bp-bytes", "262144", "--bp-pause", "0.5", "--count", "3", "--seed", "42",
                               "--quiet"], timeout=180)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(len(re.findall(r"^PASS ", p.stdout, re.M)), 8, p.stdout)
        self.assertIn("8 test(s), 0 failed", p.stdout)
        self.assertIn("backpressure engaged", p.stdout)
        self.assertGreater(self.mock.status()["stats"]["h2b_read_pauses"], 0)

    def test_failing_test_sets_exit_code(self):
        self.mock.set_phone_mode("sink")                      # no echo: integrity must FAIL
        p = run(self.base() + ["--timeout", "2", "test", "integrity", "--addr", PHONE], timeout=120)
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("FAIL integrity", p.stdout)

    def test_status_ping_bonds_and_log(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = os.path.join(tmp, "frames.log")
            p = run(self.base() + ["--log", log, "status"])
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertIn("bt_state        WORKING", p.stdout)
            self.assertIn("flags           0x02[connectable]", p.stdout)
            p = run(self.base() + ["--log", log, "--log-payload", "ping", "--count", "2", "--payload", "0a0b"])
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual(p.stdout.count("PONG"), 2)
            with open(log, "r", encoding="utf-8") as fh:
                text = fh.read()
            self.assertRegex(text, r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{3} TX HELLO\s+id=0\s+len=\d+")
            self.assertIn("RX BRIDGE_READY", text)
            self.assertRegex(text, r"RX PONG\s+id=\d+\s+len=2\s+0a 0b")
        p = run(self.base() + ["bonds", "list"])
        self.assertIn("0 bond(s)", p.stdout)
        p = run(self.base() + ["bonds", "delete", PHONE])
        self.assertEqual(p.returncode, 1)
        self.assertIn("NOT_FOUND", p.stdout)

    def test_psk_sources(self):
        p = run([HOST_TEST, "--port", str(self.port), "status"], env={"EBRIDGE_PSK": PSK})
        self.assertEqual(p.returncode, 0, p.stderr)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "psk.txt")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(PSK + "\n")
            p = run([HOST_TEST, "--port", str(self.port), "--psk-file", path, "status"])
            self.assertEqual(p.returncode, 0, p.stderr)
        p = run([HOST_TEST, "--port", str(self.port), "--psk", "wrong", "status"])
        self.assertEqual(p.returncode, 2)
        self.assertIn("AUTH_FAILED", p.stderr)
        p = run([HOST_TEST, "--port", str(self.port), "--no-auth", "status"], env={"EBRIDGE_PSK": PSK})
        self.assertEqual(p.returncode, 2)
        self.assertIn("no PSK", p.stderr)

    def test_psk_file_and_log_errors_exit_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = os.path.join(tmp, "nope.txt")
            p = run([HOST_TEST, "--port", str(self.port), "--psk-file", missing, "status"])
            self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
            self.assertIn("--psk-file", p.stderr)
            self.assertNotIn("Traceback", p.stderr)
            bad = os.path.join(tmp, "bad.txt")
            with open(bad, "wb") as fh:
                fh.write(bytes([0x80, 0x81, 0x82, 0xFF]))
            p = run([HOST_TEST, "--port", str(self.port), "--psk-file", bad, "status"])
            self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
            self.assertNotIn("Traceback", p.stderr)
            bom = os.path.join(tmp, "bom.txt")
            with open(bom, "wb") as fh:
                fh.write(bytes([0xEF, 0xBB, 0xBF]) + PSK.encode() + b"\r\n")
            p = run([HOST_TEST, "--port", str(self.port), "--psk-file", bom, "status"])
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            p = run(self.base() + ["--log", os.path.join(tmp, "no-such-dir", "x.log"), "status"])
            self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
            self.assertIn("--log", p.stderr)
            self.assertNotIn("Traceback", p.stderr)

    def test_reconnect_count_must_be_positive(self):
        p = run(self.base() + ["test", "reconnect", "--count", "0"])
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        self.assertIn("--count", p.stderr)

    def test_unexpected_exception_in_test_is_reported_as_fail(self):
        def boom(ctx):
            raise RuntimeError("kaboom")

        def fine(ctx):
            return "fine"

        buf = io.StringIO()
        with mock.patch.object(host_test, "TESTS", [("boom", boom), ("fine", fine)]),                 contextlib.redirect_stdout(buf):
            rc = host_test.main(["--port", str(self.port), "--psk", PSK, "test", "all"])
        self.assertEqual(rc, 1, buf.getvalue())
        self.assertRegex(buf.getvalue(), r"FAIL boom\s+.*RuntimeError.*kaboom")
        self.assertRegex(buf.getvalue(), r"PASS fine")
        self.assertIn("2 test(s), 1 failed", buf.getvalue())

    def test_pairing_host_confirm_turns_pairing_off_on_exit(self):
        orig = host_test.App.client

        class Closed:
            """Event proxy whose wait() simulates Ctrl-C in the pairing wait loop."""

            def __init__(self, real):
                self._real = real

            def wait(self, timeout=None):
                if threading.current_thread() is threading.main_thread():
                    raise KeyboardInterrupt
                return self._real.wait(timeout)

            def __getattr__(self, name):
                return getattr(self._real, name)

        def client(app, **kw):
            c = orig(app, **kw)
            c.closed = Closed(c.closed)
            return c

        buf = io.StringIO()
        with mock.patch.object(host_test.App, "client", client), contextlib.redirect_stdout(buf):
            rc = host_test.main(["--port", str(self.port), "--psk", PSK, "pairing", "on", "--host-confirm",
                                 "--answer", "accept"])
        self.assertEqual(rc, 0, buf.getvalue())
        self.assertIn("turned off on exit", buf.getvalue())
        self.assertFalse(self.mock.status()["pairing_mode"])

    def test_send_and_recv(self):
        p = run(self.base() + ["send", "--hex", "0102ff", "--addr", PHONE, "--channel", "1", "--wait", "0.5"])
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("RFCOMM_OPENED session=1", p.stdout)
        self.assertIn("RX session=1 len=3 01 02 ff", p.stdout)
        self.mock.set_phone_mode("source")
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "rx.bin")
            p = run(self.base() + ["recv", "--addr", PHONE, "--duration", "0.5", "--save", out, "--quiet"])
            self.assertEqual(p.returncode, 0, p.stderr)
            with open(out, "rb") as fh:
                data = fh.read()
            self.assertGreater(len(data), 1000)
            self.assertEqual(data, P.pattern_bytes(0, len(data)))

    def test_rfcomm_and_bt_disconnect_commands(self):
        p = run(self.base() + ["rfcomm", "connect", "--addr", PHONE, "--uuid", P.IAP2_DEVICE_UUID])
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("RFCOMM_OPENED", p.stdout)
        p = run(self.base() + ["rfcomm", "disconnect"])
        self.assertIn("NOT_CONNECTED", p.stdout)                 # new host session: no RFCOMM session (§9.3)
        p = run(self.base() + ["bt-disconnect"])
        self.assertEqual(p.returncode, 0, p.stdout)              # the ACL survived the previous host session
        self.assertIn("BT_DISCONNECT -> OK", p.stdout)
        p = run(self.base() + ["rfcomm", "connect"])
        self.assertEqual(p.returncode, 2)

    def test_pairing_with_host_confirm(self):
        with popen(self.base() + ["pairing", "on", "--host-confirm", "--answer", "accept", "--timeout-s", "2"]) as proc:
            self.wait_mock(lambda s: s["host"] is not None and s["pairing_mode"], 10)
            self.mock.phone_pair()
            self.wait_mock(lambda s: s["bonds"], 5)
            out, err = proc.communicate(timeout=15)
        self.assertEqual(proc.returncode, 0, err)
        self.assertIn("PAIRING_CONFIRM_REQUEST %s numeric=123456" % PHONE, out)
        self.assertIn("PAIRING_REPLY %s accept -> OK" % PHONE, out)
        self.assertIn("PAIRING_COMPLETE %s status=0x00 bonded=1" % PHONE, out)
        self.assertIn("pairing mode ended", out)
        p = run(self.base() + ["connectable", "off"])
        self.assertIn("SET_CONNECTABLE -> OK", p.stdout)

    def test_monitor(self):
        with popen(self.base() + ["monitor", "--duration", "3"]) as proc:
            self.wait_mock(lambda s: s["host"] is not None, 10)
            self.mock.phone_pair()                               # pairing mode off -> rejected
            out, err = proc.communicate(timeout=15)
        self.assertEqual(proc.returncode, 0, err)
        self.assertIn("BRIDGE_READY", out)
        self.assertIn("ACL_CONNECTED %s (incoming)" % PHONE, out)
        self.assertIn("PAIRING_COMPLETE %s status=0x18 bonded=0" % PHONE, out)


class TestHostTestStreamAndIncoming(MockTestCase):
    """Unthrottled source phone with tiny socket buffers; unbonded phone connecting in."""
    mock_overrides = dict(tcp_sndbuf=4096, tcp_rcvbuf=4096, handshake_timeout=5, connect_guard_timeout=5,
                          write_stall_timeout=10, tx_stall_timeout=10, confirm_timeout=5)

    def base(self):
        return [HOST_TEST, "--port", str(self.port), "--psk", PSK, "--timeout", "10"]

    def test_stream_rx_final_ping_with_unthrottled_source(self):
        self.mock.set_phone_mode("source")
        p = run(self.base() + ["--sock-buf", "4096", "test", "stream", "--stream-mode", "rx", "--addr", PHONE,
                               "--duration", "0.5", "--quiet"], timeout=60)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("PASS stream", p.stdout)
        self.assertIn("rx: ", p.stdout)

    def test_stream_rx_without_data_fails(self):
        # Echo phone never sends by itself: an rx test that receives nothing must not PASS.
        p = run(self.base() + ["test", "stream", "--stream-mode", "rx", "--addr", PHONE, "--channel", "1",
                               "--duration", "0.5", "--quiet"], timeout=60)
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("FAIL stream", p.stdout)
        self.assertIn("no data received", p.stdout)

    def test_incoming_unbonded_enables_and_restores_pairing(self):
        with popen(self.base() + ["recv", "--incoming", "15", "--duration", "0.3", "--quiet"]) as proc:
            self.wait_mock(lambda s: s["host"] is not None and s["pairing_mode"], 10)
            self.mock.phone_connect()
            out, err = proc.communicate(timeout=30)
        self.assertEqual(proc.returncode, 0, out + err)
        self.assertIn("no bonds: pairing mode enabled (auto-accept", out)
        self.assertIn("pairing mode restored to off", out)
        st = self.mock.status()
        self.assertFalse(st["pairing_mode"])
        self.assertTrue(st["bonds"])

    def test_incoming_no_auto_pairing_leaves_pairing_off(self):
        with popen(self.base() + ["recv", "--incoming", "1.5", "--no-auto-pairing"]) as proc:
            self.wait_mock(lambda s: s["host"] is not None, 10)
            self.mock.phone_connect()
            out, err = proc.communicate(timeout=30)
        self.assertNotEqual(proc.returncode, 0)
        self.assertNotIn("pairing mode enabled", out)
        self.assertFalse(self.mock.status()["bonds"])
        self.assertEqual(self.mock.status()["last_incoming_result"], "pairing_rejected")


class TestHostTestSlowSink(MockTestCase):
    """Phone sink with a low receive rate: delivery to RFCOMM takes a while after the TCP writes are done."""
    mock_overrides = dict(phone_mode="sink", phone_rx_rate=150_000, tcp_sndbuf=16384, tcp_rcvbuf=16384,
                          handshake_timeout=5, connect_guard_timeout=5, write_stall_timeout=20,
                          tx_stall_timeout=20, confirm_timeout=5)

    def base(self):
        return [HOST_TEST, "--port", str(self.port), "--psk", PSK, "--timeout", "1"]

    def test_send_file_waits_until_everything_reached_the_phone(self):
        data = P.pattern_bytes(0, 300 * 1024)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "blob.bin")
            with open(path, "wb") as fh:
                fh.write(data)
            p = run(self.base() + ["send", "--file", path, "--addr", PHONE, "--channel", "1"], timeout=120)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("delivery to RFCOMM confirmed", p.stdout)
        self.assertEqual(self.mock.status()["phone"]["rx_count"], len(data))

    def test_stream_tx_final_ping_survives_slow_sink(self):
        p = run(self.base() + ["--sock-buf", "16384", "test", "stream", "--stream-mode", "tx", "--addr", PHONE,
                               "--channel", "1", "--bytes", "100000", "--duration", "60", "--quiet"], timeout=120)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("PASS stream", p.stdout)


class TestMockCli(unittest.TestCase):
    def test_help_documents_differences(self):
        p = run([MOCK, "--help"])
        self.assertEqual(p.returncode, 0)
        for text in ("Known differences from the real firmware", "--phone-mode", "--no-auth", "--tx-stall-timeout", "--teardown-delay",
                     "Behavioural choices", "phone connect", "kick"):
            self.assertIn(text, p.stdout)

    def test_cli_server_and_console(self):
        with popen([MOCK, "--port", "0", "--bind", "127.0.0.1", "--no-auth"]) as proc:
            line = proc.stdout.readline()
            port = int(re.search(r"listening on 127\.0\.0\.1:(\d+)", line).group(1))
            p = run([HOST_TEST, "--port", str(port), "--no-auth", "status"])
            self.assertEqual(p.returncode, 0, p.stderr)
            out, _ = proc.communicate("bonds\nquit\n", timeout=10)
            self.assertIn("(no bonds)", out)
            self.assertEqual(proc.returncode, 0)

    def test_generated_psk_is_printed(self):
        with popen([MOCK, "--port", "0", "--bind", "127.0.0.1"]) as proc:
            token = re.search(r"generated access token ([0-9a-f]+)", proc.stdout.readline()).group(1)
            port = int(re.search(r":(\d+)", proc.stdout.readline()).group(1))
            p = run([HOST_TEST, "--port", str(port), "--psk", token, "status"])
            self.assertEqual(p.returncode, 0, p.stderr)
            proc.communicate("quit\n", timeout=10)
            self.assertEqual(proc.returncode, 0)


class TestConsole(MockTestCase):
    def test_console_commands(self):
        m = self.mock
        self.assertIn("phone connect", m.execute("help"))
        self.assertIn('"bt_state": 2', m.execute("status"))
        c = self.client()
        c.set_pairing_mode(True)
        self.assertEqual(m.execute("phone connect"), "phone: connecting")
        self.event(c, P.MsgType.RFCOMM_OPENED)
        self.assertIn("queued 2 bytes", m.execute("phone send 41 42"))
        self.assertEqual(c.read_exact(2, 3), b"AB")
        self.assertEqual(m.execute("phone mode sink"), "phone: mode sink")
        self.assertIn("rx rate 1000 B/s", m.execute("phone rate rx 1000"))
        self.assertIn("unlimited", m.execute("phone rate rx off"))
        self.assertEqual(m.execute("phone disconnect"), "phone: RFCOMM closed")
        self.assertEqual(m.execute("phone disconnect"), "phone: no RFCOMM session")
        self.assertEqual(m.execute("acl drop 0x13"), "ACL dropped")
        self.assertEqual(self.event(c, P.MsgType.ACL_DISCONNECTED).hci_reason, 0x13)
        self.assertIn(PHONE, m.execute("bonds"))
        self.assertEqual(m.execute("bonds clear"), "bonds cleared")
        self.assertEqual(m.execute("fail hang"), "next RFCOMM_CONNECT failure: hang")
        self.assertIn("error", m.execute("fail bogus"))
        self.assertEqual(m.execute("bt off"), "bt state off")
        self.assertEqual(m.execute("bt working"), "bt state working")
        self.assertEqual(m.execute("kick"), "host connection dropped")
        self.assertEqual(m.execute("kick"), "no host session")
        self.assertTrue(m.execute("frobnicate").startswith("unknown command"))


class TestBluezPeer(unittest.TestCase):
    def test_help(self):
        p = run([PEER, "--help"])
        self.assertEqual(p.returncode, 0)
        self.assertIn("--listen", p.stdout)

    @unittest.skipIf(sys.platform.startswith("linux"), "refusal path only exists off Linux")
    def test_listen_refused_off_linux(self):
        p = run([PEER, "--listen", "--channel", "3"])
        self.assertNotEqual(p.returncode, 0)
        if sys.platform == "win32":
            self.assertIn("server mode (--listen) is Linux-only; on Windows use client mode (--connect BD_ADDR)",
                          p.stderr)
        else:
            self.assertIn("runs on Linux (BlueZ) or Windows only", p.stderr)


if __name__ == "__main__":
    unittest.main()
