"""DATA path, flow control, §9.3 lifecycle policies and ordering guarantees against the in-process mock."""

import os
import random
import threading
import time
import unittest

from helpers import MockTestCase, PHONE, PSK, poll, with_mock
import bridge_protocol as P
from bridge_client import BridgeClient

T = P.MsgType
SMALL_BUF = dict(tcp_sndbuf=8192, tcp_rcvbuf=8192)


def send_in_thread(c, data, **kw):
    errors = []

    def run():
        try:
            c.send_data(data, **kw)
        except Exception as e:  # noqa: BLE001
            errors.append(e)

    t = threading.Thread(target=run, daemon=True)
    t.start()
    return t, errors


class TestDataIntegrity(MockTestCase):
    def test_echo_random_payloads(self):
        rng = random.Random(1234)
        c = self.client(record_frames=True, encryption="off")     # plaintext: 4096-byte frames (4080 encrypted)
        self.open_session(c)
        sizes = [1, 2, 1023, 1024, 1025, 4095, 4096] + [rng.randint(1, 4096) for _ in range(40)]
        payloads = [rng.randbytes(n) for n in sizes]
        expected = b"".join(payloads)
        sender = threading.Thread(target=lambda: [c.send_data(p, chunk=len(p)) for p in payloads], daemon=True)
        sender.start()
        self.assertEqual(c.read_exact(len(expected), 10), expected)
        sender.join(5)
        rx = [n for t, _, n in self.rx_types(c) if t == T.DATA]
        self.assertLessEqual(max(rx), 990)                     # <= RFCOMM MTU and <= 1024 (§8.1)
        tx = [n for d, t, _, n in c.frames if d == "TX" and t == T.DATA]
        self.assertEqual(max(tx), 4096)
        st = c.get_status()
        self.assertEqual((st.rx_bytes, st.tx_bytes, st.dropped_bytes), (len(expected), len(expected), 0))

    @with_mock(mtu=4000)
    def test_bridge_emit_limit_with_large_mtu(self):
        c = self.client(record_frames=True)
        self.open_session(c)
        data = os.urandom(20000)
        c.send_data(data)
        self.assertEqual(c.read_exact(len(data), 5), data)
        self.assertLessEqual(max(n for t, _, n in self.rx_types(c) if t == T.DATA), P.BRIDGE_DATA_EMIT_MAX)

    @with_mock(phone_mode="sink")
    def test_sink_mode(self):
        c = self.client()
        self.open_session(c)
        data = os.urandom(200_000)
        c.send_data(data)
        self.wait_mock(lambda s: s["phone"]["rx_count"] == len(data), 5)
        self.assertEqual(self.mock.phone_received(), data)
        self.assertEqual(c.data_available(), 0)

    @with_mock(phone_mode="source", phone_tx_rate=400_000)
    def test_source_mode_pattern(self):
        c = self.client()
        self.open_session(c)
        got = c.read_exact(100_000, 5)
        self.assertEqual(got, P.pattern_bytes(0, 100_000))

    def test_phone_send(self):
        c = self.client()
        self.assertFalse(self.mock.phone_send(b"nobody"))
        self.open_session(c)
        self.assertTrue(self.mock.phone_send(b"\x00hello\xff"))
        self.assertEqual(c.read_exact(7, 3), b"\x00hello\xff")

    @with_mock(write_chunk=1)
    def test_client_reassembles_one_byte_writes(self):
        c = self.client()
        self.open_session(c)
        data = os.urandom(3000)
        c.send_data(data)
        self.assertEqual(c.read_exact(len(data), 10), data)

    def test_stale_session_data_dropped_and_counted(self):
        c = self.client()
        c.send_data(b"0123456789", session_id=5)            # no session at all
        c.send_data(b"", session_id=5)                       # empty DATA is ignored, not counted
        c.send_frame(T.DATA, 5, b"")
        self.assertEqual(c.get_status().dropped_bytes, 10)
        opened = self.open_session(c)
        c.send_data(b"abc", session_id=opened.session_id + 1)
        c.send_data(b"de", session_id=0)
        c.send_data(b"ok")
        self.assertEqual(c.read_exact(2, 3), b"ok")
        self.assertEqual(c.get_status().dropped_bytes, 15)
        c.rfcomm_disconnect()
        self.event(c, T.RFCOMM_CLOSED)
        c.send_data(b"late-data", session_id=opened.session_id)   # §8.2 race: harmless
        st = c.get_status()
        self.assertEqual(st.dropped_bytes, 24)
        self.assertEqual(self.mock.status()["stats"]["dropped_frames"], 4)
        self.assertEqual(self.mock.phone_received(), b"ok")
        self.assertFalse(c.closed.is_set())

    def test_client_drops_data_for_other_sessions(self):
        c = BridgeClient()
        c.session_id = 3
        c._on_data(P.Frame(T.DATA, 4, b"xx"))
        c._on_data(P.Frame(T.DATA, 3, b"abc"))
        c._on_data(P.Frame(T.DATA, 3, b""))
        self.assertEqual((c.dropped_data_bytes, c.data_available()), (2, 3))


class TestFlowControl(MockTestCase):
    @with_mock(phone_rx_rate=200_000, **SMALL_BUF)
    def test_host_to_bridge_backpressure_no_loss(self):
        c = self.client(sndbuf=8192, rcvbuf=8192)
        opened = self.open_session(c)
        data = os.urandom(200_000)
        t, errors = send_in_thread(c, data)
        self.assertEqual(c.read_exact(len(data), 10), data)
        t.join(5)
        self.assertEqual(errors, [])
        st = self.mock.status()
        self.assertGreater(st["stats"]["h2b_read_pauses"], 0, "bridge never stopped reading TCP")
        self.assertEqual(c.get_status().session_id, opened.session_id)
        c.ping()

    @with_mock(phone_mode="source", write_stall_timeout=10, **SMALL_BUF)
    def test_bridge_to_host_backpressure_no_loss(self):
        c = self.client(sndbuf=8192, rcvbuf=8192, dead_timeout=0)
        self.open_session(c)
        first = c.read_exact(10_000, 3)
        c.pause_reading()
        prev, deadline = -1, time.monotonic() + 5
        while True:                                           # wait until the phone is blocked by credits
            cur = self.mock.status()["phone"]["tx_count"]
            if cur == prev:
                break
            self.assertLess(time.monotonic(), deadline, "phone output never stalled")
            prev = cur
            time.sleep(0.3)
        st = self.mock.status()
        self.assertGreater(st["stats"]["credit_stalls"], 0)
        self.assertGreaterEqual(st["b2h_used"], 8192 - 1024 - 1024)   # filled up to the event reserve
        c.resume_reading()
        rest = c.read_exact(300_000, 5)
        self.assertEqual(first + rest, P.pattern_bytes(0, 310_000))
        c.ping()

    # The stall (tx_stall_timeout 2.5 s) lasts much longer than idle_timeout_s (1 s): this only passes if the
    # bridge suspends the idle timeout while it is not reading (§8.4).
    @with_mock(phone_rx_rate=0, tx_stall_timeout=2.5, idle_timeout_s=1, **SMALL_BUF)
    def test_tx_stall_closes_rfcomm_keeps_tcp(self):
        c = self.client(sndbuf=8192, rcvbuf=8192, dead_timeout=0)
        opened = self.open_session(c)
        data = os.urandom(120_000)
        t, errors = send_in_thread(c, data)
        t0 = time.monotonic()
        closed = self.event(c, T.RFCOMM_CLOSED, 6)
        elapsed = time.monotonic() - t0
        self.assertEqual((closed.session_id, closed.reason), (opened.session_id, P.CloseReason.TX_STALL))
        self.assertGreaterEqual(elapsed, 2.3)
        t.join(5)
        self.assertEqual(errors, [])                            # reading resumed; the rest is dropped
        c.ping()                                                # no IDLE_TIMEOUT although the stall outlasted 1 s
        st = c.get_status()
        self.assertEqual(st.session_id, 0)
        self.assertGreater(st.dropped_bytes, 0)
        self.assertEqual(self.mock.status()["phone"]["rx_count"], 0)
        self.assertEqual(self.mock.status()["stats"]["tx_stalls"], 1)

    @with_mock(phone_rx_rate=0, tx_stall_timeout=10, **SMALL_BUF)
    def test_host_close_while_reads_paused_ends_session_promptly(self):
        """§8.4: a host escapes a stall by closing TCP; the bridge notices although it is not reading and closes
        RFCOMM at once instead of after TX_STALL.  An abortive close (RST) is used: after a graceful close the FIN
        sits behind the unread data and cannot be seen without reading."""
        c = self.client(sndbuf=8192, rcvbuf=8192, dead_timeout=0, keepalive=False)
        self.open_session(c)
        t, _ = send_in_thread(c, os.urandom(120_000))
        self.wait_mock(lambda s: s["read_paused"] and s["h2b_used"] == 8192, 5)    # host filled all buffers
        self.assertTrue(poll(c._sending), "the host send never blocked")
        t0 = time.monotonic()
        c.abort()
        st = self.wait_mock(lambda s: s["host"] is None, 3)
        self.assertLess(time.monotonic() - t0, 2.0)            # far below the 10 s TX stall timeout
        self.assertIsNone(st["session"])                       # §9.3: host gone -> RFCOMM closed
        self.assertEqual(st["stats"]["lost_while_paused"], 1)
        self.assertNotIn("tx_stalls", st["stats"])
        self.assertEqual((st["h2b_used"], st["acl_peer"]), (0, PHONE))
        t.join(5)

    @with_mock(phone_mode="source", write_stall_timeout=0.8, **SMALL_BUF)
    def test_write_stall_closes_host_session(self):
        c = self.client(sndbuf=8192, rcvbuf=8192, dead_timeout=0, keepalive=False)
        self.open_session(c)
        c.pause_reading()
        st = self.wait_mock(lambda s: s["host"] is None, 5)
        self.assertEqual(st["stats"]["write_stalls"], 1)
        self.assertIsNone(st["session"])                       # §9.3: host gone -> RFCOMM closed
        self.assertEqual(st["acl_peer"], PHONE)

    @with_mock(phone_mode="source", event_reserve=200, write_stall_timeout=10, **SMALL_BUF)
    def test_slow_consumer(self):
        c = self.client(sndbuf=8192, rcvbuf=8192, dead_timeout=0, keepalive=False)
        self.open_session(c)
        c.pause_reading()
        self.wait_mock(lambda s: s["stats"].get("credit_stalls", 0) > 0, 3)
        for _ in range(30):                                      # PAIRING_COMPLETE events overflow the reserve
            self.mock.phone_pair()
            if self.mock.status()["host"] is None:
                break
        st = self.wait_mock(lambda s: s["host"] is None, 3)
        self.assertIn("SLOW_CONSUMER", st["errors_sent"])
        self.assertEqual(st["last_close_reason"], "SLOW_CONSUMER")
        c.resume_reading()
        self.assertTrue(c.wait_closed(5))
        c2 = self.client()                                       # reconnect gets the full state
        self.assertEqual(c2.ready.session_id, 0)


class TestLifecycle(MockTestCase):
    def test_host_session_end_closes_rfcomm_keeps_acl_and_settings(self):
        c = self.client()
        c.set_pairing_mode(True, host_confirms=True)
        self.open_session(c)
        c.close()
        st = self.wait_mock(lambda s: s["host"] is None)
        self.assertIsNone(st["session"])
        self.assertEqual(st["acl_peer"], PHONE)
        self.assertTrue(st["pairing_mode"] and st["host_confirms"])
        self.assertEqual(st["h2b_used"], 0)

    @with_mock(connect_guard_timeout=5)
    def test_host_session_end_cancels_outgoing_connect(self):
        c = self.client()
        self.mock.inject_connect_failure("hang")
        self.assertTrue(c.rfcomm_connect(PHONE, channel=1).ok)
        c.close()
        st = self.wait_mock(lambda s: s["host"] is None)
        self.assertFalse(st["connecting"])

    def test_incoming_rfcomm_rejected_without_host(self):
        c = self.client()
        c.set_pairing_mode(True)
        c.close()
        self.wait_mock(lambda s: s["host"] is None)
        self.mock.phone_connect()
        st = self.wait_mock(lambda s: s["last_incoming_result"] == "rejected_no_host")
        self.assertEqual(st["stats"]["incoming_rejected"], 1)
        self.assertEqual(st["acl_peer"], PHONE)                 # ACL and pairing unaffected
        self.assertEqual([a for a, _ in st["bonds"]], [PHONE])
        self.assertIsNone(st["session"])
        c2 = self.client()
        self.assertTrue(c2.ready.flags & P.StatusFlag.ACL_CONNECTED)
        self.assertEqual(c2.ready.session_id, 0)

    def test_incoming_rfcomm_rejected_during_handshake(self):
        c = self.client()
        c.set_pairing_mode(True)
        c.close()
        self.wait_mock(lambda s: s["host"] is None)
        r = self.raw()
        r.send(P.Hello(1, 1, bytes(16), "x").frame())
        r.expect(T.HELLO_ACK)
        self.mock.phone_connect()
        self.wait_mock(lambda s: s["last_incoming_result"] == "rejected_no_host")

    def test_rfcomm_close_keeps_tcp(self):
        c = self.client()
        self.open_session(c)
        self.mock.phone_disconnect()
        self.event(c, T.RFCOMM_CLOSED)
        c.ping()
        self.assertEqual(c.get_status().session_id, 0)

    @with_mock(phone_mode="source")
    def test_abrupt_disconnect_and_reconnect(self):
        c = self.client()
        self.open_session(c)
        c.read_exact(50_000, 3)
        c.abort()
        self.assertEqual(c.close_reason, "aborted by client")
        st = self.wait_mock(lambda s: s["host"] is None)
        self.assertIsNone(st["session"])
        self.assertEqual(st["acl_peer"], PHONE)
        c2 = self.client()
        self.assertEqual(c2.ready.session_id, 0)
        self.assertFalse(c2.ready.flags & (P.StatusFlag.RFCOMM_OPEN | P.StatusFlag.CONNECTING))
        self.assertEqual((c2.ready.h2b_used, c2.ready.b2h_used), (0, 0))
        opened = self.open_session(c2)
        self.assertEqual(c2.read_exact(1000, 3), P.pattern_bytes(0, 1000))   # fresh stream for the new session
        self.assertEqual(opened.session_id, 2)

    def test_kick(self):
        c = self.client()
        self.open_session(c)
        self.assertTrue(self.mock.kick())
        self.assertTrue(c.wait_closed(3))
        self.assertIsNone(c.error)                               # abrupt: no ERROR frame
        self.assertIsNone(self.mock.status()["session"])


class TestOrdering(MockTestCase):
    @with_mock(phone_mode="source", phone_tx_rate=2_000_000)
    def test_all_data_between_opened_and_closed(self):
        c = self.client(record_frames=True)
        opened = self.open_session(c)
        c.read_exact(30_000, 3)
        self.mock.phone_disconnect()
        self.event(c, T.RFCOMM_CLOSED)
        sent_by_phone = self.mock.status()["phone"]["tx_count"]
        rx = self.rx_types(c)
        i_open = rx.index((T.RFCOMM_OPENED, 0, 12))
        i_close = rx.index((T.RFCOMM_CLOSED, 0, 4))
        data_idx = [i for i, (t, sid, _) in enumerate(rx) if t == T.DATA]
        self.assertTrue(all(i_open < i < i_close for i in data_idx))
        self.assertTrue(all(rx[i][1] == opened.session_id for i in data_idx))
        total = sum(n for t, _, n in rx if t == T.DATA)
        self.assertEqual(total, sent_by_phone)                  # nothing the bridge accepted was lost
        got = c.read_exact(c.data_available(), 1) if c.data_available() else b""
        self.assertEqual(total, 30_000 + len(got))

    @with_mock(phone_mode="source", phone_tx_rate=2_000_000)
    def test_acl_loss_order(self):
        c = self.client(record_frames=True)
        self.open_session(c)
        c.read_exact(10_000, 3)
        self.mock.acl_drop(P.HCI_REMOTE_USER_TERMINATED)
        self.event(c, T.ACL_DISCONNECTED)
        types = [t for t, _, _ in self.rx_types(c)]
        i_closed = types.index(T.RFCOMM_CLOSED)
        self.assertEqual(types[i_closed + 1:], [T.ACL_DISCONNECTED])
        self.assertNotIn(T.DATA, types[i_closed:])

    def test_responses_in_command_order(self):
        c = self.client()
        pending = []
        blob = b""
        for i in range(20):
            p = c.alloc_request(T.GET_STATUS if i % 2 else T.PING)
            pending.append(p)
            blob += P.encode_frame(T.GET_STATUS if i % 2 else T.PING, p.id, b"" if i % 2 else b"%d" % i)
        order = []
        orig = c._dispatch

        def spy(frame):
            if frame.type in (T.RESPONSE, T.PONG):
                order.append(frame.id)
            return orig(frame)

        c._dispatch = spy
        c.send_raw(blob, seal=True)           # sealed in order on an encrypted session
        for p in pending:
            c.wait_pending(p)
        self.assertEqual(order, [p.id for p in pending])


if __name__ == "__main__":
    unittest.main()
