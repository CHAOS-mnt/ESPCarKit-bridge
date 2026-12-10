"""Command, connection-state-machine and pairing tests against the in-process mock."""

import json
import os
import tempfile
import time
import unittest

from helpers import MockTestCase, PHONE, PSK, with_mock
import bridge_protocol as P
from mock_bridge import MockBridge, MockConfig

E = P.ErrorCode
T = P.MsgType
OTHER = "11:22:33:44:55:66"


class TestCommands(MockTestCase):
    def test_get_status_matches_mock(self):
        c = self.client()
        s = c.get_status()
        st = self.mock.status()
        self.assertEqual((s.bt_state, s.flags, s.local_addr), (st["bt_state"], st["flags"], st["local_addr"]))
        self.assertEqual((s.bond_count, s.session_id, s.wifi_rssi), (0, 0, -55))
        self.assertGreater(s.free_heap, 0)
        self.assertLessEqual(s.min_free_heap, s.free_heap)

    def test_unknown_types(self):
        c = self.client(record_frames=True)
        for t in (0x2C, 0x3F, T.RESPONSE):                    # command range (0x2C: first undefined), id != 0
            p = c.alloc_request()
            c.send_frame(t, p.id, b"\x00")
            self.assertEqual(c.wait_pending(p).status, E.UNSUPPORTED)
        for t, i in ((0x2C, 0), (0x7F, 5), (0x10, 1), (0x40, 1), (T.PONG, 3), (T.HELLO_ACK, 0)):
            c.send_frame(t, i, b"x")
        c.ping(b"after")
        rx = [t for t, _, _ in self.rx_types(c)]
        self.assertEqual(rx.count(T.RESPONSE), 3)
        self.assertEqual(self.mock.status()["stats"]["ignored_frames"], 6)
        self.assertFalse(c.closed.is_set())

    def test_known_command_with_id_zero_is_ignored(self):
        c = self.client(record_frames=True)
        c.send_frame(T.GET_STATUS, 0)
        c.ping()
        self.assertNotIn(T.RESPONSE, [t for t, _, _ in self.rx_types(c)])
        self.assertEqual(self.mock.status()["stats"]["ignored_id0_commands"], 1)

    def test_ping_payloads(self):
        c = self.client(record_frames=True)
        c.ping(b"")
        c.ping(bytes(range(16)))
        p = c.alloc_request(T.PING)
        c.send_frame(T.PING, p.id, bytes(17))                 # longer than 16: ignored by the mock
        c.ping(b"next")
        self.assertEqual(self.mock.status()["stats"]["oversized_pings"], 1)

    def test_short_bodies_invalid_param(self):
        c = self.client()
        cases = {T.RFCOMM_CONNECT: 23, T.RFCOMM_DISCONNECT: 1, T.BT_DISCONNECT: 5, T.SET_PAIRING_MODE: 2,
                 T.SET_CONNECTABLE: 0, T.PAIRING_REPLY: 6, T.DELETE_BOND: 5}
        for t, n in cases.items():
            with self.subTest(P.type_name(t)):
                self.assertEqual(c.request(t, bytes(n)).status, E.INVALID_PARAM)
        self.assertEqual(c.get_status().flags & P.StatusFlag.PAIRING_MODE, 0)

    def test_trailing_bytes_in_commands_accepted(self):
        c = self.client()
        self.assertTrue(c.request(T.GET_STATUS, b"future").ok)
        self.assertTrue(c.request(T.SET_CONNECTABLE, b"\x01\xff\xff").ok)
        self.assertTrue(c.request(T.LIST_BONDS, b"\x00").ok)

    def test_invalid_field_values(self):
        c = self.client()
        bad = [P.RfcommConnect(PHONE, 2, 1), P.RfcommConnect(PHONE, 0, 0), P.RfcommConnect(PHONE, 0, 31),
               P.RfcommConnect(P.ZERO_ADDR, 0, 1), P.SetConnectable(2), P.PairingReply(PHONE, 2)]
        for msg in bad:
            with self.subTest(repr(msg)):
                self.assertEqual(c.command(msg).status, E.INVALID_PARAM)
        self.assertIsNone(self.mock.status()["session"])

    def test_bt_not_ready(self):
        c = self.client()
        self.mock.set_bt_state(P.BtState.OFF)
        ev = self.event(c, T.BT_STATE)
        self.assertEqual((ev.bt_state, ev.flags, ev.local_addr), (P.BtState.OFF, 0, P.ZERO_ADDR))
        self.assertEqual(c.rfcomm_connect(PHONE, channel=1).status, E.BT_NOT_READY)
        self.assertEqual(c.set_pairing_mode(True).status, E.BT_NOT_READY)
        self.assertEqual(c.set_connectable(True).status, E.BT_NOT_READY)
        s = c.get_status()
        self.assertEqual((s.bt_state, s.local_addr), (P.BtState.OFF, P.ZERO_ADDR))
        self.assertTrue(c.list_bonds() == [])
        self.mock.set_bt_state(P.BtState.WORKING)
        ev = self.event(c, T.BT_STATE)
        self.assertEqual((ev.bt_state, ev.flags), (P.BtState.WORKING, P.StatusFlag.CONNECTABLE))

    def test_bt_failure_tears_down_links(self):
        c = self.client(record_frames=True)
        opened = self.open_session(c)
        self.mock.set_bt_state(P.BtState.ERROR)
        closed = self.event(c, T.RFCOMM_CLOSED)
        self.assertEqual((closed.session_id, closed.reason), (opened.session_id, P.CloseReason.BRIDGE_ERROR))
        self.event(c, T.ACL_DISCONNECTED)
        self.assertEqual(self.event(c, T.BT_STATE).bt_state, P.BtState.ERROR)

    def test_set_connectable(self):
        c = self.client()
        self.assertTrue(c.set_connectable(False).ok)
        ev = self.event(c, T.BT_STATE)
        self.assertFalse(ev.flags & P.StatusFlag.CONNECTABLE)
        self.mock.set_bt_state(P.BtState.WORKING)             # unchanged state: no event
        self.mock.phone_connect()
        self.assertEqual(self.mock.status()["last_incoming_result"], "not_connectable")
        self.assertIsNone(self.mock.status()["acl_peer"])
        self.assertTrue(c.set_connectable(False).ok)
        self.no_event(c, T.BT_STATE)                          # no change, no BT_STATE
        self.open_session(c)                                  # outgoing still works; the ACL now exists
        c.rfcomm_disconnect()
        self.event(c, T.RFCOMM_CLOSED)
        self.mock.phone_connect()                             # existing links are not affected (§5.7)
        self.assertEqual(self.event(c, T.RFCOMM_OPENED).direction, P.DIRECTION_INCOMING)
        self.assertTrue(c.set_connectable(True).ok)
        self.assertTrue(self.event(c, T.BT_STATE).flags & P.StatusFlag.CONNECTABLE)

    def test_bonds(self):
        c = self.client()
        self.assertEqual(c.list_bonds(), [])
        self.assertTrue(c.set_pairing_mode(True).ok)
        self.mock.phone_pair()
        self.event(c, T.PAIRING_COMPLETE)
        bonds = c.list_bonds()
        self.assertEqual([(b.addr, b.link_key_type) for b in bonds], [(PHONE, P.LINK_KEY_UNAUTHENTICATED_P256)])
        self.assertEqual(c.get_status().bond_count, 1)
        self.assertEqual(c.delete_bond(OTHER).status, E.NOT_FOUND)
        self.assertTrue(c.delete_bond(PHONE).ok)
        self.assertEqual(c.list_bonds(), [])
        self.mock.phone_pair()
        self.event(c, T.PAIRING_COMPLETE)
        self.assertTrue(c.clear_bonds().ok)
        self.assertEqual(c.get_status().bond_count, 0)
        self.assertTrue(c.clear_bonds().ok)
        self.assertEqual(self.mock.status()["acl_peer"], PHONE)    # deleting keys keeps the link

    def test_bonds_persistence(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "bonds.json")
            with MockBridge(MockConfig(psk=PSK, bonds_file=path, connect_delay=0.01)) as m:
                m.loop.run_sync(m._apply_pairing_mode, True, False, 0)
                m.phone_pair()
                m.wait_for(lambda s: s["bonds"])
            with open(path, "r", encoding="utf-8") as fh:
                self.assertEqual(json.load(fh)["bonds"][0]["addr"], PHONE)
            with MockBridge(MockConfig(psk=PSK, bonds_file=path)) as m:
                self.assertEqual(m.bond_list(), [(PHONE, P.LINK_KEY_UNAUTHENTICATED_P256)])


class TestRfcommStateMachine(MockTestCase):
    def test_connect_channel_mode(self):
        c = self.client(record_frames=True)
        r = c.rfcomm_connect(PHONE, channel=1)
        self.assertTrue(r.ok)
        acl = self.event(c, T.ACL_CONNECTED)
        self.assertEqual((acl.addr, acl.direction), (PHONE, P.DIRECTION_OUTGOING))
        pc = self.event(c, T.PAIRING_COMPLETE)                 # host-initiated connect authorises pairing
        self.assertEqual((pc.status, pc.bonded), (0, 1))
        ev = self.event(c, T.RFCOMM_OPENED)
        self.assertEqual((ev.session_id, ev.addr, ev.channel, ev.direction, ev.mtu), (1, PHONE, 1, 1, 990))
        self.assertEqual((c.rfcomm_state, c.session_id), ("OPEN", 1))
        s = c.get_status()
        self.assertEqual(s.flags & 0x38, P.StatusFlag.ACL_CONNECTED | P.StatusFlag.RFCOMM_OPEN)
        self.assertEqual((s.session_id, s.rfcomm_peer, s.rfcomm_channel, s.rfcomm_direction, s.rfcomm_mtu),
                         (1, PHONE, 1, 1, 990))
        self.assertEqual(s.acl_peer, PHONE)
        types = [t for t, _, _ in self.rx_types(c)]
        self.assertLess(types.index(T.RESPONSE), types.index(T.ACL_CONNECTED))

    @with_mock(connect_delay=0.3, connect_guard_timeout=5)
    def test_connecting_flag_and_busy(self):
        c = self.client()
        self.assertTrue(c.rfcomm_connect(PHONE, uuid=P.IAP2_DEVICE_UUID).ok)
        self.assertEqual(c.rfcomm_state, "CONNECTING")
        self.assertTrue(c.get_status().flags & P.StatusFlag.CONNECTING)
        self.assertEqual(c.rfcomm_connect(PHONE, channel=1).status, E.BUSY)
        self.event(c, T.RFCOMM_OPENED, 5)
        self.assertEqual(c.rfcomm_connect(PHONE, channel=1).status, E.BUSY)
        self.assertFalse(c.get_status().flags & P.StatusFlag.CONNECTING)

    @with_mock(phone_services={P.IAP2_DEVICE_UUID: 1, "1101": 3})
    def test_connect_sdp_mode(self):
        c = self.client()
        ev = c.open_session(PHONE, uuid="0x1101", timeout=3)
        self.assertEqual(ev.channel, 3)
        c.rfcomm_disconnect()
        self.event(c, T.RFCOMM_CLOSED)
        self.assertEqual(c.open_session(PHONE, uuid=P.IAP2_DEVICE_UUID, timeout=3).channel, 1)

    def test_connect_failures(self):
        c = self.client()
        cases = [
            (dict(uuid="12345678-0000-1000-8000-00805F9B34FB"), None, (E.NOT_FOUND, 0, P.STAGE_SDP)),
            (dict(channel=7), None, (E.BT_ERROR, P.HCI_REJECTED_LIMITED_RESOURCES, P.STAGE_RFCOMM)),
            (dict(channel=1), "rfcomm_refused", (E.BT_ERROR, P.HCI_REJECTED_LIMITED_RESOURCES, P.STAGE_RFCOMM)),
            (dict(uuid=P.IAP2_DEVICE_UUID), "sdp_not_found", (E.NOT_FOUND, 0, P.STAGE_SDP)),
        ]
        for kw, failure, expected in cases:
            with self.subTest(kw=kw, failure=failure):
                self.mock.inject_connect_failure(failure)
                self.assertTrue(c.rfcomm_connect(PHONE, **kw).ok)
                ev = self.event(c, T.RFCOMM_CONNECT_FAILED)
                self.assertEqual((ev.addr, ev.error, ev.bt_status, ev.stage), (PHONE,) + expected)
                self.assertEqual(c.rfcomm_state, "IDLE")
        self.assertIsNone(self.mock.status()["session"])

    def test_page_timeout(self):
        c = self.client()
        # §6.8: paging is part of RFCOMM establishment in mode 0 (stage 1) but happens before the channel is
        # known in mode 1 (stage 0, paging for the SDP query).
        for kw, stage in ((dict(channel=1), P.STAGE_RFCOMM), (dict(uuid=P.IAP2_DEVICE_UUID), P.STAGE_SDP)):
            with self.subTest(kw=kw):
                self.assertTrue(c.rfcomm_connect(OTHER, **kw).ok)
                ev = self.event(c, T.RFCOMM_CONNECT_FAILED)
                self.assertEqual((ev.addr, ev.error, ev.bt_status, ev.stage),
                                 (OTHER, E.BT_ERROR, P.HCI_PAGE_TIMEOUT, stage))
        for kw, stage in ((dict(channel=1), P.STAGE_RFCOMM), (dict(uuid=P.IAP2_DEVICE_UUID), P.STAGE_SDP)):
            with self.subTest(injected=kw):
                self.mock.inject_connect_failure("page_timeout")
                self.assertTrue(c.rfcomm_connect(PHONE, **kw).ok)
                ev = self.event(c, T.RFCOMM_CONNECT_FAILED)
                self.assertEqual((ev.bt_status, ev.stage), (P.HCI_PAGE_TIMEOUT, stage))
        self.assertIsNone(self.mock.status()["acl_peer"])

    def test_pairing_failure_during_connect(self):
        c = self.client()
        for kw in (dict(channel=1), dict(uuid=P.IAP2_DEVICE_UUID)):
            with self.subTest(kw=kw):
                self.mock.inject_connect_failure("auth_failure")
                self.assertTrue(c.rfcomm_connect(PHONE, **kw).ok)
                pc = self.event(c, T.PAIRING_COMPLETE)
                self.assertEqual((pc.status, pc.bonded), (P.HCI_AUTHENTICATION_FAILURE, 0))
                ev = self.event(c, T.RFCOMM_CONNECT_FAILED)
                # §6.8: pairing is stage 1 in both modes
                self.assertEqual((ev.error, ev.bt_status, ev.stage),
                                 (E.BT_ERROR, P.HCI_AUTHENTICATION_FAILURE, P.STAGE_RFCOMM))
                self.assertEqual(c.list_bonds(), [])

    def test_guard_timeout(self):
        c = self.client()
        for kw, stage in ((dict(uuid=P.IAP2_DEVICE_UUID), P.STAGE_SDP), (dict(channel=1), P.STAGE_RFCOMM)):
            with self.subTest(kw=kw):
                self.mock.inject_connect_failure("hang")
                t0 = time.monotonic()
                self.assertTrue(c.rfcomm_connect(PHONE, **kw).ok)
                ev = self.event(c, T.RFCOMM_CONNECT_FAILED, 3)
                self.assertGreaterEqual(time.monotonic() - t0, 0.5)
                # hung while paging: before the channel is known in mode 1 (stage 0), RFCOMM setup in mode 0
                self.assertEqual((ev.error, ev.bt_status, ev.stage), (E.TIMEOUT, 0, stage))

    def test_cancel_outgoing_connect(self):
        c = self.client(record_frames=True)
        self.mock.inject_connect_failure("hang")
        self.assertTrue(c.rfcomm_connect(PHONE, channel=1).ok)
        self.assertEqual(c.rfcomm_disconnect(5).status, E.NOT_CONNECTED)   # not a session id
        self.assertTrue(c.rfcomm_disconnect(0).ok)
        ev = self.event(c, T.RFCOMM_CONNECT_FAILED)
        self.assertEqual((ev.error, ev.bt_status, ev.stage), (E.CANCELLED, 0, P.STAGE_RFCOMM))
        self.assertEqual(c.rfcomm_state, "IDLE")
        self.assertFalse(c.get_status().flags & P.StatusFlag.CONNECTING)
        self.no_event(c, T.RFCOMM_CONNECT_FAILED, 0.8)          # guard timer must not fire later

    def test_rfcomm_disconnect(self):
        c = self.client(record_frames=True)
        self.assertEqual(c.rfcomm_disconnect(0).status, E.NOT_CONNECTED)
        opened = self.open_session(c)
        self.assertEqual(c.rfcomm_disconnect(opened.session_id + 1).status, E.NOT_CONNECTED)
        self.assertTrue(c.rfcomm_disconnect(opened.session_id).ok)
        ev = self.event(c, T.RFCOMM_CLOSED)
        self.assertEqual((ev.session_id, ev.reason, ev.hci_reason), (opened.session_id, P.CloseReason.HOST_REQUEST, 0))
        self.assertEqual((c.session_id, c.rfcomm_state), (0, "IDLE"))
        rx = self.rx_types(c)
        self.assertEqual([t for t, _, _ in rx[-2:]], [T.RESPONSE, T.RFCOMM_CLOSED])  # response first
        self.assertEqual(self.mock.status()["acl_peer"], PHONE)
        self.assertTrue(c.rfcomm_disconnect(0).status == E.NOT_CONNECTED)

    def test_bt_disconnect(self):
        c = self.client(record_frames=True)
        self.assertEqual(c.bt_disconnect().status, E.NOT_CONNECTED)
        opened = self.open_session(c)
        self.assertEqual(c.bt_disconnect(OTHER).status, E.NOT_CONNECTED)
        self.assertTrue(c.bt_disconnect(PHONE).ok)
        closed = self.event(c, T.RFCOMM_CLOSED)
        self.assertEqual((closed.session_id, closed.reason, closed.hci_reason),
                         (opened.session_id, P.CloseReason.HOST_REQUEST, 0))
        acl = self.event(c, T.ACL_DISCONNECTED)
        self.assertEqual((acl.addr, acl.hci_reason), (PHONE, P.HCI_LOCAL_HOST_TERMINATED))
        types = [t for t, _, _ in self.rx_types(c)][-3:]
        self.assertEqual(types, [T.RESPONSE, T.RFCOMM_CLOSED, T.ACL_DISCONNECTED])
        self.assertFalse(c.get_status().flags & P.StatusFlag.ACL_CONNECTED)

    @with_mock(connect_delay=0.2, connect_guard_timeout=5)
    def test_bt_disconnect_cancels_attempt_using_the_link(self):
        c = self.client()
        self.assertTrue(c.rfcomm_connect(PHONE, uuid=P.IAP2_DEVICE_UUID).ok)
        self.event(c, T.ACL_CONNECTED)
        self.assertTrue(c.bt_disconnect().ok)
        ev = self.event(c, T.RFCOMM_CONNECT_FAILED)
        self.assertEqual((ev.error, ev.stage), (E.CANCELLED, P.STAGE_SDP))   # mode 1, channel not known yet
        self.event(c, T.ACL_DISCONNECTED)

    def test_remote_close_and_acl_loss(self):
        c = self.client(record_frames=True)
        s1 = self.open_session(c)
        self.assertTrue(self.mock.phone_disconnect())
        ev = self.event(c, T.RFCOMM_CLOSED)
        self.assertEqual((ev.session_id, ev.reason), (s1.session_id, P.CloseReason.REMOTE))
        c.ping()                                                # TCP session survives RFCOMM close
        s2 = self.open_session(c)
        self.assertEqual(s2.session_id, s1.session_id + 1)
        self.assertTrue(self.mock.acl_drop(P.HCI_CONNECTION_TIMEOUT))
        ev = self.event(c, T.RFCOMM_CLOSED)
        self.assertEqual((ev.session_id, ev.reason, ev.hci_reason), (s2.session_id, P.CloseReason.ACL_LOST, 0x08))
        acl = self.event(c, T.ACL_DISCONNECTED)
        self.assertEqual(acl.hci_reason, 0x08)
        types = [t for t, _, _ in self.rx_types(c)]
        self.assertLess(len(types) - 1 - types[::-1].index(T.RFCOMM_CLOSED), types.index(T.ACL_DISCONNECTED))

    def test_session_id_wraps(self):
        c = self.client()
        self.mock.loop.run_sync(setattr, self.mock, "next_session_id", 0xFFFF)
        self.assertEqual(self.open_session(c).session_id, 0xFFFF)
        c.rfcomm_disconnect()
        self.event(c, T.RFCOMM_CLOSED)
        self.assertEqual(self.open_session(c).session_id, 1)

    def test_incoming_session(self):
        c = self.client(record_frames=True)
        self.assertTrue(c.set_pairing_mode(True).ok)
        self.mock.phone_connect()
        acl = self.event(c, T.ACL_CONNECTED)
        self.assertEqual(acl.direction, P.DIRECTION_INCOMING)
        self.assertEqual(self.event(c, T.PAIRING_COMPLETE).status, 0)
        ev = self.event(c, T.RFCOMM_OPENED)
        self.assertEqual((ev.direction, ev.channel, ev.addr), (P.DIRECTION_INCOMING, 1, PHONE))
        self.assertEqual(c.rfcomm_state, "OPEN")
        self.assertEqual(c.rfcomm_connect(PHONE, channel=1).status, E.BUSY)
        self.mock.phone_connect()                               # second incoming while a session exists
        self.wait_mock(lambda s: s["last_incoming_result"] == "rejected_busy")
        self.assertEqual(self.mock.status()["stats"]["incoming_rejected"], 1)

    def test_incoming_from_bonded_phone_without_pairing_mode(self):
        c = self.client()
        c.set_pairing_mode(True)
        self.mock.phone_pair()
        self.event(c, T.PAIRING_COMPLETE)
        c.set_pairing_mode(False)
        self.mock.acl_drop()
        self.mock.phone_connect()
        self.assertEqual(self.event(c, T.RFCOMM_OPENED).direction, P.DIRECTION_INCOMING)
        self.no_event(c, T.PAIRING_COMPLETE)

    @with_mock(phone_auto_connect=0.1)
    def test_phone_auto_connect(self):
        c = self.client()
        c.set_pairing_mode(True)
        self.assertEqual(self.event(c, T.RFCOMM_OPENED).direction, P.DIRECTION_INCOMING)


class TestPairing(MockTestCase):
    def test_pairing_mode_and_bt_state(self):
        c = self.client(record_frames=True)
        self.assertTrue(c.set_pairing_mode(True).ok)
        ev = self.event(c, T.BT_STATE)
        self.assertEqual(ev.flags, P.StatusFlag.DISCOVERABLE | P.StatusFlag.CONNECTABLE | P.StatusFlag.PAIRING_MODE)
        self.assertEqual(ev.pairing_remaining_s, 0)
        self.assertEqual(ev.local_addr, "24:0A:C4:00:00:01")
        types = [t for t, _, _ in self.rx_types(c)][-2:]
        self.assertEqual(types, [T.RESPONSE, T.BT_STATE])
        self.assertTrue(c.set_pairing_mode(False).ok)
        self.assertEqual(self.event(c, T.BT_STATE).flags, P.StatusFlag.CONNECTABLE)

    def test_pairing_mode_timeout_keeps_host_confirms(self):
        c = self.client()
        self.assertTrue(c.set_pairing_mode(True, host_confirms=True, timeout_s=1).ok)
        ev = self.event(c, T.BT_STATE)
        self.assertEqual(ev.pairing_remaining_s, 1)
        self.assertTrue(ev.flags & P.StatusFlag.HOST_CONFIRMS)
        self.assertEqual(c.get_status().pairing_remaining_s, 1)
        ev = self.event(c, T.BT_STATE, 3)
        self.assertFalse(ev.flags & (P.StatusFlag.PAIRING_MODE | P.StatusFlag.DISCOVERABLE))
        self.assertTrue(ev.flags & P.StatusFlag.HOST_CONFIRMS)
        self.assertEqual(ev.pairing_remaining_s, 0)
        self.assertTrue(c.set_pairing_mode(False).ok)           # next SET_PAIRING_MODE clears it
        self.assertFalse(self.event(c, T.BT_STATE).flags & P.StatusFlag.HOST_CONFIRMS)

    def test_pairing_mode_ends_when_controller_leaves_working(self):
        """§5.6: pairing mode switches off when the controller leaves WORKING; BT_STATE reports it."""
        c = self.client()
        self.assertTrue(c.set_pairing_mode(True, host_confirms=True, timeout_s=60).ok)
        self.assertTrue(self.event(c, T.BT_STATE).flags & P.StatusFlag.PAIRING_MODE)
        self.mock.set_bt_state(P.BtState.ERROR)
        ev = self.event(c, T.BT_STATE)
        self.assertEqual((ev.bt_state, ev.pairing_remaining_s), (P.BtState.ERROR, 0))
        self.assertFalse(ev.flags & (P.StatusFlag.PAIRING_MODE | P.StatusFlag.DISCOVERABLE))
        self.assertTrue(ev.flags & P.StatusFlag.HOST_CONFIRMS)              # HOST_CONFIRMS is kept
        self.mock.set_bt_state(P.BtState.WORKING)
        ev = self.event(c, T.BT_STATE)
        self.assertEqual((ev.bt_state, ev.flags, ev.pairing_remaining_s),
                         (P.BtState.WORKING, P.StatusFlag.CONNECTABLE | P.StatusFlag.HOST_CONFIRMS, 0))
        self.assertFalse(c.get_status().flags & P.StatusFlag.PAIRING_MODE)  # not restored
        self.no_event(c, T.BT_STATE)

    def test_auto_accept(self):
        c = self.client()
        c.set_pairing_mode(True)
        self.mock.phone_pair()
        self.event(c, T.ACL_CONNECTED)
        pc = self.event(c, T.PAIRING_COMPLETE)
        self.assertEqual((pc.addr, pc.status, pc.bonded), (PHONE, 0, 1))
        self.no_event(c, T.PAIRING_CONFIRM_REQUEST)

    def test_rejected_when_pairing_mode_off(self):
        c = self.client()
        self.mock.phone_pair()
        pc = self.event(c, T.PAIRING_COMPLETE)
        self.assertEqual((pc.status, pc.bonded), (P.HCI_PAIRING_NOT_ALLOWED, 0))
        self.mock.phone_connect()                                # unbonded incoming: pairing refused
        self.assertEqual(self.event(c, T.PAIRING_COMPLETE).status, P.HCI_PAIRING_NOT_ALLOWED)
        self.no_event(c, T.RFCOMM_OPENED)
        self.assertEqual(c.list_bonds(), [])

    def _confirm_request(self, c):
        c.set_pairing_mode(True, host_confirms=True)
        self.mock.phone_pair()
        req = self.event(c, T.PAIRING_CONFIRM_REQUEST)
        self.assertEqual((req.addr, req.numeric_value, req.flags), (PHONE, 123456, P.CONFIRM_FLAG_SHOW_NUMERIC))
        self.assertEqual(self.mock.status()["pending_confirms"], [PHONE])
        return req

    def test_host_confirm_accept(self):
        c = self.client(record_frames=True)
        self._confirm_request(c)
        self.assertTrue(c.pairing_reply(PHONE, True).ok)
        pc = self.event(c, T.PAIRING_COMPLETE)
        self.assertEqual((pc.status, pc.bonded), (0, 1))
        self.assertEqual([(b.addr, b.link_key_type) for b in c.list_bonds()], [(PHONE, P.LINK_KEY_AUTHENTICATED_P256)])
        self.assertEqual(c.pairing_reply(PHONE, True).status, E.NOT_FOUND)

    def test_host_confirm_reject(self):
        c = self.client()
        self._confirm_request(c)
        self.assertTrue(c.pairing_reply(PHONE, False).ok)
        pc = self.event(c, T.PAIRING_COMPLETE)
        self.assertEqual((pc.status, pc.bonded), (P.HCI_AUTHENTICATION_FAILURE, 0))
        self.assertEqual(c.list_bonds(), [])

    def test_host_confirm_timeout(self):
        c = self.client()
        self._confirm_request(c)
        t0 = time.monotonic()
        pc = self.event(c, T.PAIRING_COMPLETE, 3)
        self.assertGreaterEqual(time.monotonic() - t0, 0.4)
        self.assertEqual((pc.status, pc.bonded), (P.HCI_AUTHENTICATION_FAILURE, 0))
        self.assertEqual(c.pairing_reply(PHONE, True).status, E.NOT_FOUND)

    def test_pairing_reply_errors(self):
        c = self.client()
        self.assertEqual(c.pairing_reply(PHONE, True).status, E.NOT_FOUND)
        self._confirm_request(c)
        self.assertEqual(c.pairing_reply(OTHER, True).status, E.NOT_FOUND)
        self.assertEqual(c.command(P.PairingReply(PHONE, 7)).status, E.INVALID_PARAM)

    def test_incoming_connect_with_host_confirm(self):
        c = self.client()
        c.set_pairing_mode(True, host_confirms=True)
        self.mock.phone_connect()
        self.event(c, T.PAIRING_CONFIRM_REQUEST)
        self.no_event(c, T.RFCOMM_OPENED)
        c.pairing_reply(PHONE, True)
        self.assertEqual(self.event(c, T.RFCOMM_OPENED).direction, P.DIRECTION_INCOMING)

    def test_host_initiated_connect_needs_no_confirmation(self):
        c = self.client()
        self.assertTrue(c.command(P.SetPairingMode(P.PAIRING_FLAG_HOST_CONFIRMS, 0)).ok)   # confirms on, mode off
        self.open_session(c)
        self.no_event(c, T.PAIRING_CONFIRM_REQUEST, 0.1)
        self.assertEqual([b.addr for b in c.list_bonds()], [PHONE])

    def test_no_host_policy_accept(self):
        c = self.client()
        c.set_pairing_mode(True, host_confirms=True)
        c.close()
        self.wait_mock(lambda s: s["host"] is None)
        self.mock.phone_pair()
        self.wait_mock(lambda s: s["bonds"])
        st = self.mock.status()
        self.assertTrue(st["pairing_mode"] and st["host_confirms"])       # settings survive the host

    def test_pending_confirm_resolved_when_host_leaves(self):
        c = self.client()
        self._confirm_request(c)
        c.close()
        st = self.wait_mock(lambda s: s["host"] is None and not s["pending_confirms"])
        self.assertEqual([a for a, _ in st["bonds"]], [PHONE])


class TestNoHostPolicyReject(MockTestCase):
    mock_overrides = {"no_host_pairing": "reject"}

    def test_no_host_policy_reject(self):
        c = self.client()
        c.set_pairing_mode(True, host_confirms=True)
        c.close()
        self.wait_mock(lambda s: s["host"] is None)
        self.mock.phone_pair()
        self.wait_mock(lambda s: s["last_incoming_result"] == "pairing_rejected")
        self.assertEqual(self.mock.status()["bonds"], [])


class TestTeardownBusyWindow(MockTestCase):
    """§5.3 BUSY / §7: after a host session ends with an RFCOMM session, the teardown is not instantaneous."""

    mock_overrides = {"teardown_delay": 1.5}       # long enough that each check runs inside the window

    def test_busy_window_after_host_session_with_rfcomm(self):
        a = self.client()
        self.open_session(a)
        a.close()
        b = self.client()
        self.assertEqual(b.ready.session_id, 0)                       # reported as "no session"
        self.assertFalse(b.get_status().flags & P.StatusFlag.RFCOMM_OPEN)
        self.assertEqual(b.rfcomm_connect(PHONE, channel=1).status, E.BUSY)
        self.mock.phone_connect()                                     # incoming connections are refused too
        self.wait_mock(lambda s: s["last_incoming_result"] == "rejected_busy")
        deadline = time.monotonic() + 3
        while b.rfcomm_connect(PHONE, channel=1).status == E.BUSY:    # transient: retry succeeds
            self.assertLess(time.monotonic(), deadline, "BUSY never cleared")
            time.sleep(0.05)
        self.event(b, T.RFCOMM_OPENED)

    def test_no_window_without_session(self):
        a = self.client()
        a.close()
        b = self.client()
        self.assertTrue(b.rfcomm_connect(PHONE, channel=1).ok)

    def test_window_after_cancelled_outgoing_connect(self):
        self.mock.inject_connect_failure("hang")
        a = self.client()
        self.assertTrue(a.rfcomm_connect(PHONE, channel=1).ok)
        a.close()
        b = self.client()
        self.assertFalse(b.get_status().flags & P.StatusFlag.CONNECTING)
        self.assertEqual(b.rfcomm_connect(PHONE, channel=1).status, E.BUSY)

    def test_host_test_retries_busy(self):
        import host_test
        a = self.client()
        self.open_session(a)
        a.close()
        b = self.client()
        t0 = time.monotonic()
        r = host_test.connect_retrying_busy(b, PHONE, channel=1, deadline=5, interval=0.05)
        self.assertTrue(r.ok)
        self.assertGreater(time.monotonic() - t0, 0.1)
        self.event(b, T.RFCOMM_OPENED)

    def test_host_test_retry_respects_deadline(self):
        import host_test
        a = self.client()
        self.open_session(a)
        a.close()
        b = self.client()
        r = host_test.connect_retrying_busy(b, PHONE, channel=1, deadline=0.1, interval=0.05)
        self.assertEqual(r.status, E.BUSY)


if __name__ == "__main__":
    unittest.main()
