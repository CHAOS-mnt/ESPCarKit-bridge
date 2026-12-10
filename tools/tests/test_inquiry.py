"""INQUIRY_START / INQUIRY_CANCEL / INQUIRY_RESULT / INQUIRY_COMPLETE (§5.11, §6.9, §6.10):
client + mock integration, the `scan` command of host_test.py and the mock's inquiry options."""

import argparse
import contextlib
import io
import os
import subprocess
import sys
import time
import unittest
from unittest import mock

from helpers import MockTestCase, PHONE, PSK, TOOLS_DIR, poll, with_mock
import bridge_protocol as P
import host_test
import mock_bridge
from bridge_client import BridgeClient

HOST_TEST = os.path.join(TOOLS_DIR, "host_test.py")
HEADSET = "11:22:33:44:55:66"
WATCH = "11:22:33:44:55:77"
LONG_NAME = "名" * 20                       # 60 bytes of UTF-8: the bridge truncates to 32 bytes
UNIT = 0.05                                      # seconds per duration unit in these tests

DEVICES = [(HEADSET, 0x240404, -70, "Headset"), (WATCH, 0x5A020C, None, LONG_NAME)]
INQUIRY = dict(inquiry_unit_s=UNIT, scan_devices=DEVICES)

RESULT, COMPLETE = P.MsgType.INQUIRY_RESULT, P.MsgType.INQUIRY_COMPLETE


def run_cli(args, timeout=60):
    env = dict(os.environ)
    env.pop("EBRIDGE_PSK", None)
    env["PYTHONIOENCODING"] = "utf-8"
    return subprocess.run([sys.executable] + args, capture_output=True, text=True, encoding="utf-8",
                          timeout=timeout, env=env)


class InquiryTestCase(MockTestCase):
    mock_overrides = INQUIRY

    def collect(self, c, timeout=3.0):
        """Wait for the INQUIRY_COMPLETE; return (results, complete) in arrival order."""
        complete = self.event(c, COMPLETE, timeout)
        results = [e for e in c.events(clear=True) if isinstance(e, P.InquiryResult)]
        return results, complete

    def start(self, c, duration=2):
        r = c.inquiry_start(duration)
        self.assertEqual(r.status, P.ErrorCode.OK, r.status_name)

    def inquiring(self):
        return self.mock.status()["inquiring"]


class TestInquiryFlow(InquiryTestCase):
    def test_results_then_complete(self):
        c = self.client(record_frames=True)
        self.start(c, 2)
        results, complete = self.collect(c)
        self.assertEqual([r.addr for r in results], [PHONE, HEADSET, WATCH])
        phone, headset, watch = results
        self.assertEqual((phone.cod, phone.rssi, phone.name), (0x7A020C, -48, "Mock iPhone"))
        self.assertEqual((headset.cod, headset.rssi, headset.name), (0x240404, -70, "Headset"))
        self.assertIsNone(watch.rssi)
        self.assertEqual(watch.name, "名" * 10)              # 32-byte limit, no half character
        self.assertEqual((complete.reason, complete.bt_status, complete.reported, complete.dropped), (0, 0, 3, 0))
        order = [t for t, _, _ in self.rx_types(c) if t in (P.MsgType.RESPONSE, RESULT, COMPLETE)]
        self.assertEqual(order[-5:], [P.MsgType.RESPONSE, RESULT, RESULT, RESULT, COMPLETE])
        self.assertFalse(self.inquiring())
        self.no_event(c, (RESULT, COMPLETE))                    # exactly one INQUIRY_COMPLETE

    def test_results_are_spread_over_the_scan_time(self):
        c = self.client()
        stamps = []
        c.on_event = lambda m: stamps.append((time.monotonic(), m.TYPE)) if m.TYPE in (RESULT, COMPLETE) else None
        t0 = time.monotonic()
        self.start(c, 6)                                        # 0.3 s
        self.collect(c)
        times = [t - t0 for t, _ in stamps]
        self.assertEqual([k for _, k in stamps], [RESULT, RESULT, RESULT, COMPLETE])
        self.assertLess(times[0], times[-1] - 0.05)             # the first result arrives well before the end
        self.assertGreaterEqual(times[-1], 6 * UNIT - 0.02)     # the scan lasts duration x unit
        self.assertEqual(times, sorted(times))

    def test_one_result_per_address(self):
        self.mock.set_scan_devices([(HEADSET, 1, -1, "a"), (HEADSET, 2, -2, "b"), (PHONE, 3, -3, "dup of the phone")])
        c = self.client()
        self.start(c, 1)
        results, complete = self.collect(c)
        self.assertEqual([r.addr for r in results], [PHONE, HEADSET])
        self.assertEqual((results[0].name, results[1].name), ("Mock iPhone", "a"))
        self.assertEqual((complete.reported, complete.dropped), (2, 0))

    def test_undiscoverable_phone_is_not_reported(self):
        self.mock.set_phone_discoverable(False)
        c = self.client()
        self.start(c, 1)
        results, complete = self.collect(c)
        self.assertEqual([r.addr for r in results], [HEADSET, WATCH])
        self.assertEqual(complete.reported, 2)

    def test_empty_scan_still_completes(self):
        self.mock.set_phone_discoverable(False)
        self.mock.set_scan_devices([])
        c = self.client()
        self.start(c, 1)
        results, complete = self.collect(c)
        self.assertEqual((results, complete.reason, complete.reported), ([], 0, 0))

    def test_repeat_scans(self):
        c = self.client()
        for _ in range(2):
            self.start(c, 1)
            results, complete = self.collect(c)
            self.assertEqual(len(results), 3)
            self.assertEqual(complete.reported, 3)

    def test_scan_does_not_change_discoverable_or_pairing_state(self):
        c = self.client()
        before = c.get_status()
        self.start(c, 1)
        self.collect(c)
        after = c.get_status()
        self.assertEqual((after.flags, after.pairing_remaining_s, after.acl_peer),
                         (before.flags, before.pairing_remaining_s, before.acl_peer))
        self.assertFalse(after.flags & P.StatusFlag.DISCOVERABLE)


class TestInquiryCancel(InquiryTestCase):
    @with_mock(inquiry_unit_s=0.5, scan_devices=DEVICES)               # 48 units = 24 s unless cancelled
    def test_cancel(self):
        c = self.client(record_frames=True)
        self.start(c, 48)
        r = c.inquiry_cancel()
        self.assertEqual(r.status, P.ErrorCode.OK)
        results, complete = self.collect(c)
        self.assertEqual(complete.reason, P.InquiryReason.CANCELLED)
        self.assertEqual(complete.reported, len(results))
        order = [t for t, _, _ in self.rx_types(c) if t in (P.MsgType.RESPONSE, COMPLETE)]
        self.assertEqual(order[-2:], [P.MsgType.RESPONSE, COMPLETE])     # the COMPLETE follows the cancel RESPONSE
        self.assertFalse(self.inquiring())
        time.sleep(0.2)
        self.no_event(c, (RESULT, COMPLETE))                       # nothing after the COMPLETE
        self.assertEqual(c.inquiry_cancel().status, P.ErrorCode.NOT_CONNECTED)

    @with_mock(inquiry_unit_s=0.5, scan_devices=DEVICES)
    def test_cancel_then_start_again(self):
        c = self.client()
        self.start(c, 48)
        c.inquiry_cancel()
        self.event(c, COMPLETE)
        self.start(c, 1)
        c.inquiry_cancel()
        self.assertEqual(self.event(c, COMPLETE).reason, P.InquiryReason.CANCELLED)

    def test_cancel_without_inquiry(self):
        c = self.client()
        r = c.inquiry_cancel()
        self.assertEqual((r.status, r.detail), (P.ErrorCode.NOT_CONNECTED, 0))
        self.no_event(c, COMPLETE)

    def test_cancel_after_completion(self):
        c = self.client()
        self.start(c, 1)
        self.collect(c)
        self.assertEqual(c.inquiry_cancel().status, P.ErrorCode.NOT_CONNECTED)
        self.no_event(c, COMPLETE)

    def test_cancel_id_zero_is_ignored_and_body_tolerated(self):
        c = self.client()
        self.start(c, 1)
        c.send_frame(P.MsgType.INQUIRY_CANCEL, 0, b"")            # id 0: no reply, no effect (§2)
        self.assertEqual(self.collect(c)[1].reason, P.InquiryReason.TIMEOUT)
        self.assertEqual(c.request(P.MsgType.INQUIRY_CANCEL, b"junk").status, P.ErrorCode.NOT_CONNECTED)


class TestInquiryErrors(InquiryTestCase):
    def test_invalid_parameters(self):
        c = self.client()
        for duration, flags in ((0, 0), (49, 0), (255, 0), (8, 1), (8, 0x80)):
            with self.subTest(duration=duration, flags=flags):
                r = c.inquiry_start(duration, flags)
                self.assertEqual(r.status, P.ErrorCode.INVALID_PARAM)
        self.assertEqual(c.request(P.MsgType.INQUIRY_START, b"").status, P.ErrorCode.INVALID_PARAM)
        self.assertEqual(c.request(P.MsgType.INQUIRY_START, b"\x08").status, P.ErrorCode.INVALID_PARAM)
        self.assertFalse(self.inquiring())
        self.no_event(c, (RESULT, COMPLETE))
        for duration in (1, 48):                                    # the limits are valid
            with self.subTest(duration=duration):
                self.assertTrue(c.inquiry_start(duration).ok)
                c.inquiry_cancel()
                self.event(c, COMPLETE)

    def test_trailing_bytes_in_start_are_ignored(self):
        c = self.client()
        r = c.request(P.MsgType.INQUIRY_START, bytes([1, 0, 9, 9]))
        self.assertEqual(r.status, P.ErrorCode.OK)
        self.event(c, COMPLETE)

    def test_invalid_param_takes_precedence_over_not_ready_and_busy(self):
        c = self.client()
        self.mock.set_bt_state(P.BtState.OFF)
        self.assertEqual(c.inquiry_start(0).status, P.ErrorCode.INVALID_PARAM)
        self.assertEqual(c.inquiry_start(8).status, P.ErrorCode.BT_NOT_READY)

    def test_bt_not_ready(self):
        c = self.client()
        for state in (P.BtState.OFF, P.BtState.INITIALIZING, P.BtState.ERROR):
            with self.subTest(state=state.name):
                self.mock.set_bt_state(state)
                self.assertEqual(c.inquiry_start(8).status, P.ErrorCode.BT_NOT_READY)
        self.assertFalse(self.inquiring())

    @with_mock(inquiry_unit_s=0.5, scan_devices=DEVICES)
    def test_second_start_while_scanning_is_busy(self):
        c = self.client()
        self.start(c, 48)
        self.assertEqual(c.inquiry_start(8).status, P.ErrorCode.BUSY)
        c.inquiry_cancel()
        self.event(c, COMPLETE)
        self.assertTrue(c.inquiry_start(1).ok)

    def test_unsupported_when_the_bridge_predates_the_feature(self):
        self.mock._COMMANDS = {k: v for k, v in self.mock._COMMANDS.items()
                               if k not in (P.MsgType.INQUIRY_START, P.MsgType.INQUIRY_CANCEL)}
        c = self.client()
        self.assertEqual(c.inquiry_start(8).status, P.ErrorCode.UNSUPPORTED)
        self.assertEqual(c.inquiry_cancel().status, P.ErrorCode.UNSUPPORTED)


class TestInquiryRfcommExclusion(InquiryTestCase):
    def test_start_refused_while_a_session_is_open(self):
        c = self.client()
        self.open_session(c)
        self.assertEqual(c.inquiry_start(8).status, P.ErrorCode.BUSY)
        self.assertFalse(self.inquiring())
        c.rfcomm_disconnect(check=True)
        self.event(c, P.MsgType.RFCOMM_CLOSED)
        self.start(c, 1)                                            # idle again
        self.collect(c)

    def test_start_refused_while_connecting(self):
        c = self.client()
        self.mock.inject_connect_failure("hang")
        self.assertTrue(c.rfcomm_connect(PHONE, uuid=P.IAP2_DEVICE_UUID).ok)
        self.assertEqual(c.inquiry_start(8).status, P.ErrorCode.BUSY)
        c.rfcomm_disconnect(check=True)
        self.event(c, P.MsgType.RFCOMM_CONNECT_FAILED)
        self.start(c, 1)
        self.collect(c)

    def test_start_refused_during_incoming_session(self):
        c = self.client()
        self.mock.phone_connect()                                   # not bonded: pairing mode off, refused
        self.assertTrue(c.set_pairing_mode(True).ok)
        self.mock.phone_connect()
        self.event(c, P.MsgType.RFCOMM_OPENED)
        self.assertEqual(c.inquiry_start(8).status, P.ErrorCode.BUSY)

    @with_mock(inquiry_unit_s=0.5, scan_devices=DEVICES)
    def test_rfcomm_connect_refused_while_scanning(self):
        c = self.client()
        self.start(c, 48)
        for kw in ({"uuid": P.IAP2_DEVICE_UUID}, {"channel": 1}):
            r = c.rfcomm_connect(PHONE, **kw)
            self.assertEqual(r.status, P.ErrorCode.BUSY)
        self.assertEqual(c.get_status().flags & P.StatusFlag.CONNECTING, 0)
        c.inquiry_cancel()
        self.event(c, COMPLETE)
        self.assertEqual(self.open_session(c).addr, PHONE)          # idle again: connecting works

    @with_mock(inquiry_unit_s=0.5, scan_devices=DEVICES)
    def test_invalid_rfcomm_connect_still_reports_invalid_param_during_scan(self):
        c = self.client()
        self.start(c, 48)
        self.assertEqual(c.rfcomm_connect(P.ZERO_ADDR, channel=1).status, P.ErrorCode.INVALID_PARAM)

    @with_mock(inquiry_unit_s=0.5, scan_devices=DEVICES)
    def test_incoming_rfcomm_refused_while_scanning(self):
        c = self.client()
        self.open_session(c)                                        # bonds the phone
        c.rfcomm_disconnect(check=True)
        self.event(c, P.MsgType.RFCOMM_CLOSED)
        self.start(c, 48)
        self.mock.phone_connect()
        self.assertTrue(poll(lambda: self.mock.status()["last_incoming_result"] == "rejected_busy"))
        self.assertEqual(c.get_status().session_id, 0)
        self.no_event(c, P.MsgType.RFCOMM_OPENED)
        c.inquiry_cancel()
        self.event(c, COMPLETE)
        self.mock.phone_connect()
        self.event(c, P.MsgType.RFCOMM_OPENED)                      # accepted again once the scan is over


class TestInquiryLifecycle(InquiryTestCase):
    @with_mock(inquiry_unit_s=0.5, scan_devices=DEVICES)
    def test_host_session_end_cancels_the_scan(self):
        c1 = self.client()
        self.start(c1, 48)
        self.assertTrue(self.inquiring())
        c1.close()
        self.wait_mock(lambda st: not st["inquiring"])
        c2 = self.client()
        self.assertEqual(c2.get_status().session_id, 0)
        self.start(c2, 1)                                           # a new session can scan again
        results, complete = self.collect(c2)
        self.assertEqual((len(results), complete.reason), (3, 0))
        self.assertEqual(self.mock.status()["internal_errors"], 0)

    @with_mock(inquiry_unit_s=0.5, scan_devices=DEVICES)
    def test_session_replacement_cancels_the_scan(self):
        c1 = self.client()
        self.start(c1, 48)
        c2 = self.client()                                          # a new authenticated host replaces c1
        self.wait_mock(lambda st: not st["inquiring"])
        self.assertTrue(c1.wait_closed(2))
        self.assertEqual(c2.inquiry_cancel().status, P.ErrorCode.NOT_CONNECTED)
        self.no_event(c2, (RESULT, COMPLETE))
        self.assertTrue(c2.inquiry_start(1).ok)

    @with_mock(inquiry_unit_s=0.5, scan_devices=DEVICES)
    def test_host_abort_cancels_the_scan_and_rfcomm_connect_works_afterwards(self):
        c1 = self.client()
        self.start(c1, 48)
        c1.abort()
        self.wait_mock(lambda st: not st["inquiring"])
        c2 = self.client()
        self.assertEqual(self.open_session(c2).addr, PHONE)

    @with_mock(inquiry_unit_s=0.5, scan_devices=DEVICES)
    def test_controller_leaving_working_aborts_the_scan(self):
        c = self.client(record_frames=True)
        self.start(c, 48)
        self.mock.set_bt_state(P.BtState.OFF)
        complete = self.event(c, COMPLETE)
        self.assertEqual(complete.reason, P.InquiryReason.ABORTED)
        self.event(c, P.MsgType.BT_STATE)
        order = [t for t, _, _ in self.rx_types(c) if t in (COMPLETE, P.MsgType.BT_STATE)]
        self.assertEqual(order, [COMPLETE, P.MsgType.BT_STATE])
        self.assertFalse(self.inquiring())
        self.assertEqual(c.inquiry_start(8).status, P.ErrorCode.BT_NOT_READY)
        self.mock.set_bt_state(P.BtState.WORKING)
        self.assertTrue(c.inquiry_start(1).ok)
        self.assertEqual(self.event(c, COMPLETE).reason, P.InquiryReason.TIMEOUT)

    def test_inquiry_event_types_are_registered_as_events(self):
        self.assertIn(P.MsgType.INQUIRY_RESULT, P.EVENT_TYPES)
        self.assertIn(P.MsgType.INQUIRY_COMPLETE, P.EVENT_TYPES)


class TestInquiryMockOptions(unittest.TestCase):
    def test_parse_scan_device(self):
        parse = mock_bridge._parse_scan_device
        self.assertEqual(parse("11:22:33:44:55:66"), (HEADSET, 0, None, ""))
        self.assertEqual(parse("11-22-33-44-55-66,0x240404,-70,My, Headset"), (HEADSET, 0x240404, -70, "My, Headset"))
        self.assertEqual(parse("112233445566,2360844,unknown,x"), (HEADSET, 2360844, None, "x"))
        for bad in ("zz", "11:22:33:44:55:66,notanumber", "11:22:33:44:55:66,0x1000000",
                    "11:22:33:44:55:66,0,200", "11:22:33:44:55:66,0,abc"):
            with self.subTest(bad=bad):
                with self.assertRaises(argparse.ArgumentTypeError):
                    parse(bad)

    def test_config_from_args(self):
        args = mock_bridge.build_arg_parser().parse_args(
            ["--no-auth", "--phone-not-discoverable", "--phone-cod", "0x240404", "--inquiry-unit", "0.1",
             "--scan-device", HEADSET + ",0x240404,-70,Headset", "--scan-device", WATCH])
        cfg = mock_bridge.config_from_args(args)
        cfg.validate()
        self.assertFalse(cfg.phone_discoverable)
        self.assertEqual((cfg.phone_cod, cfg.inquiry_unit_s), (0x240404, 0.1))
        self.assertEqual(cfg.scan_devices, [(HEADSET, 0x240404, -70, "Headset"), (WATCH, 0, None, "")])
        defaults = mock_bridge.config_from_args(mock_bridge.build_arg_parser().parse_args(["--no-auth"]))
        self.assertTrue(defaults.phone_discoverable)
        self.assertEqual((defaults.scan_devices, defaults.inquiry_unit_s), ([], 1.28))

    def test_validation(self):
        for kw in (dict(inquiry_unit_s=0), dict(scan_devices=[(HEADSET, 0x1000000, None, "")]),
                   dict(scan_devices=[(HEADSET, 0, 127, "")]), dict(scan_devices=[("bad", 0, None, "")]),
                   dict(phone_cod=0x1000000), dict(phone_cod=-1)):
            with self.subTest(**kw):
                with self.assertRaises(ValueError):
                    mock_bridge.MockConfig(psk="x", **kw).validate()

    def test_help_documents_the_inquiry_differences(self):
        text = mock_bridge.build_arg_parser().format_help()
        for needle in ("--scan-device", "--inquiry-unit", "--phone-not-discoverable", "never drops results",
                       "INQUIRY_START validation order", "phone discoverable"):
            self.assertIn(needle, text)


class TestInquiryConsole(InquiryTestCase):
    def test_phone_discoverable_console_command(self):
        c = self.client()
        self.assertIn("off", self.mock.execute("phone discoverable off"))
        self.start(c, 1)
        self.assertEqual(self.collect(c)[1].reported, 2)
        self.assertIn("on", self.mock.execute("phone discoverable on"))
        self.start(c, 1)
        self.assertEqual(self.collect(c)[1].reported, 3)


class TestScanCommand(InquiryTestCase):
    def base(self):
        return [HOST_TEST, "--port", str(self.port), "--psk", PSK]

    def test_scan_prints_results_and_summary(self):
        p = run_cli(self.base() + ["scan", "--duration-s", "1"])
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        for needle in (PHONE, HEADSET, WATCH, "0x7A020C (phone)", "0x240404 (audio/video)", "-70 dBm",
                       "rssi=unknown", "Mock iPhone", "Headset", "名" * 10, "scan finished: 3 result(s) reported for 3 distinct device(s)",
                       "dropped=0"):
            self.assertIn(needle, p.stdout)
        self.assertNotIn("名" * 11, p.stdout)
        self.assertLess(p.stdout.index(PHONE), p.stdout.index("scan finished"))
        self.assertFalse(self.inquiring())

    def test_scan_survives_a_console_that_cannot_print_the_name(self):
        env = dict(os.environ, PYTHONIOENCODING="ascii")
        env.pop("EBRIDGE_PSK", None)
        p = subprocess.run([sys.executable] + self.base() + ["scan", "--duration-s", "1"], capture_output=True,
                           text=True, encoding="ascii", errors="replace", timeout=60, env=env)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("scan finished: 3 result(s) reported for 3 distinct device(s)", p.stdout)
        self.assertIn("\\u540d", p.stdout)

    def test_scan_default_duration_is_used(self):
        # 10 s -> 8 units; the mock's unit is 0.05 s here
        p = run_cli(self.base() + ["scan"])
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("duration 8", p.stdout)

    def test_scan_reports_unsupported_firmware(self):
        self.mock._COMMANDS = {k: v for k, v in self.mock._COMMANDS.items()
                               if k not in (P.MsgType.INQUIRY_START, P.MsgType.INQUIRY_CANCEL)}
        p = run_cli(self.base() + ["scan", "--duration-s", "1"])
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("UNSUPPORTED", p.stdout)
        self.assertIn("does not support scanning", p.stdout)
        self.assertNotIn("Traceback", p.stderr)

    @with_mock(teardown_delay=30, **INQUIRY)
    def test_scan_reports_busy(self):
        # The scan is a new host session: it replaces the test client's session, whose RFCOMM session is still
        # being torn down (§5.3 BUSY window), so the inquiry is refused.
        c = self.client()
        self.open_session(c)
        p = run_cli(self.base() + ["scan", "--duration-s", "1"])
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("BUSY", p.stdout)

    def test_scan_reports_bt_not_ready(self):
        self.mock.set_bt_state(P.BtState.OFF)
        p = run_cli(self.base() + ["scan", "--duration-s", "1"])
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("BT_NOT_READY", p.stdout)

    def test_scan_duration_validation(self):
        for value in ("0", "-1", "61.5", "1000", "nan"):
            with self.subTest(value=value):
                p = run_cli(self.base() + ["scan", "--duration-s", value])
                self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
                self.assertIn("usage error", p.stderr)
        self.assertFalse(self.inquiring())

    def test_scan_duration_rounding(self):
        seen = []
        orig = BridgeClient.inquiry_start

        def spy(client, duration=8, flags=0, check=False):
            seen.append(duration)
            return orig(client, duration, flags, check)

        for seconds, expected in (("0.1", 1), ("1.28", 1), ("1.29", 2), ("61.44", 48)):
            args = host_test.build_parser().parse_args(self.base()[1:] + ["scan", "--duration-s", seconds])
            app = host_test.App(args)
            with mock.patch.object(BridgeClient, "inquiry_start", spy), mock.patch.object(
                    BridgeClient, "wait_inquiry_complete", side_effect=KeyboardInterrupt), \
                    contextlib.redirect_stdout(io.StringIO()):
                host_test.cmd_scan(app)
            app.close()
            self.assertEqual(seen[-1], expected, seconds)

    @with_mock(inquiry_unit_s=0.5, scan_devices=DEVICES)
    def test_ctrl_c_cancels_cleanly(self):
        args = host_test.build_parser().parse_args(self.base()[1:] + ["scan", "--duration-s", "61"])
        app = host_test.App(args)
        real = BridgeClient.wait_inquiry_complete
        calls = []

        def interrupt_once(client, timeout=None):
            calls.append(timeout)
            if len(calls) == 1:
                raise KeyboardInterrupt
            return real(client, timeout)

        buf = io.StringIO()
        with mock.patch.object(BridgeClient, "wait_inquiry_complete", interrupt_once), contextlib.redirect_stdout(buf):
            rc = host_test.cmd_scan(app)
        app.close()
        text = buf.getvalue()
        self.assertEqual(rc, 0, text)
        self.assertIn("stopping the scan", text)
        self.assertIn("scan cancelled", text)
        self.wait_mock(lambda st: not st["inquiring"] and st["host"] is None)
        self.assertEqual(self.mock.status()["internal_errors"], 0)
        c = self.client()
        self.assertTrue(c.inquiry_start(1).ok)                       # the bridge is idle and usable again

    def test_monitor_formats_inquiry_events(self):
        line = host_test.format_event(P.InquiryResult(HEADSET, 0x240404, -70, "Headset"))
        self.assertIn("INQUIRY_RESULT", line)
        self.assertIn("Headset", line)
        self.assertIn("-70 dBm", line)
        line = host_test.format_event(P.InquiryComplete(1, 0, 4, 2))
        self.assertIn("reason=CANCELLED", line)
        self.assertIn("dropped=2", line)


if __name__ == "__main__":
    unittest.main()
