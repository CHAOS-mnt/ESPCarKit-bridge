#!/usr/bin/env python3
"""Host Test Client for the ESP32 Bluetooth Classic Bridge (protocol v1).

Works against tools/mock_bridge.py and against real hardware.  Run with --help
or "<command> --help" for details.  Exit code: 0 = success / all tests PASS,
1 = failure, 2 = usage or connection error.

Pairing ("pair --psk-file FILE", protocol section 4.5) obtains a new access token from
the bridge instead of typing one in; it needs the bridge's pairing window to be open.

Session encryption (protocol section 4.6): --encryption auto (default) requests it and uses it when the
bridge selects it; require refuses a bridge that does not (closes before AUTH); off never requests it.
"status", "monitor" and "shell" show whether the session is encrypted.  The "test" subcommands run on
whatever session is negotiated; bad-frames and fragmentation, which build frames by hand, seal them
(or, for the "unsealed frame" check, expect DECRYPT_FAILED) on an encrypted session.

Note on RFCOMM sessions: the bridge closes the RFCOMM session when the host
session (TCP connection) ends (protocol section 9.3).  Every invocation of this tool is a new
host session, so commands that need an RFCOMM session open it themselves
(--addr with --channel/--uuid, or --incoming to wait for the peer); use
"shell" or "rfcomm connect --hold" to keep a session across several actions.
"""

from __future__ import annotations

import argparse
import datetime
import math
import os
import random
import shlex
import socket
import sys
import tempfile
import threading
import time
import zlib
from typing import Callable, List, Optional

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bridge_protocol as P  # noqa: E402
from bridge_client import (  # noqa: E402
    DEFAULT_ENCRYPTION, ENCRYPTION_POLICIES, AuthError, BridgeClient, ClientError, CommandFailed, DataTimeout,
    FrameLogger, HandshakeError, PairingError, connect_with_retry)


class UsageError(Exception):
    pass


class TestFailure(Exception):
    pass


class TestSkipped(Exception):
    pass


def ts() -> str:
    return datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3]


def out(text: str = "") -> None:
    print(text, flush=True)


# ---------------------------------------------------------------------------
# Formatting
# ---------------------------------------------------------------------------

_FLAG_NAMES = [(P.StatusFlag.DISCOVERABLE, "discoverable"), (P.StatusFlag.CONNECTABLE, "connectable"),
               (P.StatusFlag.PAIRING_MODE, "pairing"), (P.StatusFlag.ACL_CONNECTED, "acl"),
               (P.StatusFlag.RFCOMM_OPEN, "rfcomm"), (P.StatusFlag.CONNECTING, "connecting"),
               (P.StatusFlag.HOST_CONFIRMS, "host-confirms")]


def flags_text(flags: int) -> str:
    names = [n for bit, n in _FLAG_NAMES if flags & bit]
    return "0x%02X[%s]" % (flags, ",".join(names))


_HELLO_FLAG_NAMES = [(P.HELLO_ACK_FLAG_AUTH_REQUIRED, "auth-required"),
                     (P.HELLO_ACK_FLAG_PAIRING_SUPPORTED, "pairing-supported"),
                     (P.HELLO_ACK_FLAG_PAIRING_OPEN, "pairing-window-open"),
                     (P.HELLO_ACK_FLAG_ENCRYPTED, "encrypted")]


def hello_flags_text(flags: int) -> str:
    """HELLO_ACK ``flags`` (section 4.2); reserved bits only show in the hex value."""
    names = [n for bit, n in _HELLO_FLAG_NAMES if flags & bit]
    return "0x%02X[%s]" % (flags, ",".join(names))


def _enum_name(enum_cls, value: int) -> str:
    try:
        return enum_cls(value).name
    except ValueError:
        return str(value)


def direction_text(d: int) -> str:
    return {0: "incoming", 1: "outgoing"}.get(d, str(d))


_COD_MAJOR = {0: "misc", 1: "computer", 2: "phone", 3: "network", 4: "audio/video", 5: "peripheral", 6: "imaging",
              7: "wearable", 8: "toy", 9: "health", 0x1F: "uncategorized"}


def cod_text(cod: int) -> str:
    return "0x%06X (%s)" % (cod, _COD_MAJOR.get((cod >> 8) & 0x1F, "major %d" % ((cod >> 8) & 0x1F)))


def rssi_text(rssi: Optional[int]) -> str:
    return "unknown" if rssi is None else "%d dBm" % rssi


def printable(text: str) -> str:
    """``text`` made safe for a console whose encoding cannot represent every character (printing it must
    not raise: that would kill the client's reader thread when called from an event callback)."""
    enc = getattr(sys.stdout, "encoding", None) or "utf-8"
    return text.encode(enc, errors="backslashreplace").decode(enc, errors="replace")


def format_event(m: P.Message) -> str:
    if isinstance(m, P.InquiryResult):
        return printable("INQUIRY_RESULT %s cod=%s rssi=%s name=%r" % (m.addr, cod_text(m.cod), rssi_text(m.rssi), m.name))
    if isinstance(m, P.InquiryComplete):
        return "INQUIRY_COMPLETE reason=%s bt_status=0x%02X reported=%d dropped=%d" % (
            _enum_name(P.InquiryReason, m.reason), m.bt_status, m.reported, m.dropped)
    if isinstance(m, P.StatusBody):
        return "BRIDGE_READY state=%s flags=%s session=%d" % (_enum_name(P.BtState, m.bt_state),
                                                             flags_text(m.flags), m.session_id)
    if isinstance(m, P.BtStateEvent):
        return "BT_STATE state=%s flags=%s local=%s pairing_remaining=%ds" % (
            _enum_name(P.BtState, m.bt_state), flags_text(m.flags), m.local_addr, m.pairing_remaining_s)
    if isinstance(m, P.AclConnected):
        return "ACL_CONNECTED %s (%s)" % (m.addr, direction_text(m.direction))
    if isinstance(m, P.AclDisconnected):
        return "ACL_DISCONNECTED %s hci_reason=0x%02X" % (m.addr, m.hci_reason)
    if isinstance(m, P.PairingConfirmRequest):
        return "PAIRING_CONFIRM_REQUEST %s numeric=%06d %s" % (
            m.addr, m.numeric_value, "(compare with the phone)" if m.show_numeric else "(Just Works)")
    if isinstance(m, P.PairingComplete):
        return "PAIRING_COMPLETE %s status=0x%02X bonded=%d" % (m.addr, m.status, m.bonded)
    if isinstance(m, P.RfcommOpened):
        return "RFCOMM_OPENED session=%d %s channel=%d %s mtu=%d" % (
            m.session_id, m.addr, m.channel, direction_text(m.direction), m.mtu)
    if isinstance(m, P.RfcommClosed):
        return "RFCOMM_CLOSED session=%d reason=%s hci_reason=0x%02X" % (
            m.session_id, _enum_name(P.CloseReason, m.reason), m.hci_reason)
    if isinstance(m, P.RfcommConnectFailed):
        return "RFCOMM_CONNECT_FAILED %s error=%s bt_status=0x%02X stage=%s" % (
            m.addr, P.error_name(m.error), m.bt_status, {0: "SDP", 1: "RFCOMM"}.get(m.stage, m.stage))
    return repr(m)


def format_status(s: P.StatusBody) -> str:
    lines = [
        "name            %s" % s.name,
        "bt_state        %s" % _enum_name(P.BtState, s.bt_state),
        "flags           %s" % flags_text(s.flags),
        "local_addr      %s" % s.local_addr,
        "bond_count      %d" % s.bond_count,
        "server_channel  %d" % s.server_channel,
        "acl_peer        %s" % s.acl_peer,
        ("rfcomm          session=%d peer=%s channel=%d %s mtu=%d" % (
            s.session_id, s.rfcomm_peer, s.rfcomm_channel, direction_text(s.rfcomm_direction), s.rfcomm_mtu)
         if s.session_id else "rfcomm          no session"),
        "uptime_s        %d" % s.uptime_s,
        "heap            free=%d min=%d" % (s.free_heap, s.min_free_heap),
        "bytes           rx=%d tx=%d dropped=%d" % (s.rx_bytes, s.tx_bytes, s.dropped_bytes),
        "buffers         b2h %d/%d  h2b %d/%d" % (s.b2h_used, s.b2h_capacity, s.h2b_used, s.h2b_capacity),
        "pairing_left_s  %d" % s.pairing_remaining_s,
        "wifi_rssi       %d dBm" % s.wifi_rssi,
    ]
    return "\n".join(lines)


def encryption_text(c: BridgeClient) -> str:
    """Section 4.6 state of a connected client, e.g. for "status" and connect banners."""
    if c.encrypted:
        return "on (ChaCha20-Poly1305, section 4.6)"
    if c.encryption == "off":
        return "off (--encryption off)"
    if c.hello_ack is not None and not c.hello_ack.auth_required:
        return "off (bridge has authentication disabled)"
    if not c.hello_flags:
        return "off (not requested: no PSK)"
    return "off (bridge did not select it: older firmware?)"


def hex_preview(data: bytes, n: int = 32) -> str:
    return data[:n].hex(" ") + (" ..." if len(data) > n else "")


# ---------------------------------------------------------------------------
# Connection helpers
# ---------------------------------------------------------------------------

def resolve_psk(args) -> Optional[str]:
    if args.no_auth or getattr(args, "command", None) == "pair":    # pair: --psk-file is the output file
        return None
    if args.psk:
        return args.psk
    if args.psk_file:
        try:
            with open(args.psk_file, "r", encoding="utf-8-sig") as fh:
                return fh.read().rstrip("\r\n")
        except (OSError, UnicodeDecodeError) as e:
            raise UsageError("cannot read --psk-file %r: %s" % (args.psk_file, e))
    return os.environ.get("EBRIDGE_PSK") or None


BUSY_RETRY_INTERVAL_S = 1.0        # §5.3 / §9.4: retry RFCOMM_CONNECT after a transient BUSY every second


def connect_retrying_busy(c: BridgeClient, addr: str, channel: Optional[int] = None, uuid: Optional[str] = None,
                          deadline: float = 40.0, interval: float = BUSY_RETRY_INTERVAL_S):
    """RFCOMM_CONNECT, retried every ``interval`` s while the answer is BUSY (a previous session may still
    be torn down, section 5.3) until ``deadline`` s have passed.  Returns the last RESPONSE."""
    end = time.monotonic() + deadline
    while True:
        r = c.rfcomm_connect(addr, channel=channel, uuid=uuid)
        if r.status != P.ErrorCode.BUSY or time.monotonic() + interval > end:
            return r
        time.sleep(interval)


class App:
    busy_retry_interval = BUSY_RETRY_INTERVAL_S

    def __init__(self, args):
        self.args = args
        self.psk = resolve_psk(args)
        try:
            self.logger = FrameLogger(args.log, full_payload=args.log_payload) if args.log else None
        except OSError as e:
            raise UsageError("cannot open --log file %r: %s" % (args.log, e))

    def client(self, **kw) -> BridgeClient:
        a = self.args
        kw.setdefault("encryption", a.encryption)
        return BridgeClient(a.host, a.port, self.psk, name="host_test", connect_timeout=a.timeout,
                            request_timeout=a.timeout, logger=self.logger, sndbuf=a.sock_buf, rcvbuf=a.sock_buf,
                            **kw)

    def connect(self, **kw) -> BridgeClient:
        c = self.client(**kw)
        c.connect()
        return c

    def open_session(self, c: BridgeClient, timeout: float = 40.0) -> P.RfcommOpened:
        a = self.args
        if getattr(a, "addr", None):
            uuid = a.uuid or (None if a.channel is not None else P.IAP2_DEVICE_UUID)
            ch = a.channel if uuid is None else None
            resp = connect_retrying_busy(c, a.addr, ch, uuid, deadline=timeout, interval=self.busy_retry_interval)
            if not resp.ok:
                raise CommandFailed("RFCOMM_CONNECT", resp)
            return c.finish_open_session(timeout)
        if getattr(a, "incoming", None) is not None:
            if c.session_id:
                return c.session
            prev_confirms = None                           # None = auto pairing was not enabled
            try:
                if not getattr(a, "no_auto_pairing", False):
                    prev_confirms = self._auto_pairing(c, a.incoming)
                ev = c.wait_event(P.MsgType.RFCOMM_OPENED, a.incoming)
            finally:
                if prev_confirms is not None and not c.closed.is_set():
                    try:
                        r = c.set_pairing_mode(False, prev_confirms)
                        if r.ok:
                            out("pairing mode restored to off")
                        else:
                            out("warning: could not restore pairing mode (%s); it may still be on"
                                % _response_line("SET_PAIRING_MODE", r))
                    except ClientError as e:
                        out("warning: could not restore pairing mode: %s" % e)
            if ev is None:
                raise ClientError("no incoming RFCOMM session within %.0f s" % a.incoming)
            return ev
        raise UsageError("an RFCOMM session is needed: give --addr (with --channel or --uuid) or --incoming SECONDS")

    def _auto_pairing(self, c: BridgeClient, wait_s: float) -> Optional[bool]:
        """With no bonds the peer cannot connect in (pairing refused, HCI 0x18): enable auto-accept pairing
        mode for the wait.  Returns None when nothing was changed, else the HOST_CONFIRMS setting that was in
        effect before (the caller restores pairing mode to off with that setting)."""
        st = c.get_status()
        if st.flags & P.StatusFlag.PAIRING_MODE:
            return None                                    # somebody already enabled it; leave it alone
        if c.list_bonds():
            return None
        prev_confirms = bool(st.flags & P.StatusFlag.HOST_CONFIRMS)
        timeout_s = max(1, min(65535, int(math.ceil(wait_s)) + 5))
        r = c.set_pairing_mode(True, False, timeout_s)
        if not r.ok:
            out("warning: could not enable pairing mode (%s); the peer must already be bonded" % _response_line("SET_PAIRING_MODE", r))
            return None
        out("no bonds: pairing mode enabled (auto-accept, %d s) while waiting for the peer; "
            "use --no-auto-pairing to skip" % timeout_s)
        return prev_confirms

    def close(self):
        if self.logger:
            self.logger.close()


def add_session_args(p: argparse.ArgumentParser) -> None:
    g = p.add_argument_group("RFCOMM session")
    g.add_argument("--addr", help="peer BD_ADDR for RFCOMM_CONNECT")
    x = g.add_mutually_exclusive_group()
    x.add_argument("--channel", type=int, help="RFCOMM server channel (mode 0)")
    x.add_argument("--uuid", help="service UUID for SDP lookup (mode 1; default iAP2 %s)" % P.IAP2_DEVICE_UUID)
    g.add_argument("--incoming", type=float, metavar="SECONDS",
                   help="instead of connecting, wait this long for the peer to connect in")
    g.add_argument("--no-auto-pairing", action="store_true",
                   help="with --incoming: do not enable pairing mode when the bridge has no bonds")


# ---------------------------------------------------------------------------
# Simple commands
# ---------------------------------------------------------------------------

def cmd_status(app: App) -> int:
    c = app.connect()
    try:
        out(format_status(c.get_status()))
        out("hello_flags     %s" % hello_flags_text(c.hello_ack.flags))
        out("encryption      %s" % encryption_text(c))
    finally:
        c.close()
    return 0


def cmd_ping(app: App) -> int:
    c = app.connect()
    try:
        payload = bytes.fromhex(app.args.payload) if app.args.payload else b""
        for i in range(app.args.count):
            rtt = c.ping(payload)
            out("PONG %d: %.1f ms" % (i + 1, rtt * 1000))
    finally:
        c.close()
    return 0


def cmd_monitor(app: App) -> int:
    def on_event(m):
        out("%s %s" % (ts(), format_event(m)))

    def on_data(sid, data):
        out("%s DATA session=%d len=%d %s" % (ts(), sid, len(data), hex_preview(data)))

    c = app.connect(on_event=on_event, on_data=on_data)
    out("%s %s" % (ts(), format_event(c.ready)))
    out(format_status(c.ready))
    out("hello_flags     %s" % hello_flags_text(c.hello_ack.flags))
    out("encryption      %s" % encryption_text(c))
    try:
        deadline = time.monotonic() + app.args.duration if app.args.duration else None
        while not c.closed.wait(0.2):
            if deadline and time.monotonic() > deadline:
                break
    except KeyboardInterrupt:
        pass
    finally:
        c.close()
    if c.error:
        out("bridge closed the session: %s" % c.close_reason)
        return 1
    return 0


EXIT_PAIRED_NOT_SAVED = 3     # pair: pairing succeeded but --psk-file could not be replaced (token in FILE.new)


def _check_writable(path: str) -> None:
    """Fail early (before pairing changes the bridge's token) if ``path`` cannot be written."""
    if os.path.isdir(path):
        raise UsageError("--psk-file %r is a directory" % path)
    directory = os.path.dirname(os.path.abspath(path))
    if not os.path.isdir(directory):
        raise UsageError("cannot write --psk-file %r: directory %r does not exist" % (path, directory))
    if os.path.exists(path) and not os.access(path, os.W_OK):
        # on Windows this catches the read-only attribute, which would make the final os.replace fail
        raise UsageError("cannot write --psk-file %r: the file exists but is not writable" % path)
    try:
        fd, probe = tempfile.mkstemp(prefix=".pair-check-", dir=directory)
        os.close(fd)
        os.remove(probe)
    except OSError as e:
        raise UsageError("cannot write --psk-file %r: %s" % (path, e))


def _write_psk_file(path: str, psk: str) -> None:
    """Write the token atomically (temporary file + rename), readable only by the owner where supported."""
    directory = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(prefix=".pair-", suffix=".tmp", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(psk + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        if os.name != "nt":
            os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


def cmd_pair(app: App) -> int:
    a = app.args
    path = getattr(a, "psk_file", None)
    if not path and not a.show_psk:
        raise UsageError("pair needs --psk-file FILE (where the new access token is written) or --show-psk")
    if path:
        _check_writable(path)
    c = app.client(pair=True)
    failure = None
    try:
        c.connect()
    except HandshakeError as e:
        failure = e
    finally:
        c.close()
    if c.paired_psk is None:
        if isinstance(failure, (PairingError, AuthError)) or (
                failure is not None and failure.code == P.ErrorCode.AUTH_FAILED):
            print("pairing failed: %s" % failure, file=sys.stderr)
            if path:
                print("--psk-file %r was not changed" % path, file=sys.stderr)
            return 1
        raise failure if failure is not None else ClientError("pairing did not complete")
    ack = c.hello_ack
    out("paired with %r (firmware %d.%d.%d)%s" % (
        printable(ack.name), ack.fw_version[0], ack.fw_version[1], ack.fw_version[2],
        ", bridge address %s" % c.ready.local_addr if c.ready is not None else ""))
    if failure is not None:
        print("warning: the bridge accepted the new token but the session then failed: %s" % failure,
              file=sys.stderr)
    rc = 0
    if path:
        try:
            _write_psk_file(path, c.paired_psk)
            out("new access token written to %s" % path)
        except OSError as e:
            # The bridge already switched to the new token; losing it would lock every host out.
            fallback = path + ".new"
            try:
                _write_psk_file(fallback, c.paired_psk)
                print("error: pairing SUCCEEDED but --psk-file %r could not be replaced: %s.  The bridge now only "
                      "accepts the NEW token, which was saved to %r instead: move it over %r (or pass it with "
                      "--psk-file %r)." % (path, e, fallback, path, fallback), file=sys.stderr)
            except OSError as e2:
                print("error: pairing SUCCEEDED but the new token could be saved neither to %r (%s) nor to %r (%s).  "
                      "The bridge now only accepts the NEW token, shown here once so it is not lost: %s"
                      % (path, e, fallback, e2, c.paired_psk), file=sys.stderr)
            rc = EXIT_PAIRED_NOT_SAVED
    if a.show_psk:
        out("access token: %s" % c.paired_psk)
    out("the bridge's previous access token no longer works")
    return rc


def _response_line(name: str, r: P.Response) -> str:
    return "%s -> %s%s" % (name, r.status_name, " (detail 0x%04X)" % r.detail if r.detail else "")


def _confirm_handler(c: BridgeClient, answer: str) -> Callable[[P.Message], None]:
    def on_event(m):
        out("%s %s" % (ts(), format_event(m)))
        if isinstance(m, P.PairingConfirmRequest):
            def reply():
                if answer == "ask":
                    try:
                        text = input("Accept pairing with %s (numeric %06d)? [y/N] " % (m.addr, m.numeric_value))
                    except EOFError:
                        text = ""
                    accept = text.strip().lower() in ("y", "yes")
                else:
                    accept = answer == "accept"
                r = c.pairing_reply(m.addr, accept)
                out(_response_line("PAIRING_REPLY %s %s" % (m.addr, "accept" if accept else "reject"), r))
            threading.Thread(target=reply, daemon=True).start()
    return on_event


def cmd_pairing(app: App) -> int:
    a = app.args
    enable = a.state == "on"
    holder = {}
    ended = threading.Event()
    stay = enable and (a.host_confirm or a.wait)
    turned_on = False

    def on_event(m):
        holder["h"](m)
        if isinstance(m, P.BtStateEvent) and not m.flags & P.StatusFlag.PAIRING_MODE:
            ended.set()

    c = app.client(on_event=on_event)
    holder["h"] = _confirm_handler(c, a.answer)
    c.connect()
    try:
        r = c.set_pairing_mode(enable, a.host_confirm, a.timeout_s)
        out(_response_line("SET_PAIRING_MODE", r))
        if not r.ok:
            return 1
        turned_on = enable
        if stay:
            out("waiting for pairing events (Ctrl-C to stop; %s)" % (
                "pairing mode is turned off on exit" if a.host_confirm else "pairing mode stays as configured"))
            try:
                while not c.closed.wait(0.2):
                    if ended.is_set():
                        out("pairing mode ended")
                        break
            except KeyboardInterrupt:
                pass
        return 0
    finally:
        if turned_on and a.host_confirm and not ended.is_set() and not c.closed.is_set():
            # Without this host the bridge would auto-accept pairing requests (the opposite of --host-confirm).
            try:
                r = c.set_pairing_mode(False)
                out("pairing mode turned off on exit (--host-confirm): %s" % _response_line("SET_PAIRING_MODE", r))
            except ClientError as e:
                out("warning: could not turn pairing mode off on exit: %s" % e)
        c.close()


def cmd_scan(app: App) -> int:
    """INQUIRY_START, print every INQUIRY_RESULT as it arrives and the INQUIRY_COMPLETE summary (§5.11)."""
    seconds = app.args.duration_s
    max_s = P.INQUIRY_DURATION_MAX * P.INQUIRY_UNIT_S
    if not 0 < seconds <= max_s:
        raise UsageError("--duration-s must be greater than 0 and at most %.1f" % max_s)
    duration = max(P.INQUIRY_DURATION_MIN, min(P.INQUIRY_DURATION_MAX, int(math.ceil(seconds / P.INQUIRY_UNIT_S - 1e-9))))
    results = []
    seen = set()

    def on_event(m):
        if isinstance(m, P.InquiryResult):
            results.append(m)
            update = m.addr in seen
            seen.add(m.addr)
            out("%s%s %-17s cod=%s rssi=%s name=%s" % ("name update: " if update else "", ts(), m.addr,
                                                        cod_text(m.cod), rssi_text(m.rssi),
                                                        printable(repr(m.name) if m.name else "(none)")))

    c = app.connect(on_event=on_event)
    complete = None
    try:
        r = c.inquiry_start(duration)
        if r.status == P.ErrorCode.UNSUPPORTED:
            out("INQUIRY_START -> UNSUPPORTED: this bridge firmware does not support scanning (it predates "
                "INQUIRY_START, protocol section 5.11); update the firmware or give the phone address explicitly")
            return 1
        if r.status == P.ErrorCode.BUSY:
            out("INQUIRY_START -> BUSY: an RFCOMM session or connection attempt is active, or a scan is already running")
            return 1
        if not r.ok:
            out(_response_line("INQUIRY_START", r))
            return 1
        out("scanning for about %.1f s (duration %d x 1.28 s); the iPhone must be unlocked and showing "
            "Settings > Bluetooth (Ctrl-C to stop)" % (duration * P.INQUIRY_UNIT_S, duration))
        deadline = time.monotonic() + duration * P.INQUIRY_UNIT_S + 10.0
        try:
            while complete is None:
                complete = c.wait_inquiry_complete(0.2)
                if complete is None and (c.closed.is_set() or time.monotonic() > deadline):
                    break
        except KeyboardInterrupt:
            out("stopping the scan")
            try:
                rc = c.inquiry_cancel()
                if rc.ok:
                    complete = c.wait_inquiry_complete(8.0)
                elif rc.status != P.ErrorCode.NOT_CONNECTED:
                    out(_response_line("INQUIRY_CANCEL", rc))
                else:                                          # finished on its own just before the cancel
                    complete = c.wait_inquiry_complete(1.0)
            except (KeyboardInterrupt, ClientError) as e:
                out("could not stop the scan cleanly: %s" % (e or "interrupted"))
        if complete is None:
            out("error: no INQUIRY_COMPLETE received (%s)" % (c.close_reason or "timed out"))
            return 1
        out("scan %s: %d result(s) reported for %d distinct device(s), dropped=%d, bt_status=0x%02X" % (
            {P.InquiryReason.TIMEOUT: "finished", P.InquiryReason.CANCELLED: "cancelled",
             P.InquiryReason.ABORTED: "aborted by the bridge"}.get(complete.reason, "ended (reason %d)" % complete.reason),
            complete.reported, len(seen), complete.dropped, complete.bt_status))
        if complete.dropped:
            out("warning: %d result(s) were not reported (bridge event queue full or device limit reached)" % complete.dropped)
        return 1 if complete.reason == P.InquiryReason.ABORTED else 0
    finally:
        c.close()


def cmd_connectable(app: App) -> int:
    c = app.connect()
    try:
        r = c.set_connectable(app.args.state == "on")
        out(_response_line("SET_CONNECTABLE", r))
        return 0 if r.ok else 1
    finally:
        c.close()


def cmd_bonds(app: App) -> int:
    a = app.args
    c = app.connect()
    try:
        if a.action == "list":
            bonds = c.list_bonds()
            for b in bonds:
                out("%s link_key_type=0x%02X" % (b.addr, b.link_key_type))
            out("%d bond(s)" % len(bonds))
            return 0
        if a.action == "delete":
            if not a.addr:
                raise UsageError("bonds delete needs ADDR")
            r = c.delete_bond(a.addr)
            out(_response_line("DELETE_BOND", r))
        else:
            r = c.clear_bonds()
            out(_response_line("CLEAR_BONDS", r))
        return 0 if r.ok else 1
    finally:
        c.close()


def cmd_rfcomm(app: App) -> int:
    a = app.args

    def on_data(sid, data):
        out("%s DATA session=%d len=%d %s" % (ts(), sid, len(data), hex_preview(data)))

    c = app.connect(on_data=on_data if a.action == "connect" and a.hold else None)
    try:
        if a.action == "disconnect":
            r = c.rfcomm_disconnect(a.session)
            out(_response_line("RFCOMM_DISCONNECT", r))
            return 0 if r.ok else 1
        if not a.addr:
            raise UsageError("rfcomm connect needs --addr")
        try:
            opened = app.open_session(c)
        except ClientError as e:
            out(str(e))
            return 1
        out(format_event(opened))
        if a.hold:
            out("holding the session (Ctrl-C to close); incoming data is printed")
            try:
                while not c.closed.wait(0.2):
                    ev = c.wait_event(P.MsgType.RFCOMM_CLOSED, 0)
                    if ev is not None:
                        out(format_event(ev))
                        break
            except KeyboardInterrupt:
                pass
            if c.closed.is_set():
                out("bridge closed the session: %s" % c.close_reason)
                return 1
        else:
            out("note: the session closes when this host session ends (protocol section 9.3)")
        return 0
    finally:
        c.close()


def cmd_bt_disconnect(app: App) -> int:
    c = app.connect()
    try:
        r = c.bt_disconnect(app.args.addr)
        out(_response_line("BT_DISCONNECT", r))
        return 0 if r.ok else 1
    finally:
        c.close()


def _open_sink(path: Optional[str]):
    return open(path, "ab") if path else None


def delivery_timeout(n: int) -> float:
    """Time allowed for ``n`` queued bytes to drain from the bridge towards the RFCOMM peer (assumes >= 5 KB/s)."""
    return 15.0 + n / 5000.0


def wait_delivered(c: BridgeClient, base_tx: int, n: int, timeout: float):
    """Poll GET_STATUS until the host->bridge buffer is empty and tx_bytes advanced by ``n`` (mod 2^32) since
    ``base_tx`` (section 9.3: buffered data is discarded when the host session ends).  The status request is
    queued behind the buffered data (section 8.4), so it gets the whole remaining time as its timeout.
    Returns (ok, confirmed_bytes, reason)."""
    end = time.monotonic() + timeout
    confirmed = 0
    while True:
        remaining = end - time.monotonic()
        if remaining <= 0:
            return False, confirmed, "timeout after %.0f s" % timeout
        try:
            st = c.command(P.GetStatus(), timeout=remaining, check=True).status_body()
        except ClientError as e:
            return False, confirmed, str(e)
        confirmed = min(n, (st.tx_bytes - base_tx) & 0xFFFFFFFF)
        if st.h2b_used == 0 and confirmed >= n:
            return True, n, ""
        if not st.session_id:
            return False, confirmed, "RFCOMM session closed"
        time.sleep(0.1)


def cmd_send(app: App) -> int:
    a = app.args
    if a.hex is None and a.file is None:
        raise UsageError("send needs --hex or --file")
    data = bytes.fromhex(a.hex) if a.hex is not None else open(a.file, "rb").read()
    sink = _open_sink(a.save)
    received = [0]

    def on_data(sid, chunk):
        received[0] += len(chunk)
        if sink:
            sink.write(chunk)
        if not a.quiet:
            out("%s RX session=%d len=%d %s" % (ts(), sid, len(chunk), hex_preview(chunk)))

    c = app.connect(on_data=on_data)
    try:
        try:
            opened = app.open_session(c)
        except ClientError as e:
            out(str(e))
            return 1
        out(format_event(opened))
        base_tx = c.get_status().tx_bytes
        t0 = time.monotonic()
        c.send_data(data)
        out("queued %d bytes to the bridge in %.3f s; waiting for delivery to RFCOMM" % (
            len(data), time.monotonic() - t0))
        ok, confirmed, why = wait_delivered(c, base_tx, len(data), delivery_timeout(len(data)))
        if not ok:
            print("error: only %d of %d bytes confirmed delivered to RFCOMM (%s); the bridge discards "
                  "undelivered data when this host session ends" % (confirmed, len(data), why), file=sys.stderr)
            return 1
        out("sent %d bytes, delivery to RFCOMM confirmed after %.3f s" % (len(data), time.monotonic() - t0))
        if a.wait:
            end = time.monotonic() + a.wait
            while time.monotonic() < end and not c.closed.is_set() and c.session_id:
                time.sleep(0.05)
            out("received %d bytes" % received[0])
        return 0
    finally:
        c.close()
        if sink:
            sink.close()


def cmd_recv(app: App) -> int:
    a = app.args
    sink = _open_sink(a.save)
    total = [0]

    def on_data(sid, chunk):
        total[0] += len(chunk)
        if sink:
            sink.write(chunk)
        if not a.quiet:
            out("%s RX session=%d len=%d %s" % (ts(), sid, len(chunk), chunk.hex(" ") if a.full else hex_preview(chunk)))

    c = app.connect(on_data=on_data)
    try:
        try:
            opened = app.open_session(c)
        except ClientError as e:
            out(str(e))
            return 1
        out(format_event(opened))
        end = time.monotonic() + a.duration if a.duration else None
        try:
            while not c.closed.wait(0.2):
                ev = c.wait_event(P.MsgType.RFCOMM_CLOSED, 0)
                if ev is not None:
                    out(format_event(ev))
                    break
                if end and time.monotonic() > end:
                    break
        except KeyboardInterrupt:
            pass
        out("received %d bytes" % total[0])
        if c.closed.is_set():
            out("bridge closed the session: %s" % c.close_reason)
            return 1
        return 0
    finally:
        c.close()
        if sink:
            sink.close()


# ---------------------------------------------------------------------------
# Interactive shell
# ---------------------------------------------------------------------------

SHELL_HELP = """\
  status | ping | events
  pairing on [TIMEOUT_S] [confirm] | pairing off
  accept ADDR | reject ADDR              answer a PAIRING_CONFIRM_REQUEST
  connectable on|off
  bonds | bonds delete ADDR | bonds clear
  connect ADDR [CHANNEL|UUID]            RFCOMM_CONNECT (default UUID: iAP2)
  disconnect [SESSION_ID]                RFCOMM_DISCONNECT
  btdisc [ADDR]                          BT_DISCONNECT
  send HEX | sendtext TEXT | sendfile PATH
  print on|off                           print received data (default on)
  save PATH | save off                   append received data to a file
  quit"""


def cmd_shell(app: App) -> int:
    state = {"print": True, "sink": None}

    def on_event(m):
        out("\n%s %s" % (ts(), format_event(m)))
        if isinstance(m, P.PairingConfirmRequest):
            out("   -> answer with 'accept %s' or 'reject %s'" % (m.addr, m.addr))

    def on_data(sid, data):
        if state["sink"]:
            state["sink"].write(data)
            state["sink"].flush()
        if state["print"]:
            out("\n%s RX session=%d len=%d %s" % (ts(), sid, len(data), hex_preview(data, 48)))

    c = app.connect(on_event=on_event, on_data=on_data)
    out("connected: " + format_event(c.ready))
    out("encryption: " + encryption_text(c))
    out("type 'help' for commands")
    try:
        while not c.closed.is_set():
            try:
                line = input("bridge> ")
            except EOFError:
                break
            try:
                words = shlex.split(line)
            except ValueError as e:
                out("parse error: %s" % e)
                continue
            if not words:
                continue
            cmd, rest = words[0].lower(), words[1:]
            try:
                if cmd in ("quit", "exit"):
                    break
                elif cmd == "help":
                    out(SHELL_HELP)
                elif cmd == "status":
                    out(format_status(c.get_status()))
                elif cmd == "ping":
                    out("PONG %.1f ms" % (c.ping() * 1000))
                elif cmd == "events":
                    for m in c.events(clear=True):
                        out(format_event(m))
                elif cmd == "pairing" and rest:
                    if rest[0] == "on":
                        timeout = int(rest[1]) if len(rest) > 1 and rest[1].isdigit() else 0
                        out(_response_line("SET_PAIRING_MODE", c.set_pairing_mode(True, "confirm" in rest, timeout)))
                    else:
                        out(_response_line("SET_PAIRING_MODE", c.set_pairing_mode(False)))
                elif cmd in ("accept", "reject") and rest:
                    out(_response_line("PAIRING_REPLY", c.pairing_reply(rest[0], cmd == "accept")))
                elif cmd == "connectable" and rest:
                    out(_response_line("SET_CONNECTABLE", c.set_connectable(rest[0] == "on")))
                elif cmd == "bonds":
                    if not rest:
                        for b in c.list_bonds():
                            out("%s link_key_type=0x%02X" % (b.addr, b.link_key_type))
                    elif rest[0] == "delete" and len(rest) > 1:
                        out(_response_line("DELETE_BOND", c.delete_bond(rest[1])))
                    elif rest[0] == "clear":
                        out(_response_line("CLEAR_BONDS", c.clear_bonds()))
                elif cmd == "connect" and rest:
                    target = rest[1] if len(rest) > 1 else P.IAP2_DEVICE_UUID
                    if target.isdigit():
                        r = connect_retrying_busy(c, rest[0], channel=int(target), interval=app.busy_retry_interval)
                    else:
                        r = connect_retrying_busy(c, rest[0], uuid=target, interval=app.busy_retry_interval)
                    out(_response_line("RFCOMM_CONNECT", r))
                elif cmd == "disconnect":
                    out(_response_line("RFCOMM_DISCONNECT", c.rfcomm_disconnect(int(rest[0]) if rest else 0)))
                elif cmd == "btdisc":
                    out(_response_line("BT_DISCONNECT", c.bt_disconnect(rest[0] if rest else None)))
                elif cmd in ("send", "sendtext", "sendfile") and rest:
                    if cmd == "send":
                        data = bytes.fromhex("".join(rest))
                    elif cmd == "sendtext":
                        data = " ".join(rest).encode("utf-8")
                    else:
                        data = open(rest[0], "rb").read()
                    c.send_data(data)
                    out("sent %d bytes on session %d" % (len(data), c.session_id))
                elif cmd == "print" and rest:
                    state["print"] = rest[0] == "on"
                elif cmd == "save" and rest:
                    if state["sink"]:
                        state["sink"].close()
                        state["sink"] = None
                    if rest[0] != "off":
                        state["sink"] = open(rest[0], "ab")
                else:
                    out("unknown command; type 'help'")
            except (ClientError, ValueError, OSError) as e:
                out("error: %s" % e)
    except KeyboardInterrupt:
        pass
    finally:
        dropped = c.closed.is_set()            # before our own close(): True = the bridge dropped the session
        c.close()
        if state["sink"]:
            state["sink"].close()
    if dropped:
        out("connection closed: %s" % c.close_reason)
        return 1
    return 0


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def check(cond: bool, msg: str) -> None:
    if not cond:
        raise TestFailure(msg)


def compare(expected: bytes, got: bytes, what: str) -> None:
    if expected == got:
        return
    n = min(len(expected), len(got))
    i = next((k for k in range(n) if expected[k] != got[k]), n)
    raise TestFailure("%s: %d bytes expected, %d received, first difference at byte %d" % (
        what, len(expected), len(got), i))


class TestCtx:
    def __init__(self, app: App):
        self.app = app
        self.args = app.args
        self.clients: List[BridgeClient] = []

    def connect(self, **kw) -> BridgeClient:
        c = self.app.connect(**kw)
        self.clients.append(c)
        return c

    def session(self, c: BridgeClient) -> P.RfcommOpened:
        try:
            return self.app.open_session(c)
        except ClientError as e:
            raise TestFailure("cannot open RFCOMM session: %s" % e)

    def note(self, text: str) -> None:
        if self.args.verbose:
            out("    " + text)

    def cleanup(self) -> None:
        for c in self.clients:
            c.close()
        self.clients.clear()

    def echo_timeout(self, n: int) -> float:
        return 15.0 + n / 20000.0

    def echo(self, c: BridgeClient, data: bytes, chunk: Optional[int] = None) -> bytes:
        errors = []

        def sender():
            try:
                c.send_data(data, chunk=chunk)
            except ClientError as e:
                errors.append(e)

        t = threading.Thread(target=sender, daemon=True)
        t.start()
        try:
            got = c.read_exact(len(data), self.echo_timeout(len(data)))
        except DataTimeout as e:
            raise TestFailure("echo incomplete: %s" % e)
        t.join(10)
        if errors:
            raise TestFailure("send failed: %s" % errors[0])
        return got

    def expect_no_extra(self, c: BridgeClient, what: str, grace: float = 0.5) -> None:
        """After the last expected byte: nothing more may arrive within ``grace`` seconds."""
        end = time.monotonic() + grace
        extra = 0
        while True:
            remaining = end - time.monotonic()
            if remaining <= 0:
                break
            d = c.read_data(65536, remaining)
            if not d:
                break
            extra += len(d)
        check(extra == 0, "%s: %d unexpected extra byte(s) received after the expected data" % (what, extra))

    def raw_expect_error(self, data: bytes, code: int, what: str) -> P.ErrorMsg:
        """Open a raw TCP connection, send bytes, expect ERROR(code) followed by connection close."""
        a = self.args
        s = socket.create_connection((a.host, a.port), timeout=a.timeout)
        try:
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            s.sendall(data)
            parser = P.FrameParser()
            deadline = time.monotonic() + 8.0
            err = None
            eof = False
            while time.monotonic() < deadline:
                try:
                    chunk = s.recv(65536)
                except socket.timeout:
                    continue
                except OSError:
                    chunk = b""
                if not chunk:
                    eof = True
                    break
                for f in parser.feed(chunk):
                    if f.type == P.MsgType.ERROR and err is None:
                        err = P.ErrorMsg.decode(f.payload)
            check(err is not None, "%s: connection closed without ERROR" % what)
            check(err.code == code, "%s: expected ERROR %s, got %s" % (what, P.error_name(code), err.code_name))
            check(eof, "%s: connection not closed after the ERROR" % what)
            return err
        finally:
            s.close()


def _hello(min_v=1, max_v=1, name="host_test") -> bytes:
    return P.Hello(min_v, max_v, os.urandom(16), name).frame()


def test_bad_frames(ctx: TestCtx) -> str:
    results = []
    # --- before / during the handshake
    ctx.raw_expect_error(P.encode_frame(P.MsgType.PING, 1, b"x"), P.ErrorCode.UNEXPECTED_MESSAGE, "PING before HELLO")
    ctx.raw_expect_error(P.Auth(bytes(32)).frame(), P.ErrorCode.UNEXPECTED_MESSAGE, "AUTH before HELLO")
    bad = bytearray(_hello())
    bad[8:12] = b"XXXX"
    ctx.raw_expect_error(bytes(bad), P.ErrorCode.UNEXPECTED_MESSAGE, "HELLO with bad magic")
    ctx.raw_expect_error(P.encode_frame(P.MsgType.HELLO, 0, b"EBRG\x01\x01"), P.ErrorCode.UNEXPECTED_MESSAGE,
                         "short HELLO")
    err = ctx.raw_expect_error(_hello(2, 3), P.ErrorCode.UNSUPPORTED_VERSION, "HELLO versions 2..3")
    lo, hi = err.detail >> 8, err.detail & 0xFF
    check(lo <= hi and lo >= 1 and not (lo <= 3 and hi >= 2),
          "UNSUPPORTED_VERSION detail 0x%04X is not a disjoint min<<8|max range" % err.detail)
    ctx.raw_expect_error(P.encode_header(P.MsgType.HELLO, 0, 4097), P.ErrorCode.FRAME_TOO_LARGE,
                         "oversize frame before HELLO")
    results.append("handshake errors ok (versions: bridge supports %d..%d)" % (lo, hi))
    # --- wrong PSK
    if ctx.app.psk is not None:
        c = ctx.app.client()
        c.psk = ctx.app.psk + "-wrong"
        try:
            c.connect()
            c.close()
            raise TestFailure("connection with a wrong PSK was accepted")
        except HandshakeError as e:
            check(e.code == P.ErrorCode.AUTH_FAILED, "wrong PSK: expected AUTH_FAILED, got %s" % e)
        results.append("wrong PSK -> AUTH_FAILED")
    else:
        results.append("wrong-PSK check skipped (no PSK configured)")
    # --- after READY: unknown types, short bodies, stale data
    c = ctx.connect(record_frames=True)
    p = c.alloc_request()
    c.send_frame(0x3E, p.id, b"\x01\x02")
    r = c.wait_pending(p)
    check(r.status == P.ErrorCode.UNSUPPORTED, "unknown command 0x3E: expected UNSUPPORTED, got %s" % r.status_name)

    def responses():
        return sum(1 for d, typ, _, _ in list(c.frames) if d == "RX" and typ == P.MsgType.RESPONSE)

    responses_before = responses()
    c.send_frame(0x3E, 0, b"")            # command range, id 0 -> ignored
    c.send_frame(0x7F, 9, b"abc")          # outside command range -> ignored
    c.send_frame(0x11, 0, b"")
    c.ping(b"still-alive")                 # the PONG arrives after any (wrongly) generated RESPONSE
    check(responses() == responses_before, "frames that must be ignored were answered with %d RESPONSE frame(s)"
          % (responses() - responses_before))
    for msg_type, body in ((P.MsgType.RFCOMM_CONNECT, b"\xaa\xbb\xcc"), (P.MsgType.SET_PAIRING_MODE, b"\x00"),
                           (P.MsgType.PAIRING_REPLY, b"\x00\x01"), (P.MsgType.RFCOMM_DISCONNECT, b"\x00"),
                           (P.MsgType.DELETE_BOND, b"\x01\x02\x03")):
        r = c.request(msg_type, body)
        check(r.status == P.ErrorCode.INVALID_PARAM, "short %s: expected INVALID_PARAM, got %s"
              % (P.type_name(msg_type), r.status_name))
    before = c.get_status().dropped_bytes
    stale = 0xFFFE if c.session_id != 0xFFFE else 0xFFFD
    c.send_data(b"stale-data-123", session_id=stale)
    after = c.get_status().dropped_bytes
    check((after - before) & 0xFFFFFFFF == 14, "stale DATA: dropped_bytes grew by %d, expected 14" % (after - before))
    results.append("UNSUPPORTED / ignore / INVALID_PARAM / stale DATA ok")
    # --- fatal framing errors after READY
    c.send_raw(b"XB" + bytes(6))
    check(c.wait_closed(5), "bad magic: connection not closed")
    check(c.error is not None and c.error.code == P.ErrorCode.BAD_MAGIC,
          "bad magic: expected ERROR BAD_MAGIC, got %s" % (c.error.code_name if c.error else "no ERROR"))
    c = ctx.connect()
    c.send_raw(P.encode_header(P.MsgType.DATA, 1, 4097))
    check(c.wait_closed(5), "oversize frame: connection not closed")
    check(c.error is not None and c.error.code == P.ErrorCode.FRAME_TOO_LARGE,
          "oversize: expected FRAME_TOO_LARGE, got %s" % (c.error.code_name if c.error else "no ERROR"))
    results.append("BAD_MAGIC / FRAME_TOO_LARGE after READY ok%s" % (" (encrypted session)" if c.encrypted else ""))
    # --- section 4.6: an unsealed frame on an encrypted session (framing errors above come first, then the tag)
    c = ctx.connect()
    if c.encrypted:
        c.send_raw(P.encode_frame(P.MsgType.PING, 1, b"not sealed, 16+ bytes"[:16]))
        check(c.wait_closed(5), "unsealed frame: connection not closed")
        check(c.error is not None and c.error.code == P.ErrorCode.DECRYPT_FAILED,
              "unsealed frame: expected DECRYPT_FAILED, got %s" % (c.error.code_name if c.error else "no ERROR"))
        results.append("unsealed frame -> DECRYPT_FAILED")
    else:
        c.close()
        results.append("DECRYPT_FAILED check skipped (session not encrypted)")
    return "; ".join(results)


INTEGRITY_PATTERNS = [
    ("zeros", bytes(1500)),
    ("ones", b"\xff" * 1500),
    ("ramp", bytes(range(256)) * 8),
    ("alternating", b"\x55\xaa" * 1000),
    ("frame lookalikes", P.encode_frame(P.MsgType.DATA, 1, b"EB") * 200),
    ("magic", b"EBRG" * 600),
    ("single 0x45", b"\x45"),
    ("single 0x00", b"\x00"),
    ("exactly 1024", bytes((i * 7) & 0xFF for i in range(1024))),
    ("exactly 4096", bytes((i * 13 + 5) & 0xFF for i in range(4096))),
]


def test_integrity(ctx: TestCtx) -> str:
    c = ctx.connect()
    ctx.session(c)
    total = 0
    for name, data in INTEGRITY_PATTERNS:
        compare(data, ctx.echo(c, data), "pattern %r" % name)
        total += len(data)
    blob = b"".join(d for _, d in INTEGRITY_PATTERNS)
    compare(blob, ctx.echo(c, blob), "all patterns back-to-back")
    ctx.expect_no_extra(c, "integrity")
    total += len(blob)
    return "%d patterns, %d bytes echoed byte-exact" % (len(INTEGRITY_PATTERNS) + 1, total)


def test_random(ctx: TestCtx) -> str:
    seed = ctx.args.seed if ctx.args.seed is not None else random.randrange(1 << 30)
    rng = random.Random(seed)
    c = ctx.connect(record_frames=True)
    ctx.session(c)
    sizes = [1, 2, 1023, 1024, 1025, 2048, 4095, 4096] + [rng.randint(1, 4096) for _ in range(ctx.args.count)]
    rng.shuffle(sizes)
    payloads = [rng.randbytes(n) for n in sizes]
    errors = []

    def sender():
        try:
            for p in payloads:
                c.send_data(p, chunk=len(p))          # one DATA frame per payload
        except ClientError as e:
            errors.append(e)

    expected = b"".join(payloads)
    t = threading.Thread(target=sender, daemon=True)
    t.start()
    try:
        got = c.read_exact(len(expected), ctx.echo_timeout(len(expected)))
    except DataTimeout as e:
        raise TestFailure("seed %d: echo incomplete: %s" % (seed, e))
    t.join(10)
    check(not errors, "send failed: %s" % (errors[0] if errors else ""))
    compare(expected, got, "seed %d" % seed)
    ctx.expect_no_extra(c, "seed %d" % seed)
    rx_sizes = [n for d, typ, _, n in c.frames if d == "RX" and typ == P.MsgType.DATA]
    check(max(rx_sizes) <= P.BRIDGE_DATA_EMIT_MAX,
          "bridge sent a DATA frame of %d bytes (limit %d)" % (max(rx_sizes), P.BRIDGE_DATA_EMIT_MAX))
    return "seed %d: %d payloads (1..4096 bytes), %d bytes byte-exact; %d DATA frames received, largest %d" % (
        seed, len(payloads), len(expected), len(rx_sizes), max(rx_sizes))


def _fragmentation_round(ctx: TestCtx, c: BridgeClient, one_byte: bool) -> tuple:
    # The largest frame is the session's limit: 4096, or 4080 on an encrypted session (section 4.6).
    sizes = [1, 5, 100, 1024, 1500, c.max_payload, 3]
    blob = bytearray()
    pings, data = [], bytearray()
    status_req = c.alloc_request(P.MsgType.GET_STATUS)
    for i, n in enumerate(sizes):
        payload = bytes(((i * 31 + k) * 7) & 0xFF for k in range(n))
        blob += P.encode_frame(P.MsgType.DATA, c.session_id, payload)
        data += payload
        p = c.alloc_request(P.MsgType.PING)
        pp = b"frag-%d" % i
        pings.append((p, pp))
        blob += P.encode_frame(P.MsgType.PING, p.id, pp)
        if i == 2:
            blob += P.encode_frame(P.MsgType.GET_STATUS, status_req.id)
    reader = {}

    def read():
        try:
            reader["data"] = c.read_exact(len(data), ctx.echo_timeout(len(data)) + 30)
        except DataTimeout as e:
            reader["error"] = e

    t = threading.Thread(target=read, daemon=True)
    t.start()
    # Plaintext frames built by hand; on an encrypted session they are sealed in order first (seal=True), then the
    # wire bytes are written 1 byte per write or in one write - the bridge's reassembly is what is tested.
    c.send_raw(bytes(blob), chunk_size=1 if one_byte else None, seal=True)
    pong_payloads = [c.wait_pending(p, 30) for p, _ in pings]
    status = c.wait_pending(status_req, 30)
    t.join(60)
    if "error" in reader:
        raise TestFailure("%s: %s" % ("1-byte writes" if one_byte else "coalesced", reader["error"]))
    check(pong_payloads == [pp for _, pp in pings], "PONG payloads differ")
    return bytes(data), reader["data"], tuple(pong_payloads), status.status, len(blob)


def test_fragmentation(ctx: TestCtx) -> str:
    c = ctx.connect()
    ctx.session(c)
    a = _fragmentation_round(ctx, c, one_byte=True)
    b = _fragmentation_round(ctx, c, one_byte=False)
    compare(a[0], a[1], "1-byte writes")
    compare(b[0], b[1], "coalesced write")
    ctx.expect_no_extra(c, "fragmentation")
    check(a[1:4] == b[1:4], "results of 1-byte writes and the coalesced write differ")
    check(a[3] == P.ErrorCode.OK, "GET_STATUS inside the stream failed")
    return "%d-byte frame stream: 1 byte per write == single write (echo, %d PONGs, RESPONSE)" % (a[4], len(a[2]))


def test_stream(ctx: TestCtx) -> str:
    a = ctx.args
    c = ctx.connect()
    ctx.session(c)
    mode = a.stream_mode
    limit = a.bytes or 0
    duration = a.duration
    sent = [0]
    errors = []
    stop = threading.Event()
    t_start = time.monotonic()

    def sender():
        off = 0
        try:
            while not stop.is_set() and time.monotonic() - t_start < duration and (not limit or off < limit):
                n = 16384 if not limit else min(16384, limit - off)
                c.send_data(P.pattern_bytes(off, n))
                off += n
                sent[0] = off
        except ClientError as e:
            errors.append(e)

    st = threading.Thread(target=sender, daemon=True)
    if mode in ("echo", "tx"):
        st.start()
    rx_off = 0
    crc = 0
    next_report = time.monotonic() + 1.0
    try:
        while True:
            now = time.monotonic()
            if now >= next_report and not a.quiet:
                el = now - t_start
                out("    t=%5.1fs tx=%d rx=%d (%.1f KB/s rx)" % (el, sent[0], rx_off, rx_off / el / 1024))
                next_report = now + 1.0
            if mode == "tx":
                st.join(0.2)
                if not st.is_alive():
                    break
                continue
            if mode == "rx" and (now - t_start >= duration or (limit and rx_off >= limit)):
                break
            if mode == "echo":
                if not st.is_alive() and rx_off >= sent[0]:
                    break
                if now - t_start >= duration + ctx.echo_timeout(0):
                    raise TestFailure("echo stalled: sent %d, received %d" % (sent[0], rx_off))
            chunk = c.read_data(65536, 0.5)
            if not chunk:
                if c.closed.is_set():
                    raise TestFailure("connection closed: %s" % c.close_reason)
                if not c.session_id:
                    raise TestFailure("RFCOMM session closed during the stream")
                continue
            exp = P.pattern_bytes(rx_off, len(chunk))
            if chunk != exp:
                compare(exp, chunk, "stream at offset %d" % rx_off)
            crc = zlib.crc32(chunk, crc)
            rx_off += len(chunk)
    finally:
        stop.set()
    check(not errors, "send failed: %s" % (errors[0] if errors else ""))
    if mode in ("rx", "echo"):
        check(rx_off > 0, "no data received")
        if limit:
            check(rx_off >= limit, "received only %d of the %d requested bytes" % (rx_off, limit))
    if mode == "echo":
        check(sent[0] > 0, "nothing was sent")
    elapsed = time.monotonic() - t_start
    # The final PING's PONG queues behind any DATA the peer is still sending (rx / bidirectional modes), so keep
    # consuming (and verifying) received data until the PONG arrives; otherwise the client's receive buffering
    # fills, its reader blocks and the PONG never comes.  Bytes drained here are verified but not counted in the
    # reported figures (those cover everything up to the cut-off).
    ping_res = []

    def pinger():
        try:
            # Queued behind everything still buffered host->bridge (section 8.4): scale the timeout to the backlog.
            c.ping(timeout=ctx.echo_timeout(max(sent[0], rx_off)))
        except Exception as e:  # noqa: BLE001 - re-raised below
            ping_res.append(e)

    pt = threading.Thread(target=pinger, daemon=True)
    pt.start()
    drain_off = rx_off
    while True:
        alive = pt.is_alive()
        chunk = c.read_data(65536, 0.05 if alive else 0)
        if chunk:
            if mode != "tx":
                exp = P.pattern_bytes(drain_off, len(chunk))
                if chunk != exp:
                    compare(exp, chunk, "stream at offset %d (after cut-off)" % drain_off)
                drain_off += len(chunk)
        elif not alive:
            break
    if ping_res:
        raise ping_res[0]
    check(c.session_id != 0, "RFCOMM session did not survive the stream")
    if mode == "tx":
        return "sent %d bytes in %.1f s (%.1f KB/s); verify on the peer" % (sent[0], elapsed, sent[0] / elapsed / 1024)
    return "%s: %d bytes verified in %.1f s (%.1f KB/s), crc32 %08x" % (
        mode, rx_off, elapsed, rx_off / elapsed / 1024, crc)


def test_backpressure(ctx: TestCtx) -> str:
    a = ctx.args
    n = a.bp_bytes
    c = ctx.connect()
    opened = ctx.session(c)
    # 1) Host -> Bridge flood while echo is read concurrently.
    data = P.pattern_bytes(0, n)
    t0 = time.monotonic()
    compare(data, ctx.echo(c, data), "flood")
    t_flood = time.monotonic() - t0
    c.ping()
    st = c.get_status()
    check(st.session_id == opened.session_id, "session did not survive the flood")
    # 2) Stop reading while the peer keeps sending back; then resume.
    data2 = P.pattern_bytes(n, n)
    progress = {"sent": 0}
    errors = []

    def sender():
        try:
            for i in range(0, len(data2), 4096):
                c.send_data(data2[i:i + 4096])
                progress["sent"] = i + len(data2[i:i + 4096])
        except ClientError as e:
            errors.append(e)

    c.pause_reading()
    t = threading.Thread(target=sender, daemon=True)
    t.start()
    time.sleep(a.bp_pause)
    sent_while_paused = progress["sent"]
    c.resume_reading()
    try:
        got = c.read_exact(len(data2), ctx.echo_timeout(len(data2)))
    except DataTimeout as e:
        raise TestFailure("after resuming: %s" % e)
    t.join(10)
    check(not errors, "send failed: %s" % (errors[0] if errors else ""))
    compare(data2, got, "paused reader")
    ctx.expect_no_extra(c, "backpressure")
    c.ping()
    st = c.get_status()
    check(st.session_id == opened.session_id, "session did not survive the paused reader")
    engaged = "engaged: sender blocked after %d of %d bytes" % (sent_while_paused, n) if sent_while_paused < n \
        else "NOT engaged (buffers absorbed all %d bytes; use more --bp-bytes)" % n
    return "flood %d bytes in %.2f s ok; paused reader %.1f s, backpressure %s; no loss, session alive" % (
        n, t_flood, a.bp_pause, engaged)


def test_abrupt_disconnect(ctx: TestCtx) -> str:
    c = ctx.connect()
    ctx.session(c)
    stop = threading.Event()

    def pump():
        off = 0
        try:
            while not stop.is_set():
                c.send_data(P.pattern_bytes(off, 4096))
                off += 4096
                c.read_data(65536, 0)
        except ClientError:
            pass

    t = threading.Thread(target=pump, daemon=True)
    t.start()
    time.sleep(0.5)
    c.abort()
    stop.set()
    t.join(5)
    c2 = connect_with_retry(lambda: ctx.app.client(), timeout=20)
    ctx.clients.append(c2)
    r = c2.ready
    check(r.session_id == 0, "BRIDGE_READY after reconnect still shows session %d" % r.session_id)
    check(not r.flags & (P.StatusFlag.RFCOMM_OPEN | P.StatusFlag.CONNECTING),
          "BRIDGE_READY flags %s show an RFCOMM session" % flags_text(r.flags))
    check(r.h2b_used == 0, "Host->Bridge buffer not cleared (%d bytes)" % r.h2b_used)
    ctx.session(c2)
    probe = b"after-abrupt-disconnect" * 10
    compare(probe, ctx.echo(c2, probe), "echo after reconnect")
    ctx.expect_no_extra(c2, "abrupt-disconnect")
    return "RST mid-transfer -> reconnect: BRIDGE_READY session=0, h2b empty, new session echoes"


def test_reconnect(ctx: TestCtx) -> str:
    a = ctx.args
    times = []
    for i in range(a.count):
        t0 = time.monotonic()
        c = ctx.app.connect()
        times.append(time.monotonic() - t0)
        try:
            check(c.ready.session_id == 0, "cycle %d: BRIDGE_READY shows session %d" % (i, c.ready.session_id))
            c.ping()
            if i == 0 or i == a.count - 1:
                ctx.session(c)
                probe = b"cycle-%d" % i
                compare(probe, ctx.echo(c, probe), "cycle %d echo" % i)
        finally:
            c.close()
    # A handshake in progress does not disturb the READY session.
    first = ctx.connect()
    s = socket.create_connection((a.host, a.port), timeout=a.timeout)
    try:
        s.sendall(_hello())
        time.sleep(0.2)
        first.ping()
    finally:
        s.close()
    first.ping()
    # Pre-emption.
    ctx.session(first)
    second = ctx.connect()
    check(first.wait_closed(5), "first host was not dropped after the second authenticated")
    check(first.error is not None and first.error.code == P.ErrorCode.SESSION_REPLACED,
          "first host: expected SESSION_REPLACED, got %s" % (first.error.code_name if first.error else "no ERROR"))
    check(second.ready.session_id == 0, "second host's BRIDGE_READY inherited session %d" % second.ready.session_id)
    second.ping()
    ctx.session(second)
    probe = b"after-preemption"
    compare(probe, ctx.echo(second, probe), "echo after pre-emption")
    ctx.expect_no_extra(second, "reconnect")
    return "%d connect cycles (avg %.0f ms), handshake does not disturb READY host, pre-emption ok" % (
        a.count, sum(times) / len(times) * 1000)


TESTS = [
    ("bad-frames", test_bad_frames),
    ("integrity", test_integrity),
    ("random", test_random),
    ("fragmentation", test_fragmentation),
    ("stream", test_stream),
    ("backpressure", test_backpressure),
    ("abrupt-disconnect", test_abrupt_disconnect),
    ("reconnect", test_reconnect),
]


def cmd_test(app: App) -> int:
    names = [n for n, _ in TESTS] if app.args.name == "all" else [app.args.name]
    if "reconnect" in names and app.args.count < 1:
        raise UsageError("--count must be >= 1 for the reconnect test")
    failures = 0
    for name in names:
        fn = dict(TESTS)[name]
        ctx = TestCtx(app)
        t0 = time.monotonic()
        try:
            detail = fn(ctx)
            out("PASS %-18s %s (%.1f s)" % (name, detail, time.monotonic() - t0))
        except TestSkipped as e:
            out("SKIP %-18s %s" % (name, e))
        except (TestFailure, ClientError, OSError, ValueError) as e:
            failures += 1
            out("FAIL %-18s %s: %s" % (name, type(e).__name__, e))
        except Exception as e:  # noqa: BLE001 - one broken test must not abort "test all"
            failures += 1
            out("FAIL %-18s unexpected %s: %s" % (name, type(e).__name__, e))
        finally:
            ctx.cleanup()
            time.sleep(0.1)
    out("%d test(s), %d failed" % (len(names), failures))
    return 1 if failures else 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="host_test.py", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", default="127.0.0.1", help="bridge address (default 127.0.0.1)")
    ap.add_argument("--port", type=int, default=P.DEFAULT_PORT, help="bridge TCP port (default %d)" % P.DEFAULT_PORT)
    ap.add_argument("--psk", help="access token (visible in process lists and shell history: prefer "
                                  "--psk-file or env EBRIDGE_PSK); default --psk-file, then env EBRIDGE_PSK")
    ap.add_argument("--psk-file", help="read the access token from this file ('pair' writes the new token to it)")
    ap.add_argument("--no-auth", action="store_true", help="use no PSK (ignore EBRIDGE_PSK); for --no-auth bridges")
    ap.add_argument("--timeout", type=float, default=5.0, help="connect / request timeout in s (default 5)")
    ap.add_argument("--sock-buf", type=int, help="SO_SNDBUF/SO_RCVBUF for the TCP socket")
    ap.add_argument("--log", help="append a timestamped log of every frame to FILE")
    ap.add_argument("--log-payload", action="store_true", help="log full payload hex (default: 32-byte preview)")
    ap.add_argument("--encryption", choices=ENCRYPTION_POLICIES, default=DEFAULT_ENCRYPTION,
                    help="session encryption (section 4.6): auto = request it and use it if the bridge selects it "
                         "(default; without a PSK nothing is requested), require = refuse a bridge that does not "
                         "select it (closes before AUTH), off = never request it")
    sub = ap.add_subparsers(dest="command", required=True)

    sub.add_parser("status", help="print the Status Body")
    p = sub.add_parser("ping", help="PING round-trip time")
    p.add_argument("--count", type=int, default=3)
    p.add_argument("--payload", help="hex payload (0..16 bytes)")
    p = sub.add_parser("monitor", help="print all events and data until Ctrl-C")
    p.add_argument("--duration", type=float, help="stop after this many seconds")
    p = sub.add_parser(
        "pair", help="pair with the bridge: get a new access token and write it to --psk-file (section 4.5)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description="Host pairing (protocol section 4.5): a key exchange during the handshake gives this host and "
                    "the bridge a new access token,\nwhich is written to --psk-file (created or overwritten only "
                    "after the pairing fully succeeded).\nThe token is never printed unless --show-psk is given.  "
                    "Use it afterwards with --psk-file FILE.\n\n"
                    "The bridge must have its pairing window open:\n"
                    "  * short-press the button on the board (opens the window for 60 s);\n"
                    "  * a bridge that has never been paired (and has no token built in) opens it automatically "
                    "for a few minutes after power-up;\n"
                    "  * a long press (5 s) clears the binding (new random token) and opens the window.\n"
                    "Pairing replaces the bridge's previous token: other hosts using it get AUTH_FAILED afterwards.\n"
                    "This is not Bluetooth pairing with the phone (see 'pairing').\n\n"
                    "Exit code: 0 = paired; 1 = pairing refused or failed (window closed, not supported, ...; "
                    "--psk-file unchanged);\n2 = usage or connection error (including a --psk-file that cannot be "
                    "written: checked before connecting);\n3 = pairing SUCCEEDED but --psk-file could not be "
                    "replaced: the new token is in FILE.new (or, if that failed too,\nprinted on stderr); the bridge "
                    "already accepts only the new token.")
    p.add_argument("--psk-file", dest="psk_file", default=argparse.SUPPRESS,
                   help="write the new access token to this file (may also be given before 'pair')")
    p.add_argument("--show-psk", action="store_true", help="also print the new access token")
    p = sub.add_parser("pairing", help="pairing mode on/off")
    p.add_argument("state", choices=("on", "off"))
    p.add_argument("--timeout-s", type=int, default=0, help="pairing mode duration (0 = until turned off)")
    p.add_argument("--host-confirm", action="store_true",
                   help="forward confirmation requests to this host (stays connected to answer them)")
    p.add_argument("--answer", choices=("ask", "accept", "reject"), default="ask",
                   help="how to answer confirmation requests (default: interactive prompt)")
    p.add_argument("--wait", action="store_true", help="stay connected and print events until pairing ends")
    p = sub.add_parser("scan", help="scan for discoverable Bluetooth devices (INQUIRY_START) and print them",
                       description="Starts an inquiry on the bridge and prints each device (address, class of "
                                   "device, RSSI, name) as it is found, then a summary.  An iPhone is only "
                                   "discoverable while unlocked and showing Settings > Bluetooth.  Ctrl-C "
                                   "cancels the scan cleanly.  Exit code 1 if the bridge refuses (UNSUPPORTED "
                                   "= old firmware, BUSY = RFCOMM active) or aborts the scan.")
    p.add_argument("--duration-s", type=float, default=10.0,
                   help="scan time in seconds, rounded up to 1.28 s units, at most 61.4 (default 10)")
    p = sub.add_parser("connectable", help="page scan on/off")
    p.add_argument("state", choices=("on", "off"))
    p = sub.add_parser("bonds", help="list / delete / clear bonds")
    p.add_argument("action", choices=("list", "delete", "clear"))
    p.add_argument("addr", nargs="?")
    p = sub.add_parser("rfcomm", help="RFCOMM connect / disconnect")
    p.add_argument("action", choices=("connect", "disconnect"))
    p.add_argument("--session", type=int, default=0, help="session id for disconnect (0 = current)")
    p.add_argument("--hold", action="store_true", help="after connecting, keep the session and print data")
    add_session_args(p)
    p = sub.add_parser("bt-disconnect", help="drop the ACL link")
    p.add_argument("--addr", help="peer (default: current ACL peer)")
    p = sub.add_parser("send", help="send bytes on an RFCOMM session")
    p.add_argument("--hex", help="bytes to send, hex")
    p.add_argument("--file", help="file to send")
    p.add_argument("--wait", type=float, default=0, help="wait this long for received data")
    p.add_argument("--save", help="append received data to FILE")
    p.add_argument("--quiet", action="store_true", help="do not print received data")
    add_session_args(p)
    p = sub.add_parser("recv", help="print / save incoming RFCOMM data with timestamps")
    p.add_argument("--duration", type=float, help="stop after this many seconds")
    p.add_argument("--save", help="append received data to FILE")
    p.add_argument("--full", action="store_true", help="print the full hex of every chunk")
    p.add_argument("--quiet", action="store_true", help="do not print data")
    add_session_args(p)
    sub.add_parser("shell", help="interactive shell")
    p = sub.add_parser("test", help="automated tests (need an echo peer; see 'test --help')",
                       description="Tests run against the mock (phone in echo mode) or real hardware with a "
                                   "remote echo peer (bluez_rfcomm_peer.py echo).  Each test opens its own host "
                                   "session and RFCOMM session.")
    p.add_argument("name", choices=[n for n, _ in TESTS] + ["all"])
    p.add_argument("--duration", type=float, default=10.0, help="stream test duration in s (default 10)")
    p.add_argument("--bytes", type=int, help="stream test byte limit")
    p.add_argument("--stream-mode", choices=("echo", "rx", "tx"), default="echo",
                   help="stream: echo (peer echoes), rx (peer is a pattern source), tx (peer is a sink)")
    p.add_argument("--count", type=int, default=5, help="random payload count / reconnect cycles (default 5)")
    p.add_argument("--seed", type=int, help="random test seed")
    p.add_argument("--bp-bytes", type=int, default=512 * 1024, help="backpressure test size (default 512 KiB)")
    p.add_argument("--bp-pause", type=float, default=3.0, help="backpressure: reader pause in s (default 3)")
    p.add_argument("-v", "--verbose", action="store_true")
    p.add_argument("--quiet", action="store_true", help="no progress output")
    add_session_args(p)
    return ap


COMMANDS = {
    "status": cmd_status, "ping": cmd_ping, "monitor": cmd_monitor, "pair": cmd_pair, "pairing": cmd_pairing,
    "scan": cmd_scan, "connectable": cmd_connectable, "bonds": cmd_bonds, "rfcomm": cmd_rfcomm, "bt-disconnect": cmd_bt_disconnect,
    "send": cmd_send, "recv": cmd_recv, "shell": cmd_shell, "test": cmd_test,
}


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    app = None
    try:
        app = App(args)
        return COMMANDS[args.command](app)
    except UsageError as e:
        print("usage error: %s" % e, file=sys.stderr)
        return 2
    except HandshakeError as e:
        print("handshake failed: %s" % e, file=sys.stderr)
        return 2
    except (ClientError, OSError, UnicodeDecodeError) as e:
        print("error: %s" % e, file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
    finally:
        if app is not None:
            app.close()


if __name__ == "__main__":
    sys.exit(main())
