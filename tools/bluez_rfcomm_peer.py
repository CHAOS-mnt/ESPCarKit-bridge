#!/usr/bin/env python3
"""Remote RFCOMM peer for real-hardware bridge tests (Linux/BlueZ and Windows client, standard library only).

Plays the role of the phone for host_test.py: the ESP32 bridge connects to it
(server mode, use host_test.py --addr <this adapter> --channel N) or it connects
to the bridge's RFCOMM server channel (client mode, use host_test.py --incoming).

Behaviours match the mock phone (tools/mock_bridge.py --phone-mode):
  echo    every received byte is sent back
  sink    received bytes are counted (and optionally checked against the test pattern)
  source  the test pattern (32-bit big-endian counter stream, bridge_protocol.pattern_bytes)
          is sent continuously; received bytes are discarded

Prerequisites on Linux (not done by this script):
  * pairing: run an agent, e.g. bluetoothctl -> "agent on", "default-agent", "pairable on"
    (and "discoverable on" when the bridge should find this machine);
  * server mode registers no SDP record, so use RFCOMM_CONNECT mode 0 (--channel) from the host,
    or register a record yourself (e.g. "sdptool add --channel=N SP" with bluetoothd --compat);
  * root or CAP_NET_BIND_SERVICE may be needed to bind low RFCOMM channels on some systems.

Windows (client mode only; Python's AF_BLUETOOTH uses the Microsoft Bluetooth stack):
  * pair the PC with the device first: Settings > Bluetooth & devices > Add device;
  * then connect to the device's RFCOMM server channel, e.g. as an echo peer:
        python tools/bluez_rfcomm_peer.py --connect AA:BB:CC:DD:EE:FF --channel 1 --mode echo
  * the connect step uses --connect-timeout (default 20 s); the session itself is blocking;
  * server mode (--listen) is not supported on Windows.

Refuses to run elsewhere (macOS Python has no AF_BLUETOOTH).
"""

from __future__ import annotations

import argparse
import os
import select
import socket
import sys
import threading
import time
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bridge_protocol as P  # noqa: E402


IS_WINDOWS = sys.platform == "win32"


def require_bluetooth(listen: bool = False) -> None:
    if not (sys.platform.startswith("linux") or IS_WINDOWS):
        sys.exit("error: bluez_rfcomm_peer.py runs on Linux (BlueZ) or Windows only (this is %s)." % sys.platform)
    if listen and IS_WINDOWS:
        sys.exit("error: server mode (--listen) is Linux-only; on Windows use client mode (--connect BD_ADDR).")
    if not (hasattr(socket, "AF_BLUETOOTH") and hasattr(socket, "BTPROTO_RFCOMM")):
        sys.exit("error: this Python has no socket.AF_BLUETOOTH / BTPROTO_RFCOMM support.\n"
                 "Use a Python built with Bluetooth support (on Linux this needs the BlueZ headers, e.g. libbluetooth-dev).")


WIN_CONNECT_HINTS = {
    10060: "timed out: the device is not reachable, not powered/in range, or not paired with this PC",
    10064: "host is down: the device is not reachable (off, out of range, or not paired with this PC)",
    10108: "service not found: the device is not paired with this PC or does not offer that RFCOMM channel",
    10061: "connection refused: nothing is listening on that RFCOMM channel (check --channel)",
    10013: "access denied: pairing/authentication failed; remove and re-pair the device in Windows settings",
}


def describe_connect_error(e: OSError, addr: str, channel: int) -> str:
    code = getattr(e, "winerror", None) or e.errno
    hint = WIN_CONNECT_HINTS.get(code) if IS_WINDOWS else None
    if hint is None and isinstance(e, socket.timeout):
        hint = WIN_CONNECT_HINTS[10060] if IS_WINDOWS else "connect timed out"
    if hint:
        return "cannot connect to %s channel %d: %s [%s]" % (addr, channel, hint, e)
    return "cannot connect to %s channel %d: %s" % (addr, channel, e)


class Rate:
    """Blocking rate limiter (bytes/s); None = unlimited."""

    def __init__(self, rate):
        self.rate = rate
        self.t0 = time.monotonic()
        self.total = 0

    def wait(self, n: int) -> None:
        if not self.rate:
            return
        self.total += n
        ahead = self.total / self.rate - (time.monotonic() - self.t0)
        if ahead > 0:
            time.sleep(ahead)


class Stats:
    def __init__(self):
        self.rx = self.tx = 0
        self.crc = 0
        self.mismatch_at = None
        self.lock = threading.Lock()


def shutdown_quietly(sock: socket.socket) -> None:
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


def run_session(sock: socket.socket, args) -> Stats:
    stats = Stats()
    stop = threading.Event()
    rx_rate, tx_rate = Rate(args.rx_rate), Rate(args.tx_rate)
    chunk = args.chunk

    def reporter():
        t0 = time.monotonic()
        while not stop.wait(1.0):
            el = time.monotonic() - t0
            print("  %.0fs rx=%d tx=%d (%.1f / %.1f KB/s)" % (el, stats.rx, stats.tx, stats.rx / el / 1024,
                                                             stats.tx / el / 1024), flush=True)

    def source():
        off = 0
        try:
            while not stop.is_set():
                data = P.pattern_bytes(off, chunk)
                tx_rate.wait(len(data))
                sock.sendall(data)
                off += len(data)
                stats.tx = off
        except OSError:
            stop.set()

    if not args.quiet:
        threading.Thread(target=reporter, daemon=True).start()
    if args.mode == "source":
        threading.Thread(target=source, daemon=True).start()
    deadline = time.monotonic() + args.duration if args.duration else None
    # The socket stays blocking: a socket timeout would also apply to sendall() and drop the session whenever
    # the bridge withholds credits for a while.  select() lets the loop check the duration and stop flag.
    try:
        while not stop.is_set():
            if deadline and time.monotonic() > deadline:
                break
            ready, _, _ = select.select([sock], [], [], 0.5)
            if not ready:
                continue
            data = sock.recv(chunk)
            if not data:
                break
            rx_rate.wait(len(data))
            if args.mode == "sink" and args.verify and stats.mismatch_at is None:
                if data != P.pattern_bytes(stats.rx, len(data)):
                    stats.mismatch_at = stats.rx
                    print("  pattern mismatch at offset %d" % stats.rx, flush=True)
            stats.rx += len(data)
            stats.crc = zlib.crc32(data, stats.crc)
            if args.mode == "echo":
                tx_rate.wait(len(data))
                sock.sendall(data)
                stats.tx += len(data)
    except OSError as e:
        print("  connection error: %s" % e, flush=True)
    finally:
        stop.set()
        shutdown_quietly(sock)             # wakes a source thread blocked in sendall()
    print("session ended: rx=%d tx=%d crc32=%08x%s" % (
        stats.rx, stats.tx, stats.crc,
        "" if stats.mismatch_at is None else " PATTERN MISMATCH at %d" % stats.mismatch_at), flush=True)
    return stats


def positive_float(text: str) -> float:
    try:
        v = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError("invalid number: %r" % text)
    if not v > 0 or v == float("inf"):
        raise argparse.ArgumentTypeError("must be a finite number > 0 seconds (got %s)" % text)
    return v


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="bluez_rfcomm_peer.py", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    role = ap.add_mutually_exclusive_group(required=True)
    role.add_argument("--connect", metavar="BD_ADDR", help="client mode: connect to this device (the bridge)")
    role.add_argument("--listen", action="store_true", help="server mode: accept connections from the bridge")
    ap.add_argument("--channel", type=int, required=True, help="RFCOMM channel (1..30)")
    ap.add_argument("--connect-timeout", type=positive_float, default=20.0, metavar="SEC",
                    help="client mode: give up connecting after this many seconds (default 20); "
                         "applies to the connect only, the session stays blocking")
    ap.add_argument("--local", default="00:00:00:00:00:00", help="local adapter address for --listen (default any)")
    ap.add_argument("--mode", choices=("echo", "sink", "source"), default="echo")
    ap.add_argument("--rx-rate", type=float, help="read at most this many bytes/s (slow reader -> backpressure)")
    ap.add_argument("--tx-rate", type=float, help="send at most this many bytes/s")
    ap.add_argument("--chunk", type=int, default=990, help="read/write size (default 990)")
    ap.add_argument("--duration", type=float, help="end each session after this many seconds")
    ap.add_argument("--verify", action="store_true", help="sink: check received bytes against the test pattern")
    ap.add_argument("--once", action="store_true", help="server mode: exit after the first session")
    ap.add_argument("--quiet", action="store_true", help="no per-second statistics")
    args = ap.parse_args(argv)
    if not 1 <= args.channel <= 30:
        ap.error("--channel must be 1..30")
    require_bluetooth(listen=args.listen)

    def new_socket():
        return socket.socket(socket.AF_BLUETOOTH, socket.SOCK_STREAM, socket.BTPROTO_RFCOMM)

    try:
        if args.connect:
            s = new_socket()
            try:
                print("connecting to %s channel %d ..." % (args.connect, args.channel), flush=True)
                try:
                    s.settimeout(args.connect_timeout)    # connect only; reset to blocking below
                    s.connect((args.connect, args.channel))
                    s.settimeout(None)
                except OSError as e:
                    print("error: " + describe_connect_error(e, args.connect, args.channel), file=sys.stderr)
                    return 2
                print("connected (%s)" % args.mode, flush=True)
                try:
                    st = run_session(s, args)
                finally:
                    shutdown_quietly(s)
            finally:
                s.close()
            return 1 if st.mismatch_at is not None else 0
        srv = new_socket()
        srv.bind((args.local, args.channel))
        srv.listen(1)
        print("listening on RFCOMM channel %d (%s); Ctrl-C to stop" % (args.channel, args.mode), flush=True)
        rc = 0
        while True:
            conn, peer = srv.accept()
            print("connection from %s" % (peer,), flush=True)
            try:
                st = run_session(conn, args)
                rc = 1 if st.mismatch_at is not None else rc
            finally:
                shutdown_quietly(conn)
                conn.close()
            if args.once:
                return rc
    except KeyboardInterrupt:
        return 0
    except OSError as e:
        print("error: %s" % e, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
