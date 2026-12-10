#!/usr/bin/env python3
"""Mock Bridge Server for the ESP32 Bluetooth Classic Bridge Protocol v1.

Speaks the protocol of docs/BRIDGE_PROTOCOL.md over TCP and simulates the
Bluetooth side (controller, bonds, pairing, one ACL link, one RFCOMM session
and a simulated phone).  Usable as a CLI (with an interactive console) and as
an importable class::

    from mock_bridge import MockBridge, MockConfig
    with MockBridge(MockConfig(psk="secret", idle_timeout_s=2)) as mock:
        port = mock.port
        mock.phone_connect()

All protocol and Bluetooth state lives on one event-loop thread (like the
firmware's BTstack run loop).  Public methods are thread-safe: they post work
to that thread and wait for the result.

Known differences from the firmware (KNOWN_DIFFERENCES) and the behaviours
the protocol document leaves open (MOCK_CHOICES) are printed by ``--help``.
"""

from __future__ import annotations

import argparse
import collections
import dataclasses
import heapq
import itertools
import json
import logging
import math
import os
import secrets
import selectors
import socket
import struct
import sys
import threading
import time
import zlib
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bridge_crypto as BC  # noqa: E402
import bridge_pairing as BP  # noqa: E402
import bridge_protocol as P  # noqa: E402

log = logging.getLogger("mock_bridge")
log.addHandler(logging.NullHandler())

RECV_SIZE = P.HEADER_SIZE + P.MAX_PAYLOAD
LINGER_S = 1.0              # how long a closing connection may drain after sending ERROR
HOUSEKEEPING_S = 0.02
FAILURE_KINDS = ("page_timeout", "auth_failure", "sdp_not_found", "rfcomm_refused", "hang")
PHONE_MODES = ("echo", "sink", "source")

KNOWN_DIFFERENCES = """\
Known differences from the real firmware:
  * There is no radio.  ACL links, pairing, SDP and RFCOMM are simulated in
    software for exactly one simulated phone; any other BD_ADDR "page times out".
  * Timing is simulated: connection stages take --connect-delay seconds each,
    throughput is limited only by --phone-rx-rate / --phone-tx-rate and the
    loopback TCP stack.  RFCOMM credits are modelled as "free space in the
    Bridge->Host buffer"; RFCOMM packet sizes follow --mtu.
  * free_heap / min_free_heap / wifi_rssi in the Status Body are fake numbers.
  * Link keys are not real; LIST_BONDS reports link key type 0x07 for pairings
    confirmed with SHOW_NUMERIC and 0x08 otherwise.  Bonds live in memory unless
    --bonds-file is given.
  * The PSK is not stored in NVS: without --psk / EBRIDGE_PSK / --no-auth a
    random token is generated and printed at every start.
  * No mDNS advertisement is performed.
  * The teardown of the RFCOMM session / outgoing connect after a host session ends (BUSY window, sections 5.3
    and 9.3) lasts --teardown-delay seconds (default 0.2); the firmware may need up to about 10 s.
  * Buffer accounting counts whole encoded frames (header + payload) in the
    Bridge->Host buffer; the firmware may account differently.
  * When the host half-closes the TCP connection (sends FIN but keeps reading)
    the mock drops the connection at once and discards queued RESPONSE / other
    frames; the firmware keeps the session for up to 1 s, until every command
    already received has been answered and the queued frames are sent
    (docs/BRIDGE_PROTOCOL.md section 9.3).
  * The mock never simulates an already-bonded peer asking to pair again, so the
    section 5.3 rule "connect-target pairing authorisation applies only when no
    link key is stored" cannot be exercised against it.
  * Pairing (section 4.5): there is no button.  The console commands "button", "button long" and
    "window open|close" and the options --pair-window-open / --unbound emulate it.  A PSK obtained by pairing
    (and the token made by "button long") lives in memory only: it is lost when the mock exits (no NVS).
    There is no mDNS TXT "pair" record and no BLE carrier, so the BLE characteristic's flags byte (section 14.2)
    does not exist either.  The X25519 computation is instant unless --pair-delay is given (the firmware needs
    about 1 s).  Only one TCP connection can be handshaking (no BLE carrier), so concurrent pairing on two
    carriers ("another pairing in progress -> PAIRING_NOT_ALLOWED") cannot be exercised.  The mock does
    keep the single-pairing lock (from accepting PAIR_REQUEST until that connection's AUTH succeeds or fails
    or the connection closes) and releases it on every exit path.  "Bound" (any host authenticated once,
    section 4.5) is tracked and shown in the status, but the mock never restarts, so the "no automatic window
    when bound" rule applies only at start (--unbound).  --no-pairing makes the mock behave like firmware
    without pairing.
  * Inquiry (sections 5.11, 6.9, 6.10): the discovered devices are the simulated phone (while it is
    discoverable) plus the --scan-device list, not a radio scan.  The mock never drops results: it has
    no event-queue pressure model and no 24-device limit, so INQUIRY_COMPLETE.dropped is always 0, and
    bt_status is always 0.  Results are spread evenly over the scan time, which is
    duration x --inquiry-unit seconds (default 1.28 s per unit, as on a real controller).  Name
    resolution never happens: the name is simply what the simulated device is configured with.
  * Session encryption (section 4.6): on by default (selected when the host requests it and authentication is
    on); --no-encryption behaves like firmware without encryption (HELLO.flags ignored), --require-encryption
    like the firmware's "require encryption" Kconfig option.  ChaCha20-Poly1305 is pure Python (about 10 MB/s
    per direction on a desktop CPU), so encrypted data throughput is far below the plaintext mock's.  The
    Bridge->Host buffer accounting counts the 16-byte tag of every queued frame.  Queued frames are sealed (and
    take their counter) only when their first byte is written; frames discarded before a final ERROR take no
    counter.  If AUTH_OK itself is discarded that way, the final ERROR is sent in plaintext (no encrypted frame
    may precede AUTH_OK on the wire).
"""

MOCK_CHOICES = """\nBehavioural choices (docs/BRIDGE_PROTOCOL.md does not determine these; the firmware may differ):
  * Validation order: INVALID_PARAM (length, field values) -> BT_NOT_READY -> BUSY / NOT_CONNECTED / NOT_FOUND.
  * Outgoing connect steps: page / ACL, then (mode 1) the SDP query, then pairing if not bonded, then RFCOMM.
  * Pairing rejected by the host or by the 25 s timeout -> PAIRING_COMPLETE status 0x05; rejected because
    pairing mode is off -> 0x18.  The ACL stays up after a failed pairing.
  * INQUIRY_START validation order: INVALID_PARAM (length, duration 1..48, flags 0) -> BT_NOT_READY ->
    BUSY (inquiry running, RFCOMM session / outgoing connect, or the section 5.3 teardown window).
    INQUIRY_CANCEL while an inquiry runs completes it at once: OK, then INQUIRY_COMPLETE(reason 1);
    a second INQUIRY_CANCEL then gets NOT_CONNECTED (the firmware answers OK while the scan is still stopping).
    After a Host Session ends during a scan the mock frees the scan instantly; the firmware may answer BUSY to
    the next host's INQUIRY_START / RFCOMM_CONNECT (and refuse incoming RFCOMM) until the controller has
    stopped the scan (normally milliseconds, at most ~5 s).
    Leaving WORKING sends INQUIRY_COMPLETE(reason 2) before the BT_STATE event.  An incoming RFCOMM
    connection during an inquiry is refused ("rejected_busy"); the ACL link and pairing are unaffected.
  * Pairing (section 4.5): a bridge with PAIRING_SUPPORTED = 0 (--no-pairing, or --no-auth) treats PAIR_REQUEST
    as an unknown handshake frame: UNEXPECTED_MESSAGE.  Otherwise the checks are, in this order: second
    PAIR_REQUEST on the connection -> UNEXPECTED_MESSAGE; payload not exactly 32 bytes -> UNEXPECTED_MESSAGE;
    window closed or another pairing in progress -> PAIRING_NOT_ALLOWED; all-zero shared secret ->
    UNEXPECTED_MESSAGE.  AUTH arriving after PAIR_REQUEST but before PAIR_RESPONSE was sent (--pair-delay) ->
    UNEXPECTED_MESSAGE, nothing saved, window unchanged.  Any successful AUTH (pairing or the stored token)
    marks the bridge bound.  A successful pairing closes the window; a normal AUTH closes it only when it binds
    the bridge while the automatic window of --unbound is open (a window opened by "button", "window open",
    --pair-window-open or "button long" stays open), as the firmware does.  A connection that is
    mid-handshake when "button long" runs is checked against the new token.
    PAIR_REQUEST before HELLO is an unexpected handshake frame (UNEXPECTED_MESSAGE); after BRIDGE_READY it is
    ignored (section 2, READY rule 4).  A window that closes (timeout or console) between PAIR_REQUEST and AUTH
    does not invalidate the exchange already under way.  "button long" sends ERROR(AUTH_FAILED) to the current
    host session, closes it, and opens the window for --pair-window-s seconds.
  * HELLO checks (section 4.6 added the last one): magic / length / name_len -> UNEXPECTED_MESSAGE, version range
    -> UNSUPPORTED_VERSION, missing ENCRYPTION request with --require-encryption -> ENCRYPTION_REQUIRED.
    Reserved HELLO.flags bits are ignored but still bound into the session keys as received.
  * RFCOMM_CONNECT_FAILED: page timeout BT_ERROR/0x04, RFCOMM refused (DM) BT_ERROR/0x0D, no SDP record
    NOT_FOUND/0, pairing failure BT_ERROR/0x05.
"""


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

@dataclass
class MockConfig:
    bind: str = "127.0.0.1"
    port: int = 0
    psk: Optional[str] = None
    auth: bool = True                    # False = development build without auth (AUTH_REQUIRED = 0)
    name: str = "ESP32 Bridge"
    local_addr: str = "24:0A:C4:00:00:01"
    fw_version: Tuple[int, int, int] = (0, 1, 0)
    server_channel: int = 1
    idle_timeout_s: int = P.DEFAULT_IDLE_TIMEOUT_S
    handshake_timeout: float = P.HANDSHAKE_TIMEOUT_S
    write_stall_timeout: float = P.WRITE_STALL_TIMEOUT_S
    tx_stall_timeout: float = P.TX_STALL_TIMEOUT_S
    confirm_timeout: float = P.PAIRING_CONFIRM_TIMEOUT_S
    connect_guard_timeout: float = P.RFCOMM_CONNECT_GUARD_S
    connect_delay: float = 0.05          # per simulated connection stage
    teardown_delay: float = 0.2          # BUSY window after a host session ends with RFCOMM / connect active (§5.3)
    b2h_capacity: int = P.DEFAULT_BUFFER_SIZE
    h2b_capacity: int = P.DEFAULT_BUFFER_SIZE
    event_reserve: int = 1024            # part of the B->H buffer only events may use (§8.3)
    mtu: int = 990
    connectable: bool = True
    no_host_pairing: str = "accept"      # policy when HOST_CONFIRMS is set but no host is READY
    wifi_rssi: int = -55
    bonds_file: Optional[str] = None
    tcp_sndbuf: Optional[int] = None
    tcp_rcvbuf: Optional[int] = None
    write_chunk: Optional[int] = None    # max bytes per TCP send() (exercise client reassembly)
    phone_addr: str = "AA:BB:CC:DD:EE:FF"
    phone_name: str = "Mock iPhone"
    phone_mode: str = "echo"
    phone_rx_rate: Optional[float] = None    # bytes/s the phone accepts (None = unlimited, 0 = stalled)
    phone_tx_rate: Optional[float] = None    # bytes/s the phone sends
    phone_buffer: int = 8192                 # phone receive buffer (echo backlog limit)
    phone_services: Dict[str, int] = field(default_factory=lambda: {P.IAP2_DEVICE_UUID: 1})
    phone_numeric: int = 123456
    phone_show_numeric: bool = True
    phone_auto_connect: Optional[float] = None   # phone connects in N s after each host becomes READY
    phone_discoverable: bool = True          # the phone answers inquiries (iPhone on the Bluetooth settings page)
    phone_cod: int = 0x7A020C                # Class of Device the phone reports in INQUIRY_RESULT
    phone_rssi: Optional[int] = -48          # None = unknown (0x7F)
    scan_devices: List[Tuple[str, int, Optional[int], str]] = field(default_factory=list)   # (addr, cod, rssi, name)
    inquiry_unit_s: float = P.INQUIRY_UNIT_S  # seconds per INQUIRY_START duration unit (tests shorten it)
    phone_capture_limit: int = 4 * 1024 * 1024
    tick: float = 0.005
    # Pairing (§4.5)
    pairing_supported: bool = True       # False = older firmware without pairing (PAIR_REQUEST -> UNEXPECTED_MESSAGE)
    pair_window_open: bool = False       # open the pairing window at start for pair_window_s
    pair_window_s: float = 60.0          # window opened by the (emulated) short button press; 0 = until closed
    unbound: bool = False                # never paired, no build-time token: window opens at start for unbound_window_s
    unbound_window_s: float = 300.0
    pair_delay: float = 0.0              # simulated X25519 computation time before PAIR_RESPONSE (firmware ~1 s)
    # Session encryption (§4.6)
    encryption: bool = True              # False = older firmware: ignore HELLO.flags, never set ENCRYPTED
    require_encryption: bool = False     # True = ERROR(ENCRYPTION_REQUIRED) to a HELLO without the request bit

    def validate(self) -> None:
        for name in ("b2h_capacity", "h2b_capacity"):
            v = getattr(self, name)
            if not 0 < v <= 0xFFFF:
                raise ValueError("%s must be 1..65535" % name)
        if not 0 <= self.event_reserve < self.b2h_capacity - P.HEADER_SIZE:
            raise ValueError("event_reserve must be smaller than b2h_capacity")
        if self.teardown_delay < 0:
            raise ValueError("teardown_delay must be >= 0")
        if not 0 <= int(self.idle_timeout_s) <= 0xFFFF:
            raise ValueError("idle_timeout_s must be 0..65535")
        if self.phone_mode not in PHONE_MODES:
            raise ValueError("phone_mode must be one of %s" % ", ".join(PHONE_MODES))
        if self.no_host_pairing not in ("accept", "reject"):
            raise ValueError("no_host_pairing must be accept or reject")
        if not 23 <= self.mtu <= 0xFFFF:
            raise ValueError("mtu out of range")
        if self.auth and not self.psk:
            raise ValueError("auth enabled but no PSK configured")
        if not self.inquiry_unit_s > 0:
            raise ValueError("inquiry_unit_s must be > 0")
        for addr, cod, rssi, _name in self.scan_devices:
            P.format_addr(addr)
            if not 0 <= cod <= 0xFFFFFF:
                raise ValueError("scan device cod must fit 24 bits")
            if rssi is not None and not -128 <= rssi <= 126:
                raise ValueError("scan device rssi must be -128..126 or unknown")
        if not 0 <= self.phone_cod <= 0xFFFFFF:
            raise ValueError("phone_cod must fit 24 bits")
        for name in ("pair_window_s", "unbound_window_s", "pair_delay"):
            if not getattr(self, name) >= 0:
                raise ValueError("%s must be >= 0" % name)
        if self.require_encryption and not (self.encryption and self.auth):
            raise ValueError("require_encryption needs encryption support and authentication (no PSK, no encryption)")


# ---------------------------------------------------------------------------
# Event loop
# ---------------------------------------------------------------------------

class _Timer:
    __slots__ = ("when", "seq", "fn", "args", "cancelled")

    def __init__(self, when, seq, fn, args):
        self.when, self.seq, self.fn, self.args, self.cancelled = when, seq, fn, args, False

    def __lt__(self, other):
        return (self.when, self.seq) < (other.when, other.seq)

    def cancel(self):
        self.cancelled = True


class _Loop:
    def __init__(self):
        self.sel = selectors.DefaultSelector()
        self._timers: List[_Timer] = []
        self._seq = itertools.count()
        self._calls = collections.deque()
        self._lock = threading.Lock()
        self._wake_r, self._wake_w = socket.socketpair()
        self._wake_r.setblocking(False)
        self._wake_w.setblocking(False)
        self.sel.register(self._wake_r, selectors.EVENT_READ, self._on_wake)
        self.thread: Optional[threading.Thread] = None
        self.running = False
        self.errors = 0

    def _invoke(self, fn, *args) -> None:
        try:
            fn(*args)
        except Exception:  # noqa: BLE001 - keep the simulated bridge alive, but make it visible
            self.errors += 1
            log.exception("internal error in mock event loop")

    def in_loop(self) -> bool:
        return self.thread is not None and threading.get_ident() == self.thread.ident

    def call_later(self, delay: float, fn, *args) -> _Timer:
        t = _Timer(time.monotonic() + max(0.0, delay), next(self._seq), fn, args)
        heapq.heappush(self._timers, t)
        return t

    def call_soon_threadsafe(self, fn, *args) -> None:
        with self._lock:
            self._calls.append((fn, args))
        try:
            self._wake_w.send(b"\0")
        except (BlockingIOError, OSError):
            pass

    def run_sync(self, fn, *args, timeout: float = 10.0):
        if self.in_loop() or not self.running:
            return fn(*args)
        done = threading.Event()
        box = {}

        def runner():
            try:
                box["result"] = fn(*args)
            except BaseException as e:  # noqa: BLE001 - re-raised in caller thread
                box["error"] = e
            finally:
                done.set()

        self.call_soon_threadsafe(runner)
        if not done.wait(timeout):
            raise TimeoutError("mock event loop did not respond")
        if "error" in box:
            raise box["error"]
        return box.get("result")

    def _on_wake(self, _mask):
        try:
            while self._wake_r.recv(4096):
                pass
        except (BlockingIOError, OSError):
            pass

    def set_interest(self, sock, events: int, callback) -> None:
        try:
            key = self.sel.get_key(sock)
        except (KeyError, ValueError):
            key = None
        if events == 0:
            if key is not None:
                self.sel.unregister(sock)
        elif key is None:
            self.sel.register(sock, events, callback)
        elif key.events != events:
            self.sel.modify(sock, events, callback)

    def run(self):
        while self.running:
            now = time.monotonic()
            timeout = 0.25
            while self._timers and self._timers[0].cancelled:
                heapq.heappop(self._timers)
            if self._timers:
                timeout = max(0.0, min(timeout, self._timers[0].when - now))
            if self._calls:
                timeout = 0.0
            for key, mask in self.sel.select(timeout):
                self._invoke(key.data, mask)
            now = time.monotonic()
            while self._timers and (self._timers[0].cancelled or self._timers[0].when <= now):
                t = heapq.heappop(self._timers)
                if not t.cancelled:
                    self._invoke(t.fn, *t.args)
            while True:
                with self._lock:
                    if not self._calls:
                        break
                    fn, args = self._calls.popleft()
                self._invoke(fn, *args)

    def close(self):
        self.sel.close()
        self._wake_r.close()
        self._wake_w.close()


# ---------------------------------------------------------------------------
# Simulation objects
# ---------------------------------------------------------------------------

class _Bucket:
    """Token bucket; rate None = unlimited, 0 = nothing passes."""

    def __init__(self, rate: Optional[float]):
        self.set_rate(rate)

    def set_rate(self, rate: Optional[float]) -> None:
        self.rate = rate
        self.tokens = 0.0
        self.last = time.monotonic()

    def available(self, now: float) -> int:
        if self.rate is None:
            return 1 << 30
        if self.rate <= 0:
            return 0
        burst = max(self.rate * 0.05, 64.0)
        self.tokens = min(self.tokens + (now - self.last) * self.rate, burst)
        self.last = now
        return int(self.tokens)

    def consume(self, n: int) -> None:
        if self.rate:
            self.tokens -= n


class _Phone:
    """The simulated remote device (one per mock)."""

    def __init__(self, cfg: MockConfig):
        self.addr = P.format_addr(cfg.phone_addr)
        self.name = cfg.phone_name
        self.mode = cfg.phone_mode
        self.services = {P.format_uuid(u): ch for u, ch in cfg.phone_services.items()}
        self.numeric = cfg.phone_numeric
        self.show_numeric = cfg.phone_show_numeric
        self.buffer_cap = cfg.phone_buffer
        self.capture_limit = cfg.phone_capture_limit
        self.rx_bucket = _Bucket(cfg.phone_rx_rate)
        self.tx_bucket = _Bucket(cfg.phone_tx_rate)
        self.reset_session()

    def reset_session(self) -> None:
        self.echo_backlog = bytearray()
        self.outbox = bytearray()          # bytes injected with phone_send()
        self.source_offset = 0
        self.rx_count = 0
        self.rx_crc = 0
        self.tx_count = 0
        self.capture = bytearray()

    def can_receive(self) -> int:
        if self.mode == "echo":
            return max(0, self.buffer_cap - len(self.echo_backlog))
        return 1 << 30

    def receive(self, data: bytes) -> None:
        self.rx_count += len(data)
        self.rx_crc = zlib.crc32(data, self.rx_crc)
        if len(self.capture) < self.capture_limit:
            self.capture += data[: self.capture_limit - len(self.capture)]
        if self.mode == "echo":
            self.echo_backlog += data

    def has_output(self) -> bool:
        return bool(self.outbox) or (self.mode == "echo" and bool(self.echo_backlog)) or self.mode == "source"

    def take(self, n: int) -> bytes:
        out = bytearray()
        if self.outbox:
            out += self.outbox[:n]
            del self.outbox[:len(out)]
        if len(out) < n and self.mode == "echo" and self.echo_backlog:
            k = n - len(out)
            out += self.echo_backlog[:k]
            del self.echo_backlog[:k]
        if len(out) < n and self.mode == "source":
            k = n - len(out)
            out += P.pattern_bytes(self.source_offset, k)
            self.source_offset += k
        self.tx_count += len(out)
        return bytes(out)


@dataclass
class _Session:
    id: int
    peer: str
    channel: int
    direction: int
    mtu: int


@dataclass
class _Attempt:
    addr: str
    mode: int
    channel: int
    uuid: str
    stage: int
    failure: Optional[str] = None
    timer: Optional[_Timer] = None
    guard: Optional[_Timer] = None


@dataclass
class _Inquiry:
    seen: set = field(default_factory=set)
    timers: list = field(default_factory=list)
    reported: int = 0


@dataclass
class _PendingConfirm:
    addr: str
    timer: _Timer
    show_numeric: bool
    then: Optional[Callable[[], None]] = None


class _Unsealed:
    """A queued plaintext frame of an encrypted session.  It is sealed - and only then takes the next frame
    counter - when its first byte is about to be written (``MockBridge._flush``).  Frames that ``_drop``
    discards before that never consume a counter, so the counters of the frames that do reach the wire stay
    contiguous and no (key, counter) pair is ever used for two frames (§4.6)."""
    __slots__ = ("data",)

    def __init__(self, data: bytes):
        self.data = data


class _Conn:
    _ids = itertools.count(1)

    def __init__(self, sock: socket.socket, peer):
        self.cid = next(self._ids)
        self.sock = sock
        self.peer = peer
        self.parser = P.FrameParser()
        self.state = "CONNECTED"           # CONNECTED / AUTHENTICATING / READY / CLOSED
        self.out = collections.deque()
        self.out_bytes = 0
        self.head_sent = 0
        self.closing = False               # ERROR queued, draining input, closing soon
        self.closed = False
        self.shut_wr = False
        now = time.monotonic()
        self.last_rx = now
        self.write_progress = now
        self.client_nonce = b""
        self.server_nonce = b""
        self.client_name = ""
        self.handshake_timer: Optional[_Timer] = None
        self.linger_timer: Optional[_Timer] = None
        self.pending_data = None           # (session_id, memoryview) part of a DATA frame not yet buffered
        self.read_paused = False
        self.pair_requested = False        # §4.5: one PAIR_REQUEST per connection
        self.pair_response_sent = False
        self.pair_psk: Optional[str] = None    # candidate PSK of an exchange; saved only after AUTH verifies
        # Session encryption (§4.6)
        self.hello_flags = 0               # HELLO.flags byte as received (bound into the keys)
        self.hello_ack_flags = 0           # HELLO_ACK.flags byte as sent
        self.encrypt = False               # HELLO_ACK carried ENCRYPTED
        self.tx: Optional[BC.FrameCipher] = None   # B->H sealing, active once AUTH_OK is queued
        self.rx: Optional[BC.FrameCipher] = None   # H->B opening, active once AUTH verified
        self.auth_ok_entry = None          # the queued AUTH_OK bytes object (identity checked by _drop)

    def __repr__(self):
        return "conn#%d(%s:%s %s)" % (self.cid, self.peer[0], self.peer[1], self.state)


# ---------------------------------------------------------------------------
# The mock bridge
# ---------------------------------------------------------------------------

class MockBridge:
    def __init__(self, config: Optional[MockConfig] = None, **overrides):
        cfg = config or MockConfig()
        if overrides:
            cfg = dataclasses.replace(cfg, **overrides)
        cfg.validate()
        self.cfg = cfg
        self.loop = _Loop()
        self.lsock: Optional[socket.socket] = None
        self.port = 0
        self.start_time = time.monotonic()
        # controller
        self.bt_state = P.BtState.WORKING
        self.local_addr = P.format_addr(cfg.local_addr)
        self.connectable = cfg.connectable
        self.pairing_mode = False
        self.pairing_deadline: Optional[float] = None
        self.pairing_timer: Optional[_Timer] = None
        self.host_confirms = False
        self.bonds: Dict[str, int] = collections.OrderedDict()
        self._load_bonds()
        # links
        self.acl_peer: Optional[str] = None
        self.session: Optional[_Session] = None
        self.attempt: Optional[_Attempt] = None
        self.next_session_id = 1
        self.teardown_until = 0.0            # §5.3 BUSY window: monotonic time until which teardown "runs"
        self.next_failure: Optional[str] = None
        self.confirms: Dict[str, _PendingConfirm] = {}
        self.phone = _Phone(cfg)
        self.phone_discoverable = cfg.phone_discoverable
        self.scan_devices = [(P.format_addr(a), int(c), r, n) for a, c, r, n in cfg.scan_devices]
        self.inquiry: Optional[_Inquiry] = None
        # host side
        self.conns = set()
        self.host: Optional[_Conn] = None
        self.handshaking: Optional[_Conn] = None
        self.pairing_conn: Optional[_Conn] = None    # §4.5 single-pairing lock holder
        self.h2b = bytearray()
        self.h2b_full_since: Optional[float] = None
        self.last_tx_progress = time.monotonic()
        self._credit_blocked = False
        self._pump_timer: Optional[_Timer] = None
        self._pump_scheduled = False
        self._auto_timer: Optional[_Timer] = None
        self._last_bt_state = None
        # counters
        self.rx_bytes = 0
        self.tx_bytes = 0
        self.dropped_bytes = 0
        self.min_free_heap = self._free_heap()
        self.stats = collections.Counter()
        self.errors_sent: List[str] = []
        self.last_close_reason = ""
        self.last_incoming_result = ""
        # pairing (§4.5)
        self.psk = cfg.psk                   # the one saved PSK; replaced by pairing / long press
        self.bound = not cfg.unbound
        self.pair_window_open = False
        self.pair_window_auto = False        # the open window is the automatic one of --unbound
        self.pair_window_deadline: Optional[float] = None    # None while open = no time limit
        self._pair_window_timer: Optional[_Timer] = None

    # ------------------------------------------------------------------ lifecycle

    def start(self) -> int:
        self.lsock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        if os.name != "nt":
            self.lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        # Buffer sizes must be set on the listening socket to be fully effective (inherited on accept).
        if self.cfg.tcp_sndbuf:
            self.lsock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, self.cfg.tcp_sndbuf)
        if self.cfg.tcp_rcvbuf:
            self.lsock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, self.cfg.tcp_rcvbuf)
        self.lsock.bind((self.cfg.bind, self.cfg.port))
        self.lsock.listen(8)
        self.lsock.setblocking(False)
        self.port = self.lsock.getsockname()[1]
        self.loop.set_interest(self.lsock, selectors.EVENT_READ, self._on_accept)
        self.loop.call_later(HOUSEKEEPING_S, self._housekeeping)
        if self._pairing_available():
            if self.cfg.unbound:
                self._open_pair_window(self.cfg.unbound_window_s, auto=True)
            elif self.cfg.pair_window_open:
                self._open_pair_window(self.cfg.pair_window_s)
        self.loop.running = True
        self.loop.thread = threading.Thread(target=self.loop.run, name="mock-bridge-loop", daemon=True)
        self.loop.thread.start()
        log.info("listening on %s:%d (auth %s)", self.cfg.bind, self.port, "on" if self.cfg.auth else "OFF")
        return self.port

    def stop(self) -> None:
        if not self.loop.running:
            return
        try:
            self.loop.run_sync(self._shutdown)
            time.sleep(0.05)
        finally:
            self.loop.running = False
            self.loop.call_soon_threadsafe(lambda: None)
            self.loop.thread.join(5)
            for conn in list(self.conns):
                self._final_close(conn)
            self.lsock.close()
            self.loop.close()

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, *exc):
        self.stop()

    def _shutdown(self):
        for conn in list(self.conns):
            if not conn.closed and not conn.closing:
                self._drop(conn, "shutdown", error=(P.ErrorCode.SHUTTING_DOWN, 0, "mock bridge stopping"))
        for conn in list(self.conns):
            self._flush(conn)

    # ------------------------------------------------------------------ public thread-safe API

    def status(self) -> dict:
        return self.loop.run_sync(self._status_dict)

    def wait_for(self, predicate: Callable[[dict], bool], timeout: float = 5.0, interval: float = 0.01) -> dict:
        deadline = time.monotonic() + timeout
        while True:
            st = self.status()
            if predicate(st):
                return st
            if time.monotonic() > deadline:
                raise TimeoutError("mock condition not reached; last status: %r" % st)
            time.sleep(interval)

    def phone_connect(self) -> None:
        self.loop.run_sync(self._phone_connect)

    def phone_disconnect(self) -> bool:
        return self.loop.run_sync(self._phone_disconnect)

    def phone_pair(self) -> None:
        self.loop.run_sync(self._phone_pair)

    def phone_send(self, data: bytes) -> bool:
        return self.loop.run_sync(self._phone_send, bytes(data))

    def phone_received(self) -> bytes:
        return self.loop.run_sync(lambda: bytes(self.phone.capture))

    def acl_drop(self, hci_reason: int = P.HCI_CONNECTION_TIMEOUT) -> bool:
        return self.loop.run_sync(self._acl_lost, hci_reason)

    def kick(self) -> bool:
        return self.loop.run_sync(self._kick)

    def set_phone_mode(self, mode: str) -> None:
        if mode not in PHONE_MODES:
            raise ValueError("mode must be one of %s" % ", ".join(PHONE_MODES))
        self.loop.run_sync(setattr, self.phone, "mode", mode)

    _KEEP = object()

    def set_phone_rates(self, rx=_KEEP, tx=_KEEP) -> None:
        def apply():
            if rx is not self._KEEP:
                self.phone.rx_bucket.set_rate(rx)
            if tx is not self._KEEP:
                self.phone.tx_bucket.set_rate(tx)
        self.loop.run_sync(apply)

    def set_bt_state(self, state: int) -> None:
        self.loop.run_sync(self._set_bt_state, P.BtState(state))

    def set_phone_discoverable(self, discoverable: bool) -> None:
        self.loop.run_sync(setattr, self, "phone_discoverable", bool(discoverable))

    def set_scan_devices(self, devices) -> None:
        """Replace the extra simulated devices; items are (addr, cod, rssi or None, name)."""
        devices = [(P.format_addr(a), int(c), r, n) for a, c, r, n in devices]
        self.loop.run_sync(setattr, self, "scan_devices", devices)

    def inject_connect_failure(self, kind: Optional[str]) -> None:
        if kind is not None and kind not in FAILURE_KINDS:
            raise ValueError("failure kind must be one of %s" % ", ".join(FAILURE_KINDS))
        self.loop.run_sync(setattr, self, "next_failure", kind)

    def bond_list(self) -> List[Tuple[str, int]]:
        return self.loop.run_sync(lambda: list(self.bonds.items()))

    def open_pair_window(self, seconds: Optional[float] = None) -> None:
        """Open the pairing window (§4.5) for ``seconds`` (default: the short-press duration; 0 = no limit)."""
        self.loop.run_sync(self._open_pair_window, self.cfg.pair_window_s if seconds is None else seconds)

    def close_pair_window(self) -> None:
        self.loop.run_sync(self._close_pair_window)

    def long_press(self) -> str:
        """Emulate the 5 s button press: clear the binding (new random token), open the window, drop the host
        session.  Returns the new token."""
        return self.loop.run_sync(self._long_press)

    def current_psk(self) -> Optional[str]:
        return self.loop.run_sync(lambda: self.psk)

    def execute(self, line: str) -> str:
        """Run one console command (same syntax as the interactive console)."""
        return _Console(self).execute(line)

    # ------------------------------------------------------------------ helpers

    def _now(self) -> float:
        return time.monotonic()

    def _free_heap(self) -> int:
        h2b = len(getattr(self, "h2b", b""))
        host = getattr(self, "host", None)
        return 152_000 - h2b - (host.out_bytes if host else 0)

    def _host_ready(self) -> bool:
        return self.host is not None and self.host.state == "READY" and not self.host.closing

    def _flags(self) -> int:
        f = 0
        working = self.bt_state == P.BtState.WORKING
        if working and self.pairing_mode:
            f |= P.StatusFlag.DISCOVERABLE
        if working and self.connectable:
            f |= P.StatusFlag.CONNECTABLE
        if self.pairing_mode:
            f |= P.StatusFlag.PAIRING_MODE
        if self.acl_peer:
            f |= P.StatusFlag.ACL_CONNECTED
        if self.session:
            f |= P.StatusFlag.RFCOMM_OPEN
        if self.attempt:
            f |= P.StatusFlag.CONNECTING
        if self.host_confirms:
            f |= P.StatusFlag.HOST_CONFIRMS
        return int(f)

    def _reported_local_addr(self) -> str:
        return self.local_addr if self.bt_state == P.BtState.WORKING else P.ZERO_ADDR

    def _pairing_remaining(self) -> int:
        if not self.pairing_mode or self.pairing_deadline is None:
            return 0
        return min(0xFFFF, max(1, math.ceil(self.pairing_deadline - self._now())))

    def _status_body(self, cls=P.StatusBody) -> P.StatusBody:
        s = self.session
        heap = self._free_heap()
        self.min_free_heap = min(self.min_free_heap, heap)
        return cls(
            bt_state=int(self.bt_state), flags=self._flags(), local_addr=self._reported_local_addr(),
            bond_count=len(self.bonds), server_channel=self.cfg.server_channel,
            acl_peer=self.acl_peer or P.ZERO_ADDR,
            session_id=s.id if s else 0, rfcomm_peer=s.peer if s else P.ZERO_ADDR,
            rfcomm_channel=s.channel if s else 0, rfcomm_direction=s.direction if s else 0,
            rfcomm_mtu=s.mtu if s else 0,
            uptime_s=int(self._now() - self.start_time) & 0xFFFFFFFF, free_heap=heap,
            min_free_heap=self.min_free_heap,
            rx_bytes=self.rx_bytes & 0xFFFFFFFF, tx_bytes=self.tx_bytes & 0xFFFFFFFF,
            dropped_bytes=self.dropped_bytes & 0xFFFFFFFF,
            b2h_used=min(0xFFFF, self.host.out_bytes if self.host else 0), b2h_capacity=self.cfg.b2h_capacity,
            h2b_used=min(0xFFFF, len(self.h2b)), h2b_capacity=self.cfg.h2b_capacity,
            pairing_remaining_s=self._pairing_remaining(), wifi_rssi=self.cfg.wifi_rssi, name=self.cfg.name)

    def _status_dict(self) -> dict:
        s = self.session
        ph = self.phone
        return {
            "bt_state": int(self.bt_state), "flags": self._flags(), "local_addr": self.local_addr,
            "connectable": self.connectable, "pairing_mode": self.pairing_mode,
            "host_confirms": self.host_confirms, "pairing_remaining_s": self._pairing_remaining(),
            "host": None if self.host is None else {"peer": "%s:%d" % self.host.peer[:2],
                                                    "name": self.host.client_name,
                                                    "encrypted": self.host.encrypt},
            "encryption": {"supported": self.cfg.encryption and self.cfg.auth,
                           "required": self.cfg.require_encryption},
            "handshaking": self.handshaking is not None,
            "connections": len([c for c in self.conns if not c.closed]),
            "acl_peer": self.acl_peer,
            "session": None if s is None else dataclasses.asdict(s),
            "inquiring": self.inquiry is not None,
            "connecting": self.attempt is not None, "tearing_down": self._tearing_down(),
            "bonds": list(self.bonds.items()),
            "pending_confirms": list(self.confirms),
            "rx_bytes": self.rx_bytes, "tx_bytes": self.tx_bytes, "dropped_bytes": self.dropped_bytes,
            "h2b_used": len(self.h2b), "b2h_used": self.host.out_bytes if self.host else 0,
            "read_paused": bool(self.host and self.host.read_paused),
            "phone": {"addr": ph.addr, "mode": ph.mode, "rx_count": ph.rx_count, "rx_crc": ph.rx_crc,
                      "tx_count": ph.tx_count, "echo_backlog": len(ph.echo_backlog),
                      "rx_rate": ph.rx_bucket.rate, "tx_rate": ph.tx_bucket.rate},
            "stats": dict(self.stats),
            "errors_sent": list(self.errors_sent),
            "last_close_reason": self.last_close_reason,
            "last_incoming_result": self.last_incoming_result,
            "pairing": {"supported": self._pairing_available(), "window_open": self.pair_window_open,
                        "window_remaining_s": self._pair_window_remaining(), "bound": self.bound},
            "internal_errors": self.loop.errors,
        }

    # ------------------------------------------------------------------ pairing window (§4.5)

    def _pairing_available(self) -> bool:
        """§4.5: firmware with pairing support and authentication enabled."""
        return self.cfg.pairing_supported and self.cfg.auth

    def _open_pair_window(self, seconds: float, auto: bool = False) -> None:
        """``auto``: the window an unbound bridge opens at start (§4.5); the first successful normal AUTH
        closes it.  Every other window (button, "window open", --pair-window-open, long press) is not
        closed by a normal AUTH."""
        if not self.cfg.pairing_supported:
            raise ValueError("pairing not supported (--no-pairing)")
        if not self.cfg.auth:
            raise ValueError("pairing unavailable: authentication is disabled (--no-auth)")
        if seconds < 0:
            raise ValueError("window duration must be >= 0")
        if self._pair_window_timer:
            self._pair_window_timer.cancel()
            self._pair_window_timer = None
        self.pair_window_open = True
        self.pair_window_auto = auto
        if seconds:
            self.pair_window_deadline = self._now() + seconds
            self._pair_window_timer = self.loop.call_later(seconds, self._close_pair_window)
        else:
            self.pair_window_deadline = None
        log.info("pairing window open (%s)", "%g s" % seconds if seconds else "no time limit")

    def _close_pair_window(self) -> None:
        if self._pair_window_timer:
            self._pair_window_timer.cancel()
            self._pair_window_timer = None
        if self.pair_window_open:
            log.info("pairing window closed")
        self.pair_window_open = False
        self.pair_window_auto = False
        self.pair_window_deadline = None

    def _pair_window_remaining(self) -> int:
        if not self.pair_window_open or self.pair_window_deadline is None:
            return 0
        return max(1, math.ceil(self.pair_window_deadline - self._now()))

    def _long_press(self) -> str:
        if not self._pairing_available():
            raise ValueError("pairing unavailable (--no-pairing or --no-auth)")
        self.psk = secrets.token_hex(16)
        self.bound = False
        self.stats["bindings_cleared"] += 1
        log.info("binding cleared: new random token %s", self.psk)
        if self.host is not None:
            self._fatal(self.host, P.ErrorCode.AUTH_FAILED, "binding cleared (long press)")
        self._open_pair_window(self.cfg.pair_window_s)
        return self.psk

    def _load_bonds(self) -> None:
        path = self.cfg.bonds_file
        if not path or not os.path.exists(path):
            return
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        for b in data.get("bonds", []):
            self.bonds[P.format_addr(b["addr"])] = int(b["link_key_type"])

    def _save_bonds(self) -> None:
        path = self.cfg.bonds_file
        if not path:
            return
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump({"bonds": [{"addr": a, "link_key_type": t} for a, t in self.bonds.items()]}, fh, indent=2)
        os.replace(tmp, path)

    # ------------------------------------------------------------------ socket handling

    def _on_accept(self, _mask):
        try:
            sock, peer = self.lsock.accept()
        except (BlockingIOError, InterruptedError):
            return
        except OSError as e:
            log.warning("accept failed: %s", e)
            return
        if self.handshaking is not None:
            # §4.4: only one connection may be handshaking; further ones are closed directly.
            log.info("closing extra connection from %s:%d (a handshake is in progress)", *peer[:2])
            self.stats["rejected_while_handshaking"] += 1
            sock.close()
            return
        sock.setblocking(False)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        if self.cfg.tcp_sndbuf:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, self.cfg.tcp_sndbuf)
        if self.cfg.tcp_rcvbuf:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, self.cfg.tcp_rcvbuf)
        conn = _Conn(sock, peer)
        self.conns.add(conn)
        self.handshaking = conn
        conn.handshake_timer = self.loop.call_later(self.cfg.handshake_timeout, self._handshake_timeout, conn)
        self.stats["accepted"] += 1
        log.info("%r accepted", conn)
        self._update_interest(conn)

    def _update_interest(self, conn: _Conn) -> None:
        if conn.closed:
            return
        ev = 0
        if conn.closing or not conn.read_paused:
            ev |= selectors.EVENT_READ
        if conn.out:
            ev |= selectors.EVENT_WRITE
        self.loop.set_interest(conn.sock, ev, lambda mask, c=conn: self._on_conn_event(c, mask))

    def _on_conn_event(self, conn: _Conn, mask: int) -> None:
        if mask & selectors.EVENT_WRITE and not conn.closed:
            self._flush(conn)
        if mask & selectors.EVENT_READ and not conn.closed:
            self._read(conn)

    def _read(self, conn: _Conn) -> None:
        try:
            data = conn.sock.recv(RECV_SIZE)
        except (BlockingIOError, InterruptedError):
            return
        except OSError as e:
            self._conn_lost(conn, "recv error: %s" % e)
            return
        if not data:
            self._conn_lost(conn, "peer closed the connection")
            return
        if conn.closing:
            return                                   # draining after ERROR
        conn.parser.append(data)
        self._process_input(conn)

    def _conn_lost(self, conn: _Conn, why: str) -> None:
        if conn.closing:
            self._final_close(conn)
        else:
            self._drop(conn, why)

    def _enqueue(self, conn: _Conn, data: bytes, frame: Optional[P.Frame] = None) -> None:
        if conn.closed:
            return
        if not conn.out:
            conn.write_progress = self._now()
        if conn.tx is not None:
            # §4.6: sealed lazily in _flush; the buffer accounting counts the wire size (+16-byte tag) now.
            conn.out.append(_Unsealed(data))
            conn.out_bytes += len(data) + BC.TAG_LEN
        else:
            conn.out.append(data)
            conn.out_bytes += len(data)
        if log.isEnabledFor(logging.DEBUG):
            f = frame or P.Frame(data[2], struct.unpack(">H", data[4:6])[0], data[8:])
            log.debug("%r TX %s", conn, P.describe_frame(f))
        self._update_interest(conn)

    def _flush(self, conn: _Conn) -> None:
        progressed = False
        while conn.out and not conn.closed:
            head = conn.out[0]
            unsealed = None
            if type(head) is _Unsealed:
                # The frame's first byte is about to go out: it takes the next counter now (§4.6) ...
                unsealed = head
                d = head.data
                head = conn.out[0] = conn.tx.seal_frame(d[2], struct.unpack_from(">H", d, 4)[0],
                                                        d[P.HEADER_SIZE:], d[3])
            chunk = memoryview(head)[conn.head_sent:]
            if self.cfg.write_chunk:
                chunk = chunk[: self.cfg.write_chunk]
            try:
                n = conn.sock.send(chunk)
            except (BlockingIOError, InterruptedError):
                n = 0
            except OSError as e:
                self._conn_lost(conn, "send error: %s" % e)
                return
            if n <= 0:
                if unsealed is not None:
                    # ... but not a byte of it left: undo the seal so that _drop may still discard it without
                    # leaving a gap in the counters of the frames that do reach the wire.
                    conn.out[0] = unsealed
                    conn.tx.counter -= 1
                break
            if unsealed is not None:
                self.stats["frames_sealed"] += 1
            progressed = True
            conn.head_sent += n
            conn.out_bytes -= n
            if conn.head_sent == len(head):
                conn.out.popleft()
                conn.head_sent = 0
        if conn.closed:
            return
        if progressed:
            conn.write_progress = self._now()
        if not conn.out and conn.closing and not conn.shut_wr:
            try:
                conn.sock.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            conn.shut_wr = True
        self._update_interest(conn)
        if progressed and conn is self.host:
            self._pump_soon()

    def _final_close(self, conn: _Conn, abort: bool = False) -> None:
        if conn.closed:
            return
        conn.closed = True
        conn.state = "CLOSED"
        for t in (conn.handshake_timer, conn.linger_timer):
            if t:
                t.cancel()
        try:
            self.loop.set_interest(conn.sock, 0, None)
        except (ValueError, OSError):
            pass
        if abort:
            try:
                linger = struct.pack("HH", 1, 0) if os.name == "nt" else struct.pack("ii", 1, 0)
                conn.sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, linger)
            except OSError:
                pass
        try:
            conn.sock.close()
        except OSError:
            pass
        self.conns.discard(conn)

    def _drop(self, conn: _Conn, reason: str, error: Optional[Tuple[int, int, str]] = None,
              abort: bool = False) -> None:
        """End a connection.  ``error`` = (code, detail, msg) sends a best-effort ERROR first."""
        if conn.closed or conn.closing:
            return
        was_host = conn is self.host
        if conn is self.handshaking:
            self.handshaking = None
        self._release_pairing(conn)
        if conn.handshake_timer:
            conn.handshake_timer.cancel()
        conn.state = "CLOSED"
        conn.pending_data = None
        conn.read_paused = False
        if error is not None:
            code, detail, msg = error
            self.errors_sent.append(P.error_name(code))
            del self.errors_sent[:-100]
            log.info("%r ERROR %s (%s)", conn, P.error_name(code), msg)
        else:
            log.info("%r closed: %s", conn, reason)
        if error is not None and not abort:
            keep = 1 if conn.head_sent and conn.out else 0      # never cut a frame in half
            discarded = list(conn.out)[keep:]
            if discarded:
                # §4.6: discarded frames have not been sealed (_Unsealed), so they used no counter; the final ERROR
                # takes the next one.  If even AUTH_OK never left, no encrypted frame may follow it: the ERROR
                # then goes out in plaintext, like any ERROR before AUTH_OK.
                self.stats["frames_discarded"] += len(discarded)
                if conn.tx is not None and any(e is conn.auth_ok_entry for e in discarded):
                    conn.tx = None
            if keep:
                head = conn.out[0]
                conn.out.clear()
                conn.out.append(head)
                conn.out_bytes = len(head) - conn.head_sent
            else:
                conn.out.clear()
                conn.out_bytes = 0
            conn.closing = True
            self._enqueue(conn, P.ErrorMsg(code, detail, msg[: P.ERROR_MSG_MAX]).frame())
            conn.linger_timer = self.loop.call_later(LINGER_S, self._final_close, conn)
            self._update_interest(conn)
        else:
            self._final_close(conn, abort=abort)
        if was_host:
            self.host = None
            self.last_close_reason = reason if error is None else P.error_name(error[0])
            self._end_host_session()

    def _fatal(self, conn: _Conn, code: int, msg: str, detail: int = 0) -> None:
        self._drop(conn, P.error_name(code), error=(code, detail, msg))

    def _handshake_timeout(self, conn: _Conn) -> None:
        if conn.state in ("CONNECTED", "AUTHENTICATING") and not conn.closing:
            self._fatal(conn, P.ErrorCode.HANDSHAKE_TIMEOUT, "handshake not completed in time")

    def _kick(self) -> bool:
        if self.host is None:
            return False
        self.stats["kicked"] += 1
        self._drop(self.host, "kicked (abrupt TCP close)", abort=True)
        return True

    def _end_host_session(self) -> None:
        """§9.3 "Host Session ends": close RFCOMM, cancel the outgoing connect, clear both buffers.
        ACL link, pairing mode and HOST_CONFIRMS are kept."""
        if self._auto_timer:
            self._auto_timer.cancel()
            self._auto_timer = None
        self._inquiry_stop()                  # §5.11: no host left to receive INQUIRY_COMPLETE
        if self.session is not None or self.attempt is not None:
            self.teardown_until = self._now() + self.cfg.teardown_delay      # §5.3 / §7: reported as "no session"
        self._clear_attempt()
        self._close_rfcomm(P.CloseReason.BRIDGE_ERROR, notify=False)
        self.h2b.clear()
        self.h2b_full_since = None
        # Confirmation requests can no longer be forwarded: apply the no-host policy.
        for pc in list(self.confirms.values()):
            pc.timer.cancel()
            del self.confirms[pc.addr]
            accept = self.cfg.no_host_pairing == "accept" and self.pairing_mode
            self._resolve_confirm(pc, accept, P.HCI_AUTHENTICATION_FAILURE)
        self._last_bt_state = None

    def _housekeeping(self) -> None:
        try:
            self._check_timeouts()
        finally:
            self.loop.call_later(HOUSEKEEPING_S, self._housekeeping)

    def _check_timeouts(self) -> None:
        now = self._now()
        host = self.host
        if host is not None and not host.closing and host.read_paused:
            self._probe_paused(host)
            host = self.host
        if host is not None and not host.closing:
            idle = int(self.cfg.idle_timeout_s)
            if idle and not host.read_paused and now - host.last_rx >= idle:
                self._fatal(host, P.ErrorCode.IDLE_TIMEOUT, "no frame received for %d s" % idle)
            elif host.out and now - host.write_progress >= self.cfg.write_stall_timeout:
                self.stats["write_stalls"] += 1
                self._drop(host, "TCP write stalled for %.1f s" % self.cfg.write_stall_timeout, abort=True)
        if self.session is not None and self.h2b_full_since is not None:
            since = max(self.h2b_full_since, self.last_tx_progress)
            if now - since >= self.cfg.tx_stall_timeout:
                self.stats["tx_stalls"] += 1
                self._close_rfcomm(P.CloseReason.TX_STALL)

    def _probe_paused(self, conn: _Conn) -> None:
        """§8.4: while reads are paused by backpressure nothing watches the socket, but a host may escape a
        stall by closing the connection; the RFCOMM session must then close at once, not after TX_STALL.
        Peek without consuming: EOF or a reset means the connection is gone."""
        try:
            data = conn.sock.recv(1, socket.MSG_PEEK)
        except (BlockingIOError, InterruptedError):
            return
        except OSError as e:
            self.stats["lost_while_paused"] += 1
            self._conn_lost(conn, "connection lost while reads were paused: %s" % e)
            return
        if not data:
            self.stats["lost_while_paused"] += 1
            self._conn_lost(conn, "peer closed the connection while reads were paused")

    # ------------------------------------------------------------------ host frames

    def _process_input(self, conn: _Conn) -> None:
        while not conn.closed and not conn.closing:
            if conn.pending_data is not None and not self._store_pending(conn):
                break
            try:
                frame = conn.parser.next_frame()
                if frame is not None and conn.rx is not None:
                    frame = conn.rx.open_frame(frame)        # §4.6: framing checked first, then the tag
            except BC.DecryptError as e:
                self.stats["decrypt_failures"] += 1
                self._fatal(conn, P.ErrorCode.DECRYPT_FAILED, str(e))
                return
            except P.FrameError as e:
                self._fatal(conn, e.code, str(e))
                return
            if frame is None:
                break
            if log.isEnabledFor(logging.DEBUG):
                log.debug("%r RX %s", conn, P.describe_frame(frame))
            self._handle_frame(conn, frame)
        if conn.closed or conn.closing:
            return
        paused = conn.pending_data is not None
        if paused and not conn.read_paused:
            self.stats["h2b_read_pauses"] += 1
        elif conn.read_paused and not paused:
            conn.last_rx = self._now()       # idle timer restarts when reading resumes
        conn.read_paused = paused
        self._update_interest(conn)

    def _handle_frame(self, conn: _Conn, frame: P.Frame) -> None:
        t = frame.type
        if t == P.MsgType.ERROR:
            try:
                err = P.ErrorMsg.decode(frame.payload)
                log.info("%r host sent ERROR %s %r", conn, err.code_name, err.msg)
            except P.DecodeError:
                log.info("%r host sent a malformed ERROR", conn)
            self._drop(conn, "host sent ERROR")
            return
        if t == P.MsgType.PAIR_REQUEST:
            self.stats["pair_requests"] += 1
        elif t == P.MsgType.AUTH:
            self.stats["auth_frames"] += 1
        if conn.state == "CONNECTED":
            if t != P.MsgType.HELLO:
                self._fatal(conn, P.ErrorCode.UNEXPECTED_MESSAGE, "expected HELLO, got %s" % P.type_name(t))
            else:
                self._on_hello(conn, frame)
        elif conn.state == "AUTHENTICATING":
            if t == P.MsgType.PAIR_REQUEST and self._pairing_available():
                self._on_pair_request(conn, frame)
            elif t != P.MsgType.AUTH:
                self._fatal(conn, P.ErrorCode.UNEXPECTED_MESSAGE, "expected AUTH, got %s" % P.type_name(t))
            else:
                self._on_auth(conn, frame)
        elif conn.state == "READY":
            conn.last_rx = self._now()
            self._on_ready_frame(conn, frame)

    def _on_hello(self, conn: _Conn, frame: P.Frame) -> None:
        try:
            hello = P.Hello.decode(frame.payload)
        except P.DecodeError as e:
            self._fatal(conn, P.ErrorCode.UNEXPECTED_MESSAGE, "bad HELLO: %s" % e)
            return
        if frame.payload[24] > P.HELLO_NAME_MAX:
            self._fatal(conn, P.ErrorCode.UNEXPECTED_MESSAGE, "bad HELLO: name_len > 32")
            return
        lo = max(hello.min_version, P.SUPPORTED_MIN_VERSION)
        hi = min(hello.max_version, P.SUPPORTED_MAX_VERSION)
        if lo > hi:
            self._fatal(conn, P.ErrorCode.UNSUPPORTED_VERSION,
                        "bridge supports versions %d..%d" % (P.SUPPORTED_MIN_VERSION, P.SUPPORTED_MAX_VERSION),
                        detail=(P.SUPPORTED_MIN_VERSION << 8) | P.SUPPORTED_MAX_VERSION)
            return
        requested = self.cfg.encryption and hello.encryption_requested     # --no-encryption: flags ignored
        if self.cfg.require_encryption and not requested:
            self.stats["encryption_refused"] += 1
            self._fatal(conn, P.ErrorCode.ENCRYPTION_REQUIRED, "this bridge only accepts encrypted sessions")
            return
        conn.client_nonce = hello.client_nonce
        conn.server_nonce = os.urandom(P.NONCE_LEN)
        conn.client_name = hello.name
        conn.hello_flags = frame.payload[6]          # §4.6: the byte as received, including unknown bits
        flags = P.HELLO_ACK_FLAG_AUTH_REQUIRED if self.cfg.auth else 0
        if self._pairing_available():
            flags |= P.HELLO_ACK_FLAG_PAIRING_SUPPORTED
            if self.pair_window_open:
                flags |= P.HELLO_ACK_FLAG_PAIRING_OPEN
        conn.encrypt = bool(requested and self.cfg.auth)     # no PSK without authentication: never encrypt
        if conn.encrypt:
            flags |= P.HELLO_ACK_FLAG_ENCRYPTED
        conn.hello_ack_flags = flags
        ack = P.HelloAck(version=hi, flags=flags,
                         max_payload=P.MAX_PAYLOAD, idle_timeout_s=int(self.cfg.idle_timeout_s),
                         fw_version=tuple(self.cfg.fw_version), server_nonce=conn.server_nonce, name=self.cfg.name)
        conn.state = "AUTHENTICATING"
        self._enqueue(conn, ack.frame())

    def _on_pair_request(self, conn: _Conn, frame: P.Frame) -> None:
        """§4.5 PAIR_REQUEST in AUTHENTICATING (check order: see MOCK_CHOICES)."""
        if conn.pair_requested:
            self._fatal(conn, P.ErrorCode.UNEXPECTED_MESSAGE, "second PAIR_REQUEST")
            return
        conn.pair_requested = True
        if len(frame.payload) != BP.KEY_LEN:
            self._fatal(conn, P.ErrorCode.UNEXPECTED_MESSAGE, "PAIR_REQUEST payload is not 32 bytes")
            return
        if not self.pair_window_open:
            self._fatal(conn, P.ErrorCode.PAIRING_NOT_ALLOWED, "pairing window closed")
            return
        if self.pairing_conn is not None and self.pairing_conn is not conn:
            self._fatal(conn, P.ErrorCode.PAIRING_NOT_ALLOWED, "another pairing in progress")
            return
        self.pairing_conn = conn         # single-pairing lock: released by _release_pairing on every exit path
        host_pub = bytes(frame.payload)
        private, bridge_pub = BP.generate_keypair()
        shared = BP.x25519(private, host_pub)
        if BP.is_all_zero(shared):
            self.stats["pair_zero_secret"] += 1
            self._fatal(conn, P.ErrorCode.UNEXPECTED_MESSAGE, "all-zero shared secret")
            return
        conn.pair_response_sent = False
        conn.pair_psk = BP.derive_psk(shared, conn.client_nonce, conn.server_nonce, host_pub, bridge_pub)
        self.stats["pair_exchanges"] += 1
        data = P.PairResponse(bridge_pub).frame()
        if self.cfg.pair_delay:
            self.loop.call_later(self.cfg.pair_delay, self._send_pair_response, conn, data)
        else:
            self._send_pair_response(conn, data)

    def _send_pair_response(self, conn: _Conn, data: bytes) -> None:
        if conn.state == "AUTHENTICATING" and not conn.closing and not conn.closed:
            conn.pair_response_sent = True
            self._enqueue(conn, data)

    def _release_pairing(self, conn: _Conn) -> None:
        """Release the single-pairing lock if ``conn`` holds it."""
        if self.pairing_conn is conn:
            self.pairing_conn = None

    def _on_auth(self, conn: _Conn, frame: P.Frame) -> None:
        if conn.pair_psk is not None and not conn.pair_response_sent:
            self._fatal(conn, P.ErrorCode.UNEXPECTED_MESSAGE, "AUTH before PAIR_RESPONSE")
            return
        if len(frame.payload) < P.MAC_LEN:
            self._fatal(conn, P.ErrorCode.UNEXPECTED_MESSAGE, "AUTH body shorter than 32 bytes")
            return
        pairing = conn.pair_psk is not None
        if self.cfg.auth:
            psk = conn.pair_psk if pairing else self.psk
            expected = P.mac_host(psk, conn.client_nonce, conn.server_nonce)
            if not P.macs_equal(frame.payload[:P.MAC_LEN], expected):
                self.stats["auth_failures"] += 1
                self._fatal(conn, P.ErrorCode.AUTH_FAILED, "bad mac")
                return
            reply = P.mac_bridge(psk, conn.client_nonce, conn.server_nonce)
            was_bound = self.bound
            self.bound = True            # §4.5: any successful authentication binds the bridge
            if not pairing and not was_bound and self.pair_window_open and self.pair_window_auto:
                # §4.5: the window opened automatically at start closes once the bridge is bound;
                # a window opened on request (button etc.) stays open.
                log.info("%r bound the bridge: automatic pairing window closed", conn)
                self._close_pair_window()
            if pairing:
                # §4.5: only now is the new PSK saved; a successful pairing closes any window.
                self.psk = psk
                self._close_pair_window()
                self.stats["pairings"] += 1
                log.info("%r paired: new PSK saved", conn)
            self._release_pairing(conn)
        else:
            reply = bytes(P.MAC_LEN)
        conn.handshake_timer.cancel()
        self.handshaking = None
        old = self.host
        if old is not None:
            # §4.4 / §9.3: the old session ends first, then the new one gets BRIDGE_READY.
            self.stats["sessions_replaced"] += 1
            self._fatal(old, P.ErrorCode.SESSION_REPLACED, "replaced by a new authenticated host")
        conn.state = "READY"
        conn.last_rx = self._now()
        self.host = conn
        self.stats["host_sessions"] += 1
        snapshot = self._status_body(P.BridgeReady)
        conn.auth_ok_entry = P.AuthOk(reply).frame()
        self._enqueue(conn, conn.auth_ok_entry)
        if conn.encrypt:
            # §4.6: keys from the PSK just verified (the new one when pairing) and the flags bytes as on the wire.
            # Every host frame after AUTH and every bridge frame after AUTH_OK (starting with BRIDGE_READY) is
            # encrypted.
            key_h2b, key_b2h = BC.derive_session_keys(psk, conn.client_nonce, conn.server_nonce, conn.hello_flags,
                                                      conn.hello_ack_flags)
            conn.rx = BC.FrameCipher(key_h2b)
            conn.tx = BC.FrameCipher(key_b2h)
            self.stats["encrypted_sessions"] += 1
        self._enqueue(conn, snapshot.frame())
        self._last_bt_state = self._bt_state_tuple()
        log.info("%r READY (client %r)", conn, conn.client_name)
        if self.cfg.phone_auto_connect is not None:
            self._auto_timer = self.loop.call_later(self.cfg.phone_auto_connect, self._auto_connect, conn)

    def _auto_connect(self, conn: _Conn) -> None:
        if conn is self.host and self.session is None and self.attempt is None:
            self._phone_connect()

    def _on_ready_frame(self, conn: _Conn, frame: P.Frame) -> None:
        t = frame.type
        if t == P.MsgType.DATA:
            self._on_host_data(conn, frame)
        elif t == P.MsgType.PING:
            if len(frame.payload) > P.PING_MAX_PAYLOAD:
                log.warning("%r ignoring PING with %d-byte payload (max 16)", conn, len(frame.payload))
                self.stats["oversized_pings"] += 1
            else:
                self._send_event(P.Pong(frame.payload).frame(frame.id))
        elif t in (P.MsgType.HELLO, P.MsgType.AUTH):
            self._fatal(conn, P.ErrorCode.UNEXPECTED_MESSAGE, "%s after handshake" % P.type_name(t))
        elif t in self._COMMANDS:
            if frame.id == 0:
                log.warning("%r ignoring %s with request id 0", conn, P.type_name(t))
                self.stats["ignored_id0_commands"] += 1
            else:
                self._run_command(conn, frame)
        elif P.COMMAND_TYPE_MIN <= t <= P.COMMAND_TYPE_MAX and frame.id != 0:
            self._send_event(P.Response(P.ErrorCode.UNSUPPORTED).frame(frame.id))
        else:
            log.debug("%r ignoring frame type 0x%02X", conn, t)
            self.stats["ignored_frames"] += 1

    def _send_event(self, data: bytes) -> bool:
        """Queue a non-DATA frame for the READY host (events, RESPONSE, PONG)."""
        conn = self.host
        if conn is None or conn.closing or conn.closed:
            return False
        if conn.out_bytes + len(data) + (BC.TAG_LEN if conn.tx is not None else 0) > self.cfg.b2h_capacity:
            self.stats["slow_consumer"] += 1
            self._fatal(conn, P.ErrorCode.SLOW_CONSUMER, "event queue overflow")
            return False
        self._enqueue(conn, data)
        return True

    def _event(self, msg: P.Message) -> bool:
        return self._send_event(msg.frame())

    def _on_host_data(self, conn: _Conn, frame: P.Frame) -> None:
        n = len(frame.payload)
        if n == 0:
            return
        s = self.session
        if s is None or frame.id != s.id:
            self.dropped_bytes += n
            self.stats["dropped_frames"] += 1
            return
        conn.pending_data = (s.id, memoryview(frame.payload))
        self._store_pending(conn)
        self._pump_soon()

    def _store_pending(self, conn: _Conn) -> bool:
        sid, mv = conn.pending_data
        if self.session is None or self.session.id != sid:
            conn.pending_data = None             # session closed meanwhile: buffered data is discarded
            return True
        free = self.cfg.h2b_capacity - len(self.h2b)
        if free > 0:
            self.h2b += mv[:free]
            mv = mv[free:]
        if len(mv):
            conn.pending_data = (sid, mv)
            if self.h2b_full_since is None:
                self.h2b_full_since = self._now()
            return False
        conn.pending_data = None
        return True

    # ------------------------------------------------------------------ commands

    def _run_command(self, conn: _Conn, frame: P.Frame) -> None:
        handler = self._COMMANDS[frame.type]
        try:
            status, detail, body, after = handler(self, frame.payload)
        except P.DecodeError as e:
            log.info("%r %s: %s", conn, P.type_name(frame.type), e)
            status, detail, body, after = P.ErrorCode.INVALID_PARAM, 0, b"", None
        self._send_event(P.Response(int(status), detail, body).frame(frame.id))
        if after is not None and self.host is conn:
            after()

    def _cmd_get_status(self, body):
        return P.ErrorCode.OK, 0, self._status_body().encode(), None

    def _cmd_rfcomm_connect(self, body):
        m = P.RfcommConnect.decode(body)
        if (m.mode not in (P.CONNECT_MODE_CHANNEL, P.CONNECT_MODE_SDP) or P.is_zero_addr(m.addr)
                or (m.mode == P.CONNECT_MODE_CHANNEL
                    and not P.RFCOMM_CHANNEL_MIN <= m.channel <= P.RFCOMM_CHANNEL_MAX)):
            return P.ErrorCode.INVALID_PARAM, 0, b"", None
        if self.bt_state != P.BtState.WORKING:
            return P.ErrorCode.BT_NOT_READY, 0, b"", None
        if self.session is not None or self.attempt is not None or self._tearing_down() or self.inquiry is not None:
            return P.ErrorCode.BUSY, 0, b"", None           # §5.11: inquiry and RFCOMM are mutually exclusive
        # §6.8: in mode 1 everything before the channel is known (paging for the SDP query included) is stage 0.
        stage = P.STAGE_SDP if m.mode == P.CONNECT_MODE_SDP else P.STAGE_RFCOMM
        self.attempt = _Attempt(m.addr, m.mode, m.channel, m.uuid, stage, failure=self.next_failure)
        self.next_failure = None
        self.attempt.guard = self.loop.call_later(self.cfg.connect_guard_timeout, self._connect_guard, self.attempt)
        return P.ErrorCode.OK, 0, b"", lambda a=self.attempt: self._connect_next(a, self._connect_step_acl)

    def _tearing_down(self) -> bool:
        return self._now() < self.teardown_until

    def _cmd_rfcomm_disconnect(self, body):
        m = P.RfcommDisconnect.decode(body)
        if self.session is not None and m.session_id in (0, self.session.id):
            return P.ErrorCode.OK, 0, b"", lambda: self._close_rfcomm(P.CloseReason.HOST_REQUEST)
        if m.session_id == 0 and self.attempt is not None:
            return P.ErrorCode.OK, 0, b"", lambda: self._fail_connect(P.ErrorCode.CANCELLED, 0)
        return P.ErrorCode.NOT_CONNECTED, 0, b"", None

    def _cmd_bt_disconnect(self, body):
        m = P.BtDisconnect.decode(body)
        if self.acl_peer is None or not (P.is_zero_addr(m.addr) or m.addr == self.acl_peer):
            return P.ErrorCode.NOT_CONNECTED, 0, b"", None
        return P.ErrorCode.OK, 0, b"", lambda: self._acl_lost(P.HCI_LOCAL_HOST_TERMINATED, by_host=True)

    def _cmd_set_pairing_mode(self, body):
        m = P.SetPairingMode.decode(body)
        if self.bt_state != P.BtState.WORKING:
            return P.ErrorCode.BT_NOT_READY, 0, b"", None
        self._apply_pairing_mode(m.enable, m.host_confirms, m.timeout_s)
        return P.ErrorCode.OK, 0, b"", self._maybe_emit_bt_state

    def _cmd_set_connectable(self, body):
        m = P.SetConnectable.decode(body)
        if m.enable not in (0, 1):
            return P.ErrorCode.INVALID_PARAM, 0, b"", None
        if self.bt_state != P.BtState.WORKING:
            return P.ErrorCode.BT_NOT_READY, 0, b"", None
        self.connectable = bool(m.enable)
        return P.ErrorCode.OK, 0, b"", self._maybe_emit_bt_state

    def _cmd_pairing_reply(self, body):
        m = P.PairingReply.decode(body)
        if m.accept not in (0, 1):
            return P.ErrorCode.INVALID_PARAM, 0, b"", None
        pending = self.confirms.pop(m.addr, None)
        if pending is None:
            return P.ErrorCode.NOT_FOUND, 0, b"", None
        pending.timer.cancel()
        return P.ErrorCode.OK, 0, b"", lambda: self._resolve_confirm(pending, bool(m.accept), P.HCI_AUTHENTICATION_FAILURE)

    def _cmd_list_bonds(self, body):
        bl = P.BondList([P.BondEntry(a, t) for a, t in list(self.bonds.items())[:255]])
        return P.ErrorCode.OK, 0, bl.encode(), None

    def _cmd_delete_bond(self, body):
        m = P.DeleteBond.decode(body)
        if m.addr not in self.bonds:
            return P.ErrorCode.NOT_FOUND, 0, b"", None
        del self.bonds[m.addr]
        self._save_bonds()
        return P.ErrorCode.OK, 0, b"", None

    def _cmd_clear_bonds(self, body):
        self.bonds.clear()
        self._save_bonds()
        return P.ErrorCode.OK, 0, b"", None

    def _cmd_inquiry_start(self, body):
        m = P.InquiryStart.decode(body)
        if not P.INQUIRY_DURATION_MIN <= m.duration <= P.INQUIRY_DURATION_MAX or m.flags != 0:
            return P.ErrorCode.INVALID_PARAM, 0, b"", None
        if self.bt_state != P.BtState.WORKING:
            return P.ErrorCode.BT_NOT_READY, 0, b"", None
        if self.inquiry is not None or self.session is not None or self.attempt is not None or self._tearing_down():
            return P.ErrorCode.BUSY, 0, b"", None
        inq = self.inquiry = _Inquiry()
        return P.ErrorCode.OK, 0, b"", lambda: self._inquiry_begin(inq, m.duration)

    def _cmd_inquiry_cancel(self, body):
        inq = self.inquiry
        if inq is None:
            return P.ErrorCode.NOT_CONNECTED, 0, b"", None
        return P.ErrorCode.OK, 0, b"", lambda: self._inquiry_finish(inq, P.InquiryReason.CANCELLED)

    _COMMANDS = {
        P.MsgType.GET_STATUS: _cmd_get_status,
        P.MsgType.RFCOMM_CONNECT: _cmd_rfcomm_connect,
        P.MsgType.RFCOMM_DISCONNECT: _cmd_rfcomm_disconnect,
        P.MsgType.BT_DISCONNECT: _cmd_bt_disconnect,
        P.MsgType.SET_PAIRING_MODE: _cmd_set_pairing_mode,
        P.MsgType.SET_CONNECTABLE: _cmd_set_connectable,
        P.MsgType.PAIRING_REPLY: _cmd_pairing_reply,
        P.MsgType.LIST_BONDS: _cmd_list_bonds,
        P.MsgType.DELETE_BOND: _cmd_delete_bond,
        P.MsgType.CLEAR_BONDS: _cmd_clear_bonds,
        P.MsgType.INQUIRY_START: _cmd_inquiry_start,
        P.MsgType.INQUIRY_CANCEL: _cmd_inquiry_cancel,
    }

    # ------------------------------------------------------------------ inquiry (§5.11, §6.9, §6.10)

    def _inquiry_devices(self) -> list:
        """(addr, cod, rssi, name) of every device that answers now: the phone, then --scan-device ones."""
        devices = []
        if self.phone_discoverable:
            devices.append((self.phone.addr, self.cfg.phone_cod, self.cfg.phone_rssi, self.phone.name))
        devices.extend(self.scan_devices)
        return devices

    def _inquiry_begin(self, inq: _Inquiry, duration: int) -> None:
        if inq is not self.inquiry:
            return
        total = duration * self.cfg.inquiry_unit_s
        devices = self._inquiry_devices()
        for k, dev in enumerate(devices):
            inq.timers.append(self.loop.call_later(total * (k + 1) / (len(devices) + 1), self._inquiry_emit, inq, dev))
        inq.timers.append(self.loop.call_later(total, self._inquiry_finish, inq, P.InquiryReason.TIMEOUT))

    @staticmethod
    def _truncate_name(name: str) -> str:
        """§6.9: at most 32 bytes of UTF-8, never cut inside a character."""
        return name.encode("utf-8")[:P.INQUIRY_NAME_MAX].decode("utf-8", errors="ignore")

    def _inquiry_emit(self, inq: _Inquiry, dev) -> None:
        if inq is not self.inquiry:
            return
        addr, cod, rssi, name = dev
        if addr in inq.seen:                       # §6.9: one result per address
            return
        inq.seen.add(addr)
        inq.reported += 1
        self._event(P.InquiryResult(addr, cod, rssi, self._truncate_name(name)))

    def _inquiry_stop(self) -> Optional[_Inquiry]:
        """Forget the running inquiry without any event."""
        inq = self.inquiry
        self.inquiry = None
        if inq is not None:
            for t in inq.timers:
                t.cancel()
        return inq

    def _inquiry_finish(self, inq: _Inquiry, reason: int, bt_status: int = 0) -> None:
        if inq is not self.inquiry:
            return
        self._inquiry_stop()
        self.stats["inquiries"] += 1
        self._event(P.InquiryComplete(int(reason), bt_status, min(255, inq.reported), 0))

    # ------------------------------------------------------------------ controller / scan state

    def _bt_state_tuple(self):
        return (int(self.bt_state), self._flags() & P.BT_STATE_FLAGS_MASK, self._reported_local_addr(),
                self.pairing_deadline if self.pairing_mode else None)

    def _maybe_emit_bt_state(self) -> None:
        cur = self._bt_state_tuple()
        if cur == self._last_bt_state:
            return
        self._last_bt_state = cur
        self._event(P.BtStateEvent(int(self.bt_state), self._flags() & P.BT_STATE_FLAGS_MASK,
                                   self._reported_local_addr(), self._pairing_remaining()))

    def _apply_pairing_mode(self, enable: bool, host_confirms: bool, timeout_s: int) -> None:
        self.host_confirms = host_confirms
        self.pairing_mode = enable
        if self.pairing_timer:
            self.pairing_timer.cancel()
            self.pairing_timer = None
        self.pairing_deadline = None
        if enable and timeout_s:
            self.pairing_deadline = self._now() + timeout_s
            self.pairing_timer = self.loop.call_later(timeout_s, self._pairing_expired)

    def _pairing_expired(self) -> None:
        self.pairing_timer = None
        self.pairing_mode = False
        self.pairing_deadline = None
        log.info("pairing mode timed out")
        self._maybe_emit_bt_state()

    def _set_bt_state(self, state: P.BtState) -> None:
        if state != P.BtState.WORKING:
            if self.inquiry is not None:
                self._inquiry_finish(self.inquiry, P.InquiryReason.ABORTED)
            if self.attempt is not None:
                self._fail_connect(P.ErrorCode.BT_NOT_READY, 0)
            if self.session is not None:
                self._close_rfcomm(P.CloseReason.BRIDGE_ERROR)
            if self.acl_peer is not None:
                self._acl_lost(P.HCI_LOCAL_HOST_TERMINATED)
            for pc in list(self.confirms.values()):
                pc.timer.cancel()
                self._resolve_confirm(pc, False, P.HCI_AUTHENTICATION_FAILURE)
            self.confirms.clear()
            # §5.6: leaving WORKING switches pairing mode off (HOST_CONFIRMS is kept); the BT_STATE below
            # reports it together with the controller state.
            self._apply_pairing_mode(False, self.host_confirms, 0)
        self.bt_state = state
        self._maybe_emit_bt_state()

    # ------------------------------------------------------------------ ACL / pairing

    def _acl_up(self, addr: str, direction: int) -> None:
        self.acl_peer = addr
        self._event(P.AclConnected(addr, direction))

    def _acl_lost(self, hci_reason: int, by_host: bool = False) -> bool:
        addr = self.acl_peer
        if addr is None:
            return False
        pc = self.confirms.pop(addr, None)
        if pc is not None:
            pc.timer.cancel()
            self._resolve_confirm(pc, False, hci_reason)
        if self.attempt is not None and self.attempt.addr == addr:
            self._fail_connect(P.ErrorCode.CANCELLED if by_host else P.ErrorCode.BT_ERROR,
                               0 if by_host else hci_reason)
        if self.session is not None:
            if by_host:
                self._close_rfcomm(P.CloseReason.HOST_REQUEST)
            else:
                self._close_rfcomm(P.CloseReason.ACL_LOST, hci_reason)
        self.acl_peer = None
        self._event(P.AclDisconnected(addr, hci_reason))
        return True

    def _phone_pair(self) -> None:
        if not self._phone_can_page():
            return
        if self.acl_peer is None:
            self._acl_up(self.phone.addr, P.DIRECTION_INCOMING)
        self._pairing(self.phone.addr, then=None)

    def _phone_can_page(self) -> bool:
        if self.acl_peer == self.phone.addr:
            return True                         # existing link: page scan is not needed (§5.7)
        if self.bt_state != P.BtState.WORKING or not self.connectable:
            self.last_incoming_result = "not_connectable"
            log.info("phone: page failed (bridge not connectable)")
            return False
        return True

    def _pairing(self, addr: str, then: Optional[Callable[[], None]]) -> None:
        """Pairing initiated by the phone (§5.6 rules)."""
        if not self.pairing_mode:
            self._pairing_done(addr, P.HCI_PAIRING_NOT_ALLOWED, None)
            self.last_incoming_result = "pairing_rejected"
            return
        if self.host_confirms:
            if self._host_ready():
                timer = self.loop.call_later(self.cfg.confirm_timeout, self._confirm_timeout, addr)
                self.confirms[addr] = _PendingConfirm(addr, timer, self.phone.show_numeric, then)
                self._event(P.PairingConfirmRequest(addr, self.phone.numeric,
                                                    P.CONFIRM_FLAG_SHOW_NUMERIC if self.phone.show_numeric else 0))
                return
            if self.cfg.no_host_pairing != "accept":
                self._pairing_done(addr, P.HCI_AUTHENTICATION_FAILURE, None)
                self.last_incoming_result = "pairing_rejected"
                return
        self._pairing_done(addr, 0, P.LINK_KEY_UNAUTHENTICATED_P256)
        if then:
            self.loop.call_later(self.cfg.connect_delay, then)

    def _confirm_timeout(self, addr: str) -> None:
        pc = self.confirms.pop(addr, None)
        if pc is not None:
            log.info("pairing confirmation for %s timed out", addr)
            self._resolve_confirm(pc, False, P.HCI_AUTHENTICATION_FAILURE)

    def _resolve_confirm(self, pc: _PendingConfirm, accept: bool, fail_status: int) -> None:
        if accept:
            key = P.LINK_KEY_AUTHENTICATED_P256 if pc.show_numeric else P.LINK_KEY_UNAUTHENTICATED_P256
            self._pairing_done(pc.addr, 0, key)
            if pc.then:
                self.loop.call_later(self.cfg.connect_delay, pc.then)
        else:
            self._pairing_done(pc.addr, fail_status, None)
            self.last_incoming_result = "pairing_rejected"

    def _pairing_done(self, addr: str, status: int, link_key_type: Optional[int]) -> None:
        bonded = 0
        if status == 0 and link_key_type is not None:
            self.bonds.pop(addr, None)
            self.bonds[addr] = link_key_type
            self._save_bonds()
            bonded = 1
        self._event(P.PairingComplete(addr, status, bonded))

    # ------------------------------------------------------------------ incoming RFCOMM (phone side)

    def _phone_connect(self) -> None:
        if not self._phone_can_page():
            return
        if self.acl_peer is None:
            self._acl_up(self.phone.addr, P.DIRECTION_INCOMING)
        if self.phone.addr not in self.bonds:
            self._pairing(self.phone.addr, then=self._phone_open_rfcomm)
        else:
            self.loop.call_later(self.cfg.connect_delay, self._phone_open_rfcomm)

    def _phone_open_rfcomm(self) -> None:
        if self.acl_peer != self.phone.addr:
            self.last_incoming_result = "acl_lost"
            return
        if not self._host_ready():
            # §9.3: no host -> refuse the RFCOMM connection; ACL and bond are unaffected.
            self.stats["incoming_rejected"] += 1
            self.last_incoming_result = "rejected_no_host"
            log.info("phone: incoming RFCOMM rejected (no host session)")
            return
        if (self.session is not None or self.attempt is not None or self._tearing_down()
                or self.inquiry is not None or not self.cfg.server_channel):
            self.stats["incoming_rejected"] += 1
            self.last_incoming_result = "rejected_busy"
            log.info("phone: incoming RFCOMM rejected (busy)")
            return
        self.last_incoming_result = "opened"
        self._open_session(self.phone.addr, self.cfg.server_channel, P.DIRECTION_INCOMING)

    def _phone_disconnect(self) -> bool:
        if self.session is None:
            return False
        self._close_rfcomm(P.CloseReason.REMOTE)
        return True

    def _phone_send(self, data: bytes) -> bool:
        if self.session is None:
            return False
        self.phone.outbox += data
        self._pump_soon()
        return True

    # ------------------------------------------------------------------ outgoing RFCOMM

    def _connect_next(self, attempt: _Attempt, step) -> None:
        if attempt is self.attempt:
            attempt.timer = self.loop.call_later(self.cfg.connect_delay, step, attempt)

    def _connect_step_acl(self, a: _Attempt) -> None:
        if a is not self.attempt:
            return
        if a.failure == "hang":
            return                                  # nothing answers; the guard timer fires
        # Mode 1 queries SDP first (on the unauthenticated link, like the firmware); pairing happens
        # while the RFCOMM channel is set up.
        nxt = self._connect_step_sdp if a.mode == P.CONNECT_MODE_SDP else self._connect_step_pair
        if self.acl_peer == a.addr:
            self._connect_next(a, nxt)
            return
        if a.addr != self.phone.addr or a.failure == "page_timeout" or self.acl_peer is not None:
            self._fail_connect(P.ErrorCode.BT_ERROR, P.HCI_PAGE_TIMEOUT)
            return
        self._acl_up(a.addr, P.DIRECTION_OUTGOING)
        self._connect_next(a, nxt)

    def _connect_step_pair(self, a: _Attempt) -> None:
        if a is not self.attempt:
            return
        a.stage = P.STAGE_RFCOMM                    # §6.8: pairing is stage 1 in both modes
        if a.addr not in self.bonds:
            # §5.3: a host-initiated connection authorises pairing with that address.
            if a.failure == "auth_failure":
                self._pairing_done(a.addr, P.HCI_AUTHENTICATION_FAILURE, None)
                self._fail_connect(P.ErrorCode.BT_ERROR, P.HCI_AUTHENTICATION_FAILURE)
                return
            self._pairing_done(a.addr, 0, P.LINK_KEY_UNAUTHENTICATED_P256)
        elif a.failure == "auth_failure":
            self._fail_connect(P.ErrorCode.BT_ERROR, P.HCI_AUTHENTICATION_FAILURE)
            return
        self._connect_next(a, self._connect_step_rfcomm)

    def _connect_step_sdp(self, a: _Attempt) -> None:
        if a is not self.attempt:
            return
        channel = self.phone.services.get(a.uuid)
        if channel is None or a.failure == "sdp_not_found":
            self._fail_connect(P.ErrorCode.NOT_FOUND, 0)      # still stage 0
            return
        a.channel = channel
        a.stage = P.STAGE_RFCOMM                    # §6.8: the channel is known, RFCOMM establishment starts
        self._connect_next(a, self._connect_step_pair)

    def _connect_step_rfcomm(self, a: _Attempt) -> None:
        if a is not self.attempt:
            return
        if a.failure == "rfcomm_refused" or a.channel not in self.phone.services.values():
            self._fail_connect(P.ErrorCode.BT_ERROR, P.HCI_REJECTED_LIMITED_RESOURCES)
            return
        self._clear_attempt()
        self._open_session(a.addr, a.channel, P.DIRECTION_OUTGOING)

    def _connect_guard(self, a: _Attempt) -> None:
        if a is self.attempt:
            self._fail_connect(P.ErrorCode.TIMEOUT, 0)

    def _clear_attempt(self) -> Optional[_Attempt]:
        a = self.attempt
        if a is not None:
            for t in (a.timer, a.guard):
                if t:
                    t.cancel()
        self.attempt = None
        return a

    def _fail_connect(self, error: int, bt_status: int) -> None:
        a = self._clear_attempt()
        if a is not None:
            self._event(P.RfcommConnectFailed(a.addr, int(error), bt_status, a.stage))

    # ------------------------------------------------------------------ RFCOMM session + data pump

    def _open_session(self, peer: str, channel: int, direction: int) -> None:
        sid = self.next_session_id
        self.next_session_id = 1 if sid >= 0xFFFF else sid + 1
        self.session = _Session(sid, peer, channel, direction, self.cfg.mtu)
        self.phone.reset_session()
        self.h2b.clear()
        self.h2b_full_since = None
        self.last_tx_progress = self._now()
        self._credit_blocked = False
        self.stats["sessions_opened"] += 1
        self._event(P.RfcommOpened(sid, peer, channel, direction, self.cfg.mtu))
        if self._pump_timer is None:
            self._pump_timer = self.loop.call_later(self.cfg.tick, self._pump_tick)

    def _close_rfcomm(self, reason: int, hci_reason: int = 0, notify: bool = True) -> None:
        s = self.session
        if s is None:
            return
        self.session = None
        self.h2b.clear()                          # host data not yet sent to RFCOMM is discarded
        self.h2b_full_since = None
        host = self.host
        resume = host is not None and host.pending_data is not None
        if host is not None:
            host.pending_data = None
        self.phone.echo_backlog.clear()
        self.phone.outbox.clear()
        log.info("RFCOMM session %d closed (%s)", s.id, P.CloseReason(reason).name)
        if notify:
            self._event(P.RfcommClosed(s.id, int(reason), hci_reason))
        if resume and self.host is host:
            self.loop.call_later(0, self._process_input, host)

    def _pump_soon(self) -> None:
        if not self._pump_scheduled:
            self._pump_scheduled = True
            self.loop.call_later(0, self._pump)

    def _pump_tick(self) -> None:
        self._pump_timer = None
        try:
            self._pump()
        finally:
            if self.session is not None:
                self._pump_timer = self.loop.call_later(self.cfg.tick, self._pump_tick)

    def _pump(self) -> None:
        self._pump_scheduled = False
        s = self.session
        if s is None:
            return
        now = self._now()
        ph = self.phone
        # Bridge -> phone (RFCOMM TX): limited by the phone's credits (receive rate / buffer).
        if self.h2b:
            n = min(len(self.h2b), ph.rx_bucket.available(now), ph.can_receive())
            if n > 0:
                data = bytes(self.h2b[:n])
                del self.h2b[:n]
                ph.rx_bucket.consume(n)
                ph.receive(data)
                self.tx_bytes += n
                self.last_tx_progress = now
        # Phone -> bridge (RFCOMM RX): credits only while the B->H buffer has room for data.
        host = self.host
        if host is not None and not host.closing and host.state == "READY":
            budget = ph.tx_bucket.available(now)
            pkt = min(s.mtu, P.BRIDGE_DATA_EMIT_MAX)
            while budget > 0 and ph.has_output() and self.session is s:
                credit = (self.cfg.b2h_capacity - self.cfg.event_reserve - host.out_bytes - P.HEADER_SIZE
                          - (BC.TAG_LEN if host.tx is not None else 0))
                if credit <= 0:
                    if not self._credit_blocked:
                        self.stats["credit_stalls"] += 1
                        self._credit_blocked = True
                    break
                self._credit_blocked = False
                data = ph.take(min(pkt, budget, credit))
                if not data:
                    break
                budget -= len(data)
                ph.tx_bucket.consume(len(data))
                self.rx_bytes += len(data)
                self._enqueue(host, P.encode_frame(P.MsgType.DATA, s.id, data))
            if host.pending_data is not None:
                self._process_input(host)
        full = (host is not None and host.pending_data is not None) or len(self.h2b) >= self.cfg.h2b_capacity
        if not full:
            self.h2b_full_since = None
        elif self.h2b_full_since is None:
            self.h2b_full_since = now


# ---------------------------------------------------------------------------
# Console
# ---------------------------------------------------------------------------

CONSOLE_HELP = """\
Console commands:
  status                         show bridge, link and phone state
  phone connect                  phone pages the bridge and opens RFCOMM (pairs first if not bonded)
  phone disconnect               phone closes the RFCOMM channel (RFCOMM_CLOSED reason REMOTE)
  phone pair                     phone pages the bridge and starts pairing only
  phone send <hex>               phone sends these bytes on the open RFCOMM session
  phone mode <echo|sink|source>  change the phone behaviour
  phone discoverable <on|off>    whether the phone answers INQUIRY_START (default on)
  phone rate <rx|tx> <B/s|off>   rate-limit the phone (rx = bridge->phone, tx = phone->bridge; 0 = stalled)
  acl drop [hci_reason]          link loss (default 0x08 connection timeout)
  kick                           drop the host TCP connection abruptly (RST, no ERROR)
  bt <off|init|working|error>    change the simulated controller state
  fail <kind|none>               inject a failure into the next RFCOMM_CONNECT:
                                 page_timeout, auth_failure, sdp_not_found, rfcomm_refused, hang
  bonds [clear]                  list (or clear) the bond list
  button                         short press: open the pairing window (section 4.5) for --pair-window-s seconds
  button long                    long press: clear the binding (new random token, printed), open the window,
                                 drop the current host session
  window open [SECONDS]          open the pairing window (0 = no time limit; default --pair-window-s)
  window close                   close the pairing window
  help                           this text
  quit                           stop the mock"""


class _Console:
    def __init__(self, mock: MockBridge):
        self.mock = mock

    def execute(self, line: str) -> str:
        args = line.split()
        if not args:
            return ""
        cmd, rest = args[0].lower(), args[1:]
        m = self.mock
        try:
            if cmd == "help":
                return CONSOLE_HELP
            if cmd == "status":
                return json.dumps(m.status(), indent=2, default=str)
            if cmd == "phone" and rest:
                sub = rest[0].lower()
                if sub == "connect":
                    m.phone_connect()
                    return "phone: connecting"
                if sub == "disconnect":
                    return "phone: RFCOMM closed" if m.phone_disconnect() else "phone: no RFCOMM session"
                if sub == "pair":
                    m.phone_pair()
                    return "phone: pairing started"
                if sub == "send" and len(rest) >= 2:
                    data = bytes.fromhex("".join(rest[1:]))
                    return "phone: queued %d bytes" % len(data) if m.phone_send(data) else "phone: no RFCOMM session"
                if sub == "discoverable" and len(rest) == 2 and rest[1].lower() in ("on", "off"):
                    m.set_phone_discoverable(rest[1].lower() == "on")
                    return "phone: discoverable %s" % rest[1].lower()
                if sub == "mode" and len(rest) == 2:
                    m.set_phone_mode(rest[1].lower())
                    return "phone: mode %s" % rest[1].lower()
                if sub == "rate" and len(rest) == 3 and rest[1] in ("rx", "tx"):
                    value = None if rest[2].lower() in ("off", "none", "unlimited") else float(rest[2])
                    m.set_phone_rates(**{rest[1]: value})
                    return "phone: %s rate %s" % (rest[1], "unlimited" if value is None else "%g B/s" % value)
            if cmd == "acl" and rest and rest[0] == "drop":
                reason = int(rest[1], 0) if len(rest) > 1 else P.HCI_CONNECTION_TIMEOUT
                return "ACL dropped" if m.acl_drop(reason) else "no ACL link"
            if cmd == "kick":
                return "host connection dropped" if m.kick() else "no host session"
            if cmd == "bt" and len(rest) == 1:
                states = {"off": 0, "init": 1, "working": 2, "error": 3}
                m.set_bt_state(states[rest[0].lower()])
                return "bt state %s" % rest[0].lower()
            if cmd == "fail" and len(rest) == 1:
                kind = None if rest[0].lower() == "none" else rest[0].lower()
                m.inject_connect_failure(kind)
                return "next RFCOMM_CONNECT failure: %s" % (kind or "none")
            if cmd == "button" and not rest:
                m.open_pair_window()
                return "pairing window open (%g s)" % m.cfg.pair_window_s
            if cmd == "button" and len(rest) == 1 and rest[0].lower() == "long":
                token = m.long_press()
                return "binding cleared: new random token %s; pairing window open (%g s)" % (token, m.cfg.pair_window_s)
            if cmd == "window" and rest and rest[0].lower() == "open" and len(rest) <= 2:
                seconds = float(rest[1]) if len(rest) == 2 else m.cfg.pair_window_s
                m.open_pair_window(seconds)
                return "pairing window open (%s)" % ("%g s" % seconds if seconds else "no time limit")
            if cmd == "window" and len(rest) == 1 and rest[0].lower() == "close":
                m.close_pair_window()
                return "pairing window closed"
            if cmd == "bonds":
                if rest and rest[0] == "clear":
                    m.loop.run_sync(lambda: (m.bonds.clear(), m._save_bonds()))
                    return "bonds cleared"
                return "\n".join("%s link_key_type=0x%02X" % b for b in m.bond_list()) or "(no bonds)"
        except (ValueError, KeyError) as e:
            return "error: %s" % e
        return "unknown command (type 'help')"


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _parse_service(text: str) -> Tuple[str, int]:
    uuid_text, _, ch = text.rpartition("=")
    if not uuid_text:
        raise argparse.ArgumentTypeError("expected UUID=CHANNEL")
    return P.format_uuid(uuid_text), int(ch)


def _parse_scan_device(text: str) -> Tuple[str, int, Optional[int], str]:
    """ADDR[,COD[,RSSI[,NAME]]]: COD as 0x... or decimal, RSSI in dBm or "unknown", NAME may contain commas."""
    parts = text.split(",", 3)
    try:
        addr = P.format_addr(parts[0])
        cod = int(parts[1], 0) if len(parts) > 1 and parts[1] else 0
        rssi_text = parts[2].strip().lower() if len(parts) > 2 else "unknown"
        rssi = None if rssi_text in ("", "unknown", "none") else int(rssi_text)
    except ValueError as e:
        raise argparse.ArgumentTypeError("expected ADDR[,COD[,RSSI[,NAME]]]: %s" % e)
    if not 0 <= cod <= 0xFFFFFF or (rssi is not None and not -128 <= rssi <= 126):
        raise argparse.ArgumentTypeError("COD must fit 24 bits and RSSI be -128..126 or unknown")
    return addr, cod, rssi, parts[3] if len(parts) > 3 else ""


def build_arg_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="mock_bridge.py",
        description="Mock ESP32 Bluetooth Classic Bridge (protocol v1, docs/BRIDGE_PROTOCOL.md). "
                    "Serves one host at a time over TCP and simulates the Bluetooth side with one phone.",
        epilog=KNOWN_DIFFERENCES + "\n" + MOCK_CHOICES + "\n" + CONSOLE_HELP,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_argument_group("network")
    g.add_argument("--bind", default="0.0.0.0", help="address to listen on (default 0.0.0.0)")
    g.add_argument("--port", type=int, default=P.DEFAULT_PORT, help="TCP port (default %d)" % P.DEFAULT_PORT)
    g.add_argument("--tcp-sndbuf", type=int, help="SO_SNDBUF for host connections (makes backpressure visible sooner)")
    g.add_argument("--tcp-rcvbuf", type=int, help="SO_RCVBUF for host connections")
    g.add_argument("--write-chunk", type=int,
                   help="send at most N bytes per TCP write (exercises the client's frame reassembly)")
    g = ap.add_argument_group("authentication")
    g.add_argument("--psk", help="access token (PSK).  Default: env EBRIDGE_PSK, else a random token is printed")
    g.add_argument("--no-auth", action="store_true", help="development mode: AUTH_REQUIRED = 0, AUTH_OK is all zero")
    g = ap.add_argument_group("bridge")
    g.add_argument("--name", default="ESP32 Bridge", help="Bluetooth local name / bridge name")
    g.add_argument("--local-addr", default="24:0A:C4:00:00:01", help="the bridge's BD_ADDR")
    g.add_argument("--fw-version", default="0.1.0", help="firmware version reported in HELLO_ACK (x.y.z)")
    g.add_argument("--server-channel", type=int, default=1, help="RFCOMM server channel the bridge listens on (0 = none)")
    g.add_argument("--idle-timeout", type=int, default=P.DEFAULT_IDLE_TIMEOUT_S, help="idle timeout in s (0 = off; default 15)")
    g.add_argument("--handshake-timeout", type=float, default=P.HANDSHAKE_TIMEOUT_S, help="handshake timeout in s (default 5)")
    g.add_argument("--write-stall-timeout", type=float, default=P.WRITE_STALL_TIMEOUT_S,
                   help="close the host session when no byte can be written to TCP for this long (default 10)")
    g.add_argument("--tx-stall-timeout", type=float, default=P.TX_STALL_TIMEOUT_S,
                   help="close RFCOMM with TX_STALL when the H->B buffer is full and nothing is sent (default 10)")
    g.add_argument("--confirm-timeout", type=float, default=P.PAIRING_CONFIRM_TIMEOUT_S,
                   help="auto-reject HOST_CONFIRMS requests after this many s (default 25)")
    g.add_argument("--connect-guard-timeout", type=float, default=P.RFCOMM_CONNECT_GUARD_S,
                   help="RFCOMM_CONNECT guard timeout in s (default 30)")
    g.add_argument("--teardown-delay", type=float, default=0.2,
                   help="after a host session ends with an RFCOMM session / outgoing connect, RFCOMM_CONNECT returns "
                        "BUSY and incoming phone connections are refused for this long in s (default 0.2)")
    g.add_argument("--connect-delay", type=float, default=0.05, help="simulated duration of each connection stage (s)")
    g.add_argument("--b2h-buffer", type=int, default=P.DEFAULT_BUFFER_SIZE, help="Bridge->Host buffer in bytes (default 8192)")
    g.add_argument("--h2b-buffer", type=int, default=P.DEFAULT_BUFFER_SIZE, help="Host->Bridge buffer in bytes (default 8192)")
    g.add_argument("--event-reserve", type=int, default=1024, help="part of the B->H buffer reserved for events (default 1024)")
    g.add_argument("--mtu", type=int, default=990, help="simulated RFCOMM MTU (default 990)")
    g.add_argument("--not-connectable", action="store_true", help="start with page scan disabled")
    g.add_argument("--no-host-pairing", choices=("accept", "reject"), default="accept",
                   help="HOST_CONFIRMS policy while no host is connected (default accept while pairing mode is on)")
    g.add_argument("--wifi-rssi", type=int, default=-55, help="fake wifi_rssi in the Status Body")
    g.add_argument("--bonds-file", help="persist the bond list in this JSON file")
    g = ap.add_argument_group("simulated phone")
    g.add_argument("--phone-addr", default="AA:BB:CC:DD:EE:FF", help="the phone's BD_ADDR")
    g.add_argument("--phone-name", default="Mock iPhone", help="the phone's name (log only)")
    g.add_argument("--phone-mode", choices=PHONE_MODES, default="echo",
                   help="echo: return received bytes; sink: discard; source: send the test pattern continuously")
    g.add_argument("--phone-rx-rate", type=float, help="bytes/s the phone accepts from the bridge (0 = stalled)")
    g.add_argument("--phone-tx-rate", type=float, help="bytes/s the phone sends to the bridge")
    g.add_argument("--phone-buffer", type=int, default=8192, help="phone receive buffer / echo backlog limit")
    g.add_argument("--phone-service", action="append", type=_parse_service, metavar="UUID=CH",
                   help="SDP record the phone publishes (repeatable; default iAP2 %s=1)" % P.IAP2_DEVICE_UUID)
    g.add_argument("--phone-numeric", type=int, default=123456, help="numeric comparison value")
    g.add_argument("--phone-just-works", action="store_true", help="pairing is Just Works (SHOW_NUMERIC = 0)")
    g.add_argument("--phone-auto-connect", type=float, metavar="SECONDS",
                   help="phone connects in this many seconds after each host session becomes READY")
    g = ap.add_argument_group("inquiry (INQUIRY_START)")
    g.add_argument("--phone-not-discoverable", action="store_true",
                   help="the phone does not answer inquiries (default: it does, like an iPhone on the Bluetooth page)")
    g.add_argument("--phone-cod", type=lambda t: int(t, 0), default=0x7A020C,
                   help="Class of Device of the phone in INQUIRY_RESULT (default 0x7A020C)")
    g.add_argument("--scan-device", action="append", type=_parse_scan_device, metavar="ADDR[,COD[,RSSI[,NAME]]]",
                   help="extra device found by inquiries (repeatable); COD 0x... or decimal, RSSI dBm or 'unknown'")
    g.add_argument("--inquiry-unit", type=float, default=P.INQUIRY_UNIT_S, metavar="SECONDS",
                   help="seconds per INQUIRY_START duration unit (default 1.28; lower it to make scans faster)")
    g = ap.add_argument_group("pairing (section 4.5)")
    g.add_argument("--no-pairing", action="store_true",
                   help="behave like older firmware without pairing: no HELLO_ACK pairing flags, PAIR_REQUEST -> "
                        "ERROR(UNEXPECTED_MESSAGE)")
    g.add_argument("--pair-window-open", action="store_true",
                   help="start with the pairing window open (for --pair-window-s seconds)")
    g.add_argument("--pair-window-s", type=float, default=60.0,
                   help="how long the window stays open after a (console) button press; 0 = until closed (default 60)")
    g.add_argument("--unbound", action="store_true",
                   help="start as an unbound bridge (never paired, no build-time token): the window opens at start "
                        "for --unbound-window-s seconds and closes early when a host first authenticates")
    g.add_argument("--unbound-window-s", type=float, default=300.0,
                   help="automatic window of an unbound bridge in s (default 300)")
    g.add_argument("--pair-delay", type=float, default=0.0,
                   help="delay PAIR_RESPONSE by this many s (simulated key computation; the firmware needs ~1 s)")
    g = ap.add_argument_group("session encryption (section 4.6)")
    x = g.add_mutually_exclusive_group()
    x.add_argument("--no-encryption", action="store_true",
                   help="behave like older firmware without encryption: ignore HELLO.flags, never set HELLO_ACK "
                        "ENCRYPTED (default: encrypt when the host requests it and authentication is on)")
    x.add_argument("--require-encryption", action="store_true",
                   help="answer a HELLO without the ENCRYPTION request with ERROR(ENCRYPTION_REQUIRED)")
    g = ap.add_argument_group("misc")
    g.add_argument("--no-console", action="store_true", help="do not read commands from stdin")
    g.add_argument("-v", "--verbose", action="store_true", help="log every frame")
    return ap


def config_from_args(args) -> MockConfig:
    psk = None
    if not args.no_auth:
        psk = args.psk or os.environ.get("EBRIDGE_PSK")
        if not psk:
            psk = secrets.token_hex(12)          # hex: never starts with '-', safe to paste on a command line
            print("*** no PSK configured: generated access token %s" % psk, flush=True)
    fw = tuple(int(x) for x in args.fw_version.split("."))
    services = dict(args.phone_service) if args.phone_service else {P.IAP2_DEVICE_UUID: 1}
    return MockConfig(
        bind=args.bind, port=args.port, psk=psk, auth=not args.no_auth, name=args.name,
        local_addr=args.local_addr, fw_version=fw, server_channel=args.server_channel,
        idle_timeout_s=args.idle_timeout, handshake_timeout=args.handshake_timeout,
        write_stall_timeout=args.write_stall_timeout, tx_stall_timeout=args.tx_stall_timeout,
        confirm_timeout=args.confirm_timeout, connect_guard_timeout=args.connect_guard_timeout,
        connect_delay=args.connect_delay, teardown_delay=args.teardown_delay,
        b2h_capacity=args.b2h_buffer, h2b_capacity=args.h2b_buffer,
        event_reserve=args.event_reserve, mtu=args.mtu, connectable=not args.not_connectable,
        no_host_pairing=args.no_host_pairing, wifi_rssi=args.wifi_rssi, bonds_file=args.bonds_file,
        tcp_sndbuf=args.tcp_sndbuf, tcp_rcvbuf=args.tcp_rcvbuf, write_chunk=args.write_chunk,
        phone_addr=args.phone_addr, phone_name=args.phone_name, phone_mode=args.phone_mode,
        phone_rx_rate=args.phone_rx_rate, phone_tx_rate=args.phone_tx_rate, phone_buffer=args.phone_buffer,
        phone_services=services, phone_numeric=args.phone_numeric, phone_show_numeric=not args.phone_just_works,
        phone_auto_connect=args.phone_auto_connect, phone_discoverable=not args.phone_not_discoverable,
        phone_cod=args.phone_cod, scan_devices=list(args.scan_device or []), inquiry_unit_s=args.inquiry_unit,
        pairing_supported=not args.no_pairing, pair_window_open=args.pair_window_open,
        pair_window_s=args.pair_window_s, unbound=args.unbound, unbound_window_s=args.unbound_window_s,
        pair_delay=args.pair_delay, encryption=not args.no_encryption,
        require_encryption=args.require_encryption)


def main(argv=None) -> int:
    args = build_arg_parser().parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s.%(msecs)03d %(levelname)-5s %(message)s", datefmt="%H:%M:%S")
    try:
        cfg = config_from_args(args)
        mock = MockBridge(cfg)
    except ValueError as e:
        print("error: %s" % e, file=sys.stderr)
        return 2
    mock.start()
    print("mock bridge listening on %s:%d  (phone %s, mode %s)  type 'help' for commands"
          % (cfg.bind, mock.port, cfg.phone_addr, cfg.phone_mode), flush=True)
    pairing = mock.status()["pairing"]
    if pairing["window_open"]:
        print("pairing window open (%s)" % ("%d s" % pairing["window_remaining_s"] if pairing["window_remaining_s"]
                                            else "no time limit"), flush=True)
    print("session encryption: %s" % ("required" if cfg.require_encryption else
                                      "off (--no-encryption)" if not cfg.encryption else
                                      "unavailable (--no-auth)" if not cfg.auth else "on request"), flush=True)
    stop = threading.Event()

    def console():
        con = _Console(mock)
        for line in sys.stdin:                  # EOF (no terminal) leaves the server running
            if line.strip().lower() in ("quit", "exit"):
                stop.set()
                return
            out = con.execute(line)
            if out:
                print(out, flush=True)

    if not args.no_console:
        threading.Thread(target=console, daemon=True).start()
    try:
        while not stop.wait(0.5):
            pass
    except KeyboardInterrupt:
        pass
    mock.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
