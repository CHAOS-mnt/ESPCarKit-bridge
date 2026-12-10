"""Host-side client for the ESP32 Bluetooth Classic Bridge Protocol v1.

Blocking socket + one background reader thread (+ one keepalive thread).
Used by host_test.py and the unit tests; see docs/BRIDGE_PROTOCOL.md.

    client = BridgeClient("192.168.4.1", psk="secret")
    ready = client.connect()                 # HELLO / AUTH / BRIDGE_READY
    opened = client.open_session("AA:BB:CC:DD:EE:FF", uuid=P.IAP2_DEVICE_UUID)
    client.send_data(b"hello")
    reply = client.read_exact(5, timeout=2)
    client.close()

Pairing (§4.5) instead of a configured PSK; the new PSK is available only after mac_bridge verified:

    client = BridgeClient("192.168.4.1", pair=True)
    client.connect()                         # raises PairingWindowClosed / PairingNotSupported / ...
    save(client.paired_psk)                  # 64 lower-case hex characters

Session encryption (§4.6): ``encryption="auto"`` (default) requests it in HELLO and uses it when the bridge
selects it; ``"require"`` additionally refuses (closes without sending AUTH, ``EncryptionUnavailable``) when
HELLO_ACK lacks ENCRYPTED; ``"off"`` never requests it.  Without a PSK (and without ``pair``) "auto" does not
request it.  ``client.encrypted`` tells whether the session is encrypted.  Sealing happens inside the write
lock at the moment frames are committed to the socket, so counters follow the wire order; received frames are
opened before they are dispatched.  A frame that does not verify ends the session: a sealed
ERROR(DECRYPT_FAILED) is sent (best effort) and the client raises / records ``DecryptFailed``.

Low-level hooks for tests: ``send_raw`` (arbitrary bytes, optionally split into
chunks; NOT sealed unless ``seal=True`` - on an encrypted session unsealed bytes make the bridge answer
DECRYPT_FAILED, which is what negative tests want), ``send_frame`` (any type/id/payload, sealed like every
other frame), ``alloc_request`` (wait for a
response to a frame you built yourself), ``pause_reading`` / ``resume_reading``,
``abort`` (RST instead of FIN) and ``record_frames`` (ordered log of every frame; plaintext lengths).

Threading notes: ``on_event`` / ``on_data`` / ``on_close`` run on the reader
thread; they must not wait for a RESPONSE (that would deadlock) - hand such work
to another thread.  Without ``on_data``, received bytes go to a bounded buffer
(``data_buffer_limit``); when it is full the reader stops reading the socket,
which is real TCP backpressure but also delays RESPONSEs and events.
"""

from __future__ import annotations

import datetime
import os
import socket
import struct
import sys
import threading
import time
from typing import Callable, Iterable, List, Optional, Union

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bridge_crypto as BC  # noqa: E402
import bridge_pairing as BP  # noqa: E402
import bridge_protocol as P  # noqa: E402

SEND_BLOCKED_S = 0.1          # a send that takes at least this long counts as blocked by backpressure
IDLE, CONNECTING, OPEN = "IDLE", "CONNECTING", "OPEN"     # §9.5 RFCOMM session state (host view)
FATAL_CONFIG_ERRORS = {P.ErrorCode.AUTH_FAILED, P.ErrorCode.UNSUPPORTED_VERSION,
                       P.ErrorCode.SESSION_REPLACED,
                       P.ErrorCode.ENCRYPTION_REQUIRED}        # §4.4 / §4.6 / §9.4: never retried automatically
ENCRYPTION_POLICIES = ("auto", "require", "off")
DEFAULT_ENCRYPTION = "auto"


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------

class ClientError(Exception):
    pass


class ConnectionClosed(ClientError):
    def __init__(self, message: str, error: Optional[P.ErrorMsg] = None):
        super().__init__(message)
        self.error = error

    @property
    def code(self) -> Optional[int]:
        return self.error.code if self.error else None


class HandshakeError(ClientError):
    """Handshake failed.  ``code`` is the ERROR code sent by the bridge, if any."""

    def __init__(self, message: str, error: Optional[P.ErrorMsg] = None):
        super().__init__(message)
        self.error = error

    @property
    def code(self) -> Optional[int]:
        return self.error.code if self.error else None


class AuthError(HandshakeError):
    """The bridge's MAC did not verify, or a PSK is required but not configured."""


class DowngradeRefused(AuthError):
    """A PSK is configured but the bridge says AUTH_REQUIRED = 0 (§4.3)."""


class EncryptionUnavailable(HandshakeError):
    """``encryption="require"`` but HELLO_ACK does not have ENCRYPTED (§4.6): the client closed the connection
    without sending AUTH.  Either the bridge cannot encrypt (old firmware, authentication disabled) or
    somebody on the path removed the request bit."""


class DecryptFailed(ConnectionClosed, HandshakeError):
    """A frame received on an encrypted session did not verify (or was shorter than 16 bytes): fatal
    DECRYPT_FAILED (§4.6).  The client sent a sealed ERROR(DECRYPT_FAILED) (best effort) and closed."""

    @property
    def code(self) -> Optional[int]:
        return P.ErrorCode.DECRYPT_FAILED


class PairingError(HandshakeError):
    """Pairing (§4.5) failed before a new PSK was established.  Nothing was saved on either side."""


class PairingNotSupported(PairingError):
    """The bridge cannot pair: HELLO_ACK has PAIRING_SUPPORTED = 0, authentication is disabled
    (AUTH_REQUIRED = 0), or older firmware rejected PAIR_REQUEST with ERROR(UNEXPECTED_MESSAGE)."""


class PairingWindowClosed(PairingError):
    """HELLO_ACK says PAIRING_OPEN = 0: the pairing window is closed (no PAIR_REQUEST was sent)."""


class PairingNotAllowed(PairingError):
    """The bridge answered PAIR_REQUEST with ERROR(PAIRING_NOT_ALLOWED): the window closed in the meantime or
    another pairing is in progress."""


class RequestTimeout(ClientError):
    pass


class DataTimeout(ClientError):
    def __init__(self, message: str, partial: bytes):
        super().__init__(message)
        self.partial = partial


class CommandFailed(ClientError):
    def __init__(self, command: str, response: P.Response):
        super().__init__("%s failed: %s (detail 0x%04X)" % (command, response.status_name, response.detail))
        self.response = response


# ---------------------------------------------------------------------------
# Frame logger
# ---------------------------------------------------------------------------

REDACTED = "<redacted>"
# Handshake fields that must never reach a log: the nonces together with the MACs allow an offline attack on
# the PSK (§4.3).  (start, end) byte ranges of the nonce in the payload.
_NONCE_FIELDS = {P.MsgType.HELLO: (8, 8 + P.NONCE_LEN), P.MsgType.HELLO_ACK: (10, 10 + P.NONCE_LEN)}
_SECRET_PAYLOADS = (P.MsgType.AUTH, P.MsgType.AUTH_OK)


def describe_frame_redacted(frame: P.Frame, full_payload: bool = False, preview: int = 32) -> str:
    """Like ``P.describe_frame`` but safe for logs.

    ``AUTH`` / ``AUTH_OK``: length only.  ``HELLO`` / ``HELLO_ACK``: all fields except the nonce, which is
    replaced by ``<redacted>``.  ``DATA``: length only unless ``full_payload`` (then the full hex).
    Handshake secrets are never shown, not even with ``full_payload``.  Other frames: as ``P.describe_frame``.
    """
    t, data = frame.type, frame.payload
    if t not in _SECRET_PAYLOADS and t not in _NONCE_FIELDS and t != P.MsgType.DATA:
        return P.describe_frame(frame, full_payload, preview)
    text = "%-24s id=%-5d len=%-4d" % (frame.type_name, frame.id, len(data))
    if t == P.MsgType.DATA:
        if full_payload and data:
            text += " " + data.hex(" ")
    elif t in _NONCE_FIELDS and data:
        start, end = _NONCE_FIELDS[t]
        parts = [data[:start].hex(" ")]
        if len(data) > start:
            parts.append(REDACTED)
            if len(data) > end:
                parts.append(data[end:].hex(" "))
        text += " " + " ".join(p for p in parts if p)
    return text


class FrameLogger:
    """Timestamped log of every frame: direction, type name, id, length, hex preview.

    Handshake secrets are always redacted and ``DATA`` payloads are logged as length only; ``full_payload``
    (``host_test.py --log-payload``) shows full payload hex, including ``DATA`` and raw writes, but never the
    nonces or MACs (see ``describe_frame_redacted``).
    """

    def __init__(self, target, full_payload: bool = False, preview: int = 32):
        self._own = isinstance(target, str)
        self._fh = open(target, "a", encoding="utf-8") if self._own else target
        self.full_payload = full_payload
        self.preview = preview
        self._lock = threading.Lock()

    def _write(self, text: str) -> None:
        ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
        with self._lock:
            self._fh.write("%s %s\n" % (ts, text))
            self._fh.flush()

    def frame(self, direction: str, frame: P.Frame) -> None:
        self._write("%s %s" % (direction, describe_frame_redacted(frame, self.full_payload, self.preview)))

    def raw(self, direction: str, data: bytes) -> None:
        """Arbitrary bytes from ``send_raw`` (may contain DATA frames): length only unless ``full_payload``."""
        if self.full_payload and data:
            self._write("%s RAW len=%d %s" % (direction, len(data), data.hex(" ")))
        else:
            self._write("%s RAW len=%d" % (direction, len(data)))

    def note(self, text: str) -> None:
        self._write("-- " + text)

    def close(self) -> None:
        if self._own:
            self._fh.close()


# ---------------------------------------------------------------------------
# Client
# ---------------------------------------------------------------------------

class _Pending:
    __slots__ = ("id", "kind", "event", "result", "error", "sent_at")

    def __init__(self, id_: int, kind: int):
        self.id, self.kind = id_, kind
        self.event = threading.Event()
        self.result = None
        self.error: Optional[Exception] = None
        self.sent_at = time.monotonic()


Match = Union[int, Iterable[int], Callable[[P.Message], bool]]


class BridgeClient:
    def __init__(self, host: str = "127.0.0.1", port: int = P.DEFAULT_PORT, psk: Optional[str] = None, *,
                 name: str = "bridge_client", min_version: int = P.SUPPORTED_MIN_VERSION,
                 max_version: int = P.SUPPORTED_MAX_VERSION, connect_timeout: float = 5.0,
                 request_timeout: float = 5.0, keepalive: bool = True, dead_timeout: Optional[float] = None,
                 logger: Optional[FrameLogger] = None,
                 on_event: Optional[Callable[[P.Message], None]] = None,
                 on_data: Optional[Callable[[int, bytes], None]] = None,
                 on_close: Optional[Callable[["BridgeClient"], None]] = None,
                 data_buffer_limit: int = 8 * 1024 * 1024, sndbuf: Optional[int] = None,
                 rcvbuf: Optional[int] = None, record_frames: bool = False, max_events: int = 10000,
                 pair: bool = False, encryption: str = DEFAULT_ENCRYPTION):
        if encryption not in ENCRYPTION_POLICIES:
            raise ValueError("encryption must be one of %s" % ", ".join(ENCRYPTION_POLICIES))
        self.host, self.port, self.psk = host, port, psk
        self.encryption = encryption              # §4.6 policy: auto / require / off
        self.encrypted = False                    # True once HELLO_ACK selected encryption (set in the handshake)
        self.hello_flags = 0                      # HELLO.flags as sent (bound into the §4.6 keys)
        self._tx: Optional[BC.FrameCipher] = None     # sealing state H->B (active after AUTH was written)
        self._rx: Optional[BC.FrameCipher] = None     # opening state B->H (active after AUTH_OK was received)
        # pair=True: obtain a new PSK by pairing (§4.5) instead of using ``psk``.  ``paired_psk`` is set only
        # after mac_bridge verified with the new PSK (then ``psk`` is replaced too); see _pair_exchange.
        self.pair = pair
        self.paired_psk: Optional[str] = None
        self.name = name
        self.min_version, self.max_version = min_version, max_version
        self.connect_timeout = connect_timeout
        self.request_timeout = request_timeout
        self.keepalive = keepalive
        self.dead_timeout = dead_timeout          # None = idle_timeout_s from HELLO_ACK, 0 = off
        self.logger = logger
        self.on_event, self.on_data, self.on_close = on_event, on_data, on_close
        self.data_buffer_limit = data_buffer_limit
        self.sndbuf, self.rcvbuf = sndbuf, rcvbuf
        self.record_frames = record_frames
        self.max_events = max_events

        self.sock: Optional[socket.socket] = None
        self.parser = P.FrameParser()
        self.hello_ack: Optional[P.HelloAck] = None
        self.ready: Optional[P.StatusBody] = None
        self.session_id = 0
        self.session: Optional[P.RfcommOpened] = None
        self.rfcomm_state = IDLE
        self.error: Optional[P.ErrorMsg] = None   # ERROR frame received from the bridge
        self.close_reason = ""
        self.closed = threading.Event()
        self.frames: List[tuple] = []             # (direction, type, id, length) when record_frames
        self.dropped_data_bytes = 0
        self.decrypt_error: Optional[str] = None  # set when a received frame did not verify (§4.6)
        self.rx_data_bytes = 0
        self.tx_data_bytes = 0

        self._lock = threading.RLock()
        self._wlock = threading.Lock()
        self._pending = {}
        self._next_id = 1
        self._events: List[P.Message] = []
        self._ev_cond = threading.Condition(self._lock)
        self._data = bytearray()
        self._data_cond = threading.Condition(threading.Lock())
        self._paused = False
        self._reader_blocked = False
        self._pause_cond = threading.Condition(threading.Lock())
        self._closing = False
        self._last_rx = self._last_tx = time.monotonic()
        self._sends_inflight = 0                  # sends blocked or pending on the socket (§8.4 / §9.2)
        self._sends_lock = threading.Lock()
        self._reader: Optional[threading.Thread] = None
        self._keeper: Optional[threading.Thread] = None

    # ------------------------------------------------------------------ connection

    def __enter__(self):
        if self.sock is None:
            self.connect()
        return self

    def __exit__(self, *exc):
        self.close()

    @property
    def max_payload(self) -> int:
        """Largest payload this client may put into one frame: max_payload from HELLO_ACK (<= 4096), minus the
        16-byte tag on an encrypted session (4080, §4.6)."""
        mp = self.hello_ack.max_payload if self.hello_ack else P.MAX_PAYLOAD
        mp = min(mp, P.MAX_PAYLOAD)
        if self.encrypted:
            mp -= P.ENCRYPTION_TAG_LEN
        return max(1, mp)

    def _requests_encryption(self) -> bool:
        """HELLO ENCRYPTION bit: "require" always asks; "auto" asks only when there will be a PSK (a configured
        one or one from pairing) - without a PSK no session can be encrypted, so "auto" behaves as "off"."""
        if self.encryption == "require":
            return True
        return self.encryption == "auto" and (self.psk is not None or self.pair)

    @property
    def is_open(self) -> bool:
        return self.sock is not None and not self.closed.is_set()

    def connect(self) -> P.StatusBody:
        """TCP connect + HELLO/AUTH handshake.  Returns the BRIDGE_READY snapshot."""
        self.sock = sock = self._open_socket()
        if self.logger:
            self.logger.note("connected to %s:%d" % (self.host, self.port))
        try:
            self._handshake()
        except BaseException as e:
            self._mark_closed("handshake failed: %s" % e)
            self._close_socket()
            raise
        sock.settimeout(None)
        self._last_rx = self._last_tx = time.monotonic()
        self._reader = threading.Thread(target=self._read_loop, name="bridge-reader", daemon=True)
        self._reader.start()
        self._keeper = threading.Thread(target=self._keepalive_loop, name="bridge-keepalive", daemon=True)
        self._keeper.start()
        return self.ready

    def _open_socket(self) -> socket.socket:
        """TCP connect; buffer sizes are set before connect() so they also shape the TCP window."""
        last_error: Optional[OSError] = None
        for family, stype, proto, _, addr in socket.getaddrinfo(self.host, self.port, type=socket.SOCK_STREAM):
            sock = socket.socket(family, stype, proto)
            try:
                if self.sndbuf:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, self.sndbuf)
                if self.rcvbuf:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, self.rcvbuf)
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
                sock.settimeout(self.connect_timeout)
                sock.connect(addr)
                return sock
            except OSError as e:
                last_error = e
                sock.close()
        raise last_error or OSError("cannot resolve %s" % self.host)

    def _handshake(self) -> None:
        deadline = time.monotonic() + self.connect_timeout
        cn = os.urandom(P.NONCE_LEN)
        name = self.name.encode("utf-8")[: P.HELLO_NAME_MAX].decode("utf-8", errors="ignore")   # §4.1: 0..32 bytes
        requested = self._requests_encryption()
        self.hello_flags = P.HELLO_FLAG_ENCRYPTION if requested else 0
        self._write(P.Hello(self.min_version, self.max_version, cn, name, self.hello_flags).frame())
        ack = self._hs_expect(P.HelloAck, deadline)
        self.hello_ack = ack
        if not self.min_version <= ack.version <= self.max_version:
            # §4.2: the bridge must pick a version from the offered range; anything else cannot be spoken.
            try:
                self._write(P.ErrorMsg(P.ErrorCode.UNSUPPORTED_VERSION, (self.min_version << 8) | self.max_version,
                                       "version outside offered range").frame())
            except ClientError:
                pass
            raise HandshakeError("bridge selected protocol version %d, outside the offered range %d..%d"
                                 % (ack.version, self.min_version, self.max_version))
        if ack.encrypted and (not requested or not ack.auth_required):
            # §4.6: a bridge sets ENCRYPTED only when the HELLO asked for it, and never without authentication.
            why = "without the HELLO request" if not requested else "with AUTH_REQUIRED = 0"
            try:
                self._write(P.ErrorMsg(P.ErrorCode.UNEXPECTED_MESSAGE, 0, "ENCRYPTED " + why).frame())
            except ClientError:
                pass
            raise HandshakeError("bridge set HELLO_ACK ENCRYPTED %s (protocol violation)" % why)
        if not self.pair:
            if self.psk is not None and not ack.auth_required:
                raise DowngradeRefused("PSK configured but bridge reports AUTH_REQUIRED = 0; refusing (downgrade)")
            if self.psk is None and ack.auth_required:
                raise AuthError("bridge requires authentication but no PSK is configured")
        if self.encryption == "require" and not ack.encrypted:
            # §4.6: the only downgrade protection - close without sending AUTH (nor PAIR_REQUEST).
            raise EncryptionUnavailable(
                "encryption required but the bridge did not select it (HELLO_ACK flags 0x%02X: %s); closed without "
                "sending AUTH" % (ack.flags, "authentication disabled on the bridge" if not ack.auth_required
                                  else "old firmware, or the request was removed on the path"))
        psk = self._pair_exchange(cn, ack, deadline) if self.pair else self.psk
        mac = P.mac_host(psk, cn, ack.server_nonce) if ack.auth_required else bytes(P.MAC_LEN)
        self._write(P.Auth(mac).frame())
        if ack.encrypted:
            # §4.6: keys bind the PSK (the paired one when pairing), both nonces and both flags bytes as on the
            # wire.  Every frame after AUTH is sealed, every bridge frame after AUTH_OK is opened.
            key_h2b, key_b2h = BC.derive_session_keys(psk, cn, ack.server_nonce, self.hello_flags, ack.flags)
            with self._wlock:
                self._tx = BC.FrameCipher(key_h2b)
                self.encrypted = True
            rx = BC.FrameCipher(key_b2h)
            if self.logger:
                self.logger.note("session encrypted (ChaCha20-Poly1305, section 4.6)")
        ok = self._hs_expect(P.AuthOk, deadline)
        if ack.encrypted:
            self._rx = rx
        if ack.auth_required and not P.macs_equal(ok.mac, P.mac_bridge(psk, cn, ack.server_nonce)):
            try:
                self._write(P.ErrorMsg(P.ErrorCode.AUTH_FAILED, 0, "bridge mac mismatch").frame())
            except ClientError:
                pass
            raise AuthError("mac_bridge does not verify: the bridge does not hold the same PSK")
        if self.pair:
            # §4.5: the Host keeps the new PSK only now, after mac_bridge verified.  The bridge has saved it
            # already, so it stays valid even if BRIDGE_READY below does not arrive.
            self.psk = self.paired_psk = psk
        self._apply_ready(self._hs_expect(P.BridgeReady, deadline))

    def _pair_exchange(self, cn: bytes, ack: P.HelloAck, deadline: float) -> str:
        """§4.5: PAIR_REQUEST / PAIR_RESPONSE after HELLO_ACK; returns the candidate PSK (not yet trusted)."""
        if not ack.auth_required:
            raise PairingNotSupported("bridge has authentication disabled (AUTH_REQUIRED = 0): pairing is not "
                                      "available")
        if not ack.pairing_supported:
            raise PairingNotSupported("bridge firmware does not support pairing (HELLO_ACK PAIRING_SUPPORTED = 0)")
        if not ack.pairing_open:
            raise PairingWindowClosed("the bridge's pairing window is closed (HELLO_ACK PAIRING_OPEN = 0): open it "
                                      "on the bridge and try again")
        private, host_pub = BP.generate_keypair()
        self._write(P.PairRequest(host_pub).frame())
        try:
            resp = self._hs_expect(P.PairResponse, deadline)   # the bridge may need ~1 s (§4.5)
        except HandshakeError as e:
            if e.code == P.ErrorCode.PAIRING_NOT_ALLOWED:
                raise PairingNotAllowed("bridge refused pairing (PAIRING_NOT_ALLOWED): the window closed meanwhile "
                                        "or another pairing is in progress", e.error) from e
            if e.code == P.ErrorCode.UNEXPECTED_MESSAGE:
                raise PairingNotSupported("bridge rejected PAIR_REQUEST with UNEXPECTED_MESSAGE (firmware without "
                                          "pairing support?)", e.error) from e
            if e.error is None and str(e).startswith("malformed"):
                # §4.5: a PAIR_RESPONSE shorter than 32 bytes aborts the pairing; nothing is saved.
                try:
                    self._write(P.ErrorMsg(P.ErrorCode.UNEXPECTED_MESSAGE, 0, "short PAIR_RESPONSE").frame())
                except ClientError:
                    pass
                raise PairingError("bridge sent a PAIR_RESPONSE shorter than 32 bytes; pairing aborted") from e
            raise
        shared = BP.x25519(private, resp.public_key)
        if BP.is_all_zero(shared):
            try:
                self._write(P.ErrorMsg(P.ErrorCode.UNEXPECTED_MESSAGE, 0, "all-zero shared secret").frame())
            except ClientError:
                pass
            raise PairingError("bridge public key gives an all-zero X25519 shared secret; pairing aborted")
        return BP.derive_psk(shared, cn, ack.server_nonce, host_pub, resp.public_key)

    def _hs_expect(self, cls, deadline: float):
        while True:
            frame = self._hs_read_frame(deadline)
            if frame.type == P.MsgType.ERROR:
                err = _decode_error(frame)
                self.error = err
                raise HandshakeError("bridge sent ERROR %s (detail 0x%04X) %r" % (err.code_name, err.detail, err.msg),
                                     err)
            if frame.type == cls.TYPE:
                try:
                    return cls.decode(frame.payload)
                except P.DecodeError as e:
                    raise HandshakeError("malformed %s: %s" % (frame.type_name, e))
            if frame.type not in P.MESSAGE_CLASSES:
                continue                                  # unknown type: ignore (§2)
            raise HandshakeError("unexpected %s during handshake (expected %s)"
                                 % (frame.type_name, P.type_name(cls.TYPE)))

    def _next_frame(self) -> Optional[P.Frame]:
        """Next complete frame from the parser, opened if the B->H direction is encrypted (§4.6: framing - magic
        and the wire length - is checked by the parser first).  Raises FrameError / BC.DecryptError."""
        frame = self.parser.next_frame()
        if frame is not None and self._rx is not None:
            frame = self._rx.open_frame(frame)
        return frame

    def _decrypt_failed(self, e: Exception) -> "DecryptFailed":
        """§4.6: a received frame does not verify - send a sealed ERROR(DECRYPT_FAILED) (best effort; our own
        sending state is intact) and return the exception to raise / record."""
        try:
            self._write(P.ErrorMsg(P.ErrorCode.DECRYPT_FAILED, 0, "frame does not verify").frame())
        except ClientError:
            pass
        self.decrypt_error = str(e)
        return DecryptFailed("DECRYPT_FAILED: %s" % e)

    def _hs_read_frame(self, deadline: float) -> P.Frame:
        while True:
            try:
                frame = self._next_frame()
            except BC.DecryptError as e:
                raise self._decrypt_failed(e)
            except P.FrameError as e:
                raise HandshakeError("framing error: %s" % e)
            if frame is not None:
                self._note_rx(frame)
                return frame
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise HandshakeError("handshake timed out")
            self.sock.settimeout(remaining)
            try:
                data = self.sock.recv(65536)
            except socket.timeout:
                raise HandshakeError("handshake timed out")
            except OSError as e:
                raise HandshakeError("connection error during handshake: %s" % e)
            if not data:
                raise HandshakeError("bridge closed the connection during the handshake")
            self.parser.append(data)

    def close(self, error: Optional[P.ErrorMsg] = None) -> None:
        """Close the connection (optionally sending an ERROR first)."""
        if error is not None and self.is_open:
            try:
                self._write(error.frame())
            except ClientError:
                pass
        self._closing = True
        self._mark_closed("closed by client")
        self._close_socket()
        self._join()

    def abort(self) -> None:
        """Drop the TCP connection abruptly (RST), as a crashed host would."""
        self._closing = True                      # the reader must not shut the socket down (no FIN before the RST)
        sock = self.sock
        if sock is not None:
            try:
                linger = struct.pack("HH", 1, 0) if os.name == "nt" else struct.pack("ii", 1, 0)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, linger)
            except OSError:
                pass
            try:
                # On Linux / macOS close() does not wake a recv() blocked in the reader thread (which keeps the
                # socket open, delaying the RST); SHUT_RD wakes it without sending anything.
                sock.shutdown(socket.SHUT_RD)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass
        self._mark_closed("aborted by client")
        self._join()

    def wait_closed(self, timeout: Optional[float] = None) -> bool:
        return self.closed.wait(timeout)

    def _join(self) -> None:
        for t in (self._reader, self._keeper):
            if t is not None and t is not threading.current_thread():
                t.join(2.0)

    def _close_socket(self, shutdown: bool = True) -> None:
        sock = self.sock
        if sock is None:
            return
        if shutdown:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        try:
            sock.close()
        except OSError:
            pass

    def _mark_closed(self, reason: str) -> None:
        with self._lock:
            if self.closed.is_set():
                return
            self.close_reason = reason
            self.closed.set()
            pending = list(self._pending.values())
            self._pending.clear()
            self._ev_cond.notify_all()
        if self.logger:
            self.logger.note("connection closed: %s" % reason)
        for p in pending:
            p.error = self._closed_error()
            p.event.set()
        with self._data_cond:
            self._data_cond.notify_all()
        with self._pause_cond:
            self._pause_cond.notify_all()
        if self.on_close:
            try:
                self.on_close(self)
            except Exception:  # noqa: BLE001 - user callback
                pass

    def _closed_error(self) -> ConnectionClosed:
        if self.decrypt_error is not None:
            return DecryptFailed("connection closed: %s" % self.close_reason, self.error)
        return ConnectionClosed("connection closed: %s" % self.close_reason, self.error)

    # ------------------------------------------------------------------ writing

    def _seal_all(self, frames: List[P.Frame]) -> bytes:
        """Seal ``frames`` in order (caller holds the write lock).  All sizes are checked before the first
        counter is used, so a ValueError never leaves a gap in the counter sequence."""
        for f in frames:
            if len(f.payload) > P.ENCRYPTED_MAX_PAYLOAD:
                raise ValueError("payload of %d bytes exceeds the encrypted limit of %d bytes (section 4.6)"
                                 % (len(f.payload), P.ENCRYPTED_MAX_PAYLOAD))
        return b"".join([self._tx.seal(f) for f in frames])

    def _write(self, data: Optional[bytes], frames: Optional[List[P.Frame]] = None, raw: bool = False) -> None:
        """Write encoded frames (``data``; ``frames`` = the same frames, for logging) or raw bytes.  On an
        encrypted session the frames are sealed here, under the write lock, i.e. exactly in wire order
        (``data`` is then ignored when ``frames`` is given, else it is split into frames)."""
        if self.sock is None or self.closed.is_set():
            raise self._closed_error() if self.closed.is_set() else ClientError("not connected")
        failure = None
        with self._wlock:
            if not raw and self._tx is not None:
                if frames is None:
                    frames = BC.split_frames(data)
                data = self._seal_all(frames)
            elif data is None:
                data = b"".join([f.encode() for f in frames])
            if self.logger or self.record_frames:
                self._note_tx(data, frames, raw)
            started = self._send_begin()
            try:
                self.sock.sendall(data)
            except OSError as e:
                failure = "send failed: %s" % e
            finally:
                self._send_end(started)
            if failure is None:
                self._last_tx = time.monotonic()
        if failure is not None:
            self._mark_closed(failure)            # outside the write lock: on_close must not run under it
            raise self._closed_error()

    def _send_begin(self) -> float:
        with self._sends_lock:
            self._sends_inflight += 1
        return time.monotonic()

    def _send_end(self, started: float) -> None:
        """A send finished.  If it was blocked (backpressure), the bridge could not have answered our PINGs
        meanwhile, so the silence timer restarts now (§8.4, §9.2)."""
        now = time.monotonic()
        with self._sends_lock:
            self._sends_inflight -= 1
            if now - started >= SEND_BLOCKED_S:
                self._last_rx = max(self._last_rx, now)

    def _sending(self) -> bool:
        with self._sends_lock:
            return self._sends_inflight > 0

    def _note_tx(self, data: bytes, frames, raw: bool) -> None:
        if raw:
            if self.logger:
                self.logger.raw("TX", data)
            return
        if frames is None:
            frames = [P.Frame(data[2], struct.unpack(">H", data[4:6])[0], data[8:], data[3])]
        for f in frames:
            if self.logger:
                self.logger.frame("TX", f)
            if self.record_frames:
                self.frames.append(("TX", f.type, f.id, len(f.payload)))

    def send_raw(self, data: bytes, chunk_size: Optional[int] = None, delay: float = 0.0, seal: bool = False) -> None:
        """Write arbitrary bytes, optionally split into ``chunk_size`` writes with ``delay`` between them.
        Holds the write lock for the whole call so keepalive PINGs cannot interleave.

        The bytes are NOT sealed by default, even on an encrypted session (a test hook for malformed input:
        the bridge answers unsealed frames with DECRYPT_FAILED).  ``seal=True`` on an encrypted session: ``data``
        must be complete, well-formed plaintext frames (payload <= 4080 each); they are sealed in order under
        the write lock and the sealed bytes are then chunked as requested.  On a plaintext session ``seal`` has
        no effect."""
        if self.sock is None or self.closed.is_set():
            raise self._closed_error()
        data = bytes(data)
        frames = BC.split_frames(data) if seal and self.encrypted else None
        failure = None
        with self._wlock:
            if frames is not None:
                data = self._seal_all(frames)
            if self.logger:
                self.logger.raw("TX", data)
            step = chunk_size or len(data) or 1
            started = self._send_begin()
            try:
                for i in range(0, len(data), step):
                    self.sock.sendall(data[i:i + step])
                    if delay:
                        time.sleep(delay)
            except OSError as e:
                failure = "send failed: %s" % e
            finally:
                self._send_end(started)
            if failure is None:
                self._last_tx = time.monotonic()
        if failure is not None:
            self._mark_closed(failure)            # outside the write lock: on_close must not run under it
            raise self._closed_error()

    def send_frame(self, type_: int, id_: int = 0, payload: bytes = b"", flags: int = 0) -> None:
        frame = P.Frame(type_, id_, bytes(payload), flags)
        if self.encrypted:
            self._write(None, [frame])            # sealed inside _write
        else:
            self._write(frame.encode(), [frame])

    def send_data(self, data: bytes, session_id: Optional[int] = None, chunk: Optional[int] = None,
                  batch: int = 64 * 1024) -> None:
        """Send RFCOMM bytes as DATA frames (split at ``chunk`` <= max_payload, which is 4080 on an encrypted
        session).  Blocks while the bridge applies backpressure (§8.4)."""
        sid = self.session_id if session_id is None else session_id
        if session_id is None and sid == 0:
            raise ClientError("no RFCOMM session")
        size = min(chunk or self.max_payload, self.max_payload)
        mv = memoryview(bytes(data))
        i = 0
        while i < len(mv):
            frames = []
            n = 0
            while i < len(mv) and n < batch:
                piece = bytes(mv[i:i + size])
                frames.append(P.Frame(P.MsgType.DATA, sid, piece))
                n += len(piece) + P.HEADER_SIZE
                i += len(piece)
            self._write(None, frames)             # encoded (or sealed) as one write
        self.tx_data_bytes += len(mv)

    # ------------------------------------------------------------------ requests

    def alloc_request(self, kind: int = P.MsgType.RESPONSE) -> _Pending:
        """Reserve a request id and a waiter (for frames built by hand, e.g. with send_raw)."""
        with self._lock:
            if self.closed.is_set():
                raise self._closed_error()
            for _ in range(0x10000):
                rid = self._next_id
                self._next_id = 1 if rid >= 0xFFFF else rid + 1
                if rid not in self._pending:
                    p = _Pending(rid, kind)
                    self._pending[rid] = p
                    return p
            raise ClientError("no free request id")

    def wait_pending(self, p: _Pending, timeout: Optional[float] = None):
        if not p.event.wait(self.request_timeout if timeout is None else timeout):
            with self._lock:
                self._pending.pop(p.id, None)
            raise RequestTimeout("no reply to request id %d within timeout" % p.id)
        if p.error:
            raise p.error
        return p.result

    def request(self, type_: int, body: bytes = b"", timeout: Optional[float] = None) -> P.Response:
        p = self.alloc_request(type_)
        try:
            self.send_frame(type_, p.id, body)
        except ClientError:
            with self._lock:
                self._pending.pop(p.id, None)
            raise
        return self.wait_pending(p, timeout)

    def command(self, msg: P.Message, timeout: Optional[float] = None, check: bool = False) -> P.Response:
        resp = self.request(msg.TYPE, msg.encode(), timeout)
        if check and not resp.ok:
            raise CommandFailed(P.type_name(msg.TYPE), resp)
        return resp

    def ping(self, payload: bytes = b"", timeout: Optional[float] = None) -> float:
        """Send PING, wait for the PONG, return the round-trip time in seconds."""
        if len(payload) > P.PING_MAX_PAYLOAD:
            raise ValueError("PING payload is limited to 16 bytes")
        p = self.alloc_request(P.MsgType.PING)
        t0 = time.monotonic()
        self.send_frame(P.MsgType.PING, p.id, payload)
        pong = self.wait_pending(p, timeout)
        if pong != bytes(payload):
            raise ClientError("PONG payload mismatch")
        return time.monotonic() - t0

    # command helpers (return the RESPONSE; check=True raises CommandFailed on non-OK)
    def get_status(self, check: bool = True) -> P.StatusBody:
        return self.command(P.GetStatus(), check=check).status_body()

    def rfcomm_connect(self, addr: str, channel: Optional[int] = None, uuid: Optional[str] = None,
                       check: bool = False) -> P.Response:
        if uuid is not None:
            msg = P.RfcommConnect(addr, P.CONNECT_MODE_SDP, 0, uuid)
        else:
            msg = P.RfcommConnect(addr, P.CONNECT_MODE_CHANNEL, channel or 0, P.ZERO_UUID)
        return self.command(msg, check=check)

    def rfcomm_disconnect(self, session_id: int = 0, check: bool = False) -> P.Response:
        return self.command(P.RfcommDisconnect(session_id), check=check)

    def bt_disconnect(self, addr: Optional[str] = None, check: bool = False) -> P.Response:
        return self.command(P.BtDisconnect(addr or P.ZERO_ADDR), check=check)

    def set_pairing_mode(self, enable: bool, host_confirms: bool = False, timeout_s: int = 0,
                         check: bool = False) -> P.Response:
        return self.command(P.SetPairingMode.make(enable, host_confirms, timeout_s), check=check)

    def set_connectable(self, enable: bool, check: bool = False) -> P.Response:
        return self.command(P.SetConnectable(1 if enable else 0), check=check)

    def pairing_reply(self, addr: str, accept: bool, check: bool = False) -> P.Response:
        return self.command(P.PairingReply(addr, 1 if accept else 0), check=check)

    def list_bonds(self) -> List[P.BondEntry]:
        return self.command(P.ListBonds(), check=True).bond_list().bonds

    def delete_bond(self, addr: str, check: bool = False) -> P.Response:
        return self.command(P.DeleteBond(addr), check=check)

    def clear_bonds(self, check: bool = False) -> P.Response:
        return self.command(P.ClearBonds(), check=check)

    def inquiry_start(self, duration: int = 8, flags: int = 0, check: bool = False) -> P.Response:
        """INQUIRY_START (§5.11).  ``duration`` is in units of 1.28 s (1..48).  After an OK response the
        results arrive as INQUIRY_RESULT events and a single INQUIRY_COMPLETE (``wait_event`` / ``on_event``).
        A bridge without the feature answers UNSUPPORTED."""
        return self.command(P.InquiryStart(duration, flags), check=check)

    def inquiry_cancel(self, check: bool = False) -> P.Response:
        """INQUIRY_CANCEL (§5.11).  OK is followed by INQUIRY_COMPLETE (normally reason 1; reason 2 if the
        controller does not confirm, spec §6.10);
        NOT_CONNECTED means no inquiry is running."""
        return self.command(P.InquiryCancel(), check=check)

    def wait_inquiry_complete(self, timeout: Optional[float] = None) -> Optional[P.InquiryComplete]:
        """Wait for (and consume) the next INQUIRY_COMPLETE; None on timeout or when the connection closed."""
        return self.wait_event(P.MsgType.INQUIRY_COMPLETE, timeout)

    def open_session(self, addr: str, channel: Optional[int] = None, uuid: Optional[str] = None,
                     timeout: float = 35.0) -> P.RfcommOpened:
        """RFCOMM_CONNECT and wait for RFCOMM_OPENED (raises ClientError on RFCOMM_CONNECT_FAILED)."""
        resp = self.rfcomm_connect(addr, channel, uuid)
        if not resp.ok:
            raise CommandFailed("RFCOMM_CONNECT", resp)
        return self.finish_open_session(timeout)

    def finish_open_session(self, timeout: float = 35.0) -> P.RfcommOpened:
        """Wait for the result (RFCOMM_OPENED / RFCOMM_CONNECT_FAILED) of an accepted RFCOMM_CONNECT."""
        ev = self.wait_event((P.MsgType.RFCOMM_OPENED, P.MsgType.RFCOMM_CONNECT_FAILED), timeout)
        if ev is None:
            raise ClientError("no RFCOMM_OPENED / RFCOMM_CONNECT_FAILED within %.0f s" % timeout)
        if isinstance(ev, P.RfcommConnectFailed):
            raise ClientError("RFCOMM connect failed: error %s, bt_status 0x%02X, stage %d"
                              % (P.error_name(ev.error), ev.bt_status, ev.stage))
        return ev

    # ------------------------------------------------------------------ events

    def wait_event(self, match: Match, timeout: Optional[float] = None, consume: bool = True
                   ) -> Optional[P.Message]:
        """Return (and remove) the oldest queued event matching ``match`` (a type, several types or a
        predicate).  Returns None on timeout or when the connection is closed."""
        pred = _matcher(match)
        deadline = None if timeout is None else time.monotonic() + timeout
        with self._ev_cond:
            while True:
                for i, ev in enumerate(self._events):
                    if pred(ev):
                        return self._events.pop(i) if consume else ev
                if self.closed.is_set():
                    return None
                remaining = None if deadline is None else deadline - time.monotonic()
                if remaining is not None and remaining <= 0:
                    return None
                self._ev_cond.wait(remaining if remaining is not None else 0.5)

    def events(self, clear: bool = False) -> List[P.Message]:
        with self._lock:
            out = list(self._events)
            if clear:
                self._events.clear()
            return out

    # ------------------------------------------------------------------ data

    def data_available(self) -> int:
        with self._data_cond:
            return len(self._data)

    def read_data(self, max_bytes: int = 1 << 20, timeout: Optional[float] = None) -> bytes:
        """Return up to ``max_bytes`` received RFCOMM bytes; b"" on timeout or close."""
        deadline = None if timeout is None else time.monotonic() + timeout
        with self._data_cond:
            while not self._data:
                if self.closed.is_set():
                    return b""
                remaining = None if deadline is None else deadline - time.monotonic()
                if remaining is not None and remaining <= 0:
                    return b""
                self._data_cond.wait(remaining if remaining is not None else 0.5)
            out = bytes(self._data[:max_bytes])
            del self._data[:len(out)]
            self._data_cond.notify_all()
            return out

    def read_exact(self, n: int, timeout: float) -> bytes:
        deadline = time.monotonic() + timeout
        out = bytearray()
        while len(out) < n:
            remaining = deadline - time.monotonic()
            chunk = self.read_data(n - len(out), max(0.0, remaining)) if remaining > 0 else b""
            if not chunk:
                raise DataTimeout("received %d of %d bytes%s" % (
                    len(out), n, " (connection closed: %s)" % self.close_reason if self.closed.is_set() else ""),
                    bytes(out))
            out += chunk
        return bytes(out)

    def clear_data(self) -> None:
        with self._data_cond:
            self._data.clear()
            self._data_cond.notify_all()

    def pause_reading(self) -> None:
        """Stop reading the socket (to exercise Bridge->Host backpressure)."""
        with self._pause_cond:
            self._paused = True

    def resume_reading(self) -> None:
        with self._pause_cond:
            self._paused = False
            self._last_rx = time.monotonic()
            self._pause_cond.notify_all()

    # ------------------------------------------------------------------ reader / keepalive threads

    def _note_rx(self, frame: P.Frame) -> None:
        if self.logger:
            self.logger.frame("RX", frame)
        if self.record_frames:
            self.frames.append(("RX", frame.type, frame.id, len(frame.payload)))

    def _read_loop(self) -> None:
        try:
            while True:
                while True:
                    frame = self._next_frame()
                    if frame is None:
                        break
                    self._note_rx(frame)
                    if not self._dispatch(frame):
                        return
                with self._pause_cond:
                    while self._paused and not self.closed.is_set():
                        self._pause_cond.wait(0.2)
                if self.closed.is_set():
                    return
                data = self.sock.recv(65536)
                if not data:
                    if not self._closing:             # else close() / abort() records its own reason
                        self._mark_closed("connection closed by the bridge")
                    return
                self.parser.append(data)
        except BC.DecryptError as e:
            self._decrypt_failed(e)
            self._mark_closed("DECRYPT_FAILED: %s" % e)
        except P.FrameError as e:
            try:
                self._write(P.ErrorMsg(e.code, 0, str(e)[: P.ERROR_MSG_MAX]).frame())
            except ClientError:
                pass
            self._mark_closed("framing error: %s" % e)
        except OSError as e:
            if not self._closing:
                self._mark_closed("socket error: %s" % e)
        finally:
            # close() / abort() handle the socket themselves; after abort() a shutdown here could send a FIN
            # before the RST.
            self._close_socket(shutdown=not self._closing)

    def _dispatch(self, frame: P.Frame) -> bool:
        self._last_rx = time.monotonic()
        t = frame.type
        if t == P.MsgType.DATA:
            self._on_data(frame)
            return True
        if t in (P.MsgType.RESPONSE, P.MsgType.PONG):
            with self._lock:
                p = self._pending.pop(frame.id, None)
            if p is None:
                return True                         # late or unsolicited reply
            if t == P.MsgType.PONG:
                p.result = frame.payload
            else:
                try:
                    p.result = P.Response.decode(frame.payload)
                except P.DecodeError as e:
                    p.error = ClientError("malformed RESPONSE: %s" % e)
                if p.kind == P.MsgType.RFCOMM_CONNECT and p.result is not None and p.result.ok:
                    self.rfcomm_state = CONNECTING
            p.event.set()
            return True
        if t == P.MsgType.ERROR:
            self.error = _decode_error(frame)
            self._mark_closed("bridge sent ERROR %s %r" % (self.error.code_name, self.error.msg))
            return False
        cls = P.MESSAGE_CLASSES.get(t)
        if cls is None or t not in P.EVENT_TYPES:
            return True                             # unknown or unexpected type: ignore (§2)
        try:
            msg = cls.decode(frame.payload)
        except P.DecodeError:
            return True                             # too-short events are ignored (§2)
        self._track_session(msg)
        with self._ev_cond:
            self._events.append(msg)
            if len(self._events) > self.max_events:
                del self._events[0]
            self._ev_cond.notify_all()
        if self.on_event:
            self.on_event(msg)
        return True

    def _apply_ready(self, ready: P.StatusBody) -> None:
        self.ready = ready
        self.session_id = ready.session_id
        self.session = None
        if ready.session_id:
            self.rfcomm_state = OPEN
        elif ready.flags & P.StatusFlag.CONNECTING:
            self.rfcomm_state = CONNECTING
        else:
            self.rfcomm_state = IDLE

    def _track_session(self, msg: P.Message) -> None:
        if isinstance(msg, P.BridgeReady):
            self._apply_ready(msg)
        elif isinstance(msg, P.RfcommOpened):
            self.session_id = msg.session_id
            self.session = msg
            self.rfcomm_state = OPEN
        elif isinstance(msg, P.RfcommClosed):
            if msg.session_id == self.session_id:
                self.session_id = 0
                self.session = None
                self.rfcomm_state = IDLE
        elif isinstance(msg, P.RfcommConnectFailed):
            if self.rfcomm_state == CONNECTING:
                self.rfcomm_state = IDLE

    def _on_data(self, frame: P.Frame) -> None:
        n = len(frame.payload)
        if n == 0:
            return
        if self.session_id == 0 or frame.id != self.session_id:
            self.dropped_data_bytes += n            # §8.2: not the current session
            return
        self.rx_data_bytes += n
        if self.on_data:
            self.on_data(frame.id, frame.payload)
            return
        with self._data_cond:
            blocked = False
            while len(self._data) >= self.data_buffer_limit and not self.closed.is_set():
                blocked = self._reader_blocked = True
                self._data_cond.wait(0.2)
            if blocked:
                self._last_rx = time.monotonic()      # like resume_reading(): the silence timer restarts now
            self._reader_blocked = False
            self._data += frame.payload
            self._data_cond.notify_all()

    def _keepalive_loop(self) -> None:
        idle = self.hello_ack.idle_timeout_s if self.hello_ack else 0
        if not idle:
            return                                # §9.2: idle_timeout_s = 0 -> no keepalive, no silence rule
        interval = idle / 3.0                     # real number, no integer division
        dead = idle if self.dead_timeout is None else self.dead_timeout
        tick = max(0.05, min(0.5, interval / 4))
        while not self.closed.wait(tick):
            now = time.monotonic()
            if self.keepalive and interval and now - self._last_tx >= interval:
                try:
                    p = self.alloc_request(P.MsgType.PING)
                    self.send_frame(P.MsgType.PING, p.id, b"")
                except ClientError:
                    return
            if dead and not self._paused and not self._reader_blocked and not self._sending() \
                    and now - self._last_rx >= dead:
                self._mark_closed("no frame received for %.1f s (bridge presumed dead)" % dead)
                self._close_socket()
                return


def _decode_error(frame: P.Frame) -> P.ErrorMsg:
    try:
        return P.ErrorMsg.decode(frame.payload)
    except P.DecodeError:
        code = struct.unpack(">H", frame.payload[:2])[0] if len(frame.payload) >= 2 else 0
        return P.ErrorMsg(code, 0, "(malformed ERROR frame)")


def _matcher(match: Match) -> Callable[[P.Message], bool]:
    if callable(match):
        return match
    if isinstance(match, int):
        return lambda m, t=match: m.TYPE == t
    types = set(match)
    return lambda m: m.TYPE in types


# ---------------------------------------------------------------------------
# Reconnection (§9.4)
# ---------------------------------------------------------------------------

class Backoff:
    """Exponential back-off: 0.5 s, doubling, capped at 5 s (§9.4)."""

    def __init__(self, initial: float = P.RECONNECT_BACKOFF_INITIAL_S, maximum: float = P.RECONNECT_BACKOFF_MAX_S,
                 factor: float = 2.0):
        self.initial, self.maximum, self.factor = initial, maximum, factor
        self._next = initial

    def next(self) -> float:
        d = self._next
        self._next = min(self._next * self.factor, self.maximum)
        return d

    def reset(self) -> None:
        self._next = self.initial


def is_fatal_config_error(exc: BaseException) -> bool:
    """Errors that need a configuration change; do not retry them blindly (§9.4)."""
    if isinstance(exc, (AuthError, PairingError, EncryptionUnavailable)):
        return True
    return isinstance(exc, HandshakeError) and exc.code in FATAL_CONFIG_ERRORS


def connect_with_retry(factory: Callable[[], BridgeClient], timeout: Optional[float] = None,
                       backoff: Optional[Backoff] = None, stop: Optional[threading.Event] = None,
                       on_retry: Optional[Callable[[BaseException, float], None]] = None) -> BridgeClient:
    """Create and connect clients with back-off until one succeeds.

    Raises the last error when ``timeout`` expires, when ``stop`` is set, or immediately
    for errors that need a configuration change or a user decision (AUTH_FAILED, UNSUPPORTED_VERSION,
    SESSION_REPLACED, PSK problems).
    """
    backoff = backoff or Backoff()
    deadline = None if timeout is None else time.monotonic() + timeout
    while True:
        client = factory()
        try:
            client.connect()
            return client
        except (OSError, ClientError) as e:
            if is_fatal_config_error(e):
                raise
            delay = backoff.next()
            if (stop is not None and stop.is_set()) or (deadline is not None and time.monotonic() + delay > deadline):
                raise
            if on_retry:
                on_retry(e, delay)
            if stop is not None:
                if stop.wait(delay):
                    raise
            else:
                time.sleep(delay)


class ReconnectingClient:
    """Keeps a session up: reconnects with back-off whenever the connection drops.

    ``factory`` returns a new, unconnected BridgeClient.  ``on_connected(client)`` runs after
    every successful handshake (rebuild state from ``client.ready`` there, §9.4).
    """

    def __init__(self, factory: Callable[[], BridgeClient],
                 on_connected: Optional[Callable[[BridgeClient], None]] = None,
                 on_disconnected: Optional[Callable[[BridgeClient], None]] = None,
                 backoff: Optional[Backoff] = None):
        self.factory = factory
        self.on_connected, self.on_disconnected = on_connected, on_disconnected
        self.backoff = backoff or Backoff()
        self.client: Optional[BridgeClient] = None
        self.fatal_error: Optional[BaseException] = None
        self.connections = 0
        self._stop = threading.Event()
        self._connected = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def start(self) -> "ReconnectingClient":
        self._thread = threading.Thread(target=self._run, name="bridge-reconnect", daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        if self.client is not None:
            self.client.close()
        if self._thread is not None:
            self._thread.join(5)

    def wait_connected(self, timeout: Optional[float] = None) -> Optional[BridgeClient]:
        return self.client if self._connected.wait(timeout) else None

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                client = connect_with_retry(self.factory, backoff=self.backoff, stop=self._stop)
            except BaseException as e:  # noqa: BLE001
                if is_fatal_config_error(e):
                    self.fatal_error = e
                return
            self.backoff.reset()
            self.client = client
            self.connections += 1
            self._connected.set()
            if self.on_connected:
                self.on_connected(client)
            while not client.closed.wait(0.2):
                if self._stop.is_set():
                    client.close()
                    return
            self._connected.clear()
            if self.on_disconnected:
                self.on_disconnected(client)
            if client.error is not None and client.error.code in FATAL_CONFIG_ERRORS:
                self.fatal_error = HandshakeError("bridge sent %s" % client.error.code_name, client.error)
                return
            if self._stop.wait(self.backoff.next()):
                return
