"""Codec for the ESP32 Bluetooth Classic Bridge Protocol v1.

Pure encoding/decoding, no sockets.  The authoritative specification is
docs/BRIDGE_PROTOCOL.md; section numbers below refer to it.

Conventions used by the dataclasses in this module:
  * BD_ADDR fields are strings "AA:BB:CC:DD:EE:FF" (upper case).
  * UUID fields are canonical upper-case strings with dashes.
  * Name / message fields are ``str``; nonces, MACs and raw payloads are ``bytes``.
  * Encoders only check *structural* limits (a value must fit its field).
    Semantic checks (e.g. channel 1..30) belong to the receiver.
  * Decoders reject bodies shorter than the documented minimum with
    ``DecodeError`` and ignore unknown trailing bytes (§2 forward compatibility).
"""

from __future__ import annotations

import array
import dataclasses
import enum
import hashlib
import hmac
import struct
import sys
import uuid as _uuid
from dataclasses import dataclass, field
from typing import ClassVar, Dict, List, Optional, Tuple, Type, Union

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

PROTOCOL_VERSION = 1
SUPPORTED_MIN_VERSION = 1
SUPPORTED_MAX_VERSION = 1
DEFAULT_PORT = 7654
MDNS_SERVICE_TYPE = "_espbt-bridge._tcp"

FRAME_MAGIC = b"EB"                 # 0x45 0x42
HEADER_SIZE = 8
MAX_PAYLOAD = 4096
ENCRYPTION_TAG_LEN = 16             # §4.6: Poly1305 tag appended to every encrypted frame
ENCRYPTED_MAX_PAYLOAD = MAX_PAYLOAD - ENCRYPTION_TAG_LEN    # §4.6: plaintext payload limit (4080)
BRIDGE_DATA_EMIT_MAX = 1024        # §8.1: DATA frames sent by the Bridge carry <= 1024 bytes
PING_MAX_PAYLOAD = 16
HELLO_MAGIC = b"EBRG"
HELLO_NAME_MAX = 32
ERROR_MSG_MAX = 64
NONCE_LEN = 16
MAC_LEN = 32
PAIR_KEY_LEN = 32                   # §4.5: X25519 public key in PAIR_REQUEST / PAIR_RESPONSE
AUTH_LABEL_HOST = b"EBRG1 host"
AUTH_LABEL_BRIDGE = b"EBRG1 bridge"
ZERO_ADDR = "00:00:00:00:00:00"
ZERO_UUID = "00000000-0000-0000-0000-000000000000"
IAP2_DEVICE_UUID = "00000000-DECA-FADE-DECA-DEAFDECACAFE"
BLUETOOTH_BASE_UUID_SUFFIX = "-0000-1000-8000-00805F9B34FB"

# Timing defaults from the document (seconds)
HANDSHAKE_TIMEOUT_S = 5
DEFAULT_IDLE_TIMEOUT_S = 15
PAIRING_CONFIRM_TIMEOUT_S = 25
RFCOMM_CONNECT_GUARD_S = 30
TX_STALL_TIMEOUT_S = 10             # §8.4
WRITE_STALL_TIMEOUT_S = 10          # §8.3
DEFAULT_BUFFER_SIZE = 8192          # §8.5, each direction
RECONNECT_BACKOFF_INITIAL_S = 0.5   # §9.4
RECONNECT_BACKOFF_MAX_S = 5.0

COMMAND_TYPE_MIN = 0x20             # §2: command range for UNSUPPORTED handling
COMMAND_TYPE_MAX = 0x3F
RFCOMM_CHANNEL_MIN = 1
RFCOMM_CHANNEL_MAX = 30


class MsgType(enum.IntEnum):
    HELLO = 0x01
    HELLO_ACK = 0x02
    AUTH = 0x03
    AUTH_OK = 0x04
    PING = 0x05
    PONG = 0x06
    PAIR_REQUEST = 0x07
    PAIR_RESPONSE = 0x08
    ERROR = 0x0F
    GET_STATUS = 0x20
    RFCOMM_CONNECT = 0x21
    RFCOMM_DISCONNECT = 0x22
    BT_DISCONNECT = 0x23
    SET_PAIRING_MODE = 0x24
    SET_CONNECTABLE = 0x25
    PAIRING_REPLY = 0x26
    LIST_BONDS = 0x27
    DELETE_BOND = 0x28
    CLEAR_BONDS = 0x29
    INQUIRY_START = 0x2A
    INQUIRY_CANCEL = 0x2B
    RESPONSE = 0x30
    BRIDGE_READY = 0x40
    BT_STATE = 0x41
    ACL_CONNECTED = 0x42
    ACL_DISCONNECTED = 0x43
    PAIRING_CONFIRM_REQUEST = 0x44
    PAIRING_COMPLETE = 0x45
    RFCOMM_OPENED = 0x46
    RFCOMM_CLOSED = 0x47
    RFCOMM_CONNECT_FAILED = 0x48
    INQUIRY_RESULT = 0x49
    INQUIRY_COMPLETE = 0x4A
    DATA = 0x50


COMMAND_TYPES = frozenset(range(MsgType.GET_STATUS, MsgType.INQUIRY_CANCEL + 1))
EVENT_TYPES = frozenset(range(MsgType.BRIDGE_READY, MsgType.INQUIRY_COMPLETE + 1))
HANDSHAKE_TYPES = frozenset({MsgType.HELLO, MsgType.HELLO_ACK, MsgType.AUTH, MsgType.AUTH_OK,
                             MsgType.PAIR_REQUEST, MsgType.PAIR_RESPONSE})


class ErrorCode(enum.IntEnum):
    OK = 0x0000
    UNSUPPORTED = 0x0001
    INVALID_PARAM = 0x0002
    BUSY = 0x0003
    NOT_CONNECTED = 0x0004
    BT_NOT_READY = 0x0005
    NOT_FOUND = 0x0006
    TIMEOUT = 0x0007
    BT_ERROR = 0x0008
    INTERNAL = 0x0009
    CANCELLED = 0x000A
    BAD_MAGIC = 0x0100
    FRAME_TOO_LARGE = 0x0101
    UNSUPPORTED_VERSION = 0x0102
    AUTH_FAILED = 0x0103
    HANDSHAKE_TIMEOUT = 0x0104
    UNEXPECTED_MESSAGE = 0x0105
    SESSION_REPLACED = 0x0106
    IDLE_TIMEOUT = 0x0107
    SLOW_CONSUMER = 0x0108
    SHUTTING_DOWN = 0x0109
    PAIRING_NOT_ALLOWED = 0x010A
    ENCRYPTION_REQUIRED = 0x010B        # §4.6: the Bridge only accepts encrypted sessions
    DECRYPT_FAILED = 0x010C             # §4.6: tag failure or wire length < 16


class BtState(enum.IntEnum):
    OFF = 0
    INITIALIZING = 1
    WORKING = 2
    ERROR = 3


class StatusFlag(enum.IntFlag):
    """Status Body / BT_STATE ``flags`` bits (§7)."""
    DISCOVERABLE = 0x01
    CONNECTABLE = 0x02
    PAIRING_MODE = 0x04
    ACL_CONNECTED = 0x08
    RFCOMM_OPEN = 0x10
    CONNECTING = 0x20
    HOST_CONFIRMS = 0x40


BT_STATE_FLAGS_MASK = 0x47          # §6.2: only bits 0, 1, 2, 6 are meaningful in BT_STATE

HELLO_ACK_FLAG_AUTH_REQUIRED = 0x01
HELLO_ACK_FLAG_PAIRING_SUPPORTED = 0x02     # §4.2 / §4.5: the Bridge supports pairing
HELLO_ACK_FLAG_PAIRING_OPEN = 0x04          # §4.2 / §4.5: the pairing window is open now
HELLO_ACK_FLAG_ENCRYPTED = 0x08             # §4.2 / §4.6: this session is encrypted
# Other HELLO_ACK flag bits are reserved: HelloAck keeps them in ``flags`` (round trip) and the client ignores them.
HELLO_FLAG_ENCRYPTION = 0x01                # §4.1 / §4.6: the Host supports and requests session encryption
# Other HELLO flag bits are reserved (sent as 0); Hello keeps them in ``flags`` (round trip).
PAIRING_FLAG_ENABLE = 0x01
PAIRING_FLAG_HOST_CONFIRMS = 0x02
CONFIRM_FLAG_SHOW_NUMERIC = 0x01

CONNECT_MODE_CHANNEL = 0
CONNECT_MODE_SDP = 1
DIRECTION_INCOMING = 0              # ACL / RFCOMM initiated by the peer
DIRECTION_OUTGOING = 1              # initiated by the Bridge
STAGE_SDP = 0
STAGE_RFCOMM = 1


INQUIRY_DURATION_MIN = 1            # §5.11: units of 1.28 s
INQUIRY_DURATION_MAX = 48
INQUIRY_UNIT_S = 1.28
INQUIRY_NAME_MAX = 32               # §6.9
INQUIRY_RSSI_UNKNOWN = 0x7F         # §6.9 raw value; decoded as None
INQUIRY_MAX_DEVICES = 24            # §6.9 firmware default (the mock has no such limit)


class InquiryReason(enum.IntEnum):
    """INQUIRY_COMPLETE ``reason`` (§6.10)."""
    TIMEOUT = 0
    CANCELLED = 1
    ABORTED = 2


class CloseReason(enum.IntEnum):
    REMOTE = 0
    HOST_REQUEST = 1
    ACL_LOST = 2
    TX_STALL = 3
    BRIDGE_ERROR = 4


# HCI status / disconnect reason codes used by the mock and the docs.
HCI_SUCCESS = 0x00
HCI_PAGE_TIMEOUT = 0x04
HCI_AUTHENTICATION_FAILURE = 0x05
HCI_CONNECTION_TIMEOUT = 0x08
HCI_REJECTED_LIMITED_RESOURCES = 0x0D   # what BTstack reports when the peer answers DM
HCI_REMOTE_USER_TERMINATED = 0x13
HCI_LOCAL_HOST_TERMINATED = 0x16
HCI_PAIRING_NOT_ALLOWED = 0x18

# HCI link key types (for LIST_BONDS)
LINK_KEY_AUTHENTICATED_P192 = 0x05
LINK_KEY_UNAUTHENTICATED_P256 = 0x07
LINK_KEY_AUTHENTICATED_P256 = 0x08


def type_name(t: int) -> str:
    try:
        return MsgType(t).name
    except ValueError:
        return "UNKNOWN_0x%02X" % t


def error_name(code: int) -> str:
    try:
        return ErrorCode(code).name
    except ValueError:
        return "0x%04X" % code


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------

class ProtocolError(Exception):
    """Base class.  ``code`` is the ErrorCode an ERROR frame would carry."""

    def __init__(self, message: str, code: int = ErrorCode.UNEXPECTED_MESSAGE):
        super().__init__(message)
        self.code = code


class FrameError(ProtocolError):
    """Fatal framing error: BAD_MAGIC or FRAME_TOO_LARGE (§2)."""

    def __init__(self, message: str, code: int = ErrorCode.UNEXPECTED_MESSAGE):
        super().__init__(message, code)
        # Frames completed by the failing FrameParser.feed() call before the error.
        self.frames: list = []


class DecodeError(ProtocolError):
    """Message body too short or structurally invalid."""

    def __init__(self, message: str, code: int = ErrorCode.INVALID_PARAM):
        super().__init__(message, code)


# ---------------------------------------------------------------------------
# Field helpers
# ---------------------------------------------------------------------------

def parse_addr(addr: Union[str, bytes, bytearray, None]) -> bytes:
    """BD_ADDR text ("AA:BB:CC:DD:EE:FF", '-' or no separators) -> 6 bytes in written order."""
    if addr is None:
        return bytes(6)
    if isinstance(addr, (bytes, bytearray)):
        if len(addr) != 6:
            raise ValueError("BD_ADDR must be 6 bytes")
        return bytes(addr)
    text = addr.strip().replace(":", "").replace("-", "")
    if len(text) != 12:
        raise ValueError("invalid BD_ADDR %r" % addr)
    return bytes.fromhex(text)


def format_addr(data: Union[bytes, bytearray, str]) -> str:
    """6 bytes (or any accepted text form) -> canonical "AA:BB:CC:DD:EE:FF"."""
    if isinstance(data, str):
        data = parse_addr(data)
    if len(data) != 6:
        raise ValueError("BD_ADDR must be 6 bytes")
    return ":".join("%02X" % b for b in data)


def is_zero_addr(addr: Union[str, bytes]) -> bool:
    return parse_addr(addr) == bytes(6)


def parse_uuid(value: Union[str, bytes, bytearray, None]) -> bytes:
    """UUID text -> 16 bytes (big endian, written order).

    Accepts the full 128-bit form (with or without dashes) and the 16/32-bit
    short forms ("1101", "0x1101"), which are expanded with the Bluetooth Base UUID.
    """
    if value is None:
        return bytes(16)
    if isinstance(value, (bytes, bytearray)):
        if len(value) != 16:
            raise ValueError("UUID128 must be 16 bytes")
        return bytes(value)
    text = value.strip()
    if text.lower().startswith("0x"):
        text = text[2:]
    if len(text) in (4, 8) and all(c in "0123456789abcdefABCDEF" for c in text):
        text = text.rjust(8, "0") + BLUETOOTH_BASE_UUID_SUFFIX
    return _uuid.UUID(text).bytes


def format_uuid(data: Union[bytes, bytearray, str]) -> str:
    if isinstance(data, str):
        data = parse_uuid(data)
    return str(_uuid.UUID(bytes=bytes(data))).upper()


def _enc_str(text: str, limit: int = 255) -> bytes:
    raw = text.encode("utf-8")
    if len(raw) > limit:
        raise ValueError("string longer than %d bytes" % limit)
    return bytes([len(raw)]) + raw


def _dec_str(body: bytes, offset: int, what: str, encoding: str = "utf-8") -> str:
    if len(body) < offset + 1:
        raise DecodeError("%s: missing length byte" % what)
    n = body[offset]
    if len(body) < offset + 1 + n:
        raise DecodeError("%s: string truncated (%d of %d bytes)" % (what, len(body) - offset - 1, n))
    return body[offset + 1: offset + 1 + n].decode(encoding, errors="replace")


def _need(body: bytes, n: int, what: str) -> None:
    if len(body) < n:
        raise DecodeError("%s body too short: %d < %d bytes" % (what, len(body), n))


def _norm_addr(value) -> str:
    return format_addr(value)


# ---------------------------------------------------------------------------
# Authentication (§4.3)
# ---------------------------------------------------------------------------

def psk_bytes(psk: Union[str, bytes]) -> bytes:
    return psk.encode("utf-8") if isinstance(psk, str) else bytes(psk)


def compute_mac(psk: Union[str, bytes], label: bytes, client_nonce: bytes, server_nonce: bytes) -> bytes:
    return hmac.new(psk_bytes(psk), label + bytes(client_nonce) + bytes(server_nonce), hashlib.sha256).digest()


def mac_host(psk: Union[str, bytes], client_nonce: bytes, server_nonce: bytes) -> bytes:
    return compute_mac(psk, AUTH_LABEL_HOST, client_nonce, server_nonce)


def mac_bridge(psk: Union[str, bytes], client_nonce: bytes, server_nonce: bytes) -> bytes:
    return compute_mac(psk, AUTH_LABEL_BRIDGE, client_nonce, server_nonce)


def macs_equal(a: bytes, b: bytes) -> bool:
    return hmac.compare_digest(bytes(a), bytes(b))


# ---------------------------------------------------------------------------
# Framing (§2)
# ---------------------------------------------------------------------------

_HEADER = struct.Struct(">2sBBHH")


@dataclass
class Frame:
    type: int
    id: int = 0
    payload: bytes = b""
    flags: int = 0

    def encode(self) -> bytes:
        return encode_frame(self.type, self.id, self.payload, self.flags)

    @property
    def type_name(self) -> str:
        return type_name(self.type)


def encode_header(type_: int, id_: int, length: int, flags: int = 0, magic: bytes = FRAME_MAGIC) -> bytes:
    """Raw header encoder; does not enforce MAX_PAYLOAD (useful for negative tests)."""
    return _HEADER.pack(magic, type_ & 0xFF, flags & 0xFF, id_ & 0xFFFF, length & 0xFFFF)


def encode_frame(type_: int, id_: int = 0, payload: bytes = b"", flags: int = 0) -> bytes:
    payload = bytes(payload)
    if not 0 <= type_ <= 0xFF:
        raise ValueError("type out of range")
    if not 0 <= flags <= 0xFF:
        raise ValueError("flags out of range")
    if len(payload) > MAX_PAYLOAD:
        raise ValueError("payload of %d bytes exceeds MAX_PAYLOAD" % len(payload))
    if not 0 <= id_ <= 0xFFFF:
        raise ValueError("id out of range")
    return encode_header(type_, id_, len(payload), flags) + payload


class FrameParser:
    """Incremental frame parser: feed arbitrary byte chunks, get complete frames.

    Raises ``FrameError`` (code BAD_MAGIC / FRAME_TOO_LARGE) as soon as the
    error is detectable.  After an error the parser stays failed.
    """

    def __init__(self, max_payload: int = MAX_PAYLOAD):
        self.max_payload = max_payload
        self._buf = bytearray()
        self._error: Optional[Tuple[int, str]] = None     # (code, message) once failed

    def _raise_sticky(self) -> None:
        code, message = self._error
        raise FrameError(message, code)       # always a fresh exception, empty ``frames``

    @property
    def buffered(self) -> int:
        return len(self._buf)

    def append(self, data: bytes) -> None:
        if self._error:
            self._raise_sticky()
        self._buf += data

    def next_frame(self) -> Optional[Frame]:
        if self._error:
            self._raise_sticky()
        buf = self._buf
        if len(buf) >= 1 and buf[0] != FRAME_MAGIC[0] or len(buf) >= 2 and buf[1] != FRAME_MAGIC[1]:
            self._error = (ErrorCode.BAD_MAGIC, "bad magic %s" % bytes(buf[:2]).hex())
            self._raise_sticky()
        if len(buf) < HEADER_SIZE:
            return None
        _, type_, flags, id_, length = _HEADER.unpack_from(buf, 0)
        if length > self.max_payload:
            self._error = (ErrorCode.FRAME_TOO_LARGE, "frame length %d > %d" % (length, self.max_payload))
            self._raise_sticky()
        end = HEADER_SIZE + length
        if len(buf) < end:
            return None
        payload = bytes(buf[HEADER_SIZE:end])
        del buf[:end]
        return Frame(type_, id_, payload, flags)

    def feed(self, data: bytes) -> List[Frame]:
        """Append ``data`` and return all complete frames.  On a framing error the frames
        completed before it in this call are available as ``FrameError.frames``.  Later calls
        raise a fresh ``FrameError`` with an empty ``frames`` list."""
        self.append(data)
        frames = []
        while True:
            try:
                f = self.next_frame()
            except FrameError as e:
                e.frames = frames
                raise
            if f is None:
                return frames
            frames.append(f)


# ---------------------------------------------------------------------------
# Message bodies
# ---------------------------------------------------------------------------

class Message:
    """Base for message bodies.  Subclasses set TYPE and implement encode/decode."""
    TYPE: ClassVar[int] = -1
    MIN_LEN: ClassVar[int] = 0

    def encode(self) -> bytes:
        raise NotImplementedError

    @classmethod
    def decode(cls, body: bytes):
        raise NotImplementedError

    def frame(self, id_: int = 0) -> bytes:
        return encode_frame(self.TYPE, id_, self.encode())


@dataclass
class Hello(Message):
    TYPE: ClassVar[int] = MsgType.HELLO
    MIN_LEN: ClassVar[int] = 25
    # Added after the v1 field list (byte 6, formerly reserved); ``message_to_fields`` omits it while it is 0,
    # so the original vectors keep their field sets.
    OMIT_IF_ZERO: ClassVar[Tuple[str, ...]] = ("flags",)
    min_version: int = 1
    max_version: int = 1
    client_nonce: bytes = bytes(16)
    name: str = ""
    flags: int = 0                      # §4.1 byte 6: HELLO_FLAG_ENCRYPTION; other bits reserved

    @property
    def encryption_requested(self) -> bool:
        return bool(self.flags & HELLO_FLAG_ENCRYPTION)

    def encode(self) -> bytes:
        if len(self.client_nonce) != NONCE_LEN:
            raise ValueError("client_nonce must be 16 bytes")
        return (HELLO_MAGIC + bytes([self.min_version, self.max_version, self.flags, 0])
                + bytes(self.client_nonce) + _enc_str(self.name))

    @classmethod
    def decode(cls, body: bytes) -> "Hello":
        _need(body, cls.MIN_LEN, "HELLO")
        if body[0:4] != HELLO_MAGIC:
            raise DecodeError("HELLO magic is %s, expected 45425247" % body[0:4].hex())
        return cls(body[4], body[5], bytes(body[8:24]), _dec_str(body, 24, "HELLO name"), body[6])


@dataclass
class HelloAck(Message):
    TYPE: ClassVar[int] = MsgType.HELLO_ACK
    MIN_LEN: ClassVar[int] = 27
    version: int = 1
    flags: int = 0
    max_payload: int = MAX_PAYLOAD
    idle_timeout_s: int = DEFAULT_IDLE_TIMEOUT_S
    fw_version: Tuple[int, int, int] = (0, 0, 0)
    server_nonce: bytes = bytes(16)
    name: str = ""

    @property
    def auth_required(self) -> bool:
        return bool(self.flags & HELLO_ACK_FLAG_AUTH_REQUIRED)

    @property
    def pairing_supported(self) -> bool:
        return bool(self.flags & HELLO_ACK_FLAG_PAIRING_SUPPORTED)

    @property
    def pairing_open(self) -> bool:
        return bool(self.flags & HELLO_ACK_FLAG_PAIRING_OPEN)

    @property
    def pairing_possible(self) -> bool:
        """§4.5: a Host may send PAIR_REQUEST only when AUTH_REQUIRED, PAIRING_SUPPORTED and PAIRING_OPEN are all set."""
        return self.auth_required and self.pairing_supported and self.pairing_open

    @property
    def encrypted(self) -> bool:
        """§4.6: the Bridge selected session encryption (only possible when the HELLO requested it)."""
        return bool(self.flags & HELLO_ACK_FLAG_ENCRYPTED)

    def encode(self) -> bytes:
        if len(self.server_nonce) != NONCE_LEN:
            raise ValueError("server_nonce must be 16 bytes")
        fw = tuple(self.fw_version)
        return (struct.pack(">BBHH", self.version, self.flags, self.max_payload, self.idle_timeout_s)
                + bytes([fw[0], fw[1], fw[2], 0]) + bytes(self.server_nonce) + _enc_str(self.name))

    @classmethod
    def decode(cls, body: bytes) -> "HelloAck":
        _need(body, cls.MIN_LEN, "HELLO_ACK")
        version, flags, max_payload, idle = struct.unpack_from(">BBHH", body, 0)
        return cls(version, flags, max_payload, idle, (body[6], body[7], body[8]),
                   bytes(body[10:26]), _dec_str(body, 26, "HELLO_ACK name"))


@dataclass
class Auth(Message):
    TYPE: ClassVar[int] = MsgType.AUTH
    MIN_LEN: ClassVar[int] = MAC_LEN
    mac: bytes = bytes(MAC_LEN)

    def encode(self) -> bytes:
        if len(self.mac) != MAC_LEN:
            raise ValueError("mac must be 32 bytes")
        return bytes(self.mac)

    @classmethod
    def decode(cls, body: bytes):
        _need(body, cls.MIN_LEN, cls.__name__.upper())
        return cls(bytes(body[:MAC_LEN]))


@dataclass
class AuthOk(Auth):
    TYPE: ClassVar[int] = MsgType.AUTH_OK


@dataclass
class PairRequest(Message):
    """§4.5 PAIR_REQUEST (H->B): the Host's ephemeral X25519 public key (32 bytes, RFC 7748 encoding).

    ``decode`` follows the general §2 rule (trailing bytes ignored); the Bridge additionally requires the
    PAIR_REQUEST payload to be exactly 32 bytes (§4.5), which is the receiver's check, not the codec's."""
    TYPE: ClassVar[int] = MsgType.PAIR_REQUEST
    MIN_LEN: ClassVar[int] = PAIR_KEY_LEN
    public_key: bytes = bytes(PAIR_KEY_LEN)

    def encode(self) -> bytes:
        if len(self.public_key) != PAIR_KEY_LEN:
            raise ValueError("public_key must be 32 bytes")
        return bytes(self.public_key)

    @classmethod
    def decode(cls, body: bytes):
        _need(body, cls.MIN_LEN, type_name(cls.TYPE))
        return cls(bytes(body[:PAIR_KEY_LEN]))


@dataclass
class PairResponse(PairRequest):
    """§4.5 PAIR_RESPONSE (B->H): the Bridge's ephemeral X25519 public key."""
    TYPE: ClassVar[int] = MsgType.PAIR_RESPONSE


@dataclass
class Ping(Message):
    """PING / PONG: opaque payload 0..16 bytes (not enforced by the codec)."""
    TYPE: ClassVar[int] = MsgType.PING
    payload: bytes = b""

    def encode(self) -> bytes:
        return bytes(self.payload)

    @classmethod
    def decode(cls, body: bytes):
        return cls(bytes(body))


@dataclass
class Pong(Ping):
    TYPE: ClassVar[int] = MsgType.PONG


@dataclass
class ErrorMsg(Message):
    """ERROR frame body (§10)."""
    TYPE: ClassVar[int] = MsgType.ERROR
    MIN_LEN: ClassVar[int] = 5
    code: int = 0
    detail: int = 0
    msg: str = ""

    def encode(self) -> bytes:
        raw = self.msg.encode("ascii", errors="replace")
        if len(raw) > 255:
            raise ValueError("msg too long")
        return struct.pack(">HHB", self.code, self.detail, len(raw)) + raw

    @classmethod
    def decode(cls, body: bytes) -> "ErrorMsg":
        _need(body, cls.MIN_LEN, "ERROR")
        code, detail = struct.unpack_from(">HH", body, 0)
        return cls(code, detail, _dec_str(body, 4, "ERROR msg", "ascii"))

    @property
    def code_name(self) -> str:
        return error_name(self.code)


@dataclass
class Data(Message):
    TYPE: ClassVar[int] = MsgType.DATA
    payload: bytes = b""

    def encode(self) -> bytes:
        return bytes(self.payload)

    @classmethod
    def decode(cls, body: bytes) -> "Data":
        return cls(bytes(body))


# --- Commands (H->B) --------------------------------------------------------

@dataclass
class _Empty(Message):
    def encode(self) -> bytes:
        return b""

    @classmethod
    def decode(cls, body: bytes):
        return cls()


@dataclass
class GetStatus(_Empty):
    TYPE: ClassVar[int] = MsgType.GET_STATUS


@dataclass
class ListBonds(_Empty):
    TYPE: ClassVar[int] = MsgType.LIST_BONDS


@dataclass
class ClearBonds(_Empty):
    TYPE: ClassVar[int] = MsgType.CLEAR_BONDS


@dataclass
class InquiryStart(Message):
    """§5.11.  The codec does not check the 1..48 range of ``duration`` (the receiver does)."""
    TYPE: ClassVar[int] = MsgType.INQUIRY_START
    MIN_LEN: ClassVar[int] = 2
    duration: int = 8
    flags: int = 0

    def encode(self) -> bytes:
        return bytes([self.duration, self.flags])

    @classmethod
    def decode(cls, body: bytes) -> "InquiryStart":
        _need(body, cls.MIN_LEN, "INQUIRY_START")
        return cls(body[0], body[1])


@dataclass
class InquiryCancel(_Empty):
    TYPE: ClassVar[int] = MsgType.INQUIRY_CANCEL


@dataclass
class RfcommConnect(Message):
    TYPE: ClassVar[int] = MsgType.RFCOMM_CONNECT
    MIN_LEN: ClassVar[int] = 24
    addr: str = ZERO_ADDR
    mode: int = CONNECT_MODE_CHANNEL
    channel: int = 0
    uuid: str = ZERO_UUID

    def __post_init__(self):
        self.addr = _norm_addr(self.addr)
        self.uuid = format_uuid(self.uuid)

    def encode(self) -> bytes:
        return parse_addr(self.addr) + bytes([self.mode, self.channel]) + parse_uuid(self.uuid)

    @classmethod
    def decode(cls, body: bytes) -> "RfcommConnect":
        _need(body, cls.MIN_LEN, "RFCOMM_CONNECT")
        return cls(format_addr(body[0:6]), body[6], body[7], format_uuid(body[8:24]))


@dataclass
class RfcommDisconnect(Message):
    TYPE: ClassVar[int] = MsgType.RFCOMM_DISCONNECT
    MIN_LEN: ClassVar[int] = 2
    session_id: int = 0

    def encode(self) -> bytes:
        return struct.pack(">H", self.session_id)

    @classmethod
    def decode(cls, body: bytes) -> "RfcommDisconnect":
        _need(body, cls.MIN_LEN, "RFCOMM_DISCONNECT")
        return cls(struct.unpack_from(">H", body, 0)[0])


@dataclass
class _AddrOnly(Message):
    MIN_LEN: ClassVar[int] = 6
    addr: str = ZERO_ADDR

    def __post_init__(self):
        self.addr = _norm_addr(self.addr)

    def encode(self) -> bytes:
        return parse_addr(self.addr)

    @classmethod
    def decode(cls, body: bytes):
        _need(body, cls.MIN_LEN, type_name(cls.TYPE))
        return cls(format_addr(body[0:6]))


@dataclass
class BtDisconnect(_AddrOnly):
    TYPE: ClassVar[int] = MsgType.BT_DISCONNECT


@dataclass
class DeleteBond(_AddrOnly):
    TYPE: ClassVar[int] = MsgType.DELETE_BOND


@dataclass
class SetPairingMode(Message):
    TYPE: ClassVar[int] = MsgType.SET_PAIRING_MODE
    MIN_LEN: ClassVar[int] = 3
    flags: int = 0
    timeout_s: int = 0

    @classmethod
    def make(cls, enable: bool, host_confirms: bool = False, timeout_s: int = 0) -> "SetPairingMode":
        return cls((PAIRING_FLAG_ENABLE if enable else 0) | (PAIRING_FLAG_HOST_CONFIRMS if host_confirms else 0),
                   timeout_s)

    @property
    def enable(self) -> bool:
        return bool(self.flags & PAIRING_FLAG_ENABLE)

    @property
    def host_confirms(self) -> bool:
        return bool(self.flags & PAIRING_FLAG_HOST_CONFIRMS)

    def encode(self) -> bytes:
        return struct.pack(">BH", self.flags, self.timeout_s)

    @classmethod
    def decode(cls, body: bytes) -> "SetPairingMode":
        _need(body, cls.MIN_LEN, "SET_PAIRING_MODE")
        return cls(*struct.unpack_from(">BH", body, 0))


@dataclass
class SetConnectable(Message):
    TYPE: ClassVar[int] = MsgType.SET_CONNECTABLE
    MIN_LEN: ClassVar[int] = 1
    enable: int = 1

    def encode(self) -> bytes:
        return bytes([int(self.enable)])

    @classmethod
    def decode(cls, body: bytes) -> "SetConnectable":
        _need(body, cls.MIN_LEN, "SET_CONNECTABLE")
        return cls(body[0])


@dataclass
class PairingReply(Message):
    TYPE: ClassVar[int] = MsgType.PAIRING_REPLY
    MIN_LEN: ClassVar[int] = 7
    addr: str = ZERO_ADDR
    accept: int = 0

    def __post_init__(self):
        self.addr = _norm_addr(self.addr)

    def encode(self) -> bytes:
        return parse_addr(self.addr) + bytes([int(self.accept)])

    @classmethod
    def decode(cls, body: bytes) -> "PairingReply":
        _need(body, cls.MIN_LEN, "PAIRING_REPLY")
        return cls(format_addr(body[0:6]), body[6])


# --- Response and bodies ----------------------------------------------------

@dataclass
class StatusBody(Message):
    """§7 Status Body (payload of BRIDGE_READY, body of GET_STATUS response)."""
    TYPE: ClassVar[int] = -1
    MIN_LEN: ClassVar[int] = 64
    bt_state: int = BtState.OFF
    flags: int = 0
    local_addr: str = ZERO_ADDR
    bond_count: int = 0
    server_channel: int = 0
    acl_peer: str = ZERO_ADDR
    session_id: int = 0
    rfcomm_peer: str = ZERO_ADDR
    rfcomm_channel: int = 0
    rfcomm_direction: int = 0
    rfcomm_mtu: int = 0
    uptime_s: int = 0
    free_heap: int = 0
    min_free_heap: int = 0
    rx_bytes: int = 0
    tx_bytes: int = 0
    dropped_bytes: int = 0
    b2h_used: int = 0
    b2h_capacity: int = 0
    h2b_used: int = 0
    h2b_capacity: int = 0
    pairing_remaining_s: int = 0
    wifi_rssi: int = 0
    name: str = ""

    _S1: ClassVar[struct.Struct] = struct.Struct(">BB6sBB6sH6sBBH")       # offsets 0..27
    _S2: ClassVar[struct.Struct] = struct.Struct(">IIIIII")               # 28..51
    _S3: ClassVar[struct.Struct] = struct.Struct(">HHHHHb")               # 52..62

    def __post_init__(self):
        self.local_addr = _norm_addr(self.local_addr)
        self.acl_peer = _norm_addr(self.acl_peer)
        self.rfcomm_peer = _norm_addr(self.rfcomm_peer)

    def has_flag(self, flag: int) -> bool:
        return bool(self.flags & flag)

    def encode(self) -> bytes:
        return (self._S1.pack(self.bt_state, self.flags, parse_addr(self.local_addr), self.bond_count,
                              self.server_channel, parse_addr(self.acl_peer), self.session_id,
                              parse_addr(self.rfcomm_peer), self.rfcomm_channel, self.rfcomm_direction,
                              self.rfcomm_mtu)
                + self._S2.pack(self.uptime_s, self.free_heap, self.min_free_heap,
                                self.rx_bytes & 0xFFFFFFFF, self.tx_bytes & 0xFFFFFFFF,
                                self.dropped_bytes & 0xFFFFFFFF)
                + self._S3.pack(self.b2h_used, self.b2h_capacity, self.h2b_used, self.h2b_capacity,
                                self.pairing_remaining_s, self.wifi_rssi)
                + _enc_str(self.name))

    @classmethod
    def decode(cls, body: bytes):
        _need(body, cls.MIN_LEN, "Status Body")
        a = cls._S1.unpack_from(body, 0)
        b = cls._S2.unpack_from(body, 28)
        c = cls._S3.unpack_from(body, 52)
        return cls(a[0], a[1], format_addr(a[2]), a[3], a[4], format_addr(a[5]), a[6], format_addr(a[7]),
                   a[8], a[9], a[10], *b, *c, _dec_str(body, 63, "status name"))


@dataclass
class BridgeReady(StatusBody):
    TYPE: ClassVar[int] = MsgType.BRIDGE_READY


@dataclass
class BondEntry:
    addr: str = ZERO_ADDR
    link_key_type: int = 0

    def __post_init__(self):
        self.addr = _norm_addr(self.addr)


@dataclass
class BondList(Message):
    """LIST_BONDS response body (§5.9)."""
    TYPE: ClassVar[int] = -1
    MIN_LEN: ClassVar[int] = 1
    bonds: List[BondEntry] = field(default_factory=list)

    def encode(self) -> bytes:
        if len(self.bonds) > 255:
            raise ValueError("too many bonds")
        out = bytearray([len(self.bonds)])
        for b in self.bonds:
            out += parse_addr(b.addr) + bytes([b.link_key_type])
        return bytes(out)

    @classmethod
    def decode(cls, body: bytes) -> "BondList":
        _need(body, 1, "LIST_BONDS body")
        count = body[0]
        _need(body, 1 + 7 * count, "LIST_BONDS body")
        return cls([BondEntry(format_addr(body[1 + 7 * i: 7 + 7 * i]), body[7 + 7 * i]) for i in range(count)])


@dataclass
class Response(Message):
    TYPE: ClassVar[int] = MsgType.RESPONSE
    MIN_LEN: ClassVar[int] = 4
    status: int = 0
    detail: int = 0
    body: bytes = b""

    def encode(self) -> bytes:
        return struct.pack(">HH", self.status, self.detail) + bytes(self.body)

    @classmethod
    def decode(cls, body: bytes) -> "Response":
        _need(body, cls.MIN_LEN, "RESPONSE")
        status, detail = struct.unpack_from(">HH", body, 0)
        return cls(status, detail, bytes(body[4:]))

    @property
    def ok(self) -> bool:
        return self.status == ErrorCode.OK

    @property
    def status_name(self) -> str:
        return error_name(self.status)

    def status_body(self) -> StatusBody:
        return StatusBody.decode(self.body)

    def bond_list(self) -> BondList:
        return BondList.decode(self.body)


# --- Events (B->H) -----------------------------------------------------------

@dataclass
class BtStateEvent(Message):
    TYPE: ClassVar[int] = MsgType.BT_STATE
    MIN_LEN: ClassVar[int] = 10
    bt_state: int = BtState.OFF
    flags: int = 0
    local_addr: str = ZERO_ADDR
    pairing_remaining_s: int = 0

    def __post_init__(self):
        self.local_addr = _norm_addr(self.local_addr)

    def encode(self) -> bytes:
        return bytes([self.bt_state, self.flags]) + parse_addr(self.local_addr) + struct.pack(
            ">H", self.pairing_remaining_s)

    @classmethod
    def decode(cls, body: bytes) -> "BtStateEvent":
        _need(body, cls.MIN_LEN, "BT_STATE")
        return cls(body[0], body[1], format_addr(body[2:8]), struct.unpack_from(">H", body, 8)[0])


@dataclass
class AclConnected(Message):
    TYPE: ClassVar[int] = MsgType.ACL_CONNECTED
    MIN_LEN: ClassVar[int] = 7
    addr: str = ZERO_ADDR
    direction: int = 0

    def __post_init__(self):
        self.addr = _norm_addr(self.addr)

    def encode(self) -> bytes:
        return parse_addr(self.addr) + bytes([self.direction])

    @classmethod
    def decode(cls, body: bytes) -> "AclConnected":
        _need(body, cls.MIN_LEN, "ACL_CONNECTED")
        return cls(format_addr(body[0:6]), body[6])


@dataclass
class AclDisconnected(Message):
    TYPE: ClassVar[int] = MsgType.ACL_DISCONNECTED
    MIN_LEN: ClassVar[int] = 7
    addr: str = ZERO_ADDR
    hci_reason: int = 0

    def __post_init__(self):
        self.addr = _norm_addr(self.addr)

    def encode(self) -> bytes:
        return parse_addr(self.addr) + bytes([self.hci_reason])

    @classmethod
    def decode(cls, body: bytes) -> "AclDisconnected":
        _need(body, cls.MIN_LEN, "ACL_DISCONNECTED")
        return cls(format_addr(body[0:6]), body[6])


@dataclass
class PairingConfirmRequest(Message):
    TYPE: ClassVar[int] = MsgType.PAIRING_CONFIRM_REQUEST
    MIN_LEN: ClassVar[int] = 11
    addr: str = ZERO_ADDR
    numeric_value: int = 0
    flags: int = 0

    def __post_init__(self):
        self.addr = _norm_addr(self.addr)

    @property
    def show_numeric(self) -> bool:
        return bool(self.flags & CONFIRM_FLAG_SHOW_NUMERIC)

    def encode(self) -> bytes:
        return parse_addr(self.addr) + struct.pack(">IB", self.numeric_value, self.flags)

    @classmethod
    def decode(cls, body: bytes) -> "PairingConfirmRequest":
        _need(body, cls.MIN_LEN, "PAIRING_CONFIRM_REQUEST")
        value, flags = struct.unpack_from(">IB", body, 6)
        return cls(format_addr(body[0:6]), value, flags)


@dataclass
class PairingComplete(Message):
    TYPE: ClassVar[int] = MsgType.PAIRING_COMPLETE
    MIN_LEN: ClassVar[int] = 8
    addr: str = ZERO_ADDR
    status: int = 0
    bonded: int = 0

    def __post_init__(self):
        self.addr = _norm_addr(self.addr)

    def encode(self) -> bytes:
        return parse_addr(self.addr) + bytes([self.status, self.bonded])

    @classmethod
    def decode(cls, body: bytes) -> "PairingComplete":
        _need(body, cls.MIN_LEN, "PAIRING_COMPLETE")
        return cls(format_addr(body[0:6]), body[6], body[7])


@dataclass
class RfcommOpened(Message):
    TYPE: ClassVar[int] = MsgType.RFCOMM_OPENED
    MIN_LEN: ClassVar[int] = 12
    session_id: int = 0
    addr: str = ZERO_ADDR
    channel: int = 0
    direction: int = 0
    mtu: int = 0

    def __post_init__(self):
        self.addr = _norm_addr(self.addr)

    def encode(self) -> bytes:
        return (struct.pack(">H", self.session_id) + parse_addr(self.addr)
                + struct.pack(">BBH", self.channel, self.direction, self.mtu))

    @classmethod
    def decode(cls, body: bytes) -> "RfcommOpened":
        _need(body, cls.MIN_LEN, "RFCOMM_OPENED")
        channel, direction, mtu = struct.unpack_from(">BBH", body, 8)
        return cls(struct.unpack_from(">H", body, 0)[0], format_addr(body[2:8]), channel, direction, mtu)


@dataclass
class RfcommClosed(Message):
    TYPE: ClassVar[int] = MsgType.RFCOMM_CLOSED
    MIN_LEN: ClassVar[int] = 4
    session_id: int = 0
    reason: int = 0
    hci_reason: int = 0

    def encode(self) -> bytes:
        return struct.pack(">HBB", self.session_id, self.reason, self.hci_reason)

    @classmethod
    def decode(cls, body: bytes) -> "RfcommClosed":
        _need(body, cls.MIN_LEN, "RFCOMM_CLOSED")
        return cls(*struct.unpack_from(">HBB", body, 0))


@dataclass
class RfcommConnectFailed(Message):
    TYPE: ClassVar[int] = MsgType.RFCOMM_CONNECT_FAILED
    MIN_LEN: ClassVar[int] = 10
    addr: str = ZERO_ADDR
    error: int = 0
    bt_status: int = 0
    stage: int = 0

    def __post_init__(self):
        self.addr = _norm_addr(self.addr)

    def encode(self) -> bytes:
        return parse_addr(self.addr) + struct.pack(">HBB", self.error, self.bt_status, self.stage)

    @classmethod
    def decode(cls, body: bytes) -> "RfcommConnectFailed":
        _need(body, cls.MIN_LEN, "RFCOMM_CONNECT_FAILED")
        error, bt_status, stage = struct.unpack_from(">HBB", body, 6)
        return cls(format_addr(body[0:6]), error, bt_status, stage)


@dataclass
class InquiryResult(Message):
    """§6.9.  ``cod`` is the 24-bit Class of Device (big endian on the wire); ``rssi`` is dBm, None = unknown
    (wire value 0x7F).  ``name`` is length-prefixed UTF-8 (the Bridge sends at most 32 bytes; a receiver
    accepts longer ones)."""
    TYPE: ClassVar[int] = MsgType.INQUIRY_RESULT
    MIN_LEN: ClassVar[int] = 11
    addr: str = ZERO_ADDR
    cod: int = 0
    rssi: Optional[int] = None
    name: str = ""

    def __post_init__(self):
        self.addr = _norm_addr(self.addr)

    def encode(self) -> bytes:
        if not 0 <= self.cod <= 0xFFFFFF:
            raise ValueError("cod must fit 24 bits")
        raw_rssi = INQUIRY_RSSI_UNKNOWN if self.rssi is None else self.rssi
        if self.rssi is not None and not -128 <= raw_rssi <= 126:
            raise ValueError("rssi must be -128..126 (127 is the unknown sentinel; use None)")
        return parse_addr(self.addr) + self.cod.to_bytes(3, "big") + struct.pack(">b", raw_rssi) + _enc_str(self.name)

    @classmethod
    def decode(cls, body: bytes) -> "InquiryResult":
        _need(body, cls.MIN_LEN, "INQUIRY_RESULT")
        raw_rssi = struct.unpack_from(">b", body, 9)[0]
        return cls(format_addr(body[0:6]), int.from_bytes(body[6:9], "big"),
                   None if raw_rssi == INQUIRY_RSSI_UNKNOWN else raw_rssi, _dec_str(body, 10, "INQUIRY_RESULT name"))


@dataclass
class InquiryComplete(Message):
    """§6.10.  ``reason``: see InquiryReason."""
    TYPE: ClassVar[int] = MsgType.INQUIRY_COMPLETE
    MIN_LEN: ClassVar[int] = 4
    reason: int = 0
    bt_status: int = 0
    reported: int = 0
    dropped: int = 0

    def encode(self) -> bytes:
        return bytes([self.reason, self.bt_status, self.reported, self.dropped])

    @classmethod
    def decode(cls, body: bytes) -> "InquiryComplete":
        _need(body, cls.MIN_LEN, "INQUIRY_COMPLETE")
        return cls(body[0], body[1], body[2], body[3])


MESSAGE_CLASSES: Dict[int, Type[Message]] = {
    cls.TYPE: cls for cls in (
        Hello, HelloAck, Auth, AuthOk, Ping, Pong, PairRequest, PairResponse, ErrorMsg, GetStatus, RfcommConnect, RfcommDisconnect,
        BtDisconnect, SetPairingMode, SetConnectable, PairingReply, ListBonds, DeleteBond, ClearBonds,
        Response, BridgeReady, BtStateEvent, AclConnected, AclDisconnected, PairingConfirmRequest,
        PairingComplete, RfcommOpened, RfcommClosed, RfcommConnectFailed, Data,
        InquiryStart, InquiryCancel, InquiryResult, InquiryComplete)
}


def decode_message(frame: Frame) -> Optional[Message]:
    """Decode a frame body by type.  Returns None for unknown types; raises DecodeError if too short."""
    cls = MESSAGE_CLASSES.get(frame.type)
    if cls is None:
        return None
    return cls.decode(frame.payload)


def encode_message(msg: Message, id_: int = 0) -> bytes:
    return encode_frame(msg.TYPE, id_, msg.encode())


# ---------------------------------------------------------------------------
# JSON field conversion (used by tools/tests/vectors.json, see tools/tests/README.md)
# ---------------------------------------------------------------------------

_BYTES_FIELDS = {"client_nonce", "server_nonce", "mac", "payload", "body", "public_key"}


def message_to_fields(msg: Message) -> dict:
    out = {}
    omit = getattr(msg, "OMIT_IF_ZERO", ())
    for f in dataclasses.fields(msg):
        v = getattr(msg, f.name)
        if f.name in omit and v == 0:
            continue
        if f.name in _BYTES_FIELDS:
            v = bytes(v).hex()
        elif f.name == "fw_version":
            v = list(v)
        elif f.name == "bonds":
            v = [{"addr": b.addr, "link_key_type": b.link_key_type} for b in v]
        elif isinstance(v, enum.IntEnum):
            v = int(v)
        out[f.name] = v
    return out


def message_from_fields(cls: Type[Message], fields: dict) -> Message:
    kwargs = {}
    for k, v in fields.items():
        if k in _BYTES_FIELDS:
            v = bytes.fromhex(v)
        elif k == "fw_version":
            v = tuple(v)
        elif k == "bonds":
            v = [BondEntry(b["addr"], b["link_key_type"]) for b in v]
        kwargs[k] = v
    return cls(**kwargs)


# ---------------------------------------------------------------------------
# Logging helpers
# ---------------------------------------------------------------------------

def describe_frame(frame: Frame, full_payload: bool = False, preview: int = 32) -> str:
    """One-line description: type name, id, length and a hex preview (or the full hex)."""
    data = frame.payload if full_payload else frame.payload[:preview]
    text = "%-24s id=%-5d len=%-4d" % (frame.type_name, frame.id, len(frame.payload))
    if frame.payload:
        text += " " + data.hex(" ")
        if not full_payload and len(frame.payload) > preview:
            text += " ..."
    return text


# ---------------------------------------------------------------------------
# Test data pattern shared by the mock phone, host_test.py and bluez_rfcomm_peer.py
# ---------------------------------------------------------------------------

def pattern_bytes(offset: int, length: int) -> bytes:
    """Deterministic "source" stream: concatenated 32-bit big-endian counters 0, 1, 2, ...

    Byte ``i`` of the stream is byte ``i % 4`` of ``struct.pack('>I', i // 4)``.
    Any lost, duplicated or reordered byte is detectable (period 16 GiB).
    """
    if length <= 0:
        return b""
    first = offset // 4
    last = (offset + length + 3) // 4
    if _U32.itemsize == 4 and last <= 0xFFFFFFFF:
        words = array.array("I", range(first, last))
        if sys.byteorder == "little":
            words.byteswap()
        blob = words.tobytes()
    else:
        blob = b"".join(struct.pack(">I", k & 0xFFFFFFFF) for k in range(first, last))
    start = offset - first * 4
    return blob[start:start + length]


_U32 = array.array("I")
