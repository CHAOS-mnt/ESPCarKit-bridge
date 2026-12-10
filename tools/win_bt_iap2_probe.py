#!/usr/bin/env python3
"""Probe an iPhone's iAP2 Bluetooth Classic service from a PC (no ESP32 involved).

Hypothesis being tested ("Bluetooth link segment"): a third-party BR/EDR host that is
paired with an iPhone can
  1. find the iPhone's iAP2 SDP record (service class UUID
     00000000-deca-fade-deca-deafdecacafe) and read its RFCOMM channel,
  2. open an outgoing RFCOMM channel to it,
  3. send the iAP2 detect sequence FF 55 02 00 EE 10 and receive the same 6 bytes back.
This mirrors PlayPort's macOS helper (IOBluetooth) and its link engine, which re-sends the
detect sequence once per second until the phone answers. Nothing beyond step 3 (no link
synchronisation, no MFi authentication) is attempted.

Standard library only. The radio/paired/SDP parts use the stock Microsoft Bluetooth stack
through ctypes (BluetoothApis.dll + Winsock NS_BTH); the RFCOMM part uses Python's
socket.AF_BLUETOOTH. On Linux only `probe --channel N` is available (the pairing check
is Windows-only and skipped there; untested; use bluetoothctl / sdptool for the rest).

The tool never pairs, unpairs, scans, or changes any setting. A live SDP query does let
Windows refresh its own cached service list for that device. Connecting can make the phone
or Windows show a pairing prompt if the two are not (or no longer) paired; decline it.
"""

from __future__ import annotations

import argparse
import ctypes
import datetime
import math
import select
import socket
import string
import struct
import sys
import threading
import time
import traceback
import uuid as uuidlib

IS_WINDOWS = sys.platform == "win32"

IAP2_UUID = uuidlib.UUID("00000000-deca-fade-deca-deafdecacafe")
DETECT = bytes.fromhex("FF550200EE10")
BASE_UUID_SUFFIX = "-0000-1000-8000-00805f9b34fb"
L2CAP_UUID = uuidlib.UUID("00000100" + BASE_UUID_SUFFIX)  # every SDP record references L2CAP

# Exit codes (also listed in --help).
EXIT_PASS = 0
EXIT_NO_ECHO = 1
EXIT_USAGE = 2
EXIT_NOT_PAIRED = 3
EXIT_SDP = 4
EXIT_CONNECT = 5
EXIT_AUTH = 6
EXIT_LOCAL = 7
EXIT_INTERRUPTED = 130

MANUAL_STEPS = """\
manual preparation (by hand, once; this tool never pairs, scans or changes settings):
  1. iPhone: unlock it, open Settings > Bluetooth and STAY on that screen.
     An iPhone is only discoverable while that screen is open.
  2. Windows: Settings > Bluetooth & devices > Add device > Bluetooth.
     Pick the iPhone, check that the 6-digit code matches on both screens and
     confirm on both ("Pair" on the iPhone, "Connect"/"Yes" on Windows).
     If the iPhone is not listed: Settings > Bluetooth & devices > Devices >
     "Bluetooth devices discovery" = Advanced, then retry.
     Answer the iPhone's follow-up prompts (notifications/contacts) either way.
  3. python tools/win_bt_iap2_probe.py paired
     -> the iPhone must be listed with paired=yes; note its address.
  4. python tools/win_bt_iap2_probe.py probe AA:BB:CC:DD:EE:FF
     Keep the iPhone unlocked and close to the PC while it runs.
     If the phone and Windows are not (or no longer) paired, connecting can make
     the phone or Windows show a pairing prompt: decline it.
     If its stage 3 reports "service not found", the probe lists every SDP
     record the phone exposes; `sdp ADDR --all` shows the same on demand.

exit codes:
  0 PASS (detect sequence echoed)      1 connected, but no echo
  2 usage error                        3 device not paired with this PC
  4 SDP failed / service not found     5 RFCOMM connect failed (refused/timeout/unreachable)
  6 authentication / security failure  7 local problem (no radio, unsupported platform)
"""


class ProbeError(Exception):
    """A failure at a named stage, carrying the exit code to use."""

    def __init__(self, exit_code: int, message: str):
        super().__init__(message)
        self.exit_code = exit_code


# ---------------------------------------------------------------------------
# small helpers

T0 = time.monotonic()


def log(message: str) -> None:
    print(f"[t+{time.monotonic() - T0:7.3f}s] {message}", flush=True)


def hexs(data: bytes) -> str:
    return " ".join(f"{b:02X}" for b in data)


def parse_address(text: str) -> str:
    t = text.strip().replace("-", ":")
    if ":" not in t and len(t) == 12:
        t = ":".join(t[i:i + 2] for i in range(0, 12, 2))
    parts = t.split(":")
    if len(parts) != 6 or not all(len(p) == 2 and all(c in string.hexdigits for c in p) for p in parts):
        raise argparse.ArgumentTypeError(
            f"invalid Bluetooth address {text!r} (expected AA:BB:CC:DD:EE:FF)")
    return ":".join(p.upper() for p in parts)


def parse_uuid(text: str) -> uuidlib.UUID:
    t = text.strip().lower()
    if t.startswith("0x"):
        t = t[2:]
    try:
        if len(t) in (4, 8) and all(c in string.hexdigits for c in t):
            return uuidlib.UUID(t.rjust(8, "0") + BASE_UUID_SUFFIX)
        return uuidlib.UUID(t)
    except ValueError:
        raise argparse.ArgumentTypeError(
            f"invalid UUID {text!r} (expected 128-bit UUID or 16/32-bit hex like 0x1101)") from None


def positive_float(text: str) -> float:
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a number: {text!r}") from None
    if not math.isfinite(value) or value <= 0:
        raise argparse.ArgumentTypeError(f"must be a finite number > 0: {text!r}")
    return value


def rfcomm_channel(text: str) -> int:
    try:
        value = int(text, 0)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not an integer: {text!r}") from None
    if not 1 <= value <= 30:
        raise argparse.ArgumentTypeError(f"RFCOMM channel must be 1..30, got {value}")
    return value


def addr_to_int(address: str) -> int:
    return int(address.replace(":", ""), 16)


def int_to_addr(value: int) -> str:
    return ":".join(f"{(value >> (8 * i)) & 0xFF:02X}" for i in range(5, -1, -1))


def call_with_timeout(timeout: float, fn, *args):
    """Run a blocking call in a daemon thread; raise TimeoutError if it takes too long."""
    box: dict = {}

    def run():
        try:
            box["result"] = fn(*args)
        except BaseException as exc:  # re-raised in the caller's thread
            box["error"] = exc

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    end = time.monotonic() + timeout
    while worker.is_alive():
        remaining = end - time.monotonic()
        if remaining <= 0:
            raise TimeoutError(f"no answer within {timeout:g} s")
        worker.join(min(0.2, remaining))
    if "error" in box:
        raise box["error"]
    return box["result"]


# ---------------------------------------------------------------------------
# Winsock / Bluetooth error descriptions

ERROR_NO_MORE_ITEMS = 259
ERROR_MORE_DATA = 234
WSAEFAULT = 10014
WSAEWOULDBLOCK = 10035
WSAENOMORE = 10102
WSA_E_NO_MORE = 10110
WSASERVICE_NOT_FOUND = 10108

# code -> (symbol, meaning, exit code). Meanings are the usual causes, not guarantees.
WSA_ERRORS = {
    10013: ("WSAEACCES", "access denied - usually authentication/pairing failed or the phone "
            "requires security the link could not provide", EXIT_AUTH),
    10022: ("WSAEINVAL", "invalid argument passed to the Bluetooth stack", EXIT_LOCAL),
    10047: ("WSAEAFNOSUPPORT", "Bluetooth sockets unavailable (no radio or Bluetooth service "
            "not running)", EXIT_LOCAL),
    10048: ("WSAEADDRINUSE", "address/channel already in use", EXIT_CONNECT),
    10049: ("WSAEADDRNOTAVAIL", "address/service not available - with a service UUID this "
            "usually means SDP found no matching record", EXIT_SDP),
    10050: ("WSAENETDOWN", "local Bluetooth radio is off or the stack is down", EXIT_LOCAL),
    10051: ("WSAENETUNREACH", "remote device unreachable", EXIT_CONNECT),
    10053: ("WSAECONNABORTED", "connection aborted (link dropped)", EXIT_CONNECT),
    10054: ("WSAECONNRESET", "connection reset by the remote device", EXIT_CONNECT),
    10060: ("WSAETIMEDOUT", "timed out - the device did not answer (out of range, Bluetooth "
            "off, asleep/locked, or not connectable)", EXIT_CONNECT),
    10061: ("WSAECONNREFUSED", "refused by the remote device (nothing listening on that "
            "channel, or it rejected this host)", EXIT_CONNECT),
    10064: ("WSAEHOSTDOWN", "remote device is down / did not respond", EXIT_CONNECT),
    10065: ("WSAEHOSTUNREACH", "remote device unreachable", EXIT_CONNECT),
    10108: ("WSASERVICE_NOT_FOUND", "SDP returned no matching record (or the device could not "
            "be reached for SDP)", EXIT_SDP),
    10110: ("WSA_E_NO_MORE", "no more results", EXIT_SDP),
    10111: ("WSA_E_CANCELLED", "lookup cancelled", EXIT_SDP),
}


def describe_error(exc: BaseException) -> tuple[str, int | None]:
    """Return (human text, Windows/errno code) for an exception from a Bluetooth call."""
    if isinstance(exc, (TimeoutError, socket.timeout)) and not getattr(exc, "winerror", None):
        detail = str(exc)
        detail = f" ({detail})" if detail and detail != "timed out" else " (our timeout expired)"
        return (f"timed out{detail} - the device did not answer (out of range, Bluetooth off, "
                "asleep/locked, or not connectable)"), None
    code = getattr(exc, "winerror", None) or getattr(exc, "errno", None)
    if code in WSA_ERRORS:
        sym, meaning, _ = WSA_ERRORS[code]
        return f"{sym} ({code}): {meaning}", code
    return f"{exc}", code


def exit_code_for(code: int | None, default: int) -> int:
    if code in WSA_ERRORS:
        return WSA_ERRORS[code][2]
    return default


def wsa_error(where: str, code: int) -> OSError:
    if code in WSA_ERRORS:
        sym, meaning, _ = WSA_ERRORS[code]
        text = f"{where} failed: {sym} ({code}): {meaning}"
    else:
        text = f"{where} failed: Windows error {code}: {ctypes.FormatError(code).strip()}"
    err = OSError(text)
    err.winerror = code  # type: ignore[attr-defined]
    return err


# ---------------------------------------------------------------------------
# ctypes definitions (Windows SDK: bluetoothapis.h, bthdef.h, bthioctl.h, ws2bth.h, winsock2.h)

c_dword = ctypes.c_uint32
c_bool32 = ctypes.c_int32
c_handle = ctypes.c_void_p
BTH_MAX_NAME_SIZE = 248
AF_BTH = 32
NS_BTH = 16
LUP_RETURN_NAME = 0x0010
LUP_RETURN_TYPE = 0x0020
LUP_RETURN_COMMENT = 0x0080
LUP_RETURN_ADDR = 0x0100
LUP_RETURN_BLOB = 0x0200
LUP_FLUSHCACHE = 0x1000
SOL_RFCOMM = 0x0003  # BTHPROTO_RFCOMM
SO_BTH_AUTHENTICATE = 0x80000001
SO_BTH_ENCRYPT = 0x00000002
IOCTL_BTH_GET_LOCAL_INFO = 0x00410000  # CTL_CODE(FILE_DEVICE_BLUETOOTH, 0, METHOD_BUFFERED, ANY)


class GUID(ctypes.Structure):
    _fields_ = [("Data1", ctypes.c_uint32), ("Data2", ctypes.c_uint16),
                ("Data3", ctypes.c_uint16), ("Data4", ctypes.c_ubyte * 8)]

    @classmethod
    def from_uuid(cls, value: uuidlib.UUID) -> "GUID":
        return cls.from_buffer_copy(value.bytes_le)

    def to_uuid(self) -> uuidlib.UUID:
        return uuidlib.UUID(bytes_le=bytes(self))


class SOCKADDR_BTH(ctypes.Structure):
    _pack_ = 1  # ws2bth.h wraps it in pshpack1.h; sizeof == 30
    _fields_ = [("addressFamily", ctypes.c_uint16), ("btAddr", ctypes.c_uint64),
                ("serviceClassId", GUID), ("port", ctypes.c_uint32)]


class SOCKET_ADDRESS(ctypes.Structure):
    _fields_ = [("lpSockaddr", ctypes.c_void_p), ("iSockaddrLength", ctypes.c_int)]


class CSADDR_INFO(ctypes.Structure):
    _fields_ = [("LocalAddr", SOCKET_ADDRESS), ("RemoteAddr", SOCKET_ADDRESS),
                ("iSocketType", ctypes.c_int), ("iProtocol", ctypes.c_int)]


class BLOB(ctypes.Structure):
    _fields_ = [("cbSize", ctypes.c_uint32), ("pBlobData", ctypes.POINTER(ctypes.c_ubyte))]


class WSAQUERYSETW(ctypes.Structure):
    _fields_ = [
        ("dwSize", c_dword),
        ("lpszServiceInstanceName", ctypes.c_wchar_p),
        ("lpServiceClassId", ctypes.POINTER(GUID)),
        ("lpVersion", ctypes.c_void_p),
        ("lpszComment", ctypes.c_wchar_p),
        ("dwNameSpace", c_dword),
        ("lpNSProviderId", ctypes.POINTER(GUID)),
        ("lpszContext", ctypes.c_wchar_p),
        ("dwNumberOfProtocols", c_dword),
        ("lpafpProtocols", ctypes.c_void_p),
        ("lpszQueryString", ctypes.c_wchar_p),
        ("dwNumberOfCsAddrs", c_dword),
        ("lpcsaBuffer", ctypes.POINTER(CSADDR_INFO)),
        ("dwOutputFlags", c_dword),
        ("lpBlob", ctypes.POINTER(BLOB)),
    ]


class SYSTEMTIME(ctypes.Structure):
    _fields_ = [(n, ctypes.c_uint16) for n in
                ("wYear", "wMonth", "wDayOfWeek", "wDay", "wHour", "wMinute", "wSecond",
                 "wMilliseconds")]

    def text(self) -> str:
        if not self.wYear:
            return "-"
        return (f"{self.wYear:04d}-{self.wMonth:02d}-{self.wDay:02d} "
                f"{self.wHour:02d}:{self.wMinute:02d}")


class BLUETOOTH_FIND_RADIO_PARAMS(ctypes.Structure):
    _fields_ = [("dwSize", c_dword)]


class BLUETOOTH_RADIO_INFO(ctypes.Structure):
    _fields_ = [("dwSize", c_dword), ("address", ctypes.c_uint64),
                ("szName", ctypes.c_wchar * BTH_MAX_NAME_SIZE), ("ulClassofDevice", ctypes.c_uint32),
                ("lmpSubversion", ctypes.c_uint16), ("manufacturer", ctypes.c_uint16)]


class BLUETOOTH_DEVICE_SEARCH_PARAMS(ctypes.Structure):
    _fields_ = [("dwSize", c_dword), ("fReturnAuthenticated", c_bool32),
                ("fReturnRemembered", c_bool32), ("fReturnUnknown", c_bool32),
                ("fReturnConnected", c_bool32), ("fIssueInquiry", c_bool32),
                ("cTimeoutMultiplier", ctypes.c_ubyte), ("hRadio", c_handle)]


class BLUETOOTH_DEVICE_INFO(ctypes.Structure):
    _fields_ = [("dwSize", c_dword), ("Address", ctypes.c_uint64),
                ("ulClassofDevice", ctypes.c_uint32), ("fConnected", c_bool32),
                ("fRemembered", c_bool32), ("fAuthenticated", c_bool32),
                ("stLastSeen", SYSTEMTIME), ("stLastUsed", SYSTEMTIME),
                ("szName", ctypes.c_wchar * BTH_MAX_NAME_SIZE)]


class BTH_DEVICE_INFO(ctypes.Structure):
    _fields_ = [("flags", ctypes.c_uint32), ("address", ctypes.c_uint64),
                ("classOfDevice", ctypes.c_uint32), ("name", ctypes.c_char * BTH_MAX_NAME_SIZE)]


class BTH_RADIO_INFO(ctypes.Structure):
    # Byte-packed in practice: the driver returns it at offset 279 of BTH_LOCAL_RADIO_INFO
    # (292 bytes in total), verified against the raw IOCTL output on Windows 11 26200.
    _pack_ = 1
    _fields_ = [("lmpSupportedFeatures", ctypes.c_uint64), ("mfg", ctypes.c_uint16),
                ("lmpSubversion", ctypes.c_uint16), ("lmpVersion", ctypes.c_ubyte)]


class BTH_LOCAL_RADIO_INFO(ctypes.Structure):
    _fields_ = [("localInfo", BTH_DEVICE_INFO), ("flags", ctypes.c_uint32),
                ("hciRevision", ctypes.c_uint16), ("hciVersion", ctypes.c_ubyte),
                ("radioInfo", BTH_RADIO_INFO)]


class _WinApi:
    """Lazily bound Win32 functions (only touched on Windows)."""

    def __init__(self):
        try:
            bt = ctypes.WinDLL("BluetoothApis.dll", use_last_error=True)
        except OSError:
            bt = ctypes.WinDLL("bthprops.cpl", use_last_error=True)
        ws = ctypes.WinDLL("ws2_32", use_last_error=True)
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        P = ctypes.POINTER

        def bind(dll, name, restype, *argtypes):
            fn = getattr(dll, name)
            fn.restype = restype
            fn.argtypes = list(argtypes)
            setattr(self, name, fn)

        bind(bt, "BluetoothFindFirstRadio", c_handle, P(BLUETOOTH_FIND_RADIO_PARAMS), P(c_handle))
        bind(bt, "BluetoothFindNextRadio", c_bool32, c_handle, P(c_handle))
        bind(bt, "BluetoothFindRadioClose", c_bool32, c_handle)
        bind(bt, "BluetoothGetRadioInfo", c_dword, c_handle, P(BLUETOOTH_RADIO_INFO))
        bind(bt, "BluetoothIsConnectable", c_bool32, c_handle)
        bind(bt, "BluetoothIsDiscoverable", c_bool32, c_handle)
        bind(bt, "BluetoothFindFirstDevice", c_handle, P(BLUETOOTH_DEVICE_SEARCH_PARAMS),
             P(BLUETOOTH_DEVICE_INFO))
        bind(bt, "BluetoothFindNextDevice", c_bool32, c_handle, P(BLUETOOTH_DEVICE_INFO))
        bind(bt, "BluetoothFindDeviceClose", c_bool32, c_handle)
        bind(bt, "BluetoothEnumerateInstalledServices", c_dword, c_handle,
             P(BLUETOOTH_DEVICE_INFO), P(c_dword), P(GUID))
        bind(k32, "CloseHandle", c_bool32, c_handle)
        bind(k32, "DeviceIoControl", c_bool32, c_handle, c_dword, ctypes.c_void_p, c_dword,
             ctypes.c_void_p, c_dword, P(c_dword), ctypes.c_void_p)
        bind(ws, "WSALookupServiceBeginW", ctypes.c_int, P(WSAQUERYSETW), c_dword, P(c_handle))
        bind(ws, "WSALookupServiceNextW", ctypes.c_int, c_handle, c_dword, P(c_dword),
             ctypes.c_void_p)
        bind(ws, "WSALookupServiceEnd", ctypes.c_int, c_handle)
        bind(ws, "connect", ctypes.c_int, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_int)
        bind(ws, "setsockopt", ctypes.c_int, ctypes.c_size_t, ctypes.c_int, ctypes.c_int,
             ctypes.c_void_p, ctypes.c_int)


_API: _WinApi | None = None


def api() -> _WinApi:
    global _API
    if not IS_WINDOWS:
        raise ProbeError(EXIT_LOCAL, "this command needs the Windows Bluetooth APIs; on Linux "
                         "use bluetoothctl / sdptool, then `probe --channel N`")
    if _API is None:
        _API = _WinApi()
    return _API


# ---------------------------------------------------------------------------
# decoding tables

CORE_VERSIONS = {0: "1.0b", 1: "1.1", 2: "1.2", 3: "2.0+EDR", 4: "2.1+EDR", 5: "3.0+HS",
                 6: "4.0", 7: "4.1", 8: "4.2", 9: "5.0", 10: "5.1", 11: "5.2", 12: "5.3",
                 13: "5.4", 14: "6.0", 15: "6.1"}
MANUFACTURERS = {0x0002: "Intel", 0x000A: "Qualcomm (CSR)", 0x000F: "Broadcom",
                 0x001D: "Qualcomm", 0x0046: "MediaTek", 0x0059: "Nordic Semiconductor",
                 0x005D: "Realtek", 0x0131: "Cypress", 0x02FF: "Silicon Labs",
                 0x004C: "Apple", 0x0006: "Microsoft"}
MAJOR_CLASSES = {0: "misc", 1: "computer", 2: "phone", 3: "network", 4: "audio/video",
                 5: "peripheral", 6: "imaging", 7: "wearable", 8: "toy", 9: "health",
                 31: "uncategorized"}
SHORT_UUIDS = {0x0001: "SDP", 0x0003: "RFCOMM", 0x0008: "OBEX", 0x000F: "BNEP",
               0x0017: "AVCTP", 0x0019: "AVDTP", 0x0100: "L2CAP", 0x1002: "PublicBrowseRoot",
               0x1101: "SerialPort", 0x1105: "OBEXObjectPush", 0x1108: "Headset",
               0x110A: "AudioSource", 0x110B: "AudioSink", 0x110C: "AVRCP Target",
               0x110E: "AVRCP", 0x110F: "AVRCP Controller", 0x1112: "Headset AG",
               0x1115: "PANU", 0x1116: "NAP", 0x111E: "Handsfree", 0x111F: "Handsfree AG",
               0x112D: "SIM Access", 0x112F: "PBAP PSE", 0x1132: "MAP MAS", 0x1133: "MAP MNS",
               0x1134: "MAP", 0x1200: "PnPInformation", 0x1203: "GenericAudio"}


def uuid_text(value: uuidlib.UUID) -> str:
    s = str(value)
    if s.endswith(BASE_UUID_SUFFIX):
        short = int(s[:8], 16)
        name = SHORT_UUIDS.get(short)
        return f"0x{short:04X}" + (f" ({name})" if name else "")
    if value == IAP2_UUID:
        return f"{s} (iAP2)"
    if s.startswith("00000000-deca-fade-deca-deafdeca"):
        return f"{s} (Apple deca-fade family)"
    return s


def cod_text(cod: int) -> str:
    major = (cod >> 8) & 0x1F
    return f"0x{cod:06X} ({MAJOR_CLASSES.get(major, f'major {major}')})"


# ---------------------------------------------------------------------------
# SDP data element parsing (Core spec Vol 3 Part B 3.x) for the raw record blob

MAX_DE_DEPTH = 32


def _de_parse(buf: bytes, pos: int, depth: int = 0):
    if depth > MAX_DE_DEPTH:
        raise ValueError(f"SDP data elements nested deeper than {MAX_DE_DEPTH}")
    hdr = buf[pos]
    pos += 1
    typ, size_index = hdr >> 3, hdr & 7
    if typ == 0:
        return ("nil", None), pos
    if size_index < 5:
        length = (1, 2, 4, 8, 16)[size_index]
    else:
        nbytes = (1, 2, 4)[size_index - 5]
        length = int.from_bytes(buf[pos:pos + nbytes], "big")
        pos += nbytes
    data = buf[pos:pos + length]
    if len(data) < length:
        raise ValueError("truncated SDP data element")
    end = pos + length
    if typ == 1:
        return ("uint", int.from_bytes(data, "big")), end
    if typ == 2:
        return ("int", int.from_bytes(data, "big", signed=True)), end
    if typ == 3:
        if length in (2, 4):
            return ("uuid", uuidlib.UUID(f"{int.from_bytes(data, 'big'):08x}" + BASE_UUID_SUFFIX)), end
        return ("uuid", uuidlib.UUID(bytes=bytes(data))), end
    if typ in (4, 8):
        return ("text", bytes(data).decode("utf-8", "replace").rstrip("\x00")), end
    if typ == 5:
        return ("bool", bool(data[0])), end
    if typ in (6, 7):
        items, p = [], pos
        while p < end:
            item, p = _de_parse(buf, p, depth + 1)
            items.append(item)
        return ("seq", items), end
    return ("raw", bytes(data)), end


def parse_sdp_record(blob: bytes) -> dict[int, tuple]:
    (kind, items), _ = _de_parse(blob, 0)
    if kind != "seq":
        raise ValueError("SDP record is not a data element sequence")
    attrs = {}
    for i in range(0, len(items) - 1, 2):
        if items[i][0] == "uint":
            attrs[items[i][1]] = items[i + 1]
    return attrs


def _uuids_in(element) -> list[uuidlib.UUID]:
    kind, value = element
    if kind == "uuid":
        return [value]
    if kind == "seq":
        return [u for item in value for u in _uuids_in(item)]
    return []


def summarize_record(blob: bytes) -> dict:
    attrs = parse_sdp_record(blob)
    info: dict = {"classes": [], "protocols": [], "profiles": [], "rfcomm": None, "name": None}
    if 0x0001 in attrs:
        info["classes"] = _uuids_in(attrs[0x0001])
    pdl = attrs.get(0x0004)
    if pdl and pdl[0] == "seq":
        for proto in pdl[1]:
            if proto[0] != "seq" or not proto[1] or proto[1][0][0] != "uuid":
                continue
            puuid = proto[1][0][1]
            params = [p[1] for p in proto[1][1:] if p[0] == "uint"]
            info["protocols"].append((puuid, params))
            if str(puuid) == "00000003" + BASE_UUID_SUFFIX and params:
                info["rfcomm"] = params[0]
    if 0x0009 in attrs:
        info["profiles"] = _uuids_in(attrs[0x0009])
    name = attrs.get(0x0100)
    if name and name[0] == "text":
        info["name"] = name[1]
    return info


# ---------------------------------------------------------------------------
# Windows: radios and remembered devices

def win_radios() -> list[dict]:
    w = api()
    params = BLUETOOTH_FIND_RADIO_PARAMS(ctypes.sizeof(BLUETOOTH_FIND_RADIO_PARAMS))
    handle = c_handle()
    find = w.BluetoothFindFirstRadio(ctypes.byref(params), ctypes.byref(handle))
    if not find:
        err = ctypes.get_last_error()
        if err == ERROR_NO_MORE_ITEMS:
            return []
        raise wsa_error("BluetoothFindFirstRadio", err)
    handles = [handle.value]
    try:
        while True:
            nxt = c_handle()
            if not w.BluetoothFindNextRadio(find, ctypes.byref(nxt)):
                break
            handles.append(nxt.value)
    finally:
        w.BluetoothFindRadioClose(find)

    radios = []
    pending = list(handles)
    try:
        while pending:
            h = pending.pop(0)
            try:
                info = BLUETOOTH_RADIO_INFO()
                info.dwSize = ctypes.sizeof(BLUETOOTH_RADIO_INFO)
                rc = w.BluetoothGetRadioInfo(h, ctypes.byref(info))
                radio = {"error": None if rc == 0 else f"BluetoothGetRadioInfo error {rc}",
                         "address": int_to_addr(info.address), "name": info.szName,
                         "cod": info.ulClassofDevice, "manufacturer": info.manufacturer,
                         "lmp_subversion": info.lmpSubversion,
                         "connectable": bool(w.BluetoothIsConnectable(h)),
                         "discoverable": bool(w.BluetoothIsDiscoverable(h))}
                local = BTH_LOCAL_RADIO_INFO()
                got = c_dword()
                if w.DeviceIoControl(h, IOCTL_BTH_GET_LOCAL_INFO, None, 0, ctypes.byref(local),
                                     ctypes.sizeof(local), ctypes.byref(got), None):
                    radio.update(hci_version=local.hciVersion, hci_revision=local.hciRevision,
                                 lmp_version=local.radioInfo.lmpVersion,
                                 features=local.radioInfo.lmpSupportedFeatures)
                else:
                    radio["ioctl_error"] = ctypes.get_last_error()
                radios.append(radio)
            finally:
                w.CloseHandle(h)
    finally:
        for h in pending:  # only non-empty if an exception escaped the loop
            w.CloseHandle(h)
    return radios


def win_devices() -> list[BLUETOOTH_DEVICE_INFO]:
    """Paired/remembered/connected devices known to the stack. Never issues an inquiry."""
    w = api()
    sp = BLUETOOTH_DEVICE_SEARCH_PARAMS()
    sp.dwSize = ctypes.sizeof(BLUETOOTH_DEVICE_SEARCH_PARAMS)
    sp.fReturnAuthenticated = 1
    sp.fReturnRemembered = 1
    sp.fReturnUnknown = 0
    sp.fReturnConnected = 1
    sp.fIssueInquiry = 0
    sp.cTimeoutMultiplier = 0
    sp.hRadio = None
    devices: dict[int, BLUETOOTH_DEVICE_INFO] = {}
    di = BLUETOOTH_DEVICE_INFO()
    di.dwSize = ctypes.sizeof(BLUETOOTH_DEVICE_INFO)
    find = w.BluetoothFindFirstDevice(ctypes.byref(sp), ctypes.byref(di))
    if not find:
        err = ctypes.get_last_error()
        if err == ERROR_NO_MORE_ITEMS:
            return []
        raise wsa_error("BluetoothFindFirstDevice", err)
    try:
        while True:
            copy = BLUETOOTH_DEVICE_INFO.from_buffer_copy(di)
            devices.setdefault(copy.Address, copy)
            di = BLUETOOTH_DEVICE_INFO()
            di.dwSize = ctypes.sizeof(BLUETOOTH_DEVICE_INFO)
            if not w.BluetoothFindNextDevice(find, ctypes.byref(di)):
                break
    finally:
        w.BluetoothFindDeviceClose(find)
    return list(devices.values())


def win_installed_services(device: BLUETOOTH_DEVICE_INFO) -> list[uuidlib.UUID]:
    w = api()
    count = c_dword(0)
    rc = w.BluetoothEnumerateInstalledServices(None, ctypes.byref(device), ctypes.byref(count), None)
    if rc not in (0, ERROR_MORE_DATA) or count.value == 0:
        return []
    guids = (GUID * count.value)()
    rc = w.BluetoothEnumerateInstalledServices(None, ctypes.byref(device), ctypes.byref(count), guids)
    if rc != 0:
        return []
    return [guids[i].to_uuid() for i in range(count.value)]


def find_device(address: str) -> BLUETOOTH_DEVICE_INFO | None:
    target = addr_to_int(address)
    for dev in win_devices():
        if dev.Address == target:
            return dev
    return None


# ---------------------------------------------------------------------------
# Windows: SDP via Winsock NS_BTH

def win_sdp_lookup(address: str, service: uuidlib.UUID, flush: bool = True) -> list[dict]:
    """Return SDP records on `address` that contain `service`. Raises OSError(winerror)."""
    w = api()
    guid = GUID.from_uuid(service)
    qs = WSAQUERYSETW()
    qs.dwSize = ctypes.sizeof(WSAQUERYSETW)
    qs.lpServiceClassId = ctypes.pointer(guid)
    qs.dwNameSpace = NS_BTH
    qs.lpszContext = f"({address})"
    flags = (LUP_RETURN_NAME | LUP_RETURN_TYPE | LUP_RETURN_COMMENT | LUP_RETURN_ADDR
             | LUP_RETURN_BLOB)
    if flush:
        flags |= LUP_FLUSHCACHE  # force a live SDP query instead of the stack's cache
    lookup = c_handle()
    if w.WSALookupServiceBeginW(ctypes.byref(qs), flags, ctypes.byref(lookup)) != 0:
        raise wsa_error("WSALookupServiceBegin", ctypes.get_last_error())
    records: list[dict] = []
    try:
        size = 8192
        while True:
            buf = (ctypes.c_uint64 * (size // 8 + 1))()  # 8-byte aligned
            length = c_dword(ctypes.sizeof(buf))
            if w.WSALookupServiceNextW(lookup, flags, ctypes.byref(length), buf) != 0:
                err = ctypes.get_last_error()
                if err == WSAEFAULT and length.value > ctypes.sizeof(buf):
                    size = length.value
                    continue
                if err in (WSA_E_NO_MORE, WSAENOMORE):
                    break
                if err == WSASERVICE_NOT_FOUND and records:
                    break
                raise wsa_error("WSALookupServiceNext", err)
            q = ctypes.cast(buf, ctypes.POINTER(WSAQUERYSETW)).contents
            rec: dict = {"name": q.lpszServiceInstanceName, "comment": q.lpszComment,
                         "port": None, "blob": None, "summary": None, "parse_error": None}
            if q.dwNumberOfCsAddrs and q.lpcsaBuffer:
                ra = q.lpcsaBuffer[0].RemoteAddr
                if ra.lpSockaddr and ra.iSockaddrLength >= ctypes.sizeof(SOCKADDR_BTH):
                    rec["port"] = SOCKADDR_BTH.from_address(ra.lpSockaddr).port
            if q.lpBlob and q.lpBlob.contents.cbSize:
                rec["blob"] = ctypes.string_at(q.lpBlob.contents.pBlobData, q.lpBlob.contents.cbSize)
                try:
                    rec["summary"] = summarize_record(rec["blob"])
                except (ValueError, IndexError) as exc:
                    rec["parse_error"] = str(exc)
            records.append(rec)
    finally:
        w.WSALookupServiceEnd(lookup)
    return records


def record_channel(rec: dict) -> int | None:
    """RFCOMM channel of a record. The parsed protocol descriptor list is authoritative:
    for L2CAP-only records (A2DP, AVRCP, PAN) Windows reports the L2CAP PSM in `port`."""
    summary = rec.get("summary")
    if summary is not None:
        return summary.get("rfcomm")
    port = rec.get("port")
    return port if port and 1 <= port <= 30 else None


def print_records(records: list[dict], indent: str = "  ") -> None:
    for i, rec in enumerate(records, 1):
        summary = rec.get("summary") or {}
        name = summary.get("name") or rec.get("name") or ""
        channel = record_channel(rec)
        print(f"{indent}record {i}: name={name!r} RFCOMM channel="
              f"{channel if channel is not None else '-'}"
              f" (stack-reported port/PSM {rec.get('port')})")
        for u in summary.get("classes", []):
            print(f"{indent}    service class: {uuid_text(u)}")
        for puuid, params in summary.get("protocols", []):
            extra = f" {params}" if params else ""
            print(f"{indent}    protocol: {uuid_text(puuid)}{extra}")
        for u in summary.get("profiles", []):
            print(f"{indent}    profile: {uuid_text(u)}")
        if rec.get("parse_error"):
            print(f"{indent}    (could not parse raw record: {rec['parse_error']})")


# ---------------------------------------------------------------------------
# RFCOMM connect

def new_rfcomm_socket() -> socket.socket:
    if not hasattr(socket, "AF_BLUETOOTH") or not hasattr(socket, "BTPROTO_RFCOMM"):
        raise ProbeError(EXIT_LOCAL, "this Python build has no socket.AF_BLUETOOTH/BTPROTO_RFCOMM")
    try:
        return socket.socket(socket.AF_BLUETOOTH, socket.SOCK_STREAM, socket.BTPROTO_RFCOMM)
    except OSError as exc:
        text, code = describe_error(exc)
        raise ProbeError(EXIT_LOCAL, f"cannot create an RFCOMM socket: {text}") from exc


def win_require_security(sock: socket.socket) -> None:
    """Ask the stack to authenticate + encrypt the link (uses the existing link key)."""
    w = api()
    one = ctypes.c_uint32(1)
    for name, opt in (("SO_BTH_AUTHENTICATE", SO_BTH_AUTHENTICATE), ("SO_BTH_ENCRYPT", SO_BTH_ENCRYPT)):
        signed = struct.unpack("<i", struct.pack("<I", opt))[0]
        if w.setsockopt(sock.fileno(), SOL_RFCOMM, signed, ctypes.byref(one), 4) != 0:
            raise wsa_error(f"setsockopt({name})", ctypes.get_last_error())


def win_connect_by_uuid(sock: socket.socket, address: str, service: uuidlib.UUID,
                        timeout: float) -> None:
    """connect() with SOCKADDR_BTH.serviceClassId set and port 0: the stack does the SDP."""
    w = api()
    sa = SOCKADDR_BTH()
    sa.addressFamily = AF_BTH
    sa.btAddr = addr_to_int(address)
    sa.serviceClassId = GUID.from_uuid(service)
    sa.port = 0
    sock.setblocking(False)
    if w.connect(sock.fileno(), ctypes.byref(sa), ctypes.sizeof(sa)) == 0:
        return
    err = ctypes.get_last_error()
    if err != WSAEWOULDBLOCK:
        raise wsa_error("connect", err)
    _, writable, failed = select.select([], [sock], [sock], timeout)
    if not writable and not failed:
        raise TimeoutError(f"no answer within {timeout:g} s")
    err = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
    if err:
        raise wsa_error("connect", err)


# ---------------------------------------------------------------------------
# commands

def cmd_radios(args) -> int:
    radios = win_radios()
    print(f"Microsoft Bluetooth stack radios: {len(radios)}"
          " (Windows drives at most one radio with its own stack)")
    for i, r in enumerate(radios, 1):
        mfg = r["manufacturer"]
        print(f"radio {i}: {r['address']}  name={r['name']!r}")
        print(f"  manufacturer : 0x{mfg:04X} ({MANUFACTURERS.get(mfg, 'unknown')})"
              f"  LMP subversion 0x{r['lmp_subversion']:04X}")
        print(f"  class        : {cod_text(r['cod'])}")
        print(f"  connectable  : {r['connectable']}   discoverable: {r['discoverable']}")
        if "features" in r:
            feats = r["features"]
            lmp = r["lmp_version"]
            print(f"  LMP version  : {lmp} (Core {CORE_VERSIONS.get(lmp, '?')})   HCI version "
                  f"{r['hci_version']} (Core {CORE_VERSIONS.get(r['hci_version'], '?')}),"
                  f" HCI revision 0x{r['hci_revision']:04X}")
            print(f"  LMP features : 0x{feats:016X} (page 0, bit n = byte n//8 bit n%8)")
            bredr = not (feats >> 37) & 1
            print(f"  BR/EDR       : {'supported' if bredr else 'NOT supported'}"
                  f"   LE: {'yes' if (feats >> 38) & 1 else 'no'}"
                  f"   SSP: {'yes' if (feats >> 51) & 1 else 'no'}"
                  f"   EDR 2M/3M: {'yes' if (feats >> 25) & 1 else 'no'}/"
                  f"{'yes' if (feats >> 26) & 1 else 'no'}")
        else:
            print(f"  (IOCTL_BTH_GET_LOCAL_INFO failed: error {r.get('ioctl_error')})")
        if r["error"]:
            print(f"  ({r['error']})")
    try:
        new_rfcomm_socket().close()
        print("python socket.AF_BLUETOOTH / BTPROTO_RFCOMM: available")
    except ProbeError as exc:
        print(f"python socket.AF_BLUETOOTH / BTPROTO_RFCOMM: {exc}")
    return EXIT_PASS if radios else EXIT_LOCAL


def cmd_paired(args) -> int:
    devices = win_devices()
    print(f"devices known to the Microsoft stack (no inquiry issued): {len(devices)}")
    for d in sorted(devices, key=lambda x: (not x.fAuthenticated, x.szName.lower())):
        print(f"{int_to_addr(d.Address)}  paired={'yes' if d.fAuthenticated else 'no '}"
              f" remembered={'yes' if d.fRemembered else 'no '}"
              f" connected={'yes' if d.fConnected else 'no '}  CoD={cod_text(d.ulClassofDevice)}"
              f"  last used {d.stLastUsed.text()}  name={d.szName!r}")
        if args.services:
            services = win_installed_services(d)
            if not services:
                print("    installed services: (none reported)")
            for u in services:
                print(f"    installed service: {uuid_text(u)}")
    if not devices:
        print("(none)")
    return EXIT_PASS


def _sdp_with_timeout(address: str, service: uuidlib.UUID, timeout: float, flush: bool) -> list[dict]:
    return call_with_timeout(timeout, win_sdp_lookup, address, service, flush)


def cmd_sdp(args) -> int:
    service = L2CAP_UUID if args.all else args.uuid
    what = "all records (L2CAP UUID search)" if args.all else uuid_text(service)
    log(f"SDP query to {args.address} for {what}"
        f"{' (cached)' if args.cached else ' (live, LUP_FLUSHCACHE)'}, timeout {args.timeout:g} s")
    try:
        records = _sdp_with_timeout(args.address, service, args.timeout, not args.cached)
    except (OSError, TimeoutError) as exc:
        text, code = describe_error(exc)
        log(f"SDP FAILED: {text}")
        return exit_code_for(code, EXIT_SDP)
    log(f"{len(records)} record(s)")
    print_records(records)
    if not records:
        log(f"service not found: no SDP record contains {service}")
        return EXIT_SDP
    if args.raw:
        for i, rec in enumerate(records, 1):
            if rec["blob"]:
                print(f"  record {i} raw: {hexs(rec['blob'])}")
    return EXIT_PASS


def cmd_probe(args) -> int:
    address = args.address
    service = args.uuid
    print(f"win_bt_iap2_probe: target {address}, service {uuid_text(service)}, detect sequence "
          f"{hexs(DETECT)}; started {datetime.datetime.now().isoformat(timespec='seconds')}",
          flush=True)

    # stage 1: local radio
    if IS_WINDOWS:
        radios = win_radios()
        if not radios:
            raise ProbeError(EXIT_LOCAL, "stage 1 (local radio): the Microsoft stack has no "
                             "Bluetooth radio (dongle unplugged, radio off, or driver problem)")
        log(f"stage 1 local radio: {radios[0]['address']} ({radios[0]['name']!r})")
    elif args.channel is None:
        raise ProbeError(EXIT_USAGE, "on this platform pass --channel N (SDP lookup is Windows-only)")

    # stage 2: pairing
    if IS_WINDOWS and not args.no_pair_check:
        dev = find_device(address)
        if dev is None:
            raise ProbeError(EXIT_NOT_PAIRED, f"stage 2 (pairing): {address} is not known to "
                             "Windows. Pair the iPhone first (see `--help`); "
                             "`paired` lists what Windows knows.")
        if not dev.fAuthenticated:
            raise ProbeError(EXIT_NOT_PAIRED, f"stage 2 (pairing): {address} ({dev.szName!r}) is "
                             "remembered but not paired (no link key). Remove it in Windows "
                             "Settings and pair again.")
        log(f"stage 2 pairing: {address} {dev.szName!r} is paired"
            f" (connected={'yes' if dev.fConnected else 'no'})")
    elif not IS_WINDOWS:
        log("stage 2 pairing: check skipped (only available on Windows)")
    else:
        log("stage 2 pairing: check skipped (--no-pair-check)")

    # stage 3: SDP
    channel = args.channel
    if channel is not None:
        log(f"stage 3 SDP: skipped, using --channel {channel}")
    elif args.via_uuid:
        log("stage 3 SDP: delegated to the stack (connect with serviceClassId, port 0)")
    else:
        log(f"stage 3 SDP: live query for {uuid_text(service)} (timeout {args.sdp_timeout:g} s)")
        first_error = None
        try:
            records = _sdp_with_timeout(address, service, args.sdp_timeout, True)
        except (OSError, TimeoutError) as exc:
            text, code = describe_error(exc)
            mapped = exit_code_for(code, EXIT_SDP)
            if mapped != EXIT_SDP:
                raise ProbeError(mapped, f"stage 3 (SDP): {text}") from exc
            records = None
            first_error = text
            log(f"stage 3 SDP: query failed: {text}")
        if records:
            print_records(records)
            channel = next((c for c in (record_channel(r) for r in records) if c), None)
            if channel is None:
                raise ProbeError(EXIT_SDP, "stage 3 (SDP): the record exists but has no RFCOMM "
                                 "channel in its protocol descriptor list")
            log(f"stage 3 SDP: found, RFCOMM channel {channel}")
        else:
            log("stage 3 SDP: service not found; browsing all records to tell 'unreachable' "
                "from 'not exposed'")
            try:
                every = _sdp_with_timeout(address, L2CAP_UUID, args.sdp_timeout, True)
            except (OSError, TimeoutError) as exc:
                text, code = describe_error(exc)
                raise ProbeError(exit_code_for(code, EXIT_SDP),
                                 "stage 3 (SDP): the device returned no SDP records at "
                                 f"all ({text}), so it was most likely not reachable. Is it in "
                                 "range, Bluetooth on, unlocked?") from exc
            if not every:
                raise ProbeError(EXIT_SDP, "stage 3 (SDP): the device answered but returned no SDP "
                                 "records at all")
            print_records(every)
            matches = [r for r in every if service in (r.get("summary") or {}).get("classes", [])]
            if matches:
                channel = next((c for c in (record_channel(r) for r in matches) if c), None)
                if channel is None:
                    raise ProbeError(EXIT_SDP, "stage 3 (SDP): the browse found the record but it "
                                     "has no RFCOMM channel in its protocol descriptor list")
                why = (f"the first query failed ({first_error})" if first_error
                       else "the first query returned nothing")
                log(f"stage 3 SDP: {why}, but browsing all records found the service on "
                    f"RFCOMM channel {channel}")
            else:
                deca = [r for r in every if any(str(u).startswith("00000000-deca-fade")
                                                for u in (r.get("summary") or {}).get("classes", []))]
                hint = ""
                if deca:
                    hint = (" Records from the deca-fade family are listed above; retry with "
                            "--uuid <that UUID> or --channel <its channel>.")
                raise ProbeError(EXIT_SDP, f"stage 3 (SDP): the device answered SDP with "
                                 f"{len(every)} record(s) but none contains {service}.{hint}")

    # stage 4: RFCOMM connect
    sock = new_rfcomm_socket()
    try:
        try:
            if args.encrypt:
                win_require_security(sock)
                log("stage 4 connect: SO_BTH_AUTHENTICATE + SO_BTH_ENCRYPT requested")
            target = f"channel {channel}" if channel is not None else f"service {service}"
            log(f"stage 4 connect: RFCOMM to {address} {target} (timeout {args.timeout:g} s)")
            if channel is None:
                win_connect_by_uuid(sock, address, service, args.timeout)
            else:
                sock.settimeout(args.timeout)
                sock.connect((address, channel))
        except (OSError, TimeoutError) as exc:
            text, code = describe_error(exc)
            raise ProbeError(exit_code_for(code, EXIT_CONNECT),
                             f"stage 4 (RFCOMM connect): {text}") from exc
        log("stage 4 connect: RFCOMM channel open")
        sock.settimeout(args.timeout)  # the connect-by-UUID path leaves it non-blocking
        return detect_exchange(sock, args)
    finally:
        sock.close()


def detect_exchange(sock: socket.socket, args) -> int:
    interval, wait_for, linger = args.interval, args.seconds, args.linger
    start = time.monotonic()
    stop_at = start + wait_for
    next_send = start
    sent = 0
    rx = bytearray()
    marker_time = None
    closed = None
    log(f"stage 5 detect: sending {hexs(DETECT)} every {interval:g} s for up to {wait_for:g} s")
    while True:
        now = time.monotonic()
        if marker_time is None and now >= next_send and now < stop_at:
            try:
                sock.sendall(DETECT)
            except OSError as exc:
                closed = f"send failed: {describe_error(exc)[0]}"
                break
            sent += 1
            log(f"TX {len(DETECT)} bytes: {hexs(DETECT)}  (#{sent})")
            next_send += interval
            continue
        deadline = stop_at if marker_time is not None else min(stop_at, next_send)
        wait = deadline - now
        if now >= stop_at:
            break
        if wait <= 0:
            continue
        sock.settimeout(wait)
        try:
            chunk = sock.recv(4096)
        except (socket.timeout, TimeoutError):
            continue
        except OSError as exc:
            closed = f"receive failed: {describe_error(exc)[0]}"
            break
        if not chunk:
            closed = "the phone closed the RFCOMM channel"
            break
        offset = len(rx)
        rx += chunk
        for i in range(0, len(chunk), 32):
            label = f"RX {len(chunk)} bytes" if i == 0 else " " * len(f"RX {len(chunk)} bytes")
            log(f"{label} @{offset + i:<5d}: {hexs(chunk[i:i + 32])}")
        if marker_time is None and DETECT in rx:
            marker_time = time.monotonic()
            stop_at = marker_time + linger
            log(f"detect sequence received; no more TX, listening {linger:g} s more")
    if closed:
        log(closed)

    print("=" * 72)
    first_tx_to_rx = f"{marker_time - start:.3f} s after the first TX" if marker_time else ""
    print(f"sent {sent} detect sequence(s); received {len(rx)} byte(s) in total")
    if rx.startswith(DETECT):
        print(f"RESULT: PASS - the phone echoed {hexs(DETECT)} ({first_tx_to_rx}).")
        if len(rx) > len(DETECT):
            print(f"        {len(rx) - len(DETECT)} further byte(s) followed (shown above).")
        return EXIT_PASS
    if DETECT in rx:
        pos = rx.index(DETECT)
        print(f"RESULT: PASS (with note) - the detect sequence came back at offset {pos} "
              f"({first_tx_to_rx}), preceded by {pos} other byte(s); PlayPort's link engine "
              "expects it as the very first bytes and would have rejected this stream.")
        return EXIT_PASS
    if not rx:
        why = f" ({closed})" if closed else ""
        print(f"RESULT: NO ECHO - RFCOMM connected but nothing came back{why}.")
    else:
        hint = ""
        if rx.startswith(b"\xff\x5a"):
            hint = " Stream starts with FF 5A (an iAP2 link packet) without the detect echo."
        elif rx.startswith(b"\xff\x55"):
            hint = " Stream starts with FF 55 but is not the iAP2 detect (iAP1-style framing?)."
        why = f" ({closed})" if closed else ""
        print(f"RESULT: NO ECHO - received data, but not the detect sequence{why}.{hint}")
        print(f"        first bytes: {hexs(rx[:32])}")
    return EXIT_NO_ECHO


# ---------------------------------------------------------------------------
# argument parsing

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="win_bt_iap2_probe.py",
        description="Check whether a paired iPhone answers the iAP2 detect sequence over "
                    "Bluetooth Classic RFCOMM, using the stock Windows Bluetooth stack "
                    "(SDP for UUID 00000000-deca-fade-deca-deafdecacafe -> RFCOMM connect -> "
                    "send FF 55 02 00 EE 10 -> expect the same 6 bytes back). "
                    "It never pairs, scans or changes settings (a live SDP query does let "
                    "Windows refresh its own cached service list for that device). Connecting "
                    "can make the phone or Windows show a pairing prompt if the two are not "
                    "(or no longer) paired; decline it.",
        epilog=MANUAL_STEPS,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    p = sub.add_parser("radios", help="list local Bluetooth radios (address, version, BR/EDR)")
    p.set_defaults(func=cmd_radios)

    p = sub.add_parser("paired", help="list paired/remembered devices (no inquiry)")
    p.add_argument("--services", action="store_true",
                   help="also list the service UUIDs Windows installed for each device")
    p.set_defaults(func=cmd_paired)

    p = sub.add_parser("sdp", help="SDP lookup of a service UUID on a device; prints RFCOMM channel",
                       epilog=MANUAL_STEPS, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("address", type=parse_address, help="remote address AA:BB:CC:DD:EE:FF")
    p.add_argument("--uuid", type=parse_uuid, default=IAP2_UUID,
                   help=f"service class UUID to look up (default {IAP2_UUID}; 16-bit like 0x1101 ok)")
    p.add_argument("--all", action="store_true", help="list every record (search for L2CAP UUID)")
    p.add_argument("--cached", action="store_true",
                   help="return the stack's cached records instead of a live query")
    p.add_argument("--raw", action="store_true", help="also dump the raw SDP record bytes")
    p.add_argument("--timeout", type=positive_float, default=20.0, help="seconds (default 20)")
    p.set_defaults(func=cmd_sdp)

    p = sub.add_parser("probe", help="SDP -> RFCOMM connect -> iAP2 detect exchange; PASS/NO ECHO",
                       epilog=MANUAL_STEPS, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("address", type=parse_address, help="iPhone address AA:BB:CC:DD:EE:FF")
    p.add_argument("--uuid", type=parse_uuid, default=IAP2_UUID,
                   help=f"service class UUID for SDP (default {IAP2_UUID})")
    p.add_argument("--channel", type=rfcomm_channel,
                   help="skip SDP and connect to this RFCOMM channel (1..30)")
    p.add_argument("--via-uuid", action="store_true",
                   help="skip our SDP query; connect with SOCKADDR_BTH.serviceClassId=UUID, port 0 "
                        "so the Windows stack does the SDP lookup itself")
    p.add_argument("--seconds", type=positive_float, default=10.0,
                   help="how long to keep sending/waiting for the echo (default 10)")
    p.add_argument("--interval", type=positive_float, default=1.0,
                   help="re-send period of the detect sequence (default 1.0, as PlayPort)")
    p.add_argument("--linger", type=positive_float, default=3.0,
                   help="keep printing received bytes this long after the echo (default 3)")
    p.add_argument("--timeout", type=positive_float, default=20.0,
                   help="RFCOMM connect timeout in seconds (default 20)")
    p.add_argument("--sdp-timeout", type=positive_float, default=20.0,
                   help="SDP query timeout in seconds (default 20)")
    p.add_argument("--encrypt", action="store_true",
                   help="request authentication + encryption on the RFCOMM socket before connect "
                        "(try this if the plain connect is refused with an access error; "
                        "needs a currently paired device: if the pairing is gone, the phone or "
                        "Windows may show a pairing prompt, which you should decline)")
    p.add_argument("--no-pair-check", action="store_true",
                   help="do not require the device to be paired with Windows (diagnostics only). "
                        "Connecting to a device that is not (or no longer) paired can make the "
                        "phone or Windows show a pairing prompt; decline it")
    p.set_defaults(func=cmd_probe)
    return parser


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:  # keep stdout/stderr in order when redirected; never crash on odd device names
            stream.reconfigure(errors="replace", line_buffering=True)
        except (AttributeError, ValueError):
            pass
    args = build_parser().parse_args(argv)
    if args.command == "probe":
        if args.channel is not None and args.via_uuid:
            print("error: --channel and --via-uuid are mutually exclusive", file=sys.stderr)
            return EXIT_USAGE
        if args.encrypt and args.no_pair_check:
            print("error: --encrypt needs a currently paired device; do not combine it with "
                  "--no-pair-check. Connecting (especially with --encrypt) can make the phone "
                  "or Windows show a pairing prompt if the two are not, or no longer, paired; "
                  "decline it.", file=sys.stderr)
            return EXIT_USAGE
    try:
        return args.func(args)
    except ProbeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr, flush=True)
        return exc.exit_code
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return EXIT_INTERRUPTED
    except OSError as exc:
        text, code = describe_error(exc)
        print(f"ERROR: {text}", file=sys.stderr, flush=True)
        return exit_code_for(code, EXIT_LOCAL)
    except Exception:
        print("ERROR: unexpected exception (not a probe result):", file=sys.stderr)
        traceback.print_exc()
        return EXIT_LOCAL


if __name__ == "__main__":
    sys.exit(main())
