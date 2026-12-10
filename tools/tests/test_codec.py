"""Codec tests: test vectors, §11 examples, MACs, framing, helpers."""

import hashlib
import hmac
import json
import os
import random
import re
import sys
import unittest

TOOLS_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO_DIR = os.path.dirname(TOOLS_DIR)
if TOOLS_DIR not in sys.path:
    sys.path.insert(0, TOOLS_DIR)

import bridge_protocol as P  # noqa: E402

with open(os.path.join(TOOLS_DIR, "tests", "vectors.json"), "r", encoding="utf-8") as _fh:
    VECTORS = json.load(_fh)

# Message type values copied by hand from the table in §3 of docs/BRIDGE_PROTOCOL.md.
SPEC_MESSAGE_TYPES = frozenset([
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x0F,
    0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2A, 0x2B,
    0x30,
    0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4A,
    0x50,
])

# Error codes copied by hand from the table in §10 of docs/BRIDGE_PROTOCOL.md.
SPEC_ERROR_CODES = {
    0x0000: "OK", 0x0001: "UNSUPPORTED", 0x0002: "INVALID_PARAM", 0x0003: "BUSY",
    0x0004: "NOT_CONNECTED", 0x0005: "BT_NOT_READY", 0x0006: "NOT_FOUND", 0x0007: "TIMEOUT",
    0x0008: "BT_ERROR", 0x0009: "INTERNAL", 0x000A: "CANCELLED",
    0x0100: "BAD_MAGIC", 0x0101: "FRAME_TOO_LARGE", 0x0102: "UNSUPPORTED_VERSION",
    0x0103: "AUTH_FAILED", 0x0104: "HANDSHAKE_TIMEOUT", 0x0105: "UNEXPECTED_MESSAGE",
    0x0106: "SESSION_REPLACED", 0x0107: "IDLE_TIMEOUT", 0x0108: "SLOW_CONSUMER",
    0x0109: "SHUTTING_DOWN", 0x010A: "PAIRING_NOT_ALLOWED", 0x010B: "ENCRYPTION_REQUIRED",
    0x010C: "DECRYPT_FAILED",
}

BODY_TYPES = {"STATUS_BODY": P.StatusBody, "BOND_LIST": P.BondList}


def parse_one(frame_hex: str) -> P.Frame:
    frames = P.FrameParser().feed(bytes.fromhex(frame_hex))
    assert len(frames) == 1, frames
    return frames[0]


class TestVectors(unittest.TestCase):
    def test_every_message_type_has_a_vector(self):
        covered = {v["type"] for v in VECTORS["frames"]}
        self.assertEqual(len(SPEC_MESSAGE_TYPES), 34)
        self.assertEqual(covered, SPEC_MESSAGE_TYPES)
        self.assertEqual({int(t) for t in P.MsgType}, SPEC_MESSAGE_TYPES)
        self.assertEqual(set(P.MESSAGE_CLASSES), SPEC_MESSAGE_TYPES)

    def test_direction_values(self):
        for v in VECTORS["frames"]:
            self.assertIn(v["direction"], ("H2B", "B2H", "both", "none"), v["name"])
        # An empty DATA frame must never be sent (§8.1): decode-only vector.
        by_name = {v["name"]: v for v in VECTORS["frames"]}
        self.assertEqual(by_name["data_empty"]["direction"], "none")
        self.assertEqual(by_name["data_empty"]["fields"], {"payload": ""})

    def test_error_codes_match_spec(self):
        self.assertEqual({int(c): c.name for c in P.ErrorCode}, SPEC_ERROR_CODES)
        for value, name in SPEC_ERROR_CODES.items():
            self.assertEqual(P.error_name(value), name)
            self.assertEqual(P.ErrorCode[name], value)
        self.assertEqual(P.error_name(0x7777), "0x7777")

    def test_link_key_types(self):
        # HCI link key types, Bluetooth Core spec.
        self.assertEqual(P.LINK_KEY_AUTHENTICATED_P192, 0x05)
        self.assertEqual(P.LINK_KEY_UNAUTHENTICATED_P256, 0x07)
        self.assertEqual(P.LINK_KEY_AUTHENTICATED_P256, 0x08)

    def test_decode(self):
        for v in VECTORS["frames"]:
            with self.subTest(v["name"]):
                f = parse_one(v["frame"])
                self.assertEqual((f.type, f.id, f.flags), (v["type"], v["id"], 0))
                self.assertEqual(P.type_name(f.type), v["type_name"])
                msg = P.decode_message(f)
                self.assertEqual(P.message_to_fields(msg), v["fields"])
                if "body_type" in v:
                    body = BODY_TYPES[v["body_type"]].decode(msg.body)
                    self.assertEqual(P.message_to_fields(body), v["body_fields"])

    def test_encode(self):
        for v in VECTORS["frames"]:
            with self.subTest(v["name"]):
                cls = P.MESSAGE_CLASSES[v["type"]]
                msg = P.message_from_fields(cls, v["fields"])
                self.assertEqual(msg.frame(v["id"]).hex(), v["frame"])
                if "body_type" in v:
                    body = P.message_from_fields(BODY_TYPES[v["body_type"]], v["body_fields"])
                    self.assertEqual(body.encode().hex(), v["fields"]["body"])

    def test_trailing_bytes_ignored(self):
        for v in VECTORS["trailing_bytes"]:
            with self.subTest(v["name"]):
                msg = P.decode_message(parse_one(v["frame"]))
                self.assertEqual(P.message_to_fields(msg), v["fields"])

    def test_short_bodies_rejected(self):
        for v in VECTORS["short_bodies"]:
            with self.subTest(v["name"]):
                payload = bytes.fromhex(v["payload"])
                self.assertIn(v["reason"], ("too_short", "field_overrun"))
                if v["reason"] == "too_short":
                    self.assertLess(len(payload), v["min_length"])
                else:
                    self.assertGreaterEqual(len(payload), v["min_length"] if "body_type" not in v else 0)
                frame = P.Frame(v["type"], 0, payload)
                if v.get("body_type") == "BOND_LIST":
                    with self.assertRaises(P.DecodeError):
                        P.decode_message(frame).bond_list()
                else:
                    with self.assertRaises(P.DecodeError):
                        P.decode_message(frame)
                    if v["reason"] == "too_short":              # padding up to the minimum is enough
                        padded = payload + bytes(v["min_length"] - len(payload))
                        P.decode_message(P.Frame(v["type"], 0, padded))

    def test_invalid_streams(self):
        for v in VECTORS["invalid_streams"]:
            with self.subTest(v["name"]):
                for chunked in (False, True):
                    parser = P.FrameParser()
                    data = bytes.fromhex(v["bytes"])
                    got = []
                    with self.assertRaises(P.FrameError) as cm:
                        for piece in ([data[i:i + 1] for i in range(len(data))] if chunked else [data]):
                            got += parser.feed(piece)
                    got += cm.exception.frames
                    self.assertEqual(cm.exception.code, v["error_code"])
                    self.assertEqual(P.error_name(cm.exception.code), v["error"])
                    self.assertEqual(len(got), v.get("frames_before_error", 0))

    def test_streams(self):
        for v in VECTORS["streams"]:
            data = bytes.fromhex(v["bytes"])
            expected = [P.Frame(f["type"], f["id"], bytes.fromhex(f["payload"])) for f in v["frames"]]
            self.assertEqual(P.FrameParser().feed(data), expected)
            parser = P.FrameParser()
            self.assertEqual([f for b in data for f in parser.feed(bytes([b]))], expected)

    def test_auth_macs(self):
        a = VECTORS["auth"]
        psk = a["psk"].encode()
        self.assertEqual(psk.hex(), a["psk_hex"])
        cn, sn = bytes.fromhex(a["client_nonce"]), bytes.fromhex(a["server_nonce"])
        self.assertEqual(cn, bytes(range(16)))
        self.assertEqual(sn, bytes(range(0xF0, 0x100)))
        host = hmac.new(psk, a["label_host"].encode("ascii") + cn + sn, hashlib.sha256).hexdigest()
        bridge = hmac.new(psk, a["label_bridge"].encode("ascii") + cn + sn, hashlib.sha256).hexdigest()
        self.assertEqual(host, a["mac_host"])
        self.assertEqual(bridge, a["mac_bridge"])
        self.assertEqual(P.mac_host(a["psk"], cn, sn).hex(), host)
        self.assertEqual(P.mac_bridge(a["psk"], cn, sn).hex(), bridge)
        self.assertEqual(len(a["label_host"]), 10)
        self.assertEqual(len(a["label_bridge"]), 12)
        self.assertEqual(P.Auth(bytes.fromhex(host)).frame().hex(), a["auth_frame"])
        self.assertEqual(P.AuthOk(bytes.fromhex(bridge)).frame().hex(), a["auth_ok_frame"])
        self.assertNotEqual(host, bridge)
        self.assertTrue(P.macs_equal(bytes.fromhex(host), P.mac_host(psk, cn, sn)))
        self.assertFalse(P.macs_equal(bytes.fromhex(host), P.mac_host(b"other", cn, sn)))


class TestDocumentSection11(unittest.TestCase):
    """The hex examples in docs/BRIDGE_PROTOCOL.md §11 must match vectors.json byte for byte."""

    BLOCK_VECTORS = [None, "ping_abcd", "pong_abcd", "hello", "hello_ack", "AUTH", "rfcomm_connect_sdp",
                     "response_ok", "rfcomm_opened", "data", "rfcomm_closed", "error_auth_failed",
                     "set_pairing_mode", "STREAM", "inquiry_start", "inquiry_result",
                     "inquiry_complete", "hello_ack_pairing_open", "pair_request", "pair_response", "PAIRING",
                     "error_pairing_not_allowed"]
    HEX = re.compile(r"(?<![0-9A-Za-z])[0-9a-fA-F]{2}(?![0-9A-Za-z])")

    def setUp(self):
        path = os.path.join(REPO_DIR, "docs", "BRIDGE_PROTOCOL.md")
        if not os.path.exists(path):
            self.skipTest("docs/BRIDGE_PROTOCOL.md not found")
        with open(path, "r", encoding="utf-8") as fh:
            text = fh.read()
        section = text[text.index("\n## 11."): text.index("\n## 12.")]
        self.section11_4 = section[section.index("### 11.4"): section.index("### 11.5")]
        self.blocks = re.findall(r"```text\n(.*?)```", section, re.S)
        self.by_name = {v["name"]: v for v in VECTORS["frames"]}

    def test_block_count(self):
        self.assertEqual(len(self.blocks), len(self.BLOCK_VECTORS))

    def test_mac_values_in_section_11_4(self):
        block = self.section11_4
        a = VECTORS["auth"]
        for name in ("mac_host", "mac_bridge"):
            found = re.findall(r"`%s`\s*=\s*`([0-9a-fA-F]{64})`" % name, block)
            self.assertEqual(len(found), 1, name)
            self.assertEqual(found[0].lower(), a[name])

    def test_fixed_parameters(self):
        a = VECTORS["auth"]
        block = self.blocks[0]
        self.assertIn('"%s"' % a["psk"], block)
        lines = {ln.split("=")[0].strip(): ln for ln in block.splitlines() if "=" in ln}
        self.assertEqual("".join(self.HEX.findall(lines["PSK"].split("(")[1])), a["psk_hex"])
        self.assertEqual("".join(self.HEX.findall(lines["client_nonce"].split("=")[1])), a["client_nonce"])
        self.assertEqual("".join(self.HEX.findall(lines["server_nonce"].split("=")[1])), a["server_nonce"])

    def test_examples_match_vectors(self):
        for block, name in zip(self.blocks, self.BLOCK_VECTORS):
            if name is None:
                continue
            with self.subTest(name):
                if name == "AUTH":
                    lines = [ln for ln in block.splitlines() if ln.strip()]
                    a = VECTORS["auth"]
                    self.assertEqual("".join(self.HEX.findall(lines[0])[:8]), a["auth_frame"][:16])
                    self.assertEqual("".join(self.HEX.findall(lines[1])[:8]), a["auth_ok_frame"][:16])
                elif name == "PAIRING":
                    pv = VECTORS["pairing"]
                    lines = dict((k.strip(), val.strip().strip('"')) for k, _, val in
                                 (ln.partition("=") for ln in block.splitlines() if "=" in ln))
                    expected = {"host_private": pv["host_private_key"], "host_pub": pv["host_public_key"],
                                "bridge_private": pv["bridge_private_key"], "bridge_pub": pv["bridge_public_key"],
                                "shared": pv["shared_secret"], "hkdf_prk": pv["hkdf_prk"], "PSK": pv["psk"],
                                "mac_host": pv["mac_host"], "mac_bridge": pv["mac_bridge"]}
                    self.assertEqual(lines, expected)
                elif name == "STREAM":
                    first = next(ln for ln in block.splitlines() if len(self.HEX.findall(ln)) > 8)
                    self.assertEqual("".join(self.HEX.findall(first)), VECTORS["streams"][0]["bytes"])
                else:
                    self.assertEqual("".join(self.HEX.findall(block)).lower(), self.by_name[name]["frame"])
                    self.assertTrue(self.by_name[name]["source"].startswith("11."))


class TestPairingCodec(unittest.TestCase):
    """§4.5 message types, HELLO_ACK flag bits and the PAIRING_NOT_ALLOWED error (no crypto here)."""

    def test_types_and_ranges(self):
        self.assertEqual((P.MsgType.PAIR_REQUEST, P.MsgType.PAIR_RESPONSE), (0x07, 0x08))
        for t in (0x07, 0x08):
            self.assertIn(t, P.HANDSHAKE_TYPES)
            self.assertNotIn(t, P.COMMAND_TYPES)
            self.assertNotIn(t, P.EVENT_TYPES)
            self.assertFalse(P.COMMAND_TYPE_MIN <= t <= P.COMMAND_TYPE_MAX)
        self.assertEqual(P.type_name(0x07), "PAIR_REQUEST")
        self.assertEqual(P.type_name(0x08), "PAIR_RESPONSE")
        self.assertEqual(P.ErrorCode.PAIRING_NOT_ALLOWED, 0x010A)
        self.assertEqual(P.error_name(0x010A), "PAIRING_NOT_ALLOWED")

    def test_pair_bodies(self):
        key = bytes(range(32))
        for cls, t in ((P.PairRequest, 0x07), (P.PairResponse, 0x08)):
            m = cls(key)
            self.assertEqual(m.encode(), key)
            self.assertEqual(m.frame()[:8].hex(), "4542%02x0000000020" % t)
            self.assertEqual(cls.decode(key), m)
            # codec: trailing bytes are ignored (§2); hosts ignore them in PAIR_RESPONSE (§4.5).  PAIR_REQUEST must be
            # exactly 32 bytes AT THE BRIDGE (§4.5): that is the receiver's check (the mock enforces it), not the codec's.
            self.assertEqual(cls.decode(key + b"x").public_key, key)
            for bad in (b"", key[:31]):
                with self.assertRaises(P.DecodeError):
                    cls.decode(bad)
            for bad in (key[:31], key + b"x"):
                with self.assertRaises(ValueError):
                    cls(bad).encode()

    def test_hello_ack_flags(self):
        self.assertEqual((P.HELLO_ACK_FLAG_AUTH_REQUIRED, P.HELLO_ACK_FLAG_PAIRING_SUPPORTED,
                          P.HELLO_ACK_FLAG_PAIRING_OPEN), (0x01, 0x02, 0x04))
        cases = {0x00: (False, False, False, False), 0x01: (True, False, False, False),
                 0x03: (True, True, False, False), 0x05: (True, False, True, False),
                 0x06: (False, True, True, False),          # no AUTH_REQUIRED: pairing is not possible
                 0x07: (True, True, True, True), 0xF7: (True, True, True, True), 0xF8: (False, False, False, False)}
        for flags, expected in cases.items():
            with self.subTest(flags=flags):
                ack = P.HelloAck.decode(P.HelloAck(flags=flags, name="b").encode())
                self.assertEqual(ack.flags, flags)                     # reserved bits preserved
                self.assertEqual((ack.auth_required, ack.pairing_supported, ack.pairing_open, ack.pairing_possible),
                                 expected)


class TestInquiryCodec(unittest.TestCase):
    def test_type_ranges(self):
        self.assertEqual((P.MsgType.INQUIRY_START, P.MsgType.INQUIRY_CANCEL), (0x2A, 0x2B))
        self.assertEqual((P.MsgType.INQUIRY_RESULT, P.MsgType.INQUIRY_COMPLETE), (0x49, 0x4A))
        for t in (0x2A, 0x2B):
            self.assertIn(t, P.COMMAND_TYPES)
            self.assertNotIn(t, P.EVENT_TYPES)
        for t in (0x49, 0x4A):
            self.assertIn(t, P.EVENT_TYPES)
            self.assertNotIn(t, P.COMMAND_TYPES)
        self.assertEqual(P.type_name(0x49), "INQUIRY_RESULT")

    def test_start_round_trip(self):
        for duration, flags in ((1, 0), (48, 0), (0, 0), (255, 1)):      # the codec does not range-check
            m = P.InquiryStart(duration, flags)
            self.assertEqual(m.encode(), bytes([duration, flags]))
            self.assertEqual(P.InquiryStart.decode(m.encode()), m)
        self.assertEqual(P.InquiryStart.decode(bytes([8, 0, 0xFF, 0xFF])).duration, 8)    # trailing bytes ignored
        for bad in (b"", b"\x08"):
            with self.assertRaises(P.DecodeError):
                P.InquiryStart.decode(bad)

    def test_cancel(self):
        self.assertEqual(P.InquiryCancel().encode(), b"")
        self.assertEqual(P.InquiryCancel().frame(5).hex(), "45422b0000050000")
        self.assertEqual(P.InquiryCancel.decode(b"junk"), P.InquiryCancel())

    def test_result_round_trip(self):
        for rssi in (None, -128, -60, 0, 5, 126):
            for name in ("", "abc", "小明的iPhone", "x" * 32):
                m = P.InquiryResult("5c:f7:e6:12:34:56", 0x5A020C, rssi, name)
                d = P.InquiryResult.decode(m.encode())
                self.assertEqual(d, m)
                self.assertEqual(d.addr, "5C:F7:E6:12:34:56")

    def test_result_fields(self):
        raw = P.InquiryResult("01:02:03:04:05:06", 0x010203, None, "").encode()
        self.assertEqual(raw.hex(), "010203040506" "010203" "7f" "00")
        self.assertIsNone(P.InquiryResult.decode(raw).rssi)
        self.assertEqual(P.InquiryResult("01:02:03:04:05:06", 0, -1, "").encode()[9], 0xFF)
        self.assertEqual(P.InquiryResult.decode(bytes(9) + bytes([0x80, 0])).rssi, -128)
        with self.assertRaises(ValueError):
            P.InquiryResult(cod=0x1000000).encode()
        with self.assertRaises(ValueError):
            P.InquiryResult(rssi=-129).encode()
        for bad in (127, 128, -129):
            with self.assertRaises(ValueError):
                P.InquiryResult(rssi=bad).encode()

    def test_result_malformed(self):
        good = P.InquiryResult("01:02:03:04:05:06", 1, -50, "abcd").encode()
        for n in range(0, 11):
            with self.assertRaises(P.DecodeError):
                P.InquiryResult.decode(good[:n])
        for n in range(11, len(good)):                      # name cut short: field overrun
            with self.assertRaises(P.DecodeError):
                P.InquiryResult.decode(good[:n])
        self.assertEqual(P.InquiryResult.decode(good + b"\xaa\xbb").name, "abcd")
        # an over-long name (more than the Bridge's 32 bytes) and invalid UTF-8 are tolerated
        self.assertEqual(len(P.InquiryResult.decode(P.InquiryResult(name="y" * 40).encode()).name), 40)
        bad_utf8 = good[:10] + bytes([2, 0xFF, 0xFE])
        self.assertEqual(len(P.InquiryResult.decode(bad_utf8).name), 2)

    def test_complete(self):
        m = P.InquiryComplete(P.InquiryReason.CANCELLED, 0x12, 7, 255)
        self.assertEqual(m.encode().hex(), "011207ff")
        self.assertEqual(P.InquiryComplete.decode(m.encode() + b"\x01"), m)
        for n in range(4):
            with self.assertRaises(P.DecodeError):
                P.InquiryComplete.decode(bytes(n))
        self.assertEqual([int(r) for r in P.InquiryReason], [0, 1, 2])

    def test_vector_unknown_rssi_and_cod_big_endian(self):
        # §6.9: rssi 0x7F = unknown; cod is big endian.  (Not in vectors.json: no null values in the schema.)
        frame = P.InquiryResult("5C:F7:E6:12:34:56", 0x5A020C, None, "").frame()
        self.assertEqual(frame.hex(), "45424900000000" "0b" "5cf7e61234565a020c7f00")


class TestFraming(unittest.TestCase):
    def test_boundary_sizes(self):
        for n in (0, 1, 4096):
            payload = bytes((i * 7) & 0xFF for i in range(n))
            raw = P.encode_frame(P.MsgType.DATA, 3, payload)
            self.assertEqual(len(raw), 8 + n)
            self.assertEqual(P.FrameParser().feed(raw), [P.Frame(P.MsgType.DATA, 3, payload)])
        with self.assertRaises(ValueError):
            P.encode_frame(P.MsgType.DATA, 3, bytes(4097))

    def test_oversize_detected_from_header_alone(self):
        parser = P.FrameParser()
        with self.assertRaises(P.FrameError) as cm:
            parser.feed(P.encode_header(P.MsgType.DATA, 1, 4097))
        self.assertEqual(cm.exception.code, P.ErrorCode.FRAME_TOO_LARGE)
        self.assertEqual(P.FrameParser().feed(P.encode_header(P.MsgType.DATA, 1, 4096)), [])

    def test_bad_magic_detected_early_and_sticky(self):
        parser = P.FrameParser()
        with self.assertRaises(P.FrameError) as cm:
            parser.feed(b"\x46")
        self.assertEqual(cm.exception.code, P.ErrorCode.BAD_MAGIC)
        with self.assertRaises(P.FrameError):
            parser.feed(P.encode_frame(P.MsgType.PING, 1))

    def test_sticky_error_raises_fresh_exception_without_old_frames(self):
        good = P.encode_frame(P.MsgType.PING, 1, b"ab")
        parser = P.FrameParser()
        with self.assertRaises(P.FrameError) as first:
            parser.feed(good + good + b"XX")
        self.assertEqual(len(first.exception.frames), 2)
        self.assertEqual(first.exception.code, P.ErrorCode.BAD_MAGIC)
        seen = [first.exception]
        for call in (lambda: parser.feed(good), lambda: parser.feed(b""), parser.next_frame,
                     lambda: parser.append(b"x")):
            with self.assertRaises(P.FrameError) as cm:
                call()
            e = cm.exception
            self.assertEqual(e.frames, [])
            self.assertEqual(e.code, P.ErrorCode.BAD_MAGIC)
            self.assertEqual(str(e), str(first.exception))
            self.assertTrue(all(e is not o for o in seen))
            self.assertEqual(len(first.exception.frames), 2)       # earlier exception untouched
            seen.append(e)

    def test_frames_attribute_is_per_instance(self):
        a, b = P.FrameError("x"), P.FrameError("y")
        a.frames.append(1)
        self.assertEqual(b.frames, [])
        self.assertEqual(P.FrameError("z").frames, [])

    def test_sticky_too_large(self):
        parser = P.FrameParser()
        with self.assertRaises(P.FrameError):
            parser.feed(P.encode_header(P.MsgType.DATA, 1, 4097))
        with self.assertRaises(P.FrameError) as cm:
            parser.feed(b"")
        self.assertEqual(cm.exception.code, P.ErrorCode.FRAME_TOO_LARGE)
        self.assertEqual(cm.exception.frames, [])

    def test_encode_frame_rejects_out_of_range_type_and_flags(self):
        for kwargs in ({"type_": -1}, {"type_": 0x100}, {"type_": 0x1FF}, {"flags": -1}, {"flags": 0x100}):
            with self.subTest(**kwargs):
                args = {"type_": P.MsgType.DATA, "id_": 1, "payload": b"x"}
                args.update(kwargs)
                with self.assertRaises(ValueError):
                    P.encode_frame(**args)
        with self.assertRaises(ValueError):
            P.Frame(0x100, 1, b"").encode()
        self.assertEqual(P.encode_frame(0xFF, 0, b"", 0xFF)[2:4].hex(), "ffff")
        self.assertEqual(P.encode_frame(0, 0, b"", 0)[2:4].hex(), "0000")

    def test_partial_reads(self):
        frames = [P.Frame(P.MsgType.DATA, i, bytes([i]) * (i * 37 % 300)) for i in range(1, 40)]
        frames.append(P.Frame(0x7E, 5, b"unknown type"))
        blob = b"".join(f.encode() for f in frames)
        parser = P.FrameParser()
        self.assertEqual([f for b in blob for f in parser.feed(bytes([b]))], frames)
        self.assertEqual(parser.buffered, 0)
        rng = random.Random(7)
        parser, got, i = P.FrameParser(), [], 0
        while i < len(blob):
            n = rng.randint(1, 50)
            got += parser.feed(blob[i:i + n])
            i += n
        self.assertEqual(got, frames)
        self.assertEqual(P.FrameParser().feed(blob), frames)

    def test_header_fields(self):
        raw = P.encode_frame(P.MsgType.DATA, 0xBEEF, b"xy", flags=0x80)
        self.assertEqual(raw[:8].hex(), "45425080beef0002")
        f = P.FrameParser().feed(raw)[0]
        self.assertEqual((f.type, f.id, f.flags, f.payload), (P.MsgType.DATA, 0xBEEF, 0x80, b"xy"))

    def test_unknown_type_passes_through(self):
        f = P.FrameParser().feed(P.encode_frame(0x7F, 9, b"abc"))[0]
        self.assertIsNone(P.decode_message(f))
        self.assertEqual(P.type_name(0x7F), "UNKNOWN_0x7F")

    def test_round_trip_every_class_with_defaults(self):
        for t, cls in P.MESSAGE_CLASSES.items():
            with self.subTest(cls.__name__):
                msg = cls()
                if isinstance(msg, (P.Auth,)):
                    msg = cls(bytes(range(32)))
                self.assertEqual(cls.decode(msg.encode()), msg)

    def test_hello_magic_checked(self):
        body = bytearray(P.Hello(1, 1, bytes(16), "x").encode())
        body[0] = 0x00
        with self.assertRaises(P.DecodeError):
            P.Hello.decode(bytes(body))

    def test_status_body_signed_rssi_and_counters(self):
        sb = P.StatusBody(wifi_rssi=-128, rx_bytes=2 ** 32 + 5, name="n")
        d = P.StatusBody.decode(sb.encode())
        self.assertEqual(d.wifi_rssi, -128)
        self.assertEqual(d.rx_bytes, 5)                     # modulo 2^32
        self.assertEqual(len(sb.encode()), 65)


class TestHelpers(unittest.TestCase):
    def test_addr(self):
        self.assertEqual(P.parse_addr("AA:BB:CC:DD:EE:FF").hex(), "aabbccddeeff")
        self.assertEqual(P.parse_addr("aa-bb-cc-dd-ee-ff"), P.parse_addr("aabbccddeeff"))
        self.assertEqual(P.format_addr(bytes.fromhex("0102030405ff")), "01:02:03:04:05:FF")
        self.assertEqual(P.format_addr("aa:bb:cc:dd:ee:ff"), "AA:BB:CC:DD:EE:FF")
        self.assertTrue(P.is_zero_addr(P.ZERO_ADDR))
        self.assertFalse(P.is_zero_addr("00:00:00:00:00:01"))
        for bad in ("AA:BB", "zz:bb:cc:dd:ee:ff", b"\x00" * 5):
            with self.assertRaises(ValueError):
                P.parse_addr(bad)

    def test_uuid(self):
        self.assertEqual(P.parse_uuid(P.IAP2_DEVICE_UUID).hex(), "00000000decafadedecadeafdecacafe")
        self.assertEqual(P.format_uuid(bytes.fromhex("00000000decafadedecadeafdecacafe")), P.IAP2_DEVICE_UUID)
        self.assertEqual(P.format_uuid(P.parse_uuid("0x1101")), "00001101-0000-1000-8000-00805F9B34FB")
        self.assertEqual(P.format_uuid("1101"), "00001101-0000-1000-8000-00805F9B34FB")
        self.assertEqual(P.parse_uuid(None), bytes(16))
        with self.assertRaises(ValueError):
            P.parse_uuid("not-a-uuid")

    def test_pattern(self):
        self.assertEqual(P.pattern_bytes(0, 12).hex(), "000000000000000100000002")
        whole = P.pattern_bytes(0, 10000)
        self.assertEqual(P.pattern_bytes(3, 4001) + P.pattern_bytes(4004, 5996), whole[3:])
        self.assertEqual(P.pattern_bytes(1 << 20, 8), bytes.fromhex("0004000000040001"))
        self.assertEqual(P.pattern_bytes(5, 0), b"")

    def test_describe_frame(self):
        text = P.describe_frame(P.Frame(P.MsgType.DATA, 3, bytes(100)))
        self.assertIn("DATA", text)
        self.assertIn("len=100", text)
        self.assertTrue(text.endswith("..."))
        self.assertNotIn("...", P.describe_frame(P.Frame(P.MsgType.DATA, 3, bytes(100)), full_payload=True))


if __name__ == "__main__":
    unittest.main()
