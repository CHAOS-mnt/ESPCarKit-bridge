#!/usr/bin/env python3
"""Turn tools/tests/vectors.json into a C header for the host unit tests.

Usage: gen_vectors.py VECTORS_JSON OUT_HEADER

If VECTORS_JSON does not exist, a header with HAVE_VECTORS 0 is written and
the C tests fall back to the hex examples of BRIDGE_PROTOCOL.md section 11.
Python 3 standard library only.
"""
import json
import os
import sys

T = {
    "HELLO": 0x01, "HELLO_ACK": 0x02, "AUTH": 0x03, "AUTH_OK": 0x04, "PING": 0x05, "PONG": 0x06,
    "PAIR_REQUEST": 0x07, "PAIR_RESPONSE": 0x08,
    "ERROR": 0x0F, "GET_STATUS": 0x20, "RFCOMM_CONNECT": 0x21, "RFCOMM_DISCONNECT": 0x22,
    "BT_DISCONNECT": 0x23, "SET_PAIRING_MODE": 0x24, "SET_CONNECTABLE": 0x25, "PAIRING_REPLY": 0x26,
    "LIST_BONDS": 0x27, "DELETE_BOND": 0x28, "CLEAR_BONDS": 0x29, "INQUIRY_START": 0x2A,
    "INQUIRY_CANCEL": 0x2B, "RESPONSE": 0x30,
    "BRIDGE_READY": 0x40, "BT_STATE": 0x41, "ACL_CONNECTED": 0x42, "ACL_DISCONNECTED": 0x43,
    "PAIRING_CONFIRM_REQUEST": 0x44, "PAIRING_COMPLETE": 0x45, "RFCOMM_OPENED": 0x46,
    "RFCOMM_CLOSED": 0x47, "RFCOMM_CONNECT_FAILED": 0x48, "INQUIRY_RESULT": 0x49,
    "INQUIRY_COMPLETE": 0x4A, "DATA": 0x50,
}
NAME = {v: k for k, v in T.items()}

STATUS_FIELDS = ["bt_state", "flags", "local_addr", "bond_count", "server_channel", "acl_peer", "session_id",
                 "rfcomm_peer", "rfcomm_channel", "rfcomm_direction", "rfcomm_mtu", "uptime_s", "free_heap",
                 "min_free_heap", "rx_bytes", "tx_bytes", "dropped_bytes", "b2h_used", "b2h_capacity",
                 "h2b_used", "h2b_capacity", "pairing_remaining_s", "wifi_rssi", "name"]


class Gen:
    def __init__(self):
        self.out = []
        self.n = 0

    def sym(self, prefix):
        self.n += 1
        return "%s_%d" % (prefix, self.n)

    def emit(self, line):
        self.out.append(line)

    def bytes_array(self, data: bytes) -> str:
        """Emit a byte array, return an expression of type const uint8_t *."""
        if not data:
            return '(const uint8_t *)""'
        s = self.sym("vb")
        body = ", ".join("0x%02x" % b for b in data)
        self.emit("static const uint8_t %s[%d] = { %s };" % (s, len(data), body))
        return s

    def str_field(self, text: str, enc="utf-8"):
        raw = text.encode(enc)
        return self.bytes_array(raw), len(raw)


def addr(text):
    raw = bytes.fromhex(text.replace(":", "").replace("-", ""))
    assert len(raw) == 6
    return "{ %s }" % ", ".join("0x%02x" % b for b in raw)


def uuid(text):
    raw = bytes.fromhex(text.replace("-", ""))
    assert len(raw) == 16
    return "{ %s }" % ", ".join("0x%02x" % b for b in raw)


def arr(hexstr):
    raw = bytes.fromhex(hexstr)
    return "{ %s }" % ", ".join("0x%02x" % b for b in raw)


def status_init(g: Gen, f: dict) -> str:
    name_p, name_n = g.str_field(f["name"])
    parts = []
    for k in STATUS_FIELDS:
        if k == "name":
            parts.append(".name = %s, .name_len = %d" % (name_p, name_n))
        elif k in ("local_addr", "acl_peer", "rfcomm_peer"):
            parts.append(".%s = %s" % (k, addr(f[k])))
        else:
            parts.append(".%s = %d" % (k, int(f[k])))
    return "{ %s }" % ", ".join(parts)


def expect_for(g: Gen, t: int, f: dict):
    """Return (ctype, initializer) or None for empty bodies."""
    n = NAME.get(t)
    if n == "HELLO":
        p, l = g.str_field(f["name"])
        return "bproto_hello_t", ("{ .min_version = %d, .max_version = %d, .client_nonce = %s, .name = %s, .name_len = %d, "
                                  ".flags = %d }") % (
            f["min_version"], f["max_version"], arr(f["client_nonce"]), p, l, int(f.get("flags", 0)))
    if n == "HELLO_ACK":
        p, l = g.str_field(f["name"])
        fw = f["fw_version"]
        return "bproto_hello_ack_t", ("{ .version = %d, .flags = %d, .max_payload = %d, .idle_timeout_s = %d, "
                                      ".fw_version = { %d, %d, %d }, .server_nonce = %s, .name = %s, .name_len = %d }") % (
            f["version"], f["flags"], f["max_payload"], f["idle_timeout_s"], fw[0], fw[1], fw[2],
            arr(f["server_nonce"]), p, l)
    if n in ("AUTH", "AUTH_OK"):
        raw = bytes.fromhex(f["mac"])
        return "vec_bytes_t", "{ %s, %d }" % (g.bytes_array(raw), len(raw))
    if n in ("PAIR_REQUEST", "PAIR_RESPONSE"):
        raw = bytes.fromhex(f["public_key"])
        return "vec_bytes_t", "{ %s, %d }" % (g.bytes_array(raw), len(raw))
    if n in ("PING", "PONG", "DATA"):
        raw = bytes.fromhex(f["payload"])
        return "vec_bytes_t", "{ %s, %d }" % (g.bytes_array(raw), len(raw))
    if n == "ERROR":
        p, l = g.str_field(f["msg"], "ascii")
        return "bproto_error_t", "{ .code = %d, .detail = %d, .msg = %s, .msg_len = %d }" % (
            f["code"], f["detail"], p, l)
    if n in ("GET_STATUS", "LIST_BONDS", "CLEAR_BONDS", "INQUIRY_CANCEL"):
        return None
    if n == "RFCOMM_CONNECT":
        return "bproto_rfcomm_connect_t", "{ .addr = %s, .mode = %d, .channel = %d, .uuid = %s }" % (
            addr(f["addr"]), f["mode"], f["channel"], uuid(f["uuid"]))
    if n == "RFCOMM_DISCONNECT":
        return "vec_u16_t", "{ %d }" % f["session_id"]
    if n in ("BT_DISCONNECT", "DELETE_BOND"):
        return "vec_addr_t", "{ %s }" % addr(f["addr"])
    if n == "SET_PAIRING_MODE":
        return "bproto_set_pairing_t", "{ .flags = %d, .timeout_s = %d }" % (f["flags"], f["timeout_s"])
    if n == "SET_CONNECTABLE":
        return "vec_u8_t", "{ %d }" % f["enable"]
    if n == "PAIRING_REPLY":
        return "bproto_pairing_reply_t", "{ .addr = %s, .accept = %d }" % (addr(f["addr"]), f["accept"])
    if n == "RESPONSE":
        raw = bytes.fromhex(f["body"])
        return "bproto_response_t", "{ .status = %d, .detail = %d, .body = %s, .body_len = %d }" % (
            f["status"], f["detail"], g.bytes_array(raw), len(raw))
    if n == "BRIDGE_READY":
        return "bproto_status_t", status_init(g, f)
    if n == "BT_STATE":
        return "bproto_bt_state_t", "{ .bt_state = %d, .flags = %d, .local_addr = %s, .pairing_remaining_s = %d }" % (
            f["bt_state"], f["flags"], addr(f["local_addr"]), f["pairing_remaining_s"])
    if n == "ACL_CONNECTED":
        return "bproto_acl_event_t", "{ .addr = %s, .value = %d }" % (addr(f["addr"]), f["direction"])
    if n == "ACL_DISCONNECTED":
        return "bproto_acl_event_t", "{ .addr = %s, .value = %d }" % (addr(f["addr"]), f["hci_reason"])
    if n == "PAIRING_CONFIRM_REQUEST":
        return "bproto_confirm_req_t", "{ .addr = %s, .numeric_value = %d, .flags = %d }" % (
            addr(f["addr"]), f["numeric_value"], f["flags"])
    if n == "PAIRING_COMPLETE":
        return "bproto_pairing_complete_t", "{ .addr = %s, .status = %d, .bonded = %d }" % (
            addr(f["addr"]), f["status"], f["bonded"])
    if n == "RFCOMM_OPENED":
        return "bproto_rfcomm_opened_t", "{ .session_id = %d, .addr = %s, .channel = %d, .direction = %d, .mtu = %d }" % (
            f["session_id"], addr(f["addr"]), f["channel"], f["direction"], f["mtu"])
    if n == "RFCOMM_CLOSED":
        return "bproto_rfcomm_closed_t", "{ .session_id = %d, .reason = %d, .hci_reason = %d }" % (
            f["session_id"], f["reason"], f["hci_reason"])
    if n == "RFCOMM_CONNECT_FAILED":
        return "bproto_connect_failed_t", "{ .addr = %s, .error = %d, .bt_status = %d, .stage = %d }" % (
            addr(f["addr"]), f["error"], f["bt_status"], f["stage"])
    if n == "INQUIRY_START":
        return "bproto_inquiry_start_t", "{ .duration = %d, .flags = %d }" % (f["duration"], f.get("flags", 0))
    if n == "INQUIRY_RESULT":
        p, l = g.str_field(f["name"])
        cod = f["cod"] if "cod" in f else f["class_of_device"]
        return "bproto_inquiry_result_t", "{ .addr = %s, .cod = %d, .rssi = %d, .name = %s, .name_len = %d }" % (
            addr(f["addr"]), int(cod), int(f["rssi"]), p, l)
    if n == "INQUIRY_COMPLETE":
        return "bproto_inquiry_complete_t", "{ .reason = %d, .bt_status = %d, .reported = %d, .dropped = %d }" % (
            f["reason"], f["bt_status"], f["reported"], f["dropped"])
    raise SystemExit("gen_vectors: no C mapping for type 0x%02x" % t)


def opt_bytes(g: Gen, d: dict, key: str):
    """(expression, length) of an optional hex field; (NULL, 0) if absent."""
    if key not in d or d[key] is None:
        return "NULL", 0
    raw = bytes.fromhex(d[key])
    return g.bytes_array(raw), len(raw)


def fixed_hex(text, n, what):
    raw = bytes.fromhex(text)
    if len(raw) != n:
        raise SystemExit("gen_vectors: %s must be %d bytes, got %d" % (what, n, len(raw)))
    return arr(text)


def emit_encryption(g: Gen, v: dict):
    """Section 4.6 session encryption cases (optional top-level key "encryption").
    Keys this script does not know are ignored."""
    cases = v.get("encryption")
    if not cases:
        g.emit("#define HAVE_ENC_VECTORS 0")
        return
    g.emit("#define HAVE_ENC_VECTORS 1")
    pairing_psk = (v.get("pairing") or {}).get("psk")
    rows = []
    for c in cases:
        psk = c.get("psk")
        if psk is None and c.get("psk_from_pairing_vector"):
            psk = pairing_psk
        if psk is None:
            raise SystemExit("gen_vectors: encryption case %r has no psk" % c.get("name"))
        psk_p, psk_n = g.str_field(psk)
        frames = []
        for f in c.get("frames", []):
            plain = bytes.fromhex(f["plain_hex"])
            wire = bytes.fromhex(f["wire_hex"])
            nonce_p, nonce_n = opt_bytes(g, f, "nonce_hex")
            aad_p, aad_n = opt_bytes(g, f, "aad_hex")
            tag_p, tag_n = opt_bytes(g, f, "tag_hex")
            frames.append("{ %s, %dULL, %s, %d, %s, %d, %s, %d, %s, %d, %s, %d }" % (
                "true" if f["dir"] == "h2b" else "false", int(f["counter"]), g.bytes_array(plain), len(plain),
                g.bytes_array(wire), len(wire), nonce_p, nonce_n, aad_p, aad_n, tag_p, tag_n))
        fs = g.sym("vef")
        if frames:
            g.emit("static const vec_enc_frame_t %s[] = { %s };" % (fs, ", ".join(frames)))
        else:
            fs = "NULL"
        negs = []
        for n in c.get("negative", []):
            wire = bytes.fromhex(n["wire_hex"])
            negs.append('{ "%s", %s, %dULL, %s, %d }' % (
                n.get("name", "?").replace('"', "'"), "true" if n["dir"] == "h2b" else "false", int(n["counter"]),
                g.bytes_array(wire), len(wire)))
        ns = g.sym("ven")
        if negs:
            g.emit("static const vec_enc_neg_t %s[] = { %s };" % (ns, ", ".join(negs)))
        else:
            ns = "NULL"
        have_flags = "hello_flags" in c and "hello_ack_flags" in c
        prk_p, prk_n = opt_bytes(g, c, "prk_hex")
        ih_p, ih_n = opt_bytes(g, c, "info_h2b_hex")
        ib_p, ib_n = opt_bytes(g, c, "info_b2h_hex")
        rows.append(('    { "%s", %s, %d, %s, %s, %s, %d, %d, %s, %s, %s, %d, %s, %d, %s, %d, %s, %d, %s, %d },') % (
            c.get("name", "?").replace('"', "'"), psk_p, psk_n,
            fixed_hex(c["client_nonce_hex"], 16, "client_nonce_hex"),
            fixed_hex(c["server_nonce_hex"], 16, "server_nonce_hex"),
            "true" if have_flags else "false", int(c.get("hello_flags", 0)), int(c.get("hello_ack_flags", 0)),
            fixed_hex(c["key_h2b_hex"], 32, "key_h2b_hex"), fixed_hex(c["key_b2h_hex"], 32, "key_b2h_hex"),
            prk_p, prk_n, ih_p, ih_n, ib_p, ib_n, fs, len(frames), ns, len(negs)))
    g.emit("static const vec_enc_case_t vec_enc_cases[] = {")
    g.out.extend(rows)
    g.emit("};")


def body_type_code(name):
    return {"STATUS_BODY": "VEC_BODY_STATUS", "BOND_LIST": "VEC_BODY_BONDS"}.get(name, "VEC_BODY_NONE")


def main():
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    src, dst = sys.argv[1], sys.argv[2]
    g = Gen()
    g.emit("/* Generated by gen_vectors.py from %s - do not edit. */" % os.path.basename(src))
    g.emit("#ifndef VECTORS_GENERATED_H")
    g.emit("#define VECTORS_GENERATED_H")
    g.emit('#include "vectors_types.h"')
    if not os.path.exists(src):
        g.emit("#define HAVE_VECTORS 0")
        g.emit("#define HAVE_ENC_VECTORS 0")
        g.emit("#endif")
        open(dst, "w", encoding="ascii", newline="\n").write("\n".join(g.out) + "\n")
        return
    with open(src, "r", encoding="utf-8") as fh:
        v = json.load(fh)
    if v.get("schema_version") != 1:
        raise SystemExit("gen_vectors: unsupported schema_version %r" % v.get("schema_version"))
    g.emit("#define HAVE_VECTORS 1")

    a = v["auth"]
    g.emit('static const char vec_auth_psk[] = "%s";' % a["psk"])
    for k in ("client_nonce", "server_nonce", "mac_host", "mac_bridge", "auth_frame", "auth_ok_frame"):
        raw = bytes.fromhex(a[k])
        g.emit("static const uint8_t vec_auth_%s[%d] = %s;" % (k, len(raw), arr(a[k])))

    # Section 4.5 key derivation vector (optional top-level key "pairing").
    pv = v.get("pairing")
    if pv is None:
        g.emit("#define HAVE_PAIRING_VECTOR 0")
    else:
        g.emit("#define HAVE_PAIRING_VECTOR 1")
        for k in ("host_private_key", "host_public_key", "bridge_private_key", "bridge_public_key",
                  "client_nonce", "server_nonce", "shared_secret", "hkdf_salt", "hkdf_info", "hkdf_prk", "okm",
                  "mac_host", "mac_bridge", "pair_request_frame", "pair_response_frame", "auth_frame",
                  "auth_ok_frame"):
            raw = bytes.fromhex(pv[k])
            g.emit("static const uint8_t vec_pair_%s[%d] = %s;" % (k, len(raw), arr(pv[k])))
        psk = pv["psk"]
        assert all(c in "0123456789abcdef" for c in psk), "psk must be lowercase hex text"
        g.emit('static const char vec_pair_psk[] = "%s";' % psk)
        zs = pv.get("zero_shared_public_keys", [])
        g.emit("static const uint8_t vec_pair_zero_keys[%d][32] = { %s };" % (
            max(len(zs), 1), ", ".join(arr(k) for k in zs) if zs else "{ 0 }"))
        g.emit("#define VEC_PAIR_ZERO_KEYS %d" % len(zs))

    emit_encryption(g, v)

    rows = []
    for group, trailing in (("frames", False), ("trailing_bytes", True)):
        for fr in v.get(group, []):
            t = int(fr["type"])
            frame = bytes.fromhex(fr["frame"])
            fp = g.bytes_array(frame)
            ex = expect_for(g, t, fr["fields"])
            ex_sym = "NULL"
            if ex is not None:
                ex_sym = g.sym("ve")
                g.emit("static const %s %s = %s;" % (ex[0], ex_sym, ex[1]))
                ex_sym = "&" + ex_sym
            bt = fr.get("body_type")
            bsym = "NULL"
            if bt == "STATUS_BODY":
                bsym = g.sym("vs")
                g.emit("static const bproto_status_t %s = %s;" % (bsym, status_init(g, fr["body_fields"])))
                bsym = "&" + bsym
            elif bt == "BOND_LIST":
                bonds = fr["body_fields"]["bonds"]
                raw = b"".join(bytes.fromhex(b["addr"].replace(":", "")) + bytes([b["link_key_type"]])
                               for b in bonds)
                bsym = g.sym("vbl")
                g.emit("static const vec_bonds_t %s = { %d, %s };" % (bsym, len(bonds), g.bytes_array(raw)))
                bsym = "&" + bsym
            rows.append('    { "%s", 0x%02x, %d, %s, %d, %s, %s, %s, %s },' % (
                fr["name"], t, int(fr.get("id", 0)), fp, len(frame), ex_sym, body_type_code(bt), bsym,
                "true" if trailing else "false"))
    g.emit("static const vec_frame_t vec_frames[] = {")
    g.out.extend(rows)
    g.emit("};")

    rows = []
    for s in v.get("short_bodies", []):
        raw = bytes.fromhex(s["payload"])
        rows.append('    { "%s", 0x%02x, %d, %s, %d, %s },' % (
            s["name"], int(s["type"]), int(s["min_length"]), g.bytes_array(raw), len(raw),
            body_type_code(s.get("body_type"))))
    g.emit("static const vec_short_t vec_shorts[] = {")
    g.out.extend(rows)
    g.emit("};")

    rows = []
    for s in v.get("invalid_streams", []):
        raw = bytes.fromhex(s["bytes"])
        rows.append('    { "%s", %s, %d, 0x%04x, %d },' % (
            s["name"], g.bytes_array(raw), len(raw), int(s["error_code"]), int(s.get("frames_before_error", 0))))
    g.emit("static const vec_invalid_t vec_invalid[] = {")
    g.out.extend(rows)
    g.emit("};")

    rows = []
    for s in v.get("streams", []):
        raw = bytes.fromhex(s["bytes"])
        fs = g.sym("vsf")
        items = []
        for f in s["frames"]:
            p = bytes.fromhex(f["payload"])
            items.append("{ 0x%02x, %d, %s, %d }" % (int(f["type"]), int(f["id"]), g.bytes_array(p), len(p)))
        g.emit("static const vec_sframe_t %s[] = { %s };" % (fs, ", ".join(items)))
        rows.append('    { "%s", %s, %d, %s, %d },' % (s["name"], g.bytes_array(raw), len(raw), fs, len(items)))
    g.emit("static const vec_stream_t vec_streams[] = {")
    g.out.extend(rows)
    g.emit("};")
    g.emit("#endif")
    with open(dst, "w", encoding="ascii", newline="\n") as fh:
        fh.write("\n".join(g.out) + "\n")


if __name__ == "__main__":
    main()
