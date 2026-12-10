/*
 * bridge_proto.h - Bridge Protocol v1 codec (docs/BRIDGE_PROTOCOL.md).
 *
 * Pure functions, no I/O, no allocation, no global state; usable from any
 * thread.  All multi-byte integers are big endian on the wire.
 *
 * Conventions
 *   - Encoders: size_t bproto_enc_xxx(uint8_t *out, size_t cap, const T *m)
 *     write the message *body* (no frame header) and return its length, or 0
 *     if cap is too small or a field does not fit (string > 255 bytes).
 *     (No body in this protocol has length 0 except the empty command bodies,
 *     which have no encoder.)
 *   - Decoders: int bproto_dec_xxx(const uint8_t *in, size_t len, T *m)
 *     return 0 on success or BPROTO_E_SHORT if the body is shorter than the
 *     documented minimum (including a string whose declared length runs past
 *     the end).  Trailing bytes are ignored (forward compatibility, §2).
 *     Decoders do no semantic validation (e.g. channel range); that is the
 *     receiver's job.  String / byte-string fields of decoded messages point
 *     into the input buffer.
 *   - BD_ADDR: 6 bytes in written order; UUID128: 16 bytes big endian.
 */
#ifndef BRIDGE_PROTO_H
#define BRIDGE_PROTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- Framing ------------------------------------------------------------ */
#define BPROTO_MAGIC0           0x45u   /* 'E' */
#define BPROTO_MAGIC1           0x42u   /* 'B' */
#define BPROTO_HDR_LEN          8u
#define BPROTO_MAX_PAYLOAD      4096u
#define BPROTO_MAX_FRAME        (BPROTO_HDR_LEN + BPROTO_MAX_PAYLOAD)
#define BPROTO_DATA_EMIT_MAX    1024u   /* §8.1: Bridge-sent DATA payload limit */
#define BPROTO_PING_MAX         16u
#define BPROTO_VERSION_MIN      1u
#define BPROTO_VERSION_MAX      1u
#define BPROTO_DEFAULT_PORT     7654u
#define BPROTO_NONCE_LEN        16u
#define BPROTO_MAC_LEN          32u
#define BPROTO_HELLO_NAME_MAX   32u
#define BPROTO_ERROR_MSG_MAX    64u
#define BPROTO_CMD_TYPE_MIN     0x20u
#define BPROTO_CMD_TYPE_MAX     0x3Fu
#define BPROTO_PAIR_KEY_LEN     32u     /* §4.5: X25519 public key (RFC 7748 encoding) */
#define BPROTO_PAIR_PSK_LEN     64u     /* §4.5: derived PSK, lowercase hex of 32 bytes */

/* Message types (§3). */
enum {
    BPROTO_T_HELLO = 0x01,
    BPROTO_T_HELLO_ACK = 0x02,
    BPROTO_T_AUTH = 0x03,
    BPROTO_T_AUTH_OK = 0x04,
    BPROTO_T_PING = 0x05,
    BPROTO_T_PONG = 0x06,
    BPROTO_T_PAIR_REQUEST = 0x07,    /* §4.5, H->B, id 0, body = host_pub */
    BPROTO_T_PAIR_RESPONSE = 0x08,   /* §4.5, B->H, id 0, body = bridge_pub */
    BPROTO_T_ERROR = 0x0F,
    BPROTO_T_GET_STATUS = 0x20,
    BPROTO_T_RFCOMM_CONNECT = 0x21,
    BPROTO_T_RFCOMM_DISCONNECT = 0x22,
    BPROTO_T_BT_DISCONNECT = 0x23,
    BPROTO_T_SET_PAIRING_MODE = 0x24,
    BPROTO_T_SET_CONNECTABLE = 0x25,
    BPROTO_T_PAIRING_REPLY = 0x26,
    BPROTO_T_LIST_BONDS = 0x27,
    BPROTO_T_DELETE_BOND = 0x28,
    BPROTO_T_CLEAR_BONDS = 0x29,
    BPROTO_T_INQUIRY_START = 0x2A,
    BPROTO_T_INQUIRY_CANCEL = 0x2B,
    BPROTO_T_RESPONSE = 0x30,
    BPROTO_T_BRIDGE_READY = 0x40,
    BPROTO_T_BT_STATE = 0x41,
    BPROTO_T_ACL_CONNECTED = 0x42,
    BPROTO_T_ACL_DISCONNECTED = 0x43,
    BPROTO_T_PAIRING_CONFIRM_REQUEST = 0x44,
    BPROTO_T_PAIRING_COMPLETE = 0x45,
    BPROTO_T_RFCOMM_OPENED = 0x46,
    BPROTO_T_RFCOMM_CLOSED = 0x47,
    BPROTO_T_RFCOMM_CONNECT_FAILED = 0x48,
    BPROTO_T_INQUIRY_RESULT = 0x49,
    BPROTO_T_INQUIRY_COMPLETE = 0x4A,
    BPROTO_T_DATA = 0x50
};

/* Error codes (§10). */
enum {
    BPROTO_OK = 0x0000,
    BPROTO_UNSUPPORTED = 0x0001,
    BPROTO_INVALID_PARAM = 0x0002,
    BPROTO_BUSY = 0x0003,
    BPROTO_NOT_CONNECTED = 0x0004,
    BPROTO_BT_NOT_READY = 0x0005,
    BPROTO_NOT_FOUND = 0x0006,
    BPROTO_TIMEOUT = 0x0007,
    BPROTO_BT_ERROR = 0x0008,
    BPROTO_INTERNAL = 0x0009,
    BPROTO_CANCELLED = 0x000A,
    BPROTO_BAD_MAGIC = 0x0100,
    BPROTO_FRAME_TOO_LARGE = 0x0101,
    BPROTO_UNSUPPORTED_VERSION = 0x0102,
    BPROTO_AUTH_FAILED = 0x0103,
    BPROTO_HANDSHAKE_TIMEOUT = 0x0104,
    BPROTO_UNEXPECTED_MESSAGE = 0x0105,
    BPROTO_SESSION_REPLACED = 0x0106,
    BPROTO_IDLE_TIMEOUT = 0x0107,
    BPROTO_SLOW_CONSUMER = 0x0108,
    BPROTO_SHUTTING_DOWN = 0x0109,
    BPROTO_PAIRING_NOT_ALLOWED = 0x010A,
    BPROTO_ENCRYPTION_REQUIRED = 0x010B,   /* §4.6: the Bridge only accepts encrypted sessions */
    BPROTO_DECRYPT_FAILED = 0x010C         /* §4.6: a received frame failed to open / was too short */
};

/* Status Body / BT_STATE flags (§7). */
enum {
    BPROTO_SF_DISCOVERABLE = 0x01,
    BPROTO_SF_CONNECTABLE = 0x02,
    BPROTO_SF_PAIRING_MODE = 0x04,
    BPROTO_SF_ACL_CONNECTED = 0x08,
    BPROTO_SF_RFCOMM_OPEN = 0x10,
    BPROTO_SF_CONNECTING = 0x20,
    BPROTO_SF_HOST_CONFIRMS = 0x40,
    BPROTO_BT_STATE_FLAGS_MASK = 0x47
};

#define BPROTO_HELLO_ACK_AUTH_REQUIRED 0x01u
#define BPROTO_HELLO_ACK_PAIRING_SUPPORTED 0x02u   /* §4.2 / §4.5 */
#define BPROTO_HELLO_ACK_PAIRING_OPEN  0x04u       /* §4.2 / §4.5: the pairing window is open */
#define BPROTO_HELLO_ACK_ENCRYPTED     0x08u       /* §4.2 / §4.6: this session is encrypted */
#define BPROTO_HELLO_ENCRYPTION        0x01u       /* §4.1 / §4.6: HELLO.flags, the Host requests encryption */
/* §4.6 session encryption: ChaCha20-Poly1305 tag appended to every sealed
   frame; the wire length stays <= BPROTO_MAX_PAYLOAD, so the plaintext
   payload of an encrypted session is at most 4080 bytes. */
#define BPROTO_ENC_TAG_LEN             16u
#define BPROTO_ENC_KEY_LEN             32u
#define BPROTO_ENC_NONCE_LEN           12u
#define BPROTO_ENC_MAX_PLAIN           (BPROTO_MAX_PAYLOAD - BPROTO_ENC_TAG_LEN)
#define BPROTO_PAIRING_ENABLE          0x01u
#define BPROTO_PAIRING_HOST_CONFIRMS   0x02u
#define BPROTO_CONFIRM_SHOW_NUMERIC    0x01u
#define BPROTO_CONNECT_MODE_CHANNEL    0u
#define BPROTO_CONNECT_MODE_SDP        1u
#define BPROTO_DIR_INCOMING            0u
#define BPROTO_DIR_OUTGOING            1u
#define BPROTO_STAGE_SDP               0u
#define BPROTO_STAGE_RFCOMM            1u

/* RFCOMM_CLOSED reasons (§6.7). */
enum {
    BPROTO_CLOSE_REMOTE = 0,
    BPROTO_CLOSE_HOST_REQUEST = 1,
    BPROTO_CLOSE_ACL_LOST = 2,
    BPROTO_CLOSE_TX_STALL = 3,
    BPROTO_CLOSE_BRIDGE_ERROR = 4
};

/* INQUIRY_START duration range (units of 1.28 s, §5.11). */
#define BPROTO_INQUIRY_DURATION_MIN    1u
#define BPROTO_INQUIRY_DURATION_MAX    48u
/* INQUIRY_RESULT name limit (§6.9) and "RSSI unknown". */
#define BPROTO_INQUIRY_NAME_MAX        32u
#define BPROTO_RSSI_UNKNOWN            127

/* INQUIRY_COMPLETE reasons (§6.10). */
enum {
    BPROTO_INQUIRY_DONE = 0,        /* time is up */
    BPROTO_INQUIRY_CANCELLED = 1,   /* INQUIRY_CANCEL */
    BPROTO_INQUIRY_ABORTED = 2      /* error / aborted by the Bridge */
};

/* Minimum body lengths. */
#define BPROTO_HELLO_MIN            25u
#define BPROTO_HELLO_ACK_MIN        27u
#define BPROTO_AUTH_LEN             32u
#define BPROTO_ERROR_MIN            5u
#define BPROTO_RESPONSE_MIN         4u
#define BPROTO_RFCOMM_CONNECT_LEN   24u
#define BPROTO_RFCOMM_DISCONNECT_LEN 2u
#define BPROTO_ADDR_BODY_LEN        6u
#define BPROTO_SET_PAIRING_LEN      3u
#define BPROTO_SET_CONNECTABLE_LEN  1u
#define BPROTO_PAIRING_REPLY_LEN    7u
#define BPROTO_STATUS_MIN           64u
#define BPROTO_BT_STATE_LEN         10u
#define BPROTO_ACL_CONNECTED_LEN    7u
#define BPROTO_ACL_DISCONNECTED_LEN 7u
#define BPROTO_CONFIRM_REQ_LEN      11u
#define BPROTO_PAIRING_COMPLETE_LEN 8u
#define BPROTO_RFCOMM_OPENED_LEN    12u
#define BPROTO_RFCOMM_CLOSED_LEN    4u
#define BPROTO_CONNECT_FAILED_LEN   10u
#define BPROTO_BOND_ENTRY_LEN       7u
#define BPROTO_INQUIRY_START_LEN    2u
#define BPROTO_INQUIRY_RESULT_MIN   11u   /* addr, cod, rssi, empty name */
#define BPROTO_INQUIRY_COMPLETE_LEN 4u

/* Return codes of decoders / parser. */
#define BPROTO_E_SHORT  (-1)

/* ---- Frame header ------------------------------------------------------- */

typedef struct {
    uint8_t type;
    uint8_t flags;
    uint16_t id;
    uint16_t length;
} bproto_hdr_t;

/* Write an 8-byte header (flags = 0). */
void bproto_hdr_encode(uint8_t out[BPROTO_HDR_LEN], uint8_t type, uint16_t id, uint16_t length);

/* Decode an 8-byte header.  Returns BPROTO_OK, BPROTO_BAD_MAGIC or
   BPROTO_FRAME_TOO_LARGE (length > max_payload).  h is filled in any case. */
uint16_t bproto_hdr_decode(const uint8_t in[BPROTO_HDR_LEN], uint16_t max_payload, bproto_hdr_t *h);

/* Write a complete frame (header + payload) into out.  Returns the frame
   length or 0 if it does not fit or len > BPROTO_MAX_PAYLOAD.  payload may
   be NULL when len == 0.  out and payload may not overlap. */
size_t bproto_frame(uint8_t *out, size_t cap, uint8_t type, uint16_t id,
                    const uint8_t *payload, size_t len);

/* ---- Incremental stream parser ------------------------------------------ */
/*
 * Reassembles frames from a byte stream delivered in arbitrary chunks.  The
 * parser owns no memory: the caller provides a frame buffer of at least
 * BPROTO_HDR_LEN + max_payload bytes.  Exactly one frame is held at a time;
 * after a frame is complete the parser accepts no more bytes until
 * bproto_parser_next() releases it (this is what lets the TCP transport
 * stop reading while a frame cannot be delivered).
 *
 * Two ways to feed it:
 *   - zero copy: n = bproto_parser_want(p, &dst); recv(fd, dst, n); then
 *     bproto_parser_commit(p, got).  want never asks for bytes beyond the end
 *     of the current frame, so no byte of the next frame is ever consumed.
 *   - copy:      used = bproto_parser_feed(p, data, len, &st);
 *
 * Errors (BAD_MAGIC as soon as byte 0 or 1 mismatches, FRAME_TOO_LARGE as
 * soon as the header is complete) are sticky.
 */
typedef enum {
    BPROTO_PS_NEED_MORE = 0,   /* frame incomplete, give it more bytes */
    BPROTO_PS_FRAME = 1,       /* a complete frame is available */
    BPROTO_PS_ERROR = 2        /* fatal stream error, see bproto_parser_error() */
} bproto_parse_status_t;

typedef struct {
    uint8_t *buf;          /* header + payload of the current frame */
    uint16_t max_payload;
    uint16_t have;         /* bytes of the current frame present in buf */
    uint16_t error;        /* BPROTO_OK or the fatal error code */
    bproto_hdr_t hdr;      /* valid once have >= BPROTO_HDR_LEN */
} bproto_parser_t;

void bproto_parser_init(bproto_parser_t *p, uint8_t *buf, uint16_t max_payload);
/* Discard any partial frame and clear errors. */
void bproto_parser_reset(bproto_parser_t *p);
bproto_parse_status_t bproto_parser_status(const bproto_parser_t *p);
/* Number of bytes needed to make progress on the current frame (> 0), or 0 if
   a frame is complete or the parser failed.  *dst receives where to put them. */
size_t bproto_parser_want(const bproto_parser_t *p, uint8_t **dst);
/* Account for n bytes written at the location returned by want (n <= want). */
bproto_parse_status_t bproto_parser_commit(bproto_parser_t *p, size_t n);
/* Copy up to the end of the current frame from data; returns bytes consumed
   and stores the resulting status in *st. */
size_t bproto_parser_feed(bproto_parser_t *p, const uint8_t *data, size_t len,
                          bproto_parse_status_t *st);
/* Current complete frame (only valid while status == FRAME). */
static inline const bproto_hdr_t *bproto_parser_hdr(const bproto_parser_t *p) { return &p->hdr; }
static inline const uint8_t *bproto_parser_payload(const bproto_parser_t *p) { return p->buf + BPROTO_HDR_LEN; }
static inline uint16_t bproto_parser_error(const bproto_parser_t *p) { return p->error; }
/* Release the current frame and start the next one. */
void bproto_parser_next(bproto_parser_t *p);
/* The current complete frame was transformed in place into a frame n bytes
   shorter (§4.6: the AEAD tag was verified and removed): the header's length
   (in hdr and in the buffer) and the byte count shrink by n; the frame stays
   complete.  No-op unless status == FRAME and n <= hdr.length. */
void bproto_parser_shrink(bproto_parser_t *p, uint16_t n);

/* ---- Message bodies ----------------------------------------------------- */

typedef struct {
    uint8_t min_version;
    uint8_t max_version;
    uint8_t client_nonce[BPROTO_NONCE_LEN];
    const uint8_t *name;   /* not NUL terminated */
    uint8_t name_len;
    uint8_t flags;         /* byte 6: BPROTO_HELLO_ENCRYPTION, other bits reserved (§4.1) */
} bproto_hello_t;

typedef struct {
    uint8_t version;
    uint8_t flags;
    uint16_t max_payload;
    uint16_t idle_timeout_s;
    uint8_t fw_version[3];
    uint8_t server_nonce[BPROTO_NONCE_LEN];
    const uint8_t *name;
    uint8_t name_len;
} bproto_hello_ack_t;

typedef struct {
    uint16_t code;
    uint16_t detail;
    const uint8_t *msg;
    uint8_t msg_len;
} bproto_error_t;

typedef struct {
    uint16_t status;
    uint16_t detail;
    const uint8_t *body;
    size_t body_len;
} bproto_response_t;

typedef struct {
    uint8_t addr[6];
    uint8_t mode;
    uint8_t channel;
    uint8_t uuid[16];
} bproto_rfcomm_connect_t;

typedef struct {
    uint8_t flags;        /* BPROTO_PAIRING_ENABLE | BPROTO_PAIRING_HOST_CONFIRMS */
    uint16_t timeout_s;
} bproto_set_pairing_t;

typedef struct {
    uint8_t addr[6];
    uint8_t accept;
} bproto_pairing_reply_t;

typedef struct {
    uint8_t bt_state;
    uint8_t flags;
    uint8_t local_addr[6];
    uint8_t bond_count;
    uint8_t server_channel;
    uint8_t acl_peer[6];
    uint16_t session_id;
    uint8_t rfcomm_peer[6];
    uint8_t rfcomm_channel;
    uint8_t rfcomm_direction;
    uint16_t rfcomm_mtu;
    uint32_t uptime_s;
    uint32_t free_heap;
    uint32_t min_free_heap;
    uint32_t rx_bytes;
    uint32_t tx_bytes;
    uint32_t dropped_bytes;
    uint16_t b2h_used;
    uint16_t b2h_capacity;
    uint16_t h2b_used;
    uint16_t h2b_capacity;
    uint16_t pairing_remaining_s;
    int8_t wifi_rssi;
    const uint8_t *name;
    uint8_t name_len;
} bproto_status_t;

typedef struct {
    uint8_t bt_state;
    uint8_t flags;
    uint8_t local_addr[6];
    uint16_t pairing_remaining_s;
} bproto_bt_state_t;

typedef struct {
    uint8_t addr[6];
    uint8_t value;        /* direction (ACL_CONNECTED) or hci_reason (ACL_DISCONNECTED) */
} bproto_acl_event_t;

typedef struct {
    uint8_t addr[6];
    uint32_t numeric_value;
    uint8_t flags;
} bproto_confirm_req_t;

typedef struct {
    uint8_t addr[6];
    uint8_t status;
    uint8_t bonded;
} bproto_pairing_complete_t;

typedef struct {
    uint16_t session_id;
    uint8_t addr[6];
    uint8_t channel;
    uint8_t direction;
    uint16_t mtu;
} bproto_rfcomm_opened_t;

typedef struct {
    uint16_t session_id;
    uint8_t reason;
    uint8_t hci_reason;
} bproto_rfcomm_closed_t;

typedef struct {
    uint8_t addr[6];
    uint16_t error;
    uint8_t bt_status;
    uint8_t stage;
} bproto_connect_failed_t;

typedef struct {
    uint8_t duration;     /* units of 1.28 s */
    uint8_t flags;        /* reserved, 0 */
} bproto_inquiry_start_t;

typedef struct {
    uint8_t addr[6];
    uint32_t cod;         /* 24 bits */
    int8_t rssi;          /* dBm, BPROTO_RSSI_UNKNOWN = unknown */
    const uint8_t *name;  /* UTF-8, not NUL terminated */
    uint8_t name_len;
} bproto_inquiry_result_t;

typedef struct {
    uint8_t reason;       /* BPROTO_INQUIRY_DONE / _CANCELLED / _ABORTED */
    uint8_t bt_status;
    uint8_t reported;
    uint8_t dropped;
} bproto_inquiry_complete_t;

/* HELLO (H->B).  Decode also checks the "EBRG" magic: returns BPROTO_E_SHORT
   for a short body and BPROTO_E_BAD_HELLO_MAGIC for a wrong magic. */
#define BPROTO_E_BAD_HELLO_MAGIC (-2)
size_t bproto_enc_hello(uint8_t *out, size_t cap, const bproto_hello_t *m);
int    bproto_dec_hello(const uint8_t *in, size_t len, bproto_hello_t *m);

size_t bproto_enc_hello_ack(uint8_t *out, size_t cap, const bproto_hello_ack_t *m);
int    bproto_dec_hello_ack(const uint8_t *in, size_t len, bproto_hello_ack_t *m);

size_t bproto_enc_error(uint8_t *out, size_t cap, const bproto_error_t *m);
int    bproto_dec_error(const uint8_t *in, size_t len, bproto_error_t *m);

/* RESPONSE: header (status, detail) + body copied from m->body. */
size_t bproto_enc_response(uint8_t *out, size_t cap, const bproto_response_t *m);
int    bproto_dec_response(const uint8_t *in, size_t len, bproto_response_t *m);

size_t bproto_enc_rfcomm_connect(uint8_t *out, size_t cap, const bproto_rfcomm_connect_t *m);
int    bproto_dec_rfcomm_connect(const uint8_t *in, size_t len, bproto_rfcomm_connect_t *m);

/* RFCOMM_DISCONNECT: session_id. */
size_t bproto_enc_u16(uint8_t *out, size_t cap, uint16_t v);
int    bproto_dec_u16(const uint8_t *in, size_t len, uint16_t *v);

/* BT_DISCONNECT / DELETE_BOND: a bare BD_ADDR. */
size_t bproto_enc_addr(uint8_t *out, size_t cap, const uint8_t addr[6]);
int    bproto_dec_addr(const uint8_t *in, size_t len, uint8_t addr[6]);

size_t bproto_enc_set_pairing(uint8_t *out, size_t cap, const bproto_set_pairing_t *m);
int    bproto_dec_set_pairing(const uint8_t *in, size_t len, bproto_set_pairing_t *m);

/* SET_CONNECTABLE: one byte. */
size_t bproto_enc_u8(uint8_t *out, size_t cap, uint8_t v);
int    bproto_dec_u8(const uint8_t *in, size_t len, uint8_t *v);

size_t bproto_enc_pairing_reply(uint8_t *out, size_t cap, const bproto_pairing_reply_t *m);
int    bproto_dec_pairing_reply(const uint8_t *in, size_t len, bproto_pairing_reply_t *m);

/* Status Body (BRIDGE_READY payload / GET_STATUS response body). */
size_t bproto_enc_status(uint8_t *out, size_t cap, const bproto_status_t *m);
int    bproto_dec_status(const uint8_t *in, size_t len, bproto_status_t *m);

/* LIST_BONDS response body: count + count * (addr, link_key_type).
   entries is count * 7 bytes in wire format (addr[6], key_type). */
size_t bproto_enc_bond_list(uint8_t *out, size_t cap, const uint8_t *entries, uint8_t count);
/* On success *entries points at count * 7 wire-format bytes in `in`. */
int    bproto_dec_bond_list(const uint8_t *in, size_t len, uint8_t *count, const uint8_t **entries);

size_t bproto_enc_bt_state(uint8_t *out, size_t cap, const bproto_bt_state_t *m);
int    bproto_dec_bt_state(const uint8_t *in, size_t len, bproto_bt_state_t *m);

/* ACL_CONNECTED (value = direction) and ACL_DISCONNECTED (value = hci_reason). */
size_t bproto_enc_acl_event(uint8_t *out, size_t cap, const bproto_acl_event_t *m);
int    bproto_dec_acl_event(const uint8_t *in, size_t len, bproto_acl_event_t *m);

size_t bproto_enc_confirm_req(uint8_t *out, size_t cap, const bproto_confirm_req_t *m);
int    bproto_dec_confirm_req(const uint8_t *in, size_t len, bproto_confirm_req_t *m);

size_t bproto_enc_pairing_complete(uint8_t *out, size_t cap, const bproto_pairing_complete_t *m);
int    bproto_dec_pairing_complete(const uint8_t *in, size_t len, bproto_pairing_complete_t *m);

size_t bproto_enc_rfcomm_opened(uint8_t *out, size_t cap, const bproto_rfcomm_opened_t *m);
int    bproto_dec_rfcomm_opened(const uint8_t *in, size_t len, bproto_rfcomm_opened_t *m);

size_t bproto_enc_rfcomm_closed(uint8_t *out, size_t cap, const bproto_rfcomm_closed_t *m);
int    bproto_dec_rfcomm_closed(const uint8_t *in, size_t len, bproto_rfcomm_closed_t *m);

size_t bproto_enc_connect_failed(uint8_t *out, size_t cap, const bproto_connect_failed_t *m);
int    bproto_dec_connect_failed(const uint8_t *in, size_t len, bproto_connect_failed_t *m);

/* INQUIRY_START (INQUIRY_CANCEL has an empty body). */
size_t bproto_enc_inquiry_start(uint8_t *out, size_t cap, const bproto_inquiry_start_t *m);
int    bproto_dec_inquiry_start(const uint8_t *in, size_t len, bproto_inquiry_start_t *m);

/* INQUIRY_RESULT.  The encoder returns 0 if cod does not fit in 24 bits; it
   does not enforce the 32-byte name limit (that is the sender's policy). */
size_t bproto_enc_inquiry_result(uint8_t *out, size_t cap, const bproto_inquiry_result_t *m);
int    bproto_dec_inquiry_result(const uint8_t *in, size_t len, bproto_inquiry_result_t *m);

size_t bproto_enc_inquiry_complete(uint8_t *out, size_t cap, const bproto_inquiry_complete_t *m);
int    bproto_dec_inquiry_complete(const uint8_t *in, size_t len, bproto_inquiry_complete_t *m);

/* Length of the longest prefix of s[0..len) that is at most max bytes long
   and consists of complete, valid UTF-8 characters (RFC 3629: no overlong
   forms, no surrogates, nothing above U+10FFFF).  Stops at the first invalid
   or incomplete sequence and at a NUL byte.  Pure function. */
size_t bproto_utf8_prefix(const uint8_t *s, size_t len, size_t max);

/* ---- Authentication (§4.3) ---------------------------------------------- */

/* Build "EBRG1 host" || client_nonce || server_nonce (is_host = true) or
   "EBRG1 bridge" || ... into out (>= 44 bytes); returns its length. */
size_t bproto_auth_msg(uint8_t out[44], bool is_host,
                       const uint8_t client_nonce[BPROTO_NONCE_LEN],
                       const uint8_t server_nonce[BPROTO_NONCE_LEN]);

/* Constant-time comparison of two n-byte buffers; true if equal. */
bool bproto_ct_equal(const uint8_t *a, const uint8_t *b, size_t n);

/* ---- Pairing (§4.5) ----------------------------------------------------- */

/* PAIR_REQUEST / PAIR_RESPONSE body: a 32-byte X25519 public key.  The
   decoder follows the codec conventions (BPROTO_E_SHORT below 32 bytes,
   trailing bytes ignored); the Bridge's receive rule is stricter, see
   bproto_pair_request_valid(). */
size_t bproto_enc_pair_key(uint8_t *out, size_t cap, const uint8_t key[BPROTO_PAIR_KEY_LEN]);
int    bproto_dec_pair_key(const uint8_t *in, size_t len, uint8_t key[BPROTO_PAIR_KEY_LEN]);
/* §4.5: a PAIR_REQUEST payload is valid only if it is exactly 32 bytes
   ("payload 不是 32 字节" -> UNEXPECTED_MESSAGE). */
static inline bool bproto_pair_request_valid(size_t len) { return len == BPROTO_PAIR_KEY_LEN; }

/* HKDF info of the pairing key derivation:
   "EBRG1 pair" (10 ASCII bytes) || host_pub || bridge_pub = 74 bytes. */
#define BPROTO_PAIR_INFO_LEN 74u
size_t bproto_pair_info(uint8_t out[BPROTO_PAIR_INFO_LEN], const uint8_t host_pub[BPROTO_PAIR_KEY_LEN],
                        const uint8_t bridge_pub[BPROTO_PAIR_KEY_LEN]);
/* Lowercase hex text of 32 bytes (the derived PSK, §4.5); no NUL is written. */
void bproto_pair_psk_text(char out[BPROTO_PAIR_PSK_LEN], const uint8_t okm[32]);
/* Constant time: true if all n bytes are zero (§4.5: an all-zero X25519
   shared secret aborts the pairing). */
bool bproto_all_zero(const uint8_t *p, size_t n);

/* ---- Misc --------------------------------------------------------------- */

/* Name of a message type / error code for logs ("?" if unknown). */
const char *bproto_type_name(uint8_t type);
const char *bproto_error_name(uint16_t code);

/* Small helpers. */
static inline void bproto_put_u16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static inline void bproto_put_u32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}
static inline uint16_t bproto_get_u16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static inline uint32_t bproto_get_u32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
static inline bool bproto_addr_is_zero(const uint8_t a[6])
{
    return (a[0] | a[1] | a[2] | a[3] | a[4] | a[5]) == 0;
}

#ifdef __cplusplus
}
#endif

#endif /* BRIDGE_PROTO_H */
