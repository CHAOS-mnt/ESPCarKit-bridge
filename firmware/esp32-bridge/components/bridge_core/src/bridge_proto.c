/*
 * bridge_proto.c - Bridge Protocol v1 codec.  See bridge_proto.h.
 */
#include "bridge_proto.h"

#include <string.h>

/* ---- Frame header ------------------------------------------------------- */

void bproto_hdr_encode(uint8_t out[BPROTO_HDR_LEN], uint8_t type, uint16_t id, uint16_t length)
{
    out[0] = BPROTO_MAGIC0;
    out[1] = BPROTO_MAGIC1;
    out[2] = type;
    out[3] = 0;
    bproto_put_u16(out + 4, id);
    bproto_put_u16(out + 6, length);
}

uint16_t bproto_hdr_decode(const uint8_t in[BPROTO_HDR_LEN], uint16_t max_payload, bproto_hdr_t *h)
{
    h->type = in[2];
    h->flags = in[3];
    h->id = bproto_get_u16(in + 4);
    h->length = bproto_get_u16(in + 6);
    if (in[0] != BPROTO_MAGIC0 || in[1] != BPROTO_MAGIC1) {
        return BPROTO_BAD_MAGIC;
    }
    if (h->length > max_payload) {
        return BPROTO_FRAME_TOO_LARGE;
    }
    return BPROTO_OK;
}

size_t bproto_frame(uint8_t *out, size_t cap, uint8_t type, uint16_t id,
                    const uint8_t *payload, size_t len)
{
    if (len > BPROTO_MAX_PAYLOAD || cap < BPROTO_HDR_LEN + len) {
        return 0;
    }
    bproto_hdr_encode(out, type, id, (uint16_t)len);
    if (len) {
        memcpy(out + BPROTO_HDR_LEN, payload, len);
    }
    return BPROTO_HDR_LEN + len;
}

/* ---- Stream parser ------------------------------------------------------ */

void bproto_parser_init(bproto_parser_t *p, uint8_t *buf, uint16_t max_payload)
{
    p->buf = buf;
    p->max_payload = max_payload;
    bproto_parser_reset(p);
}

void bproto_parser_reset(bproto_parser_t *p)
{
    p->have = 0;
    p->error = BPROTO_OK;
    memset(&p->hdr, 0, sizeof(p->hdr));
}

static size_t frame_total(const bproto_parser_t *p)
{
    return BPROTO_HDR_LEN + (size_t)p->hdr.length;
}

bproto_parse_status_t bproto_parser_status(const bproto_parser_t *p)
{
    if (p->error != BPROTO_OK) {
        return BPROTO_PS_ERROR;
    }
    if (p->have >= BPROTO_HDR_LEN && p->have == frame_total(p)) {
        return BPROTO_PS_FRAME;
    }
    return BPROTO_PS_NEED_MORE;
}

size_t bproto_parser_want(const bproto_parser_t *p, uint8_t **dst)
{
    size_t need;
    if (p->error != BPROTO_OK) {
        need = 0;
    } else if (p->have < BPROTO_HDR_LEN) {
        /* The rest of the header (never more: the payload length is not
           known yet). */
        need = BPROTO_HDR_LEN - p->have;
    } else {
        need = frame_total(p) - p->have;
    }
    if (dst) {
        *dst = p->buf + p->have;
    }
    return need;
}

bproto_parse_status_t bproto_parser_commit(bproto_parser_t *p, size_t n)
{
    if (p->error != BPROTO_OK) {
        return BPROTO_PS_ERROR;
    }
    size_t want = bproto_parser_want(p, NULL);
    if (n > want) {
        n = want;  /* caller bug; never run past the current frame */
    }
    size_t before = p->have;
    p->have = (uint16_t)(p->have + n);
    /* Check the magic as soon as each of its bytes is present. */
    if (before < 1 && p->have >= 1 && p->buf[0] != BPROTO_MAGIC0) {
        p->error = BPROTO_BAD_MAGIC;
        return BPROTO_PS_ERROR;
    }
    if (before < 2 && p->have >= 2 && p->buf[1] != BPROTO_MAGIC1) {
        p->error = BPROTO_BAD_MAGIC;
        return BPROTO_PS_ERROR;
    }
    if (before < BPROTO_HDR_LEN && p->have >= BPROTO_HDR_LEN) {
        uint16_t e = bproto_hdr_decode(p->buf, p->max_payload, &p->hdr);
        if (e != BPROTO_OK) {
            p->error = e;
            return BPROTO_PS_ERROR;
        }
    }
    return bproto_parser_status(p);
}

size_t bproto_parser_feed(bproto_parser_t *p, const uint8_t *data, size_t len,
                          bproto_parse_status_t *st)
{
    size_t used = 0;
    bproto_parse_status_t s = bproto_parser_status(p);
    while (s == BPROTO_PS_NEED_MORE && used < len) {
        uint8_t *dst;
        size_t want = bproto_parser_want(p, &dst);
        size_t n = len - used;
        if (n > want) {
            n = want;
        }
        memcpy(dst, data + used, n);
        used += n;
        s = bproto_parser_commit(p, n);
    }
    if (st) {
        *st = s;
    }
    return used;
}

void bproto_parser_next(bproto_parser_t *p)
{
    if (p->error != BPROTO_OK) {
        return;
    }
    p->have = 0;
    memset(&p->hdr, 0, sizeof(p->hdr));
}

void bproto_parser_shrink(bproto_parser_t *p, uint16_t n)
{
    if (bproto_parser_status(p) != BPROTO_PS_FRAME || n > p->hdr.length) {
        return;
    }
    p->hdr.length = (uint16_t)(p->hdr.length - n);
    p->have = (uint16_t)(p->have - n);
    bproto_put_u16(p->buf + 6, p->hdr.length);
}

/* ---- Body helpers ------------------------------------------------------- */

/* Write a length-prefixed string at out[off]; returns new offset or 0. */
static size_t put_str(uint8_t *out, size_t cap, size_t off, const uint8_t *s, size_t n)
{
    if (n > 255 || off + 1 + n > cap) {
        return 0;
    }
    out[off] = (uint8_t)n;
    if (n) {
        memcpy(out + off + 1, s, n);
    }
    return off + 1 + n;
}

/* Read a length-prefixed string at in[off]. */
static int get_str(const uint8_t *in, size_t len, size_t off, const uint8_t **s, uint8_t *n)
{
    if (len < off + 1) {
        return BPROTO_E_SHORT;
    }
    uint8_t l = in[off];
    if (len < off + 1 + (size_t)l) {
        return BPROTO_E_SHORT;
    }
    *s = in + off + 1;
    *n = l;
    return 0;
}

/* ---- HELLO -------------------------------------------------------------- */

static const uint8_t k_hello_magic[4] = { 0x45, 0x42, 0x52, 0x47 };  /* "EBRG" */

size_t bproto_enc_hello(uint8_t *out, size_t cap, const bproto_hello_t *m)
{
    if (cap < BPROTO_HELLO_MIN - 1) {
        return 0;
    }
    memcpy(out, k_hello_magic, 4);
    out[4] = m->min_version;
    out[5] = m->max_version;
    out[6] = m->flags;
    out[7] = 0;
    memcpy(out + 8, m->client_nonce, BPROTO_NONCE_LEN);
    return put_str(out, cap, 24, m->name, m->name_len);
}

int bproto_dec_hello(const uint8_t *in, size_t len, bproto_hello_t *m)
{
    if (len < BPROTO_HELLO_MIN) {
        return BPROTO_E_SHORT;
    }
    if (memcmp(in, k_hello_magic, 4) != 0) {
        return BPROTO_E_BAD_HELLO_MAGIC;
    }
    m->min_version = in[4];
    m->max_version = in[5];
    m->flags = in[6];
    memcpy(m->client_nonce, in + 8, BPROTO_NONCE_LEN);
    return get_str(in, len, 24, &m->name, &m->name_len);
}

/* ---- HELLO_ACK ---------------------------------------------------------- */

size_t bproto_enc_hello_ack(uint8_t *out, size_t cap, const bproto_hello_ack_t *m)
{
    if (cap < BPROTO_HELLO_ACK_MIN - 1) {
        return 0;
    }
    out[0] = m->version;
    out[1] = m->flags;
    bproto_put_u16(out + 2, m->max_payload);
    bproto_put_u16(out + 4, m->idle_timeout_s);
    out[6] = m->fw_version[0];
    out[7] = m->fw_version[1];
    out[8] = m->fw_version[2];
    out[9] = 0;
    memcpy(out + 10, m->server_nonce, BPROTO_NONCE_LEN);
    return put_str(out, cap, 26, m->name, m->name_len);
}

int bproto_dec_hello_ack(const uint8_t *in, size_t len, bproto_hello_ack_t *m)
{
    if (len < BPROTO_HELLO_ACK_MIN) {
        return BPROTO_E_SHORT;
    }
    m->version = in[0];
    m->flags = in[1];
    m->max_payload = bproto_get_u16(in + 2);
    m->idle_timeout_s = bproto_get_u16(in + 4);
    m->fw_version[0] = in[6];
    m->fw_version[1] = in[7];
    m->fw_version[2] = in[8];
    memcpy(m->server_nonce, in + 10, BPROTO_NONCE_LEN);
    return get_str(in, len, 26, &m->name, &m->name_len);
}

/* ---- ERROR -------------------------------------------------------------- */

size_t bproto_enc_error(uint8_t *out, size_t cap, const bproto_error_t *m)
{
    if (cap < 4) {
        return 0;
    }
    bproto_put_u16(out, m->code);
    bproto_put_u16(out + 2, m->detail);
    return put_str(out, cap, 4, m->msg, m->msg_len);
}

int bproto_dec_error(const uint8_t *in, size_t len, bproto_error_t *m)
{
    if (len < BPROTO_ERROR_MIN) {
        return BPROTO_E_SHORT;
    }
    m->code = bproto_get_u16(in);
    m->detail = bproto_get_u16(in + 2);
    return get_str(in, len, 4, &m->msg, &m->msg_len);
}

/* ---- RESPONSE ----------------------------------------------------------- */

size_t bproto_enc_response(uint8_t *out, size_t cap, const bproto_response_t *m)
{
    if (cap < BPROTO_RESPONSE_MIN + m->body_len) {
        return 0;
    }
    bproto_put_u16(out, m->status);
    bproto_put_u16(out + 2, m->detail);
    if (m->body_len) {
        memmove(out + 4, m->body, m->body_len);  /* body may already live at out + 4 */
    }
    return BPROTO_RESPONSE_MIN + m->body_len;
}

int bproto_dec_response(const uint8_t *in, size_t len, bproto_response_t *m)
{
    if (len < BPROTO_RESPONSE_MIN) {
        return BPROTO_E_SHORT;
    }
    m->status = bproto_get_u16(in);
    m->detail = bproto_get_u16(in + 2);
    m->body = in + 4;
    m->body_len = len - 4;
    return 0;
}

/* ---- Commands ----------------------------------------------------------- */

size_t bproto_enc_rfcomm_connect(uint8_t *out, size_t cap, const bproto_rfcomm_connect_t *m)
{
    if (cap < BPROTO_RFCOMM_CONNECT_LEN) {
        return 0;
    }
    memcpy(out, m->addr, 6);
    out[6] = m->mode;
    out[7] = m->channel;
    memcpy(out + 8, m->uuid, 16);
    return BPROTO_RFCOMM_CONNECT_LEN;
}

int bproto_dec_rfcomm_connect(const uint8_t *in, size_t len, bproto_rfcomm_connect_t *m)
{
    if (len < BPROTO_RFCOMM_CONNECT_LEN) {
        return BPROTO_E_SHORT;
    }
    memcpy(m->addr, in, 6);
    m->mode = in[6];
    m->channel = in[7];
    memcpy(m->uuid, in + 8, 16);
    return 0;
}

size_t bproto_enc_u16(uint8_t *out, size_t cap, uint16_t v)
{
    if (cap < 2) {
        return 0;
    }
    bproto_put_u16(out, v);
    return 2;
}

int bproto_dec_u16(const uint8_t *in, size_t len, uint16_t *v)
{
    if (len < 2) {
        return BPROTO_E_SHORT;
    }
    *v = bproto_get_u16(in);
    return 0;
}

size_t bproto_enc_addr(uint8_t *out, size_t cap, const uint8_t addr[6])
{
    if (cap < 6) {
        return 0;
    }
    memcpy(out, addr, 6);
    return 6;
}

int bproto_dec_addr(const uint8_t *in, size_t len, uint8_t addr[6])
{
    if (len < 6) {
        return BPROTO_E_SHORT;
    }
    memcpy(addr, in, 6);
    return 0;
}

size_t bproto_enc_set_pairing(uint8_t *out, size_t cap, const bproto_set_pairing_t *m)
{
    if (cap < BPROTO_SET_PAIRING_LEN) {
        return 0;
    }
    out[0] = m->flags;
    bproto_put_u16(out + 1, m->timeout_s);
    return BPROTO_SET_PAIRING_LEN;
}

int bproto_dec_set_pairing(const uint8_t *in, size_t len, bproto_set_pairing_t *m)
{
    if (len < BPROTO_SET_PAIRING_LEN) {
        return BPROTO_E_SHORT;
    }
    m->flags = in[0];
    m->timeout_s = bproto_get_u16(in + 1);
    return 0;
}

size_t bproto_enc_u8(uint8_t *out, size_t cap, uint8_t v)
{
    if (cap < 1) {
        return 0;
    }
    out[0] = v;
    return 1;
}

int bproto_dec_u8(const uint8_t *in, size_t len, uint8_t *v)
{
    if (len < 1) {
        return BPROTO_E_SHORT;
    }
    *v = in[0];
    return 0;
}

size_t bproto_enc_pairing_reply(uint8_t *out, size_t cap, const bproto_pairing_reply_t *m)
{
    if (cap < BPROTO_PAIRING_REPLY_LEN) {
        return 0;
    }
    memcpy(out, m->addr, 6);
    out[6] = m->accept;
    return BPROTO_PAIRING_REPLY_LEN;
}

int bproto_dec_pairing_reply(const uint8_t *in, size_t len, bproto_pairing_reply_t *m)
{
    if (len < BPROTO_PAIRING_REPLY_LEN) {
        return BPROTO_E_SHORT;
    }
    memcpy(m->addr, in, 6);
    m->accept = in[6];
    return 0;
}

/* ---- Status Body -------------------------------------------------------- */

size_t bproto_enc_status(uint8_t *out, size_t cap, const bproto_status_t *m)
{
    if (cap < BPROTO_STATUS_MIN - 1) {
        return 0;
    }
    out[0] = m->bt_state;
    out[1] = m->flags;
    memcpy(out + 2, m->local_addr, 6);
    out[8] = m->bond_count;
    out[9] = m->server_channel;
    memcpy(out + 10, m->acl_peer, 6);
    bproto_put_u16(out + 16, m->session_id);
    memcpy(out + 18, m->rfcomm_peer, 6);
    out[24] = m->rfcomm_channel;
    out[25] = m->rfcomm_direction;
    bproto_put_u16(out + 26, m->rfcomm_mtu);
    bproto_put_u32(out + 28, m->uptime_s);
    bproto_put_u32(out + 32, m->free_heap);
    bproto_put_u32(out + 36, m->min_free_heap);
    bproto_put_u32(out + 40, m->rx_bytes);
    bproto_put_u32(out + 44, m->tx_bytes);
    bproto_put_u32(out + 48, m->dropped_bytes);
    bproto_put_u16(out + 52, m->b2h_used);
    bproto_put_u16(out + 54, m->b2h_capacity);
    bproto_put_u16(out + 56, m->h2b_used);
    bproto_put_u16(out + 58, m->h2b_capacity);
    bproto_put_u16(out + 60, m->pairing_remaining_s);
    out[62] = (uint8_t)m->wifi_rssi;
    return put_str(out, cap, 63, m->name, m->name_len);
}

int bproto_dec_status(const uint8_t *in, size_t len, bproto_status_t *m)
{
    if (len < BPROTO_STATUS_MIN) {
        return BPROTO_E_SHORT;
    }
    m->bt_state = in[0];
    m->flags = in[1];
    memcpy(m->local_addr, in + 2, 6);
    m->bond_count = in[8];
    m->server_channel = in[9];
    memcpy(m->acl_peer, in + 10, 6);
    m->session_id = bproto_get_u16(in + 16);
    memcpy(m->rfcomm_peer, in + 18, 6);
    m->rfcomm_channel = in[24];
    m->rfcomm_direction = in[25];
    m->rfcomm_mtu = bproto_get_u16(in + 26);
    m->uptime_s = bproto_get_u32(in + 28);
    m->free_heap = bproto_get_u32(in + 32);
    m->min_free_heap = bproto_get_u32(in + 36);
    m->rx_bytes = bproto_get_u32(in + 40);
    m->tx_bytes = bproto_get_u32(in + 44);
    m->dropped_bytes = bproto_get_u32(in + 48);
    m->b2h_used = bproto_get_u16(in + 52);
    m->b2h_capacity = bproto_get_u16(in + 54);
    m->h2b_used = bproto_get_u16(in + 56);
    m->h2b_capacity = bproto_get_u16(in + 58);
    m->pairing_remaining_s = bproto_get_u16(in + 60);
    m->wifi_rssi = (int8_t)in[62];
    return get_str(in, len, 63, &m->name, &m->name_len);
}

/* ---- LIST_BONDS response body ------------------------------------------- */

size_t bproto_enc_bond_list(uint8_t *out, size_t cap, const uint8_t *entries, uint8_t count)
{
    size_t n = 1 + (size_t)count * BPROTO_BOND_ENTRY_LEN;
    if (cap < n) {
        return 0;
    }
    out[0] = count;
    if (count) {
        memmove(out + 1, entries, (size_t)count * BPROTO_BOND_ENTRY_LEN);
    }
    return n;
}

int bproto_dec_bond_list(const uint8_t *in, size_t len, uint8_t *count, const uint8_t **entries)
{
    if (len < 1 || len < 1 + (size_t)in[0] * BPROTO_BOND_ENTRY_LEN) {
        return BPROTO_E_SHORT;
    }
    *count = in[0];
    *entries = in + 1;
    return 0;
}

/* ---- Events ------------------------------------------------------------- */

size_t bproto_enc_bt_state(uint8_t *out, size_t cap, const bproto_bt_state_t *m)
{
    if (cap < BPROTO_BT_STATE_LEN) {
        return 0;
    }
    out[0] = m->bt_state;
    out[1] = m->flags;
    memcpy(out + 2, m->local_addr, 6);
    bproto_put_u16(out + 8, m->pairing_remaining_s);
    return BPROTO_BT_STATE_LEN;
}

int bproto_dec_bt_state(const uint8_t *in, size_t len, bproto_bt_state_t *m)
{
    if (len < BPROTO_BT_STATE_LEN) {
        return BPROTO_E_SHORT;
    }
    m->bt_state = in[0];
    m->flags = in[1];
    memcpy(m->local_addr, in + 2, 6);
    m->pairing_remaining_s = bproto_get_u16(in + 8);
    return 0;
}

size_t bproto_enc_acl_event(uint8_t *out, size_t cap, const bproto_acl_event_t *m)
{
    if (cap < 7) {
        return 0;
    }
    memcpy(out, m->addr, 6);
    out[6] = m->value;
    return 7;
}

int bproto_dec_acl_event(const uint8_t *in, size_t len, bproto_acl_event_t *m)
{
    if (len < 7) {
        return BPROTO_E_SHORT;
    }
    memcpy(m->addr, in, 6);
    m->value = in[6];
    return 0;
}

size_t bproto_enc_confirm_req(uint8_t *out, size_t cap, const bproto_confirm_req_t *m)
{
    if (cap < BPROTO_CONFIRM_REQ_LEN) {
        return 0;
    }
    memcpy(out, m->addr, 6);
    bproto_put_u32(out + 6, m->numeric_value);
    out[10] = m->flags;
    return BPROTO_CONFIRM_REQ_LEN;
}

int bproto_dec_confirm_req(const uint8_t *in, size_t len, bproto_confirm_req_t *m)
{
    if (len < BPROTO_CONFIRM_REQ_LEN) {
        return BPROTO_E_SHORT;
    }
    memcpy(m->addr, in, 6);
    m->numeric_value = bproto_get_u32(in + 6);
    m->flags = in[10];
    return 0;
}

size_t bproto_enc_pairing_complete(uint8_t *out, size_t cap, const bproto_pairing_complete_t *m)
{
    if (cap < BPROTO_PAIRING_COMPLETE_LEN) {
        return 0;
    }
    memcpy(out, m->addr, 6);
    out[6] = m->status;
    out[7] = m->bonded;
    return BPROTO_PAIRING_COMPLETE_LEN;
}

int bproto_dec_pairing_complete(const uint8_t *in, size_t len, bproto_pairing_complete_t *m)
{
    if (len < BPROTO_PAIRING_COMPLETE_LEN) {
        return BPROTO_E_SHORT;
    }
    memcpy(m->addr, in, 6);
    m->status = in[6];
    m->bonded = in[7];
    return 0;
}

size_t bproto_enc_rfcomm_opened(uint8_t *out, size_t cap, const bproto_rfcomm_opened_t *m)
{
    if (cap < BPROTO_RFCOMM_OPENED_LEN) {
        return 0;
    }
    bproto_put_u16(out, m->session_id);
    memcpy(out + 2, m->addr, 6);
    out[8] = m->channel;
    out[9] = m->direction;
    bproto_put_u16(out + 10, m->mtu);
    return BPROTO_RFCOMM_OPENED_LEN;
}

int bproto_dec_rfcomm_opened(const uint8_t *in, size_t len, bproto_rfcomm_opened_t *m)
{
    if (len < BPROTO_RFCOMM_OPENED_LEN) {
        return BPROTO_E_SHORT;
    }
    m->session_id = bproto_get_u16(in);
    memcpy(m->addr, in + 2, 6);
    m->channel = in[8];
    m->direction = in[9];
    m->mtu = bproto_get_u16(in + 10);
    return 0;
}

size_t bproto_enc_rfcomm_closed(uint8_t *out, size_t cap, const bproto_rfcomm_closed_t *m)
{
    if (cap < BPROTO_RFCOMM_CLOSED_LEN) {
        return 0;
    }
    bproto_put_u16(out, m->session_id);
    out[2] = m->reason;
    out[3] = m->hci_reason;
    return BPROTO_RFCOMM_CLOSED_LEN;
}

int bproto_dec_rfcomm_closed(const uint8_t *in, size_t len, bproto_rfcomm_closed_t *m)
{
    if (len < BPROTO_RFCOMM_CLOSED_LEN) {
        return BPROTO_E_SHORT;
    }
    m->session_id = bproto_get_u16(in);
    m->reason = in[2];
    m->hci_reason = in[3];
    return 0;
}

size_t bproto_enc_connect_failed(uint8_t *out, size_t cap, const bproto_connect_failed_t *m)
{
    if (cap < BPROTO_CONNECT_FAILED_LEN) {
        return 0;
    }
    memcpy(out, m->addr, 6);
    bproto_put_u16(out + 6, m->error);
    out[8] = m->bt_status;
    out[9] = m->stage;
    return BPROTO_CONNECT_FAILED_LEN;
}

int bproto_dec_connect_failed(const uint8_t *in, size_t len, bproto_connect_failed_t *m)
{
    if (len < BPROTO_CONNECT_FAILED_LEN) {
        return BPROTO_E_SHORT;
    }
    memcpy(m->addr, in, 6);
    m->error = bproto_get_u16(in + 6);
    m->bt_status = in[8];
    m->stage = in[9];
    return 0;
}

/* ---- Inquiry (§5.11, §6.9, §6.10) --------------------------------------- */

size_t bproto_enc_inquiry_start(uint8_t *out, size_t cap, const bproto_inquiry_start_t *m)
{
    if (cap < BPROTO_INQUIRY_START_LEN) {
        return 0;
    }
    out[0] = m->duration;
    out[1] = m->flags;
    return BPROTO_INQUIRY_START_LEN;
}

int bproto_dec_inquiry_start(const uint8_t *in, size_t len, bproto_inquiry_start_t *m)
{
    if (len < BPROTO_INQUIRY_START_LEN) {
        return BPROTO_E_SHORT;
    }
    m->duration = in[0];
    m->flags = in[1];
    return 0;
}

size_t bproto_enc_inquiry_result(uint8_t *out, size_t cap, const bproto_inquiry_result_t *m)
{
    if (cap < BPROTO_INQUIRY_RESULT_MIN || m->cod > 0xFFFFFFu) {
        return 0;
    }
    memcpy(out, m->addr, 6);
    out[6] = (uint8_t)(m->cod >> 16);
    out[7] = (uint8_t)(m->cod >> 8);
    out[8] = (uint8_t)m->cod;
    out[9] = (uint8_t)m->rssi;
    return put_str(out, cap, 10, m->name, m->name_len);
}

int bproto_dec_inquiry_result(const uint8_t *in, size_t len, bproto_inquiry_result_t *m)
{
    if (len < BPROTO_INQUIRY_RESULT_MIN) {
        return BPROTO_E_SHORT;
    }
    memcpy(m->addr, in, 6);
    m->cod = ((uint32_t)in[6] << 16) | ((uint32_t)in[7] << 8) | in[8];
    m->rssi = (int8_t)in[9];
    return get_str(in, len, 10, &m->name, &m->name_len);
}

size_t bproto_enc_inquiry_complete(uint8_t *out, size_t cap, const bproto_inquiry_complete_t *m)
{
    if (cap < BPROTO_INQUIRY_COMPLETE_LEN) {
        return 0;
    }
    out[0] = m->reason;
    out[1] = m->bt_status;
    out[2] = m->reported;
    out[3] = m->dropped;
    return BPROTO_INQUIRY_COMPLETE_LEN;
}

int bproto_dec_inquiry_complete(const uint8_t *in, size_t len, bproto_inquiry_complete_t *m)
{
    if (len < BPROTO_INQUIRY_COMPLETE_LEN) {
        return BPROTO_E_SHORT;
    }
    m->reason = in[0];
    m->bt_status = in[1];
    m->reported = in[2];
    m->dropped = in[3];
    return 0;
}

size_t bproto_utf8_prefix(const uint8_t *s, size_t len, size_t max)
{
    size_t n = len < max ? len : max;
    size_t i = 0;
    while (i < n) {
        uint8_t c = s[i];
        size_t k;            /* sequence length */
        uint8_t lo = 0x80, hi = 0xBF;   /* allowed range of the 2nd byte */
        if (c == 0x00) {
            break;           /* NUL: end of the name */
        } else if (c < 0x80) {
            k = 1;
        } else if (c >= 0xC2 && c <= 0xDF) {
            k = 2;
        } else if (c >= 0xE0 && c <= 0xEF) {
            k = 3;
            if (c == 0xE0) {
                lo = 0xA0;   /* no overlong 3-byte forms */
            } else if (c == 0xED) {
                hi = 0x9F;   /* no surrogates */
            }
        } else if (c >= 0xF0 && c <= 0xF4) {
            k = 4;
            if (c == 0xF0) {
                lo = 0x90;   /* no overlong 4-byte forms */
            } else if (c == 0xF4) {
                hi = 0x8F;   /* nothing above U+10FFFF */
            }
        } else {
            break;           /* continuation byte, 0xC0/0xC1 or 0xF5..0xFF */
        }
        if (k > n - i) {
            break;           /* does not fit (or is cut off) */
        }
        if (k > 1) {
            if (s[i + 1] < lo || s[i + 1] > hi) {
                break;
            }
            bool ok = true;
            for (size_t j = 2; j < k; j++) {
                if ((s[i + j] & 0xC0u) != 0x80u) {
                    ok = false;
                    break;
                }
            }
            if (!ok) {
                break;
            }
        }
        i += k;
    }
    return i;
}

/* ---- Authentication ----------------------------------------------------- */

size_t bproto_auth_msg(uint8_t out[44], bool is_host,
                       const uint8_t client_nonce[BPROTO_NONCE_LEN],
                       const uint8_t server_nonce[BPROTO_NONCE_LEN])
{
    static const char k_host[] = "EBRG1 host";     /* 10 bytes */
    static const char k_bridge[] = "EBRG1 bridge"; /* 12 bytes */
    const char *label = is_host ? k_host : k_bridge;
    size_t n = is_host ? sizeof(k_host) - 1 : sizeof(k_bridge) - 1;
    memcpy(out, label, n);
    memcpy(out + n, client_nonce, BPROTO_NONCE_LEN);
    memcpy(out + n + BPROTO_NONCE_LEN, server_nonce, BPROTO_NONCE_LEN);
    return n + 2 * BPROTO_NONCE_LEN;
}

bool bproto_ct_equal(const uint8_t *a, const uint8_t *b, size_t n)
{
    /* volatile keeps the compiler from short-circuiting the loop. */
    volatile uint8_t acc = 0;
    for (size_t i = 0; i < n; i++) {
        acc = (uint8_t)(acc | (a[i] ^ b[i]));
    }
    return acc == 0;
}

/* ---- Pairing (§4.5) ---------------------------------------------------- */

size_t bproto_enc_pair_key(uint8_t *out, size_t cap, const uint8_t key[BPROTO_PAIR_KEY_LEN])
{
    if (cap < BPROTO_PAIR_KEY_LEN) {
        return 0;
    }
    memcpy(out, key, BPROTO_PAIR_KEY_LEN);
    return BPROTO_PAIR_KEY_LEN;
}

int bproto_dec_pair_key(const uint8_t *in, size_t len, uint8_t key[BPROTO_PAIR_KEY_LEN])
{
    if (len < BPROTO_PAIR_KEY_LEN) {
        return BPROTO_E_SHORT;
    }
    memcpy(key, in, BPROTO_PAIR_KEY_LEN);
    return 0;
}

size_t bproto_pair_info(uint8_t out[BPROTO_PAIR_INFO_LEN], const uint8_t host_pub[BPROTO_PAIR_KEY_LEN],
                        const uint8_t bridge_pub[BPROTO_PAIR_KEY_LEN])
{
    static const char k_label[] = "EBRG1 pair";   /* 10 bytes */
    size_t n = sizeof(k_label) - 1;
    memcpy(out, k_label, n);
    memcpy(out + n, host_pub, BPROTO_PAIR_KEY_LEN);
    memcpy(out + n + BPROTO_PAIR_KEY_LEN, bridge_pub, BPROTO_PAIR_KEY_LEN);
    return n + 2 * BPROTO_PAIR_KEY_LEN;
}

void bproto_pair_psk_text(char out[BPROTO_PAIR_PSK_LEN], const uint8_t okm[32])
{
    static const char k_hex[] = "0123456789abcdef";
    for (size_t i = 0; i < 32; i++) {
        out[2 * i] = k_hex[okm[i] >> 4];
        out[2 * i + 1] = k_hex[okm[i] & 15u];
    }
}

bool bproto_all_zero(const uint8_t *p, size_t n)
{
    volatile uint8_t acc = 0;
    for (size_t i = 0; i < n; i++) {
        acc = (uint8_t)(acc | p[i]);
    }
    return acc == 0;
}

/* ---- Names -------------------------------------------------------------- */

const char *bproto_type_name(uint8_t type)
{
    switch (type) {
    case BPROTO_T_HELLO: return "HELLO";
    case BPROTO_T_HELLO_ACK: return "HELLO_ACK";
    case BPROTO_T_AUTH: return "AUTH";
    case BPROTO_T_AUTH_OK: return "AUTH_OK";
    case BPROTO_T_PING: return "PING";
    case BPROTO_T_PONG: return "PONG";
    case BPROTO_T_PAIR_REQUEST: return "PAIR_REQUEST";
    case BPROTO_T_PAIR_RESPONSE: return "PAIR_RESPONSE";
    case BPROTO_T_ERROR: return "ERROR";
    case BPROTO_T_GET_STATUS: return "GET_STATUS";
    case BPROTO_T_RFCOMM_CONNECT: return "RFCOMM_CONNECT";
    case BPROTO_T_RFCOMM_DISCONNECT: return "RFCOMM_DISCONNECT";
    case BPROTO_T_BT_DISCONNECT: return "BT_DISCONNECT";
    case BPROTO_T_SET_PAIRING_MODE: return "SET_PAIRING_MODE";
    case BPROTO_T_SET_CONNECTABLE: return "SET_CONNECTABLE";
    case BPROTO_T_PAIRING_REPLY: return "PAIRING_REPLY";
    case BPROTO_T_LIST_BONDS: return "LIST_BONDS";
    case BPROTO_T_DELETE_BOND: return "DELETE_BOND";
    case BPROTO_T_CLEAR_BONDS: return "CLEAR_BONDS";
    case BPROTO_T_INQUIRY_START: return "INQUIRY_START";
    case BPROTO_T_INQUIRY_CANCEL: return "INQUIRY_CANCEL";
    case BPROTO_T_RESPONSE: return "RESPONSE";
    case BPROTO_T_BRIDGE_READY: return "BRIDGE_READY";
    case BPROTO_T_BT_STATE: return "BT_STATE";
    case BPROTO_T_ACL_CONNECTED: return "ACL_CONNECTED";
    case BPROTO_T_ACL_DISCONNECTED: return "ACL_DISCONNECTED";
    case BPROTO_T_PAIRING_CONFIRM_REQUEST: return "PAIRING_CONFIRM_REQUEST";
    case BPROTO_T_PAIRING_COMPLETE: return "PAIRING_COMPLETE";
    case BPROTO_T_RFCOMM_OPENED: return "RFCOMM_OPENED";
    case BPROTO_T_RFCOMM_CLOSED: return "RFCOMM_CLOSED";
    case BPROTO_T_RFCOMM_CONNECT_FAILED: return "RFCOMM_CONNECT_FAILED";
    case BPROTO_T_INQUIRY_RESULT: return "INQUIRY_RESULT";
    case BPROTO_T_INQUIRY_COMPLETE: return "INQUIRY_COMPLETE";
    case BPROTO_T_DATA: return "DATA";
    default: return "?";
    }
}

const char *bproto_error_name(uint16_t code)
{
    switch (code) {
    case BPROTO_OK: return "OK";
    case BPROTO_UNSUPPORTED: return "UNSUPPORTED";
    case BPROTO_INVALID_PARAM: return "INVALID_PARAM";
    case BPROTO_BUSY: return "BUSY";
    case BPROTO_NOT_CONNECTED: return "NOT_CONNECTED";
    case BPROTO_BT_NOT_READY: return "BT_NOT_READY";
    case BPROTO_NOT_FOUND: return "NOT_FOUND";
    case BPROTO_TIMEOUT: return "TIMEOUT";
    case BPROTO_BT_ERROR: return "BT_ERROR";
    case BPROTO_INTERNAL: return "INTERNAL";
    case BPROTO_CANCELLED: return "CANCELLED";
    case BPROTO_BAD_MAGIC: return "BAD_MAGIC";
    case BPROTO_FRAME_TOO_LARGE: return "FRAME_TOO_LARGE";
    case BPROTO_UNSUPPORTED_VERSION: return "UNSUPPORTED_VERSION";
    case BPROTO_AUTH_FAILED: return "AUTH_FAILED";
    case BPROTO_HANDSHAKE_TIMEOUT: return "HANDSHAKE_TIMEOUT";
    case BPROTO_UNEXPECTED_MESSAGE: return "UNEXPECTED_MESSAGE";
    case BPROTO_SESSION_REPLACED: return "SESSION_REPLACED";
    case BPROTO_IDLE_TIMEOUT: return "IDLE_TIMEOUT";
    case BPROTO_SLOW_CONSUMER: return "SLOW_CONSUMER";
    case BPROTO_SHUTTING_DOWN: return "SHUTTING_DOWN";
    case BPROTO_PAIRING_NOT_ALLOWED: return "PAIRING_NOT_ALLOWED";
    case BPROTO_ENCRYPTION_REQUIRED: return "ENCRYPTION_REQUIRED";
    case BPROTO_DECRYPT_FAILED: return "DECRYPT_FAILED";
    default: return "?";
    }
}
