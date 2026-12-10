/* Codec and stream parser tests: BRIDGE_PROTOCOL.md §11 examples,
   tools/tests/vectors.json (via build/vectors.h), chunking fuzz. */
#include <stdlib.h>

#include "bridge_proto.h"
#include "sha256.h"
#include "test_util.h"
#include "vectors.h"

/* ------------------------------------------------------------------------ */
/* §11 examples (always available)                                          */
/* ------------------------------------------------------------------------ */

static void test_s11_ping_pong(void)
{
    uint8_t exp[32], out[32];
    size_t n = test_hex("45 42 05 00 00 01 00 04   61 62 63 64", exp, sizeof(exp));
    CHECK_EQ(bproto_frame(out, sizeof(out), BPROTO_T_PING, 1, (const uint8_t *)"abcd", 4), n);
    CHECK_MEM(out, exp, n);
    n = test_hex("45 42 06 00 00 01 00 04   61 62 63 64", exp, sizeof(exp));
    CHECK_EQ(bproto_frame(out, sizeof(out), BPROTO_T_PONG, 1, (const uint8_t *)"abcd", 4), n);
    CHECK_MEM(out, exp, n);
    bproto_hdr_t h;
    CHECK_EQ(bproto_hdr_decode(exp, BPROTO_MAX_PAYLOAD, &h), BPROTO_OK);
    CHECK_EQ(h.type, BPROTO_T_PONG);
    CHECK_EQ(h.id, 1);
    CHECK_EQ(h.length, 4);
}

static void test_s11_hello(void)
{
    uint8_t exp[64], out[64];
    size_t n = test_hex("45 42 01 00 00 00 00 1b 45 42 52 47  01 01  00 00"
                        "00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f 02  70 79", exp, sizeof(exp));
    bproto_hello_t m;
    CHECK_EQ(bproto_dec_hello(exp + 8, n - 8, &m), 0);
    CHECK_EQ(m.min_version, 1);
    CHECK_EQ(m.max_version, 1);
    CHECK_EQ(m.client_nonce[15], 0x0f);
    CHECK_EQ(m.name_len, 2);
    CHECK_MEM(m.name, "py", 2);
    size_t bl = bproto_enc_hello(out + 8, sizeof(out) - 8, &m);
    bproto_hdr_encode(out, BPROTO_T_HELLO, 0, (uint16_t)bl);
    CHECK_EQ(bl + 8, n);
    CHECK_MEM(out, exp, n);
    /* wrong magic */
    exp[8] = 'X';
    CHECK_EQ(bproto_dec_hello(exp + 8, n - 8, &m), BPROTO_E_BAD_HELLO_MAGIC);
}

static void test_s11_hello_ack(void)
{
    uint8_t exp[64], out[64];
    size_t n = test_hex("45 42 02 00 00 00 00 27 01  01  10 00  00 0f  00 01 00  00"
                        "f0 f1 f2 f3 f4 f5 f6 f7 f8 f9 fa fb fc fd fe ff"
                        "0c  45 53 50 33 32 20 42 72 69 64 67 65", exp, sizeof(exp));
    bproto_hello_ack_t a;
    CHECK_EQ(bproto_dec_hello_ack(exp + 8, n - 8, &a), 0);
    CHECK_EQ(a.version, 1);
    CHECK_EQ(a.flags, 1);
    CHECK_EQ(a.max_payload, 4096);
    CHECK_EQ(a.idle_timeout_s, 15);
    CHECK_EQ(a.fw_version[1], 1);
    CHECK_EQ(a.name_len, 12);
    size_t bl = bproto_enc_hello_ack(out + 8, sizeof(out) - 8, &a);
    bproto_hdr_encode(out, BPROTO_T_HELLO_ACK, 0, (uint16_t)bl);
    CHECK_EQ(bl + 8, n);
    CHECK_MEM(out, exp, n);
}

static void test_s11_commands_events(void)
{
    uint8_t exp[64], out[64];
    /* RFCOMM_CONNECT */
    size_t n = test_hex("45 42 21 00 00 07 00 18 aa bb cc dd ee ff  01  00"
                        "00 00 00 00 de ca fa de de ca de af de ca ca fe", exp, sizeof(exp));
    bproto_rfcomm_connect_t rc;
    CHECK_EQ(bproto_dec_rfcomm_connect(exp + 8, n - 8, &rc), 0);
    CHECK_EQ(rc.mode, 1);
    CHECK_EQ(rc.uuid[4], 0xde);
    CHECK_EQ(bproto_enc_rfcomm_connect(out, sizeof(out), &rc), 24);
    CHECK_MEM(out, exp + 8, 24);
    /* RESPONSE OK */
    n = test_hex("45 42 30 00 00 07 00 04   00 00 00 00", exp, sizeof(exp));
    bproto_response_t r = { 0, 0, NULL, 0 };
    CHECK_EQ(bproto_enc_response(out, sizeof(out), &r), 4);
    CHECK_MEM(out, exp + 8, 4);
    /* RFCOMM_OPENED */
    n = test_hex("45 42 46 00 00 00 00 0c 00 03  aa bb cc dd ee ff  01  01  03 de", exp, sizeof(exp));
    bproto_rfcomm_opened_t o;
    CHECK_EQ(bproto_dec_rfcomm_opened(exp + 8, n - 8, &o), 0);
    CHECK_EQ(o.session_id, 3);
    CHECK_EQ(o.mtu, 990);
    CHECK_EQ(bproto_enc_rfcomm_opened(out, sizeof(out), &o), 12);
    CHECK_MEM(out, exp + 8, 12);
    /* DATA */
    n = test_hex("45 42 50 00 00 03 00 05   ff 55 02 00 ee", exp, sizeof(exp));
    CHECK_EQ(bproto_frame(out, sizeof(out), BPROTO_T_DATA, 3, exp + 8, 5), n);
    CHECK_MEM(out, exp, n);
    /* RFCOMM_CLOSED */
    n = test_hex("45 42 47 00 00 00 00 04   00 03 00 00", exp, sizeof(exp));
    bproto_rfcomm_closed_t c = { 3, BPROTO_CLOSE_REMOTE, 0 };
    CHECK_EQ(bproto_enc_rfcomm_closed(out, sizeof(out), &c), 4);
    CHECK_MEM(out, exp + 8, 4);
    /* ERROR */
    n = test_hex("45 42 0f 00 00 00 00 0c   01 03  00 00  07  62 61 64 20 6d 61 63", exp, sizeof(exp));
    bproto_error_t e = { BPROTO_AUTH_FAILED, 0, (const uint8_t *)"bad mac", 7 };
    CHECK_EQ(bproto_enc_error(out, sizeof(out), &e), 12);
    CHECK_MEM(out, exp + 8, 12);
    /* SET_PAIRING_MODE */
    n = test_hex("45 42 24 00 00 02 00 03   03  00 78", exp, sizeof(exp));
    bproto_set_pairing_t sp;
    CHECK_EQ(bproto_dec_set_pairing(exp + 8, n - 8, &sp), 0);
    CHECK_EQ(sp.flags, 3);
    CHECK_EQ(sp.timeout_s, 120);
}

static void test_auth_macs(void)
{
    static const uint8_t cn[16] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 };
    uint8_t sn[16], msg[44], mac[32];
    for (int i = 0; i < 16; i++) {
        sn[i] = (uint8_t)(0xf0 + i);
    }
    size_t n = bproto_auth_msg(msg, true, cn, sn);
    CHECK_EQ(n, 42);
    CHECK_MEM(msg, "EBRG1 host", 10);
    CHECK_MEM(msg + 10, cn, 16);
    CHECK_MEM(msg + 26, sn, 16);
    n = bproto_auth_msg(msg, false, cn, sn);
    CHECK_EQ(n, 44);
    CHECK_MEM(msg, "EBRG1 bridge", 12);
    /* SHA-256 / HMAC self test (FIPS 180-2 "abc", RFC 4231 case 2). */
    uint8_t exp[32];
    sha256("abc", 3, mac);
    test_hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", exp, 32);
    CHECK_MEM(mac, exp, 32);
    hmac_sha256((const uint8_t *)"Jefe", 4, (const uint8_t *)"what do ya want for nothing?", 28, mac);
    test_hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843", exp, 32);
    CHECK_MEM(mac, exp, 32);
#if HAVE_VECTORS
    n = bproto_auth_msg(msg, true, vec_auth_client_nonce, vec_auth_server_nonce);
    hmac_sha256((const uint8_t *)vec_auth_psk, strlen(vec_auth_psk), msg, n, mac);
    CHECK_MEM(mac, vec_auth_mac_host, 32);
    n = bproto_auth_msg(msg, false, vec_auth_client_nonce, vec_auth_server_nonce);
    hmac_sha256((const uint8_t *)vec_auth_psk, strlen(vec_auth_psk), msg, n, mac);
    CHECK_MEM(mac, vec_auth_mac_bridge, 32);
    uint8_t f[40];
    CHECK_EQ(bproto_frame(f, sizeof(f), BPROTO_T_AUTH, 0, vec_auth_mac_host, 32), sizeof(vec_auth_auth_frame));
    CHECK_MEM(f, vec_auth_auth_frame, sizeof(vec_auth_auth_frame));
    CHECK_EQ(bproto_frame(f, sizeof(f), BPROTO_T_AUTH_OK, 0, vec_auth_mac_bridge, 32), sizeof(vec_auth_auth_ok_frame));
    CHECK_MEM(f, vec_auth_auth_ok_frame, sizeof(vec_auth_auth_ok_frame));
#endif
    CHECK(bproto_ct_equal(cn, cn, 16));
    CHECK(!bproto_ct_equal(cn, sn, 16));
}

/* ------------------------------------------------------------------------ */
/* vectors.json                                                             */
/* ------------------------------------------------------------------------ */

#if HAVE_VECTORS
static void check_status(const bproto_status_t *a, const bproto_status_t *b)
{
    CHECK_EQ(a->bt_state, b->bt_state);
    CHECK_EQ(a->flags, b->flags);
    CHECK_MEM(a->local_addr, b->local_addr, 6);
    CHECK_EQ(a->bond_count, b->bond_count);
    CHECK_EQ(a->server_channel, b->server_channel);
    CHECK_MEM(a->acl_peer, b->acl_peer, 6);
    CHECK_EQ(a->session_id, b->session_id);
    CHECK_MEM(a->rfcomm_peer, b->rfcomm_peer, 6);
    CHECK_EQ(a->rfcomm_channel, b->rfcomm_channel);
    CHECK_EQ(a->rfcomm_direction, b->rfcomm_direction);
    CHECK_EQ(a->rfcomm_mtu, b->rfcomm_mtu);
    CHECK_EQ(a->uptime_s, b->uptime_s);
    CHECK_EQ(a->free_heap, b->free_heap);
    CHECK_EQ(a->min_free_heap, b->min_free_heap);
    CHECK_EQ(a->rx_bytes, b->rx_bytes);
    CHECK_EQ(a->tx_bytes, b->tx_bytes);
    CHECK_EQ(a->dropped_bytes, b->dropped_bytes);
    CHECK_EQ(a->b2h_used, b->b2h_used);
    CHECK_EQ(a->b2h_capacity, b->b2h_capacity);
    CHECK_EQ(a->h2b_used, b->h2b_used);
    CHECK_EQ(a->h2b_capacity, b->h2b_capacity);
    CHECK_EQ(a->pairing_remaining_s, b->pairing_remaining_s);
    CHECK_EQ(a->wifi_rssi, b->wifi_rssi);
    CHECK_EQ(a->name_len, b->name_len);
    CHECK_MEM(a->name, b->name, b->name_len);
}

/* Decode the payload, compare with the expected fields and (unless the
   vector has trailing bytes) re-encode the expected fields and compare. */
static void check_vector(const vec_frame_t *v)
{
    bproto_hdr_t h;
    uint8_t enc[512];
    size_t el = 0;
    bool encoded = true;
    CHECK_EQ(bproto_hdr_decode(v->frame, BPROTO_MAX_PAYLOAD, &h), BPROTO_OK);
    CHECK_EQ(h.type, v->type);
    CHECK_EQ(h.id, v->id);
    CHECK_EQ(h.length + 8u, v->frame_len);
    const uint8_t *pl = v->frame + 8;
    size_t len = h.length;
    switch (v->type) {
    case BPROTO_T_HELLO: {
        const bproto_hello_t *x = v->expect;
        bproto_hello_t m;
        CHECK_EQ(bproto_dec_hello(pl, len, &m), 0);
        CHECK_EQ(m.min_version, x->min_version);
        CHECK_EQ(m.max_version, x->max_version);
        CHECK_MEM(m.client_nonce, x->client_nonce, 16);
        CHECK_EQ(m.name_len, x->name_len);
        CHECK_MEM(m.name, x->name, x->name_len);
        CHECK_EQ(m.flags, x->flags);
        el = bproto_enc_hello(enc, sizeof(enc), x);
        break;
    }
    case BPROTO_T_HELLO_ACK: {
        const bproto_hello_ack_t *x = v->expect;
        bproto_hello_ack_t m;
        CHECK_EQ(bproto_dec_hello_ack(pl, len, &m), 0);
        CHECK_EQ(m.version, x->version);
        CHECK_EQ(m.flags, x->flags);
        CHECK_EQ(m.max_payload, x->max_payload);
        CHECK_EQ(m.idle_timeout_s, x->idle_timeout_s);
        CHECK_MEM(m.fw_version, x->fw_version, 3);
        CHECK_MEM(m.server_nonce, x->server_nonce, 16);
        CHECK_EQ(m.name_len, x->name_len);
        CHECK_MEM(m.name, x->name, x->name_len);
        el = bproto_enc_hello_ack(enc, sizeof(enc), x);
        break;
    }
    case BPROTO_T_PAIR_REQUEST:
    case BPROTO_T_PAIR_RESPONSE: {
        const vec_bytes_t *x = v->expect;
        uint8_t key[BPROTO_PAIR_KEY_LEN];
        CHECK_EQ(x->n, BPROTO_PAIR_KEY_LEN);
        CHECK_EQ(bproto_dec_pair_key(pl, len, key), 0);
        CHECK_MEM(key, x->p, BPROTO_PAIR_KEY_LEN);
        CHECK(v->type != BPROTO_T_PAIR_REQUEST || v->trailing || bproto_pair_request_valid(len));
        el = bproto_enc_pair_key(enc, sizeof(enc), x->p);
        break;
    }
    case BPROTO_T_AUTH:
    case BPROTO_T_AUTH_OK:
    case BPROTO_T_PING:
    case BPROTO_T_PONG:
    case BPROTO_T_DATA: {
        const vec_bytes_t *x = v->expect;
        CHECK_EQ(len, x->n);
        CHECK_MEM(pl, x->p, x->n);
        memcpy(enc, x->p, x->n);
        el = x->n;
        break;
    }
    case BPROTO_T_ERROR: {
        const bproto_error_t *x = v->expect;
        bproto_error_t m;
        CHECK_EQ(bproto_dec_error(pl, len, &m), 0);
        CHECK_EQ(m.code, x->code);
        CHECK_EQ(m.detail, x->detail);
        CHECK_EQ(m.msg_len, x->msg_len);
        CHECK_MEM(m.msg, x->msg, x->msg_len);
        el = bproto_enc_error(enc, sizeof(enc), x);
        break;
    }
    case BPROTO_T_GET_STATUS:
    case BPROTO_T_LIST_BONDS:
    case BPROTO_T_CLEAR_BONDS:
    case BPROTO_T_INQUIRY_CANCEL:
        CHECK_EQ(len, 0);
        el = 0;
        break;
    case BPROTO_T_RFCOMM_CONNECT: {
        const bproto_rfcomm_connect_t *x = v->expect;
        bproto_rfcomm_connect_t m;
        CHECK_EQ(bproto_dec_rfcomm_connect(pl, len, &m), 0);
        CHECK_MEM(m.addr, x->addr, 6);
        CHECK_EQ(m.mode, x->mode);
        CHECK_EQ(m.channel, x->channel);
        CHECK_MEM(m.uuid, x->uuid, 16);
        el = bproto_enc_rfcomm_connect(enc, sizeof(enc), x);
        break;
    }
    case BPROTO_T_RFCOMM_DISCONNECT: {
        const vec_u16_t *x = v->expect;
        uint16_t s;
        CHECK_EQ(bproto_dec_u16(pl, len, &s), 0);
        CHECK_EQ(s, x->v);
        el = bproto_enc_u16(enc, sizeof(enc), x->v);
        break;
    }
    case BPROTO_T_BT_DISCONNECT:
    case BPROTO_T_DELETE_BOND: {
        const vec_addr_t *x = v->expect;
        uint8_t a[6];
        CHECK_EQ(bproto_dec_addr(pl, len, a), 0);
        CHECK_MEM(a, x->addr, 6);
        el = bproto_enc_addr(enc, sizeof(enc), x->addr);
        break;
    }
    case BPROTO_T_SET_PAIRING_MODE: {
        const bproto_set_pairing_t *x = v->expect;
        bproto_set_pairing_t m;
        CHECK_EQ(bproto_dec_set_pairing(pl, len, &m), 0);
        CHECK_EQ(m.flags, x->flags);
        CHECK_EQ(m.timeout_s, x->timeout_s);
        el = bproto_enc_set_pairing(enc, sizeof(enc), x);
        break;
    }
    case BPROTO_T_SET_CONNECTABLE: {
        const vec_u8_t *x = v->expect;
        uint8_t b;
        CHECK_EQ(bproto_dec_u8(pl, len, &b), 0);
        CHECK_EQ(b, x->v);
        el = bproto_enc_u8(enc, sizeof(enc), x->v);
        break;
    }
    case BPROTO_T_PAIRING_REPLY: {
        const bproto_pairing_reply_t *x = v->expect;
        bproto_pairing_reply_t m;
        CHECK_EQ(bproto_dec_pairing_reply(pl, len, &m), 0);
        CHECK_MEM(m.addr, x->addr, 6);
        CHECK_EQ(m.accept, x->accept);
        el = bproto_enc_pairing_reply(enc, sizeof(enc), x);
        break;
    }
    case BPROTO_T_RESPONSE: {
        const bproto_response_t *x = v->expect;
        bproto_response_t m;
        CHECK_EQ(bproto_dec_response(pl, len, &m), 0);
        CHECK_EQ(m.status, x->status);
        CHECK_EQ(m.detail, x->detail);
        CHECK_EQ(m.body_len, x->body_len);
        CHECK_MEM(m.body, x->body, x->body_len);
        if (v->body_type == VEC_BODY_STATUS) {
            bproto_status_t s;
            CHECK_EQ(bproto_dec_status(m.body, m.body_len, &s), 0);
            check_status(&s, v->body_expect);
            /* re-encode the body from the expected fields */
            uint8_t body[400];
            size_t bl = bproto_enc_status(body, sizeof(body), v->body_expect);
            CHECK_EQ(bl, x->body_len);
            CHECK_MEM(body, x->body, bl);
        } else if (v->body_type == VEC_BODY_BONDS) {
            const vec_bonds_t *bx = v->body_expect;
            uint8_t count;
            const uint8_t *entries;
            CHECK_EQ(bproto_dec_bond_list(m.body, m.body_len, &count, &entries), 0);
            CHECK_EQ(count, bx->count);
            CHECK_MEM(entries, bx->entries, (size_t)count * 7);
            uint8_t body[400];
            size_t bl = bproto_enc_bond_list(body, sizeof(body), bx->entries, bx->count);
            CHECK_EQ(bl, x->body_len);
            CHECK_MEM(body, x->body, bl);
        }
        el = bproto_enc_response(enc, sizeof(enc), x);
        break;
    }
    case BPROTO_T_BRIDGE_READY: {
        bproto_status_t s;
        CHECK_EQ(bproto_dec_status(pl, len, &s), 0);
        check_status(&s, v->expect);
        el = bproto_enc_status(enc, sizeof(enc), v->expect);
        break;
    }
    case BPROTO_T_BT_STATE: {
        const bproto_bt_state_t *x = v->expect;
        bproto_bt_state_t m;
        CHECK_EQ(bproto_dec_bt_state(pl, len, &m), 0);
        CHECK_EQ(m.bt_state, x->bt_state);
        CHECK_EQ(m.flags, x->flags);
        CHECK_MEM(m.local_addr, x->local_addr, 6);
        CHECK_EQ(m.pairing_remaining_s, x->pairing_remaining_s);
        el = bproto_enc_bt_state(enc, sizeof(enc), x);
        break;
    }
    case BPROTO_T_ACL_CONNECTED:
    case BPROTO_T_ACL_DISCONNECTED: {
        const bproto_acl_event_t *x = v->expect;
        bproto_acl_event_t m;
        CHECK_EQ(bproto_dec_acl_event(pl, len, &m), 0);
        CHECK_MEM(m.addr, x->addr, 6);
        CHECK_EQ(m.value, x->value);
        el = bproto_enc_acl_event(enc, sizeof(enc), x);
        break;
    }
    case BPROTO_T_PAIRING_CONFIRM_REQUEST: {
        const bproto_confirm_req_t *x = v->expect;
        bproto_confirm_req_t m;
        CHECK_EQ(bproto_dec_confirm_req(pl, len, &m), 0);
        CHECK_MEM(m.addr, x->addr, 6);
        CHECK_EQ(m.numeric_value, x->numeric_value);
        CHECK_EQ(m.flags, x->flags);
        el = bproto_enc_confirm_req(enc, sizeof(enc), x);
        break;
    }
    case BPROTO_T_PAIRING_COMPLETE: {
        const bproto_pairing_complete_t *x = v->expect;
        bproto_pairing_complete_t m;
        CHECK_EQ(bproto_dec_pairing_complete(pl, len, &m), 0);
        CHECK_MEM(m.addr, x->addr, 6);
        CHECK_EQ(m.status, x->status);
        CHECK_EQ(m.bonded, x->bonded);
        el = bproto_enc_pairing_complete(enc, sizeof(enc), x);
        break;
    }
    case BPROTO_T_RFCOMM_OPENED: {
        const bproto_rfcomm_opened_t *x = v->expect;
        bproto_rfcomm_opened_t m;
        CHECK_EQ(bproto_dec_rfcomm_opened(pl, len, &m), 0);
        CHECK_EQ(m.session_id, x->session_id);
        CHECK_MEM(m.addr, x->addr, 6);
        CHECK_EQ(m.channel, x->channel);
        CHECK_EQ(m.direction, x->direction);
        CHECK_EQ(m.mtu, x->mtu);
        el = bproto_enc_rfcomm_opened(enc, sizeof(enc), x);
        break;
    }
    case BPROTO_T_RFCOMM_CLOSED: {
        const bproto_rfcomm_closed_t *x = v->expect;
        bproto_rfcomm_closed_t m;
        CHECK_EQ(bproto_dec_rfcomm_closed(pl, len, &m), 0);
        CHECK_EQ(m.session_id, x->session_id);
        CHECK_EQ(m.reason, x->reason);
        CHECK_EQ(m.hci_reason, x->hci_reason);
        el = bproto_enc_rfcomm_closed(enc, sizeof(enc), x);
        break;
    }
    case BPROTO_T_RFCOMM_CONNECT_FAILED: {
        const bproto_connect_failed_t *x = v->expect;
        bproto_connect_failed_t m;
        CHECK_EQ(bproto_dec_connect_failed(pl, len, &m), 0);
        CHECK_MEM(m.addr, x->addr, 6);
        CHECK_EQ(m.error, x->error);
        CHECK_EQ(m.bt_status, x->bt_status);
        CHECK_EQ(m.stage, x->stage);
        el = bproto_enc_connect_failed(enc, sizeof(enc), x);
        break;
    }
    case BPROTO_T_INQUIRY_START: {
        const bproto_inquiry_start_t *x = v->expect;
        bproto_inquiry_start_t m;
        CHECK_EQ(bproto_dec_inquiry_start(pl, len, &m), 0);
        CHECK_EQ(m.duration, x->duration);
        CHECK_EQ(m.flags, x->flags);
        el = bproto_enc_inquiry_start(enc, sizeof(enc), x);
        break;
    }
    case BPROTO_T_INQUIRY_RESULT: {
        const bproto_inquiry_result_t *x = v->expect;
        bproto_inquiry_result_t m;
        CHECK_EQ(bproto_dec_inquiry_result(pl, len, &m), 0);
        CHECK_MEM(m.addr, x->addr, 6);
        CHECK_EQ(m.cod, x->cod);
        CHECK_EQ(m.rssi, x->rssi);
        CHECK_EQ(m.name_len, x->name_len);
        CHECK_MEM(m.name, x->name, x->name_len);
        el = bproto_enc_inquiry_result(enc, sizeof(enc), x);
        break;
    }
    case BPROTO_T_INQUIRY_COMPLETE: {
        const bproto_inquiry_complete_t *x = v->expect;
        bproto_inquiry_complete_t m;
        CHECK_EQ(bproto_dec_inquiry_complete(pl, len, &m), 0);
        CHECK_EQ(m.reason, x->reason);
        CHECK_EQ(m.bt_status, x->bt_status);
        CHECK_EQ(m.reported, x->reported);
        CHECK_EQ(m.dropped, x->dropped);
        el = bproto_enc_inquiry_complete(enc, sizeof(enc), x);
        break;
    }
    default:
        fprintf(stderr, "  vector %s: unhandled type 0x%02x\n", v->name, v->type);
        CHECK(0);
        encoded = false;
        break;
    }
    if (encoded && !v->trailing) {
        uint8_t frame[600];
        size_t fl = bproto_frame(frame, sizeof(frame), v->type, v->id, enc, el);
        CHECK_EQ(fl, v->frame_len);
        if (fl == v->frame_len) {
            g_test_checks++;
            if (memcmp(frame, v->frame, fl) != 0) {
                g_test_failures++;
                fprintf(stderr, "  FAIL vector %s: re-encoded frame differs\n", v->name);
            }
        }
    }
}

static void test_vectors_frames(void)
{
    int n = (int)(sizeof(vec_frames) / sizeof(vec_frames[0]));
    for (int i = 0; i < n; i++) {
        int before = g_test_failures;
        check_vector(&vec_frames[i]);
        if (g_test_failures != before) {
            fprintf(stderr, "  ^ in vector %s\n", vec_frames[i].name);
        }
    }
    CHECK(n >= 40);
}

static int decode_by_type(uint8_t type, const uint8_t *p, size_t len)
{
    union {
        bproto_hello_t hello;
        bproto_hello_ack_t ack;
        bproto_error_t err;
        bproto_response_t resp;
        bproto_rfcomm_connect_t conn;
        bproto_set_pairing_t sp;
        bproto_pairing_reply_t pr;
        bproto_status_t st;
        bproto_bt_state_t bs;
        bproto_acl_event_t acl;
        bproto_confirm_req_t cr;
        bproto_pairing_complete_t pc;
        bproto_rfcomm_opened_t ro;
        bproto_rfcomm_closed_t rcl;
        bproto_connect_failed_t cf;
        bproto_inquiry_start_t is;
        bproto_inquiry_result_t ir;
        bproto_inquiry_complete_t ic;
        uint8_t raw[64];
        uint16_t u16;
    } u;
    switch (type) {
    case BPROTO_T_HELLO: return bproto_dec_hello(p, len, &u.hello);
    case BPROTO_T_HELLO_ACK: return bproto_dec_hello_ack(p, len, &u.ack);
    case BPROTO_T_AUTH:
    case BPROTO_T_AUTH_OK: return len < BPROTO_AUTH_LEN ? BPROTO_E_SHORT : 0;
    case BPROTO_T_PAIR_REQUEST:
    case BPROTO_T_PAIR_RESPONSE: return bproto_dec_pair_key(p, len, u.raw);
    case BPROTO_T_ERROR: return bproto_dec_error(p, len, &u.err);
    case BPROTO_T_RFCOMM_CONNECT: return bproto_dec_rfcomm_connect(p, len, &u.conn);
    case BPROTO_T_RESPONSE: return bproto_dec_response(p, len, &u.resp);
    case BPROTO_T_RFCOMM_DISCONNECT: return bproto_dec_u16(p, len, &u.u16);
    case BPROTO_T_BT_DISCONNECT:
    case BPROTO_T_DELETE_BOND: return bproto_dec_addr(p, len, u.raw);
    case BPROTO_T_SET_PAIRING_MODE: return bproto_dec_set_pairing(p, len, &u.sp);
    case BPROTO_T_SET_CONNECTABLE: return bproto_dec_u8(p, len, u.raw);
    case BPROTO_T_PAIRING_REPLY: return bproto_dec_pairing_reply(p, len, &u.pr);
    case BPROTO_T_BRIDGE_READY: return bproto_dec_status(p, len, &u.st);
    case BPROTO_T_BT_STATE: return bproto_dec_bt_state(p, len, &u.bs);
    case BPROTO_T_ACL_CONNECTED:
    case BPROTO_T_ACL_DISCONNECTED: return bproto_dec_acl_event(p, len, &u.acl);
    case BPROTO_T_PAIRING_CONFIRM_REQUEST: return bproto_dec_confirm_req(p, len, &u.cr);
    case BPROTO_T_PAIRING_COMPLETE: return bproto_dec_pairing_complete(p, len, &u.pc);
    case BPROTO_T_RFCOMM_OPENED: return bproto_dec_rfcomm_opened(p, len, &u.ro);
    case BPROTO_T_RFCOMM_CLOSED: return bproto_dec_rfcomm_closed(p, len, &u.rcl);
    case BPROTO_T_RFCOMM_CONNECT_FAILED: return bproto_dec_connect_failed(p, len, &u.cf);
    case BPROTO_T_INQUIRY_START: return bproto_dec_inquiry_start(p, len, &u.is);
    case BPROTO_T_INQUIRY_RESULT: return bproto_dec_inquiry_result(p, len, &u.ir);
    case BPROTO_T_INQUIRY_COMPLETE: return bproto_dec_inquiry_complete(p, len, &u.ic);
    default: return 99;
    }
}

static void test_vectors_short(void)
{
    int n = (int)(sizeof(vec_shorts) / sizeof(vec_shorts[0]));
    for (int i = 0; i < n; i++) {
        const vec_short_t *s = &vec_shorts[i];
        int rc = decode_by_type(s->type, s->payload, s->len);
        if (s->body_type == VEC_BODY_BONDS) {
            bproto_response_t r;
            uint8_t count;
            const uint8_t *e;
            CHECK_EQ(rc, 0);
            CHECK_EQ(bproto_dec_response(s->payload, s->len, &r), 0);
            rc = bproto_dec_bond_list(r.body, r.body_len, &count, &e);
        }
        if (rc != BPROTO_E_SHORT) {
            fprintf(stderr, "  short vector %s: rc %d\n", s->name, rc);
        }
        CHECK_EQ(rc, BPROTO_E_SHORT);
        /* one byte more than the payload must not be "short" for fixed-size bodies */
    }
    CHECK(n >= 20);
}

typedef struct {
    int frames;
    uint8_t types[8];
    uint16_t ids[8];
    uint8_t payload[8][64];
    uint16_t lens[8];
    uint16_t error;
} parse_result_t;

static void parse_all(const uint8_t *data, size_t len, size_t chunk, bool zero_copy, parse_result_t *r)
{
    static uint8_t buf[BPROTO_MAX_FRAME];
    bproto_parser_t p;
    memset(r, 0, sizeof(*r));
    bproto_parser_init(&p, buf, BPROTO_MAX_PAYLOAD);
    size_t off = 0;
    while (off < len && r->error == 0) {
        size_t n = len - off < chunk ? len - off : chunk;
        size_t used;
        bproto_parse_status_t st;
        if (zero_copy) {
            uint8_t *dst;
            size_t want = bproto_parser_want(&p, &dst);
            if (n > want) {
                n = want;
            }
            memcpy(dst, data + off, n);
            st = bproto_parser_commit(&p, n);
            used = n;
        } else {
            used = bproto_parser_feed(&p, data + off, n, &st);
        }
        off += used;
        if (st == BPROTO_PS_ERROR) {
            r->error = bproto_parser_error(&p);
        } else if (st == BPROTO_PS_FRAME) {
            if (r->frames < 8) {
                r->types[r->frames] = p.hdr.type;
                r->ids[r->frames] = p.hdr.id;
                r->lens[r->frames] = p.hdr.length;
                memcpy(r->payload[r->frames], bproto_parser_payload(&p), p.hdr.length < 64 ? p.hdr.length : 64);
            }
            r->frames++;
            bproto_parser_next(&p);
        }
    }
}

static void test_vectors_streams(void)
{
    static const size_t chunks[] = { 1, 2, 3, 7, 8, 9, 4096 };
    for (size_t i = 0; i < sizeof(vec_invalid) / sizeof(vec_invalid[0]); i++) {
        const vec_invalid_t *v = &vec_invalid[i];
        for (size_t c = 0; c < sizeof(chunks) / sizeof(chunks[0]); c++) {
            for (int zc = 0; zc < 2; zc++) {
                parse_result_t r;
                parse_all(v->bytes, v->len, chunks[c], zc != 0, &r);
                CHECK_EQ(r.error, v->error_code);
                CHECK_EQ(r.frames, v->frames_before_error);
            }
        }
    }
    for (size_t i = 0; i < sizeof(vec_streams) / sizeof(vec_streams[0]); i++) {
        const vec_stream_t *s = &vec_streams[i];
        for (size_t c = 0; c < sizeof(chunks) / sizeof(chunks[0]); c++) {
            for (int zc = 0; zc < 2; zc++) {
                parse_result_t r;
                parse_all(s->bytes, s->len, chunks[c], zc != 0, &r);
                CHECK_EQ(r.error, 0);
                CHECK_EQ(r.frames, s->nframes);
                for (int k = 0; k < s->nframes && k < 8; k++) {
                    CHECK_EQ(r.types[k], s->frames[k].type);
                    CHECK_EQ(r.ids[k], s->frames[k].id);
                    CHECK_EQ(r.lens[k], s->frames[k].len);
                    CHECK_MEM(r.payload[k], s->frames[k].payload, s->frames[k].len);
                }
            }
        }
    }
}
#endif /* HAVE_VECTORS */

/* ------------------------------------------------------------------------ */
/* Parser edge cases and fuzz                                               */
/* ------------------------------------------------------------------------ */

static void test_parser_limits(void)
{
    static uint8_t buf[BPROTO_MAX_FRAME];
    static uint8_t frame[BPROTO_MAX_FRAME];
    bproto_parser_t p;
    bproto_parse_status_t st;
    /* exactly 4096 is fine */
    memset(frame, 0xA5, sizeof(frame));
    bproto_hdr_encode(frame, BPROTO_T_DATA, 7, 4096);
    bproto_parser_init(&p, buf, BPROTO_MAX_PAYLOAD);
    CHECK_EQ(bproto_parser_feed(&p, frame, sizeof(frame), &st), sizeof(frame));
    CHECK_EQ(st, BPROTO_PS_FRAME);
    CHECK_EQ(p.hdr.length, 4096);
    /* complete frame: no more bytes accepted until next() */
    CHECK_EQ(bproto_parser_feed(&p, frame, 10, &st), 0);
    CHECK_EQ(bproto_parser_want(&p, NULL), 0);
    bproto_parser_next(&p);
    /* 4097 detected from the header alone */
    bproto_hdr_encode(frame, BPROTO_T_DATA, 7, 4097);
    CHECK_EQ(bproto_parser_feed(&p, frame, 8, &st), 8);
    CHECK_EQ(st, BPROTO_PS_ERROR);
    CHECK_EQ(bproto_parser_error(&p), BPROTO_FRAME_TOO_LARGE);
    /* sticky */
    CHECK_EQ(bproto_parser_feed(&p, frame, 8, &st), 0);
    CHECK_EQ(st, BPROTO_PS_ERROR);
    /* bad first byte detected after 1 byte */
    bproto_parser_reset(&p);
    uint8_t bad = 0x46;
    CHECK_EQ(bproto_parser_feed(&p, &bad, 1, &st), 1);
    CHECK_EQ(st, BPROTO_PS_ERROR);
    CHECK_EQ(bproto_parser_error(&p), BPROTO_BAD_MAGIC);
    /* zero-length frame */
    bproto_parser_reset(&p);
    bproto_hdr_encode(frame, BPROTO_T_GET_STATUS, 3, 0);
    CHECK_EQ(bproto_parser_feed(&p, frame, 8, &st), 8);
    CHECK_EQ(st, BPROTO_PS_FRAME);
    /* encoders refuse small buffers */
    uint8_t small[4];
    bproto_rfcomm_opened_t o = { 1, { 0 }, 1, 0, 100 };
    CHECK_EQ(bproto_enc_rfcomm_opened(small, sizeof(small), &o), 0);
    CHECK_EQ(bproto_frame(small, sizeof(small), BPROTO_T_PING, 1, NULL, 0), 0);
}

static uint32_t s_rng = 12345;
static uint32_t rnd(void)
{
    s_rng ^= s_rng << 13;
    s_rng ^= s_rng >> 17;
    s_rng ^= s_rng << 5;
    return s_rng;
}

/* Random frame streams, fed in random chunk sizes through both APIs, must
   yield exactly the frames that were encoded. */
static void test_parser_fuzz(void)
{
    enum { NF = 200 };
    static uint8_t stream[NF * (BPROTO_MAX_FRAME)];
    static uint16_t lens[NF], ids[NF];
    static uint8_t types[NF];
    static uint8_t buf[BPROTO_MAX_FRAME];
    size_t total = 0;
    for (int i = 0; i < NF; i++) {
        uint32_t r = rnd();
        uint16_t len = (uint16_t)((r & 3) == 0 ? rnd() % (BPROTO_MAX_PAYLOAD + 1) : rnd() % 40);
        types[i] = (uint8_t)rnd();
        ids[i] = (uint16_t)rnd();
        lens[i] = len;
        bproto_hdr_encode(stream + total, types[i], ids[i], len);
        for (uint16_t k = 0; k < len; k++) {
            stream[total + 8 + k] = (uint8_t)(i * 31 + k * 7);
        }
        total += 8u + len;
    }
    for (int round = 0; round < 60; round++) {
        bproto_parser_t p;
        bproto_parser_init(&p, buf, BPROTO_MAX_PAYLOAD);
        size_t off = 0;
        int got = 0;
        bool ok = true;
        bool zero_copy = (round & 1) != 0;
        uint32_t maxchunk = round < 10 ? 1u : (round < 30 ? 13u : 9000u);
        while (off < total && ok) {
            size_t n = 1 + rnd() % maxchunk;
            if (n > total - off) {
                n = total - off;
            }
            bproto_parse_status_t st;
            size_t used;
            if (zero_copy) {
                uint8_t *dst;
                size_t want = bproto_parser_want(&p, &dst);
                if (n > want) {
                    n = want;
                }
                memcpy(dst, stream + off, n);
                st = bproto_parser_commit(&p, n);
                used = n;
            } else {
                used = bproto_parser_feed(&p, stream + off, n, &st);
            }
            off += used;
            if (st == BPROTO_PS_ERROR) {
                ok = false;
            } else if (st == BPROTO_PS_FRAME) {
                if (p.hdr.type != types[got] || p.hdr.id != ids[got] || p.hdr.length != lens[got]) {
                    ok = false;
                } else {
                    const uint8_t *pl = bproto_parser_payload(&p);
                    for (uint16_t k = 0; k < lens[got]; k++) {
                        if (pl[k] != (uint8_t)(got * 31 + k * 7)) {
                            ok = false;
                            break;
                        }
                    }
                }
                got++;
                bproto_parser_next(&p);
            }
        }
        CHECK(ok);
        CHECK_EQ(got, NF);
    }
    /* Garbage never crashes and always ends in an error or a frame. */
    for (int round = 0; round < 2000; round++) {
        uint8_t junk[64];
        for (size_t k = 0; k < sizeof(junk); k++) {
            junk[k] = (uint8_t)rnd();
        }
        if (round & 1) {
            junk[0] = 0x45;
            junk[1] = 0x42;
        }
        bproto_parser_t p;
        bproto_parser_init(&p, buf, BPROTO_MAX_PAYLOAD);
        bproto_parse_status_t st = BPROTO_PS_NEED_MORE;
        size_t off = 0;
        while (off < sizeof(junk)) {
            size_t used = bproto_parser_feed(&p, junk + off, sizeof(junk) - off, &st);
            off += used;
            if (st == BPROTO_PS_FRAME) {
                bproto_parser_next(&p);
            } else {
                break;
            }
        }
        /* Either everything was consumed (incomplete frame) or it stopped
           at an error; never at a frame boundary with bytes left over. */
        CHECK(off == sizeof(junk) || st == BPROTO_PS_ERROR);
    }
}

static void test_trailing_and_strings(void)
{
    uint8_t body[80];
    bproto_hello_t h = { 1, 1, { 0 }, (const uint8_t *)"abc", 3 };
    size_t n = bproto_enc_hello(body, sizeof(body), &h);
    CHECK_EQ(n, 28);
    body[n] = 0xEE;   /* trailing byte */
    bproto_hello_t d;
    CHECK_EQ(bproto_dec_hello(body, n + 1, &d), 0);
    CHECK_EQ(d.name_len, 3);
    /* declared name longer than the body -> short */
    CHECK_EQ(bproto_dec_hello(body, n - 1, &d), BPROTO_E_SHORT);
    /* status body: exactly 64 bytes with empty name */
    bproto_status_t s;
    memset(&s, 0, sizeof(s));
    s.name = (const uint8_t *)"";
    s.wifi_rssi = -61;
    s.rx_bytes = 0x89ABCDEF;
    n = bproto_enc_status(body, sizeof(body), &s);
    CHECK_EQ(n, 64);
    bproto_status_t s2;
    CHECK_EQ(bproto_dec_status(body, n, &s2), 0);
    CHECK_EQ(s2.wifi_rssi, -61);
    CHECK_EQ(s2.rx_bytes, 0x89ABCDEFu);
    CHECK_EQ(bproto_dec_status(body, 63, &s2), BPROTO_E_SHORT);
    /* string encoders respect the capacity */
    static uint8_t big[600];
    bproto_error_t e = { 1, 0, big, 255 };
    CHECK_EQ(bproto_enc_error(big + 300, 259, &e), 0);
    CHECK_EQ(bproto_enc_error(big + 300, 260, &e), 260);
    CHECK_EQ(strcmp(bproto_type_name(BPROTO_T_RFCOMM_CONNECT_FAILED), "RFCOMM_CONNECT_FAILED"), 0);
    CHECK_EQ(strcmp(bproto_error_name(BPROTO_SLOW_CONSUMER), "SLOW_CONSUMER"), 0);
}

/* INQUIRY_START / INQUIRY_RESULT / INQUIRY_COMPLETE (§5.11, §6.9, §6.10):
   hand-assembled bytes per the field tables. */
static void test_inquiry_codec(void)
{
    uint8_t exp[64], out[64];
    /* INQUIRY_START duration 8, flags 0 */
    size_t n = test_hex("45 42 2a 00 00 05 00 02   08 00", exp, sizeof(exp));
    bproto_inquiry_start_t is = { 8, 0 };
    CHECK_EQ(bproto_enc_inquiry_start(out + 8, sizeof(out) - 8, &is), 2);
    bproto_hdr_encode(out, BPROTO_T_INQUIRY_START, 5, 2);
    CHECK_MEM(out, exp, n);
    bproto_inquiry_start_t ds;
    CHECK_EQ(bproto_dec_inquiry_start(exp + 8, 2, &ds), 0);
    CHECK_EQ(ds.duration, 8);
    CHECK_EQ(ds.flags, 0);
    CHECK_EQ(bproto_dec_inquiry_start(exp + 8, 1, &ds), BPROTO_E_SHORT);
    CHECK_EQ(bproto_enc_inquiry_start(out, 1, &is), 0);

    /* INQUIRY_RESULT: addr, cod big endian, rssi -60 (0xc4), name "iPhone" */
    n = test_hex("45 42 49 00 00 00 00 11   aa bb cc dd ee ff  7a 02 0c  c4  06 69 50 68 6f 6e 65", exp, sizeof(exp));
    bproto_inquiry_result_t r;
    CHECK_EQ(bproto_dec_inquiry_result(exp + 8, n - 8, &r), 0);
    CHECK_EQ(r.addr[0], 0xaa);
    CHECK_EQ(r.cod, 0x7A020Cu);
    CHECK_EQ(r.rssi, -60);
    CHECK_EQ(r.name_len, 6);
    CHECK_MEM(r.name, "iPhone", 6);
    CHECK_EQ(bproto_enc_inquiry_result(out, sizeof(out), &r), n - 8);
    CHECK_MEM(out, exp + 8, n - 8);
    /* trailing byte ignored; declared name past the end -> short */
    CHECK_EQ(bproto_dec_inquiry_result(exp + 8, n - 8 + 1, &r), 0);
    CHECK_EQ(bproto_dec_inquiry_result(exp + 8, n - 8 - 1, &r), BPROTO_E_SHORT);
    CHECK_EQ(bproto_dec_inquiry_result(exp + 8, 10, &r), BPROTO_E_SHORT);
    /* minimum body: empty name, rssi unknown */
    bproto_inquiry_result_t e0 = { { 1, 2, 3, 4, 5, 6 }, 0x000104u, BPROTO_RSSI_UNKNOWN, NULL, 0 };
    CHECK_EQ(bproto_enc_inquiry_result(out, sizeof(out), &e0), BPROTO_INQUIRY_RESULT_MIN);
    CHECK_EQ(out[6], 0x00);
    CHECK_EQ(out[7], 0x01);
    CHECK_EQ(out[8], 0x04);
    CHECK_EQ(out[9], 0x7f);
    CHECK_EQ(out[10], 0);
    CHECK_EQ(bproto_dec_inquiry_result(out, BPROTO_INQUIRY_RESULT_MIN, &r), 0);
    CHECK_EQ(r.rssi, 127);
    CHECK_EQ(r.name_len, 0);
    /* cod wider than 24 bits does not fit; small buffers are refused */
    e0.cod = 0x1000000u;
    CHECK_EQ(bproto_enc_inquiry_result(out, sizeof(out), &e0), 0);
    e0.cod = 0;
    CHECK_EQ(bproto_enc_inquiry_result(out, 10, &e0), 0);

    /* INQUIRY_COMPLETE reason 1, bt_status 0, reported 3, dropped 255 */
    n = test_hex("45 42 4a 00 00 00 00 04   01 00 03 ff", exp, sizeof(exp));
    bproto_inquiry_complete_t c = { BPROTO_INQUIRY_CANCELLED, 0, 3, 255 };
    CHECK_EQ(bproto_enc_inquiry_complete(out, sizeof(out), &c), 4);
    CHECK_MEM(out, exp + 8, 4);
    bproto_inquiry_complete_t dc;
    CHECK_EQ(bproto_dec_inquiry_complete(exp + 8, 4, &dc), 0);
    CHECK_EQ(dc.reason, 1);
    CHECK_EQ(dc.reported, 3);
    CHECK_EQ(dc.dropped, 255);
    CHECK_EQ(bproto_dec_inquiry_complete(exp + 8, 3, &dc), BPROTO_E_SHORT);
    CHECK_EQ(bproto_enc_inquiry_complete(out, 3, &c), 0);

    CHECK_EQ(strcmp(bproto_type_name(BPROTO_T_INQUIRY_START), "INQUIRY_START"), 0);
    CHECK_EQ(strcmp(bproto_type_name(BPROTO_T_INQUIRY_CANCEL), "INQUIRY_CANCEL"), 0);
    CHECK_EQ(strcmp(bproto_type_name(BPROTO_T_INQUIRY_RESULT), "INQUIRY_RESULT"), 0);
    CHECK_EQ(strcmp(bproto_type_name(BPROTO_T_INQUIRY_COMPLETE), "INQUIRY_COMPLETE"), 0);
}

static size_t u8p(const char *hex, size_t max)
{
    uint8_t b[80];
    size_t n = test_hex(hex, b, sizeof(b));
    return bproto_utf8_prefix(b, n, max);
}

/* Name truncation: on a character boundary, at the last valid character. */
static void test_utf8_prefix(void)
{
    CHECK_EQ(bproto_utf8_prefix((const uint8_t *)"", 0, 32), 0);
    CHECK_EQ(bproto_utf8_prefix((const uint8_t *)"abc", 3, 32), 3);
    CHECK_EQ(bproto_utf8_prefix((const uint8_t *)"abc", 3, 2), 2);
    /* 40 ASCII bytes -> 32 */
    CHECK_EQ(bproto_utf8_prefix((const uint8_t *)"0123456789012345678901234567890123456789", 40, 32), 32);
    /* "a" + 11 x U+4E2D (3 bytes each) = 34 bytes: cut before the char that crosses 32 -> 31 */
    CHECK_EQ(u8p("61 e4b8ad e4b8ad e4b8ad e4b8ad e4b8ad e4b8ad e4b8ad e4b8ad e4b8ad e4b8ad e4b8ad", 32), 31);
    /* 2-byte chars: 17 x U+00E9 = 34 bytes -> 32 */
    CHECK_EQ(u8p("c3a9 c3a9 c3a9 c3a9 c3a9 c3a9 c3a9 c3a9 c3a9 c3a9 c3a9 c3a9 c3a9 c3a9 c3a9 c3a9 c3a9", 32), 32);
    /* 4-byte char straddling the limit: 30 x 'a' + U+1F600 -> 30 */
    CHECK_EQ(u8p("616161616161616161616161616161616161616161616161616161616161 f09f9880", 32), 30);
    CHECK_EQ(u8p("616161616161616161616161616161616161616161616161616161 f09f9880", 32), 31);
    /* input cut mid-sequence (EIR shortened name) */
    CHECK_EQ(u8p("41 42 e4 b8", 32), 2);
    CHECK_EQ(u8p("41 c3", 32), 1);
    /* invalid sequences: stop at the last valid character */
    CHECK_EQ(u8p("41 42 80 43", 32), 2);        /* stray continuation */
    CHECK_EQ(u8p("41 c0 80", 32), 1);           /* overlong NUL */
    CHECK_EQ(u8p("41 c1 bf", 32), 1);           /* overlong 2-byte */
    CHECK_EQ(u8p("41 e0 80 80", 32), 1);        /* overlong 3-byte */
    CHECK_EQ(u8p("41 ed a0 80", 32), 1);        /* surrogate U+D800 */
    CHECK_EQ(u8p("41 ed 9f bf", 32), 4);        /* U+D7FF is fine */
    CHECK_EQ(u8p("41 f0 8f bf bf", 32), 1);     /* overlong 4-byte */
    CHECK_EQ(u8p("41 f4 90 80 80", 32), 1);     /* > U+10FFFF */
    CHECK_EQ(u8p("41 f4 8f bf bf", 32), 5);     /* U+10FFFF is fine */
    CHECK_EQ(u8p("41 f5 80 80 80", 32), 1);
    CHECK_EQ(u8p("41 ff", 32), 1);
    CHECK_EQ(u8p("41 e4 41 41", 32), 1);        /* lead byte without continuation */
    CHECK_EQ(u8p("41 f0 9f 98 41", 32), 1);
    /* entirely invalid -> empty */
    CHECK_EQ(u8p("80 81 82", 32), 0);
    CHECK_EQ(u8p("ff 41 42", 32), 0);
    /* NUL ends the name (padding after a C string) */
    CHECK_EQ(u8p("41 42 00 00 00", 32), 2);
    CHECK_EQ(u8p("00 41", 32), 0);
}

void suite_proto(void)
{
    RUN(test_s11_ping_pong);
    RUN(test_s11_hello);
    RUN(test_s11_hello_ack);
    RUN(test_s11_commands_events);
    RUN(test_auth_macs);
    RUN(test_inquiry_codec);
    RUN(test_utf8_prefix);
#if HAVE_VECTORS
    RUN(test_vectors_frames);
    RUN(test_vectors_short);
    RUN(test_vectors_streams);
#else
    fprintf(stderr, "NOTE: tools/tests/vectors.json not found; only the section 11 examples are checked\n");
#endif
    RUN(test_parser_limits);
    RUN(test_parser_fuzz);
    RUN(test_trailing_and_strings);
}
