/* host_session tests: the sans-IO session driven without sockets, with an
   injected clock.  The test plays the carrier (feeding bytes, taking the
   output) and the BT thread (cmdq / h2b / b2h through the link). */
#include <stdlib.h>

#include "bridge.h"
#include "bridge_link.h"
#include "bridge_proto.h"
#include "fake_bt.h"
#include "host_platform.h"
#include "host_session.h"
#include "test_util.h"

#define PSK      "session-test-psk"
#define H2B_CAP  256u
#define CMDQ_CAP 4u

static bridge_link_t L;
static bridge_rtcfg_t CFG;
static uint8_t s_b2h[8192];
static uint8_t s_h2b[H2B_CAP];
static bcmd_t s_cmds[CMDQ_CAP];
static bplat_mutex_t *s_mutex;
static int s_wake = -1;

/* Two carriers: A (two session slots, like TCP) and B (one slot). */
static hs_ctx_t XA, XB;
static hs_session_t SA0, SA1, SB;
static uint8_t s_rx[3][HS_RX_BUF];
static uint8_t s_tx[3][HS_TX_BUF];
static int s_wakes[BLINK_MAX_CARRIERS];

static const uint8_t CNONCE[BPROTO_NONCE_LEN] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };

typedef struct {
    uint8_t type;
    uint16_t id;
    uint16_t len;
    uint8_t p[BPROTO_MAX_PAYLOAD];
} sframe_t;

static sframe_t F;                       /* scratch (large: keep off the stack) */
static uint8_t s_buf[2 * BPROTO_MAX_FRAME];

static void wake_a(bridge_link_t *l) { (void)l; s_wakes[0]++; }
static void wake_b(bridge_link_t *l) { (void)l; s_wakes[1]++; }

static void setup_auth(bool auth)
{
    if (!s_mutex) {
        s_mutex = bplat_mutex_create();
        s_wake = bplat_wake_create();
    }
    memset(&L, 0, sizeof(L));
    L.mutex = s_mutex;
    L.wake_fd = s_wake;
    b2hq_init(&L.b2h, s_b2h, sizeof(s_b2h));
    bring_init(&L.h2b, s_h2b, H2B_CAP);
    bcmdq_init(&L.cmdq, s_cmds, CMDQ_CAP);

    bridge_config_t c;
    bridge_config_set_defaults(&c);
    c.auth_required = auth;
    memset(&CFG, 0, sizeof(CFG));
    CFG.c = c;
    strcpy(CFG.name, "ESP32 Bridge");
    CFG.name_len = 12;
    CFG.c.bridge_name = CFG.name;
    memcpy(CFG.psk, PSK, strlen(PSK));
    CFG.psk_len = (uint8_t)strlen(PSK);

    fake_bt_reset();
    memset(s_wakes, 0, sizeof(s_wakes));
    hs_ctx_init(&XA, &L, &CFG, "hsA", 0, wake_a);
    hs_init(&SA0, &XA, s_rx[0], s_tx[0]);
    hs_init(&SA1, &XA, s_rx[1], s_tx[1]);
    hs_ctx_init(&XB, &L, &CFG, "hsB", 1, wake_b);
    hs_init(&SB, &XB, s_rx[2], s_tx[2]);
}

static void setup(void) { setup_auth(true); }

/* ---- frames ------------------------------------------------------------- */

static size_t mk(uint8_t *out, uint8_t type, uint16_t id, const void *p, size_t len)
{
    return bproto_frame(out, BPROTO_MAX_FRAME, type, id, (const uint8_t *)p, len);
}

static size_t mk_hello(uint8_t *out, uint8_t minv, uint8_t maxv)
{
    bproto_hello_t h;
    uint8_t body[64];
    h.min_version = minv;
    h.max_version = maxv;
    memcpy(h.client_nonce, CNONCE, BPROTO_NONCE_LEN);
    h.name = (const uint8_t *)"unit";
    h.name_len = 4;
    h.flags = 0;
    size_t n = bproto_enc_hello(body, sizeof(body), &h);
    return mk(out, BPROTO_T_HELLO, 0, body, n);
}

static void mac_for(bool host, const uint8_t sn[BPROTO_NONCE_LEN], uint8_t mac[BPROTO_MAC_LEN])
{
    uint8_t msg[44];
    size_t ml = bproto_auth_msg(msg, host, CNONCE, sn);
    CHECK_EQ(bplat_hmac_sha256((const uint8_t *)PSK, strlen(PSK), msg, ml, mac), 0);
}

/* Feed everything (copy path); returns the bytes consumed. */
static size_t feed(hs_session_t *s, const uint8_t *p, size_t n, uint64_t now, bool *paused)
{
    return hs_rx_feed(s, p, n, now, paused);
}

/* Take one whole frame out of the session's TX buffer. */
static bool take(hs_session_t *s, sframe_t *f, uint64_t now)
{
    const uint8_t *p;
    size_t n = hs_tx_peek(s, &p);
    if (n < BPROTO_HDR_LEN) {
        return false;
    }
    uint16_t len = bproto_get_u16(p + 6);
    if (n < BPROTO_HDR_LEN + (size_t)len) {
        return false;
    }
    f->type = p[2];
    f->id = bproto_get_u16(p + 4);
    f->len = len;
    memcpy(f->p, p + BPROTO_HDR_LEN, len);
    hs_tx_consume(s, BPROTO_HDR_LEN + (size_t)len, now);
    return true;
}

static void expect_frame(hs_session_t *s, uint8_t type, uint64_t now)
{
    bool got = take(s, &F, now);
    CHECK(got);
    if (got && F.type != type) {
        fprintf(stderr, "  expected %s, got %s\n", bproto_type_name(type), bproto_type_name(F.type));
    }
    CHECK_EQ(F.type, type);
}

/* Expect ERROR(code) as the next frame. */
static void expect_error(hs_session_t *s, uint16_t code, uint64_t now)
{
    expect_frame(s, BPROTO_T_ERROR, now);
    bproto_error_t e;
    CHECK_EQ(bproto_dec_error(F.p, F.len, &e), 0);
    CHECK_EQ(e.code, code);
}

/* HELLO + AUTH at `now`; returns the session's generation. */
static uint32_t handshake(hs_session_t *s, uint64_t now, uint32_t serial)
{
    hs_open(s, now, serial, "10.0.0.2");
    size_t n = mk_hello(s_buf, 1, 1);
    CHECK_EQ(feed(s, s_buf, n, now, NULL), n);
    expect_frame(s, BPROTO_T_HELLO_ACK, now);
    bproto_hello_ack_t a;
    CHECK_EQ(bproto_dec_hello_ack(F.p, F.len, &a), 0);
    uint8_t mac[BPROTO_MAC_LEN];
    mac_for(true, a.server_nonce, mac);
    n = mk(s_buf, BPROTO_T_AUTH, 0, mac, sizeof(mac));
    CHECK_EQ(feed(s, s_buf, n, now, NULL), n);
    expect_frame(s, BPROTO_T_AUTH_OK, now);
    mac_for(false, a.server_nonce, mac);
    CHECK_MEM(F.p, mac, BPROTO_MAC_LEN);
    CHECK_EQ(hs_state(s), HS_READY);
    CHECK(!hs_tx_pending(s));
    return hs_gen(s);
}

static uint32_t want_gen(void)
{
    blink_lock(&L);
    uint32_t g = L.want_gen;
    blink_unlock(&L);
    return g;
}

/* BT thread: attach generation `gen` to b2h and queue a frame for it. */
static void bt_push(uint32_t gen, bool reset, uint8_t type, uint16_t id, const void *p, size_t len)
{
    uint8_t f[BPROTO_MAX_FRAME];
    size_t n = mk(f, type, id, p, len);
    blink_lock(&L);
    if (reset) {
        b2hq_reset(&L.b2h, gen);
    }
    bool ok = b2hq_push_frame(&L.b2h, f, (uint32_t)n, L.b2h.cap);
    blink_unlock(&L);
    CHECK(ok);
}

/* ---- tests -------------------------------------------------------------- */

static void test_hs_handshake_partial(void)
{
    setup();
    hs_open(&SA0, 100, 1, "10.0.0.2");
    CHECK_EQ(hs_state(&SA0), HS_HELLO);
    CHECK(hs_handshaking(&SA0));

    /* HELLO byte by byte (copy path): nothing happens before the last byte. */
    size_t n = mk_hello(s_buf, 1, 1);
    for (size_t i = 0; i < n; i++) {
        bool paused = true;
        CHECK_EQ(feed(&SA0, s_buf + i, 1, 100 + i, &paused), 1);
        CHECK(!paused);
        if (i + 1 < n) {
            CHECK_EQ(hs_state(&SA0), HS_HELLO);
            CHECK(!hs_tx_pending(&SA0));
        }
    }
    CHECK_EQ(hs_state(&SA0), HS_AUTH);
    expect_frame(&SA0, BPROTO_T_HELLO_ACK, 200);
    bproto_hello_ack_t a;
    CHECK_EQ(bproto_dec_hello_ack(F.p, F.len, &a), 0);
    CHECK_EQ(a.version, 1);
    CHECK_EQ(a.flags, BPROTO_HELLO_ACK_AUTH_REQUIRED);
    CHECK_EQ(a.max_payload, BPROTO_MAX_PAYLOAD);
    CHECK_EQ(a.idle_timeout_s, 15);
    CHECK_EQ(a.name_len, 12);
    CHECK_MEM(a.name, "ESP32 Bridge", 12);

    /* AUTH followed by a PING in one buffer, zero-copy path in 5-byte reads:
       the session never asks for bytes beyond the current frame. */
    uint8_t mac[BPROTO_MAC_LEN];
    mac_for(true, a.server_nonce, mac);
    size_t na = mk(s_buf, BPROTO_T_AUTH, 0, mac, sizeof(mac));
    size_t np = mk(s_buf + na, BPROTO_T_PING, 0, "hi", 2);
    size_t off = 0;
    while (off < na) {
        uint8_t *dst;
        size_t want = hs_rx_want(&SA0, &dst);
        CHECK(want > 0);
        CHECK(want <= na - off);
        size_t k = want < 5 ? want : 5;
        memcpy(dst, s_buf + off, k);
        off += k;
        CHECK(hs_rx_commit(&SA0, k, 300) != BPROTO_PS_ERROR);
    }
    CHECK_EQ(hs_state(&SA0), HS_READY);
    CHECK_EQ(hs_gen(&SA0), 1);
    CHECK_EQ(want_gen(), 1);
    CHECK_EQ(L.want_carrier, 0);
    CHECK(g_fbt.posts >= 1);
    CHECK_EQ(s_wakes[0] + s_wakes[1], 0);
    expect_frame(&SA0, BPROTO_T_AUTH_OK, 300);
    mac_for(false, a.server_nonce, mac);
    CHECK_MEM(F.p, mac, BPROTO_MAC_LEN);

    /* The PING goes to the command queue tagged with the generation. */
    uint8_t *dst;
    CHECK_EQ(hs_rx_want(&SA0, &dst), BPROTO_HDR_LEN);
    CHECK_EQ(feed(&SA0, s_buf + na, np, 400, NULL), np);
    bcmd_t c;
    CHECK(bcmdq_pop(&L.cmdq, &c));
    CHECK_EQ(c.type, BPROTO_T_PING);
    CHECK_EQ(c.gen, 1);
    CHECK_EQ(c.len, 2);
    CHECK_EQ(L.cmd_pushed, 1);

    hs_reset(&SA0);
    CHECK_EQ(hs_state(&SA0), HS_IDLE);
    CHECK_EQ(want_gen(), 0);
}

static void test_hs_auth_disabled(void)
{
    setup_auth(false);
    hs_open(&SA0, 0, 1, "x");
    size_t n = mk_hello(s_buf, 1, 3);
    CHECK_EQ(feed(&SA0, s_buf, n, 0, NULL), n);
    expect_frame(&SA0, BPROTO_T_HELLO_ACK, 0);
    bproto_hello_ack_t a;
    CHECK_EQ(bproto_dec_hello_ack(F.p, F.len, &a), 0);
    CHECK_EQ(a.flags, 0);
    CHECK_EQ(a.version, 1);
    uint8_t junk[BPROTO_MAC_LEN];
    memset(junk, 0x5A, sizeof(junk));
    n = mk(s_buf, BPROTO_T_AUTH, 0, junk, sizeof(junk));
    CHECK_EQ(feed(&SA0, s_buf, n, 0, NULL), n);
    expect_frame(&SA0, BPROTO_T_AUTH_OK, 0);
    uint8_t zero[BPROTO_MAC_LEN] = { 0 };
    CHECK_MEM(F.p, zero, BPROTO_MAC_LEN);
    CHECK_EQ(hs_state(&SA0), HS_READY);
}

static void test_hs_version_mismatch(void)
{
    static const uint8_t ranges[2][2] = { { 2, 3 }, { 1, 0 } };   /* no overlap; min > max */
    for (int i = 0; i < 2; i++) {
        setup();
        hs_open(&SA0, 50, 1, "10.0.0.9");
        size_t n = mk_hello(s_buf, ranges[i][0], ranges[i][1]);
        CHECK_EQ(feed(&SA0, s_buf, n, 50, NULL), n);
        CHECK_EQ(hs_state(&SA0), HS_CLOSING);
        CHECK(hs_take_closing(&SA0));
        CHECK(!hs_take_closing(&SA0));
        uint8_t *dst;
        CHECK_EQ(hs_rx_want(&SA0, &dst), 0);
        CHECK_EQ(hs_next_deadline(&SA0, UINT64_MAX), 50 + CFG.c.close_linger_ms);
        if (i == 0) {
            expect_error(&SA0, BPROTO_UNSUPPORTED_VERSION, 60);
            bproto_error_t e;
            CHECK_EQ(bproto_dec_error(F.p, F.len, &e), 0);
            CHECK_EQ(e.detail, (BPROTO_VERSION_MIN << 8) | BPROTO_VERSION_MAX);
        }
        /* Linger deadline: graceful if the ERROR went out, abortive if not. */
        (void)hs_tick(&SA0, 50 + CFG.c.close_linger_ms - 1);
        CHECK_EQ(hs_close_request(&SA0, NULL), HS_CLOSE_NONE);
        (void)hs_tick(&SA0, 50 + CFG.c.close_linger_ms);
        const char *why = NULL;
        CHECK_EQ(hs_close_request(&SA0, &why), i == 0 ? HS_CLOSE_GRACEFUL : HS_CLOSE_ABORTIVE);
        CHECK(why != NULL && strcmp(why, "linger time over") == 0);
        CHECK_EQ(want_gen(), 0);
        hs_reset(&SA0);
        CHECK_EQ(hs_close_request(&SA0, NULL), HS_CLOSE_NONE);
    }
}

static void test_hs_auth_failure(void)
{
    setup();
    hs_open(&SA0, 0, 1, "10.0.0.3");
    size_t n = mk_hello(s_buf, 1, 1);
    CHECK_EQ(feed(&SA0, s_buf, n, 0, NULL), n);
    expect_frame(&SA0, BPROTO_T_HELLO_ACK, 0);
    uint8_t bad[BPROTO_MAC_LEN];
    memset(bad, 0, sizeof(bad));
    n = mk(s_buf, BPROTO_T_AUTH, 0, bad, sizeof(bad));
    CHECK_EQ(feed(&SA0, s_buf, n, 0, NULL), n);
    expect_error(&SA0, BPROTO_AUTH_FAILED, 0);
    CHECK_EQ(hs_state(&SA0), HS_CLOSING);
    CHECK_EQ(want_gen(), 0);
    CHECK_EQ(hs_gen(&SA0), 0);

    /* Short AUTH: UNEXPECTED_MESSAGE. */
    setup();
    hs_open(&SA0, 0, 1, "10.0.0.3");
    n = mk_hello(s_buf, 1, 1);
    (void)feed(&SA0, s_buf, n, 0, NULL);
    expect_frame(&SA0, BPROTO_T_HELLO_ACK, 0);
    n = mk(s_buf, BPROTO_T_AUTH, 0, bad, 31);
    CHECK_EQ(feed(&SA0, s_buf, n, 0, NULL), n);
    expect_error(&SA0, BPROTO_UNEXPECTED_MESSAGE, 0);
}

static void test_hs_bad_stream(void)
{
    /* Anything but HELLO first. */
    setup();
    hs_open(&SA0, 0, 1, "x");
    size_t n = mk(s_buf, BPROTO_T_DATA, 1, "abc", 3);
    CHECK_EQ(feed(&SA0, s_buf, n, 0, NULL), n);
    expect_error(&SA0, BPROTO_UNEXPECTED_MESSAGE, 0);

    /* Bad magic: fatal at the first wrong byte; rest not consumed. */
    setup();
    hs_open(&SA0, 0, 1, "x");
    static const uint8_t junk[] = { 'X', 'Y', 1, 0, 0, 0, 0, 0 };
    uint8_t *dst;
    CHECK(hs_rx_want(&SA0, &dst) > 0);
    memcpy(dst, junk, 1);
    CHECK_EQ(hs_rx_commit(&SA0, 1, 0), BPROTO_PS_ERROR);
    CHECK_EQ(hs_state(&SA0), HS_CLOSING);
    expect_error(&SA0, BPROTO_BAD_MAGIC, 0);
    CHECK_EQ(feed(&SA0, junk + 1, sizeof(junk) - 1, 0, NULL), 0);

    /* Header announcing more than 4096 bytes. */
    setup();
    hs_open(&SA0, 0, 1, "x");
    n = mk_hello(s_buf, 1, 1);
    s_buf[6] = 0x10;
    s_buf[7] = 0x01;   /* length 4097 */
    CHECK_EQ(feed(&SA0, s_buf, BPROTO_HDR_LEN, 0, NULL), BPROTO_HDR_LEN);
    expect_error(&SA0, BPROTO_FRAME_TOO_LARGE, 0);

    /* Handshake message after READY. */
    setup();
    (void)handshake(&SA0, 0, 1);
    n = mk_hello(s_buf, 1, 1);
    CHECK_EQ(feed(&SA0, s_buf, n, 0, NULL), n);
    expect_error(&SA0, BPROTO_UNEXPECTED_MESSAGE, 0);
    CHECK_EQ(want_gen(), 0);
}

static void test_hs_handshake_timeout(void)
{
    setup();
    hs_open(&SA0, 1000, 1, "x");
    uint64_t dl = 1000 + CFG.c.handshake_timeout_ms;
    CHECK_EQ(hs_next_deadline(&SA0, UINT64_MAX), dl);
    CHECK_EQ(hs_next_deadline(&SA0, 1500), 1500);
    size_t n = mk_hello(s_buf, 1, 1);
    (void)feed(&SA0, s_buf, n, 2000, NULL);   /* HELLO does not restart the timer */
    expect_frame(&SA0, BPROTO_T_HELLO_ACK, 2000);
    CHECK_EQ(hs_tick(&SA0, dl - 1), dl);
    CHECK_EQ(hs_state(&SA0), HS_AUTH);
    CHECK(!hs_tx_pending(&SA0));
    (void)hs_tick(&SA0, dl);
    CHECK_EQ(hs_state(&SA0), HS_CLOSING);
    CHECK(hs_take_closing(&SA0));
    expect_error(&SA0, BPROTO_HANDSHAKE_TIMEOUT, dl);
}

static void test_hs_idle_timeout(void)
{
    setup();
    uint32_t g = handshake(&SA0, 0, 1);
    uint64_t idle = (uint64_t)CFG.c.idle_timeout_s * 1000u;
    CHECK_EQ(hs_next_deadline(&SA0, UINT64_MAX), idle);
    /* Any frame counts as activity. */
    size_t n = mk(s_buf, BPROTO_T_PING, 0, NULL, 0);
    CHECK_EQ(feed(&SA0, s_buf, n, 10000, NULL), n);
    CHECK_EQ(hs_next_deadline(&SA0, UINT64_MAX), 10000 + idle);
    (void)hs_tick(&SA0, 10000 + idle - 1);
    CHECK_EQ(hs_state(&SA0), HS_READY);
    int posts = g_fbt.posts;
    (void)hs_tick(&SA0, 10000 + idle);
    CHECK_EQ(hs_state(&SA0), HS_CLOSING);
    expect_error(&SA0, BPROTO_IDLE_TIMEOUT, 10000 + idle);
    CHECK_EQ(want_gen(), 0);                /* released: the BT thread detaches */
    CHECK(g_fbt.posts > posts);
    (void)g;
}

static void test_hs_write_stall(void)
{
    setup();
    CFG.c.idle_timeout_s = 0;               /* only the write-stall timer runs */
    uint32_t g = handshake(&SA0, 0, 1);
    CHECK_EQ(hs_next_deadline(&SA0, UINT64_MAX), UINT64_MAX);
    bt_push(g, true, BPROTO_T_BRIDGE_READY, 0, "status", 6);
    hs_tx_fill(&SA0, 100);
    CHECK(hs_tx_pending(&SA0));
    uint64_t stall = CFG.c.write_stall_timeout_ms;
    CHECK_EQ(hs_next_deadline(&SA0, UINT64_MAX), 100 + stall);
    /* Partial progress restarts the timer. */
    hs_tx_consume(&SA0, 3, 5000);
    CHECK_EQ(hs_next_deadline(&SA0, UINT64_MAX), 5000 + stall);
    (void)hs_tick(&SA0, 100 + stall);
    CHECK_EQ(hs_close_request(&SA0, NULL), HS_CLOSE_NONE);
    (void)hs_tick(&SA0, 5000 + stall);
    const char *why = NULL;
    CHECK_EQ(hs_close_request(&SA0, &why), HS_CLOSE_ABORTIVE);
    CHECK(why != NULL && strcmp(why, "write stall") == 0);
    CHECK_EQ(hs_state(&SA0), HS_READY);     /* the carrier closes; then hs_reset */
    hs_reset(&SA0);
    CHECK_EQ(want_gen(), 0);
}

static void test_hs_backpressure_h2b(void)
{
    setup();
    uint32_t g = handshake(&SA0, 0, 1);
    blink_lock(&L);
    L.h2b_session = 7;
    L.h2b_gen = g;
    blink_unlock(&L);

    uint8_t payload[300], got[300];
    for (int i = 0; i < 300; i++) {
        payload[i] = (uint8_t)(i * 7 + 3);
    }
    size_t nd = mk(s_buf, BPROTO_T_DATA, 7, payload, sizeof(payload));
    size_t np = mk(s_buf + nd, BPROTO_T_PING, 0, NULL, 0);
    bool paused = false;
    /* The whole DATA frame is taken, 256 bytes fit: reading pauses; the PING
       behind it is not consumed. */
    CHECK_EQ(feed(&SA0, s_buf, nd + np, 1000, &paused), nd);
    CHECK(paused);
    CHECK(hs_rx_paused(&SA0));
    CHECK_EQ(bring_used(&L.h2b), H2B_CAP);
    CHECK(L.net_wait_h2b);
    uint8_t *dst;
    CHECK_EQ(hs_rx_want(&SA0, &dst), 0);
    /* No idle timeout while paused. */
    CHECK_EQ(hs_next_deadline(&SA0, 123456789), 123456789);
    (void)hs_tick(&SA0, 1000 + 60000);
    CHECK_EQ(hs_state(&SA0), HS_READY);

    /* Nothing changed: polling keeps it paused. */
    hs_poll(&SA0, 1100);
    CHECK(hs_rx_paused(&SA0));

    /* BT thread sends 100 bytes; the next poll delivers the rest. */
    size_t ngot = 0;
    blink_lock(&L);
    while (ngot < 100) {
        const uint8_t *p;
        uint32_t k = bring_peek(&L.h2b, &p);
        if (k > 100 - ngot) {
            k = (uint32_t)(100 - ngot);
        }
        memcpy(got + ngot, p, k);
        bring_consume(&L.h2b, k);
        ngot += k;
    }
    L.net_wait_h2b = false;
    blink_unlock(&L);
    hs_poll(&SA0, 2000);
    CHECK(!hs_rx_paused(&SA0));
    CHECK_EQ(bring_used(&L.h2b), 200);
    blink_lock(&L);
    while (bring_used(&L.h2b) > 0) {
        const uint8_t *p;
        uint32_t k = bring_peek(&L.h2b, &p);
        memcpy(got + ngot, p, k);
        bring_consume(&L.h2b, k);
        ngot += k;
    }
    blink_unlock(&L);
    CHECK_EQ(ngot, 300);
    CHECK_MEM(got, payload, 300);
    /* Idle timer restarted at the delivery; the PING is read now. */
    CHECK_EQ(hs_next_deadline(&SA0, UINT64_MAX), 2000 + (uint64_t)CFG.c.idle_timeout_s * 1000u);
    CHECK_EQ(feed(&SA0, s_buf + nd, np, 2100, &paused), np);
    CHECK(!paused);
    CHECK_EQ(L.cmd_pushed, 1);

    /* DATA for another RFCOMM session id: dropped and counted, no pause. */
    nd = mk(s_buf, BPROTO_T_DATA, 8, payload, 50);
    CHECK_EQ(feed(&SA0, s_buf, nd, 2200, &paused), nd);
    CHECK(!paused);
    CHECK_EQ(L.dropped_bytes, 50);
    CHECK_EQ(bring_used(&L.h2b), 0);
}

static void test_hs_backpressure_cmdq(void)
{
    setup();
    (void)handshake(&SA0, 0, 1);
    size_t off = 0;
    for (int i = 0; i < 6; i++) {
        off += mk(s_buf + off, BPROTO_T_PING, 0, NULL, 0);
    }
    bool paused = false;
    /* 4 fit into the queue, the 5th waits in the parser, the 6th stays out. */
    CHECK_EQ(feed(&SA0, s_buf, off, 100, &paused), 5 * BPROTO_HDR_LEN);
    CHECK(paused);
    CHECK_EQ(L.cmd_pushed, CMDQ_CAP);
    CHECK(L.net_wait_cmd);
    bcmd_t c;
    CHECK(bcmdq_pop(&L.cmdq, &c));
    hs_poll(&SA0, 200);
    CHECK(!hs_rx_paused(&SA0));
    CHECK_EQ(L.cmd_pushed, CMDQ_CAP + 1);
    /* The queue is full again: the 6th is taken into the parser and waits. */
    CHECK_EQ(feed(&SA0, s_buf + 5 * BPROTO_HDR_LEN, BPROTO_HDR_LEN, 300, &paused), BPROTO_HDR_LEN);
    CHECK(paused);
    CHECK_EQ(L.cmd_pushed, CMDQ_CAP + 1);
}

static void test_hs_tx_fill(void)
{
    setup();
    uint32_t g = handshake(&SA0, 0, 1);

    /* b2h not (yet) attached to this generation: nothing is taken. */
    bt_push(g + 1, true, BPROTO_T_BRIDGE_READY, 0, "x", 1);
    hs_tx_fill(&SA0, 10);
    CHECK(!hs_tx_pending(&SA0));
    CHECK(L.net_wait_b2h);

    /* Attached: whole frames, in order, as long as they fit. */
    static uint8_t big[1024];
    memset(big, 0xAB, sizeof(big));
    bt_push(g, true, BPROTO_T_BRIDGE_READY, 0, "status", 6);
    bt_push(g, false, BPROTO_T_DATA, 3, big, sizeof(big));
    bt_push(g, false, BPROTO_T_DATA, 3, big, sizeof(big));
    L.net_wait_b2h = false;
    L.credit_starved = true;
    int posts = g_fbt.posts;
    hs_tx_fill(&SA0, 20);
    CHECK(!L.credit_starved);
    CHECK_EQ(g_fbt.posts, posts + 1);
    CHECK(!L.net_wait_b2h);                 /* more queued */
    const uint8_t *p;
    CHECK_EQ(hs_tx_peek(&SA0, &p), 8 + 6 + 8 + 1024);
    expect_frame(&SA0, BPROTO_T_BRIDGE_READY, 30);
    expect_frame(&SA0, BPROTO_T_DATA, 30);
    CHECK_EQ(F.len, 1024);
    hs_tx_fill(&SA0, 40);
    expect_frame(&SA0, BPROTO_T_DATA, 40);
    hs_tx_fill(&SA0, 50);
    CHECK(!hs_tx_pending(&SA0));
    CHECK(L.net_wait_b2h);                  /* empty: the next push wakes us */
}

static void test_hs_preempt_cross_carrier(void)
{
    setup();
    uint32_t ga = handshake(&SA0, 0, 1);
    CHECK_EQ(ga, 1);
    CHECK_EQ(s_wakes[0] + s_wakes[1], 0);

    /* Carrier B authenticates: it becomes the host, carrier A is woken. */
    uint32_t gb = handshake(&SB, 10, 1);
    CHECK_EQ(gb, 2);
    CHECK_EQ(want_gen(), 2);
    CHECK_EQ(L.want_carrier, 1);
    CHECK_EQ(s_wakes[0], 1);
    CHECK_EQ(s_wakes[1], 0);

    /* A has not polled yet, but from the claim on nothing it sends is
       queued: the PING is dropped and A ends at once (claim point). */
    CHECK_EQ(hs_state(&SA0), HS_READY);
    size_t n = mk(s_buf, BPROTO_T_PING, 0, NULL, 0);
    CHECK_EQ(feed(&SA0, s_buf, n, 20, NULL), n);
    bcmd_t c;
    CHECK(!bcmdq_pop(&L.cmdq, &c));
    CHECK_EQ(L.cmd_pushed, 0);
    CHECK_EQ(hs_state(&SA0), HS_CLOSING);
    CHECK(hs_take_closing(&SA0));
    expect_error(&SA0, BPROTO_SESSION_REPLACED, 20);
    hs_poll(&SA0, 30);                      /* CLOSING: nothing more */
    CHECK(!hs_tx_pending(&SA0));
    CHECK_EQ(want_gen(), gb);               /* the loser does not clobber the winner */
    hs_reset(&SA0);
    CHECK_EQ(want_gen(), gb);

    /* And back: A pre-empts B. */
    uint32_t ga2 = handshake(&SA1, 40, 2);
    CHECK_EQ(ga2, 3);
    CHECK_EQ(L.want_carrier, 0);
    CHECK_EQ(s_wakes[1], 1);
    CHECK_EQ(s_wakes[0], 1);
    hs_poll(&SB, 50);
    expect_error(&SB, BPROTO_SESSION_REPLACED, 50);
    hs_reset(&SB);
    CHECK_EQ(want_gen(), ga2);
    hs_reset(&SA1);
    CHECK_EQ(want_gen(), 0);
}

static void test_hs_preempt_same_carrier(void)
{
    setup();
    uint32_t g1 = handshake(&SA0, 0, 1);
    hs_open(&SA1, 10, 2, "10.0.0.4");
    CHECK(hs_handshaking(&SA1));
    CHECK_EQ(hs_state(&SA0), HS_READY);     /* a handshake does not disturb the host */
    uint32_t g2 = handshake(&SA1, 10, 2);
    CHECK(g2 > g1);
    /* Ended in the same step, without a wake-up. */
    CHECK_EQ(hs_state(&SA0), HS_CLOSING);
    CHECK(hs_take_closing(&SA0));
    expect_error(&SA0, BPROTO_SESSION_REPLACED, 10);
    CHECK_EQ(s_wakes[0] + s_wakes[1], 0);
    CHECK_EQ(want_gen(), g2);
    hs_poll(&SA1, 20);
    CHECK_EQ(hs_state(&SA1), HS_READY);
}

static void test_hs_kill(void)
{
    setup();
    uint32_t g = handshake(&SA0, 0, 1);
    blink_lock(&L);
    L.kill_gen = g;
    L.kill_code = BPROTO_SLOW_CONSUMER;
    blink_unlock(&L);
    hs_poll(&SA0, 100);
    CHECK_EQ(hs_state(&SA0), HS_CLOSING);
    expect_error(&SA0, BPROTO_SLOW_CONSUMER, 100);
    CHECK_EQ(L.kill_gen, 0);
    CHECK_EQ(want_gen(), 0);
}

/* Kill / pre-emption while a DATA frame is paused mid-way (h2b full): the
   remainder that never reaches h2b is counted in dropped_bytes; a paused
   command is not DATA and is not counted. */
static void test_hs_end_paused_data(void)
{
    static uint8_t payload[300];
    memset(payload, 0x42, sizeof(payload));

    /* kill */
    setup();
    uint32_t g = handshake(&SA0, 0, 1);
    blink_lock(&L);
    L.h2b_session = 7;
    L.h2b_gen = g;
    blink_unlock(&L);
    size_t n = mk(s_buf, BPROTO_T_DATA, 7, payload, sizeof(payload));
    bool paused = false;
    CHECK_EQ(feed(&SA0, s_buf, n, 10, &paused), n);
    CHECK(paused);
    CHECK_EQ(bring_used(&L.h2b), H2B_CAP);
    blink_lock(&L);
    L.kill_gen = g;
    L.kill_code = BPROTO_SLOW_CONSUMER;
    blink_unlock(&L);
    hs_poll(&SA0, 20);
    CHECK_EQ(L.dropped_bytes, sizeof(payload) - H2B_CAP);
    CHECK_EQ(hs_state(&SA0), HS_CLOSING);
    expect_error(&SA0, BPROTO_SLOW_CONSUMER, 20);

    /* pre-emption by another carrier */
    setup();
    g = handshake(&SA0, 0, 1);
    blink_lock(&L);
    L.h2b_session = 7;
    L.h2b_gen = g;
    blink_unlock(&L);
    n = mk(s_buf, BPROTO_T_DATA, 7, payload, sizeof(payload));   /* handshake() reuses s_buf */
    CHECK_EQ(feed(&SA0, s_buf, n, 10, &paused), n);
    CHECK(paused);
    (void)handshake(&SB, 20, 1);
    CHECK_EQ(hs_state(&SA0), HS_READY);
    hs_poll(&SA0, 30);
    CHECK_EQ(L.dropped_bytes, sizeof(payload) - H2B_CAP);
    CHECK_EQ(hs_state(&SA0), HS_CLOSING);
    expect_error(&SA0, BPROTO_SESSION_REPLACED, 30);

    /* a paused command is not counted */
    setup();
    g = handshake(&SA0, 0, 1);
    size_t off = 0;
    for (unsigned i = 0; i <= CMDQ_CAP; i++) {
        off += mk(s_buf + off, BPROTO_T_PING, 0, NULL, 0);
    }
    CHECK_EQ(feed(&SA0, s_buf, off, 10, &paused), off);
    CHECK(paused);
    blink_lock(&L);
    L.kill_gen = g;
    L.kill_code = BPROTO_SLOW_CONSUMER;
    blink_unlock(&L);
    hs_poll(&SA0, 20);
    CHECK_EQ(L.dropped_bytes, 0);
    CHECK_EQ(hs_state(&SA0), HS_CLOSING);
}

static void test_hs_half_close(void)
{
    setup();
    uint32_t g = handshake(&SA0, 0, 1);
    size_t n = mk(s_buf, BPROTO_T_PING, 0, "p", 1);
    CHECK_EQ(feed(&SA0, s_buf, n, 500, NULL), n);
    hs_peer_finished(&SA0, 1000);
    CHECK(hs_peer_eof(&SA0));
    CHECK_EQ(hs_next_deadline(&SA0, UINT64_MAX), 1000 + CFG.c.close_linger_ms);

    /* PING not answered yet: keep waiting (and ask to be woken). */
    (void)hs_tick(&SA0, 1100);
    CHECK_EQ(hs_close_request(&SA0, NULL), HS_CLOSE_NONE);
    CHECK(L.net_wait_cmd_done);

    /* BT thread answers. */
    bcmd_t c;
    CHECK(bcmdq_pop(&L.cmdq, &c));
    bt_push(g, true, BPROTO_T_PONG, 0, "p", 1);
    L.cmd_done = L.cmd_pushed;
    L.net_wait_cmd_done = false;
    (void)hs_tick(&SA0, 1200);              /* PONG still queued */
    CHECK_EQ(hs_close_request(&SA0, NULL), HS_CLOSE_NONE);
    hs_tx_fill(&SA0, 1200);
    (void)hs_tick(&SA0, 1200);              /* PONG not sent yet */
    CHECK_EQ(hs_close_request(&SA0, NULL), HS_CLOSE_NONE);
    expect_frame(&SA0, BPROTO_T_PONG, 1300);
    (void)hs_tick(&SA0, 1300);
    const char *why = NULL;
    CHECK_EQ(hs_close_request(&SA0, &why), HS_CLOSE_GRACEFUL);
    CHECK(why != NULL && strcmp(why, "peer closed, pending output delivered") == 0);
    hs_reset(&SA0);
    CHECK_EQ(want_gen(), 0);

    /* Output that cannot be delivered: abortive at the linger deadline; no
       idle timeout meanwhile. */
    g = handshake(&SA0, 5000, 2);
    bt_push(g, true, BPROTO_T_BRIDGE_READY, 0, "s", 1);
    hs_tx_fill(&SA0, 5000);
    hs_peer_finished(&SA0, 5000);
    (void)hs_tick(&SA0, 5000 + CFG.c.close_linger_ms - 1);
    CHECK_EQ(hs_close_request(&SA0, NULL), HS_CLOSE_NONE);
    (void)hs_tick(&SA0, 5000 + CFG.c.close_linger_ms);
    CHECK_EQ(hs_close_request(&SA0, &why), HS_CLOSE_ABORTIVE);
    CHECK(why != NULL && strcmp(why, "peer closed, linger time over") == 0);
}

static void test_hs_host_error(void)
{
    setup();
    (void)handshake(&SA0, 0, 1);
    bproto_error_t e;
    uint8_t body[32];
    e.code = BPROTO_AUTH_FAILED;
    e.detail = 0;
    e.msg = (const uint8_t *)"bad bridge mac";
    e.msg_len = 14;
    size_t bl = bproto_enc_error(body, sizeof(body), &e);
    size_t n = mk(s_buf, BPROTO_T_ERROR, 0, body, bl);
    CHECK_EQ(feed(&SA0, s_buf, n, 100, NULL), n);
    CHECK_EQ(hs_state(&SA0), HS_CLOSING);
    CHECK(hs_take_closing(&SA0));
    CHECK(!hs_tx_pending(&SA0));            /* no ERROR in reply */
    CHECK_EQ(want_gen(), 0);
}

/* A fatal error while the TX buffer is full: the unsent frames are dropped,
   the ERROR frame still goes out and the session requests a close. */
static void test_hs_fatal_tx_full(void)
{
    setup();
    uint32_t g = handshake(&SA0, 0, 1);
    static uint8_t big[1024];
    memset(big, 0xCD, sizeof(big));
    bt_push(g, true, BPROTO_T_BRIDGE_READY, 0, "status", 6);
    bt_push(g, false, BPROTO_T_DATA, 3, big, sizeof(big));
    for (int i = 0; i < 8; i++) {
        bt_push(g, false, BPROTO_T_DATA, 3, big, 40);
    }
    for (int i = 0; i < 4; i++) {
        hs_tx_fill(&SA0, 10);   /* fills until the next frame no longer fits */
    }
    CHECK(hs_tx_pending(&SA0));
    CHECK_EQ(hs_state(&SA0), HS_READY);
    /* a handshake message after READY is fatal */
    size_t n = mk_hello(s_buf, 1, 1);
    CHECK_EQ(feed(&SA0, s_buf, n, 20, NULL), n);
    CHECK_EQ(hs_state(&SA0), HS_CLOSING);
    CHECK(hs_take_closing(&SA0));
    /* the first (and only) frame left is the ERROR: the unsent ones were dropped */
    expect_error(&SA0, BPROTO_UNEXPECTED_MESSAGE, 30);
    CHECK(!hs_tx_pending(&SA0));
    uint64_t t = 30 + CFG.c.close_linger_ms;
    (void)hs_tick(&SA0, t);
    CHECK(hs_close_request(&SA0, NULL) != HS_CLOSE_NONE);
}

void suite_session(void)
{
    g_test_name = "session";
    RUN(test_hs_handshake_partial);
    RUN(test_hs_auth_disabled);
    RUN(test_hs_version_mismatch);
    RUN(test_hs_auth_failure);
    RUN(test_hs_bad_stream);
    RUN(test_hs_handshake_timeout);
    RUN(test_hs_idle_timeout);
    RUN(test_hs_write_stall);
    RUN(test_hs_backpressure_h2b);
    RUN(test_hs_backpressure_cmdq);
    RUN(test_hs_tx_fill);
    RUN(test_hs_preempt_cross_carrier);
    RUN(test_hs_preempt_same_carrier);
    RUN(test_hs_kill);
    RUN(test_hs_end_paused_data);
    RUN(test_hs_half_close);
    RUN(test_hs_host_error);
    RUN(test_hs_fatal_tx_full);
}
