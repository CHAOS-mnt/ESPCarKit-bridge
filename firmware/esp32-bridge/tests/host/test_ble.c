/* BLE transport (ble_transport.c) with the REAL bridge_manager, the real
   link and host sessions, the fake Bluetooth Classic backend (fake_bt.c) and
   the fake BLE backend (fake_ble.c), which enforces the bt_le_port.h rules.
   The test plays the BT run loop (run(): on_post while posts are
   outstanding, the BLE module's can-send, optionally the phone's RFCOMM
   can-send), the LE central (fake_ble_*: writes in SDUs of any size, reads
   the byte stream the bridge sent) and, where needed, a TCP host (a second
   host_session on carrier BLINK_CARRIER_TCP, driven by hand as in
   test_carriers.c).  Time: an injected clock for bplat_now_ms() (the
   transport reads it itself) and g_fbt.now for the manager, advanced
   together in steps of one 100 ms tick (the device's tick period). */
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

#include "ble_transport.h"
#include "bridge.h"
#include "bridge_link.h"
#include "bridge_manager.h"
#include "bridge_proto.h"
#include "enc_host.h"
#include "fake_ble.h"
#include "fake_bt.h"
#include "host_platform.h"
#include "host_session.h"
#include "test_util.h"

#define PSK      "ble-test-psk"
#define H2B_CAP  256u
#define CMDQ_CAP 4u
#define RXBUF    BRIDGE_BLE_RX_BUFFER_DEFAULT
#define T0       1000000u
#define TICK_MS  100u
#define CAR_BLE  BLINK_CARRIER_BLE

static bridge_link_t L;
static bridge_rtcfg_t CFG;
static uint8_t s_b2h[8192];
static uint8_t s_h2b[H2B_CAP];
static bcmd_t s_cmds[CMDQ_CAP];
static bplat_mutex_t *s_mutex;
static int s_wake = -1;
static const bt_port_callbacks_t *cb;
static uint8_t s_ble_bufs[BLET_BUF_BYTES(RXBUF)];

/* TCP stand-in */
static hs_ctx_t XT;
static hs_session_t ST;
static uint8_t s_trx[HS_RX_BUF];
static uint8_t s_ttx[HS_TX_BUF];
static int s_wakes_t;

static uint64_t s_now;
static int s_posts_seen;
static bool s_auto_rfcomm;   /* run() lets the phone take RFCOMM data */
static size_t s_rd;          /* central's read position in g_fble.tx */

static const uint8_t PHONE[6] = { 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF };
static const uint8_t CNONCE[BPROTO_NONCE_LEN] = { 3, 1, 4, 1, 5, 9, 2, 6, 5, 3, 5, 8, 9, 7, 9, 3 };

typedef struct {
    uint8_t type;
    uint16_t id;
    uint16_t len;
    uint8_t p[BPROTO_MAX_PAYLOAD];
} bframe_t;

static bframe_t F;
static uint8_t s_buf[5 * BPROTO_MAX_FRAME];

/* ---- environment -------------------------------------------------------- */

static uint64_t clock_now(void) { return s_now; }
static void wake_t(bridge_link_t *l) { (void)l; s_wakes_t++; }

/* The BT run loop until nothing is pending. */
static bool run(void)
{
    for (int i = 0; i < 200000; i++) {
        if (g_fbt.posts != s_posts_seen) {
            s_posts_seen = g_fbt.posts;
            cb->on_post();
            continue;
        }
        if (fake_ble_pump()) {
            continue;
        }
        if (s_auto_rfcomm && fake_bt_pump_send()) {
            continue;
        }
        return true;
    }
    return false;
}

/* Let time pass, one tick at a time. */
static void advance(uint64_t ms)
{
    while (ms > 0) {
        uint64_t d = ms > TICK_MS ? TICK_MS : ms;
        s_now += d;
        g_fbt.now += (uint32_t)d;
        ms -= d;
        cb->on_tick();
        CHECK(run());
    }
}

static void setup_link(void)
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
    c.stats_log_interval_ms = 0;
    c.ble_enable = true;
    memset(&CFG, 0, sizeof(CFG));
    CFG.c = c;
    strcpy(CFG.name, "ESP32 Bridge");
    CFG.name_len = 12;
    CFG.c.bridge_name = CFG.name;
    memcpy(CFG.psk, PSK, strlen(PSK));
    CFG.psk_len = (uint8_t)strlen(PSK);

    fake_bt_reset();
    s_now = T0;
    g_host_now_hook = clock_now;
    bmgr_init(&L, &CFG);
    s_wakes_t = 0;
    hs_ctx_init(&XT, &L, &CFG, "tcpT", BLINK_CARRIER_TCP, wake_t);
    hs_init(&ST, &XT, s_trx, s_ttx);
    fake_ble_reset(RXBUF);
}

/* bridge_init() order: carriers registered, then the bt_port callbacks. */
static void setup(void)
{
    setup_link();
    CHECK_EQ(blet_init(&L, &CFG, s_ble_bufs), 0);
    bt_port_set_callbacks(bmgr_callbacks());
    cb = bmgr_callbacks();
    cb->on_state(BT_PORT_WORKING);
    s_posts_seen = 0;
    s_auto_rfcomm = true;
    s_rd = 0;
    CHECK(run());
}

static blet_debug_t dbg(void)
{
    blet_debug_t d;
    blet_get_debug(&d);
    return d;
}

static uint32_t want_gen(void)
{
    blink_lock(&L);
    uint32_t g = L.want_gen;
    blink_unlock(&L);
    return g;
}

static uint32_t h2b_used(void)
{
    blink_lock(&L);
    uint32_t u = bring_used(&L.h2b);
    blink_unlock(&L);
    return u;
}

/* ---- frames ------------------------------------------------------------- */

static size_t mk(uint8_t *out, uint8_t type, uint16_t id, const void *p, size_t len)
{
    return bproto_frame(out, BPROTO_MAX_FRAME, type, id, (const uint8_t *)p, len);
}

static uint8_t s_hello_flags;   /* HELLO.flags of mk_hello (§4.6 tests set ENCRYPTION) */

static size_t mk_hello(uint8_t *out)
{
    bproto_hello_t h;
    uint8_t body[64];
    h.min_version = 1;
    h.max_version = 1;
    memcpy(h.client_nonce, CNONCE, BPROTO_NONCE_LEN);
    h.name = (const uint8_t *)"central";
    h.name_len = 7;
    h.flags = s_hello_flags;
    return mk(out, BPROTO_T_HELLO, 0, body, bproto_enc_hello(body, sizeof(body), &h));
}

static void mac_for(bool host, const uint8_t sn[BPROTO_NONCE_LEN], uint8_t mac[BPROTO_MAC_LEN])
{
    uint8_t msg[44];
    size_t ml = bproto_auth_msg(msg, host, CNONCE, sn);
    CHECK_EQ(bplat_hmac_sha256((const uint8_t *)PSK, strlen(PSK), msg, ml, mac), 0);
}

static void report_type(bool got, uint8_t type)
{
    if (got && F.type != type) {
        fprintf(stderr, "  expected %s, got %s\n", bproto_type_name(type), bproto_type_name(F.type));
    }
}

/* ---- the LE central ------------------------------------------------------ */

/* Next whole frame of the stream the bridge sent over BLE. */
static bool ble_take(bframe_t *f)
{
    size_t avail = g_fble.tx_len - s_rd;
    if (avail < BPROTO_HDR_LEN) {
        return false;
    }
    const uint8_t *p = g_fble.tx + s_rd;
    CHECK(p[0] == BPROTO_MAGIC0 && p[1] == BPROTO_MAGIC1);
    uint16_t len = bproto_get_u16(p + 6);
    if (avail < BPROTO_HDR_LEN + (size_t)len) {
        return false;
    }
    f->type = p[2];
    f->id = bproto_get_u16(p + 4);
    f->len = len;
    memcpy(f->p, p + BPROTO_HDR_LEN, len);
    s_rd += BPROTO_HDR_LEN + (size_t)len;
    return true;
}

static void ble_expect(uint8_t type)
{
    bool got = ble_take(&F);
    CHECK(got);
    report_type(got, type);
    CHECK_EQ(F.type, type);
}

static void ble_expect_error(uint16_t code)
{
    ble_expect(BPROTO_T_ERROR);
    bproto_error_t e;
    CHECK_EQ(bproto_dec_error(F.p, F.len, &e), 0);
    CHECK_EQ(e.code, code);
}

static void ble_expect_nothing(void)
{
    bool got = ble_take(&F);
    if (got) {
        fprintf(stderr, "  unexpected frame %s\n", bproto_type_name(F.type));
    }
    CHECK(!got);
}

/* The central writes n bytes in SDUs of at most `sdu` bytes, as far as the
   window lets it, running the loop in between.  Returns the bytes written. */
static size_t ble_write(const uint8_t *p, size_t n, size_t sdu)
{
    size_t off = 0;
    while (off < n) {
        size_t k = fake_ble_write(p + off, n - off, sdu);
        CHECK(run());
        if (k == 0) {
            break;
        }
        off += k;
    }
    return off;
}

static void expect_clean_ready_payload(void)
{
    bproto_status_t st;
    CHECK_EQ(bproto_dec_status(F.p, F.len, &st), 0);
    CHECK_EQ(st.session_id, 0);
    CHECK_EQ(st.flags & (BPROTO_SF_RFCOMM_OPEN | BPROTO_SF_CONNECTING), 0);
}

/* LE link + channel, HELLO / AUTH in SDUs of `sdu` bytes, BRIDGE_READY.
   Returns the host generation. */
static uint32_t ble_host(uint16_t max_send, size_t sdu)
{
    fake_ble_connect();
    fake_ble_open(max_send, max_send);
    CHECK(run());
    CHECK_EQ(dbg().session, HS_HELLO);
    size_t n = mk_hello(s_buf);
    CHECK_EQ(ble_write(s_buf, n, sdu), n);
    ble_expect(BPROTO_T_HELLO_ACK);
    bproto_hello_ack_t a;
    CHECK_EQ(bproto_dec_hello_ack(F.p, F.len, &a), 0);
    CHECK(a.flags & BPROTO_HELLO_ACK_AUTH_REQUIRED);
    uint8_t mac[BPROTO_MAC_LEN];
    mac_for(true, a.server_nonce, mac);
    n = mk(s_buf, BPROTO_T_AUTH, 0, mac, sizeof(mac));
    CHECK_EQ(ble_write(s_buf, n, sdu), n);
    ble_expect(BPROTO_T_AUTH_OK);
    mac_for(false, a.server_nonce, mac);
    CHECK_MEM(F.p, mac, BPROTO_MAC_LEN);
    ble_expect(BPROTO_T_BRIDGE_READY);
    expect_clean_ready_payload();
    CHECK_EQ(dbg().session, HS_READY);
    CHECK_EQ(L.want_carrier, CAR_BLE);
    return want_gen();
}

/* Incoming RFCOMM channel; the BLE host takes RFCOMM_OPENED.  Returns the
   session id. */
static uint16_t open_rfcomm(void)
{
    CHECK(cb->on_rfcomm_incoming(PHONE, 1));
    cb->on_rfcomm_opened(PHONE, 1, 300, false, 4);
    CHECK(run());
    ble_expect(BPROTO_T_RFCOMM_OPENED);
    bproto_rfcomm_opened_t o;
    CHECK_EQ(bproto_dec_rfcomm_opened(F.p, F.len, &o), 0);
    CHECK(o.session_id != 0);
    return o.session_id;
}

/* ---- the TCP stand-in ----------------------------------------------------- */

static bool hs_take_frame(hs_session_t *s, bframe_t *f)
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
    hs_tx_consume(s, BPROTO_HDR_LEN + (size_t)len, s_now);
    return true;
}

static void tcp_expect(uint8_t type)
{
    bool got = hs_take_frame(&ST, &F);
    CHECK(got);
    report_type(got, type);
    CHECK_EQ(F.type, type);
}

static void drive_t(void)
{
    hs_poll(&ST, s_now);
    hs_tx_fill(&ST, s_now);
}

/* HELLO + AUTH on the TCP stand-in (claims the host); no BT loop. */
static uint32_t tcp_handshake(uint32_t serial)
{
    hs_open(&ST, s_now, serial, "10.0.0.9");
    size_t n = mk_hello(s_buf);
    CHECK_EQ(hs_rx_feed(&ST, s_buf, n, s_now, NULL), n);
    tcp_expect(BPROTO_T_HELLO_ACK);
    bproto_hello_ack_t a;
    CHECK_EQ(bproto_dec_hello_ack(F.p, F.len, &a), 0);
    uint8_t mac[BPROTO_MAC_LEN];
    mac_for(true, a.server_nonce, mac);
    n = mk(s_buf, BPROTO_T_AUTH, 0, mac, sizeof(mac));
    CHECK_EQ(hs_rx_feed(&ST, s_buf, n, s_now, NULL), n);
    tcp_expect(BPROTO_T_AUTH_OK);
    CHECK_EQ(hs_state(&ST), HS_READY);
    return hs_gen(&ST);
}

/* ---- tests -------------------------------------------------------------- */

/* Start-up, full handshake over BLE with frames split across SDUs (both
   directions), several frames in one SDU, commands answered in order. */
static void test_ble_handshake_commands(void)
{
    setup();
    CHECK_EQ(g_fble.start_calls, 1);
    CHECK_EQ(g_fble.ver_min, BPROTO_VERSION_MIN);
    CHECK_EQ(g_fble.ver_max, BPROTO_VERSION_MAX);
    CHECK_EQ(g_fble.last_reported, RXBUF);      /* initial window = the whole buffer */
    CHECK(L.bt_carriers & BLINK_BIT(CAR_BLE));
    CHECK(blet_started());

    uint32_t g = ble_host(20, 7);               /* HELLO / AUTH in 7-byte SDUs, replies in <= 20 */
    CHECK(g != 0);
    CHECK(g_fble.max_sdu <= 20);
    CHECK(g_fble.nsdus >= 8);                   /* every reply needed several SDUs */

    /* Three frames in one SDU. */
    size_t n = mk(s_buf, BPROTO_T_PING, 0, "ab", 2);
    n += mk(s_buf + n, BPROTO_T_GET_STATUS, 41, NULL, 0);
    n += mk(s_buf + n, BPROTO_T_PING, 0, NULL, 0);
    CHECK(n <= BT_LE_PORT_RX_MTU);
    CHECK_EQ(ble_write(s_buf, n, n), n);
    ble_expect(BPROTO_T_PONG);
    CHECK_EQ(F.len, 2);
    CHECK_MEM(F.p, "ab", 2);
    ble_expect(BPROTO_T_RESPONSE);
    CHECK_EQ(F.id, 41);
    CHECK_EQ(bproto_get_u16(F.p), BPROTO_OK);
    ble_expect(BPROTO_T_PONG);
    CHECK_EQ(F.len, 0);
    ble_expect_nothing();

    /* A frame split across SDUs that also carry the start of the next one. */
    n = mk(s_buf, BPROTO_T_PING, 0, "0123456789abcdef", 16);
    n += mk(s_buf + n, BPROTO_T_GET_STATUS, 42, NULL, 0);
    CHECK_EQ(ble_write(s_buf, n, 5), n);
    ble_expect(BPROTO_T_PONG);
    CHECK_EQ(F.len, 16);
    ble_expect(BPROTO_T_RESPONSE);
    CHECK_EQ(F.id, 42);
    ble_expect_nothing();

    blet_debug_t d = dbg();
    CHECK_EQ(d.session, HS_READY);
    CHECK_EQ(d.ch, BLET_CH_OPEN);
    CHECK_EQ(d.rx_buffered, 0);
    CHECK_EQ(d.rx_reported, RXBUF);
    CHECK_EQ(g_fble.space, RXBUF);
    CHECK_EQ(g_fble.close_calls + g_fble.abort_calls, 0);
    CHECK_EQ(g_fble.violations, 0);
}

/* Wrong MAC: ERROR(AUTH_FAILED) is sent completely, then a graceful close;
   the next channel works. */
static void test_ble_auth_failure(void)
{
    setup();
    fake_ble_connect();
    fake_ble_open(32, 32);
    CHECK(run());
    size_t n = mk_hello(s_buf);
    CHECK_EQ(ble_write(s_buf, n, 100), n);
    ble_expect(BPROTO_T_HELLO_ACK);
    uint8_t bad[BPROTO_MAC_LEN];
    memset(bad, 0x5A, sizeof(bad));
    n = mk(s_buf, BPROTO_T_AUTH, 0, bad, sizeof(bad));
    CHECK_EQ(ble_write(s_buf, n, 100), n);
    ble_expect_error(BPROTO_AUTH_FAILED);
    ble_expect_nothing();
    CHECK_EQ(g_fble.close_calls, 1);
    CHECK_EQ(g_fble.abort_calls, 0);
    CHECK_EQ(g_fble.tx_len_at_close, g_fble.tx_len);   /* closed only after the ERROR was handed over */
    CHECK_EQ(want_gen(), 0);
    blet_debug_t d = dbg();
    CHECK_EQ(d.ch, BLET_CH_CLOSING);
    CHECK_EQ(d.session, HS_IDLE);

    /* Data after the close request is the module's business (discarded). */
    CHECK_EQ(fake_ble_write(s_buf, 10, 10), 10);
    CHECK_EQ(g_fble.rx_after_close, 10);
    fake_ble_finish_local_close();
    CHECK(run());
    d = dbg();
    CHECK_EQ(d.ch, BLET_CH_NONE);
    CHECK_EQ(d.rx_reported, RXBUF);

    CHECK(ble_host(64, 64) != 0);
    CHECK_EQ(g_fble.violations, 0);
}

/* The handshake timeout (5 s) starts when the channel opens, not when the
   LE link comes up, and is not restarted by HELLO. */
static void test_ble_handshake_timeout(void)
{
    setup();
    fake_ble_connect();
    advance(3000);                              /* link without channel: the backend's 10 s, not ours */
    CHECK_EQ(g_fble.close_calls + g_fble.abort_calls, 0);
    fake_ble_open(64, 64);
    CHECK(run());
    uint64_t opened = s_now;
    advance(2000);
    size_t n = mk_hello(s_buf);
    CHECK_EQ(ble_write(s_buf, n, 64), n);
    ble_expect(BPROTO_T_HELLO_ACK);
    advance(2900);
    ble_expect_nothing();
    CHECK_EQ(dbg().session, HS_AUTH);
    CHECK_EQ(g_fble.close_calls, 0);
    advance(100);
    CHECK_EQ(s_now - opened, 5000);
    ble_expect_error(BPROTO_HANDSHAKE_TIMEOUT);
    CHECK_EQ(g_fble.close_calls, 1);
    CHECK_EQ(g_fble.abort_calls, 0);
    CHECK_EQ(dbg().session, HS_IDLE);
    CHECK_EQ(g_fble.violations, 0);
}

/* Idle timeout (15 s without a frame) in READY; any frame restarts it. */
static void test_ble_idle_timeout(void)
{
    setup();
    (void)ble_host(64, 64);
    advance(10000);
    size_t n = mk(s_buf, BPROTO_T_PING, 0, NULL, 0);
    CHECK_EQ(ble_write(s_buf, n, 64), n);
    ble_expect(BPROTO_T_PONG);
    advance(14900);
    ble_expect_nothing();
    CHECK_EQ(g_fble.close_calls, 0);
    CHECK_EQ(dbg().session, HS_READY);
    advance(100);
    ble_expect_error(BPROTO_IDLE_TIMEOUT);
    CHECK_EQ(g_fble.close_calls, 1);
    CHECK_EQ(g_fble.abort_calls, 0);
    CHECK_EQ(want_gen(), 0);
    bmgr_debug_t md;
    bmgr_get_debug(&md);
    CHECK_EQ(md.attached_gen, 0);
    CHECK_EQ(g_fble.violations, 0);
}

/* DATA in both directions with an RFCOMM session, frames split across
   SDUs, byte-exact. */
static void test_ble_data_both_ways(void)
{
    setup();
    (void)ble_host(100, 100);
    uint16_t sid = open_rfcomm();

    static uint8_t payload[3000];
    for (size_t i = 0; i < sizeof(payload); i++) {
        payload[i] = (uint8_t)(i * 31 + 7);
    }
    size_t n = mk(s_buf, BPROTO_T_DATA, sid, payload, sizeof(payload));
    CHECK_EQ(ble_write(s_buf, n, 200), n);
    CHECK(run());
    CHECK_EQ(g_fbt.sent_len, sizeof(payload));
    CHECK_MEM(g_fbt.sent, payload, sizeof(payload));

    /* Phone -> host: four RFCOMM packets (within the initial credits). */
    static uint8_t back[1000], got[1000];
    for (size_t i = 0; i < sizeof(back); i++) {
        back[i] = (uint8_t)(i * 17 + 3);
    }
    for (int k = 0; k < 4; k++) {
        cb->on_rfcomm_data(back + k * 250, 250);
        CHECK(run());
    }
    size_t ngot = 0;
    while (ble_take(&F)) {
        CHECK_EQ(F.type, BPROTO_T_DATA);
        CHECK_EQ(F.id, sid);
        if (ngot + F.len <= sizeof(got)) {
            memcpy(got + ngot, F.p, F.len);
        }
        ngot += F.len;
    }
    CHECK_EQ(ngot, sizeof(back));
    CHECK_MEM(got, back, sizeof(back));
    CHECK(g_fble.max_sdu <= 100);
    CHECK_EQ(L.dropped_bytes, 0);
    CHECK_EQ(g_fble.violations, 0);
}

/* Backpressure: the phone takes nothing, h2b fills, the session pauses mid
   DATA frame, the rest of the stream is held and the window shrinks to zero
   (the peer cannot send any more).  Once the phone reads again everything
   resumes exactly, byte for byte. */
static void test_ble_backpressure(void)
{
    setup();
    (void)ble_host(64, 64);
    uint16_t sid = open_rfcomm();
    s_auto_rfcomm = false;

    static uint8_t payload[4000];
    for (size_t i = 0; i < sizeof(payload); i++) {
        payload[i] = (uint8_t)(i * 7 + (i >> 8));
    }
    size_t n = 0;
    for (int k = 0; k < 4; k++) {
        n += mk(s_buf + n, BPROTO_T_DATA, sid, payload + k * 1000, 1000);
    }
    size_t w = ble_write(s_buf, n, BT_LE_PORT_RX_MTU);
    CHECK(w < n);
    blet_debug_t d = dbg();
    CHECK_EQ(d.session, HS_READY);
    CHECK_EQ(h2b_used(), H2B_CAP);
    CHECK(L.net_wait_h2b & BLINK_BIT(CAR_BLE));
    CHECK_EQ(d.rx_buffered, RXBUF);             /* everything it can hold ... */
    CHECK_EQ(d.rx_reported, 0);                 /* ... and the window is closed */
    CHECK_EQ(g_fble.space, 0);
    CHECK_EQ(fake_ble_write(s_buf + w, n - w, 100), 0);
    CHECK_EQ(w, (size_t)BPROTO_HDR_LEN + 1000 + RXBUF);   /* the paused frame (in the parser) + the buffer */
    advance(2000);                              /* no progress, no loss, no timeout */
    CHECK_EQ(dbg().rx_buffered, RXBUF);
    CHECK_EQ(dbg().session, HS_READY);
    ble_expect_nothing();

    s_auto_rfcomm = true;
    CHECK(run());
    w += ble_write(s_buf + w, n - w, BT_LE_PORT_RX_MTU);
    CHECK_EQ(w, n);
    CHECK(run());
    CHECK_EQ(g_fbt.sent_len, sizeof(payload));
    CHECK_MEM(g_fbt.sent, payload, sizeof(payload));
    d = dbg();
    CHECK_EQ(d.rx_buffered, 0);
    CHECK_EQ(d.rx_reported, RXBUF);
    CHECK_EQ(d.rx_discarded, 0);
    CHECK_EQ(L.dropped_bytes, 0);
    CHECK_EQ(g_fble.violations, 0);
}

/* The central never grants credits again: the SDU in flight never
   completes; 10 s after output became pending the session is aborted. */
static void test_ble_write_stall(void)
{
    setup();
    (void)ble_host(64, 64);
    g_fble.stall = true;
    size_t n = mk(s_buf, BPROTO_T_PING, 0, NULL, 0);
    CHECK_EQ(ble_write(s_buf, n, 64), n);
    ble_expect(BPROTO_T_PONG);                  /* handed over, stuck in flight */
    advance(1000);
    CHECK_EQ(ble_write(s_buf, n, 64), n);       /* this PONG cannot go out */
    ble_expect_nothing();
    advance(9900);
    CHECK_EQ(g_fble.abort_calls, 0);
    CHECK_EQ(dbg().session, HS_READY);
    advance(100);
    CHECK_EQ(g_fble.abort_calls, 1);
    CHECK_EQ(g_fble.close_calls, 0);
    CHECK_EQ(dbg().session, HS_IDLE);
    CHECK_EQ(dbg().ch, BLET_CH_CLOSING);
    CHECK_EQ(want_gen(), 0);
    fake_ble_finish_local_close();
    CHECK_EQ(dbg().ch, BLET_CH_NONE);
    CHECK_EQ(g_fble.violations, 0);
}

/* The central closes the channel mid-session: the host session ends and
   the RFCOMM session is closed (§9.3); a new channel works again. */
static void test_ble_channel_closed(void)
{
    setup();
    uint32_t g = ble_host(64, 64);
    (void)open_rfcomm();
    fake_ble_close(BT_LE_PORT_CLOSE_PEER, 0);
    blet_debug_t d = dbg();
    CHECK_EQ(d.session, HS_IDLE);
    CHECK_EQ(d.ch, BLET_CH_NONE);
    CHECK_EQ(want_gen(), 0);
    CHECK(run());
    CHECK_EQ(g_fbt.disconnect_calls, 1);
    bmgr_debug_t md;
    bmgr_get_debug(&md);
    CHECK_EQ(md.attached_gen, 0);
    CHECK_EQ(g_fble.close_calls + g_fble.abort_calls, 0);
    fake_ble_disconnect(0x13);

    cb->on_rfcomm_closed(false, 0);             /* the phone side confirms */
    CHECK(run());
    uint32_t g2 = ble_host(64, 64);
    CHECK(g2 > g);
    CHECK_EQ(g_fble.violations, 0);
}

/* The LE link is lost while the session is paused with buffered input:
   the buffer is discarded, the window reported in full again, RFCOMM is
   closed. */
static void test_ble_link_loss(void)
{
    setup();
    (void)ble_host(64, 64);
    uint16_t sid = open_rfcomm();
    s_auto_rfcomm = false;
    static uint8_t payload[1000];
    memset(payload, 0x3C, sizeof(payload));
    size_t n = 0;
    for (int k = 0; k < 3; k++) {
        n += mk(s_buf + n, BPROTO_T_DATA, sid, payload, sizeof(payload));
    }
    size_t w = ble_write(s_buf, n, BT_LE_PORT_RX_MTU);
    CHECK(w < n);
    CHECK_EQ(dbg().rx_buffered, RXBUF);

    fake_ble_disconnect(0x08);                  /* channel closed (LINK_LOST), then the link */
    blet_debug_t d = dbg();
    CHECK_EQ(d.session, HS_IDLE);
    CHECK_EQ(d.ch, BLET_CH_NONE);
    CHECK_EQ(d.rx_buffered, 0);
    CHECK_EQ(d.rx_discarded, RXBUF);
    CHECK_EQ(d.rx_reported, RXBUF);
    CHECK_EQ(g_fble.space, RXBUF);
    CHECK_EQ(want_gen(), 0);
    CHECK(run());
    CHECK_EQ(g_fbt.disconnect_calls, 1);
    CHECK_EQ(h2b_used(), 0);
    CHECK_EQ(g_fble.violations, 0);
}

/* A READY TCP session is pre-empted by a BLE session that authenticates. */
static void test_ble_preempts_tcp(void)
{
    setup();
    uint32_t gt = tcp_handshake(1);
    CHECK(run());
    drive_t();
    tcp_expect(BPROTO_T_BRIDGE_READY);
    drive_t();

    int w = s_wakes_t;
    uint32_t gb = ble_host(64, 64);             /* BRIDGE_READY, clean */
    CHECK(gb > gt);
    CHECK(s_wakes_t > w);                       /* TCP woken by the claim (and the attach) */
    drive_t();
    CHECK_EQ(hs_state(&ST), HS_CLOSING);
    CHECK(hs_take_closing(&ST));
    bool got = hs_take_frame(&ST, &F);
    CHECK(got);
    CHECK_EQ(F.type, BPROTO_T_ERROR);
    bproto_error_t e;
    CHECK_EQ(bproto_dec_error(F.p, F.len, &e), 0);
    CHECK_EQ(e.code, BPROTO_SESSION_REPLACED);
    hs_reset(&ST);
    CHECK_EQ(want_gen(), gb);
    bmgr_debug_t md;
    bmgr_get_debug(&md);
    CHECK_EQ(md.attached_gen, gb);
    CHECK_EQ(g_fble.violations, 0);
}

/* A READY BLE session (with RFCOMM open) is pre-empted by TCP: its service
   routine runs from the loop, ERROR(SESSION_REPLACED) goes out, then the
   channel is closed gracefully; RFCOMM is closed. */
static void test_tcp_preempts_ble(void)
{
    setup();
    uint32_t gb = ble_host(64, 64);
    (void)open_rfcomm();
    uint32_t gt = tcp_handshake(2);
    CHECK(gt > gb);
    CHECK(L.service_pending & BLINK_BIT(CAR_BLE));
    CHECK_EQ(dbg().session, HS_READY);          /* only marked, not called from the claim */
    CHECK(run());
    ble_expect_error(BPROTO_SESSION_REPLACED);
    ble_expect_nothing();
    CHECK_EQ(g_fble.close_calls, 1);
    CHECK_EQ(g_fble.abort_calls, 0);
    CHECK_EQ(dbg().session, HS_IDLE);
    CHECK_EQ(g_fbt.disconnect_calls, 1);
    CHECK_EQ(want_gen(), gt);
    drive_t();
    tcp_expect(BPROTO_T_BRIDGE_READY);
    fake_ble_finish_local_close();
    CHECK_EQ(want_gen(), gt);                   /* the closed channel does not touch the winner */
    CHECK_EQ(g_fble.violations, 0);
}

/* SLOW_CONSUMER: the central stops granting credits, RESPONSEs pile up
   until the manager kills the host; once credits come back the pending
   output and ERROR(SLOW_CONSUMER) go out and the channel is closed. */
static void test_ble_slow_consumer(void)
{
    setup();
    uint32_t g = ble_host(64, 64);
    g_fble.stall = true;
    for (int i = 0; i < 600 && dbg().session == HS_READY; i++) {
        size_t n = mk(s_buf, BPROTO_T_GET_STATUS, (uint16_t)(100 + i), NULL, 0);
        CHECK_EQ(ble_write(s_buf, n, 64), n);
    }
    CHECK_EQ(dbg().session, HS_CLOSING);
    bmgr_debug_t md;
    bmgr_get_debug(&md);
    CHECK_EQ(md.killed_gen, g);
    CHECK_EQ(md.attached_gen, 0);
    CHECK_EQ(want_gen(), 0);
    CHECK_EQ(L.kill_gen, 0);

    g_fble.stall = false;
    CHECK(run());
    bool any = false;
    while (ble_take(&F)) {
        any = true;
        if (F.type == BPROTO_T_ERROR) {
            break;
        }
        CHECK_EQ(F.type, BPROTO_T_RESPONSE);
    }
    CHECK(any);
    CHECK_EQ(F.type, BPROTO_T_ERROR);
    bproto_error_t e;
    CHECK_EQ(bproto_dec_error(F.p, F.len, &e), 0);
    CHECK_EQ(e.code, BPROTO_SLOW_CONSUMER);
    ble_expect_nothing();
    CHECK_EQ(g_fble.close_calls, 1);
    CHECK_EQ(g_fble.abort_calls, 0);
    CHECK_EQ(dbg().session, HS_IDLE);
    CHECK_EQ(g_fble.violations, 0);
}

/* The backend refuses to start (built without BLE): nothing is registered. */
static void test_ble_start_refused(void)
{
    setup_link();
    g_fble.start_rc = -1;
    CHECK_EQ(blet_init(&L, &CFG, s_ble_bufs), -1);
    CHECK_EQ(L.bt_carriers, 0);
    CHECK(!blet_started());
}

/* (a) The session pauses on a full command queue (4 slots) over BLE: the
   rest of the stream is held (window shrinks), nothing is lost, and once
   the manager drains the queue everything resumes in order. */
static void test_ble_cmdq_pause_resume(void)
{
    setup();
    (void)ble_host(64, 64);
    enum { NCMD = 10 };
    size_t n = 0;
    for (int i = 0; i < NCMD; i++) {
        n += mk(s_buf + n, BPROTO_T_GET_STATUS, (uint16_t)(200 + i), NULL, 0);
    }
    CHECK(n <= BT_LE_PORT_RX_MTU);
    CHECK_EQ(fake_ble_write(s_buf, n, n), n);   /* one SDU, the manager has not run */
    blet_debug_t d = dbg();
    CHECK_EQ(d.session, HS_READY);
    CHECK(d.rx_buffered > 0);                   /* paused: the rest is held ... */
    CHECK(d.rx_buffered < n);                   /* ... after the queue took its part */
    CHECK_EQ(d.rx_reported, RXBUF - d.rx_buffered);
    CHECK(L.net_wait_cmd & BLINK_BIT(CAR_BLE)); /* waiting for the manager to drain */
    CHECK_EQ(g_fble.space, RXBUF - d.rx_buffered);

    CHECK(run());                               /* manager drains, wakes the carrier, the rest is fed */
    for (int i = 0; i < NCMD; i++) {
        ble_expect(BPROTO_T_RESPONSE);
        CHECK_EQ(F.id, 200 + i);
        CHECK_EQ(bproto_get_u16(F.p), BPROTO_OK);
    }
    ble_expect_nothing();
    d = dbg();
    CHECK_EQ(d.session, HS_READY);
    CHECK_EQ(d.rx_buffered, 0);
    CHECK_EQ(d.rx_reported, RXBUF);
    CHECK_EQ(d.rx_discarded, 0);
    CHECK_EQ(L.net_wait_cmd & BLINK_BIT(CAR_BLE), 0);
    CHECK_EQ(g_fble.close_calls + g_fble.abort_calls, 0);
    CHECK_EQ(g_fble.violations, 0);
}

/* (b) The host sends ERROR: the session ends without a reply, the channel
   is closed gracefully, the host generation is released, a new channel works. */
static void test_ble_host_error(void)
{
    setup();
    (void)ble_host(64, 64);
    uint8_t body[16];
    bproto_error_t e = { .code = BPROTO_INTERNAL, .detail = 0, .msg = (const uint8_t *)"bye", .msg_len = 3 };
    size_t bl = bproto_enc_error(body, sizeof(body), &e);
    CHECK(bl > 0);
    size_t n = mk(s_buf, BPROTO_T_ERROR, 0, body, bl);
    CHECK_EQ(ble_write(s_buf, n, 64), n);
    ble_expect_nothing();                       /* no ERROR in reply */
    CHECK_EQ(g_fble.close_calls, 1);
    CHECK_EQ(g_fble.abort_calls, 0);
    CHECK_EQ(dbg().session, HS_IDLE);
    CHECK_EQ(dbg().ch, BLET_CH_CLOSING);
    CHECK_EQ(want_gen(), 0);
    fake_ble_finish_local_close();
    CHECK(run());
    CHECK_EQ(dbg().ch, BLET_CH_NONE);
    CHECK_EQ(dbg().rx_reported, RXBUF);
    CHECK(ble_host(64, 64) != 0);
    CHECK_EQ(g_fble.violations, 0);
}

/* (c) Bad magic: ERROR(BAD_MAGIC) goes out completely, then a graceful close;
   what the peer still sends is discarded. */
static void test_ble_bad_magic(void)
{
    setup();
    (void)ble_host(64, 64);
    uint8_t junk[BPROTO_HDR_LEN];
    memset(junk, 0x00, sizeof(junk));
    CHECK_EQ(ble_write(junk, sizeof(junk), sizeof(junk)), sizeof(junk));
    ble_expect_error(BPROTO_BAD_MAGIC);
    ble_expect_nothing();
    CHECK_EQ(g_fble.close_calls, 1);
    CHECK_EQ(g_fble.abort_calls, 0);
    CHECK_EQ(g_fble.tx_len_at_close, g_fble.tx_len);   /* closed only after the ERROR was handed over */
    CHECK_EQ(dbg().session, HS_IDLE);
    CHECK_EQ(dbg().ch, BLET_CH_CLOSING);
    CHECK_EQ(want_gen(), 0);
    CHECK_EQ(fake_ble_write(junk, sizeof(junk), sizeof(junk)), sizeof(junk));
    CHECK_EQ(g_fble.rx_after_close, sizeof(junk));
    fake_ble_finish_local_close();
    CHECK(run());
    CHECK_EQ(dbg().ch, BLET_CH_NONE);
    CHECK(ble_host(64, 64) != 0);
    CHECK_EQ(g_fble.violations, 0);
}

/* (d) The CLOSING linger (1 s) expires with a peer that never lets the ERROR
   out (max_send 8, so the ERROR needs several SDUs, and the first never
   completes): the transport aborts instead of closing gracefully. */
static void test_ble_closing_linger_abort(void)
{
    setup();
    (void)ble_host(8, 64);
    g_fble.stall = true;
    size_t before = g_fble.tx_len;
    uint8_t junk[BPROTO_HDR_LEN];
    memset(junk, 0x00, sizeof(junk));
    CHECK_EQ(ble_write(junk, sizeof(junk), sizeof(junk)), sizeof(junk));
    CHECK_EQ(g_fble.tx_len - before, 8);        /* only the first SDU of the ERROR left */
    CHECK_EQ(dbg().session, HS_CLOSING);        /* ERROR queued, mostly still pending */
    CHECK_EQ(g_fble.close_calls + g_fble.abort_calls, 0);
    advance(900);
    CHECK_EQ(g_fble.close_calls + g_fble.abort_calls, 0);
    CHECK_EQ(dbg().session, HS_CLOSING);
    advance(100);
    CHECK_EQ(g_fble.abort_calls, 1);
    CHECK_EQ(g_fble.close_calls, 0);
    CHECK_EQ(dbg().session, HS_IDLE);
    CHECK_EQ(dbg().ch, BLET_CH_CLOSING);
    CHECK_EQ(want_gen(), 0);
    g_fble.stall = false;
    fake_ble_finish_local_close();
    CHECK(run());
    CHECK_EQ(dbg().ch, BLET_CH_NONE);
    CHECK_EQ(g_fble.violations, 0);
}

/* (e) bt_le_port_send() fails inside on_can_send (BTstack refuses, nothing
   sent).  ble_transport.c does NOT retry: the failure ends the session
   abortively ("send failed"); the data of the failed call is not consumed
   twice and nothing partial reaches the stream.  A new channel starts a clean
   stream. */
static void test_ble_send_failure(void)
{
    setup();
    (void)ble_host(64, 64);
    size_t before = g_fble.tx_len;
    g_fble.send_fail_rc = 0x0C;                 /* ERROR_CODE_COMMAND_DISALLOWED */
    g_fble.send_fail_count = 1;
    size_t n = mk(s_buf, BPROTO_T_PING, 0, "xyz", 3);
    CHECK_EQ(ble_write(s_buf, n, 64), n);
    CHECK_EQ(g_fble.send_failed, 1);
    CHECK_EQ(g_fble.tx_len, before);            /* nothing was sent, nothing duplicated */
    ble_expect_nothing();
    CHECK_EQ(g_fble.abort_calls, 1);
    CHECK_EQ(g_fble.close_calls, 0);
    CHECK_EQ(dbg().session, HS_IDLE);
    CHECK_EQ(want_gen(), 0);
    fake_ble_finish_local_close();
    CHECK(run());
    CHECK_EQ(dbg().ch, BLET_CH_NONE);
    /* the next session's stream is exactly its own handshake */
    CHECK(ble_host(64, 64) != 0);
    ble_expect_nothing();
    CHECK_EQ(g_fble.violations, 0);
}

/* (f) bridge_init() with ble_enable = true: allocates the BLE buffer, wires
   the carrier (start, window, callbacks) and a complete handshake works over
   BLE.  bridge_init() runs once per process, so the disabled-path checks of
   test_ble_disabled run in a forked child first, and this test stays last. */
static void test_ble_bridge_init_enabled(void)
{
    bridge_config_t c;
    bridge_config_set_defaults(&c);
    c.psk = PSK;
    c.stats_log_interval_ms = 0;
    c.ble_enable = true;
    c.ble_rx_buffer = BRIDGE_BLE_RX_BUFFER_MIN + 100;   /* not the default: the size really is used */
    CHECK_EQ(bridge_config_validate(&c), 0);

    fake_bt_reset();
    s_now = T0;
    g_host_now_hook = clock_now;
    fake_ble_reset(c.ble_rx_buffer);
    CHECK_EQ(bridge_init(&c), 0);
    CHECK_EQ(g_fble.start_calls, 1);
    CHECK(g_fble.started);
    CHECK_EQ(g_fble.ver_min, BPROTO_VERSION_MIN);
    CHECK_EQ(g_fble.ver_max, BPROTO_VERSION_MAX);
    CHECK_EQ(g_fble.last_reported, c.ble_rx_buffer);
    CHECK(blet_started());
    CHECK_EQ(dbg().rx_capacity, c.ble_rx_buffer);
    CHECK(g_fbt.cb != NULL);
    cb = g_fbt.cb;
    cb->on_state(BT_PORT_WORKING);
    s_posts_seen = 0;
    s_auto_rfcomm = false;
    s_rd = 0;
    CHECK(run());

    fake_ble_connect();
    fake_ble_open(64, 64);
    CHECK(run());
    CHECK_EQ(dbg().session, HS_HELLO);
    size_t n = mk_hello(s_buf);
    CHECK_EQ(ble_write(s_buf, n, 9), n);        /* split SDUs: through the real rx buffer logic */
    ble_expect(BPROTO_T_HELLO_ACK);
    bproto_hello_ack_t a;
    CHECK_EQ(bproto_dec_hello_ack(F.p, F.len, &a), 0);
    uint8_t mac[BPROTO_MAC_LEN];
    mac_for(true, a.server_nonce, mac);
    n = mk(s_buf, BPROTO_T_AUTH, 0, mac, sizeof(mac));
    CHECK_EQ(ble_write(s_buf, n, 9), n);
    ble_expect(BPROTO_T_AUTH_OK);
    ble_expect(BPROTO_T_BRIDGE_READY);
    CHECK_EQ(dbg().session, HS_READY);
    n = mk(s_buf, BPROTO_T_PING, 0, "ok", 2);
    CHECK_EQ(ble_write(s_buf, n, n), n);
    ble_expect(BPROTO_T_PONG);
    CHECK_MEM(F.p, "ok", 2);
    CHECK_EQ(dbg().rx_reported, c.ble_rx_buffer);
    CHECK_EQ(g_fble.violations, 0);
}

/* bridge_init() with BLE disabled (the default) never touches the BLE
   backend; the BLE settings are validated only when enabled.  bridge_init()
   may run once per process, so this part runs in a forked child (the parent
   then runs test_ble_bridge_init_enabled). */
static void test_ble_disabled(void)
{
    bridge_config_t c;
    bridge_config_set_defaults(&c);
    CHECK(!c.ble_enable);
    CHECK_EQ(c.ble_rx_buffer, BRIDGE_BLE_RX_BUFFER_DEFAULT);
    c.psk = PSK;
    c.stats_log_interval_ms = 0;
    c.ble_rx_buffer = 0;                        /* ignored while disabled */
    CHECK_EQ(bridge_config_validate(&c), 0);
    c.ble_enable = true;
    CHECK_EQ(bridge_config_validate(&c), -1);
    c.ble_rx_buffer = BRIDGE_BLE_RX_BUFFER_MIN - 1;
    CHECK_EQ(bridge_config_validate(&c), -1);
    c.ble_rx_buffer = BRIDGE_BLE_RX_BUFFER_MAX + 1;
    CHECK_EQ(bridge_config_validate(&c), -1);
    c.ble_rx_buffer = BRIDGE_BLE_RX_BUFFER_MIN;
    CHECK_EQ(bridge_config_validate(&c), 0);

    pid_t pid;
    fflush(NULL);
    pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        int before = g_test_failures;
        c.ble_enable = false;
        fake_bt_reset();
        fake_ble_reset(0);
        CHECK(!blet_started());
        CHECK_EQ(bridge_init(&c), 0);
        CHECK_EQ(g_fble.start_calls, 0);
        CHECK_EQ(g_fble.set_space_calls, 0);
        CHECK(!blet_started());
        /* The manager runs without any BT-thread carrier. */
        g_fbt.cb->on_state(BT_PORT_WORKING);
        g_fbt.cb->on_tick();
        g_fbt.cb->on_post();
        CHECK_EQ(g_fble.start_calls + g_fble.request_send_calls + g_fble.close_calls + g_fble.abort_calls, 0);
        fflush(NULL);
        _exit(g_test_failures != before ? 1 : 0);
    }
    if (pid > 0) {
        int status = 0;
        CHECK_EQ(waitpid(pid, &status, 0), pid);
        CHECK(WIFEXITED(status));
        CHECK_EQ(WIFEXITED(status) ? WEXITSTATUS(status) : -1, 0);
    }
}

/* BRIDGE_PROTOCOL.md §14.5: the BLE carrier never runs without
   authentication.  ble_enable with auth_required == false is a valid
   configuration (the TCP side runs as configured), but bridge_init() does not
   start the carrier: no bt_le_port_start(), no window report, no buffer.
   Forked child, as test_ble_disabled (bridge_init() once per process). */
static void test_ble_refused_without_auth(void)
{
    bridge_config_t c;
    bridge_config_set_defaults(&c);
    c.auth_required = false;
    c.psk = NULL;
    c.stats_log_interval_ms = 0;
    c.ble_enable = true;
    CHECK_EQ(bridge_config_validate(&c), 0);

    pid_t pid;
    fflush(NULL);
    pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        int before = g_test_failures;
        fake_bt_reset();
        fake_ble_reset(c.ble_rx_buffer);
        CHECK(!blet_started());
        CHECK_EQ(bridge_init(&c), 0);
        CHECK_EQ(g_fble.start_calls, 0);
        CHECK_EQ(g_fble.set_space_calls, 0);
        CHECK(!blet_started());
        CHECK(g_fbt.cb != NULL);                /* the rest of the bridge is up */
        g_fbt.cb->on_state(BT_PORT_WORKING);
        g_fbt.cb->on_tick();
        g_fbt.cb->on_post();
        CHECK_EQ(g_fble.start_calls + g_fble.request_send_calls + g_fble.close_calls + g_fble.abort_calls, 0);
        fflush(NULL);
        _exit(g_test_failures != before ? 1 : 0);
    }
    if (pid > 0) {
        int status = 0;
        CHECK_EQ(waitpid(pid, &status, 0), pid);
        CHECK(WIFEXITED(status));
        CHECK_EQ(WIFEXITED(status) ? WEXITSTATUS(status) : -1, 0);
    }
}

/* ---- §4.6 session encryption over BLE -------------------------------------- */

static ehost_t s_k;

/* Next frame of the BLE stream, opened with s_k (b2h key / counter). */
static bool ble_take_open(bframe_t *f)
{
    static uint8_t w[BPROTO_MAX_FRAME];
    if (!ble_take(f)) {
        return false;
    }
    bproto_hdr_encode(w, f->type, f->id, f->len);
    memcpy(w + BPROTO_HDR_LEN, f->p, f->len);
    bool ok = ehost_open(&s_k, w, BPROTO_HDR_LEN + (size_t)f->len);
    CHECK(ok);
    if (!ok) {
        return false;
    }
    f->len = bproto_get_u16(w + 6);
    memcpy(f->p, w + BPROTO_HDR_LEN, f->len);
    return true;
}

/* Encrypted BLE host (HELLO / AUTH in `sdu`-byte SDUs); BRIDGE_READY opened
   with counter 0.  Returns the generation. */
static uint32_t ble_host_enc(uint16_t max_send, size_t sdu)
{
    s_hello_flags = BPROTO_HELLO_ENCRYPTION;
    fake_ble_connect();
    fake_ble_open(max_send, max_send);
    CHECK(run());
    size_t n = mk_hello(s_buf);
    CHECK_EQ(ble_write(s_buf, n, sdu), n);
    ble_expect(BPROTO_T_HELLO_ACK);
    bproto_hello_ack_t a;
    CHECK_EQ(bproto_dec_hello_ack(F.p, F.len, &a), 0);
    CHECK_EQ(a.flags, BPROTO_HELLO_ACK_AUTH_REQUIRED | BPROTO_HELLO_ACK_ENCRYPTED);
    ehost_derive(&s_k, (const uint8_t *)PSK, strlen(PSK), CNONCE, a.server_nonce, BPROTO_HELLO_ENCRYPTION, a.flags);
    uint8_t mac[BPROTO_MAC_LEN];
    mac_for(true, a.server_nonce, mac);
    n = mk(s_buf, BPROTO_T_AUTH, 0, mac, sizeof(mac));
    CHECK_EQ(ble_write(s_buf, n, sdu), n);
    ble_expect(BPROTO_T_AUTH_OK);                 /* in clear */
    mac_for(false, a.server_nonce, mac);
    CHECK_MEM(F.p, mac, BPROTO_MAC_LEN);
    CHECK(ble_take_open(&F));
    CHECK_EQ(F.type, BPROTO_T_BRIDGE_READY);
    expect_clean_ready_payload();
    CHECK_EQ(s_k.rx, 1);
    CHECK_EQ(dbg().session, HS_READY);
    return want_gen();
}

/* The whole bridge over BLE with encryption: handshake in small SDUs, sealed
   commands / events, DATA both ways (host DATA paused by backpressure and
   resumed: opened once), then pre-emption by the TCP stand-in: the BLE
   session's SESSION_REPLACED is sealed with its own key. */
static void test_ble_encrypted(void)
{
    setup();
    (void)ble_host_enc(20, 7);
    CHECK(cb->on_rfcomm_incoming(PHONE, 1));
    cb->on_rfcomm_opened(PHONE, 1, 300, false, 4);
    CHECK(run());
    CHECK(ble_take_open(&F));
    CHECK_EQ(F.type, BPROTO_T_RFCOMM_OPENED);
    bproto_rfcomm_opened_t o;
    CHECK_EQ(bproto_dec_rfcomm_opened(F.p, F.len, &o), 0);
    uint16_t sid = o.session_id;

    /* host -> phone, with backpressure: 4 sealed DATA frames of 1000 */
    s_auto_rfcomm = false;
    static uint8_t payload[4000];
    for (size_t i = 0; i < sizeof(payload); i++) {
        payload[i] = (uint8_t)(i * 11 + 5);
    }
    size_t n = 0;
    for (int k = 0; k < 4; k++) {
        n += ehost_seal(&s_k, BPROTO_T_DATA, sid, payload + k * 1000, 1000, s_buf + n);
    }
    size_t w = ble_write(s_buf, n, BT_LE_PORT_RX_MTU);
    CHECK(w < n);
    CHECK_EQ(dbg().session, HS_READY);
    s_auto_rfcomm = true;
    CHECK(run());
    w += ble_write(s_buf + w, n - w, BT_LE_PORT_RX_MTU);
    CHECK_EQ(w, n);
    CHECK(run());
    CHECK_EQ(g_fbt.sent_len, sizeof(payload));
    CHECK_MEM(g_fbt.sent, payload, sizeof(payload));
    CHECK_EQ(L.dropped_bytes, 0);

    /* phone -> host: sealed DATA */
    static uint8_t back[1000], got[1000];
    for (size_t i = 0; i < sizeof(back); i++) {
        back[i] = (uint8_t)(i * 17 + 3);
    }
    for (int k = 0; k < 4; k++) {
        cb->on_rfcomm_data(back + k * 250, 250);
        CHECK(run());
    }
    size_t ngot = 0;
    while (ble_take_open(&F)) {
        CHECK_EQ(F.type, BPROTO_T_DATA);
        if (ngot + F.len <= sizeof(got)) {
            memcpy(got + ngot, F.p, F.len);
        }
        ngot += F.len;
    }
    CHECK_EQ(ngot, sizeof(back));
    CHECK_MEM(got, back, sizeof(back));

    /* a sealed command, answered sealed */
    n = ehost_seal(&s_k, BPROTO_T_GET_STATUS, 77, NULL, 0, s_buf);
    CHECK_EQ(ble_write(s_buf, n, 5), n);
    CHECK(ble_take_open(&F));
    CHECK_EQ(F.type, BPROTO_T_RESPONSE);
    CHECK_EQ(F.id, 77);

    /* TCP pre-empts (its own keys) */
    uint64_t before = s_k.rx;
    uint32_t gt = tcp_handshake(2);
    CHECK(hs_encrypted(&ST));
    CHECK(run());
    CHECK(ble_take_open(&F));
    CHECK_EQ(F.type, BPROTO_T_ERROR);
    CHECK_EQ(bproto_get_u16(F.p), BPROTO_SESSION_REPLACED);
    CHECK_EQ(s_k.rx, before + 1);
    CHECK_EQ(want_gen(), gt);
    CHECK_EQ(g_fble.violations, 0);
    s_hello_flags = 0;
}

/* A tampered frame over BLE: DECRYPT_FAILED (sealed), graceful close. */
static void test_ble_encrypted_tamper(void)
{
    setup();
    (void)ble_host_enc(64, 64);
    size_t n = ehost_seal(&s_k, BPROTO_T_PING, 1, "abc", 3, s_buf);
    s_buf[9] ^= 0x40;
    CHECK_EQ(ble_write(s_buf, n, 64), n);
    CHECK(ble_take_open(&F));
    CHECK_EQ(F.type, BPROTO_T_ERROR);
    CHECK_EQ(bproto_get_u16(F.p), BPROTO_DECRYPT_FAILED);
    ble_expect_nothing();
    CHECK_EQ(g_fble.close_calls, 1);
    CHECK_EQ(g_fble.abort_calls, 0);
    CHECK_EQ(want_gen(), 0);
    CHECK_EQ(g_fble.violations, 0);
    s_hello_flags = 0;
}

void suite_ble(void)
{
    g_test_name = "ble";
    RUN(test_ble_handshake_commands);
    RUN(test_ble_encrypted);
    RUN(test_ble_encrypted_tamper);
    RUN(test_ble_auth_failure);
    RUN(test_ble_handshake_timeout);
    RUN(test_ble_idle_timeout);
    RUN(test_ble_data_both_ways);
    RUN(test_ble_backpressure);
    RUN(test_ble_write_stall);
    RUN(test_ble_channel_closed);
    RUN(test_ble_link_loss);
    RUN(test_ble_preempts_tcp);
    RUN(test_tcp_preempts_ble);
    RUN(test_ble_slow_consumer);
    RUN(test_ble_cmdq_pause_resume);
    RUN(test_ble_host_error);
    RUN(test_ble_bad_magic);
    RUN(test_ble_closing_linger_abort);
    RUN(test_ble_send_failure);
    RUN(test_ble_start_refused);   /* leaves the transport not started: test_ble_disabled relies on it */
    RUN(test_ble_disabled);
    RUN(test_ble_refused_without_auth);
    RUN(test_ble_bridge_init_enabled);   /* last: bridge_init() runs once per process */
    g_host_now_hook = NULL;
}
