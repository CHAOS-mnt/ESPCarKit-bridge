/* Two carriers on one link with the REAL bridge_manager and the fake
   Bluetooth backend, without sockets:
     carrier 0 (A) - "TCP-like": own thread, wake function (counted); the
                     test plays its thread (drive_a) after a wake-up;
     carrier 1 (B) - "BLE-like": driven from the BT thread through a service
                     routine registered with blink_register_bt_carrier; the
                     manager calls it from on_post / on_tick.
   The test plays the BT run loop: run_loop() delivers on_post while posts
   are outstanding (posts coalesce, like the BTstack port).
   Covers the claim point for stale generations (bridge_link.h) and the
   wake-up / service mechanism for a BT-thread carrier. */
#include <stdlib.h>

#include "bridge.h"
#include "bridge_link.h"
#include "bridge_manager.h"
#include "bridge_proto.h"
#include "fake_bt.h"
#include "host_platform.h"
#include "host_session.h"
#include "test_util.h"

#define PSK      "carrier-test-psk"
#define H2B_CAP  256u
#define CMDQ_CAP 4u
#define CAR_A    0u
#define CAR_B    1u

static bridge_link_t L;
static bridge_rtcfg_t CFG;
static uint8_t s_b2h[8192];
static uint8_t s_h2b[H2B_CAP];
static bcmd_t s_cmds[CMDQ_CAP];
static bplat_mutex_t *s_mutex;
static int s_wake = -1;
static const bt_port_callbacks_t *cb;

static hs_ctx_t XA, XB;
static hs_session_t SA, SB;
static uint8_t s_rx[2][HS_RX_BUF];
static uint8_t s_tx[2][HS_TX_BUF];

static int s_wakes_a;          /* carrier A's wake function calls */
static int s_services_b;       /* carrier B's service routine calls */
static bool s_b_reads;         /* B's service routine pulls b2h frames */
static int s_posts_seen;
static uint64_t s_now;

static const uint8_t PHONE[6] = { 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF };
static const uint8_t CNONCE[BPROTO_NONCE_LEN] = { 9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 1, 2, 3, 4, 5, 6 };

typedef struct {
    uint8_t type;
    uint16_t id;
    uint16_t len;
    uint8_t p[BPROTO_MAX_PAYLOAD];
} cframe_t;

static cframe_t F;
static uint8_t s_buf[2 * BPROTO_MAX_FRAME];

/* ---- carriers ----------------------------------------------------------- */

static void wake_a(bridge_link_t *l) { (void)l; s_wakes_a++; }

/* B's service routine: what a BLE carrier would do when woken. */
static void service_b(bridge_link_t *l)
{
    (void)l;
    s_services_b++;
    if (hs_state(&SB) == HS_IDLE) {
        return;
    }
    hs_poll(&SB, s_now);
    if (s_b_reads) {
        hs_tx_fill(&SB, s_now);
    }
}

/* A's thread after a wake-up (tcp_transport.c conn_service, minus sockets). */
static void drive_a(void)
{
    hs_poll(&SA, s_now);
    hs_tx_fill(&SA, s_now);
}

/* The BT run loop: deliver on_post while posts are outstanding.  Returns
   false if it did not settle (a busy loop). */
static bool run_loop(void)
{
    for (int i = 0; i < 50; i++) {
        if (g_fbt.posts == s_posts_seen) {
            return true;
        }
        s_posts_seen = g_fbt.posts;
        cb->on_post();
    }
    return false;
}

static void setup(void)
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
    memset(&CFG, 0, sizeof(CFG));
    CFG.c = c;
    strcpy(CFG.name, "ESP32 Bridge");
    CFG.name_len = 12;
    CFG.c.bridge_name = CFG.name;
    memcpy(CFG.psk, PSK, strlen(PSK));
    CFG.psk_len = (uint8_t)strlen(PSK);

    fake_bt_reset();
    bmgr_init(&L, &CFG);
    bt_port_set_callbacks(bmgr_callbacks());
    cb = bmgr_callbacks();
    cb->on_state(BT_PORT_WORKING);

    s_wakes_a = 0;
    s_services_b = 0;
    s_b_reads = true;
    s_posts_seen = 0;
    s_now = 0;
    hs_ctx_init(&XA, &L, &CFG, "carA", CAR_A, wake_a);
    hs_init(&SA, &XA, s_rx[0], s_tx[0]);
    hs_ctx_init(&XB, &L, &CFG, "carB", CAR_B, NULL);
    blink_register_bt_carrier(&L, CAR_B, service_b);
    hs_init(&SB, &XB, s_rx[1], s_tx[1]);
    CHECK(run_loop());
}

/* ---- frames ------------------------------------------------------------- */

static size_t mk(uint8_t *out, uint8_t type, uint16_t id, const void *p, size_t len)
{
    return bproto_frame(out, BPROTO_MAX_FRAME, type, id, (const uint8_t *)p, len);
}

static void mac_for(bool host, const uint8_t sn[BPROTO_NONCE_LEN], uint8_t mac[BPROTO_MAC_LEN])
{
    uint8_t msg[44];
    size_t ml = bproto_auth_msg(msg, host, CNONCE, sn);
    CHECK_EQ(bplat_hmac_sha256((const uint8_t *)PSK, strlen(PSK), msg, ml, mac), 0);
}

static size_t feed(hs_session_t *s, const uint8_t *p, size_t n)
{
    return hs_rx_feed(s, p, n, s_now, NULL);
}

static bool take(hs_session_t *s, cframe_t *f)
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

static void expect_frame(hs_session_t *s, uint8_t type)
{
    bool got = take(s, &F);
    CHECK(got);
    if (got && F.type != type) {
        fprintf(stderr, "  expected %s, got %s\n", bproto_type_name(type), bproto_type_name(F.type));
    }
    CHECK_EQ(F.type, type);
}

static void expect_error(hs_session_t *s, uint16_t code)
{
    expect_frame(s, BPROTO_T_ERROR);
    bproto_error_t e;
    CHECK_EQ(bproto_dec_error(F.p, F.len, &e), 0);
    CHECK_EQ(e.code, code);
}

static void expect_nothing(hs_session_t *s)
{
    bool got = take(s, &F);
    if (got) {
        fprintf(stderr, "  unexpected frame %s\n", bproto_type_name(F.type));
    }
    CHECK(!got);
}

/* BRIDGE_READY with nothing inherited from an earlier host. */
static void expect_clean_ready(hs_session_t *s)
{
    expect_frame(s, BPROTO_T_BRIDGE_READY);
    bproto_status_t st;
    CHECK_EQ(bproto_dec_status(F.p, F.len, &st), 0);
    CHECK_EQ(st.session_id, 0);
    CHECK_EQ(st.flags & (BPROTO_SF_RFCOMM_OPEN | BPROTO_SF_CONNECTING), 0);
    CHECK_EQ(st.b2h_used, 0);
    CHECK_EQ(st.h2b_used, 0);
}

/* HELLO + AUTH (claims the host); returns the generation.  Does not run the
   BT loop. */
static uint32_t handshake(hs_session_t *s, uint32_t serial)
{
    hs_open(s, s_now, serial, "peer");
    bproto_hello_t h;
    uint8_t body[64];
    h.min_version = 1;
    h.max_version = 1;
    memcpy(h.client_nonce, CNONCE, BPROTO_NONCE_LEN);
    h.name = (const uint8_t *)"unit";
    h.name_len = 4;
    h.flags = 0;
    size_t n = mk(s_buf, BPROTO_T_HELLO, 0, body, bproto_enc_hello(body, sizeof(body), &h));
    CHECK_EQ(feed(s, s_buf, n), n);
    expect_frame(s, BPROTO_T_HELLO_ACK);
    bproto_hello_ack_t a;
    CHECK_EQ(bproto_dec_hello_ack(F.p, F.len, &a), 0);
    uint8_t mac[BPROTO_MAC_LEN];
    mac_for(true, a.server_nonce, mac);
    n = mk(s_buf, BPROTO_T_AUTH, 0, mac, sizeof(mac));
    CHECK_EQ(feed(s, s_buf, n), n);
    expect_frame(s, BPROTO_T_AUTH_OK);
    CHECK_EQ(hs_state(s), HS_READY);
    return hs_gen(s);
}

static uint32_t want_gen(void)
{
    blink_lock(&L);
    uint32_t g = L.want_gen;
    blink_unlock(&L);
    return g;
}

/* Host on carrier A, attached, BRIDGE_READY taken. */
static uint32_t host_a(void)
{
    uint32_t g = handshake(&SA, 1);
    CHECK(run_loop());
    drive_a();
    expect_clean_ready(&SA);
    drive_a();                       /* b2h empty: A waits on it (its bit) */
    return g;
}

/* Host on carrier B, attached through B's service routine. */
static uint32_t host_b(void)
{
    uint32_t g = handshake(&SB, 1);
    int sv = s_services_b;
    CHECK(run_loop());
    CHECK(s_services_b > sv);        /* the attach woke B */
    expect_clean_ready(&SB);
    return g;
}

/* Incoming RFCOMM channel; `s` (the host) takes RFCOMM_OPENED.  Returns the
   session id. */
static uint16_t open_rfcomm(hs_session_t *s, bool via_a)
{
    CHECK(cb->on_rfcomm_incoming(PHONE, 1));
    cb->on_rfcomm_opened(PHONE, 1, 100, false, 4);
    CHECK(run_loop());
    if (via_a) {
        drive_a();
    }
    expect_frame(s, BPROTO_T_RFCOMM_OPENED);
    bproto_rfcomm_opened_t o;
    CHECK_EQ(bproto_dec_rfcomm_opened(F.p, F.len, &o), 0);
    if (via_a) {
        drive_a();
    }
    return o.session_id;
}

static uint32_t h2b_used(void)
{
    blink_lock(&L);
    uint32_t u = bring_used(&L.h2b);
    blink_unlock(&L);
    return u;
}

/* ---- tests -------------------------------------------------------------- */

/* (a) B authenticates while A is READY with a command queued; A issues one
   more just after the claim.  Neither reaches the Bluetooth side. */
static void test_car_stale_commands(void)
{
    setup();
    uint32_t ga = host_a();
    CHECK_EQ(ga, 1);

    /* Queued before the claim, not yet popped by the BT thread. */
    uint8_t conn[24] = { 0 };
    memcpy(conn, PHONE, 6);
    conn[7] = 1;                     /* channel mode, channel 1 */
    size_t n = mk(s_buf, BPROTO_T_RFCOMM_CONNECT, 11, conn, sizeof(conn));
    CHECK_EQ(feed(&SA, s_buf, n), n);
    CHECK_EQ(L.cmd_pushed, 1);

    /* Claim point. */
    int wa = s_wakes_a;
    uint32_t gb = handshake(&SB, 1);
    CHECK_EQ(gb, 2);
    CHECK_EQ(want_gen(), gb);
    CHECK_EQ(s_wakes_a, wa + 1);     /* A woken by the pre-emption */

    /* Issued after the claim, before A polled: not even queued; A ends. */
    uint8_t off = 0;
    n = mk(s_buf, BPROTO_T_SET_CONNECTABLE, 12, &off, 1);
    CHECK_EQ(feed(&SA, s_buf, n), n);
    CHECK_EQ(L.cmd_pushed, 1);
    CHECK_EQ(hs_state(&SA), HS_CLOSING);

    /* The BT thread runs: the queued command is dropped as stale. */
    CHECK(run_loop());
    CHECK_EQ(g_fbt.connect_calls, 0);
    CHECK_EQ(g_fbt.disconnect_calls, 0);
    CHECK(g_fbt.connectable);
    CHECK_EQ(L.cmd_done, L.cmd_pushed);   /* counted as done (half-close) */
    bmgr_debug_t d;
    bmgr_get_debug(&d);
    CHECK_EQ(d.attached_gen, gb);
    CHECK_EQ(d.rstate, BMGR_RS_IDLE);

    /* A: only ERROR(SESSION_REPLACED), no RESPONSE. */
    CHECK(hs_take_closing(&SA));
    expect_error(&SA, BPROTO_SESSION_REPLACED);
    expect_nothing(&SA);
    hs_reset(&SA);
    CHECK_EQ(want_gen(), gb);

    /* B: BRIDGE_READY with a clean state, and it works. */
    expect_clean_ready(&SB);
    expect_nothing(&SB);
    n = mk(s_buf, BPROTO_T_RFCOMM_CONNECT, 21, conn, sizeof(conn));
    CHECK_EQ(feed(&SB, s_buf, n), n);
    CHECK(run_loop());
    CHECK_EQ(g_fbt.connect_calls, 1);
    expect_frame(&SB, BPROTO_T_RESPONSE);
    CHECK_EQ(F.id, 21);
    CHECK_EQ(bproto_get_u16(F.p), BPROTO_OK);
}

/* (b) DATA of the old generation after the claim never reaches RFCOMM:
   neither bytes queued in h2b before the claim (can_send pending) nor DATA
   the old session sends after it. */
static void test_car_stale_data(void)
{
    setup();
    (void)host_a();
    uint16_t sid = open_rfcomm(&SA, true);
    CHECK(sid != 0);

    size_t n = mk(s_buf, BPROTO_T_DATA, sid, "before-claim", 12);
    CHECK_EQ(feed(&SA, s_buf, n), n);
    CHECK(run_loop());               /* -> request_send, can_send pending */
    CHECK(g_fbt.send_pending);
    CHECK_EQ(h2b_used(), 12);
    CHECK_EQ(g_fbt.sent_len, 0);

    uint32_t gb = handshake(&SB, 1);  /* claim point */

    n = mk(s_buf, BPROTO_T_DATA, sid, "after-claim!", 12);
    CHECK_EQ(feed(&SA, s_buf, n), n);
    CHECK_EQ(h2b_used(), 12);        /* not accepted */
    CHECK_EQ(L.dropped_bytes, 12);
    CHECK_EQ(hs_state(&SA), HS_CLOSING);

    /* The phone side can send before the BT thread saw the claim. */
    CHECK(fake_bt_pump_send());
    CHECK_EQ(g_fbt.sent_len, 0);
    CHECK_EQ(g_fbt.send_calls, 0);

    CHECK(run_loop());               /* detach (closes RFCOMM, clears h2b), attach B */
    (void)fake_bt_pump_send();
    CHECK_EQ(g_fbt.sent_len, 0);
    CHECK_EQ(h2b_used(), 0);
    CHECK_EQ(g_fbt.disconnect_calls, 1);
    bmgr_debug_t d;
    bmgr_get_debug(&d);
    CHECK_EQ(d.attached_gen, gb);
    expect_error(&SA, BPROTO_SESSION_REPLACED);
    expect_clean_ready(&SB);
}

/* (c) The BT-thread carrier pauses on a full h2b ring and is serviced when
   the phone side drains it; a TCP carrier is registered (and even waiting on
   the same condition) and neither wake-up is lost. */
static void test_car_bt_carrier_h2b_resume(void)
{
    setup();
    (void)host_b();
    uint16_t sid = open_rfcomm(&SB, false);

    static uint8_t payload[300];
    for (int i = 0; i < 300; i++) {
        payload[i] = (uint8_t)(i * 13 + 5);
    }
    size_t n = mk(s_buf, BPROTO_T_DATA, sid, payload, sizeof(payload));
    bool paused = false;
    CHECK_EQ(hs_rx_feed(&SB, s_buf, n, s_now, &paused), n);
    CHECK(paused);
    CHECK_EQ(h2b_used(), H2B_CAP);
    CHECK_EQ(L.net_wait_h2b, BLINK_BIT(CAR_B));
    CHECK(run_loop());               /* request_send; nothing to service yet */
    CHECK(hs_rx_paused(&SB));

    /* A TCP session waiting on the same condition at the same time. */
    blink_lock(&L);
    L.net_wait_h2b |= BLINK_BIT(CAR_A);
    blink_unlock(&L);

    int wa = s_wakes_a, sv = s_services_b;
    CHECK(fake_bt_pump_send());      /* RFCOMM sends one chunk: space in h2b */
    CHECK(g_fbt.sent_len > 0);
    CHECK_EQ(L.net_wait_h2b, 0);
    CHECK_EQ(s_wakes_a, wa + 1);     /* TCP woken at once, through its wake function */
    CHECK_EQ(s_services_b, sv);      /* B is never called from inside the callback ... */
    CHECK_EQ(L.service_pending, BLINK_BIT(CAR_B));
    CHECK(run_loop());               /* ... but from the run loop */
    CHECK_EQ(s_services_b, sv + 1);
    CHECK_EQ(L.service_pending, 0);
    CHECK(!hs_rx_paused(&SB));       /* resumed: the rest of the frame is in h2b */

    while (fake_bt_pump_send()) {
        CHECK(run_loop());
    }
    CHECK(run_loop());
    CHECK_EQ(g_fbt.sent_len, 300);
    CHECK_MEM(g_fbt.sent, payload, 300);
    CHECK_EQ(h2b_used(), 0);

    /* No busy loop: nothing pending, an extra tick does not call B. */
    sv = s_services_b;
    cb->on_tick();
    CHECK(run_loop());
    CHECK_EQ(s_services_b, sv);
}

/* (d) SLOW_CONSUMER kill of a host session on the BT-thread carrier. */
static void test_car_bt_carrier_kill(void)
{
    setup();
    uint32_t gb = host_b();
    s_b_reads = false;               /* B's host stops reading */
    int sv = s_services_b;
    for (int i = 0; i < 400 && hs_state(&SB) == HS_READY; i++) {
        size_t n = mk(s_buf, BPROTO_T_GET_STATUS, (uint16_t)(100 + i), NULL, 0);
        CHECK_EQ(feed(&SB, s_buf, n), n);
        CHECK(run_loop());           /* RESPONSEs pile up in b2h */
    }
    CHECK_EQ(hs_state(&SB), HS_CLOSING);   /* ended by its service routine */
    CHECK(s_services_b > sv);
    bmgr_debug_t d;
    bmgr_get_debug(&d);
    CHECK_EQ(d.killed_gen, gb);
    CHECK_EQ(d.attached_gen, 0);
    CHECK_EQ(L.kill_gen, 0);               /* consumed by B */
    CHECK_EQ(want_gen(), 0);               /* released */
    CHECK(hs_take_closing(&SB));
    /* B's TX buffer holds the frames it took before it stopped reading (none
       here) and then the ERROR. */
    expect_error(&SB, BPROTO_SLOW_CONSUMER);
    hs_reset(&SB);

    /* The next host (on the other carrier) attaches normally. */
    (void)host_a();
}

/* (e) Pre-emption in both directions between the two carriers. */
static void test_car_preempt_both_ways(void)
{
    setup();
    /* A -> B: A's thread is woken by the claim, B is serviced at the attach. */
    uint32_t ga = host_a();
    int wa = s_wakes_a;
    uint32_t gb = handshake(&SB, 1);
    CHECK(gb > ga);
    CHECK_EQ(s_wakes_a, wa + 1);
    CHECK_EQ(L.want_carrier, CAR_B);
    int sv = s_services_b;
    CHECK(run_loop());
    CHECK(s_services_b > sv);
    expect_clean_ready(&SB);
    drive_a();
    CHECK(hs_take_closing(&SA));
    expect_error(&SA, BPROTO_SESSION_REPLACED);
    hs_reset(&SA);
    CHECK_EQ(want_gen(), gb);

    /* B -> A: the claim (on A's thread) only marks B and posts; B's service
       routine runs from the run loop and ends B's session. */
    sv = s_services_b;
    int posts = g_fbt.posts;
    uint32_t ga2 = handshake(&SA, 2);
    CHECK(ga2 > gb);
    CHECK_EQ(L.want_carrier, CAR_A);
    CHECK_EQ(s_services_b, sv);
    CHECK(L.service_pending & BLINK_BIT(CAR_B));
    CHECK(g_fbt.posts > posts);
    CHECK(run_loop());
    CHECK(s_services_b > sv);
    CHECK_EQ(hs_state(&SB), HS_CLOSING);
    CHECK(hs_take_closing(&SB));
    expect_error(&SB, BPROTO_SESSION_REPLACED);
    hs_reset(&SB);
    CHECK_EQ(want_gen(), ga2);
    drive_a();
    expect_clean_ready(&SA);
    bmgr_debug_t d;
    bmgr_get_debug(&d);
    CHECK_EQ(d.attached_gen, ga2);
    CHECK_EQ(L.service_pending, 0);
}

void suite_carriers(void)
{
    g_test_name = "carriers";
    RUN(test_car_stale_commands);
    RUN(test_car_stale_data);
    RUN(test_car_bt_carrier_h2b_resume);
    RUN(test_car_bt_carrier_kill);
    RUN(test_car_preempt_both_ways);
}
