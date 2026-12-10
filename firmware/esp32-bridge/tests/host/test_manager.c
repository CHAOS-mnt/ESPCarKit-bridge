/* bridge_manager state machine tests with the scripted fake bt_port and an
   injected clock.  The test plays both the BT thread (calling callbacks) and
   the net thread (pushing commands, popping b2h frames, filling h2b). */
#include <stdlib.h>

#include "bridge.h"
#include "bridge_link.h"
#include "bridge_manager.h"
#include "bridge_proto.h"
#include "fake_bt.h"
#include "host_platform.h"
#include "test_util.h"

static bridge_link_t L;
static bridge_rtcfg_t CFG;
static uint8_t s_b2h[65535];
static uint8_t s_h2b[65535];
static bcmd_t s_cmds[64];
static const bt_port_callbacks_t *cb;
static uint32_t s_gen;
static uint16_t s_req = 1;
static bplat_mutex_t *s_mutex;
static int s_wake = -1;

static const uint8_t PHONE[6] = { 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF };
static const uint8_t OTHER[6] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66 };
static const uint8_t IAP2[16] = { 0, 0, 0, 0, 0xde, 0xca, 0xfa, 0xde, 0xde, 0xca, 0xde, 0xaf, 0xde, 0xca, 0xca, 0xfe };

typedef struct {
    uint8_t type;
    uint16_t id;
    uint16_t len;
    uint8_t p[BPROTO_MAX_PAYLOAD];
} frame_t;

static frame_t F;   /* scratch frame (large: keep off the stack) */

/* ---- harness ----------------------------------------------------------- */

static void setup_with(const bridge_config_t *c)
{
    if (!s_mutex) {
        s_mutex = bplat_mutex_create();
        s_wake = bplat_wake_create();
    }
    memset(&L, 0, sizeof(L));
    L.mutex = s_mutex;
    L.wake_fd = s_wake;
    b2hq_init(&L.b2h, s_b2h, c->b2h_capacity);
    bring_init(&L.h2b, s_h2b, c->h2b_capacity);
    bcmdq_init(&L.cmdq, s_cmds, c->cmd_queue_len);
    memset(&CFG, 0, sizeof(CFG));
    CFG.c = *c;
    strcpy(CFG.name, "ESP32 Bridge");
    CFG.name_len = 12;
    fake_bt_reset();
    bmgr_init(&L, &CFG);
    bt_port_set_callbacks(bmgr_callbacks());
    cb = bmgr_callbacks();
    s_gen = 0;
}

static void default_cfg(bridge_config_t *c)
{
    bridge_config_set_defaults(c);
    c->psk = "x";
    c->stats_log_interval_ms = 0;
}

static void setup(void)
{
    bridge_config_t c;
    default_cfg(&c);
    setup_with(&c);
}

static void advance(uint32_t ms)
{
    /* tick every 100 ms like a backend would */
    while (ms > 0) {
        uint32_t step = ms > 100 ? 100 : ms;
        g_fbt.now += step;
        ms -= step;
        cb->on_tick();
    }
}

static void bt_up(void)
{
    g_fbt.state = BT_PORT_WORKING;
    cb->on_state(BT_PORT_WORKING);
}

static void want(uint32_t gen)
{
    bplat_mutex_lock(L.mutex);
    L.want_gen = gen;
    bplat_mutex_unlock(L.mutex);
}

static void attach(uint32_t gen)
{
    want(gen);
    s_gen = gen;
    cb->on_post();
}

static bool pop(frame_t *f)
{
    static uint8_t buf[BPROTO_MAX_FRAME];
    bool post = false;
    bplat_mutex_lock(L.mutex);
    uint32_t n = L.b2h.gen == s_gen ? b2hq_pop(&L.b2h, buf, sizeof(buf)) : 0;
    if (n && L.credit_starved) {   /* what the net thread does */
        L.credit_starved = false;
        post = true;
    }
    bplat_mutex_unlock(L.mutex);
    if (post) {
        cb->on_post();
    }
    if (n == 0) {
        return false;
    }
    f->type = buf[2];
    f->id = bproto_get_u16(buf + 4);
    f->len = bproto_get_u16(buf + 6);
    memcpy(f->p, buf + 8, f->len);
    return true;
}

static int drain(void)
{
    int n = 0;
    while (pop(&F)) {
        n++;
    }
    return n;
}

static uint32_t b2h_used(void)
{
    bplat_mutex_lock(L.mutex);
    uint32_t u = b2hq_used(&L.b2h);
    bplat_mutex_unlock(L.mutex);
    return u;
}

/* Push a command as the net thread would; returns its request id. */
static uint16_t push_cmd_gen(uint32_t gen, uint8_t type, const void *body, size_t len)
{
    bcmd_t c;
    memset(&c, 0, sizeof(c));
    c.gen = gen;
    c.id = s_req++;
    if (s_req == 0) {
        s_req = 1;
    }
    c.type = type;
    c.len = (uint16_t)len;
    if (len) {
        memcpy(c.body, body, len < BCMD_MAX_BODY ? len : BCMD_MAX_BODY);
    }
    bplat_mutex_lock(L.mutex);
    bool ok = bcmdq_push(&L.cmdq, &c);
    bplat_mutex_unlock(L.mutex);
    CHECK(ok);
    return c.id;
}

static uint16_t cmd(uint8_t type, const void *body, size_t len)
{
    uint16_t id = push_cmd_gen(s_gen, type, body, len);
    cb->on_post();
    return id;
}

static void expect(uint8_t type)
{
    bool got = pop(&F);
    CHECK(got);
    if (got && F.type != type) {
        fprintf(stderr, "  expected %s, got %s\n", bproto_type_name(type), bproto_type_name(F.type));
    }
    CHECK_EQ(F.type, type);
}

static uint16_t expect_response(uint16_t id)
{
    expect(BPROTO_T_RESPONSE);
    CHECK_EQ(F.id, id);
    return bproto_get_u16(F.p);
}

static void expect_none(void)
{
    bool got = pop(&F);
    if (got) {
        fprintf(stderr, "  unexpected frame %s\n", bproto_type_name(F.type));
    }
    CHECK(!got);
}

static uint16_t do_cmd(uint8_t type, const void *body, size_t len)
{
    return expect_response(cmd(type, body, len));
}

static bproto_status_t get_status(void)
{
    bproto_status_t s;
    uint16_t st = do_cmd(BPROTO_T_GET_STATUS, NULL, 0);
    CHECK_EQ(st, BPROTO_OK);
    CHECK_EQ(bproto_dec_status(F.p + 4, F.len - 4u, &s), 0);
    return s;
}

static bmgr_debug_t dbg(void)
{
    bmgr_debug_t d;
    bmgr_get_debug(&d);
    return d;
}

/* Host DATA into h2b exactly as the net thread does it. */
static uint32_t host_data(uint16_t sid, const uint8_t *p, uint32_t len)
{
    uint32_t n = 0;
    bplat_mutex_lock(L.mutex);
    if (L.h2b_session != 0 && sid == L.h2b_session && L.h2b_gen == s_gen) {
        n = bring_write(&L.h2b, p, len);
        if (n < len) {
            L.net_wait_h2b = true;
        }
    } else {
        L.dropped_bytes += len;
    }
    bplat_mutex_unlock(L.mutex);
    cb->on_post();
    return n;
}

/* Open an incoming session; returns the session id. */
static uint16_t open_incoming(uint16_t mtu, uint8_t initial_credits)
{
    CHECK(cb->on_rfcomm_incoming(PHONE, 1));
    cb->on_rfcomm_opened(PHONE, 1, mtu, false, initial_credits);
    expect(BPROTO_T_RFCOMM_OPENED);
    bproto_rfcomm_opened_t o;
    CHECK_EQ(bproto_dec_rfcomm_opened(F.p, F.len, &o), 0);
    CHECK_EQ(o.direction, 0);
    CHECK_EQ(o.mtu, mtu);
    return o.session_id;
}

static void ready(void)
{
    setup();
    bt_up();
    attach(1);
    expect(BPROTO_T_BRIDGE_READY);
    drain();
}

/* ---- tests ------------------------------------------------------------- */

static void test_attach_snapshot_and_status(void)
{
    setup();
    bt_up();
    CHECK(g_fbt.connectable);
    CHECK(g_fbt.discoverable);          /* no bonds -> pairing mode at boot */
    CHECK(g_fbt.pairing_allowed);
    expect_none();                      /* no host: nothing queued */
    attach(1);
    expect(BPROTO_T_BRIDGE_READY);
    bproto_status_t s;
    CHECK_EQ(bproto_dec_status(F.p, F.len, &s), 0);
    CHECK_EQ(s.bt_state, BT_PORT_WORKING);
    CHECK_EQ(s.flags, BPROTO_SF_CONNECTABLE | BPROTO_SF_DISCOVERABLE | BPROTO_SF_PAIRING_MODE);
    CHECK_EQ(s.local_addr[0], 0x24);
    CHECK_EQ(s.server_channel, 1);
    CHECK_EQ(s.session_id, 0);
    CHECK_EQ(s.b2h_capacity, 8192);
    CHECK_EQ(s.h2b_capacity, 8192);
    CHECK_EQ(s.b2h_used, 0);
    CHECK_EQ(s.pairing_remaining_s, 300);
    CHECK_EQ(s.name_len, 12);
    CHECK_MEM(s.name, "ESP32 Bridge", 12);
    CHECK_EQ(s.wifi_rssi, -55);
    expect_none();
    s = get_status();
    CHECK_EQ(s.flags & BPROTO_SF_PAIRING_MODE, BPROTO_SF_PAIRING_MODE);
    /* PING / GET_STATUS replies come back in request order */
    uint16_t a = cmd(BPROTO_T_GET_STATUS, NULL, 0);
    uint16_t b = push_cmd_gen(s_gen, BPROTO_T_PING, "hi", 2);
    uint16_t c = push_cmd_gen(s_gen, BPROTO_T_GET_STATUS, NULL, 0);
    cb->on_post();
    expect_response(a);
    expect(BPROTO_T_PONG);
    CHECK_EQ(F.id, b);
    CHECK_EQ(F.len, 2);
    CHECK_MEM(F.p, "hi", 2);
    expect_response(c);
    expect_none();
}

static void test_bt_not_ready_and_state_events(void)
{
    setup();
    g_fbt.state = BT_PORT_INITIALIZING;
    cb->on_state(BT_PORT_INITIALIZING);
    attach(1);
    expect(BPROTO_T_BRIDGE_READY);
    bproto_status_t s;
    CHECK_EQ(bproto_dec_status(F.p, F.len, &s), 0);
    CHECK_EQ(s.bt_state, BT_PORT_INITIALIZING);
    CHECK_EQ(s.flags, 0);
    CHECK_EQ(s.local_addr[0], 0);       /* zero while not WORKING */
    uint8_t body[24] = { 0 };
    memcpy(body, PHONE, 6);
    body[7] = 1;
    CHECK_EQ(do_cmd(BPROTO_T_RFCOMM_CONNECT, body, 24), BPROTO_BT_NOT_READY);
    uint8_t sp[3] = { 1, 0, 0 };
    CHECK_EQ(do_cmd(BPROTO_T_SET_PAIRING_MODE, sp, 3), BPROTO_BT_NOT_READY);
    uint8_t one = 1;
    CHECK_EQ(do_cmd(BPROTO_T_SET_CONNECTABLE, &one, 1), BPROTO_BT_NOT_READY);
    bt_up();
    expect(BPROTO_T_BT_STATE);
    bproto_bt_state_t e;
    CHECK_EQ(bproto_dec_bt_state(F.p, F.len, &e), 0);
    CHECK_EQ(e.bt_state, BT_PORT_WORKING);
    CHECK_EQ(e.flags, BPROTO_SF_CONNECTABLE | BPROTO_SF_DISCOVERABLE | BPROTO_SF_PAIRING_MODE);
    CHECK_EQ(e.local_addr[0], 0x24);
    expect_none();
    /* controller goes away: pairing mode ends, address reported as zero */
    g_fbt.state = BT_PORT_OFF;
    cb->on_state(BT_PORT_OFF);
    expect(BPROTO_T_BT_STATE);
    CHECK_EQ(bproto_dec_bt_state(F.p, F.len, &e), 0);
    CHECK_EQ(e.bt_state, BT_PORT_OFF);
    CHECK_EQ(e.flags, 0);
    CHECK_EQ(e.local_addr[0], 0);
    CHECK(!dbg().pairing_mode);
}

static void test_incoming_policy(void)
{
    setup();
    bt_up();
    CHECK(!cb->on_rfcomm_incoming(PHONE, 1));          /* §9.3: no host -> reject */
    attach(1);
    drain();
    uint16_t sid = open_incoming(990, 0);
    CHECK_EQ(sid, 1);
    CHECK(!cb->on_rfcomm_incoming(PHONE, 1));          /* busy */
    CHECK_EQ(g_fbt.credits_granted, 7);                /* (8192-1024)/998 */
    bproto_status_t s = get_status();
    CHECK_EQ(s.session_id, 1);
    CHECK_EQ(s.rfcomm_mtu, 990);
    CHECK_EQ(s.rfcomm_direction, 0);
    CHECK(s.flags & BPROTO_SF_RFCOMM_OPEN);
    /* unwanted open without acceptance is closed silently */
    setup();
    bt_up();
    attach(1);
    drain();
    cb->on_rfcomm_opened(PHONE, 1, 990, false, 0);
    CHECK_EQ(g_fbt.disconnect_calls, 1);
    expect_none();
    cb->on_rfcomm_closed(false, 0);
    expect_none();
    CHECK_EQ(dbg().rstate, BMGR_RS_IDLE);
}

/* Phone -> host data: credits never exceed the space, nothing is dropped,
   bytes arrive in order, DATA frames carry <= 1024 bytes. */
static void run_rx_stream(uint16_t mtu, uint8_t initial)
{
    ready();
    uint16_t sid = open_incoming(mtu, initial);
    bmgr_debug_t d = dbg();
    uint32_t cost = d.frame_cost;
    uint32_t space = 8192 - 1024;
    uint32_t phone_credits = initial + g_fbt.credits_granted;
    uint32_t consumed = 0;
    uint32_t sent = 0, received = 0;
    uint8_t pkt[2048];
    bool ok_order = true, ok_inv = true, ok_size = true;
    for (int round = 0; round < 400; round++) {
        /* phone sends while it has credits (random sizes) */
        int burst = (int)(rand() % 12);
        for (int k = 0; k < burst && consumed < phone_credits; k++) {
            uint16_t n = (uint16_t)(1 + rand() % mtu);
            for (uint16_t i = 0; i < n; i++) {
                pkt[i] = (uint8_t)(sent + i);
            }
            cb->on_rfcomm_data(pkt, n);
            consumed++;
            sent += n;
            phone_credits = initial + g_fbt.credits_granted;
            d = dbg();
            if (b2h_used() + d.credits_out * cost > space) {
                ok_inv = false;
            }
        }
        /* host reads a random number of frames */
        int reads = (int)(rand() % 10);
        for (int k = 0; k < reads && pop(&F); k++) {
            if (F.type == BPROTO_T_DATA) {
                if (F.id != sid || F.len > 1024 || F.len == 0) {
                    ok_size = false;
                }
                for (uint16_t i = 0; i < F.len; i++) {
                    if (F.p[i] != (uint8_t)(received + i)) {
                        ok_order = false;
                    }
                }
                received += F.len;
            }
            phone_credits = initial + g_fbt.credits_granted;
        }
        CHECK(consumed <= phone_credits);
    }
    while (pop(&F)) {
        if (F.type == BPROTO_T_DATA) {
            for (uint16_t i = 0; i < F.len; i++) {
                if (F.p[i] != (uint8_t)(received + i)) {
                    ok_order = false;
                }
            }
            received += F.len;
        }
    }
    CHECK(ok_inv);
    CHECK(ok_order);
    CHECK(ok_size);
    CHECK_EQ(received, sent);
    CHECK(sent > 100000);
    CHECK_EQ(dbg().rx_overflow, 0);
    bproto_status_t s = get_status();
    CHECK_EQ(s.rx_bytes, sent);
}

static void test_rx_credits_and_integrity(void)
{
    srand(1);
    run_rx_stream(990, 0);
    run_rx_stream(990, 1);
    run_rx_stream(1500, 0);     /* each packet becomes two DATA frames */
    run_rx_stream(127, 2);
}

/* Host not reading: credits stop, phone blocked, nothing dropped. */
static void test_rx_backpressure(void)
{
    ready();
    open_incoming(990, 0);
    uint8_t pkt[990];
    memset(pkt, 0x5A, sizeof(pkt));
    uint32_t sent = 0;
    for (int i = 0; i < 100; i++) {
        uint32_t credits = g_fbt.credits_granted;
        if ((uint32_t)i >= credits) {
            break;
        }
        cb->on_rfcomm_data(pkt, sizeof(pkt));
        sent += sizeof(pkt);
    }
    CHECK_EQ(g_fbt.credits_granted, 7);   /* no more credits while nobody reads */
    CHECK(b2h_used() <= 8192 - 1024);
    CHECK(L.credit_starved);
    /* the host reads: credits flow again */
    drain();
    CHECK(g_fbt.credits_granted > 7);
}

/* Events must not use space promised to outstanding credits; overflowing the
   reserve kills the host session with SLOW_CONSUMER. */
static void test_slow_consumer(void)
{
    ready();
    open_incoming(990, 0);
    CHECK_EQ(dbg().credits_out, 7);
    int events = 0;
    while (dbg().attached_gen == 1 && events < 1000) {
        cb->on_acl_connected(OTHER, false);   /* 15-byte frames */
        events++;
    }
    CHECK(events > 30);
    CHECK(events < 200);
    CHECK_EQ(dbg().attached_gen, 0);
    CHECK_EQ(dbg().killed_gen, 1);
    CHECK_EQ(L.kill_gen, 1);
    CHECK_EQ(L.kill_code, BPROTO_SLOW_CONSUMER);
    CHECK_EQ(g_fbt.disconnect_calls, 1);      /* session closed (host gone) */
    CHECK(dbg().silent);
    /* the outstanding credits' data still never overflowed */
    uint8_t pkt[990] = { 0 };
    for (int i = 0; i < 7; i++) {
        cb->on_rfcomm_data(pkt, sizeof(pkt));
    }
    CHECK_EQ(dbg().rx_overflow, 0);
    /* want_gen still names the killed generation: never re-attached */
    cb->on_post();
    CHECK_EQ(dbg().attached_gen, 0);
    CHECK_EQ(L.b2h.gen, 0);
    /* the net thread closed it; the next host attaches normally */
    attach(2);
    expect(BPROTO_T_BRIDGE_READY);
}

static void test_h2b_send(void)
{
    ready();
    uint16_t sid = open_incoming(990, 0);
    static uint8_t data[20000];
    for (size_t i = 0; i < sizeof(data); i++) {
        data[i] = (uint8_t)(i * 7 + 3);
    }
    /* wrong session id: dropped and counted */
    CHECK_EQ(host_data((uint16_t)(sid + 1), data, 10), 0);
    uint32_t off = 0;
    int guard = 0;
    while (off < sizeof(data) && guard++ < 10000) {
        off += host_data(sid, data + off, (uint32_t)(sizeof(data) - off));
        CHECK(g_fbt.send_pending);
        for (int k = 0; k < 3 && fake_bt_pump_send(); k++) {
        }
    }
    while (fake_bt_pump_send()) {
    }
    CHECK_EQ(g_fbt.sent_len, sizeof(data));
    CHECK_MEM(g_fbt.sent, data, sizeof(data));
    CHECK(g_fbt.max_send <= 990);
    bproto_status_t s = get_status();
    CHECK_EQ(s.tx_bytes, sizeof(data));
    CHECK_EQ(s.dropped_bytes, 10);
    CHECK_EQ(s.h2b_used, 0);
    /* backend delivering can_send synchronously: no recursion, all sent */
    g_fbt.sync_can_send = true;
    g_fbt.sent_len = 0;
    host_data(sid, data, 8192);
    CHECK_EQ(g_fbt.sent_len, 8192);
    CHECK(!g_fbt.send_pending);
    /* send failure: retried on the next tick */
    g_fbt.sync_can_send = false;
    g_fbt.send_rc = -1;
    g_fbt.sent_len = 0;
    host_data(sid, data, 100);
    fake_bt_pump_send();
    CHECK_EQ(g_fbt.sent_len, 0);
    g_fbt.send_rc = 0;
    advance(200);
    while (fake_bt_pump_send()) {
    }
    CHECK_EQ(g_fbt.sent_len, 100);
}

static void test_tx_stall(void)
{
    bridge_config_t c;
    default_cfg(&c);
    CHECK_EQ(c.tx_stall_timeout_ms, 10000);   /* default (BRIDGE_PROTOCOL.md §8.4) */
    setup_with(&c);
    bt_up();
    attach(1);
    drain();
    uint16_t sid = open_incoming(990, 0);
    static uint8_t data[9000];
    /* not full: no stall however long */
    host_data(sid, data, 100);
    advance(60000);
    CHECK_EQ(dbg().rstate, BMGR_RS_OPEN);
    /* full and the phone accepts nothing */
    CHECK_EQ(host_data(sid, data, sizeof(data)), 8192 - 100);
    CHECK(L.net_wait_h2b);
    advance(9000);
    CHECK_EQ(dbg().rstate, BMGR_RS_OPEN);
    /* progress restarts the timer */
    fake_bt_pump_send();
    host_data(sid, data, 990);           /* refill: still full */
    advance(9000);
    CHECK_EQ(dbg().rstate, BMGR_RS_OPEN);
    advance(1500);
    CHECK_EQ(dbg().rstate, BMGR_RS_CLOSING);
    CHECK_EQ(g_fbt.disconnect_calls, 1);
    CHECK_EQ(L.h2b_session, 0);
    CHECK_EQ(bring_used(&L.h2b), 0);
    CHECK(!L.net_wait_h2b);              /* net thread woken: resumes reading */
    drain();
    cb->on_rfcomm_closed(false, 0);
    expect(BPROTO_T_RFCOMM_CLOSED);
    bproto_rfcomm_closed_t e;
    CHECK_EQ(bproto_dec_rfcomm_closed(F.p, F.len, &e), 0);
    CHECK_EQ(e.session_id, sid);
    CHECK_EQ(e.reason, BPROTO_CLOSE_TX_STALL);
    /* stale DATA for the old session is dropped */
    CHECK_EQ(host_data(sid, data, 10), 0);
}

static void test_rfcomm_disconnect_cmd(void)
{
    ready();
    uint8_t b[2] = { 0, 0 };
    CHECK_EQ(do_cmd(BPROTO_T_RFCOMM_DISCONNECT, b, 2), BPROTO_NOT_CONNECTED);
    uint16_t sid = open_incoming(990, 0);
    bproto_put_u16(b, (uint16_t)(sid + 1));
    CHECK_EQ(do_cmd(BPROTO_T_RFCOMM_DISCONNECT, b, 2), BPROTO_NOT_CONNECTED);
    CHECK_EQ(do_cmd(BPROTO_T_RFCOMM_DISCONNECT, b, 1), BPROTO_INVALID_PARAM);
    bproto_put_u16(b, sid);
    CHECK_EQ(do_cmd(BPROTO_T_RFCOMM_DISCONNECT, b, 2), BPROTO_OK);
    CHECK_EQ(g_fbt.disconnect_calls, 1);
    /* data that arrives before the backend confirms still reaches the host, before CLOSED */
    uint8_t pkt[5] = { 1, 2, 3, 4, 5 };
    cb->on_rfcomm_data(pkt, 5);
    cb->on_rfcomm_closed(false, 0);
    expect(BPROTO_T_DATA);
    expect(BPROTO_T_RFCOMM_CLOSED);
    bproto_rfcomm_closed_t e;
    CHECK_EQ(bproto_dec_rfcomm_closed(F.p, F.len, &e), 0);
    CHECK_EQ(e.reason, BPROTO_CLOSE_HOST_REQUEST);
    CHECK_EQ(e.session_id, sid);
    /* data after CLOSED is discarded */
    cb->on_rfcomm_data(pkt, 5);
    expect_none();
    /* a backend that closes synchronously: RESPONSE still precedes CLOSED */
    sid = open_incoming(990, 0);
    g_fbt.disconnect_sync_close = true;
    bproto_put_u16(b, 0);
    uint16_t id = cmd(BPROTO_T_RFCOMM_DISCONNECT, b, 2);
    expect_response(id);
    expect(BPROTO_T_RFCOMM_CLOSED);
    CHECK_EQ(dbg().rstate, BMGR_RS_IDLE);
    /* backend never confirms: CLOSED after the close guard */
    g_fbt.disconnect_sync_close = false;
    sid = open_incoming(990, 0);
    CHECK_EQ(do_cmd(BPROTO_T_RFCOMM_DISCONNECT, b, 2), BPROTO_OK);
    advance(9900);
    expect_none();
    advance(200);
    expect(BPROTO_T_RFCOMM_CLOSED);
    CHECK_EQ(dbg().rstate, BMGR_RS_IDLE);
    cb->on_rfcomm_closed(false, 0);      /* late confirmation is ignored */
    expect_none();
}

static void connect_body(uint8_t *b, const uint8_t addr[6], uint8_t mode, uint8_t ch)
{
    memset(b, 0, 24);
    memcpy(b, addr, 6);
    b[6] = mode;
    b[7] = ch;
    if (mode == 1) {
        memcpy(b + 8, IAP2, 16);
    }
}

static void test_outgoing_connect(void)
{
    ready();
    uint8_t b[24];
    connect_body(b, PHONE, 0, 1);
    CHECK_EQ(do_cmd(BPROTO_T_RFCOMM_CONNECT, b, 23), BPROTO_INVALID_PARAM);
    connect_body(b, PHONE, 2, 1);
    CHECK_EQ(do_cmd(BPROTO_T_RFCOMM_CONNECT, b, 24), BPROTO_INVALID_PARAM);
    connect_body(b, PHONE, 0, 0);
    CHECK_EQ(do_cmd(BPROTO_T_RFCOMM_CONNECT, b, 24), BPROTO_INVALID_PARAM);
    connect_body(b, PHONE, 0, 31);
    CHECK_EQ(do_cmd(BPROTO_T_RFCOMM_CONNECT, b, 24), BPROTO_INVALID_PARAM);
    static const uint8_t zero[6] = { 0 };
    connect_body(b, zero, 1, 0);
    CHECK_EQ(do_cmd(BPROTO_T_RFCOMM_CONNECT, b, 24), BPROTO_INVALID_PARAM);
    CHECK_EQ(g_fbt.connect_calls, 0);
    /* SDP mode, success */
    connect_body(b, PHONE, 1, 0);
    CHECK_EQ(do_cmd(BPROTO_T_RFCOMM_CONNECT, b, 24), BPROTO_OK);
    CHECK_EQ(g_fbt.connect_calls, 1);
    CHECK(g_fbt.connect_has_uuid);
    CHECK_MEM(g_fbt.connect_uuid, IAP2, 16);
    CHECK(get_status().flags & BPROTO_SF_CONNECTING);
    CHECK_EQ(do_cmd(BPROTO_T_RFCOMM_CONNECT, b, 24), BPROTO_BUSY);
    CHECK(!cb->on_rfcomm_incoming(PHONE, 1));          /* busy while connecting */
    cb->on_rfcomm_opened(PHONE, 3, 990, true, 0);
    expect(BPROTO_T_RFCOMM_OPENED);
    bproto_rfcomm_opened_t o;
    CHECK_EQ(bproto_dec_rfcomm_opened(F.p, F.len, &o), 0);
    CHECK_EQ(o.direction, 1);
    CHECK_EQ(o.channel, 3);
    CHECK_EQ(do_cmd(BPROTO_T_RFCOMM_CONNECT, b, 24), BPROTO_BUSY);
    cb->on_rfcomm_closed(false, 0);
    expect(BPROTO_T_RFCOMM_CLOSED);
    /* failure reported by the backend */
    connect_body(b, PHONE, 0, 5);
    CHECK_EQ(do_cmd(BPROTO_T_RFCOMM_CONNECT, b, 24), BPROTO_OK);
    CHECK(!g_fbt.connect_has_uuid);
    CHECK_EQ(g_fbt.connect_channel, 5);
    cb->on_rfcomm_connect_failed(PHONE, 1, BPROTO_BT_ERROR, 0x04);
    expect(BPROTO_T_RFCOMM_CONNECT_FAILED);
    bproto_connect_failed_t f;
    CHECK_EQ(bproto_dec_connect_failed(F.p, F.len, &f), 0);
    CHECK_EQ(f.error, BPROTO_BT_ERROR);
    CHECK_EQ(f.bt_status, 4);
    CHECK_EQ(f.stage, 1);
    CHECK_MEM(f.addr, PHONE, 6);
    /* guard timeout: cancel, backend confirms -> TIMEOUT */
    CHECK_EQ(do_cmd(BPROTO_T_RFCOMM_CONNECT, b, 24), BPROTO_OK);
    advance(29900);
    CHECK_EQ(g_fbt.disconnect_calls, 0);
    advance(200);
    CHECK_EQ(g_fbt.disconnect_calls, 1);
    cb->on_rfcomm_connect_failed(PHONE, 0, BPROTO_CANCELLED, 0);
    expect(BPROTO_T_RFCOMM_CONNECT_FAILED);
    CHECK_EQ(bproto_dec_connect_failed(F.p, F.len, &f), 0);
    CHECK_EQ(f.error, BPROTO_TIMEOUT);
    CHECK_EQ(f.stage, 0);
    /* host cancel -> CANCELLED (backend confirms synchronously) */
    g_fbt.disconnect_sync_cancel = true;
    CHECK_EQ(do_cmd(BPROTO_T_RFCOMM_CONNECT, b, 24), BPROTO_OK);
    uint8_t z[2] = { 0, 5 };
    CHECK_EQ(do_cmd(BPROTO_T_RFCOMM_DISCONNECT, z, 2), BPROTO_NOT_CONNECTED);   /* not a session id */
    z[1] = 0;
    uint16_t id = cmd(BPROTO_T_RFCOMM_DISCONNECT, z, 2);
    expect_response(id);
    expect(BPROTO_T_RFCOMM_CONNECT_FAILED);
    CHECK_EQ(bproto_dec_connect_failed(F.p, F.len, &f), 0);
    CHECK_EQ(f.error, BPROTO_CANCELLED);
    CHECK_EQ(dbg().rstate, BMGR_RS_IDLE);
    g_fbt.disconnect_sync_cancel = false;
    /* backend never confirms the cancel: event after the close guard, a late open is dropped */
    CHECK_EQ(do_cmd(BPROTO_T_RFCOMM_CONNECT, b, 24), BPROTO_OK);
    CHECK_EQ(do_cmd(BPROTO_T_RFCOMM_DISCONNECT, z, 2), BPROTO_OK);
    advance(10100);
    expect(BPROTO_T_RFCOMM_CONNECT_FAILED);
    CHECK_EQ(bproto_dec_connect_failed(F.p, F.len, &f), 0);
    CHECK_EQ(f.error, BPROTO_CANCELLED);
    int dc = g_fbt.disconnect_calls;
    cb->on_rfcomm_opened(PHONE, 5, 990, true, 0);
    expect_none();
    CHECK_EQ(g_fbt.disconnect_calls, dc + 1);
    cb->on_rfcomm_closed(false, 0);
    CHECK_EQ(dbg().rstate, BMGR_RS_IDLE);
    /* synchronous failure inside connect(): RESPONSE OK first, then the event */
    g_fbt.connect_fail_sync = true;
    id = cmd(BPROTO_T_RFCOMM_CONNECT, b, 24);
    expect_response(id);
    CHECK_EQ(bproto_get_u16(F.p), BPROTO_OK);
    expect(BPROTO_T_RFCOMM_CONNECT_FAILED);
    /* non-zero return code: only the RESPONSE */
    g_fbt.connect_rc = BPROTO_BUSY;
    CHECK_EQ(do_cmd(BPROTO_T_RFCOMM_CONNECT, b, 24), BPROTO_BUSY);
    expect_none();
    CHECK_EQ(dbg().rstate, BMGR_RS_IDLE);
}

static void test_detach_and_reattach(void)
{
    ready();
    uint16_t sid = open_incoming(990, 0);
    uint8_t pkt[100] = { 0 };
    cb->on_rfcomm_data(pkt, sizeof(pkt));
    host_data(sid, pkt, 50);
    attach(0);                              /* host session ended */
    CHECK_EQ(g_fbt.disconnect_calls, 1);
    CHECK_EQ(L.b2h.gen, 0);
    CHECK(b2hq_empty(&L.b2h));
    CHECK_EQ(bring_used(&L.h2b), 0);
    CHECK_EQ(L.h2b_session, 0);
    CHECK(!cb->on_rfcomm_incoming(PHONE, 1));
    cb->on_rfcomm_data(pkt, sizeof(pkt));   /* discarded */
    CHECK_EQ(dbg().rx_overflow, 0);
    /* a new host while the old session is still closing */
    attach(2);
    expect(BPROTO_T_BRIDGE_READY);
    bproto_status_t s;
    CHECK_EQ(bproto_dec_status(F.p, F.len, &s), 0);
    CHECK_EQ(s.session_id, 0);
    CHECK_EQ(s.flags & (BPROTO_SF_RFCOMM_OPEN | BPROTO_SF_CONNECTING), 0);
    CHECK_EQ(s.h2b_used, 0);
    uint8_t b[24];
    connect_body(b, PHONE, 0, 1);
    CHECK_EQ(do_cmd(BPROTO_T_RFCOMM_CONNECT, b, 24), BPROTO_BUSY);
    cb->on_rfcomm_closed(false, 0);         /* backend confirms: no event */
    expect_none();
    CHECK_EQ(do_cmd(BPROTO_T_RFCOMM_CONNECT, b, 24), BPROTO_OK);
    /* detach cancels the outgoing connection silently */
    attach(0);
    CHECK_EQ(g_fbt.disconnect_calls, 2);
    cb->on_rfcomm_connect_failed(PHONE, 1, BPROTO_CANCELLED, 0);
    CHECK_EQ(dbg().rstate, BMGR_RS_IDLE);
    /* pairing settings survive */
    attach(3);
    expect(BPROTO_T_BRIDGE_READY);
    CHECK_EQ(bproto_dec_status(F.p, F.len, &s), 0);
    CHECK(s.flags & BPROTO_SF_PAIRING_MODE);
}

static void test_generations(void)
{
    ready();
    /* a command of host 1 is still queued when host 2 authenticates */
    uint16_t id1 = push_cmd_gen(1, BPROTO_T_GET_STATUS, NULL, 0);
    want(2);
    s_gen = 2;
    uint16_t id2 = push_cmd_gen(2, BPROTO_T_GET_STATUS, NULL, 0);
    cb->on_post();
    /* host 2 sees BRIDGE_READY first, then its own response; never id1's */
    expect(BPROTO_T_BRIDGE_READY);
    expect_response(id2);
    expect_none();
    (void)id1;
    /* stale command of host 1 after the switch: dropped */
    push_cmd_gen(1, BPROTO_T_GET_STATUS, NULL, 0);
    cb->on_post();
    expect_none();
    /* command of a host that authenticated and left before the BT thread ran */
    push_cmd_gen(3, BPROTO_T_GET_STATUS, NULL, 0);
    want(4);
    s_gen = 4;
    cb->on_post();
    expect(BPROTO_T_BRIDGE_READY);
    expect_none();
    CHECK_EQ(dbg().attached_gen, 4);
    /* command queue full: the BT thread wakes the net thread when it pops */
    for (int i = 0; i < 8; i++) {
        push_cmd_gen(4, BPROTO_T_GET_STATUS, NULL, 0);
    }
    bplat_mutex_lock(L.mutex);
    L.net_wait_cmd = true;
    bplat_mutex_unlock(L.mutex);
    cb->on_post();
    CHECK(!L.net_wait_cmd);
    CHECK_EQ(drain(), 8);
}

static void test_pairing(void)
{
    ready();
    uint8_t sp[3] = { BPROTO_PAIRING_ENABLE | BPROTO_PAIRING_HOST_CONFIRMS, 0, 60 };
    uint16_t id = cmd(BPROTO_T_SET_PAIRING_MODE, sp, 3);
    expect_response(id);
    expect(BPROTO_T_BT_STATE);
    bproto_bt_state_t e;
    CHECK_EQ(bproto_dec_bt_state(F.p, F.len, &e), 0);
    CHECK_EQ(e.flags, 0x47);
    CHECK_EQ(e.pairing_remaining_s, 60);
    /* host confirms */
    cb->on_pairing_confirm(PHONE, 123456, true);
    expect(BPROTO_T_PAIRING_CONFIRM_REQUEST);
    bproto_confirm_req_t r;
    CHECK_EQ(bproto_dec_confirm_req(F.p, F.len, &r), 0);
    CHECK_EQ(r.numeric_value, 123456);
    CHECK_EQ(r.flags, 1);
    CHECK_EQ(g_fbt.pairing_replies, 0);
    uint8_t rep[7];
    memcpy(rep, OTHER, 6);
    rep[6] = 1;
    CHECK_EQ(do_cmd(BPROTO_T_PAIRING_REPLY, rep, 7), BPROTO_NOT_FOUND);
    memcpy(rep, PHONE, 6);
    rep[6] = 2;
    CHECK_EQ(do_cmd(BPROTO_T_PAIRING_REPLY, rep, 7), BPROTO_INVALID_PARAM);
    rep[6] = 1;
    CHECK_EQ(do_cmd(BPROTO_T_PAIRING_REPLY, rep, 7), BPROTO_OK);
    CHECK_EQ(g_fbt.pairing_replies, 1);
    CHECK(g_fbt.reply_accept);
    CHECK_EQ(do_cmd(BPROTO_T_PAIRING_REPLY, rep, 7), BPROTO_NOT_FOUND);
    cb->on_pairing_complete(PHONE, 0, true);
    expect(BPROTO_T_PAIRING_COMPLETE);
    /* no answer within 25 s -> rejected */
    cb->on_pairing_confirm(PHONE, 1, false);
    expect(BPROTO_T_PAIRING_CONFIRM_REQUEST);
    advance(24900);
    CHECK_EQ(g_fbt.pairing_replies, 1);
    advance(200);
    CHECK_EQ(g_fbt.pairing_replies, 2);
    CHECK(!g_fbt.reply_accept);
    /* pairing mode times out at 60 s: BT_STATE, HOST_CONFIRMS kept */
    advance(35000);
    expect(BPROTO_T_BT_STATE);
    CHECK_EQ(bproto_dec_bt_state(F.p, F.len, &e), 0);
    CHECK_EQ(e.flags, BPROTO_SF_CONNECTABLE | BPROTO_SF_HOST_CONFIRMS);
    CHECK_EQ(e.pairing_remaining_s, 0);
    CHECK(!g_fbt.discoverable);
    CHECK(!g_fbt.pairing_allowed);
    expect_none();
    /* same settings again: no BT_STATE */
    sp[0] = BPROTO_PAIRING_HOST_CONFIRMS;
    sp[2] = 0;
    CHECK_EQ(do_cmd(BPROTO_T_SET_PAIRING_MODE, sp, 3), BPROTO_OK);
    expect_none();
    /* pending confirmation when the host leaves: no-host policy (pairing mode off -> reject) */
    cb->on_pairing_confirm(PHONE, 1, true);
    expect(BPROTO_T_PAIRING_CONFIRM_REQUEST);
    attach(0);
    CHECK_EQ(g_fbt.pairing_replies, 3);
    CHECK(!g_fbt.reply_accept);
    /* no host + HOST_CONFIRMS + pairing mode on -> accepted automatically */
    attach(2);
    drain();
    sp[0] = BPROTO_PAIRING_ENABLE | BPROTO_PAIRING_HOST_CONFIRMS;
    CHECK_EQ(do_cmd(BPROTO_T_SET_PAIRING_MODE, sp, 3), BPROTO_OK);
    attach(0);
    cb->on_pairing_confirm(PHONE, 1, true);
    CHECK_EQ(g_fbt.pairing_replies, 4);
    CHECK(g_fbt.reply_accept);
    /* HOST_CONFIRMS off: accepted without asking */
    attach(5);
    drain();
    sp[0] = BPROTO_PAIRING_ENABLE;
    CHECK_EQ(do_cmd(BPROTO_T_SET_PAIRING_MODE, sp, 3), BPROTO_OK);
    drain();
    cb->on_pairing_confirm(PHONE, 1, true);
    CHECK_EQ(g_fbt.pairing_replies, 5);
    CHECK(g_fbt.reply_accept);
    expect_none();
    /* short / invalid bodies */
    CHECK_EQ(do_cmd(BPROTO_T_SET_PAIRING_MODE, sp, 2), BPROTO_INVALID_PARAM);
    CHECK_EQ(do_cmd(BPROTO_T_PAIRING_REPLY, rep, 6), BPROTO_INVALID_PARAM);
    uint8_t two = 2;
    CHECK_EQ(do_cmd(BPROTO_T_SET_CONNECTABLE, &two, 1), BPROTO_INVALID_PARAM);
    uint8_t zero = 0;
    id = cmd(BPROTO_T_SET_CONNECTABLE, &zero, 1);
    expect_response(id);
    expect(BPROTO_T_BT_STATE);
    CHECK(!g_fbt.connectable);
}

static void test_acl_and_bt_disconnect(void)
{
    ready();
    uint8_t zero[6] = { 0 };
    CHECK_EQ(do_cmd(BPROTO_T_BT_DISCONNECT, zero, 6), BPROTO_NOT_CONNECTED);
    cb->on_acl_connected(PHONE, false);
    expect(BPROTO_T_ACL_CONNECTED);
    bproto_acl_event_t a;
    CHECK_EQ(bproto_dec_acl_event(F.p, F.len, &a), 0);
    CHECK_EQ(a.value, 0);
    CHECK(get_status().flags & BPROTO_SF_ACL_CONNECTED);
    CHECK_EQ(do_cmd(BPROTO_T_BT_DISCONNECT, OTHER, 6), BPROTO_NOT_CONNECTED);
    uint16_t sid = open_incoming(990, 0);
    /* BT_DISCONNECT with a session: CLOSED(HOST_REQUEST) then ACL_DISCONNECTED */
    CHECK_EQ(do_cmd(BPROTO_T_BT_DISCONNECT, zero, 6), BPROTO_OK);
    CHECK_EQ(g_fbt.acl_disconnect_calls, 1);
    CHECK_MEM(g_fbt.acl_disc_addr, PHONE, 6);
    cb->on_rfcomm_closed(true, 0x16);
    cb->on_acl_disconnected(PHONE, 0x16);
    expect(BPROTO_T_RFCOMM_CLOSED);
    bproto_rfcomm_closed_t c;
    CHECK_EQ(bproto_dec_rfcomm_closed(F.p, F.len, &c), 0);
    CHECK_EQ(c.session_id, sid);
    CHECK_EQ(c.reason, BPROTO_CLOSE_HOST_REQUEST);
    CHECK_EQ(c.hci_reason, 0);
    expect(BPROTO_T_ACL_DISCONNECTED);
    CHECK_EQ(bproto_dec_acl_event(F.p, F.len, &a), 0);
    CHECK_EQ(a.value, 0x16);
    CHECK_EQ(get_status().flags & BPROTO_SF_ACL_CONNECTED, 0);
    /* link loss with a session: CLOSED(ACL_LOST, hci) before ACL_DISCONNECTED */
    cb->on_acl_connected(PHONE, true);
    expect(BPROTO_T_ACL_CONNECTED);
    sid = open_incoming(990, 0);
    cb->on_rfcomm_closed(true, 0x08);
    cb->on_acl_disconnected(PHONE, 0x08);
    expect(BPROTO_T_RFCOMM_CLOSED);
    CHECK_EQ(bproto_dec_rfcomm_closed(F.p, F.len, &c), 0);
    CHECK_EQ(c.reason, BPROTO_CLOSE_ACL_LOST);
    CHECK_EQ(c.hci_reason, 0x08);
    expect(BPROTO_T_ACL_DISCONNECTED);
    /* backend forgets on_rfcomm_closed: the order is still CLOSED -> ACL_DISCONNECTED */
    cb->on_acl_connected(PHONE, false);
    expect(BPROTO_T_ACL_CONNECTED);
    open_incoming(990, 0);
    cb->on_acl_disconnected(PHONE, 0x13);
    expect(BPROTO_T_RFCOMM_CLOSED);
    CHECK_EQ(bproto_dec_rfcomm_closed(F.p, F.len, &c), 0);
    CHECK_EQ(c.reason, BPROTO_CLOSE_ACL_LOST);
    CHECK_EQ(c.hci_reason, 0x13);
    expect(BPROTO_T_ACL_DISCONNECTED);
    CHECK_EQ(dbg().rstate, BMGR_RS_IDLE);
    /* BT_DISCONNECT while an outgoing connection uses the link -> CANCELLED */
    cb->on_acl_connected(PHONE, true);
    expect(BPROTO_T_ACL_CONNECTED);
    uint8_t b[24];
    connect_body(b, PHONE, 1, 0);
    CHECK_EQ(do_cmd(BPROTO_T_RFCOMM_CONNECT, b, 24), BPROTO_OK);
    CHECK_EQ(do_cmd(BPROTO_T_BT_DISCONNECT, zero, 6), BPROTO_OK);
    cb->on_rfcomm_connect_failed(PHONE, 0, BPROTO_BT_ERROR, 0x16);
    expect(BPROTO_T_RFCOMM_CONNECT_FAILED);
    bproto_connect_failed_t f;
    CHECK_EQ(bproto_dec_connect_failed(F.p, F.len, &f), 0);
    CHECK_EQ(f.error, BPROTO_CANCELLED);
}

static void test_bonds_and_misc_commands(void)
{
    ready();
    g_fbt.nbonds = 2;
    memcpy(g_fbt.bonds[0].addr, PHONE, 6);
    g_fbt.bonds[0].link_key_type = 7;
    memcpy(g_fbt.bonds[1].addr, OTHER, 6);
    g_fbt.bonds[1].link_key_type = 8;
    CHECK_EQ(do_cmd(BPROTO_T_LIST_BONDS, NULL, 0), BPROTO_OK);
    uint8_t count;
    const uint8_t *ent;
    CHECK_EQ(bproto_dec_bond_list(F.p + 4, F.len - 4u, &count, &ent), 0);
    CHECK_EQ(count, 2);
    CHECK_MEM(ent, PHONE, 6);
    CHECK_EQ(ent[6], 7);
    CHECK_EQ(ent[13], 8);
    CHECK_EQ(get_status().bond_count, 2);
    uint8_t x[6] = { 9, 9, 9, 9, 9, 9 };
    CHECK_EQ(do_cmd(BPROTO_T_DELETE_BOND, x, 6), BPROTO_NOT_FOUND);
    CHECK_EQ(do_cmd(BPROTO_T_DELETE_BOND, x, 5), BPROTO_INVALID_PARAM);
    CHECK_EQ(do_cmd(BPROTO_T_DELETE_BOND, PHONE, 6), BPROTO_OK);
    CHECK_EQ(g_fbt.nbonds, 1);
    CHECK_EQ(do_cmd(BPROTO_T_CLEAR_BONDS, NULL, 0), BPROTO_OK);
    CHECK_EQ(g_fbt.nbonds, 0);
    CHECK_EQ(do_cmd(BPROTO_T_LIST_BONDS, NULL, 0), BPROTO_OK);
    CHECK_EQ(F.len, 5);
    CHECK_EQ(F.p[4], 0);
    /* unknown command type in the command range */
    CHECK_EQ(do_cmd(0x3E, "ab", 2), BPROTO_UNSUPPORTED);
    /* 0x2C is the first undefined command type after INQUIRY_CANCEL (0x2B) */
    for (uint8_t t = 0x2C; t <= 0x2F; t++) {
        CHECK_EQ(do_cmd(t, NULL, 0), BPROTO_UNSUPPORTED);
        CHECK_EQ(do_cmd(t, "ab", 2), BPROTO_UNSUPPORTED);
    }
    /* trailing bytes after a valid body are accepted */
    uint8_t sc[5] = { 1, 0xFF, 0xFF, 0xFF, 0xFF };
    CHECK_EQ(do_cmd(BPROTO_T_SET_CONNECTABLE, sc, 5), BPROTO_OK);
}

static void test_session_id_wrap_and_order(void)
{
    ready();
    uint16_t last = 0;
    for (uint32_t i = 0; i < 0x10000u; i++) {   /* ids 1..0xFFFF, then 1 again */
        CHECK(cb->on_rfcomm_incoming(PHONE, 1) || (fprintf(stderr, "i=%u\n", (unsigned)i), 0));
        cb->on_rfcomm_opened(PHONE, 1, 990, false, 0);
        cb->on_rfcomm_closed(false, 0);
        bool ok = pop(&F) && F.type == BPROTO_T_RFCOMM_OPENED;
        if (!ok) {
            CHECK(ok);
            break;
        }
        last = bproto_get_u16(F.p);
        if (i == 0xFFFEu) {
            CHECK_EQ(last, 0xFFFF);
        }
        drain();
    }
    CHECK_EQ(last, 1);    /* the 0x10000-th session wrapped past 0xFFFF to 1 (0 is skipped) */
    /* OPENED -> DATA... -> CLOSED, no DATA after CLOSED */
    uint16_t sid = open_incoming(990, 0);
    uint8_t pkt[300];
    memset(pkt, 7, sizeof(pkt));
    for (int i = 0; i < 5; i++) {
        cb->on_rfcomm_data(pkt, sizeof(pkt));
    }
    cb->on_rfcomm_closed(false, 0);
    cb->on_rfcomm_data(pkt, sizeof(pkt));
    for (int i = 0; i < 5; i++) {
        expect(BPROTO_T_DATA);
        CHECK_EQ(F.id, sid);
    }
    expect(BPROTO_T_RFCOMM_CLOSED);
    expect_none();
}

static void test_buffer_limits(void)
{
    /* MTU too large for the configured buffer: opened, then closed BRIDGE_ERROR */
    bridge_config_t c;
    default_cfg(&c);
    c.b2h_capacity = 1600;
    c.b2h_event_reserve = 500;
    c.rfcomm_initial_credits = 0;   /* no up-front budget: the channels here open with 0 */
    setup_with(&c);
    bt_up();
    attach(1);
    drain();
    open_incoming(1500, 0);
    CHECK_EQ(dbg().rstate, BMGR_RS_CLOSING);
    CHECK_EQ(g_fbt.credits_granted, 0);
    cb->on_rfcomm_closed(false, 0);
    expect(BPROTO_T_RFCOMM_CLOSED);
    bproto_rfcomm_closed_t e;
    CHECK_EQ(bproto_dec_rfcomm_closed(F.p, F.len, &e), 0);
    CHECK_EQ(e.reason, BPROTO_CLOSE_BRIDGE_ERROR);
    /* peer ignoring credits: the packet that does not fit closes the session;
       nothing partial is queued */
    open_incoming(200, 0);
    uint8_t pkt[200];
    memset(pkt, 1, sizeof(pkt));
    int n = 0;
    while (dbg().rstate == BMGR_RS_OPEN && n < 100) {
        cb->on_rfcomm_data(pkt, sizeof(pkt));
        n++;
    }
    CHECK_EQ(dbg().rstate, BMGR_RS_CLOSING);
    CHECK_EQ(dbg().rx_overflow, 200);
    CHECK(b2h_used() <= 1600);
    int data_frames = 0;
    while (pop(&F)) {
        if (F.type == BPROTO_T_DATA) {
            CHECK_EQ(F.len, 200);
            data_frames++;
        }
    }
    CHECK_EQ(data_frames, n - 1);
}

/* ---- initial credits are part of the b2h budget ------------------------ */

static uint8_t s_tx_next;      /* phone_pkt pattern: next byte value */
static uint32_t s_tx_bytes;

/* The phone sends one RFCOMM packet of n bytes (pattern continues across calls). */
static void phone_pkt(uint16_t n)
{
    static uint8_t pkt[1024];
    for (uint16_t i = 0; i < n; i++) {
        pkt[i] = s_tx_next++;
    }
    s_tx_bytes += n;
    cb->on_rfcomm_data(pkt, n);
}

/* Regression scenario, with the defaults: queue 8192, event reserve
   1024, per-frame cost 8 + 1012 = 1020, 4 initial credits (4080 bytes). */
static void test_initial_credits_budget(void)
{
    bridge_config_t c;
    default_cfg(&c);
    CHECK_EQ(c.rfcomm_initial_credits, 4);
    CHECK_EQ(c.rfcomm_max_frame, 1012);
    ready();
    open_incoming(1012, 4);
    CHECK_EQ(dbg().credits_out, 4);             /* the initial ones; top-up later (hysteresis) */
    CHECK_EQ(g_fbt.credits_granted, 0);
    /* The previous session leaves 6 DATA frames the briefly slow host has
       not read yet, then the phone closes it. */
    for (int i = 0; i < 6; i++) {
        phone_pkt(1012);
    }
    CHECK_EQ(g_fbt.credits_granted, 3);         /* 4 + 3 = 7 x 1020 = 7140 <= 7168 */
    CHECK_EQ(b2h_used(), 6120);
    cb->on_rfcomm_closed(false, 0);
    CHECK_EQ(b2h_used(), 6132);                 /* + RFCOMM_CLOSED */
    /* The phone reopens immediately: the channel is declined.  (Accepted, it
       would hold 4 credits with room for only 2 frames.) */
    bool acc = cb->on_rfcomm_incoming(PHONE, 1);
    CHECK(!acc);
    if (acc) {
        /* Old behaviour: show the consequence of accepting.  The phone
           behaves correctly and uses exactly its 4 initial credits. */
        cb->on_rfcomm_opened(PHONE, 1, 1012, false, 4);
        for (int i = 0; i < 4; i++) {
            phone_pkt(1012);
        }
        CHECK_EQ(dbg().attached_gen, 1);        /* not killed with SLOW_CONSUMER */
        CHECK_EQ(dbg().rx_overflow, 0);
        CHECK_EQ(dbg().rstate, BMGR_RS_OPEN);   /* not CLOSING(BRIDGE_ERROR) */
        return;
    }
    CHECK_EQ(dbg().rstate, BMGR_RS_IDLE);
    /* The host asks for an outgoing connection: BUSY, the backend is not called. */
    uint8_t b[24];
    connect_body(b, PHONE, 0, 1);
    uint16_t id = cmd(BPROTO_T_RFCOMM_CONNECT, b, 24);
    CHECK_EQ(g_fbt.connect_calls, 0);
    CHECK_EQ(dbg().rstate, BMGR_RS_IDLE);
    /* The host reads everything: 6 DATA, RFCOMM_CLOSED, RESPONSE(BUSY). */
    for (int i = 0; i < 6; i++) {
        expect(BPROTO_T_DATA);
        CHECK_EQ(F.len, 1012);
    }
    expect(BPROTO_T_RFCOMM_CLOSED);
    CHECK_EQ(expect_response(id), BPROTO_BUSY);
    expect_none();
    /* The phone retries: accepted; it uses all its credits, nothing overflows. */
    uint16_t sid = open_incoming(1012, 4);
    CHECK_EQ(dbg().credits_out, 4);
    uint32_t granted0 = g_fbt.credits_granted;
    for (int i = 0; i < 7; i++) {               /* 4 initial + 3 granted on the way */
        phone_pkt(1012);
    }
    CHECK_EQ(g_fbt.credits_granted - granted0, 3);
    CHECK_EQ(dbg().credits_out, 0);
    CHECK_EQ(dbg().rx_overflow, 0);
    CHECK_EQ(dbg().rstate, BMGR_RS_OPEN);
    for (int i = 0; i < 7; i++) {
        expect(BPROTO_T_DATA);
        CHECK_EQ(F.id, sid);
    }
    cb->on_rfcomm_closed(false, 0);
    expect(BPROTO_T_RFCOMM_CLOSED);
    /* ... and an outgoing connect is started again once the space is back. */
    CHECK_EQ(do_cmd(BPROTO_T_RFCOMM_CONNECT, b, 24), BPROTO_OK);
    CHECK_EQ(g_fbt.connect_calls, 1);
}

/* Exact boundary: used + 4080 <= 7168 accepted, one byte more declined. */
static void test_initial_credits_boundary(void)
{
    for (uint16_t last = 8; last <= 9; last++) {
        ready();
        open_incoming(1012, 4);
        phone_pkt(1012);
        phone_pkt(1012);
        phone_pkt(1012);
        phone_pkt(last);
        cb->on_rfcomm_closed(false, 0);
        CHECK_EQ(b2h_used(), 3080u + last);   /* 3 x 1020 + (8 + last) + RFCOMM_CLOSED 12 */
        bool acc = cb->on_rfcomm_incoming(PHONE, 1);
        CHECK_EQ(acc, last == 8);
        uint8_t b[24];
        connect_body(b, PHONE, 0, 1);
        if (!acc) {
            cmd(BPROTO_T_RFCOMM_CONNECT, b, 24);
            CHECK_EQ(g_fbt.connect_calls, 0);   /* BUSY */
        }
    }
}

/* While a channel is being set up, its initial credits are promised: events
   may not use that space (SLOW_CONSUMER instead). */
static void test_initial_credits_reserved_during_setup(void)
{
    ready();
    CHECK(cb->on_rfcomm_incoming(PHONE, 1));
    CHECK_EQ(dbg().rstate, BMGR_RS_INCOMING);
    uint32_t max_used = 0;
    int events = 0;
    while (dbg().attached_gen == 1 && events < 1000) {
        uint32_t u = b2h_used();
        max_used = u > max_used ? u : max_used;
        cb->on_acl_connected(OTHER, false);     /* 15-byte frames */
        events++;
    }
    CHECK_EQ(dbg().attached_gen, 0);            /* killed: SLOW_CONSUMER */
    CHECK_EQ(L.kill_code, BPROTO_SLOW_CONSUMER);
    CHECK(events > 200);
    CHECK(max_used <= 8192u - 4080u);
    cb->on_rfcomm_closed(false, 0);             /* the accepted channel never opened */
    CHECK_EQ(dbg().rstate, BMGR_RS_IDLE);
    /* outgoing connect: the same while CONNECTING */
    attach(2);
    drain();
    uint8_t b[24];
    connect_body(b, PHONE, 0, 1);
    CHECK_EQ(do_cmd(BPROTO_T_RFCOMM_CONNECT, b, 24), BPROTO_OK);
    max_used = 0;
    events = 0;
    while (dbg().attached_gen == 2 && events < 1000) {
        uint32_t u = b2h_used();
        max_used = u > max_used ? u : max_used;
        cb->on_acl_connected(OTHER, false);
        events++;
    }
    CHECK_EQ(dbg().attached_gen, 0);
    CHECK(max_used <= 8192u - 4080u);
}

/* ---- credit_starved / post: deterministic interleaving ---------------- */

static int s_hook_at;        /* run the net step after this many unlocks (0 = never) */
static int s_hook_pops;      /* frames the net step pops (-1 = all) */
static int s_unlocks;
static bool s_in_hook;
static int s_posts_done;
static bool s_rx_check;        /* net_pop verifies DATA against the phone_pkt pattern */
static uint16_t s_rx_sid;
static uint8_t s_rx_next;
static uint32_t s_rx_bytes;
static int s_rx_bad;

/* What the net thread does in conn_fill(): pop frames, and if it popped
   any while credit_starved is set, clear it and post - in one critical
   section.  Returns the number of frames popped. */
static int net_pop(int max)
{
    static uint8_t buf[BPROTO_MAX_FRAME];
    int popped = 0;
    bool post = false;
    bplat_mutex_lock(L.mutex);
    while ((max < 0 || popped < max) && L.b2h.gen == s_gen && b2hq_pop(&L.b2h, buf, sizeof(buf)) > 0) {
        popped++;
        if (s_rx_check && buf[2] == BPROTO_T_DATA) {
            uint16_t len = bproto_get_u16(buf + 6);
            if (bproto_get_u16(buf + 4) != s_rx_sid || len == 0 || len > 1024) {
                s_rx_bad++;
            }
            for (uint16_t i = 0; i < len; i++) {
                if (buf[8 + i] != s_rx_next++) {
                    s_rx_bad++;
                }
            }
            s_rx_bytes += len;
        }
    }
    if (popped && L.credit_starved) {
        L.credit_starved = false;
        post = true;
    }
    bplat_mutex_unlock(L.mutex);
    if (post) {
        bt_port_post();
    }
    return popped;
}

static void unlock_hook(void)
{
    if (s_in_hook || s_hook_at <= 0) {
        return;
    }
    if (++s_unlocks == s_hook_at) {
        s_in_hook = true;
        net_pop(s_hook_pops);
        s_in_hook = false;
    }
}

/* Arm the hook: the net thread runs right after the k-th unlock of the next
   BT-thread call. */
static void arm(int k, int pops)
{
    s_hook_at = k;
    s_hook_pops = pops;
    s_unlocks = 0;
    g_host_unlock_hook = unlock_hook;
}

static void disarm(void)
{
    g_host_unlock_hook = NULL;
    s_hook_at = 0;
}

/* The BT thread runs on_post for every post it has not handled yet. */
static void deliver_posts(void)
{
    while (s_posts_done < g_fbt.posts) {
        s_posts_done = g_fbt.posts;
        cb->on_post();
    }
}

/* Queue: [15-byte event][7 x 998-byte DATA] = 7001 bytes, peer at 0 credits,
   credit_starved set.  Popping the event alone frees too little for a
   credit (7168 - 6986 = 182 < 998). */
static void starve_setup(void)
{
    ready();
    open_incoming(990, 0);
    CHECK_EQ(dbg().credits_out, 7);
    cb->on_acl_connected(OTHER, false);
    for (int i = 0; i < 7; i++) {
        phone_pkt(990);
    }
    CHECK_EQ(b2h_used(), 15u + 7u * 998u);
    CHECK_EQ(dbg().credits_out, 0);
    CHECK(L.credit_starved);
    s_posts_done = g_fbt.posts;
}

static void test_credit_starved_interleavings(void)
{
    /* For every point k at which the net thread could run inside the BT
       thread's on_post: the net thread pops the first frame and posts, the
       BT thread handles that post, and after its k-th unlock the net thread
       pops everything else.  Once all posts are handled and the queue is
       empty, the peer must hold credits again. */
    int lost = 0;
    for (int k = 1; k <= 40; k++) {
        starve_setup();
        CHECK_EQ(net_pop(1), 1);           /* the event: flag cleared, post */
        CHECK_EQ(g_fbt.posts, s_posts_done + 1);
        s_posts_done = g_fbt.posts;
        arm(k, -1);
        cb->on_post();                     /* the BT thread handles that post */
        disarm();
        deliver_posts();
        net_pop(-1);
        deliver_posts();
        CHECK(b2hq_empty(&L.b2h));
        if (dbg().credits_out == 0) {
            fprintf(stderr, "  lost wake-up: net thread ran after unlock #%d of on_post\n", k);
            lost++;
        }
        CHECK_EQ(g_fbt.credits_granted - 7u, dbg().credits_out);   /* the phone used 7 */
    }
    CHECK_EQ(lost, 0);

    /* Same for the BT thread's on_rfcomm_data (the peer's last packet). */
    lost = 0;
    for (int k = 1; k <= 20; k++) {
        ready();
        open_incoming(990, 0);
        cb->on_acl_connected(OTHER, false);
        for (int i = 0; i < 6; i++) {
            phone_pkt(990);
        }
        s_posts_done = g_fbt.posts;
        arm(k, -1);
        phone_pkt(990);                    /* uses the last credit */
        disarm();
        deliver_posts();
        net_pop(-1);
        deliver_posts();
        if (dbg().credits_out == 0) {
            fprintf(stderr, "  lost wake-up: net thread ran after unlock #%d of on_rfcomm_data\n", k);
            lost++;
        }
    }
    CHECK_EQ(lost, 0);
}

/* Randomised version: the phone sends while it has credits, the host pops
   random batches, and the net thread runs at a random point inside every
   BT-thread callback.  Whenever everything has settled with an empty
   queue, the phone must hold credits; nothing is lost or reordered. */
static void test_credit_starved_random(void)
{
    srand(7);
    ready();
    s_rx_sid = open_incoming(990, 0);
    s_tx_next = s_rx_next = 0;
    s_tx_bytes = s_rx_bytes = 0;
    s_rx_bad = 0;
    s_rx_check = true;
    s_posts_done = g_fbt.posts;
    uint32_t consumed = 0;
    int stuck = 0;
    for (int round = 0; round < 20000; round++) {
        int what = rand() % 5;   /* the phone (0, 1) is faster than the host (2) */
        int k = 1 + rand() % 8;
        int pops = rand() % 5 == 0 ? -1 : rand() % 4;   /* -1: the net thread empties the queue */
        if (what <= 1 && g_fbt.credits_granted - consumed > 0) {
            /* the phone sends (mostly full packets, so it does run out of
               credits with a nearly full queue); the net thread runs
               somewhere inside */
            arm(k, pops);
            phone_pkt((uint16_t)(rand() % 4 ? 990 : 1 + rand() % 990));
            disarm();
            consumed++;
        } else if (what == 2) {
            net_pop(rand() % 4);
        } else if (what == 3 && s_posts_done < g_fbt.posts) {
            /* the BT thread handles a post; the net thread runs somewhere inside */
            s_posts_done = g_fbt.posts;
            arm(k, pops);
            cb->on_post();
            disarm();
        } else if (what == 4) {
            /* a small event between the DATA frames (popping it frees less
               than one credit's worth) */
            cb->on_acl_connected(OTHER, false);
        }
        CHECK_EQ(dbg().credits_out, g_fbt.credits_granted - consumed);
        bplat_mutex_lock(L.mutex);
        bool empty = b2hq_empty(&L.b2h);
        bplat_mutex_unlock(L.mutex);
        if (empty && s_posts_done == g_fbt.posts && g_fbt.credits_granted - consumed == 0) {
            /* settled: queue empty, no post pending, phone at 0 credits */
            stuck++;
            cb->on_tick();   /* recover like the tick safety net, so the run continues */
        }
    }
    net_pop(-1);
    deliver_posts();
    s_rx_check = false;
    CHECK_EQ(stuck, 0);
    CHECK_EQ(dbg().rx_overflow, 0);
    CHECK_EQ(s_rx_bad, 0);
    CHECK_EQ(s_rx_bytes, s_tx_bytes);
    CHECK(consumed > 2000);
    CHECK(dbg().credits_out > 0);
    CHECK_EQ(dbg().attached_gen, 1);            /* the events never overflowed */
}

/* ---- regression scenarios ------------------------------------------------------- */

/* §5.3: a host-initiated RFCOMM_CONNECT authorises pairing with its target.
   With HOST_CONFIRMS on (and pairing mode off) the Bridge accepts the
   target's confirmation by itself: no PAIRING_CONFIRM_REQUEST. */
static void test_outgoing_connect_pairing_authorised(void)
{
    ready();
    uint8_t sp[3] = { BPROTO_PAIRING_HOST_CONFIRMS, 0, 0 };   /* pairing mode off, HOST_CONFIRMS on */
    CHECK_EQ(do_cmd(BPROTO_T_SET_PAIRING_MODE, sp, 3), BPROTO_OK);
    drain();
    CHECK(dbg().host_confirms);
    CHECK(!dbg().pairing_mode);
    uint8_t b[24];
    connect_body(b, PHONE, 1, 0);
    CHECK_EQ(do_cmd(BPROTO_T_RFCOMM_CONNECT, b, 24), BPROTO_OK);
    cb->on_acl_connected(PHONE, true);
    expect(BPROTO_T_ACL_CONNECTED);
    /* another device asking meanwhile is not authorised: forwarded as usual */
    cb->on_pairing_confirm(OTHER, 111111, true);
    expect(BPROTO_T_PAIRING_CONFIRM_REQUEST);
    bproto_confirm_req_t r;
    CHECK_EQ(bproto_dec_confirm_req(F.p, F.len, &r), 0);
    CHECK_MEM(r.addr, OTHER, 6);
    CHECK_EQ(g_fbt.pairing_replies, 0);
    /* the unbonded target: accepted at once, nothing for the host to answer */
    cb->on_pairing_confirm(PHONE, 654321, true);
    CHECK_EQ(g_fbt.pairing_replies, 1);
    CHECK(g_fbt.reply_accept);
    CHECK_MEM(g_fbt.reply_addr, PHONE, 6);
    CHECK_EQ(dbg().pending_confirms, 1);          /* only OTHER's */
    expect_none();
    cb->on_pairing_complete(PHONE, 0, true);
    expect(BPROTO_T_PAIRING_COMPLETE);
    bproto_pairing_complete_t pc;
    CHECK_EQ(bproto_dec_pairing_complete(F.p, F.len, &pc), 0);
    CHECK_EQ(pc.status, 0);
    CHECK_EQ(pc.bonded, 1);
    cb->on_rfcomm_opened(PHONE, 1, 990, true, 0);
    expect(BPROTO_T_RFCOMM_OPENED);
    bproto_rfcomm_opened_t o;
    CHECK_EQ(bproto_dec_rfcomm_opened(F.p, F.len, &o), 0);
    CHECK_EQ(o.direction, 1);
    CHECK_MEM(o.addr, PHONE, 6);
    CHECK_EQ(dbg().rstate, BMGR_RS_OPEN);
    expect_none();
    /* once the connection is no longer in progress the authorisation is over */
    cb->on_pairing_confirm(PHONE, 222222, false);
    expect(BPROTO_T_PAIRING_CONFIRM_REQUEST);
    CHECK_EQ(g_fbt.pairing_replies, 1);
}

/* §5.3: the connect authorisation is only valid for addresses with no stored
   link key.  Bonded target + pairing mode on + HOST_CONFIRMS on: a new
   pairing started by a device answering as the target must reach the host. */
static void test_outgoing_connect_bonded_target_forwarded(void)
{
    ready();
    uint8_t sp[3] = { BPROTO_PAIRING_ENABLE | BPROTO_PAIRING_HOST_CONFIRMS, 0, 60 };  /* pairing mode on, HOST_CONFIRMS on */
    CHECK_EQ(do_cmd(BPROTO_T_SET_PAIRING_MODE, sp, 3), BPROTO_OK);
    drain();
    CHECK(dbg().host_confirms);
    CHECK(dbg().pairing_mode);
    memcpy(g_fbt.bonds[0].addr, PHONE, 6);
    g_fbt.bonds[0].link_key_type = 5;
    g_fbt.nbonds = 1;
    g_fbt.pairing_replies = 0;
    uint8_t b[24];
    connect_body(b, PHONE, 1, 0);
    CHECK_EQ(do_cmd(BPROTO_T_RFCOMM_CONNECT, b, 24), BPROTO_OK);
    cb->on_acl_connected(PHONE, true);
    expect(BPROTO_T_ACL_CONNECTED);
    cb->on_pairing_confirm(PHONE, 424242, true);
    expect(BPROTO_T_PAIRING_CONFIRM_REQUEST);
    bproto_confirm_req_t r;
    CHECK_EQ(bproto_dec_confirm_req(F.p, F.len, &r), 0);
    CHECK_MEM(r.addr, PHONE, 6);
    CHECK_EQ(g_fbt.pairing_replies, 0);           /* nothing auto-accepted */
    CHECK_EQ(dbg().pending_confirms, 1);
    g_fbt.nbonds = 0;
}

/* The bond list is truncated to the manager's buffer (BMGR_MAX_BONDS = 32).  A
   target bonded beyond it must still count as bonded (fail closed): the
   confirmation goes to the host instead of being auto-accepted. */
static void test_outgoing_connect_bond_beyond_buffer(void)
{
    ready();
    uint8_t sp[3] = { BPROTO_PAIRING_ENABLE | BPROTO_PAIRING_HOST_CONFIRMS, 0, 60 };
    CHECK_EQ(do_cmd(BPROTO_T_SET_PAIRING_MODE, sp, 3), BPROTO_OK);
    drain();
    CHECK(dbg().host_confirms);
    CHECK(dbg().pairing_mode);
    CHECK(FAKE_MAX_BONDS > 32);
    for (int i = 0; i < FAKE_MAX_BONDS; i++) {
        memset(&g_fbt.bonds[i], 0, sizeof g_fbt.bonds[i]);
        g_fbt.bonds[i].addr[0] = 0x02;
        g_fbt.bonds[i].addr[5] = (uint8_t)(0x40 + i);
        g_fbt.bonds[i].link_key_type = 5;
    }
    memcpy(g_fbt.bonds[35].addr, PHONE, 6);       /* beyond a 32-entry buffer */
    g_fbt.nbonds = FAKE_MAX_BONDS;
    g_fbt.pairing_replies = 0;
    uint8_t b[24];
    connect_body(b, PHONE, 1, 0);
    CHECK_EQ(do_cmd(BPROTO_T_RFCOMM_CONNECT, b, 24), BPROTO_OK);
    cb->on_acl_connected(PHONE, true);
    expect(BPROTO_T_ACL_CONNECTED);
    cb->on_pairing_confirm(PHONE, 424242, true);
    expect(BPROTO_T_PAIRING_CONFIRM_REQUEST);
    bproto_confirm_req_t r;
    CHECK_EQ(bproto_dec_confirm_req(F.p, F.len, &r), 0);
    CHECK_MEM(r.addr, PHONE, 6);
    CHECK_EQ(g_fbt.pairing_replies, 0);           /* nothing auto-accepted */
    CHECK_EQ(dbg().pending_confirms, 1);
    g_fbt.nbonds = 0;
}

/* §5.5: BT_DISCONNECT that cancels an outgoing connection replies OK even
   when the backend no longer has the ACL link (RFCOMM_CONNECT_FAILED
   (CANCELLED) follows; NOT_CONNECTED would contradict it). */
static void test_bt_disconnect_cancel_without_backend_link(void)
{
    ready();
    cb->on_acl_connected(PHONE, true);
    expect(BPROTO_T_ACL_CONNECTED);
    uint8_t b[24];
    connect_body(b, PHONE, 1, 0);
    CHECK_EQ(do_cmd(BPROTO_T_RFCOMM_CONNECT, b, 24), BPROTO_OK);
    g_fbt.acl_disconnect_rc = -1;                 /* backend: no such link */
    static const uint8_t zero[6] = { 0 };
    CHECK_EQ(do_cmd(BPROTO_T_BT_DISCONNECT, zero, 6), BPROTO_OK);
    CHECK_EQ(g_fbt.acl_disconnect_calls, 1);
    CHECK_EQ(g_fbt.disconnect_calls, 1);          /* the connect is being cancelled */
    CHECK_EQ(dbg().rstate, BMGR_RS_CONNECT_CANCELLING);
    expect_none();
    cb->on_rfcomm_connect_failed(PHONE, BPROTO_STAGE_SDP, BPROTO_CANCELLED, 0);
    expect(BPROTO_T_RFCOMM_CONNECT_FAILED);
    bproto_connect_failed_t f;
    CHECK_EQ(bproto_dec_connect_failed(F.p, F.len, &f), 0);
    CHECK_EQ(f.error, BPROTO_CANCELLED);
    expect_none();
    /* backend confirms the cancel synchronously: RESPONSE(OK), then CANCELLED */
    g_fbt.disconnect_sync_cancel = true;
    CHECK_EQ(do_cmd(BPROTO_T_RFCOMM_CONNECT, b, 24), BPROTO_OK);
    uint16_t id = cmd(BPROTO_T_BT_DISCONNECT, PHONE, 6);
    CHECK_EQ(expect_response(id), BPROTO_OK);
    expect(BPROTO_T_RFCOMM_CONNECT_FAILED);
    CHECK_EQ(bproto_dec_connect_failed(F.p, F.len, &f), 0);
    CHECK_EQ(f.error, BPROTO_CANCELLED);
    expect_none();
    CHECK_EQ(dbg().rstate, BMGR_RS_IDLE);
    /* nothing cancelled and no backend link: still NOT_CONNECTED */
    CHECK_EQ(do_cmd(BPROTO_T_BT_DISCONNECT, zero, 6), BPROTO_NOT_CONNECTED);
    CHECK_EQ(g_fbt.acl_disconnect_calls, 3);
}

/* The backend reports on_rfcomm_closed for an accepted incoming channel that
   fails before on_rfcomm_opened: back to IDLE at once, no RFCOMM_CLOSED (the
   host never saw RFCOMM_OPENED), the initial-credit reservation is freed. */
static void test_incoming_fails_before_open(void)
{
    ready();
    CHECK(cb->on_rfcomm_incoming(PHONE, 1));
    CHECK_EQ(dbg().rstate, BMGR_RS_INCOMING);
    cb->on_rfcomm_closed(false, 0x13);
    CHECK_EQ(dbg().rstate, BMGR_RS_IDLE);
    CHECK(!dbg().silent);
    expect_none();
    bproto_status_t s = get_status();
    CHECK_EQ(s.session_id, 0);
    CHECK_EQ(s.flags & (BPROTO_SF_RFCOMM_OPEN | BPROTO_SF_CONNECTING), 0);
    /* The 4 x 1020 bytes promised to the initial credits are free again:
       300 15-byte events (4500 bytes > 8192 - 4080) fit; while INCOMING
       they would have ended the host session (see
       test_initial_credits_reserved_during_setup). */
    for (int i = 0; i < 300; i++) {
        cb->on_acl_connected(OTHER, false);
    }
    CHECK_EQ(dbg().attached_gen, 1);
    CHECK_EQ(b2h_used(), 4500u);
    CHECK_EQ(drain(), 300);
    /* the phone retries: accepted, and the first visible session is id 1 */
    uint16_t sid = open_incoming(990, 4);
    CHECK_EQ(sid, 1);
    cb->on_rfcomm_closed(false, 0);
    expect(BPROTO_T_RFCOMM_CLOSED);
    /* link loss before the open: no RFCOMM_CLOSED, only ACL_DISCONNECTED */
    cb->on_acl_connected(PHONE, false);
    expect(BPROTO_T_ACL_CONNECTED);
    CHECK(cb->on_rfcomm_incoming(PHONE, 1));
    cb->on_rfcomm_closed(true, 0x08);
    CHECK_EQ(dbg().rstate, BMGR_RS_IDLE);
    cb->on_acl_disconnected(PHONE, 0x08);
    expect(BPROTO_T_ACL_DISCONNECTED);
    expect_none();
    /* host gone while INCOMING (silent), then the failure: IDLE, the next
       host can accept again */
    CHECK(cb->on_rfcomm_incoming(PHONE, 1));
    attach(0);
    CHECK(dbg().silent);
    cb->on_rfcomm_closed(false, 0);
    CHECK_EQ(dbg().rstate, BMGR_RS_IDLE);
    CHECK(!dbg().silent);
    attach(2);
    expect(BPROTO_T_BRIDGE_READY);
    sid = open_incoming(990, 0);
    CHECK_EQ(sid, 2);
}

/* bt_port.h: "the manager tolerates synchronous callbacks" - also a
   can_send delivered from inside bt_port_rfcomm_send(): nothing is sent
   twice, nothing is lost. */
static void test_can_send_reentered_from_send(void)
{
    ready();
    uint16_t sid = open_incoming(990, 0);
    static uint8_t data[10000];
    for (size_t i = 0; i < sizeof(data); i++) {
        data[i] = (uint8_t)(i * 13 + 5);
    }
    g_fbt.reenter_on_send = true;
    CHECK_EQ(host_data(sid, data, 5000), 5000);
    int guard = 0;
    while (fake_bt_pump_send() && guard++ < 1000) {
    }
    CHECK_EQ(g_fbt.sent_len, 5000);
    CHECK_MEM(g_fbt.sent, data, 5000);
    /* and with can_send delivered synchronously inside request_send() too */
    g_fbt.sync_can_send = true;
    CHECK_EQ(host_data(sid, data + 5000, 5000), 5000);
    CHECK_EQ(g_fbt.sent_len, 10000);
    CHECK_MEM(g_fbt.sent, data, 10000);
    CHECK(!g_fbt.send_pending);
    bproto_status_t s = get_status();
    CHECK_EQ(s.tx_bytes, 10000);
    CHECK_EQ(s.h2b_used, 0);
}

/* rfcomm_tx_max_chunk: host -> phone frames carry at most
   min(mtu, rfcomm_tx_max_chunk) bytes; 0 = MTU-sized frames.  Received
   frames, credits and the reported MTU are unchanged. */
static void run_tx_chunk(uint16_t chunk, uint16_t mtu, const uint16_t *lens, int nlens)
{
    bridge_config_t c;
    default_cfg(&c);
    c.rfcomm_tx_max_chunk = chunk;
    setup_with(&c);
    bt_up();
    attach(1);
    drain();
    uint16_t sid = open_incoming(mtu, 0);
    uint32_t credits = g_fbt.credits_granted;
    static uint8_t data[2048];
    for (size_t i = 0; i < sizeof(data); i++) {
        data[i] = (uint8_t)(i ^ (i >> 8));
    }
    CHECK_EQ(host_data(sid, data, sizeof(data)), sizeof(data));
    while (fake_bt_pump_send()) {
    }
    CHECK_EQ(g_fbt.sent_len, sizeof(data));
    CHECK_MEM(g_fbt.sent, data, sizeof(data));   /* in order, byte-exact */
    CHECK_EQ(g_fbt.nsend_lens, nlens);
    for (int i = 0; i < nlens && i < g_fbt.nsend_lens; i++) {
        CHECK_EQ(g_fbt.send_lens[i], lens[i]);
    }
    /* receive side untouched: full-MTU packets from the phone, same credits */
    uint8_t pkt[1024];
    memset(pkt, 0x42, sizeof(pkt));
    cb->on_rfcomm_data(pkt, mtu);
    expect(BPROTO_T_DATA);
    CHECK_EQ(F.len, mtu);
    CHECK_EQ(credits, (8192u - 1024u) / (8u + mtu));
    bproto_status_t s = get_status();
    CHECK_EQ(s.rfcomm_mtu, mtu);
    CHECK_EQ(s.tx_bytes, sizeof(data));
}

static void test_tx_max_chunk(void)
{
    bridge_config_t c;
    default_cfg(&c);
    CHECK_EQ(c.rfcomm_tx_max_chunk, 358);         /* default */
    static const uint16_t limited[] = { 358, 358, 358, 358, 358, 258 };
    run_tx_chunk(358, 990, limited, 6);
    static const uint16_t full[] = { 990, 990, 68 };
    run_tx_chunk(0, 990, full, 3);                 /* 0 restores MTU-sized frames */
    static const uint16_t small_mtu[] = { 300, 300, 300, 300, 300, 300, 248 };
    run_tx_chunk(358, 300, small_mtu, 7);          /* the MTU still bounds it */
    /* the smallest allowed limit (23) */
    default_cfg(&c);
    c.rfcomm_tx_max_chunk = 23;
    setup_with(&c);
    bt_up();
    attach(1);
    drain();
    uint16_t sid = open_incoming(990, 0);
    static uint8_t d[100];
    for (size_t i = 0; i < sizeof(d); i++) {
        d[i] = (uint8_t)i;
    }
    host_data(sid, d, sizeof(d));
    while (fake_bt_pump_send()) {
    }
    CHECK_EQ(g_fbt.sent_len, 100);
    CHECK_MEM(g_fbt.sent, d, 100);
    CHECK_EQ(g_fbt.max_send, 23);
    CHECK_EQ(g_fbt.nsend_lens, 5);
}

/* ---- configuration validation ----------------------------------------- */

static void test_config_validation(void)
{
    bridge_config_t c;
    default_cfg(&c);
    CHECK_EQ(bridge_config_validate(&c), 0);
    CHECK_EQ(c.tx_stall_timeout_ms, 10000);
    CHECK_EQ(c.idle_timeout_s, 15);
    CHECK_EQ(c.rfcomm_initial_credits, 4);
    CHECK_EQ(c.rfcomm_max_frame, 1012);

    /* initial credits x (8 + max frame) <= capacity - event reserve (7168) */
    c.rfcomm_initial_credits = 7;               /* 7140 */
    CHECK_EQ(bridge_config_validate(&c), 0);
    c.rfcomm_initial_credits = 8;               /* 8160 */
    CHECK_EQ(bridge_config_validate(&c), -1);
    CHECK_EQ(bridge_init(&c), -1);
    c.rfcomm_max_frame = 888;                   /* 8 x 896 = 7168 */
    CHECK_EQ(bridge_config_validate(&c), 0);
    c.rfcomm_max_frame = 889;
    CHECK_EQ(bridge_config_validate(&c), -1);
    default_cfg(&c);
    c.b2h_event_reserve = 4113;                 /* 4 x 1020 = 4080 > 8192 - 4113 */
    CHECK_EQ(bridge_config_validate(&c), -1);
    c.b2h_event_reserve = 4112;
    CHECK_EQ(bridge_config_validate(&c), 0);
    default_cfg(&c);
    c.rfcomm_max_frame = 0;
    CHECK_EQ(bridge_config_validate(&c), -1);
    default_cfg(&c);
    c.rfcomm_initial_credits = 0;               /* a backend without initial credits */
    CHECK_EQ(bridge_config_validate(&c), 0);

    /* rfcomm_tx_max_chunk: 0 (no limit) or >= 23 (RFCOMM minimum frame size) */
    default_cfg(&c);
    CHECK_EQ(c.rfcomm_tx_max_chunk, 358);
    CHECK_EQ(bridge_config_validate(&c), 0);
    c.rfcomm_tx_max_chunk = 0;
    CHECK_EQ(bridge_config_validate(&c), 0);
    c.rfcomm_tx_max_chunk = 1;
    CHECK_EQ(bridge_config_validate(&c), -1);
    c.rfcomm_tx_max_chunk = 22;
    CHECK_EQ(bridge_config_validate(&c), -1);
    CHECK_EQ(bridge_init(&c), -1);
    c.rfcomm_tx_max_chunk = 23;
    CHECK_EQ(bridge_config_validate(&c), 0);
    c.rfcomm_tx_max_chunk = 1012;
    CHECK_EQ(bridge_config_validate(&c), 0);
    c.rfcomm_tx_max_chunk = 65535;              /* larger than any MTU: no effect, allowed */
    CHECK_EQ(bridge_config_validate(&c), 0);

    /* TX stall must be shorter than the idle timeout (when both are on) */
    default_cfg(&c);
    c.tx_stall_timeout_ms = 15000;
    CHECK_EQ(bridge_config_validate(&c), -1);
    CHECK_EQ(bridge_init(&c), -1);
    c.tx_stall_timeout_ms = 30000;              /* the old default */
    CHECK_EQ(bridge_config_validate(&c), -1);
    c.tx_stall_timeout_ms = 14999;
    CHECK_EQ(bridge_config_validate(&c), 0);
    c.idle_timeout_s = 0;                       /* idle timeout off: any stall timeout */
    c.tx_stall_timeout_ms = 60000;
    CHECK_EQ(bridge_config_validate(&c), 0);
    default_cfg(&c);
    c.idle_timeout_s = 10;                      /* default stall 10 s is not < 10 s */
    CHECK_EQ(bridge_config_validate(&c), -1);
    c.idle_timeout_s = 11;
    CHECK_EQ(bridge_config_validate(&c), 0);

    /* buffer capacities are u16 in the Status Body */
    default_cfg(&c);
    c.b2h_capacity = 65535;
    CHECK_EQ(bridge_config_validate(&c), 0);
    c.b2h_capacity = 65536;
    CHECK_EQ(bridge_config_validate(&c), -1);
    c.b2h_capacity = 70000;                     /* would have wrapped to 4464 */
    CHECK_EQ(bridge_config_validate(&c), -1);
    CHECK_EQ(bridge_init(&c), -1);
    default_cfg(&c);
    c.h2b_capacity = 65535;
    CHECK_EQ(bridge_config_validate(&c), 0);
    c.h2b_capacity = 65536;
    CHECK_EQ(bridge_config_validate(&c), -1);
    c.h2b_capacity = 65536u + 8192u;            /* would have wrapped to 8192 */
    CHECK_EQ(bridge_config_validate(&c), -1);
    CHECK_EQ(bridge_init(&c), -1);
    default_cfg(&c);
    c.b2h_event_reserve = 0xFFFFFFF0u;          /* no wrap in the reserve check either */
    CHECK_EQ(bridge_config_validate(&c), -1);
    CHECK_EQ(bridge_config_validate(NULL), -1);

    /* and the Status Body reports the largest capacities unchanged */
    default_cfg(&c);
    c.b2h_capacity = 65535;
    c.h2b_capacity = 65535;
    setup_with(&c);
    bt_up();
    attach(1);
    expect(BPROTO_T_BRIDGE_READY);
    bproto_status_t s;
    CHECK_EQ(bproto_dec_status(F.p, F.len, &s), 0);
    CHECK_EQ(s.b2h_capacity, 65535);
    CHECK_EQ(s.h2b_capacity, 65535);
}

/* ---- inquiry (BRIDGE_PROTOCOL.md §5.11, §6.9, §6.10) -------------------- */

static uint16_t inq_start(uint8_t duration)
{
    uint8_t b[2] = { duration, 0 };
    return do_cmd(BPROTO_T_INQUIRY_START, b, 2);
}

static uint16_t inq_cancel(void)
{
    return do_cmd(BPROTO_T_INQUIRY_CANCEL, NULL, 0);
}

static void dev_addr(uint8_t out[6], int i)
{
    out[0] = 0x10;
    out[1] = 0x20;
    out[2] = 0x30;
    out[3] = (uint8_t)(i >> 16);
    out[4] = (uint8_t)(i >> 8);
    out[5] = (uint8_t)i;
}

static void inq_result_raw(const uint8_t a[6], const uint8_t *name, uint8_t n)
{
    cb->on_inquiry_result(a, 0x7A020Cu, -50, name, n);
}

static void inq_result(const uint8_t a[6], const char *name)
{
    inq_result_raw(a, (const uint8_t *)name, (uint8_t)strlen(name));
}

static bproto_inquiry_result_t expect_result(const uint8_t a[6])
{
    bproto_inquiry_result_t r;
    memset(&r, 0, sizeof(r));
    expect(BPROTO_T_INQUIRY_RESULT);
    CHECK_EQ(bproto_dec_inquiry_result(F.p, F.len, &r), 0);
    CHECK_EQ(F.id, 0);
    CHECK_MEM(r.addr, a, 6);
    CHECK_EQ(F.len, BPROTO_INQUIRY_RESULT_MIN + r.name_len);
    return r;
}

static bproto_inquiry_complete_t expect_complete(uint8_t reason)
{
    bproto_inquiry_complete_t c;
    memset(&c, 0, sizeof(c));
    expect(BPROTO_T_INQUIRY_COMPLETE);
    CHECK_EQ(F.len, BPROTO_INQUIRY_COMPLETE_LEN);
    CHECK_EQ(bproto_dec_inquiry_complete(F.p, F.len, &c), 0);
    CHECK_EQ(c.reason, reason);
    return c;
}

/* Start, results, de-duplication, completion; late / duplicate completes. */
static void test_inquiry_basic(void)
{
    ready();
    CHECK_EQ(inq_start(8), BPROTO_OK);
    CHECK_EQ(g_fbt.inquiry_start_calls, 1);
    CHECK_EQ(g_fbt.inquiry_duration, 8);
    CHECK_EQ(dbg().inq, BMGR_INQ_ACTIVE);
    expect_none();
    inq_result(PHONE, "iPhone");
    bproto_inquiry_result_t r = expect_result(PHONE);
    CHECK_EQ(r.cod, 0x7A020Cu);
    CHECK_EQ(r.rssi, -50);
    CHECK_EQ(r.name_len, 6);
    CHECK_MEM(r.name, "iPhone", 6);
    inq_result(PHONE, "Other name");          /* same address: not reported again */
    expect_none();
    cb->on_inquiry_result(OTHER, 0xFF240414u, 127, NULL, 0);   /* no name, RSSI unknown */
    r = expect_result(OTHER);
    CHECK_EQ(r.cod, 0x240414u);               /* 24 bits */
    CHECK_EQ(r.rssi, 127);
    CHECK_EQ(r.name_len, 0);
    cb->on_inquiry_result(OTHER, 0x240414u, -70, (const uint8_t *)"x", 1);   /* name upgrade */
    r = expect_result(OTHER);
    CHECK_EQ(r.name_len, 1);
    cb->on_inquiry_result(OTHER, 0x240414u, -70, (const uint8_t *)"y", 1);
    expect_none();
    cb->on_inquiry_complete(0, false);
    bproto_inquiry_complete_t c = expect_complete(BPROTO_INQUIRY_DONE);
    CHECK_EQ(c.bt_status, 0);
    CHECK_EQ(c.reported, 3);
    CHECK_EQ(c.dropped, 0);
    CHECK_EQ(dbg().inq, BMGR_INQ_IDLE);
    /* duplicate completion and stray results are ignored */
    cb->on_inquiry_complete(0, false);
    inq_result(PHONE, "iPhone");
    expect_none();
    CHECK_EQ(dbg().inq_ignored_completes, 1);
    CHECK_EQ(g_fbt.inquiry_stop_calls, 0);
    /* a new inquiry starts with a fresh table */
    CHECK_EQ(inq_start(1), BPROTO_OK);
    inq_result(PHONE, "iPhone");
    expect_result(PHONE);
    /* error from the controller -> reason 2 with its status */
    cb->on_inquiry_complete(0x0C, false);
    c = expect_complete(BPROTO_INQUIRY_ABORTED);
    CHECK_EQ(c.bt_status, 0x0C);
    CHECK_EQ(c.reported, 1);
    /* cancelled by the backend without INQUIRY_CANCEL -> reason 2 */
    CHECK_EQ(inq_start(1), BPROTO_OK);
    cb->on_inquiry_complete(0, true);
    c = expect_complete(BPROTO_INQUIRY_ABORTED);
    CHECK_EQ(c.reported, 0);
    expect_none();
    /* the inquiry did not touch the scan modes */
    CHECK(g_fbt.discoverable);
    CHECK(g_fbt.connectable);
}

static void test_inquiry_params(void)
{
    ready();
    uint8_t b[3] = { 0, 0, 0 };
    CHECK_EQ(do_cmd(BPROTO_T_INQUIRY_START, b, 2), BPROTO_INVALID_PARAM);    /* duration 0 */
    b[0] = 49;
    CHECK_EQ(do_cmd(BPROTO_T_INQUIRY_START, b, 2), BPROTO_INVALID_PARAM);
    b[0] = 255;
    CHECK_EQ(do_cmd(BPROTO_T_INQUIRY_START, b, 2), BPROTO_INVALID_PARAM);
    b[0] = 8;
    b[1] = 1;
    CHECK_EQ(do_cmd(BPROTO_T_INQUIRY_START, b, 2), BPROTO_INVALID_PARAM);    /* flags reserved */
    b[1] = 0;
    CHECK_EQ(do_cmd(BPROTO_T_INQUIRY_START, b, 1), BPROTO_INVALID_PARAM);    /* short */
    CHECK_EQ(do_cmd(BPROTO_T_INQUIRY_START, NULL, 0), BPROTO_INVALID_PARAM);
    CHECK_EQ(g_fbt.inquiry_start_calls, 0);
    CHECK_EQ(inq_cancel(), BPROTO_NOT_CONNECTED);                             /* nothing running */
    CHECK_EQ(g_fbt.inquiry_stop_calls, 0);
    /* limits and trailing bytes */
    b[0] = 48;
    b[2] = 0xEE;
    CHECK_EQ(do_cmd(BPROTO_T_INQUIRY_START, b, 3), BPROTO_OK);
    CHECK_EQ(g_fbt.inquiry_duration, 48);
    cb->on_inquiry_complete(0, false);
    expect_complete(BPROTO_INQUIRY_DONE);
    CHECK_EQ(inq_start(1), BPROTO_OK);
    CHECK_EQ(g_fbt.inquiry_duration, 1);
    cb->on_inquiry_complete(0, false);
    expect_complete(BPROTO_INQUIRY_DONE);
    /* backend refusals are passed on; the manager stays idle */
    g_fbt.inquiry_start_rc = BPROTO_BUSY;
    CHECK_EQ(inq_start(4), BPROTO_BUSY);
    CHECK_EQ(dbg().inq, BMGR_INQ_IDLE);
    g_fbt.inquiry_start_rc = BPROTO_UNSUPPORTED;    /* the firmware stub */
    CHECK_EQ(inq_start(4), BPROTO_UNSUPPORTED);
    g_fbt.inquiry_start_rc = -1;
    CHECK_EQ(inq_start(4), BPROTO_BT_ERROR);
    CHECK_EQ(dbg().inq, BMGR_INQ_IDLE);
    CHECK_EQ(inq_cancel(), BPROTO_NOT_CONNECTED);
    g_fbt.inquiry_start_rc = 0;
    uint8_t cbody[24];
    connect_body(cbody, PHONE, 0, 1);
    CHECK_EQ(do_cmd(BPROTO_T_RFCOMM_CONNECT, cbody, 24), BPROTO_OK);   /* a failed start blocks nothing */
    expect_none();
    /* controller not working: BT_NOT_READY after the parameter check */
    setup();
    g_fbt.state = BT_PORT_INITIALIZING;
    cb->on_state(BT_PORT_INITIALIZING);
    attach(1);
    expect(BPROTO_T_BRIDGE_READY);
    b[0] = 0;
    CHECK_EQ(do_cmd(BPROTO_T_INQUIRY_START, b, 2), BPROTO_INVALID_PARAM);
    CHECK_EQ(inq_start(8), BPROTO_BT_NOT_READY);
    CHECK_EQ(g_fbt.inquiry_start_calls, 0);
    bt_up();
    expect(BPROTO_T_BT_STATE);
    CHECK_EQ(inq_start(8), BPROTO_OK);
}

/* Inquiry and RFCOMM exclude each other in both directions. */
static void test_inquiry_rfcomm_exclusion(void)
{
    uint8_t cbody[24];
    uint8_t sid0[2] = { 0, 0 };
    connect_body(cbody, PHONE, 0, 1);

    /* inquiry ACTIVE / STOPPING -> RFCOMM_CONNECT BUSY, incoming declined */
    ready();
    CHECK_EQ(inq_start(8), BPROTO_OK);
    CHECK_EQ(inq_start(8), BPROTO_BUSY);                         /* one at a time */
    CHECK_EQ(g_fbt.inquiry_start_calls, 1);
    CHECK_EQ(do_cmd(BPROTO_T_RFCOMM_CONNECT, cbody, 24), BPROTO_BUSY);
    CHECK_EQ(g_fbt.connect_calls, 0);
    CHECK(!cb->on_rfcomm_incoming(PHONE, 1));
    CHECK_EQ(dbg().rstate, BMGR_RS_IDLE);
    CHECK_EQ(inq_cancel(), BPROTO_OK);
    CHECK_EQ(g_fbt.inquiry_stop_calls, 1);
    CHECK_EQ(dbg().inq, BMGR_INQ_STOPPING);
    CHECK_EQ(do_cmd(BPROTO_T_RFCOMM_CONNECT, cbody, 24), BPROTO_BUSY);
    CHECK(!cb->on_rfcomm_incoming(PHONE, 1));
    CHECK_EQ(inq_start(8), BPROTO_BUSY);
    CHECK_EQ(inq_cancel(), BPROTO_OK);                           /* idempotent while stopping */
    CHECK_EQ(g_fbt.inquiry_stop_calls, 1);
    inq_result(PHONE, "iPhone");                                 /* still reported while stopping */
    expect_result(PHONE);
    cb->on_inquiry_complete(0, true);
    bproto_inquiry_complete_t c = expect_complete(BPROTO_INQUIRY_CANCELLED);
    CHECK_EQ(c.reported, 1);
    expect_none();
    CHECK_EQ(do_cmd(BPROTO_T_RFCOMM_CONNECT, cbody, 24), BPROTO_OK);   /* idle again */
    CHECK_EQ(g_fbt.connect_calls, 1);

    /* any non-idle RFCOMM state -> INQUIRY_START BUSY */
    CHECK_EQ(dbg().rstate, BMGR_RS_CONNECTING);
    CHECK_EQ(inq_start(8), BPROTO_BUSY);
    CHECK_EQ(do_cmd(BPROTO_T_RFCOMM_DISCONNECT, sid0, 2), BPROTO_OK);
    CHECK_EQ(dbg().rstate, BMGR_RS_CONNECT_CANCELLING);
    CHECK_EQ(inq_start(8), BPROTO_BUSY);
    cb->on_rfcomm_connect_failed(PHONE, 1, BPROTO_CANCELLED, 0);
    expect(BPROTO_T_RFCOMM_CONNECT_FAILED);
    CHECK(cb->on_rfcomm_incoming(PHONE, 1));
    CHECK_EQ(dbg().rstate, BMGR_RS_INCOMING);
    CHECK_EQ(inq_start(8), BPROTO_BUSY);
    cb->on_rfcomm_opened(PHONE, 1, 990, false, 1);
    expect(BPROTO_T_RFCOMM_OPENED);
    CHECK_EQ(dbg().rstate, BMGR_RS_OPEN);
    CHECK_EQ(inq_start(8), BPROTO_BUSY);
    CHECK_EQ(do_cmd(BPROTO_T_RFCOMM_DISCONNECT, sid0, 2), BPROTO_OK);
    CHECK_EQ(dbg().rstate, BMGR_RS_CLOSING);
    CHECK_EQ(inq_start(8), BPROTO_BUSY);
    CHECK_EQ(g_fbt.inquiry_start_calls, 1);
    cb->on_rfcomm_closed(false, 0);
    expect(BPROTO_T_RFCOMM_CLOSED);
    CHECK_EQ(inq_start(8), BPROTO_OK);
    CHECK_EQ(g_fbt.inquiry_start_calls, 2);
    cb->on_inquiry_complete(0, false);
    expect_complete(BPROTO_INQUIRY_DONE);
}

/* INQUIRY_CANCEL always ends with reason 1 once it was answered OK. */
static void test_inquiry_cancel(void)
{
    ready();
    CHECK_EQ(inq_start(8), BPROTO_OK);
    CHECK_EQ(inq_cancel(), BPROTO_OK);
    cb->on_inquiry_complete(0, false);                /* the natural end raced the cancel */
    bproto_inquiry_complete_t c = expect_complete(BPROTO_INQUIRY_CANCELLED);
    CHECK_EQ(c.bt_status, 0);
    /* backend says nothing is running any more: still OK, completion follows */
    g_fbt.inquiry_stop_rc = BPROTO_NOT_CONNECTED;
    CHECK_EQ(inq_start(8), BPROTO_OK);
    CHECK_EQ(inq_cancel(), BPROTO_OK);
    CHECK_EQ(dbg().inq, BMGR_INQ_STOPPING);
    expect_none();
    cb->on_inquiry_complete(0x02, false);
    c = expect_complete(BPROTO_INQUIRY_CANCELLED);
    CHECK_EQ(c.bt_status, 0x02);
    g_fbt.inquiry_stop_rc = 0;
    /* a backend that completes synchronously inside stop(): the event still
       follows the RESPONSE; a result delivered inside the command is dropped */
    CHECK_EQ(inq_start(8), BPROTO_OK);
    inq_result(PHONE, "iPhone");
    expect_result(PHONE);
    g_fbt.inquiry_stop_sync = true;
    CHECK_EQ(inq_cancel(), BPROTO_OK);
    c = expect_complete(BPROTO_INQUIRY_CANCELLED);
    CHECK_EQ(c.reported, 1);
    CHECK_EQ(c.dropped, 1);
    expect_none();
    CHECK_EQ(dbg().inq, BMGR_INQ_IDLE);
}

/* De-duplication table: 24 devices; more new addresses count as dropped. */
static void test_inquiry_table_full(void)
{
    ready();
    CHECK_EQ(inq_start(8), BPROTO_OK);
    uint8_t a[6];
    for (int i = 0; i < 30; i++) {
        dev_addr(a, i);
        inq_result(a, "Dev");
    }
    for (int i = 0; i < (int)BMGR_INQUIRY_MAX_DEVICES; i++) {
        dev_addr(a, i);
        expect_result(a);
    }
    expect_none();
    CHECK_EQ(dbg().inq_devices, BMGR_INQUIRY_MAX_DEVICES);
    CHECK_EQ(dbg().inq_dropped, 6);
    for (int i = 0; i < (int)BMGR_INQUIRY_MAX_DEVICES; i++) {   /* known ones: silently ignored */
        dev_addr(a, i);
        inq_result(a, "Dev");
    }
    expect_none();
    CHECK_EQ(dbg().inq_dropped, 6);
    dev_addr(a, 25);                     /* untracked: cannot be de-duplicated, counts again */
    inq_result(a, "Dev");
    CHECK_EQ(dbg().inq_dropped, 7);
    for (int i = 100; i < 400; i++) {    /* saturates at 255 */
        dev_addr(a, i);
        inq_result(a, "Dev");
    }
    expect_none();
    cb->on_inquiry_complete(0, false);
    bproto_inquiry_complete_t c = expect_complete(BPROTO_INQUIRY_DONE);
    CHECK_EQ(c.reported, BMGR_INQUIRY_MAX_DEVICES);
    CHECK_EQ(c.dropped, 255);
}

/* Names: <= 32 bytes, cut on a UTF-8 boundary, invalid UTF-8 cut at the last
   valid character, entirely invalid -> empty. */
static void test_inquiry_names(void)
{
    static const struct {
        const char *hex;
        size_t want;
    } k[] = {
        { "", 0 },
        { "41424344", 4 },
        /* 40 ASCII bytes -> 32 */
        { "30313233343536373839303132333435363738393031323334353637383930313233343536373839", 32 },
        /* exactly 32 bytes */
        { "3031323334353637383930313233343536373839303132333435363738393031", 32 },
        /* "a" + 11 x U+4E2D: the 11th char would end at byte 34 -> 31 */
        { "61e4b8ade4b8ade4b8ade4b8ade4b8ade4b8ade4b8ade4b8ade4b8ade4b8ade4b8ad", 31 },
        /* U+1F600 straddling byte 32 after 30 ASCII bytes -> 30 */
        { "616161616161616161616161616161616161616161616161616161616161f09f9880", 30 },
        /* name cut mid-sequence by the device (shortened local name) */
        { "4142e4b8", 2 },
        /* invalid byte in the middle */
        { "4142ff4344", 2 },
        /* surrogate */
        { "41eda080", 1 },
        /* entirely invalid */
        { "c0afc0af", 0 },
        { "80", 0 },
        /* NUL padding */
        { "4142430000", 3 },
    };
    ready();
    CHECK_EQ(inq_start(8), BPROTO_OK);
    for (size_t i = 0; i < sizeof(k) / sizeof(k[0]); i++) {
        uint8_t raw[255], a[6];
        size_t n = test_hex(k[i].hex, raw, sizeof(raw));
        dev_addr(a, (int)i);
        inq_result_raw(a, raw, (uint8_t)n);
        bproto_inquiry_result_t r = expect_result(a);
        if (r.name_len != k[i].want) {
            fprintf(stderr, "  name case %u\n", (unsigned)i);
        }
        CHECK_EQ(r.name_len, k[i].want);
        CHECK_MEM(r.name, raw, k[i].want);
    }
    /* a raw name of 255 bytes */
    uint8_t big[255], a[6];
    memset(big, 'z', sizeof(big));
    dev_addr(a, 99);
    inq_result_raw(a, big, 255);
    bproto_inquiry_result_t r = expect_result(a);
    CHECK_EQ(r.name_len, 32);
}

/* INQUIRY_RESULT is droppable: with a stalled host, results never use the
   event reserve and never cause SLOW_CONSUMER; INQUIRY_COMPLETE still gets
   through and follows every reported result. */
static void test_inquiry_droppable_stalled_host(void)
{
    ready();
    CHECK_EQ(inq_start(8), BPROTO_OK);       /* the host does not read from here on */
    const uint32_t cap = CFG.c.b2h_capacity, reserve = CFG.c.b2h_event_reserve;
    while (b2h_used() + 15u <= cap - reserve - 60u) {
        cb->on_acl_connected(OTHER, false);  /* mandatory, 15 bytes */
    }
    uint8_t a[6];
    for (int i = 0; i < (int)BMGR_INQUIRY_MAX_DEVICES; i++) {
        dev_addr(a, i);
        inq_result(a, "Dev");                /* 22-byte frames */
    }
    bmgr_debug_t d = dbg();
    CHECK_EQ(d.attached_gen, 1);
    CHECK(d.inq_reported >= 1);
    CHECK(d.inq_dropped >= 1);
    CHECK_EQ(d.inq_reported + d.inq_dropped, BMGR_INQUIRY_MAX_DEVICES);
    CHECK(b2h_used() <= cap - reserve);      /* the event reserve is untouched */
    uint8_t reported = d.inq_reported, dropped = d.inq_dropped;
    /* mandatory events can still use the whole reserve (minus the completion) */
    while (b2h_used() + 15u + 12u <= cap) {
        cb->on_acl_connected(OTHER, false);
    }
    CHECK_EQ(dbg().attached_gen, 1);
    dev_addr(a, 50);
    inq_result(a, "Dev");                    /* no room at all: dropped, no SLOW_CONSUMER */
    CHECK_EQ(dbg().attached_gen, 1);
    CHECK_EQ(L.kill_gen, 0);
    dropped++;
    cb->on_inquiry_complete(0, false);
    CHECK_EQ(dbg().attached_gen, 1);
    CHECK_EQ(L.kill_gen, 0);
    /* the host reads: results first, the completion last */
    int results = 0;
    bool complete = false;
    while (pop(&F)) {
        if (F.type == BPROTO_T_INQUIRY_RESULT) {
            CHECK(!complete);
            results++;
        } else if (F.type == BPROTO_T_INQUIRY_COMPLETE) {
            CHECK(!complete);
            complete = true;
            bproto_inquiry_complete_t c;
            CHECK_EQ(bproto_dec_inquiry_complete(F.p, F.len, &c), 0);
            CHECK_EQ(c.reason, BPROTO_INQUIRY_DONE);
            CHECK_EQ(c.reported, reported);
            CHECK_EQ(c.dropped, dropped);
        }
    }
    CHECK(complete);
    CHECK_EQ(results, reported);
    /* mandatory events beyond the queue still end the session as before,
       and that stops the running inquiry */
    CHECK_EQ(inq_start(8), BPROTO_OK);
    while (dbg().attached_gen == 1) {
        cb->on_acl_connected(OTHER, false);
    }
    CHECK_EQ(L.kill_code, BPROTO_SLOW_CONSUMER);
    CHECK_EQ(g_fbt.inquiry_stop_calls, 1);
    CHECK(dbg().inq_silent);
}

/* A later sighting with a name upgrades a result that was reported without
   one: at most two results per address, the second only as an upgrade. */
static void test_inquiry_name_upgrade(void)
{
    uint8_t a[6], b[6], c3[6], d[6], e5[6];
    dev_addr(a, 1);
    dev_addr(b, 2);
    dev_addr(c3, 3);
    dev_addr(d, 4);
    dev_addr(e5, 5);
    ready();
    CHECK_EQ(inq_start(8), BPROTO_OK);
    /* unnamed, then named (other CoD / RSSI): two results, the second named */
    cb->on_inquiry_result(a, 0x240404u, -80, NULL, 0);
    bproto_inquiry_result_t r = expect_result(a);
    CHECK_EQ(r.name_len, 0);
    cb->on_inquiry_result(a, 0x7A020Cu, -42, (const uint8_t *)"Phone", 5);
    r = expect_result(a);
    CHECK_EQ(r.name_len, 5);
    CHECK_MEM(r.name, "Phone", 5);
    CHECK_EQ(r.cod, 0x7A020Cu);
    CHECK_EQ(r.rssi, -42);
    inq_result(a, "Phone");                     /* nothing more for this address */
    cb->on_inquiry_result(a, 0, 0, NULL, 0);
    expect_none();
    /* named first: one result only */
    inq_result(b, "Named");
    expect_result(b);
    inq_result(b, "Other");
    cb->on_inquiry_result(b, 0, 0, NULL, 0);
    expect_none();
    /* unnamed, unnamed: one */
    cb->on_inquiry_result(c3, 0x240404u, -60, NULL, 0);
    expect_result(c3);
    cb->on_inquiry_result(c3, 0x240404u, -61, NULL, 0);
    expect_none();
    /* unnamed, named, named: two */
    cb->on_inquiry_result(d, 0x240404u, -60, NULL, 0);
    expect_result(d);
    inq_result(d, "Dee");
    r = expect_result(d);
    CHECK_EQ(r.name_len, 3);
    inq_result(d, "Dee");
    expect_none();
    /* a name that is empty after UTF-8 validation counts as unnamed */
    static const uint8_t bad[] = { 0xC0, 0xAF, 0xC0, 0xAF };
    inq_result_raw(e5, bad, sizeof(bad));
    r = expect_result(e5);
    CHECK_EQ(r.name_len, 0);
    inq_result_raw(e5, bad, sizeof(bad));       /* still unnamed: nothing */
    expect_none();
    inq_result(e5, "Eve");
    r = expect_result(e5);
    CHECK_EQ(r.name_len, 3);
    cb->on_inquiry_complete(0, false);
    bproto_inquiry_complete_t c = expect_complete(BPROTO_INQUIRY_DONE);
    CHECK_EQ(c.reported, 2 + 1 + 1 + 2 + 2);    /* every result sent */
    CHECK_EQ(c.dropped, 0);
    CHECK_EQ(dbg().inq_devices, 5);
}

/* A dropped upgrade is not counted again, leaves the entry open and is sent
   when a named sighting arrives after the host drained. */
static void test_inquiry_name_upgrade_dropped(void)
{
    uint8_t a[6], b[6];
    dev_addr(a, 1);
    dev_addr(b, 2);
    ready();
    CHECK_EQ(inq_start(8), BPROTO_OK);
    cb->on_inquiry_result(a, 0x240404u, -80, NULL, 0);
    expect_result(a);
    /* first sighting dropped (no room), unnamed */
    const uint32_t cap = CFG.c.b2h_capacity, reserve = CFG.c.b2h_event_reserve;
    while (b2h_used() + 15u <= cap - reserve) {
        cb->on_acl_connected(OTHER, false);
    }
    cb->on_inquiry_result(b, 0x240404u, -80, NULL, 0);
    CHECK_EQ(dbg().inq_dropped, 1);
    /* upgrade of a: no room -> dropped, not counted */
    inq_result(a, "Phone");
    CHECK_EQ(dbg().inq_dropped, 1);
    CHECK_EQ(dbg().inq_reported, 1);
    CHECK_EQ(dbg().attached_gen, 1);
    /* c: first (unnamed) sighting dropped, then seen again WITH a name and
       dropped again (queue still full): both counted, nothing sent */
    uint8_t c4[6];
    dev_addr(c4, 3);
    cb->on_inquiry_result(c4, 0x240404u, -80, NULL, 0);
    CHECK_EQ(dbg().inq_dropped, 2);
    inq_result(c4, "Cee");
    CHECK_EQ(dbg().inq_dropped, 3);             /* c contributed 2 */
    CHECK_EQ(dbg().inq_reported, 1);
    CHECK_EQ(dbg().attached_gen, 1);
    /* the host drains */
    while (pop(&F)) {
    }
    /* a named sighting again: now it fits */
    inq_result(a, "Phone");
    bproto_inquiry_result_t r = expect_result(a);
    CHECK_EQ(r.name_len, 5);
    inq_result(a, "Phone");
    expect_none();
    /* b: the first sighting was dropped; a later named one is tried once */
    inq_result(b, "Bee");
    r = expect_result(b);
    CHECK_EQ(r.name_len, 3);
    inq_result(b, "Bee");
    expect_none();
    cb->on_inquiry_complete(0, false);
    bproto_inquiry_complete_t c = expect_complete(BPROTO_INQUIRY_DONE);
    CHECK_EQ(c.reported, 3);
    CHECK_EQ(c.dropped, 3);                     /* b: 1, c: 2 */
}

/* Host session end: the inquiry is stopped and its completion swallowed; a
   new host gets BUSY until the backend completes, and none of the old
   inquiry's events. */
static void test_inquiry_host_detach(void)
{
    uint8_t cbody[24];
    connect_body(cbody, PHONE, 0, 1);
    ready();
    CHECK_EQ(inq_start(8), BPROTO_OK);
    inq_result(PHONE, "iPhone");
    expect_result(PHONE);
    attach(0);
    CHECK_EQ(g_fbt.inquiry_stop_calls, 1);
    CHECK_EQ(dbg().inq, BMGR_INQ_STOPPING);
    CHECK(dbg().inq_silent);
    attach(2);
    expect(BPROTO_T_BRIDGE_READY);
    inq_result(OTHER, "Speaker");                 /* late result of the old inquiry */
    expect_none();
    CHECK_EQ(inq_start(8), BPROTO_BUSY);
    CHECK_EQ(inq_cancel(), BPROTO_NOT_CONNECTED);  /* not this host's inquiry */
    CHECK_EQ(g_fbt.inquiry_stop_calls, 1);
    CHECK_EQ(do_cmd(BPROTO_T_RFCOMM_CONNECT, cbody, 24), BPROTO_BUSY);
    CHECK(!cb->on_rfcomm_incoming(PHONE, 1));
    cb->on_inquiry_complete(0, true);
    expect_none();                                 /* swallowed */
    CHECK_EQ(dbg().inq, BMGR_INQ_IDLE);
    CHECK(!dbg().inq_silent);
    CHECK_EQ(inq_start(8), BPROTO_OK);
    CHECK_EQ(g_fbt.inquiry_start_calls, 2);
    inq_result(PHONE, "iPhone");
    expect_result(PHONE);
    cb->on_inquiry_complete(0, false);
    bproto_inquiry_complete_t c = expect_complete(BPROTO_INQUIRY_DONE);
    CHECK_EQ(c.reported, 1);
    /* detach after INQUIRY_CANCEL: no second stop, completion swallowed */
    CHECK_EQ(inq_start(8), BPROTO_OK);
    CHECK_EQ(inq_cancel(), BPROTO_OK);
    CHECK_EQ(g_fbt.inquiry_stop_calls, 2);
    attach(0);
    CHECK_EQ(g_fbt.inquiry_stop_calls, 2);
    CHECK(dbg().inq_silent);
    attach(3);
    expect(BPROTO_T_BRIDGE_READY);
    cb->on_inquiry_complete(0, true);
    expect_none();
    CHECK_EQ(inq_start(8), BPROTO_OK);
}

/* Host pre-emption during an inquiry without a detach (generation 0) in
   between: the new host sees nothing of the old scan and gets BUSY until the
   backend completes it. */
static void test_inquiry_host_preempted(void)
{
    ready();
    CHECK_EQ(inq_start(8), BPROTO_OK);
    inq_result(PHONE, "iPhone");
    expect_result(PHONE);
    attach(2);                                    /* straight from host 1 to host 2 */
    expect(BPROTO_T_BRIDGE_READY);
    CHECK(dbg().inq_silent);
    CHECK_EQ(g_fbt.inquiry_stop_calls, 1);
    inq_result(OTHER, "Speaker");                 /* still the old scan */
    expect_none();
    CHECK_EQ(inq_start(8), BPROTO_BUSY);
    CHECK_EQ(g_fbt.inquiry_start_calls, 1);
    cb->on_inquiry_complete(0, true);             /* the old scan's completion */
    expect_none();
    CHECK_EQ(dbg().inq, BMGR_INQ_IDLE);
    CHECK_EQ(inq_start(8), BPROTO_OK);
    CHECK_EQ(g_fbt.inquiry_start_calls, 2);
    inq_result(PHONE, "iPhone");                  /* a fresh table: reported again */
    expect_result(PHONE);
    cb->on_inquiry_complete(0, false);
    bproto_inquiry_complete_t c = expect_complete(BPROTO_INQUIRY_DONE);
    CHECK_EQ(c.reported, 1);
    CHECK_EQ(c.dropped, 0);
}

/* An inquiry started right after an RFCOMM session closed, while DATA of that
   session is still queued to a host that does not read: results only use the
   space below capacity - event reserve and never cause SLOW_CONSUMER. */
static void test_inquiry_after_session_with_queued_data(void)
{
    ready();
    open_incoming(990, 0);
    uint8_t pkt[990];
    memset(pkt, 0x5A, sizeof(pkt));
    for (int i = 0; i < 7; i++) {
        cb->on_rfcomm_data(pkt, sizeof(pkt));
    }
    cb->on_rfcomm_closed(false, 0);               /* RFCOMM_CLOSED queued behind the DATA */
    const uint32_t cap = CFG.c.b2h_capacity, reserve = CFG.c.b2h_event_reserve;
    CHECK(b2h_used() > cap - reserve - 400u);     /* nearly no room for results */
    {   /* the host does not read, so the response stays queued behind the DATA */
        uint8_t sb[2] = { 8, 0 };
        cmd(BPROTO_T_INQUIRY_START, sb, 2);
        CHECK_EQ(dbg().inq, BMGR_INQ_ACTIVE);
    }
    uint8_t a[6];
    for (int i = 0; i < (int)BMGR_INQUIRY_MAX_DEVICES; i++) {
        dev_addr(a, i);
        inq_result(a, "Dev");
    }
    CHECK(b2h_used() <= cap - reserve);
    CHECK_EQ(dbg().attached_gen, 1);
    CHECK_EQ(L.kill_code, 0);
    bmgr_debug_t d = dbg();
    CHECK(d.inq_dropped >= 1);
    CHECK_EQ(d.inq_reported + d.inq_dropped, BMGR_INQUIRY_MAX_DEVICES);
    uint8_t reported = d.inq_reported, dropped = d.inq_dropped;
    cb->on_inquiry_complete(0, false);
    CHECK_EQ(dbg().attached_gen, 1);
    CHECK_EQ(L.kill_code, 0);
    int results = 0;
    bool complete = false;
    while (pop(&F)) {
        if (F.type == BPROTO_T_INQUIRY_RESULT) {
            results++;
        } else if (F.type == BPROTO_T_INQUIRY_COMPLETE) {
            bproto_inquiry_complete_t c;
            CHECK_EQ(bproto_dec_inquiry_complete(F.p, F.len, &c), 0);
            CHECK_EQ(c.reported, reported);
            CHECK_EQ(c.dropped, dropped);
            complete = true;
        }
    }
    CHECK(complete);
    CHECK_EQ(results, reported);
}

/* Controller leaving WORKING: exactly one INQUIRY_COMPLETE(2), whether or not
   the backend completes afterwards (or before). */
static void test_inquiry_controller_down(void)
{
    ready();
    CHECK_EQ(inq_start(8), BPROTO_OK);
    inq_result(PHONE, "iPhone");
    expect_result(PHONE);
    g_fbt.state = BT_PORT_OFF;
    cb->on_state(BT_PORT_OFF);
    bproto_inquiry_complete_t c = expect_complete(BPROTO_INQUIRY_ABORTED);
    CHECK_EQ(c.bt_status, 0);
    CHECK_EQ(c.reported, 1);
    expect(BPROTO_T_BT_STATE);
    CHECK_EQ(dbg().inq, BMGR_INQ_IDLE);
    CHECK_EQ(g_fbt.inquiry_stop_calls, 1);        /* best-effort stop of the backend's scan */
    cb->on_inquiry_complete(0x1F, false);         /* the backend's own completion: late */
    expect_none();
    CHECK_EQ(dbg().inq_ignored_completes, 1);
    CHECK_EQ(inq_start(8), BPROTO_BT_NOT_READY);
    bt_up();
    expect(BPROTO_T_BT_STATE);
    /* the backend never completes: nothing more is needed */
    CHECK_EQ(inq_start(8), BPROTO_OK);
    g_fbt.state = BT_PORT_ERROR;
    cb->on_state(BT_PORT_ERROR);
    expect_complete(BPROTO_INQUIRY_ABORTED);
    expect(BPROTO_T_BT_STATE);
    bt_up();
    expect(BPROTO_T_BT_STATE);
    CHECK_EQ(inq_start(8), BPROTO_OK);
    /* the backend completes first (with the controller's status), then the
       state change: still exactly one event */
    cb->on_inquiry_complete(0x1F, false);
    c = expect_complete(BPROTO_INQUIRY_ABORTED);
    CHECK_EQ(c.bt_status, 0x1F);
    g_fbt.state = BT_PORT_OFF;
    cb->on_state(BT_PORT_OFF);
    expect(BPROTO_T_BT_STATE);
    expect_none();
    /* a silent (host-less) inquiry just ends */
    bt_up();
    expect(BPROTO_T_BT_STATE);
    CHECK_EQ(inq_start(8), BPROTO_OK);
    attach(0);
    g_fbt.state = BT_PORT_OFF;
    cb->on_state(BT_PORT_OFF);
    CHECK_EQ(dbg().inq, BMGR_INQ_IDLE);
    bt_up();
    attach(2);
    expect(BPROTO_T_BRIDGE_READY);
    expect_none();
    CHECK_EQ(inq_start(8), BPROTO_OK);
}

/* Guard: duration + 5 s while running, 5 s after a stop. */
static void test_inquiry_guard(void)
{
    ready();
    CHECK_EQ(inq_start(1), BPROTO_OK);          /* 1.28 s + 5 s */
    advance(1280 + BMGR_INQUIRY_GUARD_MS - 100);
    CHECK_EQ(dbg().inq, BMGR_INQ_ACTIVE);
    expect_none();
    advance(200);
    bproto_inquiry_complete_t c = expect_complete(BPROTO_INQUIRY_ABORTED);
    CHECK_EQ(c.bt_status, 0);
    CHECK_EQ(dbg().inq, BMGR_INQ_IDLE);
    CHECK_EQ(g_fbt.inquiry_stop_calls, 1);       /* best-effort stop */
    cb->on_inquiry_complete(0, true);            /* late */
    expect_none();
    CHECK_EQ(dbg().inq_ignored_completes, 1);
    /* after a cancel: 5 s */
    CHECK_EQ(inq_start(48), BPROTO_OK);
    advance(1000);
    CHECK_EQ(inq_cancel(), BPROTO_OK);
    CHECK_EQ(g_fbt.inquiry_stop_calls, 2);
    advance(BMGR_INQUIRY_GUARD_MS - 100);
    CHECK_EQ(dbg().inq, BMGR_INQ_STOPPING);
    expect_none();
    advance(200);
    expect_complete(BPROTO_INQUIRY_ABORTED);
    CHECK_EQ(g_fbt.inquiry_stop_calls, 2);       /* not asked again */
    cb->on_inquiry_complete(0, true);
    expect_none();
    /* silent inquiry of a detached host: the guard frees the next host */
    CHECK_EQ(inq_start(8), BPROTO_OK);
    attach(0);
    attach(2);
    expect(BPROTO_T_BRIDGE_READY);
    CHECK_EQ(inq_start(8), BPROTO_BUSY);
    advance(BMGR_INQUIRY_GUARD_MS + 100);
    expect_none();
    CHECK_EQ(dbg().inq, BMGR_INQ_IDLE);
    CHECK_EQ(inq_start(8), BPROTO_OK);
}

/* The §5.3 teardown window: a session silently closing after its host left is
   not idle for the next host either -> INQUIRY_START BUSY until it is gone. */
static void test_inquiry_teardown_window(void)
{
    ready();
    open_incoming(990, 1);
    attach(0);
    CHECK_EQ(dbg().rstate, BMGR_RS_CLOSING);
    CHECK(dbg().silent);
    attach(2);
    expect(BPROTO_T_BRIDGE_READY);
    CHECK_EQ(inq_start(8), BPROTO_BUSY);
    CHECK_EQ(g_fbt.inquiry_start_calls, 0);
    cb->on_rfcomm_closed(false, 0);
    expect_none();
    CHECK_EQ(inq_start(8), BPROTO_OK);
}

void suite_manager(void)
{
    RUN(test_attach_snapshot_and_status);
    RUN(test_bt_not_ready_and_state_events);
    RUN(test_incoming_policy);
    RUN(test_rx_credits_and_integrity);
    RUN(test_rx_backpressure);
    RUN(test_slow_consumer);
    RUN(test_h2b_send);
    RUN(test_tx_stall);
    RUN(test_rfcomm_disconnect_cmd);
    RUN(test_outgoing_connect);
    RUN(test_detach_and_reattach);
    RUN(test_generations);
    RUN(test_pairing);
    RUN(test_acl_and_bt_disconnect);
    RUN(test_bonds_and_misc_commands);
    RUN(test_session_id_wrap_and_order);
    RUN(test_buffer_limits);
    RUN(test_initial_credits_budget);
    RUN(test_initial_credits_boundary);
    RUN(test_initial_credits_reserved_during_setup);
    RUN(test_credit_starved_interleavings);
    RUN(test_credit_starved_random);
    RUN(test_outgoing_connect_pairing_authorised);
    RUN(test_outgoing_connect_bonded_target_forwarded);
    RUN(test_outgoing_connect_bond_beyond_buffer);
    RUN(test_bt_disconnect_cancel_without_backend_link);
    RUN(test_incoming_fails_before_open);
    RUN(test_can_send_reentered_from_send);
    RUN(test_tx_max_chunk);
    RUN(test_config_validation);
    RUN(test_inquiry_basic);
    RUN(test_inquiry_params);
    RUN(test_inquiry_rfcomm_exclusion);
    RUN(test_inquiry_cancel);
    RUN(test_inquiry_table_full);
    RUN(test_inquiry_names);
    RUN(test_inquiry_name_upgrade);
    RUN(test_inquiry_name_upgrade_dropped);
    RUN(test_inquiry_droppable_stalled_host);
    RUN(test_inquiry_host_detach);
    RUN(test_inquiry_host_preempted);
    RUN(test_inquiry_after_session_with_queued_data);
    RUN(test_inquiry_controller_down);
    RUN(test_inquiry_guard);
    RUN(test_inquiry_teardown_window);
}
