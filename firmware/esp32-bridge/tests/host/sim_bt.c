/*
 * sim_bt.c - bt_port.h implemented by a simulated controller + one phone.
 *
 * Single-thread contract exactly like the BTstack backend: sim_bt_run() is
 * the BT thread; every callback is invoked from it; bt_port_post() is the
 * only function other threads call.  Reactions to bt_port_* requests are
 * never delivered synchronously - they are recorded and processed on the
 * next loop iteration, like real stack events.
 *
 * The phone model mirrors tools/mock_bridge.py (_Phone): modes echo / sink /
 * source (test pattern = concatenated 32-bit big-endian counters), token
 * bucket rate limits per direction (rate 0 = stalled), an echo backlog
 * limited by --phone-buffer, SDP services UUID -> channel, numeric
 * comparison pairing, connection stages of --connect-delay each and the same
 * failure kinds (page_timeout, auth_failure, sdp_not_found, rfcomm_refused,
 * hang).  Credits: the phone only sends while it holds RFCOMM credits granted
 * by bridge_manager; the bridge may only send inside on_rfcomm_can_send,
 * which is delivered while the phone can accept a full MTU.
 *
 * Inquiry: the phone (--phone-addr / --phone-name, Class of Device 0x7A020C)
 * and one other discoverable device (11:22:33:44:55:66 "Mock Speaker",
 * 0x240414) answer; the phone is seen twice (the backend does not
 * de-duplicate, bridge_manager does).  Completion after duration x 1.28 s,
 * or on the next loop pass after bt_port_inquiry_stop().  When the
 * controller leaves WORKING the inquiry is dropped without a completion
 * (bridge_manager tolerates both).
 */
#define _GNU_SOURCE
#include "sim_bt.h"

#include <ctype.h>
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "bridge.h"
#include "bridge_platform.h"
#include "bt_le_port.h"
#include "bridge_proto.h"
#include "bt_port.h"
#include "host_platform.h"

#define TAG "sim_bt"
#define TICK_MS 100u
#define PUMP_MS 5u
#define MAX_BONDS 16
#define CMDQ 16
#define OUTBOX_CAP (64u * 1024u)

#define HCI_PAGE_TIMEOUT 0x04
#define HCI_AUTH_FAILURE 0x05
#define HCI_CONN_TIMEOUT 0x08
#define HCI_LIMITED_RESOURCES 0x0D
#define HCI_LOCAL_TERMINATED 0x16
#define HCI_PAIRING_NOT_ALLOWED 0x18

typedef struct {
    double rate;     /* < 0 unlimited, 0 stalled */
    double tokens;
    uint64_t last;
} bucket_t;

typedef struct {
    uint8_t *buf;
    uint32_t cap, rd, used;
} ring_t;

typedef enum { RF_NONE = 0, RF_ATTEMPT, RF_OPEN } rf_t;

#define STEP_WAIT_PAIRING (-2)   /* outgoing attempt waits for bt_port_pairing_reply() */

static struct {
    sim_cfg_t cfg;
    const bt_port_callbacks_t *cb;
    pthread_mutex_t mu;
    pthread_cond_t cv;
    bool post_pending;
    char cmds[CMDQ][256];
    int cmd_head, cmd_count;
    bool quit;

    bt_port_state_t state;
    bool discoverable, connectable, pairing_allowed;
    bt_port_bond_t bonds[MAX_BONDS];
    int nbonds;

    bool acl_up;
    rf_t rf;
    uint8_t rf_channel;
    uint32_t credits_to_phone;
    bool send_requested;
    bool in_can_send;
    struct {
        uint8_t addr[6];
        bool sdp;
        uint8_t channel;
        uint8_t uuid[16];
        int step;          /* 0 ACL, 1 pairing, 2 SDP, 3 RFCOMM; -1 = waiting forever,
                              STEP_WAIT_PAIRING */
        uint64_t due;
        int failure;
        uint8_t stage;
    } att;
    bool cancel_pending;
    bool close_pending;
    bool acl_disc_pending;
    uint8_t acl_disc_reason;
    bool confirm_wait, reply_ready, reply_accept, pair_then_open;
    uint64_t incoming_due;
    uint64_t auto_due;
    uint32_t seen_host_sessions;
    int fail_next, fail_count;

    int mode;
    bucket_t rx, tx;
    ring_t echo, outbox;
    uint64_t source_off, rx_count, tx_count;
    uint32_t rx_max_packet;   /* largest RFCOMM frame the bridge sent in this session */
    uint64_t next_tick;
    uint64_t incoming_rejected;

    struct {
        bool running;
        bool stop_pending;
        uint64_t start, end;
        int next;          /* next entry of k_inq_seen */
    } inq;
} S;

/* Inquiry responses: device index (0 = the phone), ms after the start. */
typedef struct {
    int dev;
    uint32_t at_ms;
} inq_seen_t;

static const inq_seen_t k_inq_seen[] = { { 0, 200 }, { 1, 500 }, { 0, 900 } };
static const uint8_t k_speaker_addr[6] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66 };
static const char k_speaker_name[] = "Mock Speaker";

/* ------------------------------------------------------------------------ */
/* helpers                                                                  */
/* ------------------------------------------------------------------------ */

static uint64_t now_ms(void) { return bplat_now_ms(); }

static void bucket_set(bucket_t *b, double rate)
{
    b->rate = rate;
    b->tokens = 0;
    b->last = now_ms();
}

static long bucket_avail(bucket_t *b, uint64_t now)
{
    if (b->rate < 0) {
        return 1L << 30;
    }
    if (b->rate == 0) {
        return 0;
    }
    double burst = b->rate * 0.05 > 64.0 ? b->rate * 0.05 : 64.0;
    b->tokens += (double)(now - b->last) / 1000.0 * b->rate;
    if (b->tokens > burst) {
        b->tokens = burst;
    }
    b->last = now;
    return (long)b->tokens;
}

static void bucket_consume(bucket_t *b, long n)
{
    if (b->rate > 0) {
        b->tokens -= (double)n;
    }
}

static uint32_t ring_free(const ring_t *r) { return r->cap - r->used; }

static uint32_t ring_put(ring_t *r, const uint8_t *p, uint32_t n)
{
    if (n > ring_free(r)) {
        n = ring_free(r);
    }
    for (uint32_t i = 0; i < n; i++) {
        r->buf[(r->rd + r->used + i) % r->cap] = p[i];
    }
    r->used += n;
    return n;
}

static uint32_t ring_take(ring_t *r, uint8_t *p, uint32_t n)
{
    if (n > r->used) {
        n = r->used;
    }
    for (uint32_t i = 0; i < n; i++) {
        p[i] = r->buf[(r->rd + i) % r->cap];
    }
    r->rd = (r->rd + n) % r->cap;
    r->used -= n;
    return n;
}

static bool addr_eq(const uint8_t *a, const uint8_t *b) { return memcmp(a, b, 6) == 0; }

static void fmt_addr(char *out, const uint8_t a[6])
{
    sprintf(out, "%02X:%02X:%02X:%02X:%02X:%02X", a[0], a[1], a[2], a[3], a[4], a[5]);
}

static int bond_find(const uint8_t addr[6])
{
    for (int i = 0; i < S.nbonds; i++) {
        if (addr_eq(S.bonds[i].addr, addr)) {
            return i;
        }
    }
    return -1;
}

static void bond_add(const uint8_t addr[6], uint8_t type)
{
    int i = bond_find(addr);
    if (i < 0) {
        if (S.nbonds == MAX_BONDS) {
            memmove(&S.bonds[0], &S.bonds[1], sizeof(S.bonds[0]) * (MAX_BONDS - 1));
            S.nbonds--;
        }
        i = S.nbonds++;
    }
    memcpy(S.bonds[i].addr, addr, 6);
    S.bonds[i].link_key_type = type;
}

static void phone_reset_session(void)
{
    S.echo.rd = S.echo.used = 0;
    S.outbox.rd = S.outbox.used = 0;
    S.source_off = 0;
    S.rx_count = S.tx_count = 0;
    S.rx_max_packet = 0;
}

/* test pattern: byte i = byte (i % 4) of big-endian uint32 (i / 4) */
static void pattern(uint64_t off, uint8_t *out, uint32_t n)
{
    for (uint32_t i = 0; i < n; i++) {
        uint64_t k = off + i;
        uint32_t w = (uint32_t)(k / 4);
        out[i] = (uint8_t)(w >> (24 - 8 * (k % 4)));
    }
}

static bool phone_has_output(void)
{
    return S.outbox.used > 0 || (S.mode == SIM_ECHO && S.echo.used > 0) || S.mode == SIM_SOURCE;
}

static uint32_t phone_take(uint8_t *out, uint32_t n)
{
    uint32_t got = ring_take(&S.outbox, out, n);
    if (got < n && S.mode == SIM_ECHO) {
        got += ring_take(&S.echo, out + got, n - got);
    }
    if (got < n && S.mode == SIM_SOURCE) {
        pattern(S.source_off, out + got, n - got);
        S.source_off += n - got;
        got = n;
    }
    S.tx_count += got;
    return got;
}

/* ------------------------------------------------------------------------ */
/* bt_port.h                                                                */
/* ------------------------------------------------------------------------ */

void bt_port_set_callbacks(const bt_port_callbacks_t *cb) { S.cb = cb; }
bt_port_state_t bt_port_get_state(void) { return S.state; }
void bt_port_get_local_addr(uint8_t addr[6])
{
    if (S.state == BT_PORT_WORKING) {
        memcpy(addr, S.cfg.local_addr, 6);
    } else {
        memset(addr, 0, 6);
    }
}
const char *bt_port_get_local_name(void) { return S.cfg.name; }
uint8_t bt_port_get_server_channel(void) { return S.cfg.server_channel; }
uint32_t bt_port_now_ms(void) { return (uint32_t)now_ms(); }
void bt_port_set_discoverable(bool enable) { S.discoverable = enable; }
void bt_port_set_connectable(bool enable) { S.connectable = enable; }
void bt_port_set_pairing_allowed(bool allowed) { S.pairing_allowed = allowed; }

void bt_port_pairing_reply(const uint8_t addr[6], bool accept)
{
    if (S.confirm_wait && addr_eq(addr, S.cfg.phone_addr)) {
        S.confirm_wait = false;
        S.reply_ready = true;
        S.reply_accept = accept;
    }
}

int bt_port_acl_disconnect(const uint8_t addr[6])
{
    if (!S.acl_up || !addr_eq(addr, S.cfg.phone_addr)) {
        return -1;
    }
    S.acl_disc_pending = true;
    S.acl_disc_reason = HCI_LOCAL_TERMINATED;
    return 0;
}

int bt_port_bond_count(void) { return S.nbonds; }

int bt_port_bond_list(bt_port_bond_t *out, int max)
{
    int n = S.nbonds < max ? S.nbonds : max;
    memcpy(out, S.bonds, sizeof(bt_port_bond_t) * (size_t)n);
    return n;
}

bool bt_port_bond_delete(const uint8_t addr[6])
{
    int i = bond_find(addr);
    if (i < 0) {
        return false;
    }
    memmove(&S.bonds[i], &S.bonds[i + 1], sizeof(S.bonds[0]) * (size_t)(S.nbonds - i - 1));
    S.nbonds--;
    return true;
}

void bt_port_bond_clear(void) { S.nbonds = 0; }

uint16_t bt_port_rfcomm_connect(const uint8_t addr[6], uint8_t channel, const uint8_t *uuid128)
{
    if (S.state != BT_PORT_WORKING) {
        return BPROTO_BT_NOT_READY;
    }
    if (S.rf != RF_NONE) {
        return BPROTO_BUSY;
    }
    memset(&S.att, 0, sizeof(S.att));
    memcpy(S.att.addr, addr, 6);
    S.att.sdp = uuid128 != NULL;
    S.att.channel = channel;
    if (uuid128) {
        memcpy(S.att.uuid, uuid128, 16);
    }
    S.att.stage = S.att.sdp ? BPROTO_STAGE_SDP : BPROTO_STAGE_RFCOMM;
    S.att.failure = SIM_FAIL_NONE;
    if (S.fail_next != SIM_FAIL_NONE && S.fail_count != 0) {
        S.att.failure = S.fail_next;
        if (S.fail_count > 0 && --S.fail_count == 0) {
            S.fail_next = SIM_FAIL_NONE;
        }
    }
    S.att.step = 0;
    S.att.due = now_ms() + (uint64_t)(S.cfg.connect_delay_s * 1000.0);
    S.rf = RF_ATTEMPT;
    S.cancel_pending = false;
    return 0;
}

void bt_port_rfcomm_disconnect(void)
{
    if (S.rf == RF_ATTEMPT) {
        S.cancel_pending = true;
    } else if (S.rf == RF_OPEN) {
        S.close_pending = true;
    }
}

void bt_port_rfcomm_grant_credits(uint8_t credits)
{
    S.credits_to_phone += credits;
    if (S.credits_to_phone > 255) {
        S.credits_to_phone = 255;   /* RFCOMM / BTstack cap */
    }
}

void bt_port_rfcomm_request_send(void) { S.send_requested = true; }

int bt_port_rfcomm_send(const uint8_t *data, uint16_t len)
{
    if (!S.in_can_send || S.rf != RF_OPEN || len == 0 || len > S.cfg.mtu) {
        BPLAT_LOGE(TAG, "bt_port_rfcomm_send contract violation (in_can_send %d, len %u)", S.in_can_send, len);
        return -1;
    }
    S.in_can_send = false;   /* exactly one send per can_send */
    S.rx_count += len;
    if (len > S.rx_max_packet) {
        S.rx_max_packet = len;
    }
    bucket_consume(&S.rx, len);
    if (S.mode == SIM_ECHO) {
        ring_put(&S.echo, data, len);   /* room >= mtu was checked before can_send */
    }
    return 0;
}

int bt_port_inquiry_start(uint8_t duration_units)
{
    if (S.state != BT_PORT_WORKING) {
        return BPROTO_BT_NOT_READY;
    }
    if (S.inq.running || S.rf != RF_NONE || duration_units == 0) {
        return BPROTO_BUSY;
    }
    S.inq.running = true;
    S.inq.stop_pending = false;
    S.inq.start = now_ms();
    S.inq.end = S.inq.start + (uint64_t)duration_units * 1280u;
    S.inq.next = 0;
    return 0;
}

int bt_port_inquiry_stop(void)
{
    if (!S.inq.running) {
        return BPROTO_NOT_CONNECTED;
    }
    S.inq.stop_pending = true;   /* completion on the next loop pass */
    return 0;
}

void bt_port_post(void)
{
    pthread_mutex_lock(&S.mu);
    S.post_pending = true;
    pthread_cond_signal(&S.cv);
    pthread_mutex_unlock(&S.mu);
}

/* bt_le_port.h: the simulator has no BLE carrier (like a device built
   without CONFIG_BRIDGE_BLE_ENABLE); bridge_sim never enables it. */
int bt_le_port_start(const bt_le_port_callbacks_t *cb, uint8_t version_min, uint8_t version_max)
{
    (void)cb;
    (void)version_min;
    (void)version_max;
    return -1;
}
void bt_le_port_stop(void) {}
bool bt_le_port_is_started(void) { return false; }
void bt_le_port_set_rx_space(size_t bytes) { (void)bytes; }
void bt_le_port_request_send(void) {}
int bt_le_port_send(const uint8_t *data, uint16_t len)
{
    (void)data;
    (void)len;
    return -1;
}
void bt_le_port_close(void) {}
void bt_le_port_abort(void) {}

/* ------------------------------------------------------------------------ */
/* simulation                                                               */
/* ------------------------------------------------------------------------ */

static void attempt_fail(uint16_t error, uint8_t status)
{
    if (S.att.step == STEP_WAIT_PAIRING) {
        S.confirm_wait = false;   /* the pairing of the attempt is abandoned with it */
        S.reply_ready = false;
    }
    S.rf = RF_NONE;
    S.cancel_pending = false;
    S.cb->on_rfcomm_connect_failed(S.att.addr, S.att.stage, error, status);
}

static void open_session(const uint8_t addr[6], uint8_t channel, bool outgoing)
{
    S.rf = RF_OPEN;
    S.rf_channel = channel;
    S.credits_to_phone = S.cfg.initial_credits;
    S.send_requested = false;
    S.close_pending = false;
    phone_reset_session();
    S.cb->on_rfcomm_opened(addr, channel, S.cfg.mtu, outgoing, S.cfg.initial_credits);
}

static int service_channel(const uint8_t uuid[16])
{
    for (int i = 0; i < S.cfg.nservices; i++) {
        if (memcmp(S.cfg.service_uuid[i], uuid, 16) == 0) {
            return S.cfg.service_channel[i];
        }
    }
    return -1;
}

static bool channel_published(uint8_t ch)
{
    for (int i = 0; i < S.cfg.nservices; i++) {
        if (S.cfg.service_channel[i] == ch) {
            return true;
        }
    }
    return false;
}

static void attempt_step(uint64_t now)
{
    uint64_t delay = (uint64_t)(S.cfg.connect_delay_s * 1000.0);
    switch (S.att.step) {
    case 0:   /* page / ACL */
        if (S.att.failure == SIM_FAIL_HANG) {
            S.att.step = -1;   /* nothing answers; the bridge's guard fires */
            return;
        }
        if (S.acl_up && addr_eq(S.att.addr, S.cfg.phone_addr)) {
            S.att.step = 1;
            S.att.due = now + delay;
            return;
        }
        if (!addr_eq(S.att.addr, S.cfg.phone_addr) || S.att.failure == SIM_FAIL_PAGE_TIMEOUT || S.acl_up) {
            attempt_fail(BPROTO_BT_ERROR, HCI_PAGE_TIMEOUT);
            return;
        }
        S.acl_up = true;
        S.cb->on_acl_connected(S.att.addr, true);
        S.att.step = 1;
        S.att.due = now + delay;
        return;
    case 1:   /* authentication / pairing (host-initiated: authorised) */
        if (bond_find(S.att.addr) < 0) {
            if (S.att.failure == SIM_FAIL_AUTH) {
                S.cb->on_pairing_complete(S.att.addr, HCI_AUTH_FAILURE, false);
                attempt_fail(BPROTO_BT_ERROR, HCI_AUTH_FAILURE);
                return;
            }
            /* Numeric comparison like the real stack: the confirmation goes
               through bt_port (bridge_manager decides; for the target of a
               host-initiated connection it accepts by itself, §5.3). */
            S.att.step = STEP_WAIT_PAIRING;
            S.confirm_wait = true;
            S.pair_then_open = false;
            S.cb->on_pairing_confirm(S.att.addr, S.cfg.phone_numeric, S.cfg.phone_show_numeric);
            return;
        } else if (S.att.failure == SIM_FAIL_AUTH) {
            attempt_fail(BPROTO_BT_ERROR, HCI_AUTH_FAILURE);
            return;
        }
        S.att.step = S.att.sdp ? 2 : 3;
        S.att.due = now + delay;
        return;
    case 2: { /* SDP */
        int ch = service_channel(S.att.uuid);
        if (ch < 0 || S.att.failure == SIM_FAIL_SDP_NOT_FOUND) {
            attempt_fail(BPROTO_NOT_FOUND, 0);
            return;
        }
        S.att.channel = (uint8_t)ch;
        S.att.stage = BPROTO_STAGE_RFCOMM;
        S.att.step = 3;
        S.att.due = now + delay;
        return;
    }
    case 3:   /* RFCOMM */
        if (S.att.failure == SIM_FAIL_RFCOMM_REFUSED || !channel_published(S.att.channel)) {
            attempt_fail(BPROTO_BT_ERROR, HCI_LIMITED_RESOURCES);
            return;
        }
        open_session(S.att.addr, S.att.channel, true);
        return;
    default:
        return;
    }
}

static void phone_open_rfcomm(void)
{
    char a[18];
    fmt_addr(a, S.cfg.phone_addr);
    if (!S.acl_up) {
        return;
    }
    if (S.rf != RF_NONE || S.cfg.server_channel == 0) {
        S.incoming_rejected++;
        printf("phone: incoming RFCOMM rejected (busy)\n");
        fflush(stdout);
        return;
    }
    if (!S.cb->on_rfcomm_incoming(S.cfg.phone_addr, S.cfg.server_channel)) {
        S.incoming_rejected++;
        printf("phone: incoming RFCOMM rejected by the bridge\n");
        fflush(stdout);
        return;
    }
    open_session(S.cfg.phone_addr, S.cfg.server_channel, false);
}

static void phone_pairing(bool then_open)
{
    if (!S.pairing_allowed) {
        /* backend gate: unknown device outside pairing mode */
        S.cb->on_pairing_complete(S.cfg.phone_addr, HCI_PAIRING_NOT_ALLOWED, false);
        return;
    }
    S.confirm_wait = true;
    S.pair_then_open = then_open;
    S.cb->on_pairing_confirm(S.cfg.phone_addr, S.cfg.phone_numeric, S.cfg.phone_show_numeric);
}

static bool phone_page(void)
{
    if (S.state != BT_PORT_WORKING || !S.connectable) {
        printf("phone: page failed (bridge not connectable)\n");
        fflush(stdout);
        return false;
    }
    if (!S.acl_up) {
        S.acl_up = true;
        S.cb->on_acl_connected(S.cfg.phone_addr, false);
    }
    return true;
}

static void phone_connect(void)
{
    if (!phone_page()) {
        return;
    }
    if (bond_find(S.cfg.phone_addr) < 0) {
        phone_pairing(true);
    } else {
        S.incoming_due = now_ms() + (uint64_t)(S.cfg.connect_delay_s * 1000.0) + 1;
    }
}

static void acl_lost(uint8_t reason)
{
    if (!S.acl_up) {
        return;
    }
    if (S.rf == RF_OPEN) {
        S.rf = RF_NONE;
        S.close_pending = false;
        S.cb->on_rfcomm_closed(true, reason);
    } else if (S.rf == RF_ATTEMPT && addr_eq(S.att.addr, S.cfg.phone_addr)) {
        attempt_fail(BPROTO_BT_ERROR, reason);
    }
    if (S.confirm_wait) {
        S.confirm_wait = false;
        S.cb->on_pairing_complete(S.cfg.phone_addr, reason, false);
    }
    S.incoming_due = 0;
    S.acl_up = false;
    S.cb->on_acl_disconnected(S.cfg.phone_addr, reason);
}

static void set_state(bt_port_state_t st)
{
    if (st != BT_PORT_WORKING) {
        S.inq.running = false;   /* no on_inquiry_complete: the controller is gone */
        if (S.rf == RF_ATTEMPT) {
            attempt_fail(BPROTO_BT_NOT_READY, 0);
        }
        acl_lost(HCI_LOCAL_TERMINATED);
        if (S.rf == RF_OPEN) {
            S.rf = RF_NONE;
            S.cb->on_rfcomm_closed(false, 0);
        }
    }
    S.state = st;
    S.cb->on_state(st);
}

/* Deliver recorded reactions (never inside the bt_port call that caused them). */
static void process_events(uint64_t now)
{
    if (S.close_pending) {
        S.close_pending = false;
        if (S.rf == RF_OPEN) {
            S.rf = RF_NONE;
            S.send_requested = false;
            S.cb->on_rfcomm_closed(false, 0);
        }
    }
    if (S.cancel_pending) {
        S.cancel_pending = false;
        if (S.rf == RF_ATTEMPT) {
            attempt_fail(BPROTO_CANCELLED, 0);
        }
    }
    if (S.acl_disc_pending) {
        S.acl_disc_pending = false;
        acl_lost(S.acl_disc_reason);
    }
    if (S.reply_ready && S.rf == RF_ATTEMPT && S.att.step == STEP_WAIT_PAIRING) {
        /* pairing of an outgoing connection answered */
        S.reply_ready = false;
        if (S.reply_accept) {
            bond_add(S.att.addr, S.cfg.phone_show_numeric ? 0x07 : 0x08);
            S.cb->on_pairing_complete(S.att.addr, 0, true);
            S.att.step = S.att.sdp ? 2 : 3;
            S.att.due = now + (uint64_t)(S.cfg.connect_delay_s * 1000.0);
        } else {
            S.cb->on_pairing_complete(S.att.addr, HCI_AUTH_FAILURE, false);
            attempt_fail(BPROTO_BT_ERROR, HCI_AUTH_FAILURE);
        }
    }
    if (S.reply_ready) {
        S.reply_ready = false;
        if (S.reply_accept) {
            bond_add(S.cfg.phone_addr, S.cfg.phone_show_numeric ? 0x07 : 0x08);
            S.cb->on_pairing_complete(S.cfg.phone_addr, 0, true);
            if (S.pair_then_open) {
                S.incoming_due = now + (uint64_t)(S.cfg.connect_delay_s * 1000.0) + 1;
            }
        } else {
            S.cb->on_pairing_complete(S.cfg.phone_addr, HCI_AUTH_FAILURE, false);
        }
    }
    if (S.rf == RF_ATTEMPT && S.att.step >= 0 && now >= S.att.due) {
        attempt_step(now);
    }
    if (S.inq.running) {
        int n = (int)(sizeof(k_inq_seen) / sizeof(k_inq_seen[0]));
        while (!S.inq.stop_pending && S.inq.next < n && now >= S.inq.start + k_inq_seen[S.inq.next].at_ms &&
               S.inq.start + k_inq_seen[S.inq.next].at_ms < S.inq.end) {
            const inq_seen_t *e = &k_inq_seen[S.inq.next++];
            if (e->dev == 0) {
                /* the first response carries no name; a later one does (name upgrade) */
                bool first = S.inq.next == 1;
                S.cb->on_inquiry_result(S.cfg.phone_addr, 0x7A020Cu, -52,
                                        first ? NULL : (const uint8_t *)S.cfg.phone_name,
                                        first ? 0 : (uint8_t)strlen(S.cfg.phone_name));
            } else {
                S.cb->on_inquiry_result(k_speaker_addr, 0x240414u, -71, (const uint8_t *)k_speaker_name,
                                        (uint8_t)(sizeof(k_speaker_name) - 1));
            }
        }
        if (S.inq.stop_pending || now >= S.inq.end) {
            bool cancelled = S.inq.stop_pending;
            S.inq.running = false;
            S.inq.stop_pending = false;
            S.cb->on_inquiry_complete(0, cancelled);
        }
    }
    if (S.incoming_due && now >= S.incoming_due) {
        S.incoming_due = 0;
        phone_open_rfcomm();
    }
    /* phone auto-connect after each host session becomes READY */
    if (S.cfg.phone_auto_connect_s >= 0) {
        bridge_stats_t st;
        bridge_get_stats(&st);
        if (st.host_sessions != S.seen_host_sessions) {
            S.seen_host_sessions = st.host_sessions;
            S.auto_due = st.host_attached ? now + (uint64_t)(S.cfg.phone_auto_connect_s * 1000.0) + 1 : 0;
        }
        if (S.auto_due && now >= S.auto_due) {
            S.auto_due = 0;
            if (st.host_attached && S.rf == RF_NONE) {
                phone_connect();
            }
        }
    }
}

static void pump(uint64_t now)
{
    if (S.rf != RF_OPEN || S.close_pending) {
        return;
    }
    /* bridge -> phone: can_send while the phone can take a full MTU */
    for (int k = 0; k < 64 && S.send_requested && S.rf == RF_OPEN && !S.close_pending; k++) {
        long avail = bucket_avail(&S.rx, now);
        uint32_t room = S.mode == SIM_ECHO ? ring_free(&S.echo) : (1u << 30);
        if (avail <= 0 || room < S.cfg.mtu) {
            break;
        }
        S.send_requested = false;
        S.in_can_send = true;
        S.cb->on_rfcomm_can_send();
        S.in_can_send = false;
    }
    /* phone -> bridge: one packet per credit */
    static uint8_t pkt[65536];
    for (int k = 0; k < 64 && S.credits_to_phone > 0 && S.rf == RF_OPEN && !S.close_pending && phone_has_output();
         k++) {
        long budget = bucket_avail(&S.tx, now);
        if (budget <= 0) {
            break;
        }
        uint32_t n = S.cfg.mtu;
        if ((long)n > budget) {
            n = (uint32_t)budget;
        }
        n = phone_take(pkt, n);
        if (n == 0) {
            break;
        }
        S.credits_to_phone--;
        bucket_consume(&S.tx, (long)n);
        S.cb->on_rfcomm_data(pkt, (uint16_t)n);
    }
}

/* ------------------------------------------------------------------------ */
/* console                                                                  */
/* ------------------------------------------------------------------------ */

static void print_status(void)
{
    bridge_stats_t st;
    char a[18];
    bridge_get_stats(&st);
    fmt_addr(a, S.cfg.phone_addr);
    printf("{\"bt_state\": %d, \"connectable\": %d, \"discoverable\": %d, \"pairing_allowed\": %d, "
           "\"host_attached\": %d, \"host_sessions\": %u, \"session_id\": %u, \"acl_up\": %d, "
           "\"rfcomm\": \"%s\", \"rx_bytes\": %u, \"tx_bytes\": %u, \"dropped_bytes\": %u, "
           "\"b2h_used\": %u, \"h2b_used\": %u, \"bonds\": %d, \"incoming_rejected\": %llu, "
           "\"inquiry\": %d, "
           "\"phone\": {\"addr\": \"%s\", \"mode\": %d, \"rx_count\": %llu, \"tx_count\": %llu, "
           "\"echo_backlog\": %u, \"credits\": %u, \"max_rx_packet\": %u}}\n",
           (int)S.state, S.connectable, S.discoverable, S.pairing_allowed, st.host_attached,
           (unsigned)st.host_sessions, st.session_id, S.acl_up,
           S.rf == RF_OPEN ? "open" : (S.rf == RF_ATTEMPT ? "connecting" : "none"), (unsigned)st.rx_bytes,
           (unsigned)st.tx_bytes, (unsigned)st.dropped_bytes, (unsigned)st.b2h_used, (unsigned)st.h2b_used,
           S.nbonds, (unsigned long long)S.incoming_rejected, S.inq.running, a, S.mode, (unsigned long long)S.rx_count,
           (unsigned long long)S.tx_count, (unsigned)S.echo.used, (unsigned)S.credits_to_phone,
           (unsigned)S.rx_max_packet);
}

static double parse_rate(const char *s)
{
    if (!strcmp(s, "off") || !strcmp(s, "none") || !strcmp(s, "unlimited")) {
        return -1.0;
    }
    return atof(s);
}

static void run_command(char *line)
{
    char *argv[8];
    int argc = 0;
    for (char *t = strtok(line, " \t\r\n"); t && argc < 8; t = strtok(NULL, " \t\r\n")) {
        argv[argc++] = t;
    }
    if (argc == 0) {
        return;
    }
    const char *c = argv[0];
    if (!strcmp(c, "help")) {
        printf("status | phone connect|disconnect|pair | phone send HEX | phone mode echo|sink|source |\n"
               "phone rate rx|tx B/s|off | acl drop [reason] | bt off|init|working|error | fail KIND|none |\n"
               "bonds [clear] | quit\n");
    } else if (!strcmp(c, "status")) {
        print_status();
    } else if (!strcmp(c, "quit") || !strcmp(c, "exit")) {
        S.quit = true;
    } else if (!strcmp(c, "phone") && argc >= 2) {
        if (!strcmp(argv[1], "connect")) {
            phone_connect();
            printf("phone: connecting\n");
        } else if (!strcmp(argv[1], "disconnect")) {
            if (S.rf == RF_OPEN) {
                S.rf = RF_NONE;
                S.cb->on_rfcomm_closed(false, 0);
                printf("phone: RFCOMM closed\n");
            } else {
                printf("phone: no RFCOMM session\n");
            }
        } else if (!strcmp(argv[1], "pair")) {
            if (phone_page()) {
                phone_pairing(false);
            }
            printf("phone: pairing started\n");
        } else if (!strcmp(argv[1], "send") && argc >= 3) {
            uint8_t buf[256];
            size_t n = 0;
            for (int i = 2; i < argc; i++) {
                for (const char *p = argv[i]; p[0] && p[1] && n < sizeof(buf); p += 2) {
                    unsigned v;
                    if (sscanf(p, "%2x", &v) != 1) {
                        break;
                    }
                    buf[n++] = (uint8_t)v;
                }
            }
            if (S.rf == RF_OPEN) {
                ring_put(&S.outbox, buf, (uint32_t)n);
                printf("phone: queued %zu bytes\n", n);
            } else {
                printf("phone: no RFCOMM session\n");
            }
        } else if (!strcmp(argv[1], "mode") && argc == 3) {
            S.mode = !strcmp(argv[2], "sink") ? SIM_SINK : (!strcmp(argv[2], "source") ? SIM_SOURCE : SIM_ECHO);
            printf("phone: mode %s\n", argv[2]);
        } else if (!strcmp(argv[1], "rate") && argc == 4) {
            double r = parse_rate(argv[3]);
            bucket_set(!strcmp(argv[2], "rx") ? &S.rx : &S.tx, r);
            printf("phone: %s rate %s\n", argv[2], argv[3]);
        } else {
            printf("unknown command (type 'help')\n");
        }
    } else if (!strcmp(c, "acl") && argc >= 2 && !strcmp(argv[1], "drop")) {
        uint8_t reason = argc >= 3 ? (uint8_t)strtol(argv[2], NULL, 0) : HCI_CONN_TIMEOUT;
        bool had = S.acl_up;
        acl_lost(reason);
        printf(had ? "ACL dropped\n" : "no ACL link\n");
    } else if (!strcmp(c, "bt") && argc == 2) {
        bt_port_state_t st = !strcmp(argv[1], "off") ? BT_PORT_OFF
                             : !strcmp(argv[1], "init") ? BT_PORT_INITIALIZING
                             : !strcmp(argv[1], "error") ? BT_PORT_ERROR : BT_PORT_WORKING;
        set_state(st);
        printf("bt state %s\n", argv[1]);
    } else if (!strcmp(c, "fail") && argc == 2) {
        S.fail_next = sim_parse_failure(argv[1]);
        S.fail_count = 1;
        printf("next RFCOMM_CONNECT failure: %s\n", argv[1]);
    } else if (!strcmp(c, "bonds")) {
        if (argc >= 2 && !strcmp(argv[1], "clear")) {
            S.nbonds = 0;
            printf("bonds cleared\n");
        } else {
            for (int i = 0; i < S.nbonds; i++) {
                char a[18];
                fmt_addr(a, S.bonds[i].addr);
                printf("%s link_key_type=0x%02X\n", a, S.bonds[i].link_key_type);
            }
            if (S.nbonds == 0) {
                printf("(no bonds)\n");
            }
        }
    } else if (!strcmp(c, "kick")) {
        printf("kick is not supported by bridge_sim (the net thread owns the sockets)\n");
    } else {
        printf("unknown command (type 'help')\n");
    }
    fflush(stdout);
}

void sim_bt_command(const char *line)
{
    pthread_mutex_lock(&S.mu);
    if (S.cmd_count < CMDQ) {
        int idx = (S.cmd_head + S.cmd_count) % CMDQ;
        snprintf(S.cmds[idx], sizeof(S.cmds[idx]), "%s", line);
        S.cmd_count++;
    }
    S.post_pending = true;
    pthread_cond_signal(&S.cv);
    pthread_mutex_unlock(&S.mu);
}

/* ------------------------------------------------------------------------ */
/* run loop                                                                 */
/* ------------------------------------------------------------------------ */

void sim_cfg_defaults(sim_cfg_t *c)
{
    memset(c, 0, sizeof(*c));
    snprintf(c->name, sizeof(c->name), "ESP32 Bridge");
    static const uint8_t la[6] = { 0x24, 0x0A, 0xC4, 0x00, 0x00, 0x01 };
    static const uint8_t pa[6] = { 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF };
    static const uint8_t iap2[16] = { 0, 0, 0, 0, 0xde, 0xca, 0xfa, 0xde, 0xde, 0xca, 0xde, 0xaf, 0xde, 0xca, 0xca, 0xfe };
    memcpy(c->local_addr, la, 6);
    memcpy(c->phone_addr, pa, 6);
    c->server_channel = 1;
    c->mtu = 990;
    c->initial_credits = 1;
    c->connect_delay_s = 0.05;
    c->connectable = true;
    snprintf(c->phone_name, sizeof(c->phone_name), "Mock iPhone");
    c->phone_mode = SIM_ECHO;
    c->phone_rx_rate = -1;
    c->phone_tx_rate = -1;
    c->phone_buffer = 8192;
    c->nservices = 1;
    memcpy(c->service_uuid[0], iap2, 16);
    c->service_channel[0] = 1;
    c->phone_numeric = 123456;
    c->phone_show_numeric = true;
    c->phone_auto_connect_s = -1;
    c->fail_next = SIM_FAIL_NONE;
    c->fail_count = 0;
}

void sim_bt_init(const sim_cfg_t *c)
{
    pthread_mutex_init(&S.mu, NULL);
    pthread_condattr_t ca;
    pthread_condattr_init(&ca);
    pthread_condattr_setclock(&ca, CLOCK_MONOTONIC);
    pthread_cond_init(&S.cv, &ca);
    pthread_condattr_destroy(&ca);
    S.cfg = *c;
    S.state = BT_PORT_INITIALIZING;
    S.mode = c->phone_mode;
    bucket_set(&S.rx, c->phone_rx_rate);
    bucket_set(&S.tx, c->phone_tx_rate);
    S.echo.cap = c->phone_buffer ? c->phone_buffer : 1;
    S.echo.buf = malloc(S.echo.cap);
    S.outbox.cap = OUTBOX_CAP;
    S.outbox.buf = malloc(OUTBOX_CAP);
    S.fail_next = c->fail_next;
    S.fail_count = c->fail_count;
    if (!S.echo.buf || !S.outbox.buf) {
        abort();
    }
    if (c->phone_bonded) {
        bond_add(c->phone_addr, c->phone_show_numeric ? 0x07 : 0x08);
    }
}

void sim_bt_run(void)
{
    /* controller comes up */
    S.state = BT_PORT_WORKING;
    S.cb->on_state(BT_PORT_WORKING);
    S.next_tick = now_ms() + TICK_MS;
    while (!S.quit) {
        uint64_t now = now_ms();
        uint64_t wake = S.next_tick;
        if (S.rf == RF_OPEN && wake > now + PUMP_MS) {
            wake = now + PUMP_MS;
        }
        if (S.rf == RF_ATTEMPT && S.att.step >= 0 && S.att.due < wake) {
            wake = S.att.due;
        }
        if (S.incoming_due && S.incoming_due < wake) {
            wake = S.incoming_due;
        }
        if (S.auto_due && S.auto_due < wake) {
            wake = S.auto_due;
        }
        if (S.inq.running) {
            uint64_t due = S.inq.end;
            int n = (int)(sizeof(k_inq_seen) / sizeof(k_inq_seen[0]));
            if (S.inq.next < n && S.inq.start + k_inq_seen[S.inq.next].at_ms < due) {
                due = S.inq.start + k_inq_seen[S.inq.next].at_ms;
            }
            if (S.inq.stop_pending) {
                due = now;
            }
            if (due < wake) {
                wake = due;
            }
        }
        if (S.close_pending || S.cancel_pending || S.acl_disc_pending || S.reply_ready) {
            wake = now;
        }
        pthread_mutex_lock(&S.mu);
        while (!S.post_pending && now_ms() < wake) {
            uint64_t w = wake;
            struct timespec ts = { (time_t)(w / 1000u), (long)(w % 1000u) * 1000000L };
            if (pthread_cond_timedwait(&S.cv, &S.mu, &ts) == ETIMEDOUT) {
                break;
            }
        }
        bool post = S.post_pending;
        S.post_pending = false;
        char line[256];
        bool have_cmd = false;
        if (S.cmd_count) {
            snprintf(line, sizeof(line), "%s", S.cmds[S.cmd_head]);
            S.cmd_head = (S.cmd_head + 1) % CMDQ;
            S.cmd_count--;
            have_cmd = true;
            if (S.cmd_count) {
                S.post_pending = true;   /* come back for the rest */
            }
        }
        pthread_mutex_unlock(&S.mu);

        if (post) {
            S.cb->on_post();
        }
        if (have_cmd) {
            run_command(line);
        }
        now = now_ms();
        process_events(now);
        pump(now);
        if (now >= S.next_tick) {
            S.next_tick = now + TICK_MS;
            S.cb->on_tick();
        }
    }
}

/* ------------------------------------------------------------------------ */
/* parsing helpers                                                          */
/* ------------------------------------------------------------------------ */

int sim_parse_failure(const char *s)
{
    if (!strcmp(s, "page_timeout")) return SIM_FAIL_PAGE_TIMEOUT;
    if (!strcmp(s, "auth_failure")) return SIM_FAIL_AUTH;
    if (!strcmp(s, "sdp_not_found")) return SIM_FAIL_SDP_NOT_FOUND;
    if (!strcmp(s, "rfcomm_refused")) return SIM_FAIL_RFCOMM_REFUSED;
    if (!strcmp(s, "hang")) return SIM_FAIL_HANG;
    return SIM_FAIL_NONE;
}

static int hexval(int ch)
{
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    return -1;
}

static bool parse_hex_n(const char *s, uint8_t *out, int n)
{
    int k = 0, hi = -1;
    for (; *s; s++) {
        if (*s == ':' || *s == '-') {
            continue;
        }
        int v = hexval((unsigned char)*s);
        if (v < 0) {
            return false;
        }
        if (hi < 0) {
            hi = v;
        } else {
            if (k >= n) {
                return false;
            }
            out[k++] = (uint8_t)(hi << 4 | v);
            hi = -1;
        }
    }
    return k == n && hi < 0;
}

bool sim_parse_addr(const char *s, uint8_t out[6]) { return parse_hex_n(s, out, 6); }

bool sim_parse_uuid(const char *s, uint8_t out[16])
{
    const char *p = s;
    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
        p += 2;
    }
    size_t l = strlen(p);
    if (l == 4 || l == 8) {   /* short form: Bluetooth Base UUID */
        static const uint8_t base[12] = { 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0x80, 0x5F, 0x9B, 0x34, 0xFB };
        uint8_t v[4] = { 0 };
        char tmp[9];
        snprintf(tmp, sizeof(tmp), "%08lx", strtoul(p, NULL, 16));
        if (!parse_hex_n(tmp, v, 4)) {
            return false;
        }
        memcpy(out, v, 4);
        memcpy(out + 4, base, 12);
        return true;
    }
    return parse_hex_n(s, out, 16);
}
