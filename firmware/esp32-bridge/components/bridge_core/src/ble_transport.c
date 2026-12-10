/*
 * ble_transport.c - BLE carrier (BRIDGE_PROTOCOL.md §14).  See ble_transport.h.
 *
 * One channel, one session.  BLE has one LE link and one L2CAP channel at a
 * time (the backend refuses a second link / channel), so the "one
 * handshaking connection per carrier" rule (§4.4, §14.6) holds by
 * construction and a single host_session suffices.
 *
 * Channel state (ours):
 *   NONE    --on_channel_opened-->  OPEN     hs_open(): handshake timer starts (§14.4)
 *   OPEN    --session ends------->  CLOSING  bt_le_port_close() / _abort(), hs_reset()
 *   OPEN    --on_channel_closed-->  NONE     hs_reset(): the host session ends (§9.3)
 *   CLOSING --on_channel_closed-->  NONE
 * The 10 s "no channel" limit and the LE link itself belong to the backend.
 *
 * Receiving: on_data hands over one SDU that must be consumed at once.  It is
 * fed straight into the session (hs_rx_feed); when the session pauses
 * mid-frame (h2b ring / command queue full, §8.4) the unconsumed rest goes
 * into the receive buffer `rxq` and is fed from the service routine once the
 * session resumes.  The receive window reported to the backend
 * (bt_le_port_set_rx_space) is always exactly the free part of rxq, so the
 * backend never grants credits for more than rxq can hold: while the session
 * is paused the window shrinks with every SDU and reaches zero - the peer runs
 * out of credits (the BLE equivalent of a closed TCP receive window).  When
 * the session resumes and rxq drains, the window grows again.  No byte is
 * ever dropped while the session parses; once it stops parsing (CLOSING,
 * closed) incoming bytes are discarded and counted, like TCP's drain.
 *
 * Sending: hs_tx_fill() pulls whole frames into the session's TX buffer;
 * bt_le_port_request_send() asks for on_can_send, where at most max_send
 * bytes (from on_channel_opened) are passed to bt_le_port_send() (which
 * copies them) and consumed.  The backend offers the next on_can_send only
 * after that SDU went to the controller, so a peer that grants no credits
 * stops the output: the session's write-stall timer ends it (§8.3, §14.3).
 *
 * Ending a session (hs_take_closing / hs_close_request, as in tcp_transport.c):
 *   CLOSING (ERROR queued, or the host sent ERROR): keep sending until the TX
 *   buffer is empty, then bt_le_port_close() - the backend disconnects the
 *   channel once the last SDU is out, then the LE link (§14.4: ERROR, close
 *   channel, disconnect).  A close request from hs_tick() (linger time over,
 *   write stall) closes at once: graceful -> bt_le_port_close(), abortive ->
 *   bt_le_port_abort().  hs_reset() follows immediately; the backend's
 *   on_channel_closed then only returns the state to NONE.
 *   The peer closing the channel or the link going down ends the session
 *   (hs_reset; no half-close on BLE, §14.4).
 *
 * Timers: the session's next deadline (handshake / idle / write stall /
 * linger) is registered as the link's BT-thread deadline for this carrier;
 * bridge_manager's on_post / on_tick then run the service routine
 * (blink_run_services), at most one tick period (100 ms on the device) late.
 *
 * Threading: everything here runs on the BT thread - the bt_le_port
 * callbacks (never invoked from inside a module call, nor from inside a
 * bridge_manager callback) and the service routine (called by the manager
 * after its own processing, without the mutex).  hs_* calls take the link
 * mutex internally; none is made with it held.
 */
#include "ble_transport.h"

#include <string.h>

#include "bridge_proto.h"
#include "bt_le_port.h"

#define TAG "ble"

/* bridge.h's limits for ble_rx_buffer.  While the session reads, rxq is empty
   and the window reported is the whole buffer.  The backend reserves the
   bytes received of an SDU in progress (at most BT_LE_PORT_RX_MTU - 1) plus
   BT_LE_PORT_RX_CREDIT_BYTES per credit the peer holds, so a whole buffer of
   at least BT_LE_PORT_RX_MTU + BT_LE_PORT_RX_CREDIT_BYTES - 1 bytes always
   allows one more credit and every SDU can complete, whatever the peer's
   segmentation.  Only a paused session (rxq filling) reports less - intended
   backpressure, not a deadlock: the window grows again when it reads. */
_Static_assert(BRIDGE_BLE_RX_BUFFER_MIN >= BT_LE_PORT_RX_MTU, "the receive buffer must hold a whole SDU");
_Static_assert(BRIDGE_BLE_RX_BUFFER_MIN >= BT_LE_PORT_RX_MTU + BT_LE_PORT_RX_CREDIT_BYTES - 1u,
               "the receive buffer must always allow one more receive credit mid-SDU (liveness)");
_Static_assert(BRIDGE_BLE_RX_BUFFER_MAX <= 0xFFFFu, "ble_rx_buffer is a u16");

static struct {
    bridge_link_t *link;
    const bridge_rtcfg_t *cfg;
    bool started;
    hs_ctx_t hs;
    hs_session_t s;
    blet_ch_state_t ch;
    uint16_t max_send;
    bool send_requested;        /* bt_le_port_request_send() outstanding */
    uint8_t *rxq;               /* receive buffer: [head, tail) unconsumed stream bytes */
    uint32_t rxq_cap;
    uint32_t rxq_head;
    uint32_t rxq_tail;
    uint32_t reported;          /* window the backend assumes (reported - delivered since) */
    uint32_t rx_discarded;
    uint32_t channels;
    uint32_t serial;
} B;

static uint64_t now_ms(void) { return bplat_now_ms(); }

/* ------------------------------------------------------------------------ */
/* Receive buffer and window                                                */
/* ------------------------------------------------------------------------ */

static uint32_t rxq_used(void) { return B.rxq_tail - B.rxq_head; }

static void rxq_reset(void)
{
    B.rxq_head = 0;
    B.rxq_tail = 0;
}

/* The caller guarantees n <= free space (the reported window). */
static void rxq_append(const uint8_t *d, uint32_t n)
{
    if (B.rxq_tail + n > B.rxq_cap) {
        uint32_t used = rxq_used();
        memmove(B.rxq, B.rxq + B.rxq_head, used);
        B.rxq_head = 0;
        B.rxq_tail = used;
    }
    memcpy(B.rxq + B.rxq_tail, d, n);
    B.rxq_tail += n;
}

/* Report the free part of rxq as the receive window (only when it changed). */
static void report_space(void)
{
    uint32_t free_bytes = B.rxq_cap - rxq_used();
    if (free_bytes != B.reported) {
        B.reported = free_bytes;
        bt_le_port_set_rx_space(free_bytes);
    }
}

/* ------------------------------------------------------------------------ */
/* Session control                                                          */
/* ------------------------------------------------------------------------ */

static void set_timer(void)
{
    uint64_t d = hs_state(&B.s) == HS_IDLE ? UINT64_MAX : hs_next_deadline(&B.s, UINT64_MAX);
    blink_set_bt_deadline(B.link, BLINK_CARRIER_BLE, d == UINT64_MAX ? 0 : d);
}

static void request_send(void)
{
    if (!B.send_requested && B.ch == BLET_CH_OPEN) {
        B.send_requested = true;
        bt_le_port_request_send();
    }
}

/* The session is over: close the channel (and with it the LE link) and
   return the session to IDLE. */
static void end_session(bool abortive, const char *why)
{
    /* Sessions that never authenticated are logged at DEBUG (as on TCP). */
    BPLAT_LOG_AT(hs_was_ready(&B.s) ? BPLAT_LOG_INFO : BPLAT_LOG_DEBUG, TAG, "conn #%u closed (%s): %s",
                 (unsigned)hs_serial(&B.s), abortive ? "abort" : "close", why);
    if (B.ch == BLET_CH_OPEN) {
        if (abortive) {
            bt_le_port_abort();
        } else {
            bt_le_port_close();
        }
        B.ch = BLET_CH_CLOSING;
    }
    hs_reset(&B.s);   /* releases the host generation */
    B.rx_discarded += rxq_used();
    rxq_reset();
    B.send_requested = false;
}

/* Act on what the session asked for (after every call that can end it).
   Returns false if the session was ended. */
static bool apply(void)
{
    const char *why = NULL;
    hs_close_t req = hs_close_request(&B.s, &why);
    if (req != HS_CLOSE_NONE) {
        end_session(req == HS_CLOSE_ABORTIVE, why ? why : "close requested");
        return false;
    }
    if (hs_take_closing(&B.s)) {
        /* CLOSING: no more parsing; what the peer still sends is discarded. */
        B.rx_discarded += rxq_used();
        rxq_reset();
    }
    return true;
}

/* Feed buffered input while the session reads.  Returns false if the
   session was ended. */
static bool rx_pump(uint64_t now)
{
    while (rxq_used() > 0 && hs_reading(&B.s) && !hs_rx_paused(&B.s)) {
        size_t used = hs_rx_feed(&B.s, B.rxq + B.rxq_head, rxq_used(), now, NULL);
        B.rxq_head += (uint32_t)used;
        if (!apply()) {
            return false;
        }
        if (used == 0) {
            break;
        }
    }
    if (rxq_used() == 0) {
        rxq_reset();
    }
    return true;
}

/* Output: pull frames (READY) and ask for a send opportunity; a CLOSING
   session whose output is all out is closed.  Returns false if the session
   was ended. */
static bool tx_step(uint64_t now)
{
    if (hs_state(&B.s) == HS_READY) {
        hs_tx_fill(&B.s, now);
    }
    if (hs_tx_pending(&B.s)) {
        request_send();
        return true;
    }
    if (hs_state(&B.s) == HS_CLOSING) {
        end_session(false, "closed after flushing");
        return false;
    }
    return true;
}

/* Everything that does not need a readiness event (tcp_transport.c
   conn_service): poll, buffered input, output, timers.  Used by the service
   routine and after every callback. */
static void step(uint64_t now)
{
    hs_session_t *s = &B.s;
    if (B.ch == BLET_CH_OPEN && hs_state(s) != HS_IDLE) {
        hs_poll(s, now);   /* kill / pre-emption / paused frame retried */
        if (apply() && rx_pump(now) && tx_step(now)) {
            (void)hs_tick(s, now);   /* handshake / idle timeout, write stall, linger */
            if (apply()) {
                (void)tx_step(now);   /* an ERROR queued by the tick */
            }
        }
    }
    report_space();
    set_timer();
}

/* ------------------------------------------------------------------------ */
/* bt_le_port callbacks                                                     */
/* ------------------------------------------------------------------------ */

static const char *close_reason_name(bt_le_port_close_reason_t r)
{
    switch (r) {
    case BT_LE_PORT_CLOSE_PEER: return "closed by the peer";
    case BT_LE_PORT_CLOSE_LINK_LOST: return "LE link lost";
    case BT_LE_PORT_CLOSE_LOCAL: return "closed locally";
    case BT_LE_PORT_CLOSE_ERROR: return "peer exceeded the receive window or violated LE flow control";
    default: return "?";
    }
}

static void cb_connected(const uint8_t addr[6], uint8_t addr_type)
{
    BPLAT_LOGD(TAG, "LE link from %02x:%02x:%02x:%02x:%02x:%02x (type %u)", addr[0], addr[1], addr[2], addr[3],
               addr[4], addr[5], addr_type);
}

/* The channel is gone (also used defensively when the backend skipped it). */
static void channel_gone(const char *why)
{
    if (hs_state(&B.s) != HS_IDLE) {
        BPLAT_LOG_AT(hs_was_ready(&B.s) ? BPLAT_LOG_INFO : BPLAT_LOG_DEBUG, TAG, "conn #%u closed: %s",
                     (unsigned)hs_serial(&B.s), why);
        hs_reset(&B.s);   /* host session ends (§9.3, §14.4): the manager closes RFCOMM */
    }
    B.ch = BLET_CH_NONE;
    B.rx_discarded += rxq_used();
    rxq_reset();
    B.send_requested = false;
    B.max_send = 0;
    report_space();   /* the full window again for the next channel */
    set_timer();
}

static void cb_disconnected(uint8_t hci_reason)
{
    BPLAT_LOGD(TAG, "LE link down, reason 0x%02x", hci_reason);
    if (B.ch != BLET_CH_NONE) {
        BPLAT_LOGW(TAG, "LE link down without on_channel_closed");
        channel_gone("LE link down");
    }
}

static void cb_channel_opened(uint16_t peer_mtu, uint16_t max_send)
{
    uint64_t now = now_ms();
    if (B.ch != BLET_CH_NONE || hs_state(&B.s) != HS_IDLE) {
        BPLAT_LOGW(TAG, "channel opened while the previous one was not reported closed");
        channel_gone("replaced by a new channel");
    }
    B.ch = BLET_CH_OPEN;
    B.max_send = max_send;
    B.send_requested = false;
    B.channels++;
    rxq_reset();
    hs_open(&B.s, now, ++B.serial, "ble");   /* handshake timer starts now (§14.4) */
    BPLAT_LOGD(TAG, "conn #%u: channel open (peer MTU %u, max send %u)", (unsigned)hs_serial(&B.s), peer_mtu,
               max_send);
    if (max_send == 0) {
        end_session(true, "peer MTU 0");
    }
    step(now);
}

static void cb_channel_closed(bt_le_port_close_reason_t reason, uint8_t hci_reason)
{
    BPLAT_LOGD(TAG, "channel closed: %s (hci reason 0x%02x)", close_reason_name(reason), hci_reason);
    channel_gone(close_reason_name(reason));
}

static void cb_data(const uint8_t *data, uint16_t len)
{
    uint64_t now = now_ms();
    hs_session_t *s = &B.s;
    if (len > B.reported) {
        BPLAT_LOGE(TAG, "backend contract violation: %u bytes delivered, only %u reported", (unsigned)len,
                   (unsigned)B.reported);
    }
    B.reported = B.reported >= len ? B.reported - len : 0;   /* the backend subtracts it too */
    if (B.ch != BLET_CH_OPEN || !hs_reading(s)) {
        B.rx_discarded += len;   /* not parsing any more (CLOSING): drain */
    } else {
        size_t used = 0;
        if (rxq_used() == 0) {
            used = hs_rx_feed(s, data, len, now, NULL);   /* the common case: no copy into rxq */
        }
        if (used < len) {
            uint32_t rest = (uint32_t)(len - used);
            if (!hs_reading(s)) {
                B.rx_discarded += rest;   /* the session stopped parsing (fatal error) */
            } else if (rest > B.rxq_cap - rxq_used()) {
                /* Cannot happen while the window equals the free space; never
                   drop silently. */
                BPLAT_LOGE(TAG, "conn #%u: %u bytes do not fit into the receive buffer (%u free)",
                           (unsigned)hs_serial(s), (unsigned)rest, (unsigned)(B.rxq_cap - rxq_used()));
                end_session(true, "receive buffer overflow");
            } else {
                rxq_append(data + used, rest);   /* paused: keep the rest, resume in step() */
            }
        }
    }
    step(now);
}

static void cb_can_send(void)
{
    B.send_requested = false;
    if (B.ch != BLET_CH_OPEN || hs_state(&B.s) == HS_IDLE) {
        return;
    }
    uint64_t now = now_ms();
    const uint8_t *p;
    size_t n = hs_tx_peek(&B.s, &p);
    if (n > 0) {
        if (n > B.max_send) {
            n = B.max_send;
        }
        int rc = bt_le_port_send(p, (uint16_t)n);
        if (rc != 0) {
            BPLAT_LOGE(TAG, "conn #%u: bt_le_port_send(%u) failed: %d", (unsigned)hs_serial(&B.s), (unsigned)n, rc);
            end_session(true, "send failed");
            set_timer();
            return;
        }
        hs_tx_consume(&B.s, n, now);   /* the backend copied it */
    }
    step(now);
}

static const bt_le_port_callbacks_t k_callbacks = {
    .on_connected = cb_connected,
    .on_disconnected = cb_disconnected,
    .on_channel_opened = cb_channel_opened,
    .on_channel_closed = cb_channel_closed,
    .on_data = cb_data,
    .on_can_send = cb_can_send,
};

/* Service routine (bridge_link.h): woken by the BT thread (wait flags,
   attach, kill), by another carrier's claim, or by our deadline. */
static void service(bridge_link_t *l)
{
    (void)l;
    step(now_ms());
}

/* ------------------------------------------------------------------------ */
/* Public                                                                   */
/* ------------------------------------------------------------------------ */

int blet_init(bridge_link_t *link, const bridge_rtcfg_t *cfg, uint8_t *bufs)
{
    memset(&B, 0, sizeof(B));
    B.link = link;
    B.cfg = cfg;
    B.rxq = bufs + HS_RX_BUF + HS_TX_BUF;
    B.rxq_cap = cfg->c.ble_rx_buffer;
    hs_ctx_init(&B.hs, link, cfg, TAG, BLINK_CARRIER_BLE, NULL);
    hs_init(&B.s, &B.hs, bufs, bufs + HS_RX_BUF);
    /* Initial window (determines the credits granted when a channel opens). */
    B.reported = B.rxq_cap;
    bt_le_port_set_rx_space(B.rxq_cap);
    int rc = bt_le_port_start(&k_callbacks, (uint8_t)BPROTO_VERSION_MIN, (uint8_t)BPROTO_VERSION_MAX);
    if (rc != 0) {
        BPLAT_LOGE(TAG, "bt_le_port_start failed: %d (%s)", rc,
                   rc == -1 ? "BLE not enabled / not compiled in" : rc == -2 ? "already started" : "L2CAP service");
        return rc;
    }
    blink_register_bt_carrier(link, BLINK_CARRIER_BLE, service);
    B.started = true;
    BPLAT_LOGI(TAG, "BLE carrier ready (auth %s, receive buffer %u bytes)",
               cfg->c.auth_required ? "required" : "DISABLED", (unsigned)B.rxq_cap);
    return 0;
}

bool blet_started(void) { return B.started; }

void blet_get_debug(blet_debug_t *out)
{
    memset(out, 0, sizeof(*out));
    out->ch = B.ch;
    out->session = hs_state(&B.s);
    out->max_send = B.max_send;
    out->rx_buffered = rxq_used();
    out->rx_capacity = B.rxq_cap;
    out->rx_reported = B.reported;
    out->rx_discarded = B.rx_discarded;
    out->channels = B.channels;
}
