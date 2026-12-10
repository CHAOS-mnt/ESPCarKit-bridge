/*
 * bt_le.c - optional BLE carrier: BTstack implementation of bt_le_port.h.
 *
 * Over-the-air behaviour is fixed by docs/BRIDGE_PROTOCOL.md section 14. Everything is compiled
 * only with ENABLE_L2CAP_LE_CREDIT_BASED_FLOW_CONTROL_MODE, which btstack_config.h defines only
 * with CONFIG_BRIDGE_BLE_ENABLE; otherwise this file is a set of no-op stubs.
 *
 * Verified against BTstack 80847419689c627717684551d3dde0e8c47299cf.
 *
 * ---- Receive flow control: bytes -> credits -------------------------------------------------
 * BTstack facts (l2cap.c):
 *   - the local MPS of an accepted channel is min(l2cap_max_le_mtu(), local MTU)
 *     (l2cap.c:2205-2206; outgoing channels likewise, l2cap.c:2195); l2cap_max_le_mtu() is
 *     HCI_ACL_PAYLOAD_SIZE - 4 = 1017 unless lowered with l2cap_set_max_le_mtu()
 *     (l2cap.c:1719-1737). So the MPS can never exceed the local MTU: a layout with
 *     MTU = MPS - 2 (every SDU in one K-frame) cannot be expressed with the public API;
 *   - every received K-frame consumes one credit (l2cap.c:5532-5537); a K-frame received with
 *     no credit left makes BTstack disconnect the channel (l2cap.c:5532-5535);
 *   - the first K-frame of an SDU carries the 2-byte SDU length; BTstack checks the data part
 *     (without those 2 bytes) against the MPS (l2cap.c:5544-5567), so no K-frame carries more
 *     than MPS data bytes; an SDU longer than the local MTU or fragments longer than the SDU
 *     also disconnect the channel (l2cap.c:5549-5574);
 *   - the SDU is reassembled into the ONE buffer given to l2cap_cbm_accept_connection(),
 *     delivered as L2CAP_DATA_PACKET when complete and the buffer is reused for the next SDU
 *     (l2cap.c:5576-5586) - hence on_data must consume the data synchronously;
 *   - an empty K-frame (no payload) is ignored without consuming a credit (l2cap.c:5529); a
 *     zero-length SDU (one K-frame carrying only the SDU length 0) consumes a credit and IS
 *     delivered, as L2CAP_DATA_PACKET of size 0 (l2cap.c:5545-5558, 5582-5585);
 *   - after a violation BTstack only sets the channel state to WILL_SEND_DISCONNECT_REQUEST; it
 *     keeps processing (and delivering) K-frames of that channel until the channel is freed and
 *     sends credits only in state OPEN (l2cap.c:2216-2219, 2373-2378), so the grants stop;
 *   - there is no public accessor for the number of credits the PEER still holds
 *     (credits_incoming is private to l2cap.c; l2cap_cbm_available_credits() returns our own
 *     transmit credits, l2cap.c:5597-5603), only SDU completions are visible.
 * Design:
 *   - l2cap_set_max_le_mtu(RX_MPS = 247) and local MTU RX_MTU = 2 * 247 - 2 = 492: a full SDU of
 *     492 bytes plus its 2-byte length is exactly two full K-frames, a K-frame of 247 bytes plus
 *     the 4-byte L2CAP header is one 251-byte LE data PDU (with data length extension). The
 *     setter is global for LE, so the ATT MTU is capped at 247 too (att_server.c:328) - plenty.
 *   - The credits are counted EXACTLY, from the K-frames that actually arrive, by le_rx_acct
 *     (le_rx_acct.h): it re-does BTstack's HCI reassembly (hci.c:1268-1378), the LE L2CAP
 *     dispatch and l2cap_credit_based_handle_pdu() for the one channel, step by step.
 *     (Counting per delivered SDU with ceil((L + 2) / 247) credits, as an earlier
 *     version of the firmware did, leaked credits: on hardware the one iPad measured (one device / OS
 *     version) sent a 492-byte SDU as 3 K-frames with L2CAP payloads 243, 243, 8 bytes (the first
 *     including the 2-byte SDU length), i.e. it caps its K-frame payload at 243 bytes, 4 below our
 *     MPS of 247, while the estimate counted 2.
 *     That leaked one credit per full-size SDU (one per iAP2 bootstrap: the certificate), so the
 *     6-credit window stalled on the 5th bootstrap on one channel and the Host session died with
 *     IDLE_TIMEOUT. With the exact accounting 7 bootstraps on one channel ran without a stall.)
 *   - Hook: bt_le_init() installs a custom hci_dump_t with the public hci_dump_init(). hci.c's
 *     packet_handler() calls hci_dump_packet(type, in = 1, ...) for every incoming packet that
 *     passed its validity check (hci.c:5481-5485) BEFORE acl_handler() (hci.c:5506, 5514), and
 *     L2CAP delivers a completed SDU synchronously from inside acl_handler()
 *     (l2cap.c:5582-5585). So for every K-frame the hook runs first, and the SDU the hook saw
 *     completing is delivered to handle_data() right after it - in order, the module keeps a
 *     small FIFO of completed SDUs to be taken (lra_take_sdu) by handle_data().
 *   - Threading: the ESP32 VHCI transport queues incoming packets from the controller task and
 *     hands them to HCI on the BTstack run loop (hci_transport_esp32_vhci.c:161, 182-189), so the
 *     hook runs on the BT thread like everything else here: every lra_* call is on that thread.
 *     hci_dump_init() turns packet logging on with no packet limit (hci_dump.c:86-91); nothing
 *     in this firmware calls hci_dump_enable_packet_log() / hci_dump_set_max_packets().
 *     The same hci_dump_t also receives BTstack's log messages, which can come from other tasks
 *     (see log_forward()). With CONFIG_BTSTACK_HCI_DUMP_STDOUT the port's stdout instance
 *     (installed by btstack_init(), btstack_port_esp32.c:182-184) is chained behind the hook.
 *   - Reservation in BYTES (le_rx_acct.h, safety argument there): peer credits = granted -
 *     K-frames counted; reserved bytes = SDU data bytes received so far + completed SDUs not yet
 *     taken + peer credits * 247. BTstack drops (without delivering) every K-frame with more than
 *     MPS = 247 data bytes (l2cap.c:5561-5567), so every byte still to be delivered is either
 *     received already or arrives with one of the peer's credits, at most 247 per credit.
 *     Invariant: reserved bytes <= reported space. A K-frame of f bytes lowers the reservation by
 *     247 - f >= 0; a delivered SDU of L bytes lowers the space (handle_data) and the reservation
 *     (take_sdu) by L. Grants (lra_grantable) are floor((space - reserved) / 247) credits, at most
 *     CREDITS_MAX held by the peer. Because a K-frame can free reservation mid-SDU, the hook
 *     requests a grant after every credit-consuming K-frame (from the kick, never from the hook).
 *     Liveness: between deliveries at most RX_MTU - 1 bytes of an SDU in progress are reserved, so
 *     with a space of at least RX_MTU + 247 - 1 = 738 bytes (bridge.h BRIDGE_BLE_RX_BUFFER_MIN)
 *     the peer can always get one more credit, however finely it segments. A space below that only
 *     comes from a caller that holds data (paused session): backpressure, not a deadlock.
 *   - Still assumed (le_rx_acct.h, "Known divergences"): BTstack counts a grant only when the
 *     credit PDU is sent from l2cap_run() (l2cap.c:5491-5499), the module when it is reported
 *     here; only a non-compliant peer (sending on a credit it has not received) could tell.
 *     And the packet-level checks the module mirrors are those of BTstack 80847419.
 *   - Safety net: an SDU longer than the reported space (only if the accounting were wrong) is
 *     not delivered and the channel is closed (CLOSE_ERROR). A flow-control violation seen by the
 *     hook is logged at once and the channel and the LE link are closed locally at once (reason
 *     CLOSE_ERROR, via the kick); an SDU BTstack still delivers meanwhile (its framing is no
 *     longer trustworthy) is discarded. bt_le_tick() logs a hint when the peer stops mid-SDU or has had no credit for
 *     STALL_HINT_MS.
 *   - Zero-length SDUs are taken (their record popped) but not passed to on_data.
 *
 * ---- Transmit --------------------------------------------------------------------------------
 *   l2cap_send() on a CBM channel only stores the data pointer (l2cap.c:5436-5456, no copy) and
 *   refuses a second SDU while one is in flight; the SDU is segmented in K-frames of
 *   min(remote MPS, l2cap_max_le_mtu()) bytes as credits arrive, and L2CAP_EVENT_PACKET_SENT is
 *   emitted when the last K-frame went to HCI (l2cap.c:5391-5434) - possibly from inside
 *   l2cap_send() (l2cap.c:5454 -> 2908-2930). The module copies the data into s_tx_buf and
 *   offers on_can_send again only after PACKET_SENT. L2CAP_EVENT_CAN_SEND_NOW is not used.
 *
 * ---- Callbacks are never delivered from inside a BTstack call or a module call ---------------
 *   on_can_send and every action requested by the caller (credits, close) run from a 0 ms run
 *   loop timer ("kick"). Connection / channel notifications (connected, opened, closed,
 *   disconnected) are ALWAYS queued and delivered from the kick, in order - never directly from
 *   the event that caused them: BTstack can emit L2CAP_EVENT_CHANNEL_CLOSED /
 *   L2CAP_EVENT_CBM_CHANNEL_OPENED synchronously from inside an unrelated BTstack call made by
 *   the bridge manager (e.g. l2cap_create_channel -> l2cap_run -> l2cap_cbm_run_channels), and
 *   the transport's callback must not run inside a manager callback. The only exception is
 *   on_data: it is delivered from the L2CAP data event itself, after the queued notifications
 *   have been flushed (handle_data), so their order relative to the data is kept.
 *   Queue depth: one link produces at most 4 notifications (connected, opened, closed,
 *   disconnected) and a new link cannot come up before the old one's Disconnection Complete, so
 *   a few run loop passes can hold at most ~2 links' worth; NOTE_MAX is 16. An overflow is
 *   reported loudly (ESP_LOGE) and resolved by flushing the queue and delivering the new note
 *   directly (order kept, contract broken) - it is not expected to happen.
 *
 * ---- Security --------------------------------------------------------------------------------
 *   The L2CAP service is registered with LEVEL_0 (l2cap.c:4760-4787 then skips all checks); the
 *   GATT attributes need no security.
 *   The Security Manager IS required, although LE pairing is refused: att_server holds every
 *   request on an LE link until gap_reconnect_security_setup_active() is false (att_server.c:
 *   697-705), and that function (sm.c:5680-5700) only returns false once SM has finished the
 *   identity lookup of the peer (sm_irk_lookup_state FAILED / SUCCEEDED). Only SM's own HCI handler
 *   starts that lookup (sm.c:4022, 2292-2378). Without sm_init() the state stays IRK_LOOKUP_IDLE
 *   (zeroed hci_connection_t, btstack_memory.c:167-176), every LE link's first ATT request
 *   stays in ATT_SERVER_REQUEST_RECEIVED forever and all later ones are dropped as "server not
 *   idle" (att_server.c:943-946) - seen on hardware as an unanswered Exchange MTU and the
 *   central's 30 s ATT timeout.
 *   So bt_le_init() calls sm_init() (only with the carrier enabled) and configures it to refuse
 *   pairing (sm_setup()): no STK generation method accepted, so every Pairing Request is answered
 *   with Pairing Failed / Authentication Requirements (sm.c:1289, 3074-3087, 2413-2421); no
 *   Security Request is ever sent; no bonding flag; LTK reconstruction off, so an LTK request
 *   from a central with old keys gets a negative reply (sm.c:4099-4119, 1428-1435, 2425-2428).
 *   The LE device DB therefore stays empty and the identity lookup fails at once without crypto
 *   (sm.c:2320-2378). See bt_le_init() for the start-up and Classic side effects.
 *
 * ---- Accepted limitations --------------------------------------------------------------------
 *   - The controller leaving WORKING is not handled here: in this firmware that only happens on
 *     the hardware-error path, which restarts the chip (bt_controller.c hardware_error_handler).
 *   - A central that still holds keys from an earlier pairing with this address and starts
 *     encryption gets a negative LTK reply; it then has to forget the device.
 */
#include <string.h>

#include "esp_log.h"

#include "btstack_config.h" /* first: BTstack headers depend on ENABLE_* */

#include "bt_internal.h"
#include "bt_le_port.h"

#define TAG BT_TAG_LE

#if defined(ENABLE_L2CAP_LE_CREDIT_BASED_FLOW_CONTROL_MODE)

#include "ble/att_db.h"
#include "ble/att_db_util.h"
#include "ble/att_server.h"
#include "ble/sm.h"
#include "bluetooth.h"
#include "bluetooth_data_types.h"
#include "bluetooth_gatt.h"
#include "btstack_defines.h"
#include "btstack_event.h"
#include "btstack_run_loop.h"
#include "btstack_util.h"
#include "gap.h"
#include "hci.h"
#include "hci_dump.h"
#include "l2cap.h"
#if defined(CONFIG_BTSTACK_HCI_DUMP_STDOUT)
#include "hci_dump_embedded_stdout.h"
#endif

#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>

#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "le_rx_acct.h"

/* le_rx_acct mirrors BTstack's HCI reassembly limits (le_rx_acct.h) */
_Static_assert(LRA_HCI_ACL_PAYLOAD_SIZE == HCI_ACL_PAYLOAD_SIZE,
               "le_rx_acct.h LRA_HCI_ACL_PAYLOAD_SIZE must equal btstack_config.h HCI_ACL_PAYLOAD_SIZE");

/* ---- Over-the-air constants (docs/BRIDGE_PROTOCOL.md section 14) - the only place ---------- */

/* Bridge service 8D0801BF-89A2-4607-B50C-B31A079D4CA0, written (big-endian) order */
static const uint8_t k_service_uuid[16] = {
    0x8D, 0x08, 0x01, 0xBF, 0x89, 0xA2, 0x46, 0x07, 0xB5, 0x0C, 0xB3, 0x1A, 0x07, 0x9D, 0x4C, 0xA0,
};
/* Read-only info characteristic 73BF7217-85BD-4B6E-AA27-17CFC068F17E */
static const uint8_t k_info_uuid[16] = {
    0x73, 0xBF, 0x72, 0x17, 0x85, 0xBD, 0x4B, 0x6E, 0xAA, 0x27, 0x17, 0xCF, 0xC0, 0x68, 0xF1, 0x7E,
};
#define INFO_VALUE_LEN 10u /* psm (u16 BE), version_min, version_max, local_addr (6) */
#define INFO_VALUE_MAX 11u /* + flags (only with a flags provider, bt_backend_le_set_info_flags_provider) */

#define NO_CHANNEL_TIMEOUT_DEFAULT_S 10u /* spec 14.4: channel must be open 10 s after connecting */

/* ---- Implementation choices ---------------------------------------------------------------- */
#define RX_MPS BT_LE_PORT_RX_CREDIT_BYTES       /* 247 */
#define RX_MTU BT_LE_PORT_RX_MTU                /* 492 = 2 * RX_MPS - 2 */
_Static_assert(RX_MTU == 2u * RX_MPS - 2u, "RX_MTU must be two full K-frames minus the SDU length");
_Static_assert(RX_MPS >= 23u && RX_MPS + 4u <= HCI_ACL_PAYLOAD_SIZE, "RX_MPS out of range");
#define TX_BUF_SIZE 1024u
#define CREDITS_MAX 512u          /* upper bound for the credits the peer holds (BTstack limit: 0xffff) */
#define CLOSE_TIMEOUT_MS 3000u    /* graceful close: SDU in flight + L2CAP disconnect */
#define STALL_HINT_MS 5000u       /* no K-frame this long mid-SDU / with the peer out of credits: log a hint */
#define MISMATCH_LOG_MAX 8u       /* SDUs per channel whose K-frame count differs from the estimate: logged */
#define TAKE_LOG_MAX 4u           /* inconsistent SDU takes per channel: logged */
#define FWD_TAG "btstack"         /* BTstack ERROR messages forwarded to the ESP log (log_forward) */
#define FWD_LINE_MAX 160u         /* formatted message, truncated */
#define FWD_BURST 10u             /* rate limit of the forwarded messages: token bucket of 10 ... */
#define FWD_REFILL_US 10000000    /* ... refilled with one token per 10 s */
#define FWD_SUMMARY_US 30000000   /* "suppressed" / "other tasks" summaries: at most one per 30 s */
#define ATT_IDLE_WARN_MS 5000u    /* no MTU exchange / attribute read this long after ATT connect: warn */
#define ADV_INTERVAL_MIN 0x00A0u  /* 100 ms (units of 0.625 ms) */
#define ADV_INTERVAL_MAX 0x00F0u  /* 150 ms */
#define ADV_TYPE_ADV_IND 0x00u
#define ADV_CHANNEL_MAP_ALL 0x07u
#define LEGACY_ADV_DATA_MAX 31u
#define NOTE_MAX 16

typedef enum {
    CH_NONE = 0,
    CH_PENDING,   /* accepted, L2CAP_EVENT_CBM_CHANNEL_OPENED not yet seen */
    CH_OPEN,
    CH_CLOSING,   /* l2cap_disconnect() issued */
} ch_state_t;

typedef enum { NOTE_CONNECTED, NOTE_DISCONNECTED, NOTE_OPENED, NOTE_CLOSED } note_type_t;

typedef struct {
    note_type_t type;
    uint8_t addr[6];
    uint8_t a;
    uint8_t b;
    uint16_t x;
    uint16_t y;
} note_t;

/* configuration */
static bool s_backend_ready;
static bool s_enabled;
static uint16_t s_psm;
static uint32_t s_no_channel_timeout_ms = NO_CHANNEL_TIMEOUT_DEFAULT_S * 1000u;

/* start / stop */
static bool s_start_pending;          /* bt_le_port_start() before bt_le_init() */
static bool s_started;
static bool s_setup_done;             /* GATT database + att_server + LE MTU cap (once) */
static const bt_le_port_callbacks_t *s_cb;
static uint8_t s_ver_min;
static uint8_t s_ver_max;

/* GATT */
static uint16_t s_name_value_handle;
static uint16_t s_info_value_handle;
static bt_backend_le_info_flags_fn_t s_info_flags_fn; /* optional flags byte (spec 14.2) */

/* advertising (BTstack keeps the pointers) */
static uint8_t s_adv_data[LEGACY_ADV_DATA_MAX];
static uint8_t s_adv_len;
static uint8_t s_scan_data[LEGACY_ADV_DATA_MAX];
static uint8_t s_scan_len;

/* link */
static hci_con_handle_t s_con = HCI_CON_HANDLE_INVALID;
static uint32_t s_link_since_ms;
static bool s_link_disconnecting;
static bool s_channel_seen;           /* a channel was opened on this link (one per link) */
static struct {
    bool valid;
    hci_con_handle_t handle;
    uint8_t reason;
} s_down;                             /* set by the early HCI handler while a link goes down */

/* ATT diagnostics for the current link (bt_le_tick): an iOS central always starts with an
 * Exchange MTU, so a link without MTU exchange or attribute read a few seconds after the ATT
 * bearer came up means the server is not answering. */
static bool s_att_up;                 /* ATT_EVENT_CONNECTED seen for s_con */
static uint32_t s_att_since_ms;
static bool s_att_active;             /* MTU exchange completed or a dynamic attribute was read */
static bool s_att_warned;
/* att_server emits ATT_EVENT_DISCONNECTED for EVERY HCI disconnection, Classic ACLs included
 * (att_server.c:392-414: no link type check), and only after bt_le_handle_event has already
 * cleared s_con (its HCI handler is registered after ours). So the LE handle of the ATT bearer is
 * kept separately: set by ATT_EVENT_CONNECTED for s_con, cleared by its ATT_EVENT_DISCONNECTED. */
static hci_con_handle_t s_att_con = HCI_CON_HANDLE_INVALID;
static uint16_t s_reads_name;         /* attribute reads on s_con (note_read) */
static uint16_t s_reads_info;

/* Security Manager events (bt_le_init) */
static btstack_packet_callback_registration_t s_sm_reg;

/* channel */
static ch_state_t s_ch;
static uint16_t s_cid;
static uint16_t s_peer_mtu;
static uint16_t s_max_send;
static bool s_reported_open;          /* on_channel_opened issued: on_channel_closed owed */
static bool s_close_requested;        /* bt_le_port_close/_abort/_stop or rx overflow */
static bt_le_port_close_reason_t s_local_reason;
static uint32_t s_close_since_ms;
static bool s_want_close;             /* graceful close still to be carried out */
static bool s_want_abort;             /* link disconnect still to be carried out */

/* transmit */
static uint8_t s_tx_buf[TX_BUF_SIZE];
static bool s_tx_busy;                /* SDU handed to l2cap_send(), PACKET_SENT pending */
static bool s_send_requested;
static bool s_in_can_send;
static bool s_sent_in_slot;

/* receive */
static uint8_t s_rx_buf[RX_MTU];
static size_t s_rx_space;
static lra_t s_lra;                   /* exact credit accounting of s_cid (header comment); BT thread only */
static bool s_want_grant;
static uint32_t s_rx_discarded;       /* bytes received after a close request or a flow-control violation */
static uint32_t s_last_kframe_ms;     /* channel accepted / opened, or last K-frame / empty PDU on it */
static bool s_stall_hinted;           /* stall hint logged; re-armed by the next K-frame */
static lra_violation_t s_violation;   /* first flow-control violation seen by the hook (BTstack disconnects) */
static uint8_t s_mismatch_logged;     /* SDUs with K-frames != estimate logged on this channel */
static uint8_t s_take_logged;         /* inconsistent takes logged on this channel */
static bool s_grant_refused_logged;   /* lra_granted() refused a grant (logged once per channel) */
static bool s_grant_skip_logged;      /* grants stopped after a violation (logged once per channel) */

/* hci_dump hook (bt_le_init) */
#if defined(CONFIG_BTSTACK_HCI_DUMP_STDOUT)
static const hci_dump_t *s_dump_chain; /* the port's stdout instance, called after the hook */
#endif
/* BTstack log forwarding (log_forward): the only state shared with other tasks, guarded by
 * s_fwd_mux (counters) / atomic (s_bt_task). */
static _Atomic(TaskHandle_t) s_bt_task; /* the BTstack run-loop task */
static portMUX_TYPE s_fwd_mux = portMUX_INITIALIZER_UNLOCKED;
static struct {
    uint32_t tokens;        /* token bucket (FWD_BURST, FWD_REFILL_US) */
    int64_t refill_us;      /* time the bucket was last topped up */
    bool summarized;        /* a summary was emitted (summary_us valid) */
    int64_t summary_us;     /* time of the last summary (FWD_SUMMARY_US) */
    uint32_t suppressed;    /* messages dropped by the rate limit since the last summary */
    uint32_t foreign;       /* messages from other tasks / ISRs since the last summary */
    const char *foreign_file;
    uint32_t foreign_line;
} s_fwd = { .tokens = FWD_BURST };

/* deferred work */
static btstack_timer_source_t s_kick_timer;
static bool s_kick_armed;
static int s_api_depth;
static note_t s_notes[NOTE_MAX];
static uint8_t s_note_head;
static uint8_t s_note_count;

static void l2cap_packet_handler(uint8_t packet_type, uint16_t channel, uint8_t *packet, uint16_t size);

/* ------------------------------------------------------------------------------------------ */
/* Deferred work and notifications                                                            */

static void kick_handler(btstack_timer_source_t *ts);

static void kick(void)
{
    if (s_kick_armed) {
        return;
    }
    s_kick_armed = true;
    btstack_run_loop_set_timer_handler(&s_kick_timer, &kick_handler);
    btstack_run_loop_set_timer(&s_kick_timer, 0);
    btstack_run_loop_add_timer(&s_kick_timer);
}

static void deliver(const note_t *n)
{
    const bt_le_port_callbacks_t *cb = s_cb;
    if (cb == NULL) {
        return;
    }
    switch (n->type) {
    case NOTE_CONNECTED:
        if (cb->on_connected) {
            cb->on_connected(n->addr, n->a);
        }
        break;
    case NOTE_DISCONNECTED:
        if (cb->on_disconnected) {
            cb->on_disconnected(n->a);
        }
        break;
    case NOTE_OPENED:
        if (cb->on_channel_opened) {
            cb->on_channel_opened(n->x, n->y);
        }
        break;
    case NOTE_CLOSED:
        if (cb->on_channel_closed) {
            cb->on_channel_closed((bt_le_port_close_reason_t)n->a, n->b);
        }
        break;
    }
}

static void flush_notes(void)
{
    while (s_note_count > 0) {
        note_t n = s_notes[s_note_head];
        s_note_head = (uint8_t)((s_note_head + 1u) % NOTE_MAX);
        s_note_count--;
        deliver(&n);
    }
}

/* Always queued, delivered from the kick (header comment). */
static void notify(const note_t *n)
{
    if (s_note_count == NOTE_MAX) {
        ESP_LOGE(TAG, "notification queue full (%d): flushing and delivering synchronously (contract violated)",
                 NOTE_MAX);
        flush_notes();
        deliver(n);
        return;
    }
    s_notes[(s_note_head + s_note_count) % NOTE_MAX] = *n;
    s_note_count++;
    kick();
}

static void notify_closed(bt_le_port_close_reason_t reason, uint8_t hci_reason)
{
    note_t n = { .type = NOTE_CLOSED, .a = (uint8_t)reason, .b = hci_reason };
    notify(&n);
}

/* ------------------------------------------------------------------------------------------ */
/* Link / channel helpers                                                                     */

static const char *reason_name(bt_le_port_close_reason_t r)
{
    switch (r) {
    case BT_LE_PORT_CLOSE_PEER: return "peer";
    case BT_LE_PORT_CLOSE_LINK_LOST: return "link lost";
    case BT_LE_PORT_CLOSE_LOCAL: return "local";
    case BT_LE_PORT_CLOSE_ERROR: return "error";
    default: return "?";
    }
}

static void link_disconnect(const char *why)
{
    if (s_con == HCI_CON_HANDLE_INVALID || s_link_disconnecting) {
        return;
    }
    s_link_disconnecting = true;
    uint8_t status = gap_disconnect(s_con);
    if (status != ERROR_CODE_SUCCESS && status != ERROR_CODE_COMMAND_DISALLOWED) {
        ESP_LOGE(TAG, "gap_disconnect(0x%04x) failed: 0x%02x", s_con, status);
        return;
    }
    ESP_LOGI(TAG, "disconnecting LE link 0x%04x (%s)", s_con, why);
}

static void channel_reset(void)
{
    s_ch = CH_NONE;
    s_cid = 0;
    s_peer_mtu = 0;
    s_max_send = 0;
    s_reported_open = false;
    s_close_requested = false;
    s_want_close = false;
    s_tx_busy = false;
    s_send_requested = false;
    s_in_can_send = false;
    s_sent_in_slot = false;
    lra_reset(&s_lra);
    s_want_grant = false;
    s_stall_hinted = false;
    s_violation = LRA_V_NONE;
    s_mismatch_logged = 0;
    s_take_logged = 0;
    s_grant_refused_logged = false;
    s_grant_skip_logged = false;
}

/* One line per channel: what the K-frame accounting saw (le_rx_acct stats). */
static void log_rx_summary(void)
{
    lra_stats_t st;
    lra_get_stats(&s_lra, &st);
    char cur[48] = "none";
    if (st.cur_in_sdu) {
        (void)snprintf(cur, sizeof(cur), "%u/%u bytes in %u K-frames", st.cur_sdu_pos, st.cur_sdu_len,
                       st.cur_kframes);
    }
    ESP_LOGI(TAG,
             "channel 0x%04x rx summary: %lu SDUs, %lu K-frames (+%lu empty), %lu segmentation mismatches, granted %lu "
             "(+%lu ignored), peer credits at close %lu, reserved %lu bytes, violations %lu (last %s), take "
             "inconsistencies %lu none pending / %lu length, FIFO overflows %lu, garbled HCI %lu, SDU in progress: %s",
             s_cid, (unsigned long)st.sdus, (unsigned long)st.kframes, (unsigned long)st.empty_pdus,
             (unsigned long)st.mismatches, (unsigned long)st.granted, (unsigned long)st.grants_ignored,
             (unsigned long)st.peer_credits, (unsigned long)st.reserved_bytes, (unsigned long)st.violations,
             lra_violation_name(st.last_violation), (unsigned long)st.take_none_pending,
             (unsigned long)st.take_len_mismatch, (unsigned long)st.fifo_overflows, (unsigned long)st.hci_garbled, cur);
}

/* The channel is gone (L2CAP_EVENT_CHANNEL_CLOSED, or the link went down without one).
 * link_down: the LE link is going down with it (hci_reason valid). */
static void channel_finished(bt_le_port_close_reason_t reason, bool link_down, uint8_t hci_reason)
{
    bool reported_open = s_reported_open;
    if (s_violation != LRA_V_NONE) {
        /* the hook closes locally at once, so `reason` is normally ERROR (bt_le_port.h); only a
           close/link loss that was already under way keeps its own reason */
        ESP_LOGW(TAG, "channel 0x%04x closed after a flow-control violation (%s) "
                      "(reported as %s, %s 0x%02x%s)",
                 s_cid, lra_violation_name(s_violation), reason_name(reason),
                 link_down ? "link down, hci reason" : "link up", hci_reason, reported_open ? "" : ", never reported open");
    } else {
        ESP_LOGI(TAG, "channel 0x%04x closed (%s, %s 0x%02x%s)", s_cid, reason_name(reason),
                 link_down ? "link down, hci reason" : "link up", hci_reason, reported_open ? "" : ", never reported open");
    }
    log_rx_summary();
    if (s_rx_discarded > 0) {
        ESP_LOGI(TAG, "%lu bytes received after the close request / flow-control violation were discarded",
                 (unsigned long)s_rx_discarded);
        s_rx_discarded = 0;
    }
    channel_reset();
    if (reported_open) {
        notify_closed(reason, link_down ? hci_reason : 0);
    }
    /* spec 14.4: no half-close - the LE link goes with the channel */
    if (!link_down) {
        link_disconnect("channel closed");
    }
}

static void request_local_close(bt_le_port_close_reason_t reason)
{
    if (!s_close_requested) {
        s_close_requested = true;
        s_local_reason = reason;
        s_close_since_ms = bt_port_now_ms();
    }
    s_send_requested = false;
}

/* ------------------------------------------------------------------------------------------ */
/* Credits                                                                                    */

/* Credits that can be granted now: reserved bytes + n * RX_MPS <= space (header comment), the
 * peer holding at most CREDITS_MAX. 0 while s_lra is not open (no channel) or after a violation.
 * s_rx_space never exceeds BRIDGE_BLE_RX_BUFFER_MAX (bridge.h): the cast is exact. */
static uint16_t credits_for_space(void)
{
    return (uint16_t)lra_grantable(&s_lra, (uint32_t)s_rx_space, CREDITS_MAX);
}

static void grant_credits(void)
{
    if (s_ch != CH_OPEN || s_close_requested) {
        return;
    }
    if (s_violation != LRA_V_NONE) {
        /* BTstack left state OPEN for good and would only queue the credits (and log_error
           "not open yet", l2cap.c:5466-5468); the module would not count them either */
        if (!s_grant_skip_logged) {
            s_grant_skip_logged = true;
            ESP_LOGW(TAG, "channel 0x%04x: no more credits granted after the flow-control violation (%s)", s_cid,
                     lra_violation_name(s_violation));
        }
        return;
    }
    uint16_t n = credits_for_space();
    if (n == 0) {
        return;
    }
    uint16_t cid = s_cid;
    uint8_t status = l2cap_cbm_provide_credits(cid, n);
    if (status != ERROR_CODE_SUCCESS) {
        ESP_LOGE(TAG, "l2cap_cbm_provide_credits(%u) failed: 0x%02x", n, status);
        return;
    }
    /* l2cap_cbm_provide_credits() runs l2cap_run() (l2cap.c:5487 -> 2496), which can finalize a
       channel waiting to answer a Disconnection Request and emit L2CAP_EVENT_CHANNEL_CLOSED
       synchronously (l2cap.c:2226-2229 -> 5648-5653): the channel may be gone by now (and s_lra
       reset with it). Counting the grant only now is safe: the peer cannot use these credits
       before it has received the credit PDU, i.e. not before this call returns. */
    if (s_ch != CH_OPEN || s_cid != cid) {
        return;
    }
    if (!lra_granted(&s_lra, n)) {
        /* not expected: lra_grantable() allowed n just above, on this thread, and only a violation
           seen by the hook (none can be processed inside l2cap_cbm_provide_credits) would change that */
        if (!s_grant_refused_logged) {
            s_grant_refused_logged = true;
            ESP_LOGW(TAG, "channel 0x%04x: grant of %u credits not counted by the accounting (violation or 0xffff cap)",
                     cid, n);
        }
        return;
    }
    ESP_LOGD(TAG, "granted %u credits: peer holds %lu, reserved %lu bytes, space %u", n,
             (unsigned long)lra_peer_credits(&s_lra), (unsigned long)lra_reserved_bytes(&s_lra),
             (unsigned)s_rx_space);
}

/* ------------------------------------------------------------------------------------------ */
/* Kick: everything the caller asked for, outside BTstack callbacks and module calls          */

static void process_close(void)
{
    if (s_want_abort) {
        s_want_abort = false;
        s_want_close = false;
        link_disconnect("abort");
        return;
    }
    if (!s_want_close) {
        return;
    }
    switch (s_ch) {
    case CH_OPEN: {
        if (s_tx_busy) {
            return; /* after PACKET_SENT (kick again); the tick enforces CLOSE_TIMEOUT_MS */
        }
        s_want_close = false;
        s_ch = CH_CLOSING;
        uint8_t status = l2cap_disconnect(s_cid);
        if (status != ERROR_CODE_SUCCESS) {
            ESP_LOGE(TAG, "l2cap_disconnect(0x%04x) failed: 0x%02x", s_cid, status);
            link_disconnect("channel disconnect failed");
        } else {
            ESP_LOGI(TAG, "closing channel 0x%04x", s_cid);
        }
        break;
    }
    case CH_CLOSING:
        s_want_close = false;
        break;
    case CH_NONE:
    case CH_PENDING:
    default:
        s_want_close = false;
        link_disconnect("close without open channel");
        break;
    }
}

static void kick_handler(btstack_timer_source_t *ts)
{
    (void)ts;
    s_kick_armed = false;
    flush_notes();
    process_close();
    if (s_want_grant) {
        s_want_grant = false;
        grant_credits();
    }
    if (s_send_requested && s_ch == CH_OPEN && !s_tx_busy && !s_close_requested) {
        s_send_requested = false;
        s_in_can_send = true;
        s_sent_in_slot = false;
        if (s_cb != NULL && s_cb->on_can_send) {
            s_cb->on_can_send();
        }
        s_in_can_send = false;
    }
}

/* ------------------------------------------------------------------------------------------ */
/* GATT                                                                                       */

/* Read logging. BTstack calls the read callback of a dynamic attribute in up to two passes per
 * request: a length query with buffer == NULL (att_update_value_len, att_db.c:251-257) and, only
 * if the response carries value bytes, a copy pass with a buffer (att_copy_value, att_db.c:
 * 260-265). The length query runs exactly once for every request that reaches the attribute,
 * after the permission check: Read att_db.c:799, Read Blob 857, Read By Type 691, Read Multiple
 * 943. The copy pass does not always follow (Read Blob at offset == length, att_db.c:880; Read By
 * Type when the value length differs from the previous pair, 705-709). So the read is logged on
 * the length query: exactly one line per read of either attribute, whatever the request type.
 * The per-link counters are printed again when the link goes down (handle_disconnection_complete),
 * so a log line lost on the way out (ESP-IDF drops a message when it cannot take the log lock
 * within 10 ms, components/log/src/os/log_lock.c:18-42, tag_log_level.c:64-67) is detectable. */
static void note_read(hci_con_handle_t con_handle, const char *what, uint16_t attribute_handle, uint16_t offset,
                      uint16_t value_len, uint16_t *counter)
{
    if (con_handle == s_con) {
        s_att_active = true;
        (*counter)++;
    }
    ESP_LOGI(TAG, "ATT read on 0x%04x: %s (handle 0x%04x), offset %u, value %u bytes", con_handle, what,
             attribute_handle, offset, value_len);
}

static uint16_t att_read_cb(hci_con_handle_t con_handle, uint16_t attribute_handle, uint16_t offset, uint8_t *buffer,
                            uint16_t buffer_size)
{
    if (attribute_handle == s_info_value_handle) {
        uint8_t value[INFO_VALUE_MAX];
        uint16_t len = INFO_VALUE_LEN;
        big_endian_store_16(value, 0, s_psm);
        value[2] = s_ver_min;
        value[3] = s_ver_max;
        bt_port_get_local_addr(&value[4]); /* written order, as BRIDGE_READY's local_addr */
        /* Queried at read time (spec 14.2: the flags change with the pairing window). The length
           query (buffer == NULL) and the data request are separate calls, possibly a few ms apart:
           the byte may change in between, the length cannot (provider contract). */
        int flags = s_info_flags_fn != NULL ? s_info_flags_fn() : -1;
        if (flags >= 0) {
            value[INFO_VALUE_LEN] = (uint8_t)flags;
            len = INFO_VALUE_MAX;
        }
        if (buffer == NULL) {
            note_read(con_handle, "bridge info", attribute_handle, offset, len, &s_reads_info);
        }
        return att_read_callback_handle_blob(value, len, offset, buffer, buffer_size);
    }
    if (attribute_handle == s_name_value_handle) {
        const char *name = bt_port_get_local_name();
        uint16_t len = (uint16_t)strlen(name);
        if (buffer == NULL) {
            note_read(con_handle, "device name", attribute_handle, offset, len, &s_reads_name);
        }
        return att_read_callback_handle_blob((const uint8_t *)name, len, offset, buffer, buffer_size);
    }
    return 0;
}

/* ATT server events (registered with att_server_register_packet_handler, att_server.c:1454; the
 * server emits them at att_server.c:228-280) */
static void att_packet_handler(uint8_t packet_type, uint16_t channel, uint8_t *packet, uint16_t size)
{
    (void)channel;
    if (packet_type != HCI_EVENT_PACKET || size < 2) {
        return;
    }
    switch (hci_event_packet_get_type(packet)) {
    case ATT_EVENT_CONNECTED: /* 11 bytes; LE links only (att_server.c:314-340) */
        if (size >= 11) {
            hci_con_handle_t handle = att_event_connected_get_handle(packet);
            if (handle == s_con) { /* a refused second LE link is being disconnected: not logged */
                ESP_LOGI(TAG, "ATT connected: handle 0x%04x", handle);
                s_att_con = handle;
                s_att_up = true;
                s_att_since_ms = bt_port_now_ms();
                s_att_active = false;
                s_att_warned = false;
            }
        }
        break;
    case ATT_EVENT_DISCONNECTED: /* 4 bytes; also for Classic ACLs (s_att_con comment) */
        if (size >= 4 && att_event_disconnected_get_handle(packet) == s_att_con) {
            ESP_LOGI(TAG, "ATT disconnected: handle 0x%04x", s_att_con);
            s_att_con = HCI_CON_HANDLE_INVALID;
        }
        break;
    case ATT_EVENT_MTU_EXCHANGE_COMPLETE: /* 6 bytes */
        if (size >= 6 && att_event_mtu_exchange_complete_get_handle(packet) == s_con) {
            ESP_LOGI(TAG, "ATT MTU exchange complete: handle 0x%04x, MTU %u", s_con,
                     att_event_mtu_exchange_complete_get_MTU(packet));
            s_att_active = true;
        }
        break;
    default:
        break;
    }
}

/* Security Manager events (sm_add_event_handler, bt_le_init). SM is only there to complete the
 * peer identity lookup that att_server waits for and to refuse pairing (header comment). Event
 * layouts: sm.c:587-599 (11 bytes), 682-698 (pairing complete, 14 bytes). */
static void sm_packet_handler(uint8_t packet_type, uint16_t channel, uint8_t *packet, uint16_t size)
{
    (void)channel;
    if (packet_type != HCI_EVENT_PACKET || size < 11) {
        return;
    }
    /* Not filtered by s_con: SM's HCI handler runs first (hci.c:5565-5566) and can finish the
     * lookup synchronously inside the LE Connection Complete dispatch, before bt_le_handle_event
     * has set s_con. SM only looks up LE connections here (no sm_address_resolution_lookup()). */
    switch (hci_event_packet_get_type(packet)) {
    case SM_EVENT_IDENTITY_RESOLVING_FAILED:
        ESP_LOGI(TAG, "LE link 0x%04x: peer not bonded (identity lookup done) - ATT requests are served",
                 sm_event_identity_resolving_failed_get_handle(packet));
        break;
    case SM_EVENT_IDENTITY_RESOLVING_SUCCEEDED:
        /* not expected: pairing is always refused, so the LE device DB stays empty */
        ESP_LOGW(TAG, "LE link 0x%04x: peer found in the LE device DB (unexpected, pairing is never accepted)",
                 sm_event_identity_resolving_succeeded_get_handle(packet));
        break;
    case SM_EVENT_PAIRING_STARTED:
        ESP_LOGI(TAG, "LE pairing request on 0x%04x - refusing (LE pairing is not supported)",
                 sm_event_pairing_started_get_handle(packet));
        break;
    case SM_EVENT_PAIRING_COMPLETE:
        if (size >= 13) {
            ESP_LOGI(TAG, "LE pairing on 0x%04x ended: status 0x%02x, SMP reason 0x%02x",
                     sm_event_pairing_complete_get_handle(packet), sm_event_pairing_complete_get_status(packet),
                     sm_event_pairing_complete_get_reason(packet));
        }
        break;
    default:
        break;
    }
}

/* Security Manager: initialised only to complete the identity lookup att_server waits for; every
 * pairing attempt is refused (header comment). Documented sm.h API only. */
static void sm_setup(void)
{
    sm_init();
    sm_set_accepted_stk_generation_methods(0);  /* every Pairing Request -> Pairing Failed (0x03) */
    sm_set_authentication_requirements(0);      /* no bonding, no MITM, no SC */
    sm_set_request_security(false);             /* never send a Security Request */
    sm_allow_ltk_reconstruction_without_le_device_db_entry(0); /* LTK request -> negative reply */
    s_sm_reg.callback = &sm_packet_handler;
    sm_add_event_handler(&s_sm_reg);
}

/* GAP service (Device Name) and the Bridge service; both values are dynamic (read callback), so
 * the resolved name and the local address are always current. No GATT service / Service Changed:
 * a CCCD would invite writes that att_server would try to persist for an unbonded peer. */
static void build_gatt_db(void)
{
    static uint8_t s_empty[1];
    att_db_util_init();
    att_db_util_add_service_uuid16(ORG_BLUETOOTH_SERVICE_GENERIC_ACCESS);
    s_name_value_handle = att_db_util_add_characteristic_uuid16(ORG_BLUETOOTH_CHARACTERISTIC_GAP_DEVICE_NAME,
                                                                ATT_PROPERTY_READ | ATT_PROPERTY_DYNAMIC,
                                                                ATT_SECURITY_NONE, ATT_SECURITY_NONE, s_empty, 0);
    att_db_util_add_service_uuid128(k_service_uuid);
    s_info_value_handle = att_db_util_add_characteristic_uuid128(k_info_uuid, ATT_PROPERTY_READ | ATT_PROPERTY_DYNAMIC,
                                                                 ATT_SECURITY_NONE, ATT_SECURITY_NONE, s_empty, 0);
    ESP_LOGI(TAG, "GATT database: %u bytes, device name handle 0x%04x, bridge info handle 0x%04x",
             att_db_util_get_size(), s_name_value_handle, s_info_value_handle);
}

/* ------------------------------------------------------------------------------------------ */
/* Advertising (legacy; BTstack stops it while the one peripheral link exists and restarts it  */
/* on disconnect: le_max_number_peripheral_connections = 1, hci.c:5789, 1787-1807, 3904-3907,   */
/* 4602-4608)                                                                                  */

static void build_adv_data(void)
{
    uint8_t pos = 0;
    s_adv_data[pos++] = 2;
    s_adv_data[pos++] = BLUETOOTH_DATA_TYPE_FLAGS;
    s_adv_data[pos++] = 0x06; /* LE General Discoverable, BR/EDR not supported (on this LE identity) */
    s_adv_data[pos++] = 17;
    s_adv_data[pos++] = BLUETOOTH_DATA_TYPE_COMPLETE_LIST_OF_128_BIT_SERVICE_CLASS_UUIDS;
    reverse_128(k_service_uuid, &s_adv_data[pos]); /* little-endian in advertising data */
    pos += 16;
    s_adv_len = pos;
}

/* Scan response: local name (resolved), shortened to fit, cut on a UTF-8 character boundary. */
static void build_scan_data(void)
{
    const char *name = bt_port_get_local_name();
    size_t len = strlen(name);
    uint8_t type = BLUETOOTH_DATA_TYPE_COMPLETE_LOCAL_NAME;
    if (len > LEGACY_ADV_DATA_MAX - 2u) {
        len = LEGACY_ADV_DATA_MAX - 2u;
        while (len > 0 && ((uint8_t)name[len] & 0xC0u) == 0x80u) {
            len--; /* name[len] continues a multi-byte character: drop that character */
        }
        type = BLUETOOTH_DATA_TYPE_SHORTENED_LOCAL_NAME;
    }
    s_scan_data[0] = (uint8_t)(1u + len);
    s_scan_data[1] = type;
    memcpy(&s_scan_data[2], name, len);
    s_scan_len = (uint8_t)(2u + len);
}

static void apply_advertising(void)
{
    bd_addr_t null_addr;
    memset(null_addr, 0, sizeof(null_addr));
    build_adv_data();
    build_scan_data();
    gap_advertisements_set_params(ADV_INTERVAL_MIN, ADV_INTERVAL_MAX, ADV_TYPE_ADV_IND, 0, null_addr,
                                  ADV_CHANNEL_MAP_ALL, 0);
    gap_advertisements_set_data(s_adv_len, s_adv_data);
    gap_scan_response_set_data(s_scan_len, s_scan_data);
}

/* ------------------------------------------------------------------------------------------ */
/* Start / stop                                                                               */

static int activate(void)
{
    if (!s_setup_done) {
        /* LE only: local MPS of CBM channels, TX K-frame size and the ATT MTU (header comment) */
        l2cap_set_max_le_mtu(RX_MPS);
        build_gatt_db();
        att_server_init(att_db_util_get_address(), &att_read_cb, NULL);
        att_server_register_packet_handler(&att_packet_handler);
        s_setup_done = true;
    }
    uint8_t status = l2cap_cbm_register_service(&l2cap_packet_handler, s_psm, LEVEL_0);
    if (status != ERROR_CODE_SUCCESS) {
        ESP_LOGE(TAG, "l2cap_cbm_register_service(PSM 0x%04x) failed: 0x%02x", s_psm, status);
        return -3;
    }
    s_started = true;
    apply_advertising();
    gap_advertisements_enable(1);
    ESP_LOGI(TAG,
             "BLE carrier started: PSM 0x%04x, versions %u..%u, rx MTU %u / MPS %u, tx buffer %u, no-channel timeout "
             "%lu s%s",
             s_psm, s_ver_min, s_ver_max, (unsigned)RX_MTU, (unsigned)RX_MPS, (unsigned)TX_BUF_SIZE,
             (unsigned long)(s_no_channel_timeout_ms / 1000u), bt_is_working() ? "" : " (advertising once the controller is up)");
    return 0;
}

int bt_le_port_start(const bt_le_port_callbacks_t *cb, uint8_t version_min, uint8_t version_max)
{
    if (s_started || s_start_pending) {
        return -2;
    }
    if (s_backend_ready && !s_enabled) {
        ESP_LOGW(TAG, "bt_le_port_start: BLE carrier disabled in the configuration");
        return -1;
    }
    s_cb = cb;
    s_ver_min = version_min;
    s_ver_max = version_max;
    if (!s_backend_ready) {
        s_start_pending = true; /* applied by bt_le_init() */
        return 0;
    }
    s_api_depth++;
    int rc = activate();
    s_api_depth--;
    return rc;
}

void bt_le_port_stop(void)
{
    if (s_start_pending) {
        s_start_pending = false;
        s_cb = NULL;
        return;
    }
    if (!s_started) {
        return;
    }
    s_api_depth++;
    s_started = false;
    gap_advertisements_enable(0);
    uint8_t status = l2cap_cbm_unregister_service(s_psm);
    if (status != ERROR_CODE_SUCCESS) {
        ESP_LOGW(TAG, "l2cap_cbm_unregister_service failed: 0x%02x", status);
    }
    if (s_con != HCI_CON_HANDLE_INVALID) {
        if (s_ch != CH_NONE) {
            request_local_close(BT_LE_PORT_CLOSE_LOCAL);
        }
        link_disconnect("stopped");
    }
    ESP_LOGI(TAG, "BLE carrier stopped");
    s_api_depth--;
}

bool bt_le_port_is_started(void)
{
    return s_started || s_start_pending;
}

/* ------------------------------------------------------------------------------------------ */
/* Data path API                                                                              */

void bt_le_port_set_rx_space(size_t bytes)
{
    s_rx_space = bytes;
    if (s_ch == CH_OPEN) {
        s_want_grant = true;
        kick();
    }
}

void bt_le_port_request_send(void)
{
    if (s_ch != CH_OPEN || s_close_requested) {
        return;
    }
    s_send_requested = true;
    if (!s_tx_busy) {
        kick();
    }
}

int bt_le_port_send(const uint8_t *data, uint16_t len)
{
    if (!s_in_can_send || s_sent_in_slot || s_ch != CH_OPEN || s_close_requested) {
        ESP_LOGE(TAG, "bt_le_port_send outside on_can_send");
        return -1;
    }
    if (data == NULL || len == 0 || len > s_max_send) {
        ESP_LOGW(TAG, "bt_le_port_send: invalid buffer (%s, len %u, max %u)", data == NULL ? "NULL" : "non-NULL", len,
                 s_max_send);
        return -2;
    }
    s_sent_in_slot = true;
    memcpy(s_tx_buf, data, len);
    s_tx_busy = true; /* before l2cap_send(): PACKET_SENT may be emitted inside it */
    s_api_depth++;
    uint8_t status = l2cap_send(s_cid, s_tx_buf, len);
    s_api_depth--;
    if (status != ERROR_CODE_SUCCESS) {
        s_tx_busy = false;
        ESP_LOGW(TAG, "l2cap_send(%u) failed: 0x%02x", len, status);
        return status;
    }
    return 0;
}

void bt_le_port_close(void)
{
    if (s_con == HCI_CON_HANDLE_INVALID) {
        return;
    }
    request_local_close(BT_LE_PORT_CLOSE_LOCAL);
    s_want_close = true;
    kick();
}

void bt_le_port_abort(void)
{
    if (s_con == HCI_CON_HANDLE_INVALID) {
        return;
    }
    request_local_close(BT_LE_PORT_CLOSE_LOCAL);
    s_want_abort = true;
    kick();
}

/* ------------------------------------------------------------------------------------------ */
/* L2CAP events (service packet handler; BTstack dispatches the channel's events and data to  */
/* it, l2cap.c:1237-1248, 4790, 5584)                                                          */

static void handle_incoming(const uint8_t *packet)
{
    uint16_t cid = l2cap_event_cbm_incoming_connection_get_local_cid(packet);
    uint16_t psm = l2cap_event_cbm_incoming_connection_get_psm(packet);
    hci_con_handle_t handle = l2cap_event_cbm_incoming_connection_get_handle(packet);
    uint16_t remote_mtu = l2cap_event_cbm_incoming_connection_get_remote_mtu(packet);

    const char *refuse = NULL;
    uint16_t result = L2CAP_CBM_CONNECTION_RESULT_NO_RESOURCES_AVAILABLE;
    if (!s_started || psm != s_psm) {
        refuse = "service not active";
        result = L2CAP_CBM_CONNECTION_RESULT_SPSM_NOT_SUPPORTED;
    } else if (handle != s_con) {
        refuse = "not the current LE link";
    } else if (s_link_disconnecting || s_close_requested) {
        refuse = "link is closing";
    } else if (s_ch != CH_NONE || s_channel_seen) {
        refuse = "one channel per link";
    }
    if (refuse != NULL) {
        ESP_LOGW(TAG, "incoming channel on PSM 0x%04x (handle 0x%04x) refused: %s", psm, handle, refuse);
        uint8_t st = l2cap_cbm_decline_connection(cid, result);
        if (st != ERROR_CODE_SUCCESS) {
            ESP_LOGE(TAG, "l2cap_cbm_decline_connection failed: 0x%02x", st);
        }
        return;
    }

    /* state first: accepting can emit L2CAP_EVENT_CBM_CHANNEL_OPENED synchronously
       (l2cap_cbm_accept_connection -> l2cap_run -> l2cap.c:2200-2209) */
    channel_reset();
    s_ch = CH_PENDING;
    s_cid = cid;
    /* Start counting in the same run-loop turn as the accept (le_rx_acct.h: no K-frame can be
       processed in between). handle == s_con here: any other handle was refused above. The
       initial credits are computed on the freshly opened (empty) accounting and reported to it. */
    lra_open(&s_lra, handle, cid, RX_MPS, RX_MTU, 0);
    uint16_t initial = credits_for_space();
    if (!lra_granted(&s_lra, initial)) {
        /* not expected (open, no violation, initial <= CREDITS_MAX): never give the peer credits the
           accounting does not count - start with none, a later grant (handle_opened) retries */
        ESP_LOGE(TAG, "rx accounting refused the %u initial credits (not expected): accepting with 0", initial);
        initial = 0;
    }
    s_last_kframe_ms = bt_port_now_ms();
    ESP_LOGI(TAG, "incoming channel 0x%04x (peer MTU %u) accepted, %u initial credits for %u bytes", cid, remote_mtu,
             initial, (unsigned)s_rx_space);
    uint8_t status = l2cap_cbm_accept_connection(cid, s_rx_buf, (uint16_t)RX_MTU, initial);
    if (status != ERROR_CODE_SUCCESS) {
        ESP_LOGE(TAG, "l2cap_cbm_accept_connection failed: 0x%02x", status);
        channel_reset();
        link_disconnect("accept failed");
    }
}

static void handle_opened(const uint8_t *packet)
{
    uint8_t status = l2cap_event_cbm_channel_opened_get_status(packet);
    uint16_t cid = l2cap_event_cbm_channel_opened_get_local_cid(packet);
    if (cid != s_cid || s_ch != CH_PENDING) {
        ESP_LOGW(TAG, "unexpected channel opened event (cid 0x%04x, status 0x%02x)", cid, status);
        if (status == ERROR_CODE_SUCCESS) {
            (void)l2cap_disconnect(cid);
        }
        return;
    }
    if (status != ERROR_CODE_SUCCESS) {
        /* not expected for incoming channels: on a link loss they are reported as CLOSED, never
           as a failed open (l2cap.c:2962-2963, 3016-3023) */
        ESP_LOGW(TAG, "channel 0x%04x failed to open: 0x%02x", cid, status);
        channel_reset();
        link_disconnect("channel open failed");
        return;
    }
    s_ch = CH_OPEN;
    s_channel_seen = true;
    s_last_kframe_ms = bt_port_now_ms();
    s_peer_mtu = l2cap_event_cbm_channel_opened_get_remote_mtu(packet);
    s_max_send = (s_peer_mtu < TX_BUF_SIZE) ? s_peer_mtu : (uint16_t)TX_BUF_SIZE;
    ESP_LOGI(TAG, "channel 0x%04x open: local MTU %u, peer MTU %u, max send %u", cid,
             l2cap_event_cbm_channel_opened_get_local_mtu(packet), s_peer_mtu, s_max_send);
    if (s_close_requested) {
        /* the caller closed the link while the channel was being set up (it never saw this
           channel): the link disconnect is already under way, data is discarded meanwhile */
        return;
    }
    s_reported_open = true;
    note_t n = { .type = NOTE_OPENED, .x = s_peer_mtu, .y = s_max_send };
    notify(&n);
    s_want_grant = true; /* the space may have grown since the accept */
    kick();
}

static const char *take_name(lra_take_t t)
{
    switch (t) {
    case LRA_TAKE_OK: return "ok";
    case LRA_TAKE_NONE_PENDING: return "no completed SDU recorded";
    case LRA_TAKE_LEN_MISMATCH: return "recorded length differs";
    default: return "?";
    }
}

/* Pop the delivered SDU's record, releasing its bytes from the reservation (header comment), and
 * log what iOS's segmentation looked like when it differs from the minimum. */
static void take_sdu(uint16_t len)
{
    lra_sdu_info_t info;
    lra_take_t r = lra_take_sdu(&s_lra, len, &info);
    if (r != LRA_TAKE_OK) {
        if (s_take_logged < TAKE_LOG_MAX) {
            s_take_logged++;
            ESP_LOGW(TAG, "rx accounting: SDU of %u bytes delivered, %s (record %u bytes, %u K-frames, estimate %u): "
                          "peer holds %lu credits, reserved %lu bytes",
                     len, take_name(r), info.len, info.kframes, info.estimate,
                     (unsigned long)lra_peer_credits(&s_lra), (unsigned long)lra_reserved_bytes(&s_lra));
        }
        return;
    }
    if (info.kframes != info.estimate && s_mismatch_logged < MISMATCH_LOG_MAX) {
        s_mismatch_logged++;
        char sizes[LRA_SIZES_KEPT * 6u + 4u];
        size_t pos = 0;
        sizes[0] = '\0';
        for (uint8_t i = 0; i < info.n_sizes && i < LRA_SIZES_KEPT; i++) {
            int w = snprintf(&sizes[pos], sizeof(sizes) - pos, "%s%u", i == 0 ? "" : ",", info.kframe_payload[i]);
            if (w < 0 || (size_t)w >= sizeof(sizes) - pos) {
                break;
            }
            pos += (size_t)w;
        }
        ESP_LOGW(TAG, "rx segmentation: SDU of %u bytes took %u K-frames, %u expected (K-frame payloads %s%s)%s", len,
                 info.kframes, info.estimate, sizes, info.kframes > info.n_sizes ? ",..." : "",
                 s_mismatch_logged == MISMATCH_LOG_MAX ? " - further mismatches on this channel not logged" : "");
    }
}

static void handle_data(uint16_t cid, const uint8_t *data, uint16_t len)
{
    /* Every SDU of the tracked channel is taken, whatever happens to it below (discarded,
       zero-length, refused): the hook has reserved its bytes, the take releases them. */
    if (s_ch != CH_NONE && cid == s_cid) {
        take_sdu(len);
    }
    if (cid != s_cid || (s_ch != CH_OPEN && s_ch != CH_CLOSING)) {
        ESP_LOGW(TAG, "%u bytes on cid 0x%04x without an open channel, dropped", len, cid);
        return;
    }
    if (s_close_requested || s_ch == CH_CLOSING) {
        s_rx_discarded += len;
        return;
    }
    if (s_violation != LRA_V_NONE) {
        /* Defensive fallback only; not reachable in practice: whenever s_violation is set,
           s_close_requested is set too (the hook requests the close, or one was already under
           way; both are cleared together in channel_reset), so the branch above discards first.
           Should it ever be reached: SDUs after a violation cannot be trusted (e.g. a dropped
           first K-frame makes the next K-frame's data the SDU length), so never hand them to
           the caller. Close like the overflow path below. */
        ESP_LOGE(TAG, "channel 0x%04x: SDU of %u bytes after the flow-control violation (%s) - not delivered, closing",
                 s_cid, len, lra_violation_name(s_violation));
        s_rx_discarded += len;
        request_local_close(BT_LE_PORT_CLOSE_ERROR);
        s_want_abort = true;
        kick();
        return;
    }
    if (len == 0) {
        /* delivered by BTstack (header comment), nothing for on_data; its record is popped */
        s_want_grant = true;
        kick();
        return;
    }
    if (len > s_rx_space) {
        ESP_LOGE(TAG, "peer sent %u bytes, only %u reported free - not delivered, closing", len,
                 (unsigned)s_rx_space);
        request_local_close(BT_LE_PORT_CLOSE_ERROR);
        s_want_abort = true;
        kick();
        return;
    }
    if (s_api_depth == 0) {
        flush_notes(); /* keep the order: e.g. on_channel_opened before the first data */
    } else {
        ESP_LOGW(TAG, "data received inside a module call");
    }
    s_rx_space -= len;
    if (s_cb != NULL && s_cb->on_data) {
        s_cb->on_data(data, len);
    }
    s_want_grant = true;
    kick();
}

static void handle_closed(uint16_t cid)
{
    if (cid != s_cid || s_ch == CH_NONE) {
        return;
    }
    /* While L2CAP processes a Disconnection Complete it closes the channels of that link
       (l2cap.c:3154-3204, 3280-3283); the early HCI handler has recorded it (bt_le_note_link_down). */
    bool link_down = s_down.valid && s_down.handle == s_con;
    uint8_t hci_reason = link_down ? s_down.reason : 0;
    bt_le_port_close_reason_t reason = BT_LE_PORT_CLOSE_PEER;
    if (s_close_requested) {
        reason = s_local_reason;       /* our close / abort / stop / overflow caused it */
    } else if (link_down) {
        reason = BT_LE_PORT_CLOSE_LINK_LOST;
    }
    channel_finished(reason, link_down, hci_reason);
}

static void l2cap_packet_handler(uint8_t packet_type, uint16_t channel, uint8_t *packet, uint16_t size)
{
    if (packet_type == L2CAP_DATA_PACKET) {
        handle_data(channel, packet, size);
        return;
    }
    if (packet_type != HCI_EVENT_PACKET || size < 2) {
        return;
    }
    switch (hci_event_packet_get_type(packet)) {
    case L2CAP_EVENT_CBM_INCOMING_CONNECTION:
        if (size >= 19) {
            handle_incoming(packet);
        }
        break;
    case L2CAP_EVENT_CBM_CHANNEL_OPENED:
        if (size >= 23) {
            handle_opened(packet);
        }
        break;
    case L2CAP_EVENT_PACKET_SENT:
        if (size >= 4 && l2cap_event_packet_sent_get_local_cid(packet) == s_cid && s_tx_busy) {
            s_tx_busy = false;
            kick(); /* pending close or on_can_send */
        }
        break;
    case L2CAP_EVENT_CHANNEL_CLOSED:
        if (size >= 4) {
            handle_closed(l2cap_event_channel_closed_get_local_cid(packet));
        }
        break;
    default:
        break; /* L2CAP_EVENT_CAN_SEND_NOW is never requested */
    }
}

/* ------------------------------------------------------------------------------------------ */
/* hci_dump hook: incoming HCI ACL -> le_rx_acct (header comment), BTstack log forwarding      */

/* BT thread: hci_dump_packet(type, in = 1, ...) at hci.c:5506, before acl_handler(). */
static void hook_acl_in(uint8_t *packet, uint16_t size)
{
    if (s_ch == CH_NONE) {
        return; /* s_lra is open exactly while a channel is tracked (lra_open .. channel_reset) */
    }
    switch (lra_on_hci_acl_in(&s_lra, packet, size)) {
    case LRA_PDU_IGNORED:
    case LRA_PDU_FRAGMENT:
        return;
    case LRA_PDU_EMPTY:
        break;
    case LRA_PDU_KFRAME:
    case LRA_PDU_SDU_COMPLETE:
        /* A K-frame carrying fewer than RX_MPS bytes lowers the reservation: credits may become
           grantable mid-SDU (header comment). Only the 0 ms kick timer is armed here (a list insert
           on this thread, as from any BTstack callback); the grant runs from the kick, after BTstack
           has processed this K-frame - never from inside the hook. */
        s_want_grant = true;
        kick();
        break;
    case LRA_PDU_VIOLATION:
        if (s_violation == LRA_V_NONE) {
            lra_stats_t st;
            lra_get_stats(&s_lra, &st);
            s_violation = st.last_violation;
            ESP_LOGW(TAG,
                     "channel 0x%04x: peer broke L2CAP flow control (%s): SDU in progress %s %u/%u bytes, %u K-frames, "
                     "peer credits %lu, reserved %lu bytes, space %u - BTstack will disconnect the channel",
                     s_cid, lra_violation_name(st.last_violation), st.cur_in_sdu ? "yes" : "no", st.cur_sdu_pos,
                     st.cur_sdu_len, st.cur_kframes, (unsigned long)st.peer_credits,
                     (unsigned long)st.reserved_bytes, (unsigned)s_rx_space);
            /* Close at once, like the overflow path in handle_data (both deferred to the kick
               handler - no BTstack call from inside the hook). */
            if (!s_close_requested) {
                request_local_close(BT_LE_PORT_CLOSE_ERROR);
                s_want_abort = true;
                kick();
            }
        }
        break;
    default:
        return;
    }
    s_last_kframe_ms = bt_port_now_ms();
    s_stall_hinted = false;
}

/* Summaries owed by the forwarder (suppressed messages, messages from other tasks), at most one
 * pair per FWD_SUMMARY_US and only when non-zero. BT thread only (bt_le_tick, log_forward):
 * ESP_LOG is called outside the spinlock. */
static void log_forward_roll(void)
{
    int64_t now = esp_timer_get_time();
    uint32_t suppressed = 0;
    uint32_t foreign = 0;
    const char *file = NULL;
    uint32_t line = 0;
    portENTER_CRITICAL_SAFE(&s_fwd_mux);
    if ((s_fwd.suppressed > 0 || s_fwd.foreign > 0) &&
        (!s_fwd.summarized || now - s_fwd.summary_us >= FWD_SUMMARY_US)) {
        s_fwd.summarized = true;
        s_fwd.summary_us = now;
        suppressed = s_fwd.suppressed;
        s_fwd.suppressed = 0;
        foreign = s_fwd.foreign;
        file = s_fwd.foreign_file;
        line = s_fwd.foreign_line;
        s_fwd.foreign = 0;
        s_fwd.foreign_file = NULL;
    }
    portEXIT_CRITICAL_SAFE(&s_fwd_mux);
    if (suppressed > 0) {
        ESP_LOGW(FWD_TAG, "%lu BTstack messages suppressed (rate limit: burst %u, then 1 per %u s)",
                 (unsigned long)suppressed, (unsigned)FWD_BURST, (unsigned)(FWD_REFILL_US / 1000000));
    }
    if (foreign > 0) {
        ESP_LOGW(FWD_TAG, "%lu BTstack error message(s) from other tasks (not formatted there), last at %s:%lu",
                 (unsigned long)foreign, file != NULL ? file : "?", (unsigned long)line);
    }
}

#if !defined(CONFIG_BTSTACK_HCI_DUMP_STDOUT)
/* Token bucket refill; s_fwd_mux held. */
static void fwd_refill_locked(int64_t now)
{
    if (s_fwd.tokens >= FWD_BURST) {
        s_fwd.refill_us = now; /* full: refill time starts when a token is taken */
        return;
    }
    int64_t add = (now - s_fwd.refill_us) / FWD_REFILL_US;
    if (add <= 0) {
        return;
    }
    if (add >= (int64_t)(FWD_BURST - s_fwd.tokens)) {
        s_fwd.tokens = FWD_BURST;
        s_fwd.refill_us = now;
    } else {
        s_fwd.tokens += (uint32_t)add;
        s_fwd.refill_us += add * FWD_REFILL_US;
    }
}
#endif

/* hci_dump_t.log_message. BTstack calls it for every log_* message whose level is enabled, plus
 * PRINT (hci_dump.c:73-84, 119-138), from whatever task logs: mostly the BT thread, but e.g. the
 * VHCI receive callback runs on the controller task (hci_transport_esp32_vhci.c:147, "dropping
 * packet") and btstack_run_loop_freertos.c:288 on any posting task. On the BT thread an ERROR is
 * formatted into a stack buffer and logged (rate-limited: token bucket of FWD_BURST, one token
 * per FWD_REFILL_US). On any other task (or in an ISR) it
 * is only counted, with the file / line of the HCI_DUMP_LOG_PRINTF prefix ("%s.%u: ",
 * btstack_debug.h), and summarised later from the BT thread: formatting there would put
 * vsnprintf + ESP_LOG on stacks this module does not own (the controller task has 3.5 KB,
 * esp_task.h ESP_TASK_BT_CONTROLLER_STACK). Never blocks: a spinlock guards the counters only. */
static void log_forward(int log_level, const char *format, va_list argptr)
{
#if defined(CONFIG_BTSTACK_HCI_DUMP_STDOUT)
    /* the port's stdout instance prints everything (levels as configured): just chain */
    s_dump_chain->log_message(log_level, format, argptr);
#else
    if (log_level != HCI_DUMP_LOG_LEVEL_ERROR || format == NULL) {
        return; /* INFO / DEBUG are disabled (bt_le_init); PRINT always passes the level check */
    }
    if (xPortInIsrContext()) {
        portENTER_CRITICAL_SAFE(&s_fwd_mux);
        s_fwd.foreign++;
        s_fwd.foreign_file = NULL; /* no file:line here: do not show an older message's location */
        s_fwd.foreign_line = 0;
        portEXIT_CRITICAL_SAFE(&s_fwd_mux);
        return;
    }
    if (xTaskGetCurrentTaskHandle() != atomic_load(&s_bt_task)) {
        const char *file = NULL;
        uint32_t line = 0;
        if (strncmp(format, "%s.%u: ", 7) == 0) {
            file = va_arg(argptr, const char *);
            line = va_arg(argptr, unsigned int);
        }
        portENTER_CRITICAL_SAFE(&s_fwd_mux);
        s_fwd.foreign++;
        s_fwd.foreign_file = file;
        s_fwd.foreign_line = line;
        portEXIT_CRITICAL_SAFE(&s_fwd_mux);
        return;
    }
    log_forward_roll();
    int64_t now = esp_timer_get_time();
    bool emit;
    portENTER_CRITICAL_SAFE(&s_fwd_mux);
    fwd_refill_locked(now);
    emit = s_fwd.tokens > 0;
    if (emit) {
        s_fwd.tokens--;
    } else {
        s_fwd.suppressed++;
    }
    portEXIT_CRITICAL_SAFE(&s_fwd_mux);
    if (!emit) {
        return;
    }
    char buf[FWD_LINE_MAX];
    int n = vsnprintf(buf, sizeof(buf), format, argptr);
    if (n < 0) {
        return;
    }
    size_t len = strnlen(buf, sizeof(buf));
    while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r')) {
        buf[--len] = '\0'; /* some BTstack messages end in "\n" (btstack_tlv_esp32.c:82) */
    }
    ESP_LOGW(FWD_TAG, "%s%s", buf, (size_t)n >= sizeof(buf) ? " [...]" : "");
#endif
}

/* hci_dump_t.log_packet: every HCI packet, both directions, BT thread (e.g. hci.c:1010 ACL out,
 * 5506 all incoming, 8797 commands). Cheap: one comparison for everything but incoming ACL. */
static void dump_log_packet(uint8_t packet_type, uint8_t in, uint8_t *packet, uint16_t len)
{
    if (packet_type == HCI_ACL_DATA_PACKET && in) {
        hook_acl_in(packet, len);
    }
#if defined(CONFIG_BTSTACK_HCI_DUMP_STDOUT)
    s_dump_chain->log_packet(packet_type, in, packet, len);
#endif
}

static const hci_dump_t s_dump = {
    .reset = NULL, /* only used with a packet limit (hci_dump.c:109-115); hci_dump_init() sets none */
    .log_packet = &dump_log_packet,
    .log_message = &log_forward,
};

/* Called from bt_le_init() (BT thread, after btstack_init()) when the carrier is enabled. */
static void install_dump_hook(void)
{
    atomic_store(&s_bt_task, xTaskGetCurrentTaskHandle());
#if defined(CONFIG_BTSTACK_HCI_DUMP_STDOUT)
    s_dump_chain = hci_dump_embedded_stdout_get_instance(); /* installed by btstack_init() */
    hci_dump_init(&s_dump);
#else
    hci_dump_init(&s_dump); /* packet log on, no packet limit (hci_dump.c:86-91) */
    hci_dump_enable_log_level(HCI_DUMP_LOG_LEVEL_DEBUG, 0);
    hci_dump_enable_log_level(HCI_DUMP_LOG_LEVEL_INFO, 0);
    hci_dump_enable_log_level(HCI_DUMP_LOG_LEVEL_ERROR, 1);
#endif
}

/* ------------------------------------------------------------------------------------------ */
/* HCI events (bt_controller.c)                                                               */

static void handle_le_connection_complete(const uint8_t *packet)
{
    if (gap_subevent_le_connection_complete_get_status(packet) != ERROR_CODE_SUCCESS) {
        return;
    }
    hci_con_handle_t handle = gap_subevent_le_connection_complete_get_connection_handle(packet);
    bd_addr_t addr;
    gap_subevent_le_connection_complete_get_peer_address(packet, addr);
    uint8_t addr_type = gap_subevent_le_connection_complete_get_peer_address_type(packet);
    if (!s_started || s_con != HCI_CON_HANDLE_INVALID) {
        ESP_LOGW(TAG, "LE link 0x%04x from %s refused (%s)", handle, bd_addr_to_str(addr),
                 s_started ? "one LE link at a time" : "carrier stopped");
        uint8_t st = gap_disconnect(handle);
        if (st != ERROR_CODE_SUCCESS) {
            ESP_LOGE(TAG, "gap_disconnect(0x%04x) failed: 0x%02x", handle, st);
        }
        return;
    }
    s_con = handle;
    s_link_since_ms = bt_port_now_ms();
    s_link_disconnecting = false;
    s_channel_seen = false;
    s_att_up = false;
    s_reads_name = 0;
    s_reads_info = 0;
    channel_reset();
    ESP_LOGI(TAG, "LE link 0x%04x from %s (type %u), interval %u x 1.25 ms, latency %u, timeout %u x 10 ms", handle,
             bd_addr_to_str(addr), addr_type, gap_subevent_le_connection_complete_get_conn_interval(packet),
             gap_subevent_le_connection_complete_get_conn_latency(packet),
             gap_subevent_le_connection_complete_get_supervision_timeout(packet));
    note_t n = { .type = NOTE_CONNECTED, .a = addr_type };
    memcpy(n.addr, addr, 6);
    notify(&n);
}

static void handle_disconnection_complete(const uint8_t *packet)
{
    if (hci_event_disconnection_complete_get_status(packet) != ERROR_CODE_SUCCESS) {
        return;
    }
    hci_con_handle_t handle = hci_event_disconnection_complete_get_connection_handle(packet);
    uint8_t reason = hci_event_disconnection_complete_get_reason(packet);
    if (handle == s_con) {
        if (s_ch != CH_NONE) {
            /* not expected: L2CAP (registered earlier) closes the channel first, l2cap.c:3280-3283 */
            channel_finished(s_close_requested ? s_local_reason : BT_LE_PORT_CLOSE_LINK_LOST, true, reason);
        }
        const char *hint = "";
        switch (reason) {
        case 0x08: hint = " [supervision timeout]"; break;
        case 0x13: hint = " [remote user terminated]"; break;
        case 0x16: hint = " [local host terminated]"; break;
        case 0x22: hint = " [LMP/LL response timeout]"; break;
        case 0x3E: hint = " [connection failed to be established]"; break;
        default: break;
        }
        ESP_LOGI(TAG, "LE link 0x%04x disconnected, reason 0x%02x%s (ATT reads: device name %u, bridge info %u)%s",
                 handle, reason, hint, s_reads_name, s_reads_info, s_started ? " - advertising again" : "");
        s_con = HCI_CON_HANDLE_INVALID;
        s_link_disconnecting = false;
        s_channel_seen = false;
        s_att_up = false;
        s_want_abort = false;
        note_t n = { .type = NOTE_DISCONNECTED, .a = reason };
        notify(&n);
    }
    if (s_down.valid && s_down.handle == handle) {
        s_down.valid = false;
    }
}

/* Diagnostics only: LE meta events BTstack already forwards (hci.c:4010, 4018, 4080; the LE event
 * mask enables them, hci.c:2461-2466). Only the current link is logged. */
static void handle_le_meta(const uint8_t *packet, uint16_t size)
{
    switch (hci_event_le_meta_get_subevent_code(packet)) {
    case HCI_SUBEVENT_LE_CONNECTION_UPDATE_COMPLETE: /* size >= 12, hci.c:4011 */
        if (size >= 12 && hci_subevent_le_connection_update_complete_get_connection_handle(packet) == s_con) {
            ESP_LOGI(TAG, "LE connection update 0x%04x: status 0x%02x, interval %u x 1.25 ms, latency %u, timeout %u x 10 ms",
                     s_con, hci_subevent_le_connection_update_complete_get_status(packet),
                     hci_subevent_le_connection_update_complete_get_conn_interval(packet),
                     hci_subevent_le_connection_update_complete_get_conn_latency(packet),
                     hci_subevent_le_connection_update_complete_get_supervision_timeout(packet));
        }
        break;
    case HCI_SUBEVENT_LE_DATA_LENGTH_CHANGE: /* size >= 13, hci.c:4081 */
        if (size >= 13 && hci_subevent_le_data_length_change_get_connection_handle(packet) == s_con) {
            ESP_LOGI(TAG, "LE data length 0x%04x: tx %u octets / %u us, rx %u octets / %u us", s_con,
                     hci_subevent_le_data_length_change_get_max_tx_octets(packet),
                     hci_subevent_le_data_length_change_get_max_tx_time(packet),
                     hci_subevent_le_data_length_change_get_max_rx_octets(packet),
                     hci_subevent_le_data_length_change_get_max_rx_time(packet));
        }
        break;
    case HCI_SUBEVENT_LE_READ_REMOTE_FEATURES_COMPLETE: /* size >= 14, hci.c:4019 */
        if (size >= 14 && hci_subevent_le_read_remote_features_complete_get_connection_handle(packet) == s_con) {
            const uint8_t *f = hci_subevent_le_read_remote_features_complete_get_le_features(packet);
            ESP_LOGI(TAG, "LE remote features 0x%04x: status 0x%02x, %02x%02x%02x%02x%02x%02x%02x%02x (byte 0 first)",
                     s_con, hci_subevent_le_read_remote_features_complete_get_status(packet), f[0], f[1], f[2], f[3],
                     f[4], f[5], f[6], f[7]);
        }
        break;
    default:
        break;
    }
}

void bt_le_handle_event(uint8_t *packet, uint16_t size)
{
    switch (hci_event_packet_get_type(packet)) {
    case HCI_EVENT_META_GAP:
        /* 36 bytes, hci.c:3728-3731 */
        if (size >= 36 && hci_event_gap_meta_get_subevent_code(packet) == GAP_SUBEVENT_LE_CONNECTION_COMPLETE) {
            handle_le_connection_complete(packet);
        }
        break;
    case HCI_EVENT_DISCONNECTION_COMPLETE:
        if (size >= 6) {
            handle_disconnection_complete(packet);
        }
        break;
    case HCI_EVENT_LE_META:
        if (size >= 3) {
            handle_le_meta(packet, size);
        }
        break;
    default:
        break;
    }
}

void bt_le_note_link_down(uint16_t con_handle, uint8_t reason)
{
    s_down.valid = true;
    s_down.handle = con_handle;
    s_down.reason = reason;
}

void bt_le_on_working(void)
{
    if (s_started) {
        /* the name may contain the address placeholder, resolved only now (bt_gap_on_working) */
        build_scan_data();
        gap_scan_response_set_data(s_scan_len, s_scan_data);
    }
}

/* Stall hints (diagnostics only, no action), at most once per stall: re-armed by the next K-frame
 * (hook_acl_in). With exact counting the peer-credit figure is what the peer really holds. */
static void stall_hint(uint32_t now_ms)
{
    if (s_ch != CH_OPEN || s_close_requested || s_violation != LRA_V_NONE || s_stall_hinted ||
        (uint32_t)(now_ms - s_last_kframe_ms) < STALL_HINT_MS) {
        return;
    }
    lra_stats_t st;
    lra_get_stats(&s_lra, &st);
    uint16_t room = credits_for_space();
    if (st.cur_in_sdu) {
        s_stall_hinted = true;
        const char *why;
        if (st.peer_credits > 0) {
            why = "the peer holds credits: the stall is on the peer / radio side";
        } else if (room > 0) {
            why = "the peer has no credit although there is room for one: BUG in the credit accounting";
        } else {
            /* the space is below the bytes of this SDU received so far + one K-frame: with a whole
               buffer (>= BRIDGE_BLE_RX_BUFFER_MIN, header comment) that cannot happen, so the
               caller is holding data (paused session) */
            why = "the peer has no credit and the receive space is below this SDU's bytes so far plus one K-frame: "
                  "Bridge-side backpressure (credits follow when the caller frees space)";
        }
        ESP_LOGW(TAG,
                 "channel 0x%04x: peer stopped mid-SDU for %u s: %u/%u bytes, %u K-frames so far, peer holds %lu "
                 "credits, receive space %u, reserved %lu bytes - %s",
                 s_cid, (unsigned)(STALL_HINT_MS / 1000u), st.cur_sdu_pos, st.cur_sdu_len, st.cur_kframes,
                 (unsigned long)st.peer_credits, (unsigned)s_rx_space, (unsigned long)st.reserved_bytes, why);
    } else if (st.peer_credits == 0) {
        s_stall_hinted = true;
        ESP_LOGI(TAG, "channel 0x%04x: peer has no credits for %u s (receive space %u, reserved %lu bytes) - %s",
                 s_cid, (unsigned)(STALL_HINT_MS / 1000u), (unsigned)s_rx_space, (unsigned long)st.reserved_bytes,
                 room > 0 ? "there is room for a credit: BUG in the credit accounting"
                          : "Bridge-side backpressure (receive space below one K-frame plus undelivered bytes)");
    }
}

void bt_le_tick(uint32_t now_ms)
{
    log_forward_roll(); /* summaries owed by the BTstack log forwarder, even without an LE link */
    if (s_con == HCI_CON_HANDLE_INVALID || s_link_disconnecting) {
        return;
    }
    if (s_att_up && !s_att_active && !s_att_warned && (uint32_t)(now_ms - s_att_since_ms) >= ATT_IDLE_WARN_MS) {
        s_att_warned = true; /* once per link; diagnostics only */
        bool held = gap_reconnect_security_setup_active(s_con); /* the condition att_server.c:703 waits on */
        ESP_LOGW(TAG, "LE link 0x%04x: no ATT MTU exchange or attribute read %u s after connect - %s", s_con,
                 (unsigned)(ATT_IDLE_WARN_MS / 1000u),
                 held ? "ATT server is holding requests: SM identity lookup / re-encryption not finished"
                      : "peer idle, or ATT responses not going out");
    }
    if (!s_channel_seen && (uint32_t)(now_ms - s_link_since_ms) >= s_no_channel_timeout_ms) {
        ESP_LOGW(TAG, "no channel %lu s after the LE link came up", (unsigned long)(s_no_channel_timeout_ms / 1000u));
        link_disconnect("no channel");
        return;
    }
    if (s_close_requested && (uint32_t)(now_ms - s_close_since_ms) >= CLOSE_TIMEOUT_MS) {
        ESP_LOGW(TAG, "close did not complete within %u ms", (unsigned)CLOSE_TIMEOUT_MS);
        link_disconnect("close timeout");
        return;
    }
    stall_hint(now_ms);
}

void bt_le_init(const bt_backend_ble_config_t *cfg)
{
    s_enabled = cfg->enabled;
    s_psm = cfg->psm;
    s_no_channel_timeout_ms = (cfg->no_channel_timeout_s != 0 ? cfg->no_channel_timeout_s : NO_CHANNEL_TIMEOUT_DEFAULT_S) *
                              1000u;
    s_backend_ready = true;
    if (s_enabled) {
        /* Before hci_power_control(ON) (bt_controller.c), so SM sees HCI_STATE_WORKING. Side effects
         * (BTstack 80847419): SM's HCI handler is put FIRST in the HCI event handler list
         * (hci.c:5565-5566); on WORKING it loads ER/IR from the TLV (NVS tags 'SMER'/'SMIR') or, on
         * the first boot only, generates them with HCI LE Rand and stores them, then derives IRK and
         * DHK with two HCI LE Encrypt commands (sm.c:3899-3939, 3790-3830, 2239-2267). The own
         * address type stays public (gap_random_address_set_mode(OFF) is a no-op, sm.c:5632-5639,
         * hci.c:9998-10000): no random address, no address updates. Classic: SM only tracks Classic
         * connections (sm.c:3956-3975) and sends nothing for them without
         * ENABLE_CROSS_TRANSPORT_KEY_DERIVATION; it never touches the link key DB (the only call,
         * sm.c:1545, is CTKD-only). The BR/EDR SMP fixed channel (CID 7, not announced,
         * l2cap.c:2089-2094) is now answered by SM with Pairing Failed / Unspecified Reason instead
         * of L2CAP's Pairing Not Supported (l2cap.c:5183-5188). */
        sm_setup();
        /* Exact receive credit accounting (header comment). Replaces the port's stdout dump instance
         * if CONFIG_BTSTACK_HCI_DUMP_STDOUT installed one (it is chained). */
        lra_reset(&s_lra);
        install_dump_hook();
        ESP_LOGI(TAG, "BLE carrier enabled, PSM 0x%04x (Security Manager on, LE pairing refused; HCI dump hook for "
                      "rx credit accounting, BTstack errors logged as \"%s\")",
                 s_psm, FWD_TAG);
    }
    if (!s_start_pending) {
        return;
    }
    s_start_pending = false;
    if (!s_enabled) {
        ESP_LOGW(TAG, "bt_le_port_start() ignored: BLE carrier disabled in the configuration");
        s_cb = NULL;
        return;
    }
    (void)activate(); /* logs its errors */
}

void bt_backend_le_set_info_flags_provider(bt_backend_le_info_flags_fn_t fn)
{
    s_info_flags_fn = fn; /* BT thread, before bt_backend_init(): no other thread reads it */
}

#else /* !ENABLE_L2CAP_LE_CREDIT_BASED_FLOW_CONTROL_MODE: BLE carrier not compiled in */

void bt_backend_le_set_info_flags_provider(bt_backend_le_info_flags_fn_t fn)
{
    (void)fn;
}

void bt_le_init(const bt_backend_ble_config_t *cfg)
{
    (void)cfg;
}

void bt_le_on_working(void)
{
}

void bt_le_note_link_down(uint16_t con_handle, uint8_t reason)
{
    (void)con_handle;
    (void)reason;
}

void bt_le_handle_event(uint8_t *packet, uint16_t size)
{
    (void)packet;
    (void)size;
}

void bt_le_tick(uint32_t now_ms)
{
    (void)now_ms;
}

int bt_le_port_start(const bt_le_port_callbacks_t *cb, uint8_t version_min, uint8_t version_max)
{
    (void)cb;
    (void)version_min;
    (void)version_max;
    return -1;
}

void bt_le_port_stop(void)
{
}

bool bt_le_port_is_started(void)
{
    return false;
}

void bt_le_port_set_rx_space(size_t bytes)
{
    (void)bytes;
}

void bt_le_port_request_send(void)
{
}

int bt_le_port_send(const uint8_t *data, uint16_t len)
{
    (void)data;
    (void)len;
    return -1;
}

void bt_le_port_close(void)
{
}

void bt_le_port_abort(void)
{
}

#endif
