/*
 * bt_rfcomm.c - RFCOMM server(s) and client with manual credits, one session at a time.
 *
 * Verified against BTstack 80847419689c627717684551d3dde0e8c47299cf.
 *
 * Credits (manual flow control):
 *   rfcomm_register_service_with_initial_credits() / rfcomm_create_channel_with_initial_credits()
 *   set incoming_flow_control and new_credits_incoming = initial credits (rfcomm.c:499-500,
 *   2523-2524). PN frames carry 0 credits (rfcomm.c:770, 789); the initial credits are sent in
 *   a credit frame during DLC setup (rfcomm.c:1800-1805, 2131-2140) immediately before
 *   RFCOMM_EVENT_CHANNEL_OPENED is emitted (rfcomm.c:2146-2150), so a compliant peer cannot
 *   send data before the open event. Every received UIH frame with payload decrements
 *   credits_incoming and is delivered as exactly one RFCOMM_DATA_PACKET (rfcomm.c:1450-1462);
 *   frames above the negotiated max frame size are dropped by BTstack (rfcomm.c:1424-1427), so
 *   len <= mtu holds. rfcomm_grant_credits() adds credits (saturating at 255, rfcomm.c:1360-1363,
 *   2718-2728). BTstack does not discard frames that arrive without a credit; such frames are
 *   still delivered (the bridge's accounting must not trust the peer) and logged here.
 *
 * Sending: rfcomm_request_can_send_now_event() -> RFCOMM_EVENT_CAN_SEND_NOW -> rfcomm_send().
 *   The event may be emitted synchronously (rfcomm.h:367-369). BTstack also emits
 *   CAN_SEND_NOW unsolicited right after a channel opens (rfcomm.c:281-285); it is only
 *   forwarded when the bridge asked for it. rfcomm_send() copies the payload into the outgoing
 *   buffer (rfcomm.c:2425) and does not modify the source.
 *
 * MTU: the RFCOMM max frame size is min(service max_frame_size, L2CAP MTU - 5, peer's PN value)
 *   (rfcomm.c:378-383, 475-500, 1475-1490, 2064-2090) with L2CAP MTU = HCI_ACL_PAYLOAD_SIZE - 4
 *   (l2cap.c:1719-1721) -> at most 1012 with HCI_ACL_PAYLOAD_SIZE = 1021. Outgoing channels have
 *   no per-channel limit, only the L2CAP-derived one.
 *
 * Close ordering (bt_port.h: on_rfcomm_closed(acl_lost) precedes on_acl_disconnected):
 *   On HCI_EVENT_DISCONNECTION_COMPLETE, hci.c first updates its own state, then dispatches the
 *   event to all registered handlers in registration order (hci.c:5320-5323, 8876-8889).
 *   L2CAP's handler (registered in l2cap_init(), l2cap.c:1069-1070) closes every channel of that
 *   handle (l2cap.c:3154-3204, 3280-3283) and emits L2CAP_EVENT_CHANNEL_CLOSED synchronously to
 *   RFCOMM (l2cap.c:1311-1324, 1237-1239), which finalizes the multiplexer and synchronously
 *   emits RFCOMM_EVENT_CHANNEL_CLOSED - or RFCOMM_EVENT_CHANNEL_OPENED with an error for channels
 *   still being set up - to this module (rfcomm.c:1138-1146, 865-907). RFCOMM_EVENT_CHANNEL_CLOSED
 *   carries no reason (rfcomm.c:289-297). Therefore:
 *     - bt_controller.c registers an "early" HCI handler before l2cap_init(); it sees the
 *       disconnection first and records {handle, reason} (bt_rfcomm_note_acl_down);
 *     - when the RFCOMM close arrives during L2CAP's processing, the record tells us the ACL is
 *       gone and why -> on_rfcomm_closed(true, reason);
 *     - the main HCI handler, registered after l2cap_init(), runs after L2CAP and reports
 *       on_acl_disconnected, then clears the record (bt_rfcomm_clear_acl_down).
 *   The same path covers the synthetic disconnection events BTstack emits when it discards
 *   connections while powering down (hci.c:5866-5874).
 *
 * Cancelling: BTstack has no API to abort an SDP query or an RFCOMM channel that is still being
 *   set up (rfcomm_disconnect() only works on open channels, rfcomm.c:2600-2610). A cancelled
 *   attempt therefore becomes a "zombie": CANCELLED is reported to the bridge right away
 *   (deferred to the next run-loop iteration, never from inside the API call), and the BTstack
 *   operation is torn down silently when it completes (an opened channel is disconnected at
 *   once). Until then new connections are refused with BUSY and incoming ones are declined.
 *   The same holds for RF_PAGE (Create_Connection with a cached clock offset, bt_page.c): a command
 *   not yet sent is dropped, one in flight makes the slot a zombie until its Command Status (or a
 *   Connection Complete, or RF_PAGE_LIMIT_MS). An ACL that still comes up without channels is NOT
 *   guaranteed to go away: BTstack's idle check runs once, 10 s after Connection Complete, and
 *   disconnects only if there was no ACL traffic since; it is not re-armed (hci.c:471-483, 4784-4786,
 *   l2cap.c:3027-3049). Same as an ACL left by a cancelled blind page before; not a regression.
 *
 * Synchronous failures: rfcomm_create_channel_with_initial_credits() and the SDP query can
 *   report a failure before they return - e.g. hci.c:8606-8610 rejects Create Connection and
 *   emits a failed Connection Complete from inside hci_send_cmd(), which L2CAP (l2cap.c:2740,
 *   1811-1817, 3253-3261, 2745-2781) turns into L2CAP_EVENT_CHANNEL_OPENED(status) and RFCOMM /
 *   the SDP client into RFCOMM_EVENT_CHANNEL_OPENED(status) (rfcomm.c:1092-1110) /
 *   SDP_EVENT_QUERY_COMPLETE(status) (sdp_client.c:542-548, 384-393). The slot therefore enters
 *   its waiting state before the call, and reports produced during the call are deferred.
 *
 * Session end: a session (or an accepted incoming attempt) ends with on_rfcomm_closed() whether
 *   BTstack reports RFCOMM_EVENT_CHANNEL_CLOSED or a failed RFCOMM_EVENT_CHANNEL_OPENED: a
 *   channel still in RFCOMM_CHANNEL_SEND_DISC or in DLC setup is finalised with the latter
 *   (rfcomm.c:865-880).
 */
#include <string.h>

#include "esp_log.h"

#include "btstack_config.h" /* first: BTstack headers depend on ENABLE_CLASSIC etc. */
#include "bluetooth.h"
#include "btstack_defines.h"
#include "btstack_event.h"
#include "btstack_run_loop.h"
#include "btstack_util.h"
#include "classic/rfcomm.h"
#include "classic/sdp_client.h"
#include "classic/sdp_client_rfcomm.h"

#include "bt_internal.h"

#define TAG BT_TAG_RFCOMM

#define STAGE_SDP    0
#define STAGE_RFCOMM 1

/* Bridge Protocol TIMEOUT (docs/BRIDGE_PROTOCOL.md section 10, BPROTO_TIMEOUT); not (yet) among
 * the BTP_* codes of bt_internal.h. */
#ifndef BTP_TIMEOUT
#define BTP_TIMEOUT 0x0007u
#endif

typedef enum {
    RF_IDLE = 0,
    RF_PAGE,       /* outgoing: Create_Connection with a cached clock offset to be sent / sent,
                      waiting for its Command Status (bt_page.c -> bt_rfcomm_page_done()) */
    RF_SDP_WAIT,   /* outgoing: waiting for the SDP client to become free */
    RF_SDP_QUERY,  /* outgoing: SDP query running */
    RF_CONNECTING, /* outgoing: rfcomm_create_channel_with_initial_credits() issued */
    RF_INCOMING,   /* incoming: accepted, waiting for the channel to open */
    RF_OPEN,
    RF_CLOSING,    /* rfcomm_disconnect() issued */
} rf_state_t;

typedef struct {
    rf_state_t state;
    bool zombie;          /* the bridge already considers this attempt/session finished */
    bool outgoing;
    bool use_sdp;         /* outgoing: find the channel by SDP (uuid128) instead of a fixed channel */
    bd_addr_t addr;
    uint8_t channel;
    uint8_t uuid128[16];
    uint16_t cid;
    uint16_t con_handle;
    uint16_t mtu;
    uint8_t sdp_channel;  /* first RFCOMM channel found by the SDP query */
    bool send_requested;
    bool in_can_send;
    bool sent_in_slot;
    int32_t credits;      /* credits granted and not yet used by the peer (diagnostics) */
    uint32_t since_ms;    /* when the current state was entered (watchdog) */
    bool watchdog_fired;
    bool starting;        /* inside the BTstack create / query call of this attempt; cleared by
                             rf_reset() or when the call's outcome was handled synchronously */
} rf_session_t;

/* BTstack has no timeout for an unanswered SDP request or for RFCOMM DLC setup / DISC; a silent
 * peer would keep the single session slot busy until the ACL drops. After this time in a
 * transitional state the ACL to the peer is disconnected, which makes BTstack finalize the
 * SDP query / RFCOMM channel through the normal close path. Longer than BTstack's page timeout
 * (~15 s, hci.c:5746) and the bridge's 30 s connect guard. */
#define RF_SETUP_WATCHDOG_MS 60000u

/* RF_PAGE waits for the Command Status of the cached Create_Connection (normally a few ms; bt_page.c
 * gives up an unsendable command after 1 s). If neither it nor a Connection Complete arrives within
 * this time, the connect continues with BTstack's blind page. */
#define RF_PAGE_LIMIT_MS 3000u

static rf_session_t s_rf;
static uint8_t s_initial_credits;
static uint16_t s_max_frame_size;
static bool s_in_api; /* inside a bt_port_rfcomm_* call: results must be reported later */
static bool s_in_create; /* inside a BTstack create / query call: results must be reported later */

static struct {
    bool valid;
    uint16_t handle;
    uint8_t reason;
} s_acl_down;

static btstack_context_callback_registration_t s_sdp_ready_reg;

/* Deferred on_rfcomm_connect_failed() reports, FIFO */
typedef struct {
    bd_addr_t addr;
    uint8_t stage;
    uint16_t error;
    uint8_t bt_status;
} failed_report_t;

#define DEFERRED_MAX 8
static failed_report_t s_deferred[DEFERRED_MAX];
static uint8_t s_deferred_head;
static uint8_t s_deferred_count;
static btstack_timer_source_t s_deferred_timer;
static bool s_deferred_timer_active;

static uint32_t s_dropped_packets;

static void rfcomm_packet_handler(uint8_t packet_type, uint16_t channel, uint8_t *packet, uint16_t size);
static void sdp_packet_handler(uint8_t packet_type, uint16_t channel, uint8_t *packet, uint16_t size);
static void rf_force_release(void);
static void start_page(void);

/* ------------------------------------------------------------------------------------------ */

static void rf_reset(void)
{
    memset(&s_rf, 0, sizeof(s_rf));
    s_rf.state = RF_IDLE;
}

static void rf_enter(rf_state_t state)
{
    s_rf.state = state;
    s_rf.since_ms = bt_port_now_ms();
    s_rf.watchdog_fired = false;
}

void bt_rfcomm_tick(uint32_t now_ms)
{
    if (s_rf.state == RF_PAGE && (uint32_t)(now_ms - s_rf.since_ms) >= RF_PAGE_LIMIT_MS) {
        ESP_LOGW(TAG, "no answer to the cached Create_Connection to %s within %u ms - continuing with BTstack's page",
                 bd_addr_to_str(s_rf.addr), (unsigned)RF_PAGE_LIMIT_MS);
        bt_page_connect_forget(); /* a late Command Status / Connection Complete is then ignored */
        bt_rfcomm_page_done(false);
        return;
    }
    switch (s_rf.state) {
    case RF_PAGE:
    case RF_SDP_WAIT:
    case RF_SDP_QUERY:
    case RF_CONNECTING:
    case RF_INCOMING:
    case RF_CLOSING:
        break;
    default:
        return;
    }
    if (s_rf.watchdog_fired || (uint32_t)(now_ms - s_rf.since_ms) < RF_SETUP_WATCHDOG_MS) {
        return;
    }
    s_rf.watchdog_fired = true;
    if (s_rf.state == RF_PAGE) {
        /* backstop only (RF_PAGE_LIMIT_MS ends RF_PAGE first): no BTstack operation of ours exists
         * yet that a disconnection could finalise */
        ESP_LOGE(TAG, "page to %s stuck - releasing the session slot", bd_addr_to_str(s_rf.addr));
        rf_force_release();
        return;
    }
    ESP_LOGE(TAG, "RFCOMM/SDP with %s stuck in state %d for %u s - disconnecting the ACL", bd_addr_to_str(s_rf.addr),
             (int)s_rf.state, (unsigned)(RF_SETUP_WATCHDOG_MS / 1000u));
    if (bt_port_acl_disconnect(s_rf.addr) != 0) {
        /* Without an ACL there is no disconnection to make BTstack finalise the operation
         * (rfcomm.c:1138-1146 / sdp_client.c:564-571 only run on L2CAP close), so nothing would
         * ever free the slot: give it up here. */
        ESP_LOGE(TAG, "no ACL to %s - releasing the session slot", bd_addr_to_str(s_rf.addr));
        rf_force_release();
    }
}

static void deliver_failed(const failed_report_t *r)
{
    if (bt_cb()->on_rfcomm_connect_failed) {
        bt_cb()->on_rfcomm_connect_failed(r->addr, r->stage, r->error, r->bt_status);
    }
}

static void deferred_timer_handler(btstack_timer_source_t *ts)
{
    (void)ts;
    s_deferred_timer_active = false;
    while (s_deferred_count > 0) {
        failed_report_t r = s_deferred[s_deferred_head];
        s_deferred_head = (uint8_t)((s_deferred_head + 1) % DEFERRED_MAX);
        s_deferred_count--;
        deliver_failed(&r);
    }
}

/* Reports are delivered immediately from event context, but deferred while inside a bt_port
 * call (bt_port.h asks for asynchronous results), while inside a BTstack create / query call
 * (the bridge must not re-enter BTstack from there), or while earlier reports are still queued
 * (keeps the order). */
static void report_failed(const bd_addr_t addr, uint8_t stage, uint16_t error, uint8_t bt_status)
{
    ESP_LOGW(TAG, "connect to %s failed: stage %s, error 0x%04x, bt status 0x%02x", bd_addr_to_str(addr),
             stage == STAGE_SDP ? "SDP" : "RFCOMM", error, bt_status);
    bt_page_timing_failed(addr, stage == STAGE_SDP, error, bt_status);
    failed_report_t r;
    memcpy(r.addr, addr, 6);
    r.stage = stage;
    r.error = error;
    r.bt_status = bt_status;
    if (!s_in_api && !s_in_create && s_deferred_count == 0) {
        deliver_failed(&r);
        return;
    }
    if (s_deferred_count == DEFERRED_MAX) {
        /* cannot happen with one attempt at a time unless the bridge loops connect/cancel */
        ESP_LOGE(TAG, "deferred report queue full, delivering synchronously");
        deliver_failed(&r);
        return;
    }
    s_deferred[(s_deferred_head + s_deferred_count) % DEFERRED_MAX] = r;
    s_deferred_count++;
    if (!s_deferred_timer_active) {
        s_deferred_timer_active = true;
        btstack_run_loop_set_timer_handler(&s_deferred_timer, &deferred_timer_handler);
        btstack_run_loop_set_timer(&s_deferred_timer, 0);
        btstack_run_loop_add_timer(&s_deferred_timer);
    }
}

/* End the session, or the accepted incoming attempt, held by the slot: reset the slot and report
 * on_rfcomm_closed() unless the bridge already considers it finished (zombie). acl_lost / reason
 * come from the ACL-down record, which is valid while L2CAP processes the disconnection (see
 * "Close ordering" above), so on_rfcomm_closed(acl_lost) still precedes on_acl_disconnected. */
static void close_slot(void)
{
    bool zombie = s_rf.zombie;
    bool acl_lost = s_acl_down.valid && s_acl_down.handle == s_rf.con_handle;
    uint8_t reason = acl_lost ? s_acl_down.reason : 0;
    rf_reset();
    if (zombie) {
        ESP_LOGI(TAG, "cancelled channel closed");
        return;
    }
    ESP_LOGI(TAG, "RFCOMM closed (%s, reason 0x%02x)", acl_lost ? "ACL lost" : "channel closed", reason);
    if (bt_cb()->on_rfcomm_closed) {
        bt_cb()->on_rfcomm_closed(acl_lost, reason);
    }
}

/* Watchdog without an ACL: give up the slot without waiting for BTstack. A late event of the
 * abandoned operation no longer matches the slot and is ignored (an opened channel is closed). */
static void rf_force_release(void)
{
    switch (s_rf.state) {
    case RF_PAGE:
    case RF_SDP_WAIT:
    case RF_SDP_QUERY:
    case RF_CONNECTING: {
        bool zombie = s_rf.zombie;
        uint8_t stage = (s_rf.state == RF_CONNECTING || (s_rf.state == RF_PAGE && !s_rf.use_sdp)) ? STAGE_RFCOMM
                                                                                                    : STAGE_SDP;
        if (s_rf.state == RF_PAGE) {
            bt_page_connect_forget();
        }
        bd_addr_t addr;
        memcpy(addr, s_rf.addr, 6);
        rf_reset();
        if (!zombie) {
            report_failed(addr, stage, BTP_TIMEOUT, 0);
        }
        break;
    }
    case RF_INCOMING:
    case RF_CLOSING:
        close_slot();
        break;
    default:
        break;
    }
}

/* ------------------------------------------------------------------------------------------ */
/* Init / servers                                                                             */

void bt_rfcomm_init(const bt_backend_config_t *cfg)
{
    rf_reset();
    s_initial_credits = cfg->rfcomm_initial_credits;
    s_max_frame_size = cfg->rfcomm_max_frame_size;
}

bool bt_rfcomm_register_server(uint8_t channel)
{
    uint8_t status = rfcomm_register_service_with_initial_credits(&rfcomm_packet_handler, channel,
                                                                  s_max_frame_size, s_initial_credits);
    if (status != ERROR_CODE_SUCCESS) {
        ESP_LOGE(TAG, "rfcomm_register_service(channel %u) failed: 0x%02x", channel, status);
        return false;
    }
    ESP_LOGI(TAG, "RFCOMM server on channel %u (max frame %u, initial credits %u)", channel,
             s_max_frame_size, s_initial_credits);
    return true;
}

bool bt_rfcomm_is_pairing_target(const uint8_t addr[6])
{
    switch (s_rf.state) {
    case RF_PAGE:
    case RF_SDP_WAIT:
    case RF_SDP_QUERY:
    case RF_CONNECTING:
        return s_rf.outgoing && !s_rf.zombie && memcmp(s_rf.addr, addr, 6) == 0;
    default:
        return false;
    }
}

void bt_rfcomm_note_acl_down(uint16_t con_handle, uint8_t reason)
{
    s_acl_down.valid = true;
    s_acl_down.handle = con_handle;
    s_acl_down.reason = reason;
}

void bt_rfcomm_clear_acl_down(uint16_t con_handle)
{
    if (s_acl_down.valid && s_acl_down.handle == con_handle) {
        s_acl_down.valid = false;
    }
}

/* ------------------------------------------------------------------------------------------ */
/* Outgoing                                                                                   */

static void start_rfcomm_channel(uint8_t channel)
{
    /* RFCOMM_EVENT_CHANNEL_OPENED(status) can be emitted inside the create call, before it
     * returns the cid (rfcomm.c:2528-2530, 2556 -> l2cap.c:2740 -> hci.c:8606-8610 ->
     * rfcomm.c:1092-1110): wait in RF_CONNECTING already; handle_opened() matches the event by
     * address and server channel while s_rf.starting is set. */
    rf_enter(RF_CONNECTING);
    s_rf.channel = channel;
    s_rf.cid = 0;
    s_rf.starting = true;
    uint16_t cid = 0;
    bool prev_in_create = s_in_create;
    s_in_create = true;
    uint8_t status = rfcomm_create_channel_with_initial_credits(&rfcomm_packet_handler, s_rf.addr, channel,
                                                                s_initial_credits, &cid);
    s_in_create = prev_in_create;
    if (!s_rf.starting) {
        /* the outcome was already handled synchronously by handle_opened() */
        return;
    }
    s_rf.starting = false;
    if (status != ERROR_CODE_SUCCESS) {
        bd_addr_t addr;
        memcpy(addr, s_rf.addr, 6);
        rf_reset();
        report_failed(addr, STAGE_RFCOMM, BTP_BT_ERROR, status);
        return;
    }
    s_rf.cid = cid;
    ESP_LOGI(TAG, "connecting to %s channel %u (cid 0x%04x)", bd_addr_to_str(s_rf.addr), channel, cid);
}

static void start_sdp_query(void)
{
    /* SDP_EVENT_QUERY_COMPLETE(status) can be emitted inside the query call (sdp_client.c:808-809
     * -> l2cap.c:2740 -> hci.c:8606-8610 -> sdp_client.c:542-548, 384-393): wait in RF_SDP_QUERY
     * already so sdp_packet_handler() accepts it. */
    rf_enter(RF_SDP_QUERY);
    s_rf.sdp_channel = 0;
    s_rf.starting = true;
    bool prev_in_create = s_in_create;
    s_in_create = true;
    uint8_t status = sdp_client_query_rfcomm_channel_and_name_for_uuid128(&sdp_packet_handler, s_rf.addr, s_rf.uuid128);
    s_in_create = prev_in_create;
    if (!s_rf.starting) {
        /* the query completed synchronously and sdp_packet_handler() released the slot */
        return;
    }
    s_rf.starting = false;
    if (status == SDP_QUERY_BUSY) {
        /* Another SDP query (ours from a cancelled attempt, or BTstack-internal) is running:
         * ask to be called back when the client is free. ERROR_CODE_COMMAND_DISALLOWED means our
         * registration is still queued from earlier - it will fire for the current attempt. */
        rf_enter(RF_SDP_WAIT);
        (void)sdp_client_register_query_callback(&s_sdp_ready_reg);
        ESP_LOGI(TAG, "SDP client busy, waiting");
        return;
    }
    if (status != ERROR_CODE_SUCCESS) {
        bd_addr_t addr;
        memcpy(addr, s_rf.addr, 6);
        rf_reset();
        report_failed(addr, STAGE_SDP, BTP_BT_ERROR, status);
        return;
    }
    ESP_LOGI(TAG, "SDP query %s for %s", bd_addr_to_str(s_rf.addr), uuid128_to_str(s_rf.uuid128));
}

/* sdp_client_register_query_callback() callback; may run synchronously inside the
 * registration (sdp_client.h:79-83) or when a running query completes (sdp_client.c:384-397). */
static void sdp_ready_handler(void *context)
{
    (void)context;
    if (s_rf.state == RF_SDP_WAIT && !s_rf.zombie) {
        start_sdp_query();
    }
}

static void sdp_packet_handler(uint8_t packet_type, uint16_t channel, uint8_t *packet, uint16_t size)
{
    (void)channel;
    (void)size;
    if (packet_type != HCI_EVENT_PACKET) {
        return;
    }
    switch (hci_event_packet_get_type(packet)) {
    case SDP_EVENT_QUERY_RFCOMM_SERVICE:
        if (s_rf.state == RF_SDP_QUERY && s_rf.sdp_channel == 0) {
            s_rf.sdp_channel = sdp_event_query_rfcomm_service_get_rfcomm_channel(packet);
            ESP_LOGI(TAG, "SDP: RFCOMM channel %u, service \"%s\"", s_rf.sdp_channel,
                     sdp_event_query_rfcomm_service_get_name(packet));
        }
        break;
    case SDP_EVENT_QUERY_COMPLETE: {
        if (s_rf.state != RF_SDP_QUERY) {
            break;
        }
        uint8_t status = sdp_event_query_complete_get_status(packet);
        bd_addr_t addr;
        memcpy(addr, s_rf.addr, 6);
        if (!s_rf.zombie) {
            bt_page_timing_sdp_done(status, s_rf.sdp_channel);
        }
        if (s_rf.zombie) {
            ESP_LOGI(TAG, "SDP query of cancelled connection finished");
            rf_reset();
        } else if (status != ERROR_CODE_SUCCESS) {
            /* L2CAP connect errors (e.g. 0x04 page timeout) are passed through as status
             * (sdp_client.c:545-547); SDP_QUERY_INCOMPLETE if the channel closed early. */
            rf_reset();
            report_failed(addr, STAGE_SDP, BTP_BT_ERROR, status);
        } else if (s_rf.sdp_channel == 0) {
            rf_reset();
            report_failed(addr, STAGE_SDP, BTP_NOT_FOUND, 0);
        } else {
            start_rfcomm_channel(s_rf.sdp_channel);
        }
        break;
    }
    default:
        break;
    }
}

/* ------------------------------------------------------------------------------------------ */
/* RFCOMM events                                                                              */

static void handle_incoming(const uint8_t *packet)
{
    bd_addr_t addr;
    rfcomm_event_incoming_connection_get_bd_addr(packet, addr);
    uint8_t channel = rfcomm_event_incoming_connection_get_server_channel(packet);
    uint16_t cid = rfcomm_event_incoming_connection_get_rfcomm_cid(packet);

    if (s_rf.state != RF_IDLE) {
        ESP_LOGW(TAG, "incoming RFCOMM from %s channel %u declined: busy", bd_addr_to_str(addr), channel);
        rfcomm_decline_connection(cid);
        return;
    }
    /* claim the slot before asking the bridge, so re-entrant calls see it busy */
    rf_enter(RF_INCOMING);
    s_rf.outgoing = false;
    memcpy(s_rf.addr, addr, 6);
    s_rf.channel = channel;
    s_rf.cid = cid;
    s_rf.con_handle = rfcomm_event_incoming_connection_get_con_handle(packet);

    bool accept = bt_cb()->on_rfcomm_incoming ? bt_cb()->on_rfcomm_incoming(addr, channel) : false;
    if (!accept) {
        ESP_LOGI(TAG, "incoming RFCOMM from %s channel %u declined", bd_addr_to_str(addr), channel);
        rfcomm_decline_connection(cid);
        rf_reset();
        return;
    }
    uint8_t status = rfcomm_accept_connection(cid);
    if (status != ERROR_CODE_SUCCESS) {
        /* the bridge accepted it, so it must hear that it ended; rfcomm_accept_connection() only
         * fails for an unknown cid or a channel no longer in INCOMING_SETUP (rfcomm.c:2679-2700),
         * where declining would fail the same way */
        ESP_LOGE(TAG, "rfcomm_accept_connection failed: 0x%02x", status);
        close_slot();
        return;
    }
    ESP_LOGI(TAG, "incoming RFCOMM from %s channel %u accepted", bd_addr_to_str(addr), channel);
}

static void handle_opened(const uint8_t *packet)
{
    uint8_t status = rfcomm_event_channel_opened_get_status(packet);
    uint16_t cid = rfcomm_event_channel_opened_get_rfcomm_cid(packet);

    if (s_rf.state == RF_CONNECTING && s_rf.starting && s_rf.cid == 0) {
        /* emitted inside rfcomm_create_channel_with_initial_credits() before it returned the cid
         * (rfcomm.c:2528-2530, 2556, 1092-1110): adopt the cid if the event is for our target */
        bd_addr_t ev_addr;
        rfcomm_event_channel_opened_get_bd_addr(packet, ev_addr);
        if (bd_addr_cmp(ev_addr, s_rf.addr) == 0 &&
            rfcomm_event_channel_opened_get_server_channel(packet) == s_rf.channel) {
            s_rf.cid = cid;
            s_rf.starting = false;
        }
    }

    if (cid == s_rf.cid && s_rf.state == RF_CLOSING && status != ERROR_CODE_SUCCESS) {
        /* the channel was still in RFCOMM_CHANNEL_SEND_DISC (rfcomm.c:2600-2609) when the
         * multiplexer stopped or a DM arrived: BTstack finalises it with a failed OPENED instead
         * of CLOSED (rfcomm.c:865-880, 895, 1886-1889) - this ends the session */
        ESP_LOGI(TAG, "channel finalised while closing (status 0x%02x)", status);
        close_slot();
        return;
    }

    if (cid != s_rf.cid || (s_rf.state != RF_CONNECTING && s_rf.state != RF_INCOMING)) {
        ESP_LOGW(TAG, "unexpected channel opened event (cid 0x%04x, status 0x%02x)", cid, status);
        if (status == ERROR_CODE_SUCCESS) {
            rfcomm_disconnect(cid);
        }
        return;
    }

    if (status != ERROR_CODE_SUCCESS) {
        if (s_rf.state == RF_INCOMING) {
            /* an accepted incoming DLC failed before opening (multiplexer stopped or DM,
             * rfcomm.c:865-880, 1886-1889): the bridge said yes in on_rfcomm_incoming, so it
             * gets on_rfcomm_closed (unless it cancelled the attempt) */
            ESP_LOGI(TAG, "incoming channel setup failed (status 0x%02x)", status);
            close_slot();
            return;
        }
        bool report = !s_rf.zombie;
        bd_addr_t addr;
        memcpy(addr, s_rf.addr, 6);
        /* a link loss during setup surfaces as RFCOMM_MULTIPLEXER_STOPPED or
         * L2CAP_CONNECTION_BASEBAND_DISCONNECT; report the HCI reason instead when known */
        uint8_t bt_status = status;
        if ((status == RFCOMM_MULTIPLEXER_STOPPED || status == L2CAP_CONNECTION_BASEBAND_DISCONNECT) &&
            s_acl_down.valid) {
            bt_status = s_acl_down.reason;
        }
        if (!report) {
            ESP_LOGI(TAG, "cancelled channel setup ended (status 0x%02x)", status);
        }
        rf_reset();
        if (report) {
            report_failed(addr, STAGE_RFCOMM, BTP_BT_ERROR, bt_status);
        }
        return;
    }

    if (s_rf.zombie) {
        ESP_LOGI(TAG, "cancelled channel opened, closing it");
        /* BTstack set RFCOMM_CHANNEL_OPEN before emitting (rfcomm.c:1382-1383, 2148-2149), so
         * rfcomm_disconnect() works here; RF_CLOSING first so the CAN_SEND_NOW it may trigger
         * synchronously (rfcomm.c:2608, l2cap.c:1389-1402, 2909-2932, rfcomm.c:967-984) or the
         * one following this event (rfcomm.c:281-285) is ignored. The handle makes a later
         * failed OPENED / CLOSED (rfcomm.c:865-880) classify ACL loss correctly. */
        rf_enter(RF_CLOSING);
        s_rf.con_handle = rfcomm_event_channel_opened_get_con_handle(packet);
        uint8_t st = rfcomm_disconnect(cid);
        if (st != ERROR_CODE_SUCCESS) {
            ESP_LOGE(TAG, "rfcomm_disconnect failed: 0x%02x", st);
        }
        return;
    }

    rf_enter(RF_OPEN);
    s_rf.con_handle = rfcomm_event_channel_opened_get_con_handle(packet);
    s_rf.channel = rfcomm_event_channel_opened_get_server_channel(packet);
    s_rf.mtu = rfcomm_event_channel_opened_get_max_frame_size(packet);
    s_rf.credits = s_initial_credits;
    s_rf.send_requested = false;
    ESP_LOGI(TAG, "RFCOMM open: %s channel %u, %s, mtu %u, cid 0x%04x", bd_addr_to_str(s_rf.addr), s_rf.channel,
             s_rf.outgoing ? "outgoing" : "incoming", s_rf.mtu, cid);
    if (s_rf.outgoing) {
        bt_page_timing_rfcomm_open(s_rf.addr);
    }
    bt_page_rfcomm_opened(s_rf.con_handle); /* fresher clock offset for the next page */
    if (bt_cb()->on_rfcomm_opened) {
        bt_cb()->on_rfcomm_opened(s_rf.addr, s_rf.channel, s_rf.mtu, s_rf.outgoing, s_initial_credits);
    }
}

static void handle_closed(const uint8_t *packet)
{
    uint16_t cid = rfcomm_event_channel_closed_get_rfcomm_cid(packet);
    if (s_rf.state == RF_IDLE || cid != s_rf.cid) {
        ESP_LOGD(TAG, "closed event for unknown cid 0x%04x", cid);
        return;
    }
    switch (s_rf.state) {
    case RF_OPEN:
    case RF_CLOSING:
        close_slot();
        break;
    case RF_INCOMING:
        /* a DISC from the peer during setup emits CLOSED without OPENED (rfcomm.c:1879-1883);
         * the bridge accepted this attempt in on_rfcomm_incoming, so report its end */
        ESP_LOGI(TAG, "incoming channel closed during setup");
        close_slot();
        break;
    case RF_CONNECTING: {
        /* a DISC from the peer during setup emits CLOSED without OPENED (rfcomm.c:1879-1883) */
        bool zombie = s_rf.zombie;
        bd_addr_t addr;
        memcpy(addr, s_rf.addr, 6);
        rf_reset();
        if (!zombie) {
            report_failed(addr, STAGE_RFCOMM, BTP_BT_ERROR,
                          s_acl_down.valid ? s_acl_down.reason : ERROR_CODE_REMOTE_USER_TERMINATED_CONNECTION);
        }
        break;
    }
    default:
        ESP_LOGI(TAG, "channel closed during setup");
        rf_reset();
        break;
    }
}

static void handle_can_send(const uint8_t *packet)
{
    uint16_t cid = rfcomm_event_can_send_now_get_rfcomm_cid(packet);
    if (cid != s_rf.cid || s_rf.state != RF_OPEN || s_rf.zombie || !s_rf.send_requested) {
        return;
    }
    s_rf.send_requested = false;
    s_rf.in_can_send = true;
    s_rf.sent_in_slot = false;
    if (bt_cb()->on_rfcomm_can_send) {
        bt_cb()->on_rfcomm_can_send();
    }
    s_rf.in_can_send = false;
}

static void handle_data(uint16_t cid, uint8_t *data, uint16_t len)
{
    bool deliver = (cid == s_rf.cid) && !s_rf.zombie && (s_rf.state == RF_OPEN || s_rf.state == RF_CLOSING);
    if (!deliver) {
        s_dropped_packets++;
        ESP_LOGW(TAG, "dropping %u bytes on cid 0x%04x (no open session; %lu dropped so far)", len, cid,
                 (unsigned long)s_dropped_packets);
        return;
    }
    if (s_rf.credits <= 0) {
        ESP_LOGW(TAG, "peer sent a frame without credit (%u bytes)", len);
    } else {
        s_rf.credits--;
    }
    if (bt_cb()->on_rfcomm_data) {
        bt_cb()->on_rfcomm_data(data, len);
    }
}

static void rfcomm_packet_handler(uint8_t packet_type, uint16_t channel, uint8_t *packet, uint16_t size)
{
    if (packet_type == RFCOMM_DATA_PACKET) {
        handle_data(channel, packet, size);
        return;
    }
    if (packet_type != HCI_EVENT_PACKET || size < 2) {
        return;
    }
    switch (hci_event_packet_get_type(packet)) {
    case RFCOMM_EVENT_INCOMING_CONNECTION:
        if (size >= 13) {
            handle_incoming(packet);
        }
        break;
    case RFCOMM_EVENT_CHANNEL_OPENED:
        if (size >= 16) {
            handle_opened(packet);
        }
        break;
    case RFCOMM_EVENT_CHANNEL_CLOSED:
        if (size >= 4) {
            handle_closed(packet);
        }
        break;
    case RFCOMM_EVENT_CAN_SEND_NOW:
        if (size >= 4) {
            handle_can_send(packet);
        }
        break;
    default:
        break; /* port configuration, modem / line status: not used by the bridge */
    }
}

/* ------------------------------------------------------------------------------------------ */
/* bt_port                                                                                    */

uint16_t bt_port_rfcomm_connect(const uint8_t addr[6], uint8_t channel, const uint8_t *uuid128)
{
    if (!bt_is_working()) {
        return BTP_BT_NOT_READY;
    }
    if (s_rf.state != RF_IDLE) {
        return BTP_BUSY;
    }
    if (uuid128 == NULL && (channel < 1 || channel > 30)) {
        return BTP_INVALID_PARAM;
    }
    if (btstack_is_null_bd_addr(addr)) {
        return BTP_INVALID_PARAM;
    }
    uint8_t local_addr[6];
    bt_port_get_local_addr(local_addr);
    if (memcmp(addr, local_addr, 6) == 0) {
        /* hci.c:8606-8610 refuses Create Connection to our own address */
        ESP_LOGW(TAG, "RFCOMM connect to the local address %s refused", bd_addr_to_str(addr));
        return BTP_INVALID_PARAM;
    }

    s_in_api = true;
    rf_reset();
    s_rf.outgoing = true;
    memcpy(s_rf.addr, addr, 6);
    s_rf.use_sdp = (uuid128 != NULL);
    if (uuid128 != NULL) {
        memcpy(s_rf.uuid128, uuid128, 16);
    } else {
        s_rf.channel = channel;
    }
    start_page();
    s_in_api = false;
    return BTP_OK;
}

/* Step 2 of an outgoing connect: SDP query (then the channel) or the fixed channel. L2CAP needs
 * the ACL for either; if step 1 sent a Create_Connection with the cached clock offset, BTstack
 * does not send L2CAP's own (hci.c:8643-8646) and L2CAP waits for that connection's Connection
 * Complete (l2cap.c:1814-1817, 3252-3261); otherwise L2CAP pages blind as before. */
static void continue_after_page(void)
{
    if (s_rf.use_sdp) {
        rf_enter(RF_SDP_WAIT);
        s_sdp_ready_reg.callback = &sdp_ready_handler;
        s_sdp_ready_reg.context = NULL;
        /* calls sdp_ready_handler() right away if the SDP client is free. If it is busy (RF_SDP_WAIT)
         * after a cached Create_Connection, that page's Connection Complete can arrive while no
         * L2CAP channel waits for it: success is then used by the later query; a FAILED one goes
         * unnoticed and the query later pages again, blind (a second page). */
        if (sdp_client_register_query_callback(&s_sdp_ready_reg) != ERROR_CODE_SUCCESS) {
            ESP_LOGI(TAG, "SDP client busy, waiting");
        }
    } else {
        start_rfcomm_channel(s_rf.channel);
    }
}

/* Step 1 of an outgoing connect: page with the cached clock offset when bt_page.c can (it waits
 * for the Command Status before step 2, see bt_page.c). Self-contained so that a later page retry
 * can re-enter here. */
static void start_page(void)
{
    rf_enter(RF_PAGE);
    if (bt_page_connect_start(s_rf.addr)) {
        return; /* bt_rfcomm_page_done() follows */
    }
    if (s_rf.state == RF_PAGE) {
        continue_after_page();
    }
}

void bt_rfcomm_page_done(bool cached)
{
    if (s_rf.state != RF_PAGE) {
        return; /* released by the watchdog meanwhile */
    }
    if (s_rf.zombie) {
        ESP_LOGI(TAG, "cancelled connection: %s", cached ? "cached page started - an ACL that comes up may stay "
                                                           "(BTstack's idle check is one-shot)"
                                                         : "cached page not started, rejected or abandoned "
                                                           "(no command status within the limit)");
        rf_reset();
        return;
    }
    continue_after_page();
}

void bt_rfcomm_page_failed(uint8_t hci_status)
{
    if (s_rf.state != RF_PAGE) {
        return;
    }
    bool zombie = s_rf.zombie;
    uint8_t stage = s_rf.use_sdp ? STAGE_SDP : STAGE_RFCOMM;
    bd_addr_t addr;
    memcpy(addr, s_rf.addr, 6);
    rf_reset();
    if (zombie) {
        ESP_LOGI(TAG, "cancelled connection: cached page failed (0x%02x)", hci_status);
        return;
    }
    /* Same report as a failed blind page: L2CAP passes the Connection Complete status through to
     * SDP_EVENT_QUERY_COMPLETE (sdp_client.c:542-546) or RFCOMM_EVENT_CHANNEL_OPENED
     * (rfcomm.c:1092-1110), which became BTP_BT_ERROR + that status in the respective stage. */
    report_failed(addr, stage, BTP_BT_ERROR, hci_status);
}

void bt_port_rfcomm_disconnect(void)
{
    s_in_api = true;
    bd_addr_t addr;
    memcpy(addr, s_rf.addr, 6);
    switch (s_rf.state) {
    case RF_IDLE:
        break;
    case RF_PAGE: {
        uint8_t stage = s_rf.use_sdp ? STAGE_SDP : STAGE_RFCOMM;
        if (bt_page_connect_cancel_unsent()) {
            /* nothing sent to the controller yet */
            rf_reset();
            report_failed(addr, stage, BTP_CANCELLED, 0);
        } else if (!s_rf.zombie) {
            /* Create_Connection in flight: bt_rfcomm_page_done() releases the slot on its
             * Command Status; an ACL that still comes up may stay (BTstack's idle check is not guaranteed) */
            s_rf.zombie = true;
            report_failed(addr, stage, BTP_CANCELLED, 0);
        }
        break;
    }
    case RF_SDP_WAIT:
        /* nothing started in BTstack yet; the queued SDP callback finds RF_IDLE and returns */
        rf_reset();
        report_failed(addr, STAGE_SDP, BTP_CANCELLED, 0);
        break;
    case RF_SDP_QUERY:
    case RF_CONNECTING:
        if (!s_rf.zombie) {
            s_rf.zombie = true;
            report_failed(addr, s_rf.state == RF_SDP_QUERY ? STAGE_SDP : STAGE_RFCOMM, BTP_CANCELLED, 0);
        }
        break;
    case RF_INCOMING:
        /* the bridge has not seen on_rfcomm_opened yet: close silently once open */
        s_rf.zombie = true;
        break;
    case RF_OPEN: {
        /* state first: rfcomm_disconnect() requests an L2CAP can-send-now that is served
         * synchronously (rfcomm.c:2607-2608, l2cap.c:1389-1402, 2909-2932) and can emit
         * RFCOMM_EVENT_CAN_SEND_NOW to a waiting client regardless of the channel state
         * (rfcomm.c:967-984); handle_can_send() must already see RF_CLOSING */
        rf_enter(RF_CLOSING);
        s_rf.send_requested = false;
        uint8_t status = rfcomm_disconnect(s_rf.cid);
        if (status != ERROR_CODE_SUCCESS) {
            ESP_LOGE(TAG, "rfcomm_disconnect failed: 0x%02x", status);
        } else {
            ESP_LOGI(TAG, "closing RFCOMM session");
        }
        break;
    }
    case RF_CLOSING:
        break;
    }
    s_in_api = false;
}

void bt_port_rfcomm_grant_credits(uint8_t credits)
{
    if (credits == 0 || s_rf.zombie || (s_rf.state != RF_OPEN && s_rf.state != RF_CLOSING)) {
        return;
    }
    uint8_t status = rfcomm_grant_credits(s_rf.cid, credits);
    if (status != ERROR_CODE_SUCCESS) {
        ESP_LOGE(TAG, "rfcomm_grant_credits failed: 0x%02x", status);
        return;
    }
    s_rf.credits += credits;
}

void bt_port_rfcomm_request_send(void)
{
    if (s_rf.state != RF_OPEN || s_rf.zombie) {
        return;
    }
    s_rf.send_requested = true;
    /* may emit RFCOMM_EVENT_CAN_SEND_NOW before returning (rfcomm.h:367-369) */
    uint8_t status = rfcomm_request_can_send_now_event(s_rf.cid);
    if (status != ERROR_CODE_SUCCESS) {
        ESP_LOGE(TAG, "rfcomm_request_can_send_now_event failed: 0x%02x", status);
    }
}

int bt_port_rfcomm_send(const uint8_t *data, uint16_t len)
{
    if (!s_rf.in_can_send || s_rf.sent_in_slot || s_rf.state != RF_OPEN) {
        ESP_LOGE(TAG, "bt_port_rfcomm_send outside on_rfcomm_can_send");
        return -1;
    }
    if (data == NULL || len == 0 || len > s_rf.mtu) {
        ESP_LOGW(TAG, "bt_port_rfcomm_send: invalid buffer (%s, len %u, mtu %u)", data == NULL ? "NULL" : "non-NULL",
                 len, s_rf.mtu);
        return -2;
    }
    s_rf.sent_in_slot = true;
    /* rfcomm_send() memcpy()s the payload and does not write to it (rfcomm.c:2402-2428) */
    uint8_t status = rfcomm_send(s_rf.cid, (uint8_t *)(uintptr_t)data, len);
    if (status != ERROR_CODE_SUCCESS) {
        ESP_LOGW(TAG, "rfcomm_send(%u) failed: 0x%02x", len, status);
        return status;
    }
    return 0;
}
