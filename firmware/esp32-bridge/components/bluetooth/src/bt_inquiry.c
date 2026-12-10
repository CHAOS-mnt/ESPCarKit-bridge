/*
 * bt_inquiry.c - inquiry (device discovery) part of bt_port.h.
 *
 * Verified against BTstack 80847419689c627717684551d3dde0e8c47299cf.
 *
 * BTstack API used: gap_inquiry_start() / gap_inquiry_stop() (hci.c:10356-10407), events
 * GAP_EVENT_INQUIRY_RESULT / GAP_EVENT_INQUIRY_COMPLETE, plus the raw HCI events Command Status
 * (HCI_Inquiry) and Inquiry Complete, which hci.c forwards to every event handler after its own
 * processing (hci.c:5320-5323, 8876-8889).
 *
 * Inquiry mode: hci_set_inquiry_mode(INQUIRY_MODE_RSSI_AND_EIR) (hci.c:10607) is only sent to the
 *   controller in the HCI init sequence (HCI_INIT_WRITE_INQUIRY_MODE, hci.c:2277-2282), so
 *   bt_inquiry_init() runs before hci_power_control(ON). Write_Inquiry_Mode only selects the event
 *   format the local controller uses for ITS inquiry results (Inquiry Result with RSSI / Extended
 *   Inquiry Result, exploded by gap_inquiry_explode(), hci.c:8949-9045). The EIR data we answer
 *   other devices' inquiries with (bt_gap.c, gap_set_extended_inquiry_response(), written by
 *   gap_run_set_eir_data(), hci.c:1831-1869) and the scan enable (discoverable / connectable) are
 *   separate commands that this module never touches.
 *
 * Mirror of BTstack's private inquiry state (hci.c:126-137), kept in s_bs:
 *   BS_IDLE       GAP_INQUIRY_STATE_IDLE
 *   BS_STARTING   1..48 (queued, HCI_Inquiry not yet sent) or W4_ACTIVE (sent, Command Status
 *                 pending) - not distinguishable from outside BTstack
 *   BS_ACTIVE     ACTIVE (Command Status success, hci.c:3630-3632)
 *   BS_CANCELLING W2_CANCEL / W4_CANCELLED (gap_inquiry_stop() from ACTIVE, hci.c:10396-10399,
 *                 6756-6759)
 *   Transitions to IDLE: GAP_EVENT_INQUIRY_COMPLETE (natural end hci.c:4679-4685, only from
 *   ACTIVE; cancel confirmed hci.c:3231-3237, Command Complete status ignored) or a failed
 *   Command Status for HCI_Inquiry, which BTstack handles SILENTLY (hci.c:3633-3634, no event).
 *
 * BTstack quirks avoided:
 *   - gap_inquiry_stop() while queued (1..48) emits GAP_EVENT_INQUIRY_COMPLETE synchronously but
 *     leaves the state, so the inquiry starts anyway (hci.c:10389-10394); in W4_ACTIVE it returns
 *     COMMAND_DISALLOWED (hci.c:10404-10405). This module therefore calls gap_inquiry_stop() only
 *     in BS_ACTIVE; a stop requested in BS_STARTING is issued when the Command Status arrives.
 *   - BTstack's inquiry state survives a power cycle: hci_state_reset() (hci.c:5596-5669) and
 *     hci_power_enter_initializing_state() (hci.c:6107-6111) do not touch it. See "HCI state".
 *
 * Bridge-facing state (s_inq):
 *   owed     a successful bt_port_inquiry_start() whose completion is not yet scheduled;
 *   pending  completion scheduled, delivered by a 0 ms run-loop timer - never from inside a
 *            bt_port_inquiry_* call (and HCI events themselves always arrive from a later run-loop
 *            pass: the VHCI transport queues them, hci_transport_esp32_vhci.c:134-161, 179-193).
 *   bt_port_inquiry_start() returns BUSY while owed, pending or BTstack is not idle (s_bs), i.e.
 *   until the previous completion has actually been delivered and BTstack is idle.
 *
 * HCI state: when the bt_port state leaves WORKING (BTstack state event, or the controller's
 *   hardware error, bt_controller.c), bt_controller.c calls bt_inquiry_on_leave_working() BEFORE
 *   on_state: the inquiry is discarded and its completion is NEVER delivered (also a scheduled
 *   one). bridge_manager ends its inquiry itself on that on_state with reason "aborted",
 *   bt_status 0 (docs/BRIDGE_PROTOCOL.md section 6.10). The BTstack mirror is kept: a leftover
 *   BTstack inquiry is cancelled when HCI is WORKING again (ACTIVE), or completes by itself
 *   (queued: BTstack sends it after re-init, hci.c:6741-6754); its results are dropped and new
 *   starts get BUSY until it is idle. A leftover W4_ACTIVE / W4_CANCELLED would never be
 *   answered by the reset controller and blocks inquiries until reboot - this firmware never
 *   powers HCI down (a hardware error restarts the chip, bt_controller.c), so it is theoretical.
 *
 * Fallback timers: BTstack has no inquiry timeout. If neither completion nor rejection arrives
 *   INQ_RUN_FALLBACK_MARGIN_MS after the nominal end, or INQ_STOP_FALLBACK_MS after a stop
 *   request, the completion is delivered with INQ_STATUS_FALLBACK. Both are longer than the
 *   bridge's own guard (BMGR_INQUIRY_GUARD_MS = 5 s, after the nominal end / after the stop), so
 *   normally the bridge has already ended the inquiry and ignores this completion as late.
 */
#include <string.h>

#include "esp_log.h"

#include "btstack_config.h" /* first: BTstack headers depend on ENABLE_CLASSIC etc. */
#include "bluetooth.h"
#include "btstack_defines.h"
#include "btstack_event.h"
#include "btstack_run_loop.h"
#include "btstack_util.h"
#include "gap.h"
#include "hci.h"
#include "hci_cmd.h"

#include "bt_internal.h"

#define TAG BT_TAG_INQ

/* Bridge Protocol NOT_CONNECTED (docs/BRIDGE_PROTOCOL.md section 10, BPROTO_NOT_CONNECTED); not
 * (yet) among the BTP_* codes of bt_internal.h. */
#ifndef BTP_NOT_CONNECTED
#define BTP_NOT_CONNECTED 0x0004u
#endif

#define INQ_DURATION_MIN 1u     /* GAP_INQUIRY_DURATION_MIN, hci.c:127 */
#define INQ_DURATION_MAX 48u    /* GAP_INQUIRY_DURATION_MAX (0x30), hci.c:128 */
#define INQ_UNIT_MS      1280u

#define INQ_RUN_FALLBACK_MARGIN_MS 8000u /* > BMGR_INQUIRY_GUARD_MS (5000) */
#define INQ_STOP_FALLBACK_MS       8000u /* > BMGR_INQUIRY_GUARD_MS (5000) */

/* Completion status when the backend gives up waiting for BTstack / the controller. Non-zero so
 * that, should the bridge still process it, it is reported as aborted, not as a normal end. */
#define INQ_STATUS_FALLBACK ERROR_CODE_UNSPECIFIED_ERROR

#define INQ_RSSI_UNKNOWN 127
#define GAP_INQ_RESULT_MIN_SIZE 27u /* GAP_EVENT_INQUIRY_RESULT without name, hci.c:8981 */

typedef enum {
    BS_IDLE = 0,
    BS_STARTING,
    BS_ACTIVE,
    BS_CANCELLING,
} bs_state_t;

static struct {
    bool owed;              /* started, completion not yet scheduled */
    bool stop_requested;    /* bt_port_inquiry_stop() since the start */
    uint32_t deadline_ms;   /* fallback */
    uint16_t results;       /* results delivered for the current inquiry */

    bool pending;           /* completion scheduled, not yet delivered */
    uint8_t pending_status;
    bool pending_cancelled;
    uint16_t pending_results;
    bool await_raw_status;  /* natural end: take the status of the raw HCI Inquiry Complete */
} s_inq;

static bs_state_t s_bs;
static bool s_stop_failed_logged;

static btstack_timer_source_t s_deliver_timer;
static bool s_deliver_timer_armed;

/* ------------------------------------------------------------------------------------------ */

static const char *bs_name(bs_state_t st)
{
    switch (st) {
    case BS_IDLE: return "idle";
    case BS_STARTING: return "starting";
    case BS_ACTIVE: return "active";
    case BS_CANCELLING: return "cancelling";
    default: return "?";
    }
}

void bt_inquiry_init(void)
{
    memset(&s_inq, 0, sizeof(s_inq));
    s_bs = BS_IDLE;
    /* must precede hci_power_control(ON): only sent during HCI init (hci.c:2277-2282) */
    hci_set_inquiry_mode(INQUIRY_MODE_RSSI_AND_EIR);
}

static void deliver_timer_handler(btstack_timer_source_t *ts)
{
    (void)ts;
    s_deliver_timer_armed = false;
    if (!s_inq.pending) {
        return; /* discarded by bt_inquiry_on_leave_working() */
    }
    uint8_t status = s_inq.pending_status;
    bool cancelled = s_inq.pending_cancelled;
    s_inq.pending = false;
    s_inq.await_raw_status = false;
    ESP_LOGI(TAG, "inquiry complete: %u result(s), status 0x%02x%s", s_inq.pending_results, status,
             cancelled ? ", cancelled" : "");
    if (bt_cb()->on_inquiry_complete) {
        bt_cb()->on_inquiry_complete(status, cancelled);
    }
}

/* End the owed inquiry: schedule its completion for a later run-loop pass. */
static void schedule_complete(uint8_t status, bool await_raw_status)
{
    s_inq.pending = true;
    s_inq.pending_status = status;
    s_inq.pending_cancelled = s_inq.stop_requested;
    s_inq.pending_results = s_inq.results;
    s_inq.await_raw_status = await_raw_status;
    s_inq.owed = false;
    s_inq.stop_requested = false;
    if (!s_deliver_timer_armed) {
        s_deliver_timer_armed = true;
        btstack_run_loop_set_timer_handler(&s_deliver_timer, &deliver_timer_handler);
        btstack_run_loop_set_timer(&s_deliver_timer, 0);
        btstack_run_loop_add_timer(&s_deliver_timer);
    }
}

/* Cancel BTstack's inquiry if it is running and nobody (or a stop request) wants it any more.
 * Only from BS_ACTIVE, see the quirks above. */
static void maybe_stop_btstack(void)
{
    if (s_bs != BS_ACTIVE) {
        return;
    }
    if (s_inq.owed && !s_inq.stop_requested) {
        return;
    }
    if (hci_get_state() != HCI_STATE_WORKING) {
        return; /* retried on BTSTACK_EVENT_STATE(WORKING) / tick */
    }
    s_bs = BS_CANCELLING; /* first: in case BTstack emits anything synchronously */
    int st = gap_inquiry_stop();
    if (st != 0) {
        s_bs = BS_ACTIVE; /* retried on every tick */
        if (!s_stop_failed_logged) {
            s_stop_failed_logged = true;
            ESP_LOGW(TAG, "gap_inquiry_stop failed: 0x%02x", (unsigned)st);
        }
        return;
    }
    s_stop_failed_logged = false;
    ESP_LOGD(TAG, "HCI Inquiry Cancel requested (%s)", s_inq.owed ? "stop" : "abandoned inquiry");
}

/* ------------------------------------------------------------------------------------------ */
/* Events                                                                                     */

static void handle_inquiry_command_status(uint8_t status)
{
    /* BTstack has just done the same (hci.c:3630-3635) */
    bs_state_t prev = s_bs;
    s_bs = (status == ERROR_CODE_SUCCESS) ? BS_ACTIVE : BS_IDLE;
    if (prev != BS_STARTING) {
        ESP_LOGW(TAG, "unexpected Command Status for HCI Inquiry (status 0x%02x, was %s)", status, bs_name(prev));
    }
    if (status != ERROR_CODE_SUCCESS) {
        /* BTstack went idle silently: no GAP_EVENT_INQUIRY_COMPLETE follows */
        if (s_inq.owed) {
            ESP_LOGW(TAG, "controller rejected HCI Inquiry: status 0x%02x", status);
            schedule_complete(status, false);
        } else {
            ESP_LOGI(TAG, "abandoned inquiry rejected by the controller (0x%02x)", status);
        }
        return;
    }
    ESP_LOGD(TAG, "inquiry running");
    maybe_stop_btstack(); /* stop requested while starting, or abandoned */
}

static void handle_result(const uint8_t *packet, uint16_t size)
{
    if (!s_inq.owed) {
        return; /* abandoned inquiry, or completion already scheduled */
    }
    bd_addr_t addr;
    gap_event_inquiry_result_get_bd_addr(packet, addr);
    uint32_t cod = gap_event_inquiry_result_get_class_of_device(packet);
    int8_t rssi = gap_event_inquiry_result_get_rssi_available(packet) ? gap_event_inquiry_result_get_rssi(packet)
                                                                        : (int8_t)INQ_RSSI_UNKNOWN;
    const uint8_t *name = NULL;
    uint8_t name_len = 0;
    if (gap_event_inquiry_result_get_name_available(packet)) {
        name_len = gap_event_inquiry_result_get_name_len(packet);
        if ((uint32_t)GAP_INQ_RESULT_MIN_SIZE + name_len > (uint32_t)size) {
            name_len = (uint8_t)(size - GAP_INQ_RESULT_MIN_SIZE);
        }
        name = gap_event_inquiry_result_get_name(packet);
    }
    if (s_inq.results < UINT16_MAX) {
        s_inq.results++;
    }
    ESP_LOGD(TAG, "result %s CoD 0x%06lx RSSI %d name %u bytes", bd_addr_to_str(addr), (unsigned long)cod,
             (int)rssi, name_len);
    if (bt_cb()->on_inquiry_result) {
        bt_cb()->on_inquiry_result(addr, cod, rssi, name, name_len);
    }
}

static void handle_gap_complete(void)
{
    bs_state_t prev = s_bs;
    s_bs = BS_IDLE;
    s_stop_failed_logged = false;
    if (!s_inq.owed) {
        if (!s_inq.pending) {
            ESP_LOGI(TAG, "abandoned inquiry finished (was %s)", bs_name(prev));
        }
        return;
    }
    /* GAP_EVENT_INQUIRY_COMPLETE always carries status 0 (hci.c:4683, 3235). After a natural end
     * (from ACTIVE, hci.c:4681-4684) the raw HCI Inquiry Complete with the controller's status is
     * dispatched right after this event (hci.c:5323), before the delivery timer fires. */
    schedule_complete(ERROR_CODE_SUCCESS, prev == BS_ACTIVE);
}

void bt_inquiry_handle_event(uint8_t *packet, uint16_t size)
{
    switch (hci_event_packet_get_type(packet)) {
    case BTSTACK_EVENT_STATE:
        if (size >= 3 && btstack_event_state_get_state(packet) == HCI_STATE_WORKING && s_bs != BS_IDLE) {
            ESP_LOGW(TAG, "BTstack inquiry left over from before the controller restart (%s)", bs_name(s_bs));
            maybe_stop_btstack();
        }
        break;
    case HCI_EVENT_COMMAND_STATUS:
        if (size >= 6 && hci_event_command_status_get_command_opcode(packet) == HCI_OPCODE_HCI_INQUIRY) {
            handle_inquiry_command_status(hci_event_command_status_get_status(packet));
        }
        break;
    case GAP_EVENT_INQUIRY_RESULT:
        if (size >= GAP_INQ_RESULT_MIN_SIZE) {
            handle_result(packet, size);
        }
        break;
    case GAP_EVENT_INQUIRY_COMPLETE:
        if (size >= 3) {
            handle_gap_complete();
        }
        break;
    case HCI_EVENT_INQUIRY_COMPLETE:
        if (size >= 3 && s_inq.pending && s_inq.await_raw_status) {
            s_inq.await_raw_status = false;
            s_inq.pending_status = hci_event_inquiry_complete_get_status(packet);
        }
        break;
    default:
        break;
    }
}

void bt_inquiry_tick(uint32_t now_ms)
{
    if (s_inq.owed && (int32_t)(now_ms - s_inq.deadline_ms) >= 0) {
        ESP_LOGW(TAG, "no inquiry completion from BTstack/controller in time (BTstack %s, %s) - giving up",
                 bs_name(s_bs), s_inq.stop_requested ? "stopping" : "running");
        schedule_complete(INQ_STATUS_FALLBACK, false);
    }
    maybe_stop_btstack(); /* abandoned / stopping inquiry still running */
}

void bt_inquiry_on_leave_working(void)
{
    if (s_inq.owed || s_inq.pending) {
        ESP_LOGW(TAG, "controller leaving WORKING: inquiry discarded (%u result(s)), no completion is reported",
                 s_inq.owed ? s_inq.results : s_inq.pending_results);
    }
    s_inq.owed = false;
    s_inq.pending = false;
    s_inq.stop_requested = false;
    s_inq.await_raw_status = false;
    if (s_deliver_timer_armed) {
        btstack_run_loop_remove_timer(&s_deliver_timer);
        s_deliver_timer_armed = false;
    }
    /* s_bs stays: BTstack keeps its inquiry state across a power cycle (see "HCI state") */
}

/* ------------------------------------------------------------------------------------------ */
/* bt_port                                                                                    */

int bt_port_inquiry_start(uint8_t duration_units)
{
    if (duration_units < INQ_DURATION_MIN || duration_units > INQ_DURATION_MAX) {
        return (int)BTP_INVALID_PARAM;
    }
    if (!bt_is_working()) {
        return (int)BTP_BT_NOT_READY;
    }
    if (s_inq.owed || s_inq.pending || s_bs != BS_IDLE) {
        ESP_LOGI(TAG, "inquiry start refused: busy (%s, BTstack %s)",
                 s_inq.owed ? "running" : (s_inq.pending ? "completion pending" : "previous inquiry"), bs_name(s_bs));
        return (int)BTP_BUSY;
    }
    /* gap_inquiry_start() may send HCI Inquiry right away (hci_run, hci.c:6741-6754); its Command
     * Status always arrives from a later run-loop pass. */
    s_bs = BS_STARTING;
    int st = gap_inquiry_start(duration_units);
    if (st != 0) {
        s_bs = BS_IDLE;
        ESP_LOGW(TAG, "gap_inquiry_start failed: 0x%02x", (unsigned)st);
        /* COMMAND_DISALLOWED: HCI not working or BTstack's inquiry not idle (hci.c:10357-10358) */
        return (int)(st == (int)ERROR_CODE_COMMAND_DISALLOWED ? BTP_BUSY : BTP_BT_ERROR);
    }
    s_inq.owed = true;
    s_inq.stop_requested = false;
    s_inq.results = 0;
    s_inq.deadline_ms = bt_port_now_ms() + (uint32_t)duration_units * INQ_UNIT_MS + INQ_RUN_FALLBACK_MARGIN_MS;
    ESP_LOGI(TAG, "inquiry started: %u x 1.28 s", duration_units);
    return (int)BTP_OK;
}

int bt_port_inquiry_stop(void)
{
    if (!s_inq.owed) {
        /* idle, completion already scheduled, or discarded: nothing of the bridge's is running */
        return (int)BTP_NOT_CONNECTED;
    }
    if (s_inq.stop_requested) {
        return (int)BTP_OK; /* already stopping */
    }
    s_inq.stop_requested = true;
    s_inq.deadline_ms = bt_port_now_ms() + INQ_STOP_FALLBACK_MS;
    ESP_LOGI(TAG, "inquiry stop requested (BTstack %s)", bs_name(s_bs));
    /* BS_ACTIVE: HCI Inquiry Cancel now (no synchronous event, hci.c:10396-10399 -> 6756-6759);
     * BS_STARTING: issued when the Command Status arrives */
    maybe_stop_btstack();
    return (int)BTP_OK;
}
