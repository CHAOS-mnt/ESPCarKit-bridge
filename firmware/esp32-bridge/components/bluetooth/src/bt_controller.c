/*
 * bt_controller.c - BTstack bring-up, HCI state tracking, tick timer, cross-thread posting.
 *
 * Verified against BTstack 80847419689c627717684551d3dde0e8c47299cf and ESP-IDF v5.4.5.
 *
 * HCI event handler registration order matters (hci_add_event_handler() appends,
 * hci.c:5560; hci_emit_event() dispatches in list order, hci.c:8876):
 *   1. the port's own handler (btstack_init(), btstack_port_esp32.c:202)
 *   2. early_hci_handler  - registered here BEFORE l2cap_init()
 *   3. L2CAP's handler    - registered by l2cap_init() (l2cap.c:1070)
 *   4. hci_handler        - registered here AFTER l2cap_init()
 * See bt_rfcomm.c for why the early handler is needed (close-event ordering).
 * With the BLE carrier enabled, bt_le_init() also calls sm_init(), which puts the Security
 * Manager's handler at the HEAD of the list (hci.c:5565-5566), and att_server_init() appends its
 * handler after hci_handler. Neither emits L2CAP / RFCOMM events, so the order above is kept.
 */
#include <stdatomic.h>
#include <string.h>

#include "esp_log.h"
#include "esp_system.h"
#include "esp_timer.h"

#include "btstack_config.h" /* first: BTstack headers depend on ENABLE_CLASSIC etc. */
#include "btstack_defines.h"
#include "btstack_event.h"
#include "btstack_port_esp32.h"
#include "btstack_run_loop.h"
#include "classic/rfcomm.h"
#include "classic/sdp_server.h"
#include "gap.h"
#include "hci.h"
#include "l2cap.h"

#include "bt_internal.h"

#define TAG BT_TAG_CTRL

#define TICK_PERIOD_MS            100u   /* bt_port.h: on_tick period <= 250 ms */
#define INIT_WATCHDOG_MS        10000u   /* report BT_PORT_ERROR if the controller does not come up */
#define HW_ERROR_RESTART_DELAY_MS 2000u

static const bt_port_callbacks_t s_no_callbacks; /* all NULL */
static const bt_port_callbacks_t *s_callbacks = &s_no_callbacks;

static bt_backend_config_t s_cfg;
static bool s_initialized;
static bt_port_state_t s_state = BT_PORT_OFF;
static uint32_t s_init_started_ms;
static bool s_init_watchdog_fired;
static bool s_hw_error;
static uint32_t s_hw_error_ms;

static btstack_packet_callback_registration_t s_early_hci_reg;
static btstack_packet_callback_registration_t s_hci_reg;
static btstack_timer_source_t s_tick_timer;

/* bt_port_post(): one static registration. btstack_run_loop_execute_on_main_thread() appends it
 * to the run loop's callback list under a mutex and wakes the run loop with a task notification
 * (btstack_run_loop_freertos.c:209-215); btstack_linked_list_add_tail() refuses to add an item
 * that is already in the list (btstack_linked_list.c:125-136), so posts coalesce; the run loop
 * pops the registration before invoking it (btstack_run_loop_freertos.c:165-173), so posting
 * again from inside on_post() schedules another call. */
static btstack_context_callback_registration_t s_post_reg;
static atomic_bool s_post_ready;   /* run loop initialised */
static atomic_bool s_post_early;   /* bt_port_post() called before that */

/* ------------------------------------------------------------------------------------------ */

const bt_port_callbacks_t *bt_cb(void)
{
    return s_callbacks;
}

bool bt_is_working(void)
{
    return s_initialized && s_state == BT_PORT_WORKING;
}

bool bt_is_initialized(void)
{
    return s_initialized;
}

const bt_backend_config_t *bt_config(void)
{
    return &s_cfg;
}

static const char *state_name(bt_port_state_t st)
{
    switch (st) {
    case BT_PORT_OFF: return "OFF";
    case BT_PORT_INITIALIZING: return "INITIALIZING";
    case BT_PORT_WORKING: return "WORKING";
    case BT_PORT_ERROR: return "ERROR";
    default: return "?";
    }
}

static void set_state(bt_port_state_t st)
{
    if (st == s_state) {
        return;
    }
    ESP_LOGI(TAG, "state %s -> %s", state_name(s_state), state_name(st));
    bool leaving_working = (s_state == BT_PORT_WORKING);
    s_state = st;
    if (leaving_working) {
        /* before on_state: an inquiry's completion must never follow the state change */
        bt_inquiry_on_leave_working();
    }
    if (st == BT_PORT_INITIALIZING) {
        s_init_started_ms = bt_port_now_ms();
        s_init_watchdog_fired = false;
    }
    if (s_callbacks->on_state) {
        s_callbacks->on_state(st);
    }
}

/* ------------------------------------------------------------------------------------------ */
/* bt_port: callbacks, state queries, posting                                                 */

void bt_port_set_callbacks(const bt_port_callbacks_t *cb)
{
    s_callbacks = (cb != NULL) ? cb : &s_no_callbacks;
}

bt_port_state_t bt_port_get_state(void)
{
    return s_state;
}

void bt_port_get_local_addr(uint8_t addr[6])
{
    if (bt_is_working()) {
        gap_local_bd_addr(addr);
    } else {
        memset(addr, 0, 6);
    }
}

uint8_t bt_port_get_server_channel(void)
{
    return bt_profiles_primary_channel();
}

uint32_t bt_port_now_ms(void)
{
    return (uint32_t)(esp_timer_get_time() / 1000);
}

static void post_handler(void *context)
{
    (void)context;
    if (s_callbacks->on_post) {
        s_callbacks->on_post();
    }
}

void bt_port_post(void)
{
    /* Any task, not ISRs (the run loop takes a FreeRTOS mutex). */
    if (atomic_load(&s_post_ready)) {
        btstack_run_loop_execute_on_main_thread(&s_post_reg);
        return;
    }
    /* Run loop not initialised yet: remember the post; bt_backend_init() delivers it. The
     * second check closes the race with bt_backend_init() publishing s_post_ready. */
    atomic_store(&s_post_early, true);
    if (atomic_load(&s_post_ready) && atomic_exchange(&s_post_early, false)) {
        btstack_run_loop_execute_on_main_thread(&s_post_reg);
    }
}

/* ------------------------------------------------------------------------------------------ */
/* HCI events                                                                                 */

static void early_hci_handler(uint8_t packet_type, uint16_t channel, uint8_t *packet, uint16_t size)
{
    (void)channel;
    if (packet_type != HCI_EVENT_PACKET || size < 2) {
        return;
    }
    /* connect timing: Create_Connection status / Connection Complete before L2CAP reacts */
    bt_page_early_event(packet, size);
    if (size < 6 || hci_event_packet_get_type(packet) != HCI_EVENT_DISCONNECTION_COMPLETE) {
        return;
    }
    if (hci_event_disconnection_complete_get_status(packet) != ERROR_CODE_SUCCESS) {
        return;
    }
    uint16_t handle = hci_event_disconnection_complete_get_connection_handle(packet);
    uint8_t reason = hci_event_disconnection_complete_get_reason(packet);
    /* The hci_connection_t still exists here (hci.c frees it only after dispatching the event,
     * hci.c:4599, 5325-5331; hci_connection_init() keeps address_type), so the link type is known. LE links (BLE carrier) must not
     * be recorded as a Classic ACL going down. */
    if (gap_get_connection_type(handle) == GAP_CONNECTION_LE) {
        bt_le_note_link_down(handle, reason);
        return;
    }
    bt_rfcomm_note_acl_down(handle, reason);
}

static void handle_btstack_state(uint8_t hci_state)
{
    switch (hci_state) {
    case HCI_STATE_WORKING:
        bt_gap_on_working();
        bt_page_on_working(); /* controller (re)started: cached clock offsets are void */
        bt_le_on_working(); /* after bt_gap_on_working(): uses the resolved name */
        set_state(BT_PORT_WORKING);
        break;
    case HCI_STATE_INITIALIZING:
        set_state(BT_PORT_INITIALIZING);
        break;
    case HCI_STATE_OFF:
    case HCI_STATE_HALTING:
    case HCI_STATE_SLEEPING:
    case HCI_STATE_FALLING_ASLEEP:
        set_state(s_hw_error ? BT_PORT_ERROR : BT_PORT_OFF);
        break;
    default:
        break;
    }
}

static void hci_handler(uint8_t packet_type, uint16_t channel, uint8_t *packet, uint16_t size)
{
    (void)channel;
    if (packet_type != HCI_EVENT_PACKET || size < 2) {
        return;
    }
    uint8_t event = hci_event_packet_get_type(packet);

    if (event == BTSTACK_EVENT_STATE && size >= 3) {
        handle_btstack_state(btstack_event_state_get_state(packet));
    }

    /* Bonding before GAP: pending pairing reports for a link are flushed before
     * on_acl_disconnected for that link. */
    bt_bonding_handle_event(packet, size);
    bt_gap_handle_event(packet, size);
    bt_page_handle_event(packet, size); /* after GAP: the ACL table knows a new connection */
    bt_inquiry_handle_event(packet, size);
    bt_le_handle_event(packet, size);

    if (event == HCI_EVENT_DISCONNECTION_COMPLETE && size >= 6 &&
        hci_event_disconnection_complete_get_status(packet) == ERROR_CODE_SUCCESS) {
        bt_rfcomm_clear_acl_down(hci_event_disconnection_complete_get_connection_handle(packet));
    }
}

/* Replaces BTstack's default hardware-error handling (power off + power on, hci.c:4613-4623).
 * That path closes the transport without discarding connections (hci_power_control_off(),
 * hci.c:6044) and hci_state_reset() then forgets them, so L2CAP and RFCOMM would keep stale
 * channels. A clean restart of the chip is the only reliable recovery. */
static void hardware_error_handler(uint8_t error)
{
    ESP_LOGE(TAG, "controller hardware error 0x%02x - BTstack cannot recover its connection state, "
                  "restarting in %u ms", error, (unsigned)HW_ERROR_RESTART_DELAY_MS);
    s_hw_error = true;
    s_hw_error_ms = bt_port_now_ms();
    set_state(BT_PORT_ERROR);
}

/* ------------------------------------------------------------------------------------------ */
/* Tick                                                                                       */

static void tick_handler(btstack_timer_source_t *ts)
{
    btstack_run_loop_set_timer(ts, TICK_PERIOD_MS);
    btstack_run_loop_add_timer(ts);

    uint32_t now = bt_port_now_ms();

    if (s_hw_error && (uint32_t)(now - s_hw_error_ms) >= HW_ERROR_RESTART_DELAY_MS) {
        esp_restart();
    }
    if (s_state == BT_PORT_INITIALIZING && !s_init_watchdog_fired &&
        (uint32_t)(now - s_init_started_ms) >= INIT_WATCHDOG_MS) {
        s_init_watchdog_fired = true;
        ESP_LOGE(TAG, "controller not ready after %u ms", (unsigned)INIT_WATCHDOG_MS);
        set_state(BT_PORT_ERROR);
    }

    bt_bonding_tick(now);
    bt_rfcomm_tick(now);
    bt_page_tick(now);
    bt_inquiry_tick(now);
    bt_le_tick(now);

    if (s_callbacks->on_tick) {
        s_callbacks->on_tick();
    }
}

/* ------------------------------------------------------------------------------------------ */
/* Bring-up                                                                                   */

static bool validate_config(const bt_backend_config_t *cfg)
{
    bool ok = true;
    if (cfg->local_name == NULL || cfg->local_name[0] == '\0') {
        ESP_LOGE(TAG, "config: empty Bluetooth name");
        ok = false;
    }
    if (cfg->rfcomm_initial_credits == 0) {
        ESP_LOGE(TAG, "config: RFCOMM initial credits must be >= 1");
        ok = false;
    }
    if (cfg->rfcomm_max_frame_size < 23 || cfg->rfcomm_max_frame_size > 1012) {
        ESP_LOGE(TAG, "config: RFCOMM max frame size %u out of range 23..1012", cfg->rfcomm_max_frame_size);
        ok = false;
    }
    switch (cfg->io_capability) {
    case BT_BACKEND_IO_CAP_DISPLAY_ONLY:
    case BT_BACKEND_IO_CAP_DISPLAY_YES_NO:
    case BT_BACKEND_IO_CAP_NO_INPUT_NO_OUTPUT:
        break;
    default:
        ESP_LOGE(TAG, "config: unsupported IO capability %d", (int)cfg->io_capability);
        ok = false;
        break;
    }
    if (cfg->require_mitm && cfg->io_capability == BT_BACKEND_IO_CAP_NO_INPUT_NO_OUTPUT) {
        ESP_LOGE(TAG, "config: MITM protection is impossible with IO capability NoInputNoOutput");
        ok = false;
    }
    const bt_backend_profile_config_t *profiles[2] = { &cfg->test_profile, &cfg->accessory_profile };
    for (int i = 0; i < 2; i++) {
        if (profiles[i]->enabled && (profiles[i]->rfcomm_channel < 1 || profiles[i]->rfcomm_channel > 30)) {
            ESP_LOGE(TAG, "config: RFCOMM channel %u out of range 1..30", profiles[i]->rfcomm_channel);
            ok = false;
        }
    }
    if (cfg->test_profile.enabled && cfg->accessory_profile.enabled &&
        cfg->test_profile.rfcomm_channel == cfg->accessory_profile.rfcomm_channel) {
        ESP_LOGE(TAG, "config: both profiles use RFCOMM channel %u", cfg->test_profile.rfcomm_channel);
        ok = false;
    }
    if (cfg->page_use_clock_offset &&
        (cfg->page_clock_offset_max_age_s < 60 || cfg->page_clock_offset_max_age_s > 604800)) {
        /* <= 7 days keeps the 32-bit millisecond age far from wrapping (bt_page.c) */
        ESP_LOGE(TAG, "config: clock offset max age %lu s out of range 60..604800",
                 (unsigned long)cfg->page_clock_offset_max_age_s);
        ok = false;
    }
    if (cfg->ble.enabled) {
#if !defined(ENABLE_L2CAP_LE_CREDIT_BASED_FLOW_CONTROL_MODE)
        ESP_LOGE(TAG, "config: BLE carrier enabled, but the build has no LE credit-based L2CAP "
                      "(CONFIG_BRIDGE_BLE_ENABLE off in btstack_config.h)");
        ok = false;
#endif
        if (cfg->ble.psm < 0x0080 || cfg->ble.psm > 0x00FF) {
            ESP_LOGE(TAG, "config: BLE PSM 0x%04x out of range 0x0080..0x00FF", cfg->ble.psm);
            ok = false;
        }
        if (cfg->ble.no_channel_timeout_s != 0 && (cfg->ble.no_channel_timeout_s < 5 || cfg->ble.no_channel_timeout_s > 300)) {
            ESP_LOGE(TAG, "config: BLE no-channel timeout %u s out of range 5..300", cfg->ble.no_channel_timeout_s);
            ok = false;
        }
    }
    return ok;
}

bool bt_backend_init(const bt_backend_config_t *cfg)
{
    if (s_initialized) {
        ESP_LOGE(TAG, "bt_backend_init called twice");
        return false;
    }
    if (cfg == NULL || !validate_config(cfg)) {
        return false;
    }
    s_cfg = *cfg;

    /* Memory pools, FreeRTOS run loop bound to THIS task, HCI over VHCI, NVS-backed TLV and the
     * TLV link key DB (btstack_port_esp32.c:164-211). */
    btstack_init();

    s_post_reg.callback = &post_handler;
    s_post_reg.context = NULL;
    atomic_store(&s_post_ready, true);
    if (atomic_exchange(&s_post_early, false)) {
        btstack_run_loop_execute_on_main_thread(&s_post_reg);
    }

    s_early_hci_reg.callback = &early_hci_handler;
    hci_add_event_handler(&s_early_hci_reg);
    hci_set_hardware_error_callback(&hardware_error_handler);

    /* SSP parameters and the GAP security level must be set before rfcomm_init(): RFCOMM caches
     * gap_get_security_level() there and uses it for its L2CAP service (rfcomm.c:2249, 2634). */
    bt_bonding_init(cfg);

    l2cap_init();
    sdp_init();
    rfcomm_init();

    s_hci_reg.callback = &hci_handler;
    hci_add_event_handler(&s_hci_reg);

    if (!bt_gap_init(cfg)) {
        return false;
    }
    bt_rfcomm_init(cfg);
    bt_page_init(cfg);
    bt_inquiry_init(); /* inquiry mode: before hci_power_control(ON) */
    if (!bt_profiles_register(cfg)) {
        ESP_LOGW(TAG, "no RFCOMM server registered - only outgoing connections are possible");
    }
    bt_gap_update_eir();

    /* Optional BLE carrier (bt_le_port.h): applies a bt_le_port_start() made before this point. */
    bt_le_init(&cfg->ble);

    btstack_run_loop_set_timer_handler(&s_tick_timer, &tick_handler);
    btstack_run_loop_set_timer(&s_tick_timer, TICK_PERIOD_MS);
    btstack_run_loop_add_timer(&s_tick_timer);

    s_initialized = true;
    set_state(BT_PORT_INITIALIZING);
    int err = hci_power_control(HCI_POWER_ON);
    if (err != 0) {
        ESP_LOGE(TAG, "hci_power_control(ON) failed: %d", err);
        set_state(BT_PORT_ERROR);
    }
    return true;
}

void bt_backend_run(void)
{
    btstack_run_loop_execute();
}
