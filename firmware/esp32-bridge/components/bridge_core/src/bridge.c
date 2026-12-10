/*
 * bridge.c - public entry points (bridge.h): configuration, one-time
 * allocation, wiring of bridge_manager / tcp_transport / ble_transport,
 * statistics, and the host arbitration shared by all carriers (blink_host_*,
 * bridge_link.h).
 */
#include "bridge.h"

#include <stdlib.h>
#include <string.h>

#include "ble_transport.h"
#include "bridge_link.h"
#include "bridge_manager.h"
#include "bridge_pairing.h"
#include "bridge_proto.h"
#include "bt_port.h"
#include "tcp_transport.h"

#define TAG "bridge"

static bridge_link_t s_link;
static bridge_rtcfg_t s_cfg;
static bool s_inited;
static bool s_net_started;

void bridge_config_set_defaults(bridge_config_t *cfg)
{
    memset(cfg, 0, sizeof(*cfg));
    cfg->tcp_port = BPROTO_DEFAULT_PORT;
    cfg->bind_ipv4 = 0;
    cfg->psk = NULL;
    cfg->auth_required = true;
    cfg->encryption_enable = true;
    cfg->encryption_required = false;
    cfg->idle_timeout_s = 15;
    cfg->handshake_timeout_ms = 5000;
    cfg->write_stall_timeout_ms = 10000;
    cfg->close_linger_ms = 1000;
    cfg->net_task_stack = 6144;
    cfg->net_task_priority = 5;
    cfg->ble_enable = false;
    cfg->ble_rx_buffer = BRIDGE_BLE_RX_BUFFER_DEFAULT;
    cfg->b2h_capacity = 8192;
    cfg->b2h_event_reserve = 1024;
    cfg->h2b_capacity = 8192;
    cfg->cmd_queue_len = 8;
    cfg->rfcomm_initial_credits = 4;
    cfg->rfcomm_max_frame = 1012;
    cfg->rfcomm_tx_max_chunk = BRIDGE_RFCOMM_TX_MAX_CHUNK_DEFAULT;
    cfg->connect_guard_ms = 30000;
    cfg->tx_stall_timeout_ms = 10000;
    cfg->pairing_confirm_timeout_ms = 25000;
    cfg->rfcomm_close_guard_ms = 10000;
    cfg->stats_log_interval_ms = 30000;
    cfg->boot_pairing = BRIDGE_BOOT_PAIRING_IF_NO_BONDS;
    cfg->boot_pairing_timeout_s = 300;
    cfg->boot_connectable = true;
    cfg->nohost_policy = BRIDGE_NOHOST_ACCEPT_IN_PAIRING_MODE;
    cfg->bridge_name = NULL;
    cfg->fw_version[0] = 0;
    cfg->fw_version[1] = 1;
    cfg->fw_version[2] = 0;
    cfg->pairing_enable = false;
    cfg->pairing_bound = false;
    cfg->pairing_auto_open_ms = 300000;   /* BRIDGE_PROTOCOL.md §4.5: 5 min on an unbound bridge */
}

int bridge_config_validate(const bridge_config_t *c)
{
    if (c == NULL) {
        return -1;
    }
    /* The Status Body reports both capacities (and the used bytes) as u16
       (BRIDGE_PROTOCOL.md §7). */
    if (c->b2h_capacity > 0xFFFFu || c->h2b_capacity > 0xFFFFu) {
        BPLAT_LOGE(TAG, "config: b2h_capacity %u / h2b_capacity %u: buffers are limited to 65535 bytes",
                   (unsigned)c->b2h_capacity, (unsigned)c->h2b_capacity);
        return -1;
    }
    /* The event reserve must hold at least one GET_STATUS response with the
       longest name (8 + 4 + 64 + 255 = 331 bytes) plus a few events. */
    if (c->b2h_event_reserve < 400u) {
        BPLAT_LOGE(TAG, "config: b2h_event_reserve %u < 400", (unsigned)c->b2h_event_reserve);
        return -1;
    }
    if (c->b2h_event_reserve > c->b2h_capacity || c->b2h_capacity - c->b2h_event_reserve < 64u) {
        BPLAT_LOGE(TAG, "config: b2h_capacity %u too small for reserve %u",
                   (unsigned)c->b2h_capacity, (unsigned)c->b2h_event_reserve);
        return -1;
    }
    if (c->h2b_capacity < 64u || c->cmd_queue_len < 2u) {
        BPLAT_LOGE(TAG, "config: h2b_capacity / cmd_queue_len too small");
        return -1;
    }
    /* The backend grants the initial credits on its own while a channel is
       set up; they must fit into the DATA part of b2h (FIRMWARE_ARCHITECTURE.md §4). */
    if (c->rfcomm_max_frame == 0) {
        BPLAT_LOGE(TAG, "config: rfcomm_max_frame 0");
        return -1;
    }
    uint32_t data_space = c->b2h_capacity - c->b2h_event_reserve;
    uint32_t initial = (uint32_t)c->rfcomm_initial_credits * bmgr_frame_cost(c->rfcomm_max_frame);
    if (initial > data_space) {
        BPLAT_LOGE(TAG, "config: %u initial RFCOMM credits x %u bytes (frame size %u + headers) = %u bytes "
                   "exceed the b2h data space %u (capacity %u - event reserve %u): received data could "
                   "not be buffered",
                   c->rfcomm_initial_credits, (unsigned)bmgr_frame_cost(c->rfcomm_max_frame),
                   c->rfcomm_max_frame, (unsigned)initial, (unsigned)data_space,
                   (unsigned)c->b2h_capacity, (unsigned)c->b2h_event_reserve);
        return -1;
    }
    if (c->rfcomm_tx_max_chunk != 0 && c->rfcomm_tx_max_chunk < BRIDGE_RFCOMM_TX_MAX_CHUNK_MIN) {
        BPLAT_LOGE(TAG, "config: rfcomm_tx_max_chunk %u is below the RFCOMM minimum frame size %u (0 = no limit)",
                   c->rfcomm_tx_max_chunk, BRIDGE_RFCOMM_TX_MAX_CHUNK_MIN);
        return -1;
    }
    if (c->handshake_timeout_ms == 0 || c->write_stall_timeout_ms == 0 || c->connect_guard_ms == 0 ||
        c->tx_stall_timeout_ms == 0 || c->pairing_confirm_timeout_ms == 0 || c->rfcomm_close_guard_ms == 0) {
        BPLAT_LOGE(TAG, "config: timeouts must be non-zero");
        return -1;
    }
    /* BRIDGE_PROTOCOL.md §8.4: while reads are paused the host's PINGs cannot
       arrive, so the TX stall must end the pause before the host's liveness
       check (idle timeout) would give up on the bridge. */
    if (c->idle_timeout_s != 0 && (uint64_t)c->tx_stall_timeout_ms >= (uint64_t)c->idle_timeout_s * 1000u) {
        BPLAT_LOGE(TAG, "config: tx_stall_timeout %u ms must be smaller than the idle timeout %u s",
                   (unsigned)c->tx_stall_timeout_ms, c->idle_timeout_s);
        return -1;
    }
    if (c->auth_required) {
        size_t n = c->psk ? strlen(c->psk) : 0;
        if (n == 0 || n > BRIDGE_PSK_MAX) {
            BPLAT_LOGE(TAG, "config: authentication required but PSK is %s",
                       n == 0 ? "missing" : "longer than 128 bytes");
            return -1;
        }
    } else if (c->psk && strlen(c->psk) > BRIDGE_PSK_MAX) {
        BPLAT_LOGE(TAG, "config: PSK longer than 128 bytes");
        return -1;
    }
    if (c->encryption_required && !c->encryption_enable) {
        BPLAT_LOGE(TAG, "config: encryption_required without encryption_enable");
        return -1;
    }
    if (c->encryption_required && !c->auth_required) {
        BPLAT_LOGE(TAG, "config: encryption_required without auth_required (no PSK, no keys: a required "
                   "encryption cannot be provided without authentication)");
        return -1;
    }
    if (c->tcp_port == 0) {
        BPLAT_LOGE(TAG, "config: tcp_port 0");
        return -1;
    }
    if (c->ble_enable &&
        (c->ble_rx_buffer < BRIDGE_BLE_RX_BUFFER_MIN || c->ble_rx_buffer > BRIDGE_BLE_RX_BUFFER_MAX)) {
        BPLAT_LOGE(TAG, "config: ble_rx_buffer %u outside %u..%u", c->ble_rx_buffer, BRIDGE_BLE_RX_BUFFER_MIN,
                   BRIDGE_BLE_RX_BUFFER_MAX);
        return -1;
    }
    return 0;
}

int bridge_init(const bridge_config_t *cfg)
{
    if (s_inited) {
        BPLAT_LOGE(TAG, "bridge_init called twice");
        return -1;
    }
    if (cfg == NULL || bridge_config_validate(cfg) != 0) {
        return -1;
    }

    /* BRIDGE_PROTOCOL.md §14.5: the BLE carrier never runs without
       authentication.  Enforced here, where the carrier is started (the only
       call of blet_init()), so no caller can bypass it; the rest of the
       configuration (TCP) stays valid and runs as configured. */
    bool ble_enable = cfg->ble_enable;
    if (ble_enable && !cfg->auth_required) {
        BPLAT_LOGE(TAG, "BLE carrier NOT started: authentication is disabled (auth_required = false) and "
                   "the BLE carrier never runs without authentication");
        ble_enable = false;
    }

    /* BRIDGE_PROTOCOL.md §4.6: no PSK, no encryption.  "Required" without
       authentication was already rejected by bridge_config_validate() (fail
       closed), so only the optional offer is turned off here. */
    bool enc_enable = cfg->encryption_enable;
    if (enc_enable && !cfg->auth_required) {
        BPLAT_LOGI(TAG, "session encryption off: authentication is disabled (auth_required = false), so there "
                   "is no PSK to derive keys from; sessions are plaintext");
        enc_enable = false;
    }
    bool enc_required = cfg->encryption_required;   /* implies auth_required and enc_enable (validated) */

    memset(&s_cfg, 0, sizeof(s_cfg));
    s_cfg.c = *cfg;
    s_cfg.c.ble_enable = ble_enable;
    s_cfg.c.encryption_enable = enc_enable;
    s_cfg.c.encryption_required = enc_required;
    const char *name = cfg->bridge_name ? cfg->bridge_name : bt_port_get_local_name();
    if (name == NULL) {
        name = "ESP32 Bridge";
    }
    size_t nl = strlen(name);
    if (nl > BRIDGE_NAME_MAX) {
        nl = BRIDGE_NAME_MAX;
    }
    memcpy(s_cfg.name, name, nl);
    s_cfg.name[nl] = '\0';
    s_cfg.name_len = (uint8_t)nl;
    if (cfg->psk) {
        size_t pl = strlen(cfg->psk);
        memcpy(s_cfg.psk, cfg->psk, pl);
        s_cfg.psk_len = (uint8_t)pl;
    }
    /* use s_cfg.psk / s_cfg.name from now on; s_cfg.psk is read only through
       bpair_current_psk() and wiped once a pairing / clear-binding replaced
       it (bridge_link.h).  The caller's cfg->psk string is the platform's. */
    s_cfg.c.psk = NULL;
    s_cfg.c.bridge_name = s_cfg.name;

    memset(&s_link, 0, sizeof(s_link));
    s_link.wake_fd = -1;
    size_t ble_bytes = ble_enable ? BLET_BUF_BYTES(cfg->ble_rx_buffer) : 0;
    uint8_t *b2h = malloc(cfg->b2h_capacity);
    uint8_t *h2b = malloc(cfg->h2b_capacity);
    bcmd_t *cmds = malloc(sizeof(bcmd_t) * cfg->cmd_queue_len);
    uint8_t *conn = malloc(TCPT_BUF_BYTES);
    uint8_t *ble = ble_bytes ? malloc(ble_bytes) : NULL;
    s_link.mutex = bplat_mutex_create();
    s_link.wake_fd = bplat_wake_create();
    if (!b2h || !h2b || !cmds || !conn || (ble_bytes && !ble) || !s_link.mutex || s_link.wake_fd < 0) {
        BPLAT_LOGE(TAG, "bridge_init: out of memory / platform failure");
        free(b2h);
        free(h2b);
        free(cmds);
        free(conn);
        free(ble);
        return -2;   /* mutex / wake fd are not reclaimed: init failure is fatal */
    }
    b2hq_init(&s_link.b2h, b2h, cfg->b2h_capacity);
    bring_init(&s_link.h2b, h2b, cfg->h2b_capacity);
    bcmdq_init(&s_link.cmdq, cmds, cfg->cmd_queue_len);

    bool pairing = bpair_init(&s_link, &s_cfg, bplat_pairing_available());
    bmgr_init(&s_link, &s_cfg);
    tcpt_init(&s_link, &s_cfg, conn);
    /* The BLE carrier registers its service routine here: before the
       bt_port callbacks (the manager calls it) and before any thread runs
       (bridge_link.h: registrations are immutable afterwards). */
    if (ble_enable && blet_init(&s_link, &s_cfg, ble) != 0) {
        BPLAT_LOGE(TAG, "blet_init failed: the BLE carrier is not available (backend built without BLE "
                   "support?); Host sessions only over TCP; releasing the %u byte BLE buffer",
                   (unsigned)ble_bytes);
        free(ble);
        ble = NULL;
        ble_bytes = 0;
    }
    bt_port_set_callbacks(bmgr_callbacks());
    s_inited = true;
    if (pairing) {
        bplat_pairing_state_changed();   /* initial window / bound state for LED, mDNS, BLE flag */
    }

    BPLAT_LOGI(TAG, "bridge initialised: name \"%s\", port %u, auth %s, encryption %s, BLE %s (start result is reported later by the Bluetooth backend), b2h %u (reserve %u), h2b %u, "
               "rfcomm initial credits %u / max frame %u / tx chunk %u%s, %u bytes allocated", s_cfg.name,
               cfg->tcp_port, cfg->auth_required ? "on" : "OFF",
               enc_required ? "required" : enc_enable ? "on request" : "off", blet_started() ? "on" : "off",
               (unsigned)cfg->b2h_capacity, (unsigned)cfg->b2h_event_reserve, (unsigned)cfg->h2b_capacity,
               cfg->rfcomm_initial_credits, cfg->rfcomm_max_frame, cfg->rfcomm_tx_max_chunk,
               cfg->rfcomm_tx_max_chunk ? "" : " (no limit)",
               (unsigned)(cfg->b2h_capacity + cfg->h2b_capacity + sizeof(bcmd_t) * cfg->cmd_queue_len +
                          TCPT_BUF_BYTES + ble_bytes));
    return 0;
}

int bridge_start_network(void)
{
    if (!s_inited || s_net_started) {
        BPLAT_LOGE(TAG, "bridge_start_network: %s", s_inited ? "already started" : "not initialised");
        return -1;
    }
    if (bplat_thread_start("bridge_net", s_cfg.c.net_task_stack, s_cfg.c.net_task_priority,
                           tcpt_thread_main, NULL) != 0) {
        BPLAT_LOGE(TAG, "cannot start the net thread");
        return -1;
    }
    s_net_started = true;
    return 0;
}

/* ------------------------------------------------------------------------ */
/* Host arbitration across carriers (bridge_link.h)                         */
/* ------------------------------------------------------------------------ */

void blink_register_carrier(bridge_link_t *l, unsigned carrier, blink_wake_fn wake)
{
    if (carrier < BLINK_MAX_CARRIERS) {
        l->carrier_wake[carrier] = wake;
    }
}

void blink_register_bt_carrier(bridge_link_t *l, unsigned carrier, blink_service_fn service)
{
    if (carrier < BLINK_MAX_CARRIERS) {
        l->carrier_service[carrier] = service;
        if (service != NULL) {
            l->bt_carriers |= BLINK_BIT(carrier);
        } else {
            l->bt_carriers &= (uint8_t)~BLINK_BIT(carrier);
        }
    }
}

void blink_wake_carriers(bridge_link_t *l, uint8_t mask)
{
    /* BT-thread carriers are never called from here (this may run inside a
       manager callback, or on another thread): mark them and post; the
       manager services them from its run-loop callback (blink_run_services). */
    uint8_t deferred = (uint8_t)(mask & l->bt_carriers);
    if (deferred) {
        blink_lock(l);
        l->service_pending |= deferred;
        blink_unlock(l);
    }
    for (unsigned c = 0; c < BLINK_MAX_CARRIERS; c++) {
        if ((mask & ~deferred & BLINK_BIT(c)) && l->carrier_wake[c] != NULL) {
            l->carrier_wake[c](l);
        }
    }
    if (deferred) {
        bt_port_post();
    }
}

void blink_run_services(bridge_link_t *l)
{
    if (l->bt_carriers == 0) {
        return;   /* TCP only: nothing to do, no extra locking */
    }
    blink_lock(l);
    uint8_t m = l->service_pending;
    l->service_pending = 0;
    blink_unlock(l);
    /* Timers of BT-thread carriers (bt_deadline: BT thread only, no lock). */
    uint64_t now = 0;
    for (unsigned c = 0; c < BLINK_MAX_CARRIERS; c++) {
        if ((l->bt_carriers & BLINK_BIT(c)) && l->bt_deadline[c] != 0) {
            if (now == 0) {
                now = bplat_now_ms();
            }
            if (now >= l->bt_deadline[c]) {
                l->bt_deadline[c] = 0;
                m |= BLINK_BIT(c);
            }
        }
    }
    for (unsigned c = 0; c < BLINK_MAX_CARRIERS; c++) {
        if ((m & BLINK_BIT(c)) && l->carrier_service[c] != NULL) {
            l->carrier_service[c](l);
        }
    }
}

void blink_set_bt_deadline(bridge_link_t *l, unsigned carrier, uint64_t when_ms)
{
    if (carrier < BLINK_MAX_CARRIERS) {
        l->bt_deadline[carrier] = when_ms;
    }
}

uint32_t blink_host_claim(bridge_link_t *l, unsigned carrier, const uint32_t *psk_epoch)
{
    blink_lock(l);
    if (psk_epoch != NULL && l->pair.epoch != *psk_epoch) {
        /* The PSK this session's AUTH was verified against was replaced
           (pairing commit / clear-binding) after the check: refuse. */
        blink_unlock(l);
        return 0;
    }
    if (l->next_gen == 0) {
        l->next_gen = 1;
    }
    uint32_t gen = l->next_gen++;
    if (l->next_gen == 0) {
        l->next_gen = 1;
    }
    uint32_t prev = l->want_gen;
    unsigned prev_carrier = l->want_carrier;
    /* The claim point (bridge_link.h "Claim point"): from this critical
       section on, nothing generation `prev` sends takes effect. */
    l->want_gen = gen;
    l->want_carrier = (uint8_t)carrier;
    blink_unlock(l);
    if (prev != 0 && prev_carrier != carrier && prev_carrier < BLINK_MAX_CARRIERS) {
        blink_wake_carriers(l, BLINK_BIT(prev_carrier));   /* its session ends with SESSION_REPLACED */
    }
    bt_port_post();
    return gen;
}

void blink_host_release(bridge_link_t *l, uint32_t gen)
{
    if (gen == 0) {
        return;
    }
    bool post = false;
    blink_lock(l);
    if (l->want_gen == gen) {
        l->want_gen = 0;
        post = true;
    }
    if (l->kill_gen == gen) {
        l->kill_gen = 0;
    }
    blink_unlock(l);
    if (post) {
        bt_port_post();
    }
}

/* ------------------------------------------------------------------------ */
/* Host pairing (bridge.h; state and logic in bridge_pairing.c)             */
/* ------------------------------------------------------------------------ */

void bridge_pairing_get_state(bridge_pairing_state_t *out)
{
    if (!s_inited) {
        memset(out, 0, sizeof(*out));
        return;
    }
    bpair_get_state(&s_link, out);
}

int bridge_pairing_open_window(uint32_t duration_ms)
{
    return s_inited ? bpair_open_window(&s_link, duration_ms) : -1;
}

void bridge_pairing_close_window(void)
{
    if (s_inited) {
        bpair_close_window(&s_link);
    }
}

int bridge_pairing_clear_binding(const char *new_psk, uint32_t window_ms)
{
    return s_inited ? bpair_clear_binding(&s_link, new_psk, window_ms) : BPAIR_E_INVALID;
}

void bridge_pairing_x25519_done(uint32_t op, int rc, const uint8_t *own_pub, const uint8_t *shared)
{
    if (s_inited) {
        bpair_done(&s_link, op, rc, own_pub, shared);
    }
}

void bridge_get_stats(bridge_stats_t *out)
{
    memset(out, 0, sizeof(*out));
    if (!s_inited) {
        return;
    }
    blink_lock(&s_link);
    out->host_attached = s_link.attached_gen != 0;
    out->session_id = s_link.session_id;
    out->rx_bytes = s_link.rx_bytes;
    out->tx_bytes = s_link.tx_bytes;
    out->dropped_bytes = s_link.dropped_bytes;
    out->b2h_used = b2hq_used(&s_link.b2h);
    out->h2b_used = bring_used(&s_link.h2b);
    out->host_sessions = s_link.host_sessions;
    blink_unlock(&s_link);
}
