/*
 * bridge_app.c - start-up of the bridge application mode (see bridge_app.h).
 *
 * Host carriers: BLE (CONFIG_BRIDGE_BLE_ENABLE) is the product carrier. The TCP carrier (Wi-Fi
 * station + TCP server + mDNS, CONFIG_BRIDGE_TCP_ENABLE) is an optional development / testing
 * carrier, off by default; with it off no Wi-Fi driver, netif or mDNS is ever initialised.
 *
 * Order (each step depends on the ones before it):
 *   1. NVS                    - done by main.c before calling bridge_app_run().
 *   2. eventfd VFS            - bridge_init() needs it for the wake fd; registering it here
 *                               makes a failure visible at a known point.
 *   3. access token (PSK)     - configured, stored in NVS, or generated once. Runs BEFORE
 *                               Wi-Fi / Bluetooth: generation enables the internal entropy
 *                               source, which must be off again before the RF starts
 *                               (platform_esp.h).
 *   4. Wi-Fi                  - only with the TCP carrier enabled and an SSID; starts the RF subsystem.
 *   4b. Host pairing support  - (CONFIG_BRIDGE_PAIRING_ENABLE) bound mark from NVS, X25519 worker
 *                               + self-test, button, LED (platform_pairing_init). Before step 5:
 *                               bridge_init() asks bplat_pairing_available(), and the worker and
 *                               button exist before any Host can connect.
 *   5. bridge_config / init   - registers the bt_port callbacks; bridge.h requires this before
 *                               the Bluetooth stack can deliver callbacks. Afterwards the pairing
 *                               UI is refreshed (window auto-opened by bridge_init -> LED) and the
 *                               BLE info flags provider is installed (BRIDGE_PROTOCOL.md 14.2).
 *   6. Bluetooth backend      - bt_backend_init() powers the controller on.
 *   7. TCP service, mDNS      - only with the TCP carrier; the net thread. mDNS starts with the current "pair" value and the
 *                               pairing UI pushes every later change (platform_pairing_refresh()
 *                               after the start closes the gap; changes before it are no-ops).
 *   8. BTstack run loop       - this task becomes the BT thread.
 * The BLE carrier is part of step 5: bridge_init() registers it and calls bt_le_port_start(),
 * which takes effect in step 6. It runs on the BT thread and does not need the net thread.
 *
 * Without the TCP carrier (the default), or without Wi-Fi (no SSID, or the Wi-Fi start failed) the
 * TCP service is never started and Host sessions run over BLE only (same access token). Without
 * a Host carrier no token is fetched. Without an access token neither the TCP service nor the BLE
 * carrier is started.
 * Bluetooth Classic always comes up so the device stays reachable for pairing and the log stays
 * useful. No Host carrier ever runs without authentication unless CONFIG_BRIDGE_AUTH_DISABLE is
 * set explicitly.
 */
#include "bridge_app.h"

#include <stddef.h>
#include <stdint.h>

#include "esp_err.h"
#include "esp_log.h"

#include "bridge.h"
#include "bridge_mdns.h"
#include "bt_backend.h"
#include "platform_esp.h"
#include "wifi_manager.h"

#define TAG "app"

/* bridge_core accepts PSKs up to 128 bytes; platform_esp.h: cap = 129 covers every token. */
#define TOKEN_BUF_LEN 129

static void wipe(char *buf, size_t len)
{
    volatile char *p = buf;
    while (len-- > 0) {
        *p++ = '\0';
    }
}

/* BLE bridge-info characteristic: trailing flags byte (BRIDGE_PROTOCOL.md 14.2), bit0 = PAIRING_OPEN.
   BT thread, at read time. Installed only when pairing is supported (fixed after bridge_init), so
   the value length never changes at run time. */
static int ble_info_flags(void)
{
    bridge_pairing_state_t st;
    bridge_pairing_get_state(&st);
    if (!st.supported) {
        return -1;
    }
    return st.window_open ? 0x01 : 0x00;
}

/* Step 4b. Returns true if the pairing support is up (bridge_init still decides "supported");
   *bound = the bound mark for this token. */
static bool start_host_pairing(const app_config_t *cfg, const char *token, bool *bound)
{
    *bound = true;
    if (!cfg->host_pair.enabled) {
        return false;
    }
    if (cfg->net.access_token != NULL && cfg->net.access_token[0] != '\0') {
        /* A build-time token counts as bound and cannot be replaced at run time (the next boot would
           bring it back): no pairing. */
        ESP_LOGW(TAG, "Host pairing OFF: the access token is configured at build time (CONFIG_BRIDGE_ACCESS_TOKEN)");
        return false;
    }
    *bound = platform_token_is_bound(token);
    uint32_t auto_open_ms = cfg->host_pair.auto_open_s * 1000u;
    platform_pairing_config_t pc = {
        .button_gpio = cfg->host_pair.button_gpio,
        .led_gpio = cfg->host_pair.led_gpio,
        .led_active_low = cfg->host_pair.led_active_low,
        .window_ms = cfg->host_pair.window_s * 1000u,
        .long_press_ms = cfg->host_pair.long_press_s * 1000u,
        .clear_window_ms = auto_open_ms != 0 ? auto_open_ms : cfg->host_pair.window_s * 1000u,
    };
    esp_err_t err = platform_pairing_init(&pc);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Host pairing support not started (%s): pairing OFF", esp_err_to_name(err));
        *bound = true;
        return false;
    }
    ESP_LOGI(TAG, "Host pairing: bridge %s", *bound ? "bound" : "NOT bound (no Host has authenticated yet)");
    return true;
}

static uint8_t boot_pairing(app_pairing_at_boot_t at_boot)
{
    switch (at_boot) {
    case APP_PAIRING_AT_BOOT_NEVER:
        return BRIDGE_BOOT_PAIRING_NEVER;
    case APP_PAIRING_AT_BOOT_ALWAYS:
        return BRIDGE_BOOT_PAIRING_ALWAYS;
    case APP_PAIRING_AT_BOOT_IF_NO_BONDS:
    default:
        return BRIDGE_BOOT_PAIRING_IF_NO_BONDS;
    }
}

/* Kconfig (via app_config) -> bridge_config_t. Fields without a Kconfig option keep the
 * bridge_core defaults (bridge_config_set_defaults). */
static void fill_bridge_config(const app_config_t *cfg, const char *psk, bridge_config_t *bc)
{
    bridge_config_set_defaults(bc);

    /* TCP server */
    bc->tcp_port = cfg->net.tcp_port;
    bc->auth_required = !cfg->net.auth_disabled;
    bc->psk = psk;
    bc->idle_timeout_s = (uint16_t)cfg->timeouts.idle_s;                 /* Kconfig range 0..3600 */
    bc->handshake_timeout_ms = cfg->timeouts.handshake_s * 1000u;
    bc->write_stall_timeout_ms = cfg->timeouts.host_write_stall_s * 1000u;

    /* Buffers */
    bc->b2h_capacity = cfg->buffers.b2h_size;
    bc->b2h_event_reserve = cfg->buffers.b2h_event_reserve;
    bc->h2b_capacity = cfg->buffers.h2b_size;

    /* RFCOMM channel parameters: the very values handed to bt_backend_init() */
    bc->rfcomm_initial_credits = cfg->bt.rfcomm_initial_credits;
    bc->rfcomm_max_frame = cfg->bt.rfcomm_max_frame_size;
    /* transmit-only limit (bridge.h); Kconfig range 0..1012 */
    bc->rfcomm_tx_max_chunk = (uint16_t)cfg->buffers.rfcomm_tx_max_chunk;

    /* Bluetooth policy */
    bc->connect_guard_ms = cfg->timeouts.connect_s * 1000u;
    bc->tx_stall_timeout_ms = cfg->timeouts.tx_stall_s * 1000u;
    if (bc->idle_timeout_s != 0 && bc->tx_stall_timeout_ms >= (uint32_t)bc->idle_timeout_s * 1000u) {
        /* bridge_core requires tx stall < idle timeout; app_config_load() already logged the options */
        uint32_t clamped = (uint32_t)bc->idle_timeout_s * 1000u - 1u;
        ESP_LOGW(TAG, "TX stall timeout %lu ms is not smaller than the idle timeout; using %lu ms",
                 (unsigned long)bc->tx_stall_timeout_ms, (unsigned long)clamped);
        bc->tx_stall_timeout_ms = clamped;
    }
    bc->pairing_confirm_timeout_ms = cfg->timeouts.pairing_reply_s * 1000u;
    bc->stats_log_interval_ms = cfg->diag.stats_period_s * 1000u;
    bc->boot_pairing = boot_pairing(cfg->pairing.at_boot);
    bc->boot_pairing_timeout_s = (uint16_t)cfg->pairing.duration_s;      /* Kconfig range 0..3600 */
    /* same option as the backend's initial page scan state; bridge_core re-applies it whenever
       the controller comes up, so the two must agree */
    bc->boot_connectable = cfg->bt.connectable_at_boot;
    bc->nohost_policy = cfg->pairing.auto_accept_without_host ? BRIDGE_NOHOST_ACCEPT_IN_PAIRING_MODE
                                                               : BRIDGE_NOHOST_REJECT;

    /* BLE carrier: the same option that enables it in the backend (bt_backend_ble_config_t) */
    bc->ble_enable = cfg->bt.ble.enabled;

    /* Identity. bt_port_get_local_name() is still empty before bt_backend_init(), so the name
       comes from the configuration (a "00:00:00:00:00:00" placeholder is not expanded here). */
    bc->bridge_name = cfg->bt.local_name;
}

/* Step 4: Wi-Fi (TCP carrier only). Returns true if the station was started (association may
   still be pending). */
static bool start_wifi(const app_config_t *cfg)
{
    esp_err_t err = wifi_manager_start(&cfg->wifi);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Wi-Fi start failed: %s - the TCP service is NOT started", esp_err_to_name(err));
        return false;
    }
    if (wifi_manager_get_state() == WIFI_MGR_STATE_NOT_CONFIGURED) {
        ESP_LOGE(TAG, "TCP carrier enabled but no Wi-Fi SSID configured (menuconfig -> ESP32 Bluetooth Bridge -> "
                      "Wi-Fi / TCP carrier): the TCP service is NOT started");
        return false;
    }
    return true;
}

void bridge_app_run(const app_config_t *cfg)
{
    ESP_LOGI(TAG, "application mode: bridge (RFCOMM <-> Host over %s)",
             cfg->bt.ble.enabled ? (cfg->net.tcp_enabled ? "BLE and TCP" : "BLE")
                                 : (cfg->net.tcp_enabled ? "TCP" : "no Host carrier"));

    /* 2. eventfd VFS */
    esp_err_t err = platform_esp_eventfd_init();
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "eventfd VFS registration failed: %s (the bridge needs it for its wake fd)",
                 esp_err_to_name(err));
        return;
    }

    /* 3. Access token - before Wi-Fi / Bluetooth (see the header comment). Only worth getting
       when a Host carrier will run: TCP (an SSID is configured) or BLE. */
    char token[TOKEN_BUF_LEN];
    token[0] = '\0';
    const char *psk = NULL;
    bool want_network = cfg->net.tcp_enabled && (cfg->wifi.ssid != NULL && cfg->wifi.ssid[0] != '\0');
    bool ble = cfg->bt.ble.enabled;
    if (ble && cfg->net.auth_disabled) {
        /* docs/BRIDGE_PROTOCOL.md 14.5. Kconfig already forbids the combination (BRIDGE_BLE_ENABLE
           depends on !BRIDGE_AUTH_DISABLE); bridge_init() refuses it too. TCP is unaffected. */
        ESP_LOGE(TAG, "BLE carrier NOT started: Host authentication is disabled (CONFIG_BRIDGE_AUTH_DISABLE) "
                      "and the BLE carrier never runs without authentication");
        ble = false;
    }
    if ((want_network || ble) && !cfg->net.auth_disabled) {
        err = platform_token_get(cfg->net.access_token, cfg->net.log_stored_token, token, sizeof(token));
        if (err != ESP_OK) {
            ESP_LOGE(TAG, "no access token (%s): neither the TCP service nor the BLE carrier is started (they "
                          "never run without authentication); starting Bluetooth Classic only",
                     esp_err_to_name(err));
            want_network = false;
            ble = false;
        } else {
            psk = token;
        }
    }

    /* 4. Wi-Fi (RF subsystem) */
    bool network = false;
    if (!cfg->net.tcp_enabled) {
        ESP_LOGI(TAG, "TCP carrier disabled (BLE only)");
    } else {
        network = start_wifi(cfg) && want_network;
    }
    if ((network || ble) && cfg->net.auth_disabled) {
        ESP_LOGW(TAG, "INSECURE: Host authentication is disabled (CONFIG_BRIDGE_AUTH_DISABLE) - "
                      "any client on the network or in BLE range can use the bridge");
    }
    if (!network && !ble) {
        wipe(token, sizeof(token));
        psk = NULL;
    }

    /* 4b. Host pairing support: only with a Host carrier and an access token (auth required) */
    bool pairing_bound = true;
    bool pairing = (psk != NULL) && start_host_pairing(cfg, token, &pairing_bound);

    /* 5. Bridge configuration */
    bridge_config_t bc;
    fill_bridge_config(cfg, psk, &bc);
    bc.ble_enable = ble;
    bc.pairing_enable = pairing;
    bc.encryption_enable = cfg->net.encryption_enabled;
    bc.encryption_required = cfg->net.encryption_required;
    if (bc.encryption_enable && (network || ble) && !platform_aead_selftest()) {
        /* Never offer a cipher that does not work. A required encryption stays required while the
           enable flag goes off: bridge_config_validate() then rejects the configuration below and no
           Host service starts (fail closed: no plaintext service where encryption is required). */
        ESP_LOGE(TAG, "session encryption DISABLED: the ChaCha20-Poly1305 self-test failed%s",
                 bc.encryption_required ? "; it is required, so no Host service will start" : "");
        bc.encryption_enable = false;
    }
    bc.pairing_bound = pairing_bound;
    bc.pairing_auto_open_ms = cfg->host_pair.auto_open_s * 1000u;
    if (!network && !ble) {
        /* No Host carrier at all: neither the TCP server nor the BLE carrier is ever started, so
           there is nothing to authenticate. Authentication is relaxed only here, and
           bridge_start_network() is not called below. */
        bc.auth_required = false;
        bc.psk = NULL;
        bc.encryption_enable = false;     /* no session ever exists: nothing to encrypt, nothing to require */
        bc.encryption_required = false;
    }
    if (bridge_config_validate(&bc) != 0) {
        wipe(token, sizeof(token));
        ESP_LOGE(TAG, "bridge configuration rejected (reason logged above with tag \"bridge\"); "
                      "fix it in menuconfig -> ESP32 Bluetooth Bridge");
        return;
    }
    int rc = bridge_init(&bc);
    wipe(token, sizeof(token)); /* bridge_init() keeps its own copy */
    if (rc != 0) {
        ESP_LOGE(TAG, "bridge_init failed (%d: %s)", rc,
                 rc == -2 ? "out of memory / platform failure" : "invalid configuration");
        return;
    }
    bridge_pairing_state_t pst;
    bridge_pairing_get_state(&pst);   /* supported: pairing && self-test passed (fixed from now on) */
    if (pst.supported) {
        platform_pairing_refresh();   /* LED for a window bridge_init opened (unbound bridge) */
        bt_backend_le_set_info_flags_provider(ble_info_flags);
    }

    /* 6. Bluetooth backend (powers the controller on; bridge callbacks already registered). The
       backend's BLE part follows the carrier decision above: when the carrier does not run (no
       token, authentication disabled) nothing LE is set up (no Security Manager, no GATT). */
    bt_backend_config_t btc = cfg->bt;
    btc.ble.enabled = ble;
    if (!bt_backend_init(&btc)) {
        ESP_LOGE(TAG, "Bluetooth initialisation failed");
        return;
    }

    /* 7. TCP service and mDNS */
    if (network) {
        if (bridge_start_network() != 0) {
            ESP_LOGE(TAG, "the TCP service could not be started; Bluetooth keeps running");
        } else {
            ESP_LOGI(TAG, "TCP service started on port %u (auth %s)", cfg->net.tcp_port,
                     bc.auth_required ? "required" : "DISABLED");
            if (cfg->net.mdns_enabled) {
                int pair_txt = -1;
                if (pst.supported) {
                    bridge_pairing_get_state(&pst);
                    pair_txt = pst.window_open ? 1 : 0;
                }
                err = bridge_mdns_start(cfg->net.hostname, cfg->bt.local_name, cfg->net.tcp_port, pair_txt);
                if (err != ESP_OK) {
                    ESP_LOGW(TAG, "mDNS not started: %s", esp_err_to_name(err));
                } else if (pair_txt >= 0) {
                    platform_pairing_refresh();   /* a change between the read above and the start */
                }
            }
        }
    } else if (ble) {
        ESP_LOGI(TAG, "no TCP service, no mDNS: Host sessions over BLE only");
    } else {
        ESP_LOGW(TAG, "running Bluetooth Classic only: no Host carrier (no TCP service, no mDNS, no BLE) - "
                      "no Host can connect");
    }

    /* 8. BTstack run loop: this task is the BT thread from here on */
    bt_backend_run();
}
