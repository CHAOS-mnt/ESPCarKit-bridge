/*
 * app_config.c - Kconfig -> typed configuration (see app_config.h).
 */
#include "app_config.h"

#include <ctype.h>
#include <string.h>

#include "esp_log.h"
#include "sdkconfig.h"

#define TAG "app"

/* Options that only exist while their profile is enabled */
#ifndef CONFIG_BRIDGE_PROFILE_TEST_CHANNEL
#define CONFIG_BRIDGE_PROFILE_TEST_CHANNEL 0
#define CONFIG_BRIDGE_PROFILE_TEST_UUID ""
#define CONFIG_BRIDGE_PROFILE_TEST_NAME ""
#endif
#ifndef CONFIG_BRIDGE_PROFILE_ACCESSORY_CHANNEL
#define CONFIG_BRIDGE_PROFILE_ACCESSORY_CHANNEL 0
#define CONFIG_BRIDGE_PROFILE_ACCESSORY_UUID ""
#define CONFIG_BRIDGE_PROFILE_ACCESSORY_NAME ""
#endif
#ifndef CONFIG_BRIDGE_PROFILE_TEST_ENABLE
#define CONFIG_BRIDGE_PROFILE_TEST_ENABLE 0
#endif
#ifndef CONFIG_BRIDGE_PROFILE_ACCESSORY_ENABLE
#define CONFIG_BRIDGE_PROFILE_ACCESSORY_ENABLE 0
#endif
#ifndef CONFIG_BRIDGE_BT_REQUIRE_MITM
#define CONFIG_BRIDGE_BT_REQUIRE_MITM 0
#endif
#ifndef CONFIG_BRIDGE_BT_CONNECTABLE_AT_BOOT
#define CONFIG_BRIDGE_BT_CONNECTABLE_AT_BOOT 0
#endif
#ifndef CONFIG_BRIDGE_BT_ACL_ALLOW_5SLOT
#define CONFIG_BRIDGE_BT_ACL_ALLOW_5SLOT 0
#endif
#ifndef CONFIG_BRIDGE_BT_ACL_ALLOW_3MBPS
#define CONFIG_BRIDGE_BT_ACL_ALLOW_3MBPS 0
#endif
#ifndef CONFIG_BRIDGE_PAIRING_AUTO_ACCEPT_NO_HOST
#define CONFIG_BRIDGE_PAIRING_AUTO_ACCEPT_NO_HOST 0
#endif
#ifndef CONFIG_BRIDGE_AUTH_DISABLE
#define CONFIG_BRIDGE_AUTH_DISABLE 0
#endif
#ifndef CONFIG_BRIDGE_TCP_ENABLE
#define CONFIG_BRIDGE_TCP_ENABLE 0
#endif
#ifndef CONFIG_BRIDGE_MDNS_ENABLE
#define CONFIG_BRIDGE_MDNS_ENABLE 0
#endif
#ifndef CONFIG_BRIDGE_LOG_PAYLOAD
#define CONFIG_BRIDGE_LOG_PAYLOAD 0
#endif
#ifndef CONFIG_BRIDGE_BLE_ENABLE
#define CONFIG_BRIDGE_BLE_ENABLE 0
#endif
/* Host pairing: all options exist only with BRIDGE_PAIRING_ENABLE (read inside #if below) */
/* No fallbacks for the options that depend on BRIDGE_BLE_ENABLE (PSM, no-channel timeout): they
   are read only inside #if CONFIG_BRIDGE_BLE_ENABLE below, so a build whose sdkconfig.h was not
   regenerated after a Kconfig change fails to compile instead of silently using a default. */

/* "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" (hyphens optional) -> 16 bytes, written order */
static bool parse_uuid128(const char *s, uint8_t out[16])
{
    int nibbles = 0;
    uint8_t acc = 0;
    for (; *s != '\0'; s++) {
        if (*s == '-') {
            continue;
        }
        if (!isxdigit((unsigned char)*s) || nibbles >= 32) {
            return false;
        }
        char c = (char)tolower((unsigned char)*s);
        uint8_t v = (uint8_t)((c >= 'a') ? (c - 'a' + 10) : (c - '0'));
        acc = (uint8_t)((acc << 4) | v);
        if (nibbles & 1) {
            out[nibbles / 2] = acc;
            acc = 0;
        }
        nibbles++;
    }
    return nibbles == 32;
}

static bool load_profile(bt_backend_profile_config_t *p, bool enabled, int channel, const char *uuid,
                         const char *name, const char *label)
{
    memset(p, 0, sizeof(*p));
    p->enabled = enabled;
    if (!enabled) {
        return true;
    }
    p->rfcomm_channel = (uint8_t)channel;
    p->service_name = name;
    if (!parse_uuid128(uuid, p->service_uuid128)) {
        ESP_LOGE(TAG, "%s: invalid service UUID \"%s\"", label, uuid);
        return false;
    }
    return true;
}

bool app_config_load(app_config_t *cfg)
{
    bool ok = true;
    memset(cfg, 0, sizeof(*cfg));

    /* Bluetooth */
    cfg->bt.local_name = CONFIG_BRIDGE_BT_NAME;
    cfg->bt.class_of_device = (uint32_t)CONFIG_BRIDGE_BT_CLASS_OF_DEVICE;
#if defined(CONFIG_BRIDGE_BT_IO_CAP_DISPLAY_ONLY)
    cfg->bt.io_capability = BT_BACKEND_IO_CAP_DISPLAY_ONLY;
#elif defined(CONFIG_BRIDGE_BT_IO_CAP_NO_INPUT_NO_OUTPUT)
    cfg->bt.io_capability = BT_BACKEND_IO_CAP_NO_INPUT_NO_OUTPUT;
#else
    cfg->bt.io_capability = BT_BACKEND_IO_CAP_DISPLAY_YES_NO;
#endif
    cfg->bt.require_mitm = CONFIG_BRIDGE_BT_REQUIRE_MITM;
    cfg->bt.connectable_at_boot = CONFIG_BRIDGE_BT_CONNECTABLE_AT_BOOT;
    cfg->bt.rfcomm_initial_credits = (uint8_t)CONFIG_BRIDGE_RFCOMM_INITIAL_CREDITS;
    cfg->bt.rfcomm_max_frame_size = (uint16_t)CONFIG_BRIDGE_RFCOMM_MAX_FRAME_SIZE;
    cfg->bt.acl_allow_5slot = CONFIG_BRIDGE_BT_ACL_ALLOW_5SLOT;
    cfg->bt.acl_allow_3mbps = CONFIG_BRIDGE_BT_ACL_ALLOW_3MBPS;
#if CONFIG_BRIDGE_PAGE_CLOCK_OFFSET_CACHE   /* a bool that is off is not defined at all */
    cfg->bt.page_use_clock_offset = true;
    cfg->bt.page_clock_offset_max_age_s = (uint32_t)CONFIG_BRIDGE_PAGE_CLOCK_OFFSET_MAX_AGE_S;
#if CONFIG_BRIDGE_PAGE_AB_TEST
    cfg->bt.page_ab_test = true;
#endif
#endif /* else: memset above - cache off, A/B test off, max age unused */
    ok &= load_profile(&cfg->bt.test_profile, CONFIG_BRIDGE_PROFILE_TEST_ENABLE, CONFIG_BRIDGE_PROFILE_TEST_CHANNEL,
                       CONFIG_BRIDGE_PROFILE_TEST_UUID, CONFIG_BRIDGE_PROFILE_TEST_NAME, "test profile");
    ok &= load_profile(&cfg->bt.accessory_profile, CONFIG_BRIDGE_PROFILE_ACCESSORY_ENABLE,
                       CONFIG_BRIDGE_PROFILE_ACCESSORY_CHANNEL, CONFIG_BRIDGE_PROFILE_ACCESSORY_UUID,
                       CONFIG_BRIDGE_PROFILE_ACCESSORY_NAME, "accessory profile");
#if CONFIG_BRIDGE_BLE_ENABLE
    cfg->bt.ble.enabled = true;
    cfg->bt.ble.psm = (uint16_t)CONFIG_BRIDGE_BLE_PSM;
    cfg->bt.ble.no_channel_timeout_s = (uint16_t)CONFIG_BRIDGE_BLE_NO_CHANNEL_TIMEOUT_S;
#endif /* else: memset above - disabled, and the backend ignores the other BLE fields */

    /* Pairing policy */
#if defined(CONFIG_BRIDGE_PAIRING_AT_BOOT_NEVER)
    cfg->pairing.at_boot = APP_PAIRING_AT_BOOT_NEVER;
#elif defined(CONFIG_BRIDGE_PAIRING_AT_BOOT_ALWAYS)
    cfg->pairing.at_boot = APP_PAIRING_AT_BOOT_ALWAYS;
#else
    cfg->pairing.at_boot = APP_PAIRING_AT_BOOT_IF_NO_BONDS;
#endif
    cfg->pairing.duration_s = CONFIG_BRIDGE_PAIRING_DURATION_S;
    cfg->pairing.auto_accept_without_host = CONFIG_BRIDGE_PAIRING_AUTO_ACCEPT_NO_HOST;

    /* Host pairing */
#if CONFIG_BRIDGE_PAIRING_ENABLE
    cfg->host_pair.enabled = true;
    cfg->host_pair.window_s = CONFIG_BRIDGE_PAIR_WINDOW_S;
    cfg->host_pair.auto_open_s = CONFIG_BRIDGE_PAIR_AUTO_OPEN_S;
    cfg->host_pair.long_press_s = CONFIG_BRIDGE_PAIR_LONG_PRESS_S;
    cfg->host_pair.button_gpio = CONFIG_BRIDGE_PAIR_BUTTON_GPIO;
    cfg->host_pair.led_gpio = CONFIG_BRIDGE_PAIR_LED_GPIO;
#if CONFIG_BRIDGE_PAIR_LED_ACTIVE_LOW
    cfg->host_pair.led_active_low = true;
#endif
#else
    cfg->host_pair.button_gpio = -1;   /* memset above: disabled */
    cfg->host_pair.led_gpio = -1;
#endif

    /* Wi-Fi */
    cfg->wifi.ssid = CONFIG_BRIDGE_WIFI_SSID;
    cfg->wifi.password = CONFIG_BRIDGE_WIFI_PASSWORD;
    cfg->wifi.hostname = CONFIG_LWIP_LOCAL_HOSTNAME;
    cfg->wifi.reconnect_min_ms = CONFIG_BRIDGE_WIFI_RECONNECT_MIN_MS;
    cfg->wifi.reconnect_max_ms = CONFIG_BRIDGE_WIFI_RECONNECT_MAX_MS;

    /* Network / Host */
    cfg->net.tcp_enabled = CONFIG_BRIDGE_TCP_ENABLE;
    cfg->net.tcp_port = (uint16_t)CONFIG_BRIDGE_TCP_PORT;
    cfg->net.access_token = CONFIG_BRIDGE_ACCESS_TOKEN;
    cfg->net.log_stored_token = CONFIG_BRIDGE_TOKEN_LOG_AT_BOOT;
    cfg->net.auth_disabled = CONFIG_BRIDGE_AUTH_DISABLE;
#if CONFIG_BRIDGE_ENCRYPTION_ENABLE
    cfg->net.encryption_enabled = true;
#if CONFIG_BRIDGE_ENCRYPTION_REQUIRED   /* a bool that is off is not defined at all */
    cfg->net.encryption_required = true;
#else
    cfg->net.encryption_required = false;
#endif
#else
    cfg->net.encryption_enabled = false;
    cfg->net.encryption_required = false;
#endif
    cfg->net.mdns_enabled = CONFIG_BRIDGE_TCP_ENABLE && CONFIG_BRIDGE_MDNS_ENABLE;
    cfg->net.hostname = CONFIG_LWIP_LOCAL_HOSTNAME;

    /* Buffers */
    cfg->buffers.b2h_size = CONFIG_BRIDGE_B2H_BUFFER_SIZE;
    cfg->buffers.b2h_event_reserve = CONFIG_BRIDGE_B2H_EVENT_RESERVE;
    cfg->buffers.h2b_size = CONFIG_BRIDGE_H2B_BUFFER_SIZE;
    cfg->buffers.rfcomm_tx_max_chunk = CONFIG_BRIDGE_RFCOMM_TX_MAX_CHUNK;
    if (cfg->buffers.b2h_event_reserve >= cfg->buffers.b2h_size) {
        ESP_LOGE(TAG, "B2H event reserve must be smaller than the B2H queue");
        ok = false;
    }
    if (cfg->buffers.rfcomm_tx_max_chunk != 0 && cfg->buffers.rfcomm_tx_max_chunk < 23u) {
        /* bridge_core rejects it too (bridge_config_validate) */
        ESP_LOGE(TAG, "BRIDGE_RFCOMM_TX_MAX_CHUNK (%lu) must be 0 or at least 23 (RFCOMM minimum frame size)",
                 (unsigned long)cfg->buffers.rfcomm_tx_max_chunk);
        ok = false;
    }

    /* Timeouts */
    cfg->timeouts.idle_s = CONFIG_BRIDGE_IDLE_TIMEOUT_S;
    cfg->timeouts.handshake_s = CONFIG_BRIDGE_HANDSHAKE_TIMEOUT_S;
    cfg->timeouts.host_write_stall_s = CONFIG_BRIDGE_HOST_WRITE_STALL_TIMEOUT_S;
    cfg->timeouts.tx_stall_s = CONFIG_BRIDGE_TX_STALL_TIMEOUT_S;
    cfg->timeouts.connect_s = CONFIG_BRIDGE_CONNECT_TIMEOUT_S;
    cfg->timeouts.pairing_reply_s = CONFIG_BRIDGE_PAIRING_REPLY_TIMEOUT_S;

    /* Diagnostics */
    cfg->diag.level_bt = CONFIG_BRIDGE_LOG_LEVEL_BT;
    cfg->diag.level_net = CONFIG_BRIDGE_LOG_LEVEL_NET;
    cfg->diag.level_app = CONFIG_BRIDGE_LOG_LEVEL_APP;
    cfg->diag.log_payload = CONFIG_BRIDGE_LOG_PAYLOAD;
    cfg->diag.stats_period_s = CONFIG_BRIDGE_STATS_PERIOD_S;

    /* Combinations bridge_core's validation rejects (bridge.c, bridge_config_validate()). Reported
       here with the menuconfig option names; they do not make the configuration invalid. */
    if (cfg->timeouts.idle_s != 0 && (uint64_t)cfg->timeouts.tx_stall_s * 1000u >= (uint64_t)cfg->timeouts.idle_s * 1000u) {
        ESP_LOGE(TAG, "BRIDGE_TX_STALL_TIMEOUT_S (%lu s) must be smaller than BRIDGE_IDLE_TIMEOUT_S (%lu s) "
                      "unless that is 0; bridge start-up will clamp it to %lu ms",
                 (unsigned long)cfg->timeouts.tx_stall_s, (unsigned long)cfg->timeouts.idle_s,
                 (unsigned long)(cfg->timeouts.idle_s * 1000u - 1u));
    }
    if (cfg->buffers.b2h_event_reserve < cfg->buffers.b2h_size) {
        uint32_t data_space = (uint32_t)(cfg->buffers.b2h_size - cfg->buffers.b2h_event_reserve);
        uint32_t initial = (uint32_t)cfg->bt.rfcomm_initial_credits * (8u + cfg->bt.rfcomm_max_frame_size);
        if (initial > data_space) {
            ESP_LOGE(TAG, "BRIDGE_RFCOMM_INITIAL_CREDITS (%u) x (8 + BRIDGE_RFCOMM_MAX_FRAME_SIZE %u) = %lu bytes "
                          "exceeds BRIDGE_B2H_BUFFER_SIZE (%lu) - BRIDGE_B2H_EVENT_RESERVE (%lu) = %lu bytes; "
                          "bridge start-up will be rejected",
                     cfg->bt.rfcomm_initial_credits, cfg->bt.rfcomm_max_frame_size, (unsigned long)initial,
                     (unsigned long)cfg->buffers.b2h_size, (unsigned long)cfg->buffers.b2h_event_reserve,
                     (unsigned long)data_space);
        }
    }

    return ok;
}

void app_config_apply_log_levels(const app_config_t *cfg)
{
    /* Tags as defined in the sources: components/bluetooth/src/bt_internal.h; network:
       wifi_manager.c, bridge_mdns.c; bridge_core: tcp_transport.c ("tcp"), bridge.c and
       bridge_manager.c ("bridge"), bridge_pairing.c ("pair"); platform_esp: platform_esp.c ("bplat"),
       platform_token.c ("token"), platform_pairing.c ("hpair"). */
    static const char *const bt_tags[] = { "bt_ctrl", "bt_gap", "bt_bond", "bt_sdp", "bt_rfcomm", "bt_le" };
    static const char *const net_tags[] = { "wifi", "mdns", "tcp", "ble" };   /* "ble": Host carrier, like "tcp" */
    static const char *const app_tags[] = { "app", "echo", "bridge", "bplat", "pair", "hpair" };
    for (size_t i = 0; i < sizeof(bt_tags) / sizeof(bt_tags[0]); i++) {
        esp_log_level_set(bt_tags[i], (esp_log_level_t)cfg->diag.level_bt);
    }
    for (size_t i = 0; i < sizeof(net_tags) / sizeof(net_tags[0]); i++) {
        esp_log_level_set(net_tags[i], (esp_log_level_t)cfg->diag.level_net);
    }
    for (size_t i = 0; i < sizeof(app_tags) / sizeof(app_tags[0]); i++) {
        esp_log_level_set(app_tags[i], (esp_log_level_t)cfg->diag.level_app);
    }
    /* "token" follows the application level but never goes below WARN: the access token
       is printed at WARN level and would otherwise be lost. */
    int token_level = cfg->diag.level_app;
    if (token_level < (int)ESP_LOG_WARN) {
        token_level = (int)ESP_LOG_WARN;
    }
    esp_log_level_set("token", (esp_log_level_t)token_level);
}

void app_config_log_summary(const app_config_t *cfg)
{
    static const char *const pairing_names[] = { "never", "if no bonds", "always" };
    ESP_LOGI(TAG, "Bluetooth: name \"%s\", CoD 0x%06lx, io cap %d, MITM required %d, initial credits %u, max frame %u, "
                  "ACL 5-slot %d, ACL 3 Mb/s %d",
             cfg->bt.local_name, (unsigned long)cfg->bt.class_of_device, (int)cfg->bt.io_capability,
             cfg->bt.require_mitm ? 1 : 0, cfg->bt.rfcomm_initial_credits, cfg->bt.rfcomm_max_frame_size,
             cfg->bt.acl_allow_5slot ? 1 : 0, cfg->bt.acl_allow_3mbps ? 1 : 0);
    ESP_LOGI(TAG, "profiles: test %s (channel %u), accessory %s (channel %u)",
             cfg->bt.test_profile.enabled ? "on" : "off", cfg->bt.test_profile.rfcomm_channel,
             cfg->bt.accessory_profile.enabled ? "on" : "off", cfg->bt.accessory_profile.rfcomm_channel);
    if (cfg->bt.ble.enabled) {
        ESP_LOGI(TAG, "BLE carrier: PSM 0x%04x", cfg->bt.ble.psm);
    }
    ESP_LOGI(TAG, "Host carriers: BLE %s, TCP %s (development)", cfg->bt.ble.enabled ? "on" : "off",
             cfg->net.tcp_enabled ? "on" : "off");
    ESP_LOGI(TAG, "pairing at boot: %s, %lu s, auto-accept without Host %d", pairing_names[cfg->pairing.at_boot],
             (unsigned long)cfg->pairing.duration_s, cfg->pairing.auto_accept_without_host ? 1 : 0);
    if (cfg->host_pair.enabled) {
        ESP_LOGI(TAG, "Host pairing: on (unless a token is configured), window %lu s, unbound auto-open %lu s, "
                      "long press %lu s, button GPIO %d, LED GPIO %d%s",
                 (unsigned long)cfg->host_pair.window_s, (unsigned long)cfg->host_pair.auto_open_s,
                 (unsigned long)cfg->host_pair.long_press_s, cfg->host_pair.button_gpio, cfg->host_pair.led_gpio,
                 cfg->host_pair.led_active_low ? " (active low)" : "");
    }
    ESP_LOGI(TAG, "session encryption: %s", !cfg->net.encryption_enabled ? "off"
                                            : cfg->net.encryption_required ? "required" : "on");
    if (cfg->net.tcp_enabled) {
        ESP_LOGI(TAG, "Wi-Fi: SSID \"%s\", password %s; TCP port %u, mDNS %s", cfg->wifi.ssid,
                 cfg->wifi.password[0] ? "set" : "empty", cfg->net.tcp_port, cfg->net.mdns_enabled ? "on" : "off");
    }
    ESP_LOGI(TAG, "Host auth %s, token %s", cfg->net.auth_disabled ? "DISABLED" : "required",
             cfg->net.access_token[0] ? "configured" : "not configured");
}
