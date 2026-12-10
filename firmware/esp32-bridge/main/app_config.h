/*
 * app_config.h - typed view of the project configuration (main/Kconfig.projbuild).
 *
 * The components never read the project's Kconfig options themselves; they get these structs.
 * (Exceptions, decided at build time: btstack_config.h maps BRIDGE_BTSTACK_LOG_INFO to BTstack's
 * log switch and enables BTstack's LE credit-based L2CAP only with BRIDGE_BLE_ENABLE, and the
 * network component links mDNS only with BRIDGE_MDNS_ENABLE.)
 */
#ifndef APP_CONFIG_H
#define APP_CONFIG_H

#include <stdbool.h>
#include <stdint.h>

#include "bt_backend.h"
#include "wifi_manager.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    APP_PAIRING_AT_BOOT_NEVER = 0,
    APP_PAIRING_AT_BOOT_IF_NO_BONDS,
    APP_PAIRING_AT_BOOT_ALWAYS,
} app_pairing_at_boot_t;

typedef struct {
    app_pairing_at_boot_t at_boot;
    uint32_t duration_s;            /* 0 = until turned off */
    bool auto_accept_without_host;  /* confirm pairing automatically when no Host can */
} app_pairing_policy_t;

typedef struct {
    bool tcp_enabled;               /* CONFIG_BRIDGE_TCP_ENABLE: optional development carrier (Wi-Fi + TCP + mDNS) */
    uint16_t tcp_port;
    const char *access_token;       /* "" = generate on first boot (bridge mode) */
    bool log_stored_token;          /* log a token loaded from NVS at every boot */
    bool auth_disabled;
    bool encryption_enabled;        /* CONFIG_BRIDGE_ENCRYPTION_ENABLE (never with auth disabled) */
    bool encryption_required;       /* CONFIG_BRIDGE_ENCRYPTION_REQUIRED */
    bool mdns_enabled;
    const char *hostname;
} app_net_config_t;

typedef struct {
    uint32_t b2h_size;
    uint32_t b2h_event_reserve;
    uint32_t h2b_size;
    uint32_t rfcomm_tx_max_chunk;   /* bytes per RFCOMM frame sent by the bridge; 0 = up to the MTU */
} app_buffer_config_t;

typedef struct {
    uint32_t idle_s;
    uint32_t handshake_s;
    uint32_t host_write_stall_s;
    uint32_t tx_stall_s;
    uint32_t connect_s;
    uint32_t pairing_reply_s;
} app_timeout_config_t;

typedef struct {
    int level_bt;                   /* esp_log_level_t values */
    int level_net;
    int level_app;
    bool log_payload;
    uint32_t stats_period_s;        /* 0 = off */
} app_diag_config_t;

/* Host pairing (docs/BRIDGE_PROTOCOL.md 4.5) - not the Bluetooth pairing above */
typedef struct {
    bool enabled;                   /* CONFIG_BRIDGE_PAIRING_ENABLE */
    uint32_t window_s;              /* short press */
    uint32_t auto_open_s;           /* unbound bridge at boot; 0 = never */
    uint32_t long_press_s;
    int button_gpio;                /* -1 = none */
    int led_gpio;                   /* -1 = none */
    bool led_active_low;
} app_host_pair_config_t;

typedef struct {
    bt_backend_config_t bt;
    app_pairing_policy_t pairing;
    app_host_pair_config_t host_pair;
    wifi_manager_config_t wifi;
    app_net_config_t net;
    app_buffer_config_t buffers;
    app_timeout_config_t timeouts;
    app_diag_config_t diag;
} app_config_t;

/* Fill cfg from Kconfig. Returns false (and logs why) if a value is invalid. */
bool app_config_load(app_config_t *cfg);

/* Apply the per-module log levels (esp_log_level_set for every module tag). */
void app_config_apply_log_levels(const app_config_t *cfg);

/* Log the configuration (never the Wi-Fi password or the access token). */
void app_config_log_summary(const app_config_t *cfg);

#ifdef __cplusplus
}
#endif

#endif /* APP_CONFIG_H */
