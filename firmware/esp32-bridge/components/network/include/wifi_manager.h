/*
 * wifi_manager.h - Wi-Fi station: credentials from the build configuration, DHCP, automatic
 * reconnect with exponential back-off, state / RSSI accessors.
 *
 * Credentials are never written to NVS (the driver runs with WIFI_STORAGE_RAM).
 * The accessors are thread-safe.
 */
#ifndef WIFI_MANAGER_H
#define WIFI_MANAGER_H

#include <stdbool.h>
#include <stdint.h>

#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    WIFI_MGR_STATE_OFF = 0,          /* not started */
    WIFI_MGR_STATE_NOT_CONFIGURED,   /* no SSID configured: Wi-Fi stays off */
    WIFI_MGR_STATE_CONNECTING,       /* associating / waiting for DHCP */
    WIFI_MGR_STATE_CONNECTED,        /* associated and got an IPv4 address */
    WIFI_MGR_STATE_DISCONNECTED,     /* link lost, reconnect scheduled */
} wifi_mgr_state_t;

typedef struct {
    const char *ssid;                /* empty: Wi-Fi is not started */
    const char *password;            /* empty: open network */
    const char *hostname;            /* DHCP host name, NULL = lwIP default */
    uint32_t reconnect_min_ms;       /* first retry delay; doubles per failure */
    uint32_t reconnect_max_ms;       /* back-off cap */
} wifi_manager_config_t;

/* Initialise esp_netif / the default event loop / the Wi-Fi driver and start connecting.
 * Requires NVS to be initialised (PHY calibration data). Returns ESP_OK also when no SSID is
 * configured (state NOT_CONFIGURED). */
esp_err_t wifi_manager_start(const wifi_manager_config_t *cfg);

wifi_mgr_state_t wifi_manager_get_state(void);
const char *wifi_manager_state_name(wifi_mgr_state_t state);

/* RSSI of the current AP in dBm, 0 if not connected. */
int8_t wifi_manager_get_rssi(void);

/* Current IPv4 address in network byte order (esp_ip4_addr_t.addr), 0 if none. */
uint32_t wifi_manager_get_ip4(void);

#ifdef __cplusplus
}
#endif

#endif /* WIFI_MANAGER_H */
