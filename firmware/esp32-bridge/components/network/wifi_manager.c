/*
 * wifi_manager.c - see wifi_manager.h.
 *
 * Coexistence: the original ESP32 shares one 2.4 GHz radio between Wi-Fi and Bluetooth
 * (software coexistence, CONFIG_ESP_COEX_SW_COEXIST_ENABLE). The station uses modem sleep
 * WIFI_PS_MIN_MODEM - the driver default (esp_wifi.h, esp_wifi_set_ps: "Default power save type
 * is WIFI_PS_MIN_MODEM"), set explicitly as ESP-IDF's Wi-Fi/Bluetooth coexistence example does
 * ("esp_wifi_set_ps(WIFI_PS_MIN_MODEM); //must call this",
 * examples/bluetooth/esp_ble_mesh/wifi_coexist/main/cmd_wifi.c). Under coexistence Wi-Fi is only
 * active in its time slices anyway (docs/en/api-guides/wifi.rst, "Modem-sleep").
 */
#include "wifi_manager.h"

#include <ctype.h>
#include <stdatomic.h>
#include <string.h>

#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"

#define TAG "wifi"

static wifi_manager_config_t s_cfg;
static esp_netif_t *s_netif;
static esp_timer_handle_t s_retry_timer;
static portMUX_TYPE s_lock = portMUX_INITIALIZER_UNLOCKED;
static uint32_t s_backoff_ms;
static uint32_t s_attempt;
static atomic_int s_state = WIFI_MGR_STATE_OFF;
static atomic_uint_least32_t s_ip4;

static void set_state(wifi_mgr_state_t st)
{
    atomic_store(&s_state, (int)st);
}

wifi_mgr_state_t wifi_manager_get_state(void)
{
    return (wifi_mgr_state_t)atomic_load(&s_state);
}

const char *wifi_manager_state_name(wifi_mgr_state_t state)
{
    switch (state) {
    case WIFI_MGR_STATE_OFF: return "off";
    case WIFI_MGR_STATE_NOT_CONFIGURED: return "not configured";
    case WIFI_MGR_STATE_CONNECTING: return "connecting";
    case WIFI_MGR_STATE_CONNECTED: return "connected";
    case WIFI_MGR_STATE_DISCONNECTED: return "disconnected";
    default: return "?";
    }
}

int8_t wifi_manager_get_rssi(void)
{
    if (wifi_manager_get_state() != WIFI_MGR_STATE_CONNECTED) {
        return 0;
    }
    int rssi = 0;
    if (esp_wifi_sta_get_rssi(&rssi) != ESP_OK) {
        return 0;
    }
    if (rssi < -128) {
        rssi = -128;
    } else if (rssi > 127) {
        rssi = 127;
    }
    return (int8_t)rssi;
}

uint32_t wifi_manager_get_ip4(void)
{
    return (uint32_t)atomic_load(&s_ip4);
}

/* Event task and esp_timer task both get here. */
static void schedule_retry(void)
{
    portENTER_CRITICAL(&s_lock);
    uint32_t delay = s_backoff_ms;
    uint32_t next = s_backoff_ms * 2u;
    s_backoff_ms = (next > s_cfg.reconnect_max_ms || next < s_backoff_ms) ? s_cfg.reconnect_max_ms : next;
    portEXIT_CRITICAL(&s_lock);

    (void)esp_timer_stop(s_retry_timer); /* ESP_ERR_INVALID_STATE if not running */
    esp_err_t err = esp_timer_start_once(s_retry_timer, (uint64_t)delay * 1000u);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "esp_timer_start_once: %s", esp_err_to_name(err));
        return;
    }
    ESP_LOGI(TAG, "reconnect in %lu ms", (unsigned long)delay);
}

static void retry_timer_cb(void *arg)
{
    (void)arg;
    s_attempt++;
    ESP_LOGI(TAG, "connecting to \"%s\" (attempt %lu)", s_cfg.ssid, (unsigned long)s_attempt);
    set_state(WIFI_MGR_STATE_CONNECTING);
    esp_err_t err = esp_wifi_connect();
    if (err != ESP_OK) {
        /* no STA_DISCONNECTED event will follow */
        ESP_LOGW(TAG, "esp_wifi_connect: %s", esp_err_to_name(err));
        set_state(WIFI_MGR_STATE_DISCONNECTED);
        schedule_retry();
    }
}

static void event_handler(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    (void)arg;
    if (base == WIFI_EVENT) {
        switch (id) {
        case WIFI_EVENT_STA_START:
            ESP_LOGI(TAG, "connecting to \"%s\"", s_cfg.ssid);
            set_state(WIFI_MGR_STATE_CONNECTING);
            if (esp_wifi_connect() != ESP_OK) {
                set_state(WIFI_MGR_STATE_DISCONNECTED);
                schedule_retry();
            }
            break;
        case WIFI_EVENT_STA_CONNECTED: {
            const wifi_event_sta_connected_t *e = (const wifi_event_sta_connected_t *)data;
            ESP_LOGI(TAG, "associated with \"%.*s\", channel %u", e->ssid_len, (const char *)e->ssid, e->channel);
            break;
        }
        case WIFI_EVENT_STA_DISCONNECTED: {
            const wifi_event_sta_disconnected_t *e = (const wifi_event_sta_disconnected_t *)data;
            atomic_store(&s_ip4, 0);
            set_state(WIFI_MGR_STATE_DISCONNECTED);
            ESP_LOGW(TAG, "disconnected from \"%s\", reason %u, rssi %d", s_cfg.ssid, e->reason, e->rssi);
            schedule_retry();
            break;
        }
        default:
            break;
        }
    } else if (base == IP_EVENT) {
        switch (id) {
        case IP_EVENT_STA_GOT_IP: {
            const ip_event_got_ip_t *e = (const ip_event_got_ip_t *)data;
            atomic_store(&s_ip4, e->ip_info.ip.addr);
            portENTER_CRITICAL(&s_lock);
            s_backoff_ms = s_cfg.reconnect_min_ms;
            portEXIT_CRITICAL(&s_lock);
            s_attempt = 0;
            set_state(WIFI_MGR_STATE_CONNECTED);
            ESP_LOGI(TAG, "got IP " IPSTR ", gateway " IPSTR, IP2STR(&e->ip_info.ip), IP2STR(&e->ip_info.gw));
            break;
        }
        case IP_EVENT_STA_LOST_IP:
            atomic_store(&s_ip4, 0);
            if (wifi_manager_get_state() == WIFI_MGR_STATE_CONNECTED) {
                set_state(WIFI_MGR_STATE_CONNECTING); /* still associated, waiting for DHCP */
            }
            ESP_LOGW(TAG, "lost IP address");
            break;
        default:
            break;
        }
    }
}

#define CHECK(expr)                                                                   \
    do {                                                                              \
        esp_err_t err_ = (expr);                                                      \
        if (err_ != ESP_OK) {                                                         \
            ESP_LOGE(TAG, "%s failed: %s", #expr, esp_err_to_name(err_));             \
            return err_;                                                              \
        }                                                                             \
    } while (0)

esp_err_t wifi_manager_start(const wifi_manager_config_t *cfg)
{
    if (cfg == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    s_cfg = *cfg;
    if (s_cfg.reconnect_min_ms == 0) {
        s_cfg.reconnect_min_ms = 500;
    }
    if (s_cfg.reconnect_max_ms < s_cfg.reconnect_min_ms) {
        s_cfg.reconnect_max_ms = s_cfg.reconnect_min_ms;
    }
    s_backoff_ms = s_cfg.reconnect_min_ms;

    if (s_cfg.ssid == NULL || s_cfg.ssid[0] == '\0') {
        set_state(WIFI_MGR_STATE_NOT_CONFIGURED);
        ESP_LOGW(TAG, "no SSID configured (menuconfig -> ESP32 Bluetooth Bridge -> Wi-Fi): Wi-Fi stays off");
        return ESP_OK;
    }

    wifi_config_t wc;
    memset(&wc, 0, sizeof(wc));
    size_t ssid_len = strlen(s_cfg.ssid);
    size_t pass_len = (s_cfg.password != NULL) ? strlen(s_cfg.password) : 0;
    /* A WPA2 passphrase has 8..63 characters; exactly 64 characters are a raw hex PSK. */
    bool hex_psk = (pass_len == sizeof(wc.sta.password));
    for (size_t i = 0; hex_psk && i < pass_len; i++) {
        hex_psk = isxdigit((unsigned char)s_cfg.password[i]) != 0;
    }
    if (ssid_len > sizeof(wc.sta.ssid) || (pass_len > sizeof(wc.sta.password) - 1 && !hex_psk)) {
        ESP_LOGE(TAG, "SSID (max %u) too long, or password longer than %u characters and not a "
                      "%u-digit hex PSK", (unsigned)sizeof(wc.sta.ssid), (unsigned)(sizeof(wc.sta.password) - 1),
                 (unsigned)sizeof(wc.sta.password));
        return ESP_ERR_INVALID_ARG;
    }
    memcpy(wc.sta.ssid, s_cfg.ssid, ssid_len);
    if (pass_len > 0) {
        memcpy(wc.sta.password, s_cfg.password, pass_len);
    }
    /* minimum accepted security; WPA3-SAE networks are accepted as well */
    wc.sta.threshold.authmode = (pass_len > 0) ? WIFI_AUTH_WPA2_PSK : WIFI_AUTH_OPEN;
    wc.sta.pmf_cfg.capable = true;
    wc.sta.pmf_cfg.required = false;
    wc.sta.sae_pwe_h2e = WPA3_SAE_PWE_BOTH;
    wc.sta.scan_method = WIFI_ALL_CHANNEL_SCAN;
    wc.sta.sort_method = WIFI_CONNECT_AP_BY_SIGNAL;

    CHECK(esp_netif_init());
    esp_err_t err = esp_event_loop_create_default();
    if (err != ESP_OK && err != ESP_ERR_INVALID_STATE) { /* INVALID_STATE: already created */
        ESP_LOGE(TAG, "esp_event_loop_create_default: %s", esp_err_to_name(err));
        return err;
    }
    s_netif = esp_netif_create_default_wifi_sta();
    if (s_netif == NULL) {
        return ESP_FAIL;
    }
    if (s_cfg.hostname != NULL && s_cfg.hostname[0] != '\0') {
        CHECK(esp_netif_set_hostname(s_netif, s_cfg.hostname));
    }

    const esp_timer_create_args_t targs = {
        .callback = &retry_timer_cb,
        .arg = NULL,
        .dispatch_method = ESP_TIMER_TASK,
        .name = "wifi_retry",
        .skip_unhandled_events = true,
    };
    CHECK(esp_timer_create(&targs, &s_retry_timer));

    wifi_init_config_t icfg = WIFI_INIT_CONFIG_DEFAULT();
    CHECK(esp_wifi_init(&icfg));
    CHECK(esp_wifi_set_storage(WIFI_STORAGE_RAM));
    CHECK(esp_event_handler_instance_register(WIFI_EVENT, ESP_EVENT_ANY_ID, &event_handler, NULL, NULL));
    CHECK(esp_event_handler_instance_register(IP_EVENT, IP_EVENT_STA_GOT_IP, &event_handler, NULL, NULL));
    CHECK(esp_event_handler_instance_register(IP_EVENT, IP_EVENT_STA_LOST_IP, &event_handler, NULL, NULL));
    CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    CHECK(esp_wifi_set_config(WIFI_IF_STA, &wc));
    CHECK(esp_wifi_set_ps(WIFI_PS_MIN_MODEM));
    memset(&wc, 0, sizeof(wc)); /* do not leave the password on the stack */
    set_state(WIFI_MGR_STATE_CONNECTING);
    err = esp_wifi_start();
    if (err != ESP_OK) {
        set_state(WIFI_MGR_STATE_OFF); /* not running */
        ESP_LOGE(TAG, "esp_wifi_start() failed: %s", esp_err_to_name(err));
        return err;
    }
    ESP_LOGI(TAG, "station started (SSID \"%s\", %s, power save MIN_MODEM)", s_cfg.ssid,
             pass_len > 0 ? "WPA2/WPA3" : "open");
    return ESP_OK;
}
