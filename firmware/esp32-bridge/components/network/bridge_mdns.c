/*
 * bridge_mdns.c - see bridge_mdns.h.
 */
#include "bridge_mdns.h"

#include "sdkconfig.h"

#if CONFIG_BRIDGE_MDNS_ENABLE

#include <stdbool.h>

#include "esp_log.h"
#include "mdns.h"

#define TAG "mdns"

#define SERVICE_TYPE  "_espbt-bridge"
#define SERVICE_PROTO "_tcp"
#define TXT_PAIR_KEY  "pair"

/* Set once by bridge_mdns_start() (the main task) after the service exists; read by the task that
   calls bridge_mdns_set_pairing_open(). A stale "false" there only means ESP_ERR_INVALID_STATE,
   which that caller handles by pushing the value again on its next refresh (bridge_mdns.h). */
static volatile bool s_started;

esp_err_t bridge_mdns_start(const char *hostname, const char *instance_name, uint16_t port, int pair_open)
{
    esp_err_t err = mdns_init();
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "mdns_init: %s", esp_err_to_name(err));
        return err;
    }
    if (hostname != NULL && hostname[0] != '\0') {
        err = mdns_hostname_set(hostname);
        if (err != ESP_OK) {
            ESP_LOGW(TAG, "mdns_hostname_set: %s", esp_err_to_name(err));
        }
    }
    err = mdns_instance_name_set(instance_name);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "mdns_instance_name_set: %s", esp_err_to_name(err));
    }
    mdns_txt_item_t txt[] = {
        { "proto", "1" },
        { "name", instance_name },
        { TXT_PAIR_KEY, pair_open > 0 ? "1" : "0" },   /* only with Host pairing (pair_open >= 0) */
    };
    size_t n = sizeof(txt) / sizeof(txt[0]);
    if (pair_open < 0) {
        n--;
    }
    err = mdns_service_add(instance_name, SERVICE_TYPE, SERVICE_PROTO, port, txt, n);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "mdns_service_add: %s", esp_err_to_name(err));
        return err;
    }
    s_started = true;
    ESP_LOGI(TAG, "advertising %s.%s.local port %u (instance \"%s\"%s)", SERVICE_TYPE, SERVICE_PROTO, port,
             instance_name, pair_open < 0 ? "" : (pair_open > 0 ? ", pair=1" : ", pair=0"));
    return ESP_OK;
}

esp_err_t bridge_mdns_set_pairing_open(bool open)
{
    if (!s_started) {
        return ESP_ERR_INVALID_STATE;
    }
    /* espressif/mdns 1.15.1 (mdns_responder.c, mdns_service_txt_item_set_for_host_with_explicit_value_len):
       takes the component's service lock, replaces the value (heap) and re-announces the service on
       every active interface (announce_all_pcbs). Callable from any task, not from an ISR. */
    esp_err_t err = mdns_service_txt_item_set(SERVICE_TYPE, SERVICE_PROTO, TXT_PAIR_KEY, open ? "1" : "0");
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "updating TXT %s=%d: %s", TXT_PAIR_KEY, open ? 1 : 0, esp_err_to_name(err));
    } else {
        ESP_LOGI(TAG, "TXT %s=%d", TXT_PAIR_KEY, open ? 1 : 0);
    }
    return err;
}

#else /* !CONFIG_BRIDGE_MDNS_ENABLE */

esp_err_t bridge_mdns_start(const char *hostname, const char *instance_name, uint16_t port, int pair_open)
{
    (void)hostname;
    (void)instance_name;
    (void)port;
    (void)pair_open;
    return ESP_ERR_NOT_SUPPORTED;
}

esp_err_t bridge_mdns_set_pairing_open(bool open)
{
    (void)open;
    return ESP_ERR_NOT_SUPPORTED;
}

#endif
