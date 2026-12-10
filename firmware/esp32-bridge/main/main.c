/*
 * ESP32 Bluetooth Classic Bridge - entry point.
 *
 * app_main runs in the main task, which becomes the BT thread: bt_backend_init() binds BTstack's
 * run loop to it and bt_backend_run() never returns.
 *
 * Application modes (menuconfig -> ESP32 Bluetooth Bridge -> Application mode):
 *   bridge     - RFCOMM <-> Host (BLE, optionally TCP) bridge, start-up in bridge_app.c;
 *   echo test  - standalone RFCOMM echo test without the bridge core (echo_test.c).
 */
#include "sdkconfig.h"

#include "esp_app_desc.h"
#include "esp_log.h"
#include "esp_system.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "nvs_flash.h"

#include "app_config.h"

#if CONFIG_BRIDGE_APP_MODE_BRIDGE
#include "bridge_app.h"
#elif CONFIG_BRIDGE_APP_MODE_ECHO_TEST
#include "bt_backend.h"
#include "echo_test.h"
#include "wifi_manager.h"
#else
#error "sdkconfig: no application mode selected (CONFIG_BRIDGE_APP_MODE_*)"
#endif

#if !CONFIG_BT_ENABLED || !CONFIG_BT_CONTROLLER_ONLY || !CONFIG_BTDM_CTRL_MODE_BTDM
#error "sdkconfig: BTstack needs Bluetooth enabled, host = Disabled (controller only) and the dual-mode controller"
#endif

#define TAG "app"

static app_config_t s_cfg; /* referenced by the components for the whole runtime */

static void halt(const char *why)
{
    ESP_LOGE(TAG, "%s - halting", why);
    for (;;) {
        vTaskDelay(portMAX_DELAY);
    }
}

static void init_nvs(void)
{
    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        /* partition layout changed or full: erasing also drops the stored Bluetooth bonds and
           the generated access token */
        ESP_LOGW(TAG, "NVS needs to be erased (%s)", esp_err_to_name(err));
        err = nvs_flash_erase();
        if (err != ESP_OK) {
            ESP_LOGE(TAG, "nvs_flash_erase failed: %s", esp_err_to_name(err));
            halt("NVS erase failed");
        }
        err = nvs_flash_init();
    }
    if (err != ESP_OK) {
        /* No abort/reboot: that would erase the flash again on every boot. */
        ESP_LOGE(TAG, "nvs_flash_init failed: %s", esp_err_to_name(err));
        halt("NVS initialisation failed");
    }
}

#if CONFIG_BRIDGE_APP_MODE_ECHO_TEST
static void echo_test_run(void)
{
    esp_err_t err = wifi_manager_start(&s_cfg.wifi);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Wi-Fi start failed: %s (continuing with Bluetooth only)", esp_err_to_name(err));
    }
    /* No mDNS here: it would advertise the bridge service with nothing listening on the port. */

    echo_test_install(&s_cfg);

    /* No BLE carrier in this mode (nothing calls bt_le_port_start()): keep the backend's LE part
       (Security Manager, GATT) off even in a BLE-enabled build. */
    static bt_backend_config_t s_btc;
    s_btc = s_cfg.bt;
    s_btc.ble.enabled = false;
    if (!bt_backend_init(&s_btc)) {
        halt("Bluetooth initialisation failed");
    }
    bt_backend_run(); /* BTstack run loop, does not return */
}
#endif

void app_main(void)
{
    const esp_app_desc_t *app = esp_app_get_description();
    ESP_LOGI(TAG, "ESP32 Bluetooth Classic Bridge %s (ESP-IDF %s)", app->version, app->idf_ver);

    if (!app_config_load(&s_cfg)) {
        halt("invalid configuration");
    }
    app_config_apply_log_levels(&s_cfg);
    app_config_log_summary(&s_cfg);

    init_nvs();

#if CONFIG_BRIDGE_APP_MODE_BRIDGE
    bridge_app_run(&s_cfg); /* returns only if start-up failed */
    halt("bridge start-up failed");
#else
    echo_test_run();
#endif
}
