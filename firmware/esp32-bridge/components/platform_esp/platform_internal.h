/*
 * platform_internal.h - shared between the files of the platform_esp component only.
 */
#ifndef PLATFORM_INTERNAL_H
#define PLATFORM_INTERNAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* True while the ESP32 hardware RNG is a true RNG by way of the RF subsystem (ESP-IDF
 * api-reference/system/random.rst: "RF subsystem is enabled, i.e. Wi-Fi or Bluetooth are
 * enabled"): the Wi-Fi station was started (wifi_manager state other than OFF / NOT_CONFIGURED) or
 * the Bluetooth controller is enabled (esp_bt_controller_get_status()). Any task. */
bool platform_rf_entropy_active(void);

/* Pairing hook implementations (platform_pairing.c), called by the strong bplat_pairing_* hooks in
 * platform_esp.c (which must live there, see bridge_platform.h). */
bool platform_pairing_hook_available(void);
int platform_pairing_hook_x25519_start(const uint8_t peer_pub[32], uint32_t op);
int platform_pairing_hook_store(const char *psk, size_t psk_len, bool bound);
void platform_pairing_hook_state_changed(void);

#endif /* PLATFORM_INTERNAL_H */
