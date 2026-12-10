/*
 * bridge_app.h - start-up of the bridge application mode (CONFIG_BRIDGE_APP_MODE_BRIDGE):
 * RFCOMM <-> Host (BLE, optionally TCP) bridge built from bridge_core, platform_esp, the BTstack backend and the
 * network component.
 */
#ifndef BRIDGE_APP_H
#define BRIDGE_APP_H

#include "app_config.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Bring the bridge up and run the BTstack run loop on the calling task, which becomes the BT
 * thread (docs/FIRMWARE_ARCHITECTURE.md section 3). Call from app_main after
 * app_config_load() and nvs_flash_init(). cfg must stay valid for the whole runtime.
 *
 * Does not return once the run loop runs. Returns only if start-up failed in a way that leaves
 * nothing useful to run (eventfd registration, bridge configuration rejected, Bluetooth
 * initialisation); the reason has been logged and the caller should halt.
 */
void bridge_app_run(const app_config_t *cfg);

#ifdef __cplusplus
}
#endif

#endif /* BRIDGE_APP_H */
