/*
 * bridge_mdns.h - optional mDNS advertisement of the bridge TCP service
 * (docs/BRIDGE_PROTOCOL.md: service type _espbt-bridge._tcp, TXT proto=1, name=<bt name>, and
 * pair=0|1 on firmware with Host pairing).
 *
 * Only functional when the firmware is built with CONFIG_BRIDGE_MDNS_ENABLE (which also pulls
 * in the espressif/mdns managed component); otherwise bridge_mdns_start() returns
 * ESP_ERR_NOT_SUPPORTED.
 */
#ifndef BRIDGE_MDNS_H
#define BRIDGE_MDNS_H

#include <stdbool.h>
#include <stdint.h>

#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Start mDNS (after wifi_manager_start()) and advertise the service. The mDNS responder
 * follows the station interface by itself, including reconnects.
 * pair_open: initial value of the TXT record "pair" (docs/BRIDGE_PROTOCOL.md 4.5): 0 or 1, or -1
 * = no "pair" record (firmware without Host pairing). Call once, from one task. */
esp_err_t bridge_mdns_start(const char *hostname, const char *instance_name, uint16_t port, int pair_open);

/* Update the TXT record "pair" (1 = pairing window open) and re-announce the service. Any task
 * (not an ISR); may block briefly (mDNS service lock, heap). Returns ESP_ERR_INVALID_STATE before
 * bridge_mdns_start() succeeded (callers push the current value again after the start),
 * ESP_ERR_NOT_SUPPORTED without CONFIG_BRIDGE_MDNS_ENABLE, else the mdns component's result. */
esp_err_t bridge_mdns_set_pairing_open(bool open);

#ifdef __cplusplus
}
#endif

#endif /* BRIDGE_MDNS_H */
