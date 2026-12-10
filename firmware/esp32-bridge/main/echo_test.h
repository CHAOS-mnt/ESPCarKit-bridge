/*
 * echo_test.h - standalone RFCOMM echo test (CONFIG_BRIDGE_APP_MODE_ECHO_TEST).
 *
 * A minimal bt_port client that exercises the Bluetooth side without bridge_core: logs every
 * event, applies the pairing-at-boot policy, confirms pairing automatically while pairing is
 * allowed, accepts incoming RFCOMM connections and echoes received data back with proper
 * credit and can-send-now handling.
 */
#ifndef ECHO_TEST_H
#define ECHO_TEST_H

#include "app_config.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Register the bt_port callbacks. Call before bt_backend_init(). cfg must stay valid. */
void echo_test_install(const app_config_t *cfg);

#ifdef __cplusplus
}
#endif

#endif /* ECHO_TEST_H */
