/*
 * bt_backend.h - start-up and configuration of the BTstack implementation of bt_port.h.
 *
 * bt_port.h (components/bridge_core/include) is the runtime interface used by the bridge;
 * this header only adds what bt_port.h deliberately leaves out: the typed configuration and
 * the bring-up / run-loop entry points. The configuration is filled from Kconfig by
 * main/app_config.c; this component does not read Kconfig itself.
 */
#ifndef BT_BACKEND_H
#define BT_BACKEND_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* SSP IO capability. Values are the HCI encoding. Keyboard capabilities are not offered:
 * the bridge has no way to enter a passkey. */
typedef enum {
    BT_BACKEND_IO_CAP_DISPLAY_ONLY = 0,
    BT_BACKEND_IO_CAP_DISPLAY_YES_NO = 1,
    BT_BACKEND_IO_CAP_NO_INPUT_NO_OUTPUT = 3,
} bt_backend_io_cap_t;

/* One RFCOMM server profile: the same channel value drives rfcomm_register_service*() and
 * the RFCOMM channel inside the SDP ProtocolDescriptorList, so the two cannot diverge. */
typedef struct {
    bool enabled;
    uint8_t rfcomm_channel;        /* 1..30, unique among enabled profiles */
    uint8_t service_uuid128[16];   /* written (big-endian) order */
    const char *service_name;      /* SDP ServiceName (0x0100); copied at start-up */
} bt_backend_profile_config_t;

/* Optional BLE carrier (docs/BRIDGE_PROTOCOL.md section 14, bt_le_port.h). Requires the build to
 * be configured with CONFIG_BRIDGE_BLE_ENABLE (btstack_config.h enables the BTstack LE features
 * only then); enabled = false keeps all LE features off at run time. */
typedef struct {
    bool enabled;
    uint16_t psm;                  /* LE_PSM of the L2CAP channel, 0x0080..0x00FF (dynamic range) */
    uint16_t no_channel_timeout_s; /* LE link up but no channel: disconnect after this long; 0 = 10 s
                                      (the value of docs/BRIDGE_PROTOCOL.md 14.4), else 5..300 */
} bt_backend_ble_config_t;

typedef struct {
    const char *local_name;        /* copied at start-up; "00:00:00:00:00:00" is replaced by the BD_ADDR */
    uint32_t class_of_device;
    bt_backend_io_cap_t io_capability;
    bool require_mitm;             /* RFCOMM security level 3 (MITM) instead of level 2 */
    bool connectable_at_boot;      /* initial page scan state (bt_port_set_connectable) */
    uint8_t rfcomm_initial_credits;/* credits granted when a channel is created */
    uint16_t rfcomm_max_frame_size;/* upper bound for the RFCOMM MTU, <= 1012 (see btstack_config.h) */
    /* ACL baseband packet types the controller may use on every BR/EDR link (diagnostic knobs).
     * Both true = controller default, nothing is sent. Otherwise HCI Change Connection Packet
     * Type is sent after each successful Connection Complete. DM1/DH1/DM3/DH3 and 2-DH1/2-DH3
     * always stay allowed. */
    bool acl_allow_5slot;          /* DM5, DH5, 2-DH5, 3-DH5 */
    bool acl_allow_3mbps;          /* 3-DH1, 3-DH3, 3-DH5 */
    /* Outgoing connects (RFCOMM client): page a known peer with the clock offset read on an
     * earlier ACL to it (RAM cache, cleared when the controller restarts) instead of BTstack's
     * page without clock offset. */
    bool page_use_clock_offset;
    uint32_t page_clock_offset_max_age_s; /* 60..604800 (checked when page_use_clock_offset); older offsets are not used */
    bool page_ab_test;             /* measurement: alternate cached / blind page per peer (needs page_use_clock_offset) */
    bt_backend_profile_config_t test_profile;      /* "Generic RFCOMM Test Profile" */
    bt_backend_profile_config_t accessory_profile; /* "Configurable Accessory Profile" */
    bt_backend_ble_config_t ble;                   /* optional BLE carrier */
} bt_backend_config_t;

/*
 * Bring up BTstack and the controller (asynchronously: the state is reported through
 * bt_port callbacks on_state()). Must be called exactly once, from the task that will then
 * call bt_backend_run() - that task becomes the BT thread. Register the bt_port callbacks
 * before calling this. Returns false on a configuration error (details are logged).
 */
bool bt_backend_init(const bt_backend_config_t *cfg);

/* Runs the BTstack run loop on the calling task. Never returns. */
void bt_backend_run(void);

/*
 * Optional trailing `flags` byte of the BLE bridge-info characteristic (docs/BRIDGE_PROTOCOL.md
 * 14.2: bit0 PAIRING_OPEN, present only on firmware that supports Host pairing). The provider
 * returns -1 for "no flags byte" (the characteristic keeps its 10-byte value) or the byte value
 * 0..255. It is called on the BT thread at every read of the characteristic (the value is never
 * cached) and must not block. Its answer must not switch between -1 and a byte at run time (a
 * long read is split over several requests that must see the same length). Set it once from the
 * BT thread before bt_backend_init(); NULL (default) = no flags byte. No effect without the BLE
 * carrier.
 */
typedef int (*bt_backend_le_info_flags_fn_t)(void);
void bt_backend_le_set_info_flags_provider(bt_backend_le_info_flags_fn_t fn);

#ifdef __cplusplus
}
#endif

#endif /* BT_BACKEND_H */
