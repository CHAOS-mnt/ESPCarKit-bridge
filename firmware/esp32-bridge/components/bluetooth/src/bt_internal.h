/*
 * bt_internal.h - shared state and cross-module hooks of the BTstack backend.
 * Private to components/bluetooth. Everything here runs on the BT thread.
 */
#ifndef BT_INTERNAL_H
#define BT_INTERNAL_H

#include <stdbool.h>
#include <stdint.h>

#include "bt_backend.h"
#include "bt_port.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Log tags (docs/FIRMWARE_ARCHITECTURE.md section 8) */
#define BT_TAG_CTRL   "bt_ctrl"
#define BT_TAG_GAP    "bt_gap"
#define BT_TAG_BOND   "bt_bond"
#define BT_TAG_SDP    "bt_sdp"
#define BT_TAG_RFCOMM "bt_rfcomm"
#define BT_TAG_INQ    "bt_inq"

/*
 * Bridge Protocol error codes (docs/BRIDGE_PROTOCOL.md section 10) used in bt_port results.
 * Same values as BPROTO_* in bridge_core/include/bridge_proto.h; kept private here so this
 * component does not depend on bridge_core internals. Switch to the shared constants when
 * bridge_core becomes a component.
 */
#define BTP_OK            0x0000u
#define BTP_INVALID_PARAM 0x0002u
#define BTP_BUSY          0x0003u
#define BTP_BT_NOT_READY  0x0005u
#define BTP_NOT_FOUND     0x0006u
#define BTP_BT_ERROR      0x0008u
#define BTP_INTERNAL      0x0009u
#define BTP_CANCELLED     0x000Au

/* Maximum length of the local name we keep (Bridge Protocol strings are <= 255 bytes;
 * HCI allows 248). */
#define BT_NAME_MAX 64

/* ---- bt_controller.c ---- */
const bt_port_callbacks_t *bt_cb(void);   /* never NULL (returns an all-NULL table if unset) */
bool bt_is_initialized(void);               /* btstack_init() done: hci / link key DB usable */
bool bt_is_working(void);
const bt_backend_config_t *bt_config(void);

/* ---- bt_gap.c ---- */
bool bt_gap_init(const bt_backend_config_t *cfg);           /* before power on */
void bt_gap_update_eir(void);                                /* after profiles are registered */
void bt_gap_on_working(void);                                /* HCI_STATE_WORKING reached */
void bt_gap_handle_event(uint8_t *packet, uint16_t size);   /* late HCI handler */
bool bt_gap_addr_for_handle(uint16_t con_handle, uint8_t addr[6]);
bool bt_gap_acl_exists(const uint8_t addr[6]);              /* a tracked ACL to addr is up */

/* ---- bt_bonding.c ---- */
void bt_bonding_init(const bt_backend_config_t *cfg);       /* before l2cap/rfcomm init */
void bt_bonding_handle_event(uint8_t *packet, uint16_t size);
void bt_bonding_tick(uint32_t now_ms);

/* ---- bt_rfcomm.c ---- */
void bt_rfcomm_init(const bt_backend_config_t *cfg);
/* Register an RFCOMM server; uses manual credit flow control. */
bool bt_rfcomm_register_server(uint8_t channel);
/* Pairing gate: addr is the target of the outgoing connection in progress. */
bool bt_rfcomm_is_pairing_target(const uint8_t addr[6]);
/* Early HCI handler (registered before L2CAP): an ACL is going down. */
void bt_rfcomm_note_acl_down(uint16_t con_handle, uint8_t reason);
/* Late HCI handler: the disconnection has been processed by every layer. */
void bt_rfcomm_clear_acl_down(uint16_t con_handle);
/* Watchdog for transitional states (tick timer). */
void bt_rfcomm_tick(uint32_t now_ms);
/* bt_page.c: the cached Create_Connection announced by bt_page_connect_start() returning true has
 * been answered (cached = Command Status success) or abandoned; continue the outgoing connect.
 * Never called from inside bt_page_connect_start(). */
void bt_rfcomm_page_done(bool cached);
/* bt_page.c: the cached page ended with a failed Connection Complete before any SDP query /
 * channel existed: end the connect with the report a failed blind page produced. */
void bt_rfcomm_page_failed(uint8_t hci_status);

/* ---- bt_page.c (outgoing page with a cached clock offset; connect timing logs) ---- */
void bt_page_init(const bt_backend_config_t *cfg);
void bt_page_on_working(void);                               /* HCI_STATE_WORKING reached: clears the cache */
void bt_page_early_event(const uint8_t *packet, uint16_t size); /* early HCI handler (before L2CAP) */
void bt_page_handle_event(const uint8_t *packet, uint16_t size); /* late HCI handler */
void bt_page_tick(uint32_t now_ms);
/* Outgoing connect to addr begins (starts the timing). Returns true if a Create_Connection with
 * the cached clock offset is being sent: wait for bt_rfcomm_page_done(). false: continue at once
 * (BTstack pages blind when L2CAP needs the ACL). Re-entrant for a later retry of the page. */
bool bt_page_connect_start(const uint8_t addr[6]);
/* Cancel: true if the cached Create_Connection had not been sent yet (dropped; no
 * bt_rfcomm_page_done() follows); false if it is in flight (bt_rfcomm_page_done() follows). */
bool bt_page_connect_cancel_unsent(void);
/* The attempt was released without waiting: a late Command Status is only logged. */
void bt_page_connect_forget(void);
void bt_page_timing_sdp_done(uint8_t status, uint8_t rfcomm_channel);
void bt_page_timing_rfcomm_open(const uint8_t addr[6]);        /* outgoing channel opened */
void bt_page_timing_failed(const uint8_t addr[6], bool stage_sdp, uint16_t error, uint8_t bt_status);
void bt_page_rfcomm_opened(uint16_t con_handle);               /* any RFCOMM session opened: re-read the offset */

/* ---- bt_inquiry.c ---- */
void bt_inquiry_init(void);                                  /* before power on (sets the inquiry mode) */
void bt_inquiry_handle_event(uint8_t *packet, uint16_t size); /* late HCI handler */
void bt_inquiry_tick(uint32_t now_ms);
/* The bt_port state is leaving WORKING; called BEFORE on_state. Discards the running inquiry
 * (its completion is never delivered). */
void bt_inquiry_on_leave_working(void);

/* ---- bt_le.c (optional BLE carrier, bt_le_port.h). Without ENABLE_L2CAP_LE_CREDIT_BASED_FLOW_
 * CONTROL_MODE (CONFIG_BRIDGE_BLE_ENABLE off) these are no-ops. ---- */
#define BT_TAG_LE "bt_le"
/* During bt_backend_init(), after l2cap_init(): store the (validated) config and apply a pending
 * bt_le_port_start(). */
void bt_le_init(const bt_backend_ble_config_t *cfg);
void bt_le_on_working(void);                                 /* HCI_STATE_WORKING reached */
/* Early HCI handler (before L2CAP): an LE link is going down. */
void bt_le_note_link_down(uint16_t con_handle, uint8_t reason);
void bt_le_handle_event(uint8_t *packet, uint16_t size);     /* late HCI handler */
void bt_le_tick(uint32_t now_ms);

/* ---- bt_profiles.c ---- */
bool bt_profiles_register(const bt_backend_config_t *cfg);
/* Service class UUIDs of the registered profiles, for the EIR. */
int bt_profiles_uuid16_list(uint16_t *out, int max);
int bt_profiles_uuid128_list(uint8_t (*out)[16], int max);
uint8_t bt_profiles_primary_channel(void);

#ifdef __cplusplus
}
#endif

#endif /* BT_INTERNAL_H */
