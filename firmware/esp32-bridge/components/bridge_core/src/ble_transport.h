/*
 * ble_transport.h - the BLE carrier of the host sessions (BRIDGE_PROTOCOL.md
 * §14): one LE L2CAP channel (bt_le_port.h) carrying the Bridge Protocol
 * byte stream into one host_session, entirely on the BT thread.
 *
 * It registers under BLINK_CARRIER_BLE with a service routine
 * (blink_register_bt_carrier) and uses the link's BT-thread deadline
 * (blink_set_bt_deadline) as its only timer, so it never calls BTstack
 * directly.  Every hs_* and bt_le_port_* call happens on the BT thread, from
 * the service routine or from the bt_le_port callbacks - never from inside a
 * bridge_manager callback.
 */
#ifndef BLE_TRANSPORT_H
#define BLE_TRANSPORT_H

#include <stdbool.h>
#include <stdint.h>

#include "bridge_link.h"
#include "host_session.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Bytes blet_init() needs: session frame buffer + session TX buffer + the
   receive buffer of rx_buffer bytes (bridge_config_t.ble_rx_buffer). */
#define BLET_BUF_BYTES(rx_buffer) ((size_t)HS_RX_BUF + HS_TX_BUF + (size_t)(rx_buffer))

/* Initialise the transport, report the receive window and start the backend
   (bt_le_port_start; may precede the backend's own initialisation).  BT
   thread, before bt_port_set_callbacks() and before any thread runs.  bufs is
   BLET_BUF_BYTES(cfg->c.ble_rx_buffer) long and lives forever.  Returns 0, or
   the bt_le_port_start() error (logged; the carrier is then not registered). */
int blet_init(bridge_link_t *link, const bridge_rtcfg_t *cfg, uint8_t *bufs);

/* True after a successful blet_init(). */
bool blet_started(void);

/* Diagnostics / tests (BT thread). */
typedef enum {
    BLET_CH_NONE = 0,   /* no channel */
    BLET_CH_OPEN,       /* channel open (session in any state but IDLE) */
    BLET_CH_CLOSING     /* we asked the backend to close; waiting for on_channel_closed */
} blet_ch_state_t;

typedef struct {
    blet_ch_state_t ch;
    hs_state_t session;
    uint16_t max_send;
    uint32_t rx_buffered;     /* stream bytes held while the session pauses */
    uint32_t rx_capacity;
    uint32_t rx_reported;     /* window the backend currently assumes */
    uint32_t rx_discarded;    /* bytes dropped after the session stopped parsing */
    uint32_t channels;        /* channels opened since start */
} blet_debug_t;

void blet_get_debug(blet_debug_t *out);

#ifdef __cplusplus
}
#endif

#endif /* BLE_TRANSPORT_H */
