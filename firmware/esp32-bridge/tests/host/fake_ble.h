/* Fake bt_le_port backend for the BLE transport unit tests.  Single
   threaded: the test is the BT thread.  It records every call, lets the test
   play the LE central (open / close the channel, send data in SDUs of any
   size, grant or withhold send opportunities, lose the link) and enforces
   the interface rules of bt_le_port.h - every violation is a failed CHECK
   and is counted in `violations`:
     - the receive window never exceeds `space_limit` (what the transport can
       hold) and never revokes granted space (new report >= old report minus
       the bytes delivered since);
     - bt_le_port_send() only inside on_can_send, at most once per
       on_can_send, 1 <= len <= max_send, never after a close request;
     - start only outside callbacks, once;
     - callbacks are never invoked from inside a module call (the fake never
       does it, so a test can rely on it).
   The peer never sends more than the window (fake_ble_write stops), like a
   peer bound by L2CAP credits. */
#ifndef FAKE_BLE_H
#define FAKE_BLE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "bt_le_port.h"

#define FAKE_BLE_TX_CAP (256 * 1024)

typedef struct {
    const bt_le_port_callbacks_t *cb;
    int start_calls;
    int start_rc;                  /* returned by bt_le_port_start (0 = started) */
    bool started;
    uint8_t ver_min, ver_max;
    int stop_calls;

    /* receive window */
    size_t space;                  /* reported minus delivered since: what the peer may send */
    size_t space_limit;            /* the transport must never report more (0 = no check) */
    size_t last_reported;
    int set_space_calls;

    /* link / channel */
    bool link_up;
    bool channel_open;
    uint16_t max_send;
    bool close_requested;          /* bt_le_port_close / _abort since the channel opened */
    int close_calls;
    int abort_calls;
    size_t tx_len_at_close;        /* tx_len when the (first) close / abort was requested */

    /* transmit */
    bool send_requested;
    bool in_can_send;
    bool sent_in_slot;
    bool sdu_in_flight;            /* sent, PACKET_SENT not yet (pump completes it unless stall) */
    bool stall;                    /* the peer grants no credits: SDUs in flight never complete */
    int send_fail_count;           /* the next this-many bt_le_port_send() calls fail with send_fail_rc, nothing sent */
    int send_fail_rc;
    int send_failed;               /* injected failures returned so far */
    int request_send_calls;
    int send_calls;
    int can_send_count;
    uint16_t max_sdu;              /* largest SDU sent */
    int nsdus;
    uint8_t *tx;                   /* everything sent: the central's input stream */
    size_t tx_len;

    /* receive accounting */
    size_t rx_delivered;           /* bytes passed to on_data */
    size_t rx_after_close;         /* sent by the peer after a close request: discarded by the module */

    int violations;
    int in_callback;               /* > 0 while a callback delivered by the fake runs */
} fake_ble_t;

extern fake_ble_t g_fble;

/* Reset everything; space_limit = the transport's receive buffer. */
void fake_ble_reset(size_t space_limit);
/* LE link up (on_connected). */
void fake_ble_connect(void);
/* The central opened the channel (on_channel_opened). */
void fake_ble_open(uint16_t peer_mtu, uint16_t max_send);
/* The central sends len bytes as SDUs of at most `sdu` bytes (and at most
   BT_LE_PORT_RX_MTU), only as far as the window allows.  After a close
   request the module discards the data (counted, returned as consumed).
   Returns the number of bytes consumed. */
size_t fake_ble_write(const uint8_t *data, size_t len, size_t sdu);
/* One step of the module: completes the SDU in flight (unless stall), then
   delivers on_can_send if it was requested.  Returns true if delivered. */
bool fake_ble_pump(void);
/* The channel closed (on_channel_closed) / the LE link went down (on_disconnected). */
void fake_ble_close(bt_le_port_close_reason_t reason, uint8_t hci_reason);
void fake_ble_disconnect(uint8_t hci_reason);
/* What the module does after bt_le_port_close() / _abort(): channel closed
   (LOCAL) and link down.  No-op without a close request. */
void fake_ble_finish_local_close(void);

#endif
