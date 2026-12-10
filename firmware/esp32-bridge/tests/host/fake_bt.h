/* Scripted fake bt_port backend for the bridge_manager unit tests.  Single
   threaded: the test is the BT thread; it calls the callbacks itself and
   inspects what the manager asked the backend to do. */
#ifndef FAKE_BT_H
#define FAKE_BT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "bt_port.h"

#define FAKE_MAX_BONDS 40
#define FAKE_SENT_CAP  (256 * 1024)
#define FAKE_SEND_LOG  256

typedef struct {
    const bt_port_callbacks_t *cb;
    bt_port_state_t state;
    uint8_t local_addr[6];
    const char *name;
    uint8_t server_channel;
    uint32_t now;                  /* injected clock */

    bool discoverable, connectable, pairing_allowed;
    int set_calls;

    int pairing_replies;
    uint8_t reply_addr[6];
    bool reply_accept;

    int acl_disconnect_calls;
    uint8_t acl_disc_addr[6];
    int acl_disconnect_rc;

    bt_port_bond_t bonds[FAKE_MAX_BONDS];
    int nbonds;

    int connect_calls;
    uint8_t connect_addr[6];
    uint8_t connect_channel;
    bool connect_has_uuid;
    uint8_t connect_uuid[16];
    uint16_t connect_rc;
    bool connect_fail_sync;        /* call on_rfcomm_connect_failed inside connect() */

    int disconnect_calls;
    bool disconnect_sync_close;    /* call on_rfcomm_closed inside disconnect() */
    bool disconnect_sync_cancel;   /* call on_rfcomm_connect_failed(CANCELLED) inside disconnect() */

    uint32_t credits_granted;      /* total */
    int grant_calls;

    int request_send_calls;
    bool send_pending;             /* request_send outstanding */
    bool sync_can_send;            /* deliver on_rfcomm_can_send inside request_send() */
    int send_calls;
    int send_rc;
    uint16_t max_send;             /* largest len seen */
    uint8_t *sent;                 /* FAKE_SENT_CAP bytes */
    size_t sent_len;
    uint16_t send_lens[FAKE_SEND_LOG];   /* len of each successful send (first FAKE_SEND_LOG) */
    int nsend_lens;                /* successful sends (may exceed FAKE_SEND_LOG) */
    bool reenter_on_send;          /* deliver on_rfcomm_can_send from inside rfcomm_send() */
    int send_depth;

    int inquiry_start_calls;
    uint8_t inquiry_duration;      /* last duration passed */
    int inquiry_start_rc;
    int inquiry_stop_calls;
    int inquiry_stop_rc;
    bool inquiry_stop_sync;        /* deliver a result + on_inquiry_complete inside stop() */

    int posts;
} fake_bt_t;

extern fake_bt_t g_fbt;

void fake_bt_reset(void);
/* Deliver can_send if requested; returns true if delivered. */
bool fake_bt_pump_send(void);

#endif
