/*
 * bt_port.h - Bluetooth backend interface used by bridge_manager.
 *
 * This is the interface of docs/FIRMWARE_ARCHITECTURE.md section 5, verbatim
 * (names, signatures and semantics).  On the device it is implemented by
 * components/bluetooth/ on top of BTstack; the host tests implement it with a
 * fake backend that simulates a phone.
 *
 * Threading: unless stated otherwise every function may only be called on the
 * BT thread (the thread running the Bluetooth stack's run loop), and every
 * callback is invoked on the BT thread.  The only exception is bt_port_post(),
 * which may be called from any thread.
 *
 * Re-entrancy: bridge_manager tolerates callbacks that are invoked
 * synchronously from inside a bt_port_* call (it never holds a lock while
 * calling into the backend), but only bt_port_rfcomm_request_send() is
 * documented to do so; backends should report every other result
 * asynchronously.
 */
#ifndef BT_PORT_H
#define BT_PORT_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    BT_PORT_OFF = 0,
    BT_PORT_INITIALIZING = 1,
    BT_PORT_WORKING = 2,
    BT_PORT_ERROR = 3
} bt_port_state_t;

/* One stored bond.  link_key_type is the HCI Link Key Type. */
typedef struct {
    uint8_t addr[6];
    uint8_t link_key_type;
} bt_port_bond_t;

/* ---- Callbacks: backend -> bridge_manager (all on the BT thread) ---- */
typedef struct {
    /* Controller state changed. */
    void (*on_state)(bt_port_state_t state);
    /* ACL link established.  outgoing = true when the Bridge initiated it. */
    void (*on_acl_connected)(const uint8_t addr[6], bool outgoing);
    /* ACL link gone.  hci_reason is the HCI disconnect reason. */
    void (*on_acl_disconnected)(const uint8_t addr[6], uint8_t hci_reason);
    /* Pairing needs confirmation.  The bridge calls bt_port_pairing_reply()
       either synchronously (inside this callback) or later. */
    void (*on_pairing_confirm)(const uint8_t addr[6], uint32_t numeric, bool show_numeric);
    /* Pairing finished.  hci_status 0 = success; bonded = link key stored. */
    void (*on_pairing_complete)(const uint8_t addr[6], uint8_t hci_status, bool bonded);
    /* A peer wants to open an RFCOMM channel to us.  Return true to accept. */
    bool (*on_rfcomm_incoming)(const uint8_t addr[6], uint8_t channel);
    /* RFCOMM session open (incoming or outgoing).  initial_credits is the
       number of credits the backend already granted to the peer when the
       channel was created; they count as outstanding. */
    void (*on_rfcomm_opened)(const uint8_t addr[6], uint8_t channel, uint16_t mtu,
                             bool outgoing, uint8_t initial_credits);
    /* Outgoing connection failed.  stage: 0 = SDP, 1 = RFCOMM.  error is a
       Bridge Protocol error code (BT_ERROR, NOT_FOUND, TIMEOUT, CANCELLED...).
       bt_status is the stack / HCI status, 0 if none. */
    void (*on_rfcomm_connect_failed)(const uint8_t addr[6], uint8_t stage, uint16_t error, uint8_t bt_status);
    /* One RFCOMM packet received (consumes one credit).  len <= mtu.  The
       pointer is only valid during the callback. */
    void (*on_rfcomm_data)(const uint8_t *data, uint16_t len);
    /* bt_port_rfcomm_send() may now be called once. */
    void (*on_rfcomm_can_send)(void);
    /* Session ended.  When acl_lost is true hci_reason is valid, and this
       callback is guaranteed to precede the matching on_acl_disconnected.
       It is also called when an incoming connection that was accepted via
       on_rfcomm_incoming fails before on_rfcomm_opened. */
    void (*on_rfcomm_closed)(bool acl_lost, uint8_t hci_reason);
    /* Inquiry (device discovery) found a device.  rssi is in dBm, 127 =
       unknown.  name / name_len are the raw bytes of the name from the
       extended inquiry response: name_len may be 0, the bytes are not NUL
       terminated, may be longer than 32 and may end in the middle of a UTF-8
       sequence (the bridge truncates / validates).  The pointer is only valid
       during the callback.  The backend does NOT de-duplicate: the same
       device may be reported several times per inquiry. */
    void (*on_inquiry_result)(const uint8_t addr[6], uint32_t class_of_device, int8_t rssi,
                              const uint8_t *name, uint8_t name_len);
    /* The inquiry started by bt_port_inquiry_start() is over: exactly once
       per successful start, always after its last on_inquiry_result.
       bt_status is the HCI status (0 = none / success); cancelled = it ended
       because of bt_port_inquiry_stop(). */
    void (*on_inquiry_complete)(uint8_t bt_status, bool cancelled);
    /* Called periodically, period <= 250 ms. */
    void (*on_tick)(void);
    /* Landing point of bt_port_post(). */
    void (*on_post)(void);
} bt_port_callbacks_t;

/* Register the callbacks.  The pointer must stay valid forever. */
void bt_port_set_callbacks(const bt_port_callbacks_t *cb);

/* ---- State queries ---- */
bt_port_state_t bt_port_get_state(void);
void        bt_port_get_local_addr(uint8_t addr[6]);  /* all zero while not ready */
const char *bt_port_get_local_name(void);             /* UTF-8, NUL terminated */
uint8_t     bt_port_get_server_channel(void);         /* 0 = not listening */
uint32_t    bt_port_now_ms(void);                     /* monotonic, wraps at 2^32 */

/* ---- GAP / pairing ---- */
void bt_port_set_discoverable(bool enable);
void bt_port_set_connectable(bool enable);
/* Whether pairing with unbonded devices (and storing the link key) is
   allowed.  When false, pairing attempts by unknown devices are rejected. */
void bt_port_set_pairing_allowed(bool allowed);
void bt_port_pairing_reply(const uint8_t addr[6], bool accept);
int  bt_port_acl_disconnect(const uint8_t addr[6]);   /* 0 = started; non-0 = no such connection */

/* ---- Bonding ---- */
int  bt_port_bond_count(void);
int  bt_port_bond_list(bt_port_bond_t *out, int max); /* returns number of entries written */
bool bt_port_bond_delete(const uint8_t addr[6]);      /* false = not found */
void bt_port_bond_clear(void);

/* ---- RFCOMM (at most one session or one outgoing connection at a time) ---- */
/* uuid128 != NULL: SDP query for the RFCOMM channel first; otherwise use
   channel directly.  Returns 0 = started, otherwise a Bridge Protocol error
   code.  While the outgoing connection is in progress the target address is
   treated as authorised for pairing,
   but only if no link key is stored for that address. */
uint16_t bt_port_rfcomm_connect(const uint8_t addr[6], uint8_t channel, const uint8_t *uuid128);
/* Close the session, or cancel the outgoing connection in progress.  The
   result is reported via on_rfcomm_closed / on_rfcomm_connect_failed(CANCELLED). */
void bt_port_rfcomm_disconnect(void);
void bt_port_rfcomm_grant_credits(uint8_t credits);
/* on_rfcomm_can_send will follow, possibly before this function returns. */
void bt_port_rfcomm_request_send(void);
/* Only inside on_rfcomm_can_send; len <= mtu.  Returns 0 = success.  The
   backend copies the data before returning. */
int  bt_port_rfcomm_send(const uint8_t *data, uint16_t len);

/* ---- Inquiry (at most one at a time; never together with RFCOMM) ---- */
/* Start an inquiry of duration_units x 1.28 s (1..48).  Returns 0 = started,
   otherwise a Bridge Protocol error code (BUSY, BT_NOT_READY, BT_ERROR,
   UNSUPPORTED...).  After a 0 return the backend delivers zero or more
   on_inquiry_result and then exactly one on_inquiry_complete, always from a
   later run-loop pass (never from inside this call).
   Returns BUSY until the on_inquiry_complete of the previous successful
   start has been delivered and the controller is idle.
   When the state leaves WORKING the backend discards its inquiry and either
   delivers its completion before on_state or never delivers it; this is the
   only exception to "exactly one on_inquiry_complete". */
int  bt_port_inquiry_start(uint8_t duration_units);
/* Request cancellation of the running inquiry.  Returns 0 = requested
   (on_inquiry_complete(cancelled = true) still follows, from a later
   run-loop pass) or NOT_CONNECTED = no inquiry is running.  May be called
   when nothing is running or a stop is already in progress: it then returns
   the "nothing running" status (NOT_CONNECTED) or succeeds, without side
   effects (no extra completion, no state change). */
int  bt_port_inquiry_stop(void);

/* ---- Thread safety ---- */
/* Any thread: make the BT thread call on_post() soon.  Multiple posts before
   the callback runs may be coalesced into one call. */
void bt_port_post(void);

#ifdef __cplusplus
}
#endif

#endif /* BT_PORT_H */
