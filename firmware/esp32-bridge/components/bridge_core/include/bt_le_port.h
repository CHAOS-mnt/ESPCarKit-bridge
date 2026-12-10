/*
 * bt_le_port.h - optional Bluetooth LE carrier for the Bridge Protocol byte stream.
 *
 * docs/BRIDGE_PROTOCOL.md section 14: the Bridge is an LE peripheral that advertises the Bridge
 * service, exposes one read-only GATT characteristic (PSM, protocol versions, local address) and
 * accepts ONE LE credit-based L2CAP channel on that PSM. The channel carries the same byte
 * stream as a TCP connection; SDU boundaries mean nothing. This header is the interface between
 * the BTstack backend (components/bluetooth/src/bt_le.c) and the bridge-side transport that
 * feeds the bytes into a Host session.
 *
 * What the module does on its own (spec section 14):
 *   - advertises whenever it is started, the controller is WORKING and no LE link exists;
 *     advertising resumes by itself after a disconnect;
 *   - one LE link, one channel: a second channel (or a channel while one is closing) is
 *     refused; other PSMs are refused by BTstack ("LE_PSM not supported");
 *   - no LE pairing / encryption (pairing requests are answered with "pairing not supported");
 *   - disconnects an LE link that has not opened the channel within 10 s;
 *   - disconnects the LE link whenever the channel closes (BLE has no half-close).
 * The 5 s handshake timeout and everything above the byte stream belong to the caller.
 *
 * Threading: every function may only be called on the BT thread (the BTstack run loop), and
 * every callback is invoked on the BT thread. Callbacks are never invoked from inside a call
 * into this module: results of a call (e.g. on_can_send after bt_le_port_request_send()) are
 * delivered from a later run-loop pass. The caller may call bt_le_port_* functions (except
 * start / stop) from inside callbacks.
 *
 * Receive flow control is expressed in BYTES. The caller reports how many bytes it can accept
 * (bt_le_port_set_rx_space); the module grants L2CAP credits so that the data that can still
 * arrive never exceeds that space: each credit the peer holds reserves BT_LE_PORT_RX_CREDIT_BYTES,
 * and the bytes already received of an SDU not yet delivered stay reserved until it is.
 * Received data is handed over synchronously in on_data and must be consumed there completely
 * (the reported space guarantees room for it). If a peer ever sends more than the reported space
 * (not expected: only if the module's credit accounting were wrong), the data is NOT delivered and the
 * channel is closed with BT_LE_PORT_CLOSE_ERROR - bytes are never dropped silently.
 * BTstack does not reveal how many credits the peer still holds, so the module counts the
 * K-frames that actually arrive (an HCI-level hook, see bt_le.c), whatever the peer's
 * segmentation. A K-frame smaller than BT_LE_PORT_RX_CREDIT_BYTES frees the difference at once
 * (credits can be granted mid-SDU), so with a reported space of at least
 * BT_LE_PORT_RX_MTU + BT_LE_PORT_RX_CREDIT_BYTES - 1 bytes the peer can always get a credit to
 * finish an SDU, however finely it segments it; a smaller space only delays the peer until the
 * caller frees room (backpressure). If receiving stalls anyway (peer silent mid-SDU, or out of
 * credits), a hint is logged, nothing is closed, and the caller's own timeouts have to end the
 * session.
 */
#ifndef BT_LE_PORT_H
#define BT_LE_PORT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Space reserved per receive credit the peer holds (= the local L2CAP MPS). A reported space below
 * this value grants no credit at all; the caller's receive buffer must be at least
 * BT_LE_PORT_RX_MTU + BT_LE_PORT_RX_CREDIT_BYTES - 1 bytes (liveness, see above), a few times
 * BT_LE_PORT_RX_MTU is a sensible size. */
#define BT_LE_PORT_RX_CREDIT_BYTES 247u
/* Largest len ever passed to on_data (= the local L2CAP MTU offered to the peer; one SDU of this
 * size plus its 2-byte length fills two K-frames of BT_LE_PORT_RX_CREDIT_BYTES). */
#define BT_LE_PORT_RX_MTU 492u

/* Why the channel closed (on_channel_closed). */
typedef enum {
    BT_LE_PORT_CLOSE_PEER = 0,      /* the peer closed the channel (or BTstack did, see below) */
    BT_LE_PORT_CLOSE_LINK_LOST = 1, /* the LE link went down without a local request */
    BT_LE_PORT_CLOSE_LOCAL = 2,     /* after bt_le_port_close() / _abort() / _stop() */
    BT_LE_PORT_CLOSE_ERROR = 3,     /* the module closed it: the peer sent more than the reported space,
                                       or broke the LE credit rules (flow-control violation); a local
                                       close already under way keeps its reason (LOCAL) */
} bt_le_port_close_reason_t;

/* ---- Callbacks: module -> caller (all on the BT thread, never from inside a module call) ---- */
typedef struct {
    /* An LE link to a central was established (addr / addr_type as seen by the controller; iOS
       uses a random resolvable address, so this is for logging only). */
    void (*on_connected)(const uint8_t addr[6], uint8_t addr_type);
    /* The LE link is gone. Always after on_channel_closed of a channel on that link. */
    void (*on_disconnected)(uint8_t hci_reason);
    /* The channel is open. peer_mtu is the peer's L2CAP MTU; max_send = min(peer_mtu, the
       module's TX buffer) is the largest len bt_le_port_send() accepts. Receive credits for the
       space known when the channel was accepted have been granted (as initial credits); space
       reported while the channel was being opened is granted from a later run-loop pass, shortly
       after this callback. */
    void (*on_channel_opened)(uint16_t peer_mtu, uint16_t max_send);
    /* The channel is closed (exactly once per on_channel_opened). The module then disconnects
       the LE link (on_disconnected follows). hci_reason is the HCI disconnect reason when the
       LE link went down together with the channel (always for LINK_LOST, possibly for LOCAL /
       ERROR), else 0. After a flow-control violation by the peer (data without
       credit, SDU larger than the MTU, ...) the module closes the channel and the LE link
       locally at once and normally reports ERROR; if a local close (LOCAL) was already under
       way when the violation was detected, no new close is requested and the channel closes
       with that reason (LOCAL). Data received meanwhile is never passed to on_data. */
    void (*on_channel_closed)(bt_le_port_close_reason_t reason, uint8_t hci_reason);
    /* Received bytes (one L2CAP SDU, 1..BT_LE_PORT_RX_MTU bytes, never more than the space
       reported via bt_le_port_set_rx_space minus the bytes delivered since). The pointer is
       only valid during the callback; consume everything before returning. The delivered bytes
       are subtracted from the reported space automatically. */
    void (*on_data)(const uint8_t *data, uint16_t len);
    /* bt_le_port_send() may now be called once (answer to bt_le_port_request_send()). */
    void (*on_can_send)(void);
} bt_le_port_callbacks_t;

/*
 * Start the carrier: register the L2CAP service (PSM from the backend configuration) and the
 * GATT database, and advertise whenever the controller is WORKING and no LE link exists.
 * version_min / version_max are published in the GATT characteristic. cb must stay valid until
 * bt_le_port_stop(). May be called before the Bluetooth backend is initialised (the start then
 * takes effect during initialisation). Not from inside a callback.
 * Returns 0 = started, -1 = BLE carrier not enabled / not compiled in, -2 = already started,
 * -3 = BTstack refused the L2CAP service (logged).
 */
int bt_le_port_start(const bt_le_port_callbacks_t *cb, uint8_t version_min, uint8_t version_max);

/* Stop advertising, unregister the L2CAP service and disconnect the LE link, if any. The
 * resulting on_channel_closed(LOCAL) / on_disconnected are still delivered (later). The GATT
 * database stays registered (BTstack has no way to remove it) but is unreachable without
 * advertising. Not from inside a callback. */
void bt_le_port_stop(void);

bool bt_le_port_is_started(void);

/* Absolute number of bytes the caller can accept from now on via on_data (not a delta). Call it
 * before the channel opens (it determines the initial credits) and whenever space is freed; it
 * may also be called inside on_data, with the value after that data has been consumed. Credits
 * already granted cannot be revoked: the reported value must not drop below what the caller
 * reported before minus what has been delivered since. Persists across channels; report the full
 * space again after a channel closed. */
void bt_le_port_set_rx_space(size_t bytes);

/* Ask for on_can_send. It follows (from a later run-loop pass) once the channel is open and no
 * SDU is in flight. Coalesces; ignored while no channel is open or a close was requested. */
void bt_le_port_request_send(void);

/* Only inside on_can_send, at most once per on_can_send, 1 <= len <= max_send. The data is
 * copied into the module's TX buffer (BTstack does not copy it); the next on_can_send comes only
 * after BTstack has handed the whole SDU to the controller (L2CAP_EVENT_PACKET_SENT). If the peer
 * grants no credits the SDU never completes and on_can_send does not come again - the caller's
 * write-stall timeout applies. Returns 0 = accepted, < 0 = misuse / no channel, > 0 = BTstack
 * status (nothing was sent). */
int bt_le_port_send(const uint8_t *data, uint16_t len);

/* End the session after the SDU in flight (if any) has been handed to the controller: then the
 * channel is disconnected, and the LE link after on_channel_closed. Use it after sending a final
 * ERROR frame. If the SDU or the channel disconnect does not complete within 3 s, the LE link is
 * dropped. Without an open channel the LE link is disconnected. Data received after the call is
 * discarded, on_can_send is no longer delivered. */
void bt_le_port_close(void);

/* Like bt_le_port_close(), but drops the LE link right away (a queued SDU may be lost). */
void bt_le_port_abort(void);

#ifdef __cplusplus
}
#endif

#endif /* BT_LE_PORT_H */
