/*
 * bridge_manager.h - session state machine, policies and RFCOMM flow control.
 *
 * Runs entirely on the BT thread: every function here and every callback in
 * the table returned by bmgr_callbacks() must only be called on the BT
 * thread.  It never blocks: it only takes the bridge_link mutex for short
 * copies, calls non-blocking bt_port_* functions and wakes carriers
 * (blink_wake_carriers).  At the end of on_post / on_tick it calls the
 * service routines of woken BT-thread carriers (blink_run_services).
 */
#ifndef BRIDGE_MANAGER_H
#define BRIDGE_MANAGER_H

#include <stdbool.h>
#include <stdint.h>

#include "bridge_link.h"
#include "bt_port.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Max RFCOMM credits outstanding at any time (BTstack caps at 255). */
#define BMGR_MAX_CREDITS      32u
/* Max bonds reported by LIST_BONDS. */
#define BMGR_MAX_BONDS        32u
/* ACL links tracked for status / BT_DISCONNECT. */
#define BMGR_MAX_ACL          4u
/* Pairing confirmations that can wait for the host at the same time. */
#define BMGR_MAX_CONFIRMS     2u
/* Distinct devices one inquiry remembers for de-duplication (BRIDGE_PROTOCOL.md
   §6.9: firmware default 24); further new addresses count as dropped. */
#define BMGR_INQUIRY_MAX_DEVICES 24u
/* Inquiry guard: the backend must complete within duration + this, or this
   long after a stop request; otherwise the bridge forces the inquiry idle. */
#define BMGR_INQUIRY_GUARD_MS 5000u

/* b2h bytes one RFCOMM credit may consume: an RFCOMM packet of up to mtu
   bytes becomes ceil(mtu / 1024) DATA frames (8-byte header each).  For
   mtu <= 1024 this is 8 + mtu.  Pure function, any thread. */
uint32_t bmgr_frame_cost(uint32_t mtu);

/* Reset all manager state.  link and cfg must outlive the manager. */
void bmgr_init(bridge_link_t *link, const bridge_rtcfg_t *cfg);

/* Callback table to pass to bt_port_set_callbacks(). */
const bt_port_callbacks_t *bmgr_callbacks(void);

/* RFCOMM session states (exposed for tests and diagnostics). */
typedef enum {
    BMGR_RS_IDLE = 0,             /* no session, no outgoing connection */
    BMGR_RS_CONNECTING,           /* outgoing connection in progress */
    BMGR_RS_CONNECT_CANCELLING,   /* cancel requested, waiting for the backend */
    BMGR_RS_INCOMING,             /* incoming accepted, waiting for on_rfcomm_opened */
    BMGR_RS_OPEN,                 /* session open */
    BMGR_RS_CLOSING               /* close requested, waiting for on_rfcomm_closed */
} bmgr_rstate_t;

/* Inquiry states (exposed for tests and diagnostics). */
typedef enum {
    BMGR_INQ_IDLE = 0,            /* no inquiry */
    BMGR_INQ_ACTIVE,              /* started, waiting for results / on_inquiry_complete */
    BMGR_INQ_STOPPING             /* stop requested (cancel / host gone), waiting for complete */
} bmgr_inq_t;

typedef struct {
    bmgr_rstate_t rstate;
    bool silent;                  /* the session / connection has no host any more */
    uint16_t session_id;
    uint16_t mtu;
    uint32_t credits_out;         /* credits granted and not yet used by the peer */
    uint32_t frame_cost;          /* b2h bytes one credit may consume */
    uint32_t attached_gen;
    uint32_t killed_gen;
    bool pairing_mode;
    bool host_confirms;
    bool connectable;
    uint8_t pending_confirms;
    uint8_t acl_count;
    uint32_t rx_discarded;        /* RFCOMM bytes discarded (no host / closing silently) */
    uint32_t rx_overflow;         /* RFCOMM bytes that did not fit (peer ignored credits) */
    bmgr_inq_t inq;
    bool inq_silent;              /* the inquiry has no host any more */
    uint8_t inq_reported;         /* INQUIRY_RESULTs pushed in the current / last inquiry */
    uint8_t inq_dropped;
    uint8_t inq_devices;          /* entries used in the de-duplication table */
    uint32_t inq_ignored_completes; /* late / duplicate on_inquiry_complete ignored */
} bmgr_debug_t;

void bmgr_get_debug(bmgr_debug_t *out);

#ifdef __cplusplus
}
#endif

#endif /* BRIDGE_MANAGER_H */
