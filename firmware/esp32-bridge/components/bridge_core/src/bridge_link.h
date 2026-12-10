/*
 * bridge_link.h - the object shared by the BT thread (bridge_manager) and the
 * net thread (tcp_transport, whose protocol logic is in host_session.c),
 * protected by one mutex.  "net thread" below means the carrier thread that
 * drives the host sessions.
 * See docs/FIRMWARE_ARCHITECTURE.md section 3 ("共享对象").
 *
 * Ownership rules (every field is accessed with `mutex` held unless noted):
 *
 *   b2h            BT thread pushes complete frames, net thread pops them.
 *                  b2h.gen is the host generation the queued frames are for;
 *                  only the BT thread changes it (attach / detach), and the
 *                  net thread only pops while b2h.gen == its connection's gen.
 *   h2b            net thread writes DATA payload, BT thread consumes it.
 *                  The net thread may only write while the frame's session id
 *                  equals h2b_session AND its connection's gen equals h2b_gen.
 *                  Both are written by the BT thread together with clearing the
 *                  ring, so bytes of an old session or an old host can never
 *                  reach a new session.
 *   cmdq           net thread pushes host commands (tagged with the host gen),
 *                  BT thread pops.
 *   want_gen       generation of the authenticated session that should be
 *                  attached (0 = none), written only through
 *                  blink_host_claim() / blink_host_release() (host_session.c,
 *                  on the carrier's thread).  The BT thread compares it with
 *                  its own attached generation and attaches / detaches.
 *                  Lifecycle changes are therefore never lost and never need
 *                  queue space (see bridge_manager.c "Host lifecycle").
 *   want_carrier   carrier (transport) whose session holds want_gen.
 *   next_gen       next generation blink_host_claim() hands out.
 *   kill_gen/code  BT thread asks the net thread to close the connection of
 *                  that generation with ERROR(code) (SLOW_CONSUMER); also set
 *                  by bpair_clear_binding() on any thread (AUTH_FAILED: the
 *                  host's PSK was revoked).  Whoever sets it wakes BLINK_ALL.
 *   net_wait_*     carrier wait masks, bit BLINK_BIT(carrier) per waiting
 *                  carrier: set by a carrier's session when it is blocked on
 *                  the BT thread (nothing to send / h2b full / cmdq full /
 *                  commands unanswered); the BT thread takes the whole mask
 *                  (clears it) when it changes the condition and wakes exactly
 *                  the carriers whose bits were set (blink_wake_carriers).
 *                  Setting and testing happen under the mutex, so no wake-up
 *                  can be lost, and two carriers waiting on the same
 *                  condition are both woken.
 *   service_pending  carriers that run on the BT thread (bt_carriers) and
 *                  were woken: blink_wake_carriers() sets the bit and posts;
 *                  the manager clears the mask and calls their service
 *                  routines at the end of its on_post / on_tick callbacks.
 *   bt_deadline    (BT thread only, no mutex) per BT-thread carrier: the
 *                  bplat_now_ms() time at which blink_run_services() calls
 *                  its service routine even without a wake-up (its timers);
 *                  0 = none.  Resolution: the manager's on_tick period.
 *   credit_starved set by the BT thread when it granted fewer RFCOMM credits
 *                  than it would like; the net thread clears it and calls
 *                  bt_port_post() after popping frames from b2h.
 *
 * Generations are 32-bit, assigned by blink_host_claim() under the mutex
 * (whichever carrier authenticates), never 0, strictly increasing (wrap
 * after 2^32 authenticated connections is ignored).
 *
 * Carriers (single host across transports, BRIDGE_PROTOCOL.md §4.4 / §14.6):
 * every transport that runs host sessions registers under a carrier index,
 * before any thread runs (the registration fields are immutable afterwards):
 *   - a carrier with its own thread (TCP) registers a wake function
 *     (blink_register_carrier; callable from any thread, e.g. blink_wake_net);
 *   - a carrier whose sessions are driven from the BT thread (BLE, §14)
 *     registers a service routine (blink_register_bt_carrier).  Waking it
 *     never calls it directly: the bit is set in service_pending and the BT
 *     thread is posted; bridge_manager calls the routine from its on_post /
 *     on_tick callbacks after its own link processing (never nested inside
 *     manager processing, never with the mutex held).
 * Every wake-up goes through blink_wake_carriers(mask):
 *   - wait flags (net_wait_*): only the carriers whose bits were set;
 *   - attach (BRIDGE_READY queued) and kill_gen: every registered carrier
 *     (rare; the TCP carrier was always woken there);
 *   - pre-emption: when a session of carrier A claims the host while a
 *     session of carrier B holds it, B is woken; its session sees
 *     want_gen != its gen at the next hs_poll() and ends with
 *     ERROR(SESSION_REPLACED).
 *
 * Claim point (stale generations): blink_host_claim() publishes the new
 * want_gen inside one critical section.  From that critical section on,
 * nothing the previous generation sends takes effect:
 *   - host_session drops its DATA (not written to h2b) and its commands
 *     (not queued) once want_gen != its gen (checked under the mutex at
 *     delivery);
 *   - the BT thread drops every command it pops (pop and want_gen read in
 *     one critical section) whose gen is not want_gen, and never hands h2b
 *     bytes to RFCOMM while want_gen names another generation than h2b_gen
 *     (checked in the same critical section as the ring peek), so bytes
 *     queued before the claim are discarded by the detach instead of sent.
 * Commands popped / bytes peeked before the claim's critical section are
 * ordered before the claim and complete normally.  A release (want_gen -> 0)
 * is not a claim: the released generation's queued commands / bytes are
 * still handled until the BT thread detaches (unchanged behaviour).
 */
#ifndef BRIDGE_LINK_H
#define BRIDGE_LINK_H

#include <stdbool.h>
#include <stdint.h>

#include "bridge.h"
#include "bridge_platform.h"
#include "frame_queue.h"

#ifdef __cplusplus
extern "C" {
#endif

#define BRIDGE_NAME_MAX 248u   /* Bluetooth local name limit */
#define BRIDGE_PSK_MAX  128u

/* Validated copy of bridge_config_t plus the copied strings.  Immutable after
   bridge_init(); read without locking by both threads - except psk /
   psk_len: read ONLY through bpair_current_psk() (bridge_pairing.h).  With
   pairing supported they are read under the link mutex and wiped (psk zeroed,
   psk_len 0) by bridge_pairing.c, under the mutex, once a pairing or a
   clear-binding replaced the configured token (the replaced token is then no
   longer needed anywhere). */
typedef struct {
    bridge_config_t c;          /* string pointers below replace c.psk / c.bridge_name */
    char name[BRIDGE_NAME_MAX + 1];
    uint8_t name_len;
    uint8_t psk[BRIDGE_PSK_MAX];
    uint8_t psk_len;
} bridge_rtcfg_t;

#define BLINK_MAX_CARRIERS 2u   /* TCP + BLE (BRIDGE_PROTOCOL.md §14) */
#define BLINK_CARRIER_TCP  0u
#define BLINK_CARRIER_BLE  1u   /* ble_transport.c, driven from the BT thread */
#define BLINK_BIT(c)       ((uint8_t)(1u << (c)))   /* carrier bit in the wait / service masks */
#define BLINK_ALL          ((uint8_t)((1u << BLINK_MAX_CARRIERS) - 1u))
_Static_assert(BLINK_MAX_CARRIERS <= 8u, "carrier masks are uint8_t");

/* Host pairing state (BRIDGE_PROTOCOL.md §4.5; bridge_pairing.[ch]).  Every
   field except `supported` and `cfg` is accessed with the link mutex held,
   only through bridge_pairing.c (exception: blink_host_claim() in bridge.c
   compares `epoch`).
     supported       immutable after bpair_init(): pairing_enable &&
                     auth_required && bplat_pairing_available().  While false
                     nothing below is used and no session takes the mutex for
                     pairing (behaviour identical to a build without pairing).
     cfg             immutable after bpair_init(): the run-time config whose
                     psk / psk_len are the configured token (wiped under the
                     mutex once psk_set, see bridge_rtcfg_t).
     psk / psk_set   the PSK in effect once a pairing or a clear-binding
                     replaced the configured one (bridge_rtcfg_t.psk); the
                     configured one applies while psk_set is false.
     epoch           incremented on every PSK replacement (pairing commit,
                     clear-binding).  A session records the epoch of the PSK
                     its AUTH was verified against (bpair_current_psk(), or
                     the epoch its own commit produced); blink_host_claim()
                     refuses the claim if it changed, so a session verified
                     against a revoked PSK never becomes the host session.
     bound           §4.5 "已绑定": set by a pairing commit, or by the first
                     successful normal AUTH on an unbound bridge
                     (bpair_auth_succeeded(), persisted first); cleared by a
                     clear-binding.
     window_open / window_until (bplat_now_ms() deadline; the window
                     counts as closed from the deadline on, bpair_tick()
                     turns that into window_open = false + notification).
     window_auto     the open window is the one bpair_init() opened at start
                     on an unbound bridge: the first bound mark of a normal
                     AUTH closes it (bpair_auth_succeeded()).  Cleared by
                     every other open (bpair_open_window(), clear-binding
                     with a window) and by every close.
     op              the single pairing slot: ticket of the session's pairing
                     in progress (PAIR_REQUEST accepted .. commit / failure /
                     session end), 0 = free; carrier = its carrier; phase.
     computing       ticket of the platform X25519 computation in flight
                     (bplat_x25519_start() .. bridge_pairing_x25519_done()),
                     0 = none.  Outlives `op` when the session ends first, so
                     at most one computation is ever in flight.
     rc / own_pub / shared  the result mailbox (phase COMPUTED); wiped when
                     taken or when the slot is released.
     storing         bplat_pairing_store() is running (commit, clear or the
                     bound mark): serialises the writers of the persistent
                     PSK.  Nothing changes the PSK / epoch while it is set.
     store_waiters   carriers (BLINK_BIT) whose session's commit found
                     `storing` set by the bound mark: woken when it ends. */
typedef enum {
    BPAIR_PH_NONE = 0,
    BPAIR_PH_COMPUTING,   /* bplat_x25519_start() called, waiting for done() */
    BPAIR_PH_COMPUTED,    /* result in the mailbox, not yet taken by the session */
    BPAIR_PH_KEYED,       /* PAIR_RESPONSE sent; the session waits for AUTH with the new PSK */
    BPAIR_PH_STORING      /* AUTH verified; bplat_pairing_store() running */
} bpair_phase_t;

typedef struct {
    bool supported;
    bool bound;
    bool window_open;
    bool window_auto;
    bool psk_set;
    bool storing;
    uint8_t psk_len;
    uint8_t carrier;
    uint8_t phase;              /* bpair_phase_t */
    uint8_t store_waiters;
    bridge_rtcfg_t *cfg;
    uint32_t epoch;
    uint64_t window_until;
    uint32_t op;
    uint32_t next_op;
    uint32_t computing;
    uint64_t computing_since;
    int rc;
    uint8_t own_pub[32];
    uint8_t shared[32];
    uint8_t psk[BRIDGE_PSK_MAX];
} blink_pair_t;

typedef struct bridge_link bridge_link_t;
typedef void (*blink_wake_fn)(bridge_link_t *l);
typedef void (*blink_service_fn)(bridge_link_t *l);

struct bridge_link {
    bplat_mutex_t *mutex;
    int wake_fd;                /* immutable after init */
    /* Carrier registrations: immutable after init (see "Carriers" above). */
    blink_wake_fn carrier_wake[BLINK_MAX_CARRIERS];
    blink_service_fn carrier_service[BLINK_MAX_CARRIERS];
    uint8_t bt_carriers;        /* BLINK_BIT of every carrier with a service routine */
    uint64_t bt_deadline[BLINK_MAX_CARRIERS];   /* BT thread only (see above) */

    b2hq_t b2h;
    bring_t h2b;
    bcmdq_t cmdq;

    /* BT thread -> net thread */
    uint16_t h2b_session;
    uint32_t h2b_gen;
    uint32_t kill_gen;
    uint16_t kill_code;
    uint32_t attached_gen;      /* informational (bridge_get_stats) */
    uint16_t session_id;        /* informational (bridge_get_stats) */

    /* carriers -> BT thread (blink_host_claim / blink_host_release) */
    uint32_t want_gen;
    uint32_t next_gen;          /* 0 = not started (treated as 1) */
    uint8_t want_carrier;

    /* wake-up flags (net_wait_*: carrier masks, BLINK_BIT(carrier)) */
    uint8_t net_wait_b2h;
    uint8_t net_wait_h2b;
    uint8_t net_wait_cmd;
    uint8_t service_pending;    /* BT-thread carriers to service (see above) */
    bool credit_starved;

    /* counters */
    uint32_t rx_bytes;          /* RFCOMM -> host (BT thread) */
    uint32_t tx_bytes;          /* host -> RFCOMM (BT thread) */
    uint32_t dropped_bytes;     /* host DATA for a stale session (net thread) */
    uint32_t host_sessions;     /* attaches (BT thread) */

    /* Command completion (a READY connection whose peer half-closed waits
       until every command it sent is answered, tcp_transport.c):
       cmd_pushed counts entries the net thread pushed into cmdq, cmd_done the
       entries the BT thread popped and finished (executed - RESPONSE / PONG
       already in b2h - or dropped as stale).  Only compared for equality.
       net_wait_cmd_done: carrier mask, set while a session waits for
       cmd_done == cmd_pushed; the BT thread clears it and wakes those
       carriers when it finishes a command. */
    uint32_t cmd_pushed;
    uint32_t cmd_done;
    uint8_t net_wait_cmd_done;

    /* Host pairing (see blink_pair_t above). */
    blink_pair_t pair;
};

static inline void blink_lock(bridge_link_t *l) { bplat_mutex_lock(l->mutex); }
static inline void blink_unlock(bridge_link_t *l) { bplat_mutex_unlock(l->mutex); }
static inline void blink_wake_net(bridge_link_t *l) { bplat_wake_signal(l->wake_fd); }

/* Carrier registration, wake-ups and host arbitration (bridge.c).  Except
   for the two registration functions they take the mutex themselves: never
   call them with it held. */

/* Register the wake function of a carrier that has its own thread (before
   any thread runs).  NULL clears it. */
void blink_register_carrier(bridge_link_t *l, unsigned carrier, blink_wake_fn wake);
/* Register a carrier whose host sessions are driven from the BT thread
   (before any thread runs).  `service` is called on the BT thread, from
   bridge_manager's on_post / on_tick callbacks after the manager's own link
   processing and without the mutex held, whenever the carrier was woken (a
   wait flag it set was cleared, a host was attached, a kill was requested,
   or another carrier pre-empted its host session).  It must drive the
   carrier's sessions (hs_poll, hs_tx_fill, output, hs_tick, ...) and may
   call any hs_* / bt_port_* function; it must not call bridge_manager
   functions.  Takes precedence over a wake function of the same carrier. */
void blink_register_bt_carrier(bridge_link_t *l, unsigned carrier, blink_service_fn service);
/* Wake the carriers in `mask` (BLINK_BIT): wake functions are called at
   once; BT-thread carriers are marked in service_pending and the BT thread
   is posted.  Any thread. */
void blink_wake_carriers(bridge_link_t *l, uint8_t mask);
/* BT thread only (bridge_manager): call the service routine of every
   BT-thread carrier marked in service_pending (clearing the marks) or whose
   bt_deadline has passed (clearing it). */
void blink_run_services(bridge_link_t *l);
/* BT thread only, for a BT-thread carrier (its timer): have its service
   routine called by blink_run_services() once bplat_now_ms() >= when_ms,
   replacing any earlier deadline; 0 = none.  The routine runs from the
   manager's next on_post / on_tick after that time (on_tick period <= 250 ms). */
void blink_set_bt_deadline(bridge_link_t *l, unsigned carrier, uint64_t when_ms);
/* A session of `carrier` authenticated: allocate the next generation and make
   it the wanted host (want_gen).  If a session of another carrier held it,
   that carrier is woken through blink_wake_carriers(): a wake function is
   called at once, a BT-thread carrier is only marked and the BT thread
   posted (its session ends from its service routine).  Posts the BT thread.
   Returns the new generation (never 0).
   psk_epoch (pairing supported; NULL otherwise = no check): the PSK epoch
   the session's AUTH was verified against.  If l->pair.epoch differs (the
   PSK was replaced since), nothing changes and 0 is returned - checked in
   the same critical section as the claim. */
uint32_t blink_host_claim(bridge_link_t *l, unsigned carrier, const uint32_t *psk_epoch);
/* The session holding `gen` ends: want_gen -> 0 if it is still `gen` (and
   post the BT thread); a pending kill request for `gen` is dropped. */
void blink_host_release(bridge_link_t *l, uint32_t gen);

#ifdef __cplusplus
}
#endif

#endif /* BRIDGE_LINK_H */
