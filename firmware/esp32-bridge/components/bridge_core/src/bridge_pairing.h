/*
 * bridge_pairing.h - Host pairing (BRIDGE_PROTOCOL.md §4.5): the bridge-wide
 * pairing state in bridge_link_t.pair (window, bound mark, PSK in effect, the
 * single pairing slot and the X25519 result mailbox), the key derivation
 * (HKDF-SHA256, RFC 5869, on bplat_hmac_sha256) and the run-time API behind
 * bridge.h's bridge_pairing_*.
 *
 * Threading: every function may be called from any thread unless noted, never
 * with the link mutex held (they take it for short critical sections).
 * bplat_pairing_state_changed() and bplat_pairing_store() are called after the
 * mutex is released.  Session-side functions (bpair_begin / _take_result /
 * _commit / _release / _auth_succeeded) are called by host_session.c on the
 * carrier's thread;
 * bpair_done() on any thread (it only fills the mailbox and wakes the owning
 * carrier through blink_wake_carriers(): no session code runs there).
 *
 * Time: bplat_now_ms() (window deadlines, compute guard).
 */
#ifndef BRIDGE_PAIRING_H
#define BRIDGE_PAIRING_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "bridge.h"
#include "bridge_link.h"
#include "bridge_proto.h"

#ifdef __cplusplus
extern "C" {
#endif

/* A platform computation without done() for this long no longer blocks new
   pairings (it is forgotten; its late done() is ignored). */
#define BPAIR_COMPUTE_GUARD_MS 10000u

/* bpair_take_result() */
typedef enum {
    BPAIR_R_PENDING = 0,   /* still computing */
    BPAIR_R_READY,         /* result taken (rc, own_pub, shared) */
    BPAIR_R_LOST           /* the slot is no longer ours (clear-binding aborted it) */
} bpair_result_t;

/* bpair_commit() */
#define BPAIR_E_LOST   (-1)   /* the slot is no longer ours */
#define BPAIR_E_STORE  (-2)   /* bplat_pairing_store() failed: nothing changed */
#define BPAIR_E_WAIT   (-3)   /* the bound mark is storing: nothing changed, the
                                 carrier is woken when it ends; retry then */

/* bpair_clear_binding() (bridge.h bridge_pairing_clear_binding) */
#define BPAIR_E_INVALID (-1)
#define BPAIR_E_BUSY    (-2)
#define BPAIR_E_STORED  (-3)

/* ---- setup / queries ---------------------------------------------------- */

/* Initialise l->pair (before any thread runs; l->pair must be zeroed, e.g. by
   memset of the link).  supported = cfg pairing_enable && auth_required &&
   platform_available.  Opens the window for pairing_auto_open_ms on an
   unbound bridge (the "automatic" window: the first bound mark of
   bpair_auth_succeeded() closes it).  No notification (the caller decides).  Logs why pairing is
   off when it was enabled in the config.  Returns l->pair.supported.
   cfg is remembered (l->pair.cfg): with pairing supported its psk / psk_len
   are wiped once the PSK was replaced (bridge_link.h). */
bool bpair_init(bridge_link_t *l, bridge_rtcfg_t *cfg, bool platform_available);

/* Immutable after bpair_init(): no lock. */
static inline bool bpair_supported(const bridge_link_t *l) { return l->pair.supported; }

/* HELLO_ACK flag bits PAIRING_SUPPORTED / PAIRING_OPEN (0 when unsupported:
   then without taking the mutex). */
uint8_t bpair_hello_flags(bridge_link_t *l);

/* Copy the PSK in effect into out (BRIDGE_PSK_MAX bytes); returns its length.
   *epoch = its PSK epoch (read in the same critical section; pass it to
   blink_host_claim() / bpair_auth_succeeded()).  The only reader of the
   configured token (bridge_rtcfg_t.psk).  Unsupported: cfg->psk without
   taking the mutex (it never changes then), *epoch = 0. */
size_t bpair_current_psk(bridge_link_t *l, const bridge_rtcfg_t *cfg, uint8_t out[BRIDGE_PSK_MAX],
                         uint32_t *epoch);

/* in_progress = the slot is unavailable (bpair_begin() would refuse for a
   reason other than the window): a pairing holds it, an X25519 computation
   whose session already ended is still in flight (at most
   BPAIR_COMPUTE_GUARD_MS), or a PSK store is running. */
void bpair_get_state(bridge_link_t *l, bridge_pairing_state_t *out);

/* A normal AUTH (not a pairing) was verified against the PSK of `epoch` and
   the session became the host session: §4.5, the bridge is bound from now
   on.  If pairing is supported, the bridge is not bound yet, no store is
   running and the PSK is still that of `epoch`: persist the bound mark with
   the UNCHANGED PSK (bplat_pairing_store(psk, len, true), on this thread,
   may block for a flash write), then set bound, close the window if it is
   still the automatic one bpair_init() opened (§4.5; a window opened by
   bpair_open_window() or by a clear-binding stays open), and notify.
   Otherwise, and if the store fails (logged), nothing changes (the window
   neither): the next successful AUTH tries again.  Never touches the slot
   or the PSK.  No-op without taking the mutex when pairing is
   unsupported. */
void bpair_auth_succeeded(bridge_link_t *l, uint32_t epoch);

/* ---- session side (host_session.c, carrier thread) ---------------------- */

/* PAIR_REQUEST accepted by the session's parser: take the slot.  Returns the
   op ticket (!= 0), or 0 with *why set ("pairing window closed" / "another
   pairing in progress"): ERROR(PAIRING_NOT_ALLOWED). */
uint32_t bpair_begin(bridge_link_t *l, unsigned carrier, const char **why);
/* Collect the X25519 result of `op`.  READY: *rc, own_pub, shared filled
   (the mailbox is wiped; the slot moves to KEYED). */
bpair_result_t bpair_take_result(bridge_link_t *l, uint32_t op, int *rc, uint8_t own_pub[32],
                                 uint8_t shared[32]);
/* AUTH with the new PSK verified: persist it (bplat_pairing_store(psk,
   true), on this thread), then - only if that succeeded - make it the PSK in
   effect (new epoch -> *epoch), mark bound, close the window and free the
   slot; notify.  0, or BPAIR_E_LOST / BPAIR_E_STORE (nothing changed; the
   slot stays with the session, which releases it when it ends), or
   BPAIR_E_WAIT (the bound mark of bpair_auth_succeeded() is storing right
   now: nothing changed, the slot stays KEYED; the slot's carrier is woken
   when that store ends - call again then). */
int bpair_commit(bridge_link_t *l, uint32_t op, const char *psk, size_t psk_len, uint32_t *epoch);
/* The session's pairing ended without commit: free the slot if it is still
   `op` (a computation in flight stays recorded in `computing`). */
void bpair_release(bridge_link_t *l, uint32_t op);

/* ---- platform side (any thread) ----------------------------------------- */

void bpair_done(bridge_link_t *l, uint32_t op, int rc, const uint8_t *own_pub, const uint8_t *shared);
int bpair_open_window(bridge_link_t *l, uint32_t duration_ms);
void bpair_close_window(bridge_link_t *l);
int bpair_clear_binding(bridge_link_t *l, const char *new_psk, uint32_t window_ms);
/* Window expiry (BT thread: bridge_manager's on_tick).  Notifies once when the
   deadline passed.  No-op when unsupported. */
void bpair_tick(bridge_link_t *l);

/* ---- crypto helpers (pure apart from bplat_hmac_sha256) ------------------ */

/* HKDF-SHA256 (RFC 5869): okm[okm_len] from ikm, salt (salt_len 0 = 32 zero
   bytes, i.e. HMAC with an empty key) and info.  okm_len <= 255 * 32,
   info_len <= 128, salt_len / ikm_len <= 128 (bplat_hmac_sha256 limits).
   Returns 0, or -1 (bad length / HMAC failure; okm then wiped). */
int bpair_hkdf_sha256(const uint8_t *salt, size_t salt_len, const uint8_t *ikm, size_t ikm_len,
                      const uint8_t *info, size_t info_len, uint8_t *okm, size_t okm_len);
/* §4.5: PSK = hex(HKDF-SHA256(shared, client_nonce || server_nonce,
   "EBRG1 pair" || host_pub || bridge_pub, 32)), 64 lowercase characters (no
   NUL).  Returns 0 or -1. */
int bpair_derive_psk(const uint8_t shared[32], const uint8_t client_nonce[BPROTO_NONCE_LEN],
                     const uint8_t server_nonce[BPROTO_NONCE_LEN], const uint8_t host_pub[BPROTO_PAIR_KEY_LEN],
                     const uint8_t bridge_pub[BPROTO_PAIR_KEY_LEN], char psk[BPROTO_PAIR_PSK_LEN]);
/* Overwrite secrets (not optimised away). */
void bpair_wipe(void *p, size_t n);

#ifdef __cplusplus
}
#endif

#endif /* BRIDGE_PAIRING_H */
