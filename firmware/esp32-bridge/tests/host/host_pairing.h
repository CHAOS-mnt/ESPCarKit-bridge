/* Linux implementation of the pairing hooks of bridge_platform.h (host tests
   and bridge_sim), with knobs for the tests.  X25519 is real (x25519.c).

   bplat_x25519_start() modes:
     HPAIR_SYNC    compute and call done() from inside the call (the fastest
                   platform possible; exercises "done() inside start()");
     HPAIR_MANUAL  remember the request; the test calls hpair_finish() when
                   it wants the result to arrive (on the test's thread, i.e.
                   at any point between two session calls: controllable
                   interleaving, late / stale completions);
     HPAIR_THREAD  a thread computes and calls done() after delay_ms (like
                   the device's worker task).  It writes the observation
                   counters and calls the carrier's wake function: read them
                   only after hpair_join() (hpair_reset() joins too).
   done() goes to bpair_done(g_hpair.link, ...) when g_hpair.link is set (unit
   tests with their own link), else to bridge_pairing_x25519_done(). */
#ifndef HOST_PAIRING_H
#define HOST_PAIRING_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "bridge_link.h"

typedef enum { HPAIR_SYNC = 0, HPAIR_MANUAL = 1, HPAIR_THREAD = 2 } hpair_mode_t;

typedef struct {
    /* knobs */
    bool available;            /* bplat_pairing_available(); default true */
    int mode;                  /* hpair_mode_t */
    uint32_t delay_ms;         /* HPAIR_THREAD */
    bool hold;                 /* HPAIR_THREAD: the worker waits for hpair_release() first */
    int start_rc;              /* != 0: bplat_x25519_start() refuses */
    int compute_rc;            /* != 0: done(op, compute_rc, NULL, NULL) */
    bool fixed_priv;           /* use priv[] instead of a random private key */
    uint8_t priv[32];
    int store_rc;              /* returned by bplat_pairing_store() */
    bridge_link_t *link;       /* see above */
    void (*store_hook)(void);  /* called inside bplat_pairing_store() (interleaving) */

    /* HPAIR_MANUAL: the request not yet finished */
    bool pending;
    uint32_t pend_op;
    uint8_t pend_peer[32];

    /* observations */
    int start_calls;
    int done_calls;
    uint32_t last_op;
    uint8_t last_own_pub[32];  /* bridge_pub of the last computation */
    int store_calls;
    char stored_psk[129];      /* last successfully stored, NUL-terminated */
    size_t stored_len;
    bool stored_bound;
    int notify_calls;
} hpair_t;

extern hpair_t g_hpair;

/* Defaults: available, HPAIR_SYNC, everything else 0 / NULL.  Joins a
   HPAIR_THREAD worker first. */
void hpair_reset(void);
/* HPAIR_THREAD: wait until the last worker returned (done() and its wake-up
   included).  Returns false if none was running. */
bool hpair_join(void);
/* HPAIR_THREAD + hold: let the worker of the last start go on. */
void hpair_release(void);
/* HPAIR_MANUAL: deliver the pending result now (rc = g_hpair.compute_rc).
   Returns false if nothing was pending. */
bool hpair_finish(void);

#endif
