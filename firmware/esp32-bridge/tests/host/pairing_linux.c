/* Pairing hooks of bridge_platform.h for Linux (host tests, bridge_sim).
   See host_pairing.h.  Strong definitions: they override the weak defaults
   of bridge_core (src/bplat_pairing_weak.c). */
#include "host_pairing.h"

#include <pthread.h>
#include <stdlib.h>
#include <string.h>

#include "bridge.h"
#include "bridge_pairing.h"
#include "bridge_platform.h"
#include "x25519.h"

hpair_t g_hpair = { .available = true };

/* HPAIR_THREAD: the worker of the last start (joinable; hpair_join()), and
   the gate a `hold` worker waits at (hpair_release()). */
static pthread_t s_worker;
static bool s_worker_running;
static pthread_mutex_t s_gate_mx = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t s_gate_cv = PTHREAD_COND_INITIALIZER;
static bool s_gate_open;

void hpair_release(void)
{
    pthread_mutex_lock(&s_gate_mx);
    s_gate_open = true;
    pthread_cond_broadcast(&s_gate_cv);
    pthread_mutex_unlock(&s_gate_mx);
}

bool hpair_join(void)
{
    if (!s_worker_running) {
        return false;
    }
    pthread_join(s_worker, NULL);
    s_worker_running = false;
    return true;
}

void hpair_reset(void)
{
    hpair_release();      /* a held worker must not block the join */
    (void)hpair_join();   /* never leave a worker running into the next test */
    memset(&g_hpair, 0, sizeof(g_hpair));
    g_hpair.available = true;
    g_hpair.mode = HPAIR_SYNC;
}

static void deliver(uint32_t op, int rc, const uint8_t *own_pub, const uint8_t *shared)
{
    g_hpair.done_calls++;
    if (g_hpair.link != NULL) {
        bpair_done(g_hpair.link, op, rc, own_pub, shared);
    } else {
        bridge_pairing_x25519_done(op, rc, own_pub, shared);
    }
}

/* Compute and deliver (any thread). */
static void compute(uint32_t op, const uint8_t peer[32], int rc, bool fixed, const uint8_t fixed_priv[32])
{
    if (rc != 0) {
        deliver(op, rc, NULL, NULL);
        return;
    }
    uint8_t priv[32], pub[32], shared[32];
    if (fixed) {
        memcpy(priv, fixed_priv, 32);
    } else {
        bplat_random(priv, sizeof(priv));
    }
    x25519_base(pub, priv);
    x25519(shared, priv, peer);
    memcpy(g_hpair.last_own_pub, pub, 32);
    deliver(op, 0, pub, shared);
    bpair_wipe(priv, sizeof(priv));
    bpair_wipe(shared, sizeof(shared));
}

bool bplat_pairing_available(void)
{
    return g_hpair.available;
}

typedef struct {
    uint32_t op;
    uint32_t delay_ms;
    int rc;
    bool fixed;
    bool hold;
    uint8_t priv[32];
    uint8_t peer[32];
} job_t;

static void *worker(void *arg)
{
    job_t *j = arg;
    if (j->hold) {
        pthread_mutex_lock(&s_gate_mx);
        while (!s_gate_open) {
            pthread_cond_wait(&s_gate_cv, &s_gate_mx);
        }
        pthread_mutex_unlock(&s_gate_mx);
    }
    if (j->delay_ms) {
        bplat_sleep_ms(j->delay_ms);
    }
    compute(j->op, j->peer, j->rc, j->fixed, j->priv);
    bpair_wipe(j, sizeof(*j));
    free(j);
    return NULL;
}

int bplat_x25519_start(const uint8_t peer_pub[32], uint32_t op)
{
    g_hpair.start_calls++;
    g_hpair.last_op = op;
    if (g_hpair.start_rc != 0) {
        return g_hpair.start_rc;
    }
    switch (g_hpair.mode) {
    case HPAIR_MANUAL:
        g_hpair.pending = true;
        g_hpair.pend_op = op;
        memcpy(g_hpair.pend_peer, peer_pub, 32);
        return 0;
    case HPAIR_THREAD: {
        (void)hpair_join();   /* the core never starts a second one before done() anyway */
        job_t *j = calloc(1, sizeof(*j));
        if (j == NULL) {
            return -1;
        }
        j->op = op;
        j->delay_ms = g_hpair.delay_ms;
        j->rc = g_hpair.compute_rc;
        j->fixed = g_hpair.fixed_priv;
        j->hold = g_hpair.hold;
        memcpy(j->priv, g_hpair.priv, 32);
        memcpy(j->peer, peer_pub, 32);   /* peer_pub is only valid during this call */
        pthread_mutex_lock(&s_gate_mx);
        s_gate_open = false;
        pthread_mutex_unlock(&s_gate_mx);
        if (pthread_create(&s_worker, NULL, worker, j) != 0) {
            free(j);
            return -1;
        }
        s_worker_running = true;
        return 0;
    }
    case HPAIR_SYNC:
    default:
        compute(op, peer_pub, g_hpair.compute_rc, g_hpair.fixed_priv, g_hpair.priv);
        return 0;
    }
}

bool hpair_finish(void)
{
    if (!g_hpair.pending) {
        return false;
    }
    g_hpair.pending = false;
    compute(g_hpair.pend_op, g_hpair.pend_peer, g_hpair.compute_rc, g_hpair.fixed_priv, g_hpair.priv);
    return true;
}

int bplat_pairing_store(const char *psk, size_t psk_len, bool bound)
{
    g_hpair.store_calls++;
    if (g_hpair.store_hook) {
        g_hpair.store_hook();
    }
    if (g_hpair.store_rc != 0) {
        return g_hpair.store_rc;
    }
    if (psk_len >= sizeof(g_hpair.stored_psk)) {
        return -1;
    }
    memcpy(g_hpair.stored_psk, psk, psk_len);
    g_hpair.stored_psk[psk_len] = '\0';
    g_hpair.stored_len = psk_len;
    g_hpair.stored_bound = bound;
    return 0;
}

void bplat_pairing_state_changed(void)
{
    g_hpair.notify_calls++;
}
