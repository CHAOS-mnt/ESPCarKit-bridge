/*
 * bridge_pairing.c - Host pairing state and key derivation (BRIDGE_PROTOCOL.md
 * §4.5).  See bridge_pairing.h; the protocol side (PAIR_REQUEST handling) is
 * in host_session.c.
 *
 * Life of one pairing (single slot, l->pair.op):
 *
 *   carrier thread                       any thread (platform worker)
 *   PAIR_REQUEST -> bpair_begin()          (window open, slot free, no
 *                   op = ticket            computation in flight)
 *   bplat_x25519_start(host_pub, op) --->  X25519 ...
 *                                          bridge_pairing_x25519_done(op, ...)
 *                                            -> bpair_done(): mailbox, phase
 *                                               COMPUTED, wake op's carrier
 *   hs_poll() -> bpair_take_result()  <---
 *   derive PSK, PAIR_RESPONSE (KEYED)
 *   AUTH(new PSK) ok -> bpair_commit(): store (STORING), then PSK / epoch /
 *                   bound / window closed / slot free, notify; claim (epoch
 *                   checked), AUTH_OK, READY.
 *
 * Any failure before the commit only releases the slot (bpair_release):
 * stored PSK, bound mark and window are untouched.  A result arriving after
 * its session ended finds op != its ticket and is dropped; `computing` keeps
 * new pairings out until that result arrived (or BPAIR_COMPUTE_GUARD_MS).
 *
 * Persistent writers (bplat_pairing_store), serialised by `storing`:
 *   commit         new PSK, bound = true            (pairing session)
 *   clear-binding  new token, bound = false         (any thread; BUSY if a
 *                                                    store is running)
 *   bound mark     UNCHANGED PSK, bound = true      (first normal AUTH on an
 *                                                    unbound bridge; skipped
 *                                                    if a store is running;
 *                                                    closes the automatic
 *                                                    window of bpair_init)
 * A commit that finds the bound mark storing waits (BPAIR_E_WAIT, its carrier
 * in store_waiters) instead of failing the pairing.
 */
#include "bridge_pairing.h"

#include <string.h>

#define TAG "pair"

void bpair_wipe(void *p, size_t n)
{
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) {
        *v++ = 0;
    }
}

static void notify(void)
{
    bplat_pairing_state_changed();
}

/* Locked: the window counts as closed from its deadline on. */
static bool window_open_locked(const bridge_link_t *l, uint64_t now)
{
    return l->pair.window_open && now < l->pair.window_until;
}

static void mailbox_wipe_locked(bridge_link_t *l)
{
    l->pair.rc = 0;
    bpair_wipe(l->pair.own_pub, sizeof(l->pair.own_pub));
    bpair_wipe(l->pair.shared, sizeof(l->pair.shared));
}

/* Locked: a computation whose session already ended counts until done() or
   BPAIR_COMPUTE_GUARD_MS. */
static bool computing_locked(const blink_pair_t *p, uint64_t now)
{
    return p->computing != 0 && !(p->op == 0 && now - p->computing_since >= BPAIR_COMPUTE_GUARD_MS);
}

/* Locked: bpair_begin() would refuse for a reason other than the window. */
static bool slot_busy_locked(const blink_pair_t *p, uint64_t now)
{
    return p->op != 0 || p->storing || computing_locked(p, now);
}

/* Locked: copy the PSK in effect. */
static size_t psk_locked(const blink_pair_t *p, uint8_t out[BRIDGE_PSK_MAX])
{
    size_t n = p->psk_set ? p->psk_len : p->cfg->psk_len;
    memcpy(out, p->psk_set ? p->psk : p->cfg->psk, n);
    return n;
}

/* Locked: `psk` (1..BRIDGE_PSK_MAX bytes, stored) becomes the PSK in effect.
   New epoch; the configured token is not needed any more: wiped. */
static void replace_psk_locked(blink_pair_t *p, const char *psk, size_t n)
{
    memcpy(p->psk, psk, n);
    if (n < sizeof(p->psk)) {
        bpair_wipe(p->psk + n, sizeof(p->psk) - n);
    }
    p->psk_len = (uint8_t)n;
    p->psk_set = true;
    p->epoch++;
    bpair_wipe(p->cfg->psk, sizeof(p->cfg->psk));
    p->cfg->psk_len = 0;
}

/* ------------------------------------------------------------------------ */
/* Setup / queries                                                          */
/* ------------------------------------------------------------------------ */

bool bpair_init(bridge_link_t *l, bridge_rtcfg_t *cfg, bool platform_available)
{
    blink_pair_t *p = &l->pair;
    const bridge_config_t *c = &cfg->c;
    p->cfg = cfg;
    p->supported = c->pairing_enable && c->auth_required && platform_available;
    p->bound = c->pairing_bound;
    if (c->pairing_enable && !p->supported) {
        BPLAT_LOGE(TAG, "pairing NOT available: %s",
                   !c->auth_required ? "authentication is disabled (BRIDGE_PROTOCOL.md §4.5)"
                                     : "the platform does not implement the pairing hooks (bplat_pairing_available)");
    }
    if (!p->supported) {
        return false;
    }
    if (!p->bound && c->pairing_auto_open_ms != 0) {
        p->window_open = true;
        p->window_auto = true;   /* closed by the first bound mark (bpair_auth_succeeded) */
        p->window_until = bplat_now_ms() + c->pairing_auto_open_ms;
    }
    BPLAT_LOGI(TAG, "pairing supported; bridge %s; window %s", p->bound ? "bound" : "NOT bound",
               p->window_open ? "open (unbound bridge)" : "closed");
    if (p->window_open) {
        BPLAT_LOGI(TAG, "pairing window open for %u s", (unsigned)(c->pairing_auto_open_ms / 1000u));
    }
    return true;
}

uint8_t bpair_hello_flags(bridge_link_t *l)
{
    if (!l->pair.supported) {
        return 0;
    }
    uint64_t now = bplat_now_ms();
    blink_lock(l);
    bool open = window_open_locked(l, now);
    blink_unlock(l);
    return (uint8_t)(BPROTO_HELLO_ACK_PAIRING_SUPPORTED | (open ? BPROTO_HELLO_ACK_PAIRING_OPEN : 0u));
}

size_t bpair_current_psk(bridge_link_t *l, const bridge_rtcfg_t *cfg, uint8_t out[BRIDGE_PSK_MAX],
                         uint32_t *epoch)
{
    if (!l->pair.supported) {
        *epoch = 0;
        memcpy(out, cfg->psk, cfg->psk_len);
        return cfg->psk_len;
    }
    blink_lock(l);
    size_t n = psk_locked(&l->pair, out);   /* l->pair.cfg == cfg */
    *epoch = l->pair.epoch;
    blink_unlock(l);
    return n;
}

void bpair_get_state(bridge_link_t *l, bridge_pairing_state_t *out)
{
    memset(out, 0, sizeof(*out));
    if (!l->pair.supported) {
        return;
    }
    uint64_t now = bplat_now_ms();
    blink_lock(l);
    out->supported = true;
    out->bound = l->pair.bound;
    out->window_open = window_open_locked(l, now);
    if (out->window_open) {
        uint64_t rem = l->pair.window_until - now;
        out->window_remaining_ms = rem > UINT32_MAX ? UINT32_MAX : (uint32_t)rem;
    }
    out->in_progress = slot_busy_locked(&l->pair, now);
    blink_unlock(l);
}

void bpair_auth_succeeded(bridge_link_t *l, uint32_t epoch)
{
    if (!l->pair.supported) {
        return;
    }
    blink_pair_t *p = &l->pair;
    uint8_t psk[BRIDGE_PSK_MAX];
    size_t n = 0;
    blink_lock(l);
    /* storing: a commit (it marks bound itself), a clear-binding (the PSK
       this AUTH used is being revoked) or another mark is running - skip;
       a later AUTH retries if the bridge is still unbound then. */
    bool go = !p->bound && !p->storing && p->epoch == epoch;
    if (go) {
        p->storing = true;
        n = psk_locked(p, psk);
    }
    blink_unlock(l);
    if (!go) {
        return;
    }
    /* Outside the mutex: may block for a flash write.  While `storing` is set
       nothing replaces the PSK (commit waits, clear-binding is BUSY), so the
       PSK stored here is still the one in effect afterwards. */
    int rc = bplat_pairing_store((const char *)psk, n, true);
    bpair_wipe(psk, sizeof(psk));
    uint64_t now = bplat_now_ms();
    bool closed = false;
    blink_lock(l);
    p->storing = false;
    if (rc == 0) {
        p->bound = true;
        /* §4.5: the window opened automatically at start exists for an
           unbound bridge only; it closes once the bridge is bound.  A window
           the user opened (button, clear-binding) stays: window_auto is
           false for it, also if it replaced the auto window meanwhile. */
        if (p->window_open && p->window_auto) {
            closed = window_open_locked(l, now);   /* (for the log: not yet expired) */
            p->window_open = false;
            p->window_auto = false;
        }
    }
    uint8_t waiters = p->store_waiters;
    p->store_waiters = 0;
    blink_unlock(l);
    if (waiters) {
        blink_wake_carriers(l, waiters);   /* a commit waits for this store */
    }
    if (rc != 0) {
        BPLAT_LOGE(TAG, "storing the bound mark failed (%d); retried at the next successful AUTH", rc);
        return;
    }
    BPLAT_LOGI(TAG, "first successful AUTH: bridge bound (PSK unchanged)%s",
               closed ? ", automatic pairing window closed" : "");
    notify();
}

/* ------------------------------------------------------------------------ */
/* Session side                                                             */
/* ------------------------------------------------------------------------ */

uint32_t bpair_begin(bridge_link_t *l, unsigned carrier, const char **why)
{
    uint64_t now = bplat_now_ms();
    uint32_t op = 0;
    bool forgot = false;
    *why = NULL;
    blink_lock(l);
    blink_pair_t *p = &l->pair;
    if (p->computing != 0 && p->op == 0 && now - p->computing_since >= BPAIR_COMPUTE_GUARD_MS) {
        p->computing = 0;   /* the platform never reported it: stop waiting */
        forgot = true;
    }
    if (!window_open_locked(l, now)) {
        *why = "pairing window closed";
    } else if (slot_busy_locked(p, now)) {   /* same test as bpair_get_state().in_progress */
        *why = "another pairing in progress";
    } else {
        if (++p->next_op == 0) {
            p->next_op = 1;
        }
        op = p->next_op;
        p->op = op;
        p->carrier = (uint8_t)carrier;
        p->phase = BPAIR_PH_COMPUTING;
        p->computing = op;
        p->computing_since = now;
        mailbox_wipe_locked(l);
    }
    blink_unlock(l);
    if (forgot) {
        BPLAT_LOGE(TAG, "the platform never completed an X25519 computation (%u ms): ignoring it",
                   (unsigned)BPAIR_COMPUTE_GUARD_MS);
    }
    return op;
}

bpair_result_t bpair_take_result(bridge_link_t *l, uint32_t op, int *rc, uint8_t own_pub[32], uint8_t shared[32])
{
    bpair_result_t r = BPAIR_R_PENDING;
    blink_lock(l);
    blink_pair_t *p = &l->pair;
    if (op == 0 || p->op != op) {
        r = BPAIR_R_LOST;
    } else if (p->phase == BPAIR_PH_COMPUTED) {
        *rc = p->rc;
        memcpy(own_pub, p->own_pub, 32);
        memcpy(shared, p->shared, 32);
        mailbox_wipe_locked(l);
        p->phase = BPAIR_PH_KEYED;
        r = BPAIR_R_READY;
    }
    blink_unlock(l);
    return r;
}

int bpair_commit(bridge_link_t *l, uint32_t op, const char *psk, size_t psk_len, uint32_t *epoch)
{
    if (psk_len == 0 || psk_len > BRIDGE_PSK_MAX) {
        return BPAIR_E_STORE;
    }
    blink_lock(l);
    blink_pair_t *p = &l->pair;
    bool ours = op != 0 && p->op == op && p->phase == BPAIR_PH_KEYED;
    bool wait = ours && p->storing;   /* only the bound mark can be storing here (clear aborts the slot) */
    if (wait) {
        p->store_waiters |= BLINK_BIT(p->carrier);
    } else if (ours) {
        p->storing = true;
        p->phase = BPAIR_PH_STORING;
    }
    blink_unlock(l);
    if (!ours) {
        return BPAIR_E_LOST;
    }
    if (wait) {
        return BPAIR_E_WAIT;
    }
    /* Outside the mutex: may block for a flash write.  Nothing else can
       change the slot or the PSK meanwhile (storing). */
    int rc = bplat_pairing_store(psk, psk_len, true);
    blink_lock(l);
    p->storing = false;
    if (rc == 0) {
        replace_psk_locked(p, psk, psk_len);
        *epoch = p->epoch;
        p->bound = true;
        p->window_open = false;
        p->window_auto = false;
        p->op = 0;
        p->phase = BPAIR_PH_NONE;
    } else {
        p->phase = BPAIR_PH_KEYED;   /* still the session's; released when it ends */
    }
    blink_unlock(l);
    if (rc != 0) {
        BPLAT_LOGE(TAG, "storing the paired PSK failed (%d): pairing aborted, nothing changed", rc);
        return BPAIR_E_STORE;
    }
    BPLAT_LOGI(TAG, "pairing complete: new PSK stored, bridge bound, window closed");
    notify();
    return 0;
}

void bpair_release(bridge_link_t *l, uint32_t op)
{
    if (op == 0) {
        return;
    }
    blink_lock(l);
    blink_pair_t *p = &l->pair;
    if (p->op == op && !p->storing) {
        p->op = 0;
        p->phase = BPAIR_PH_NONE;
        mailbox_wipe_locked(l);
    }
    blink_unlock(l);
}

/* ------------------------------------------------------------------------ */
/* Platform side                                                            */
/* ------------------------------------------------------------------------ */

void bpair_done(bridge_link_t *l, uint32_t op, int rc, const uint8_t *own_pub, const uint8_t *shared)
{
    if (op == 0) {
        return;
    }
    bool wake = false;
    unsigned carrier = 0;
    blink_lock(l);
    blink_pair_t *p = &l->pair;
    if (p->computing == op) {
        p->computing = 0;
    }
    if (p->op == op && p->phase == BPAIR_PH_COMPUTING) {
        if (rc == 0 && (own_pub == NULL || shared == NULL)) {
            rc = -1;
        }
        p->rc = rc;
        if (rc == 0) {
            memcpy(p->own_pub, own_pub, 32);
            memcpy(p->shared, shared, 32);
        }
        p->phase = BPAIR_PH_COMPUTED;
        carrier = p->carrier;
        wake = true;
    }
    blink_unlock(l);
    if (wake && carrier < BLINK_MAX_CARRIERS) {
        /* No session code here: the owning carrier collects the result on
           its own thread (hs_poll), like any other wake-up. */
        blink_wake_carriers(l, BLINK_BIT(carrier));
    }
}

int bpair_open_window(bridge_link_t *l, uint32_t duration_ms)
{
    if (!l->pair.supported || duration_ms == 0) {
        return -1;
    }
    uint64_t now = bplat_now_ms();
    blink_lock(l);
    l->pair.window_open = true;
    l->pair.window_auto = false;   /* opened on request: a normal AUTH does not close it */
    l->pair.window_until = now + duration_ms;
    blink_unlock(l);
    BPLAT_LOGI(TAG, "pairing window open for %u ms", (unsigned)duration_ms);
    notify();
    return 0;
}

void bpair_close_window(bridge_link_t *l)
{
    if (!l->pair.supported) {
        return;
    }
    blink_lock(l);
    bool was = l->pair.window_open;
    l->pair.window_open = false;
    l->pair.window_auto = false;
    blink_unlock(l);
    if (was) {
        BPLAT_LOGI(TAG, "pairing window closed");
        notify();
    }
}

void bpair_tick(bridge_link_t *l)
{
    if (!l->pair.supported) {
        return;
    }
    uint64_t now = bplat_now_ms();
    blink_lock(l);
    bool expired = l->pair.window_open && now >= l->pair.window_until;
    if (expired) {
        l->pair.window_open = false;
        l->pair.window_auto = false;
    }
    blink_unlock(l);
    if (expired) {
        BPLAT_LOGI(TAG, "pairing window expired");
        notify();
    }
}

int bpair_clear_binding(bridge_link_t *l, const char *new_psk, uint32_t window_ms)
{
    size_t n = new_psk ? strlen(new_psk) : 0;
    if (!l->pair.supported || n == 0 || n > BRIDGE_PSK_MAX) {
        return BPAIR_E_INVALID;
    }
    unsigned aborted_carrier = BLINK_MAX_CARRIERS;
    blink_lock(l);
    blink_pair_t *p = &l->pair;
    if (p->storing) {
        blink_unlock(l);
        return BPAIR_E_BUSY;
    }
    p->storing = true;
    if (p->op != 0) {
        /* Abort the pairing in progress: its session finds the slot gone at
           its next hs_poll() / AUTH (PAIRING_NOT_ALLOWED); a late X25519
           result is dropped. */
        aborted_carrier = p->carrier;
        p->op = 0;
        p->phase = BPAIR_PH_NONE;
        mailbox_wipe_locked(l);
    }
    blink_unlock(l);
    if (aborted_carrier < BLINK_MAX_CARRIERS) {
        BPLAT_LOGI(TAG, "clear binding: pairing in progress aborted");
        blink_wake_carriers(l, BLINK_BIT(aborted_carrier));
    }

    int rc = bplat_pairing_store(new_psk, n, false);

    uint64_t now = bplat_now_ms();
    bool kill = false;
    blink_lock(l);
    p->storing = false;
    if (rc == 0) {
        /* New epoch: a session that verified its AUTH against the revoked
           PSK but has not claimed the host yet is refused at the claim. */
        replace_psk_locked(p, new_psk, n);
        p->bound = false;
        if (window_ms != 0) {
            /* the user asked for a new pairing: not the automatic window,
               a normal AUTH does not close it */
            p->window_open = true;
            p->window_auto = false;
            p->window_until = now + window_ms;
        }
        /* §4.5: the host session on line is ended.  AUTH_FAILED: the PSK it
           authenticated with is revoked. */
        if (l->want_gen != 0) {
            l->kill_gen = l->want_gen;
            l->kill_code = BPROTO_AUTH_FAILED;
            kill = true;
        }
    }
    blink_unlock(l);
    if (rc != 0) {
        BPLAT_LOGE(TAG, "clear binding: storing the new token failed (%d); nothing changed", rc);
        return BPAIR_E_STORED;
    }
    BPLAT_LOGI(TAG, "binding cleared: new token in effect, bridge unbound%s%s",
               window_ms ? ", pairing window open" : "", kill ? ", host session ended" : "");
    if (kill) {
        blink_wake_carriers(l, BLINK_ALL);   /* whichever carrier holds it */
    }
    notify();
    return 0;
}

/* ------------------------------------------------------------------------ */
/* Key derivation                                                           */
/* ------------------------------------------------------------------------ */

#define HKDF_INFO_MAX 128u

int bpair_hkdf_sha256(const uint8_t *salt, size_t salt_len, const uint8_t *ikm, size_t ikm_len,
                      const uint8_t *info, size_t info_len, uint8_t *okm, size_t okm_len)
{
    static const uint8_t k_empty[1] = { 0 };
    if (okm_len > 255u * 32u || info_len > HKDF_INFO_MAX || salt_len > BRIDGE_PSK_MAX ||
        ikm_len > BRIDGE_PSK_MAX || (okm_len && okm == NULL)) {
        return -1;
    }
    uint8_t prk[32];
    uint8_t t[32];
    uint8_t msg[32 + HKDF_INFO_MAX + 1];
    int rc = 0;
    /* Extract: PRK = HMAC(salt, IKM).  An absent salt is HashLen zero bytes,
       which HMAC treats exactly like an empty key (zero padding). */
    if (bplat_hmac_sha256(salt_len ? salt : k_empty, salt_len, ikm_len ? ikm : k_empty, ikm_len, prk) != 0) {
        rc = -1;
    }
    /* Expand: T(i) = HMAC(PRK, T(i-1) || info || i). */
    size_t done = 0, tlen = 0;
    for (unsigned i = 1; rc == 0 && done < okm_len; i++) {
        size_t m = 0;
        memcpy(msg, t, tlen);
        m += tlen;
        if (info_len) {
            memcpy(msg + m, info, info_len);
            m += info_len;
        }
        msg[m++] = (uint8_t)i;
        if (bplat_hmac_sha256(prk, sizeof(prk), msg, m, t) != 0) {
            rc = -1;
            break;
        }
        tlen = sizeof(t);
        size_t k = okm_len - done < sizeof(t) ? okm_len - done : sizeof(t);
        memcpy(okm + done, t, k);
        done += k;
    }
    bpair_wipe(prk, sizeof(prk));
    bpair_wipe(t, sizeof(t));
    bpair_wipe(msg, sizeof(msg));
    if (rc != 0 && okm_len) {
        bpair_wipe(okm, okm_len);
    }
    return rc;
}

int bpair_derive_psk(const uint8_t shared[32], const uint8_t client_nonce[BPROTO_NONCE_LEN],
                     const uint8_t server_nonce[BPROTO_NONCE_LEN], const uint8_t host_pub[BPROTO_PAIR_KEY_LEN],
                     const uint8_t bridge_pub[BPROTO_PAIR_KEY_LEN], char psk[BPROTO_PAIR_PSK_LEN])
{
    uint8_t salt[2 * BPROTO_NONCE_LEN];
    uint8_t info[BPROTO_PAIR_INFO_LEN];
    uint8_t okm[32];
    memcpy(salt, client_nonce, BPROTO_NONCE_LEN);
    memcpy(salt + BPROTO_NONCE_LEN, server_nonce, BPROTO_NONCE_LEN);
    size_t il = bproto_pair_info(info, host_pub, bridge_pub);
    int rc = bpair_hkdf_sha256(salt, sizeof(salt), shared, 32, info, il, okm, sizeof(okm));
    if (rc == 0) {
        bproto_pair_psk_text(psk, okm);
    }
    bpair_wipe(okm, sizeof(okm));
    return rc;
}
