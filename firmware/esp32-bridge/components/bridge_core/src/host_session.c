/*
 * host_session.c - transport-independent host session.  See host_session.h.
 *
 * Reading: frames are reassembled in the session's HS_RX_BUF frame buffer
 * (the carrier reads at most what hs_rx_want asks for, so it never takes
 * bytes beyond the current frame).  A complete frame is delivered at once;
 * if it cannot be delivered (h2b ring full, command queue full, no TX space
 * for a handshake reply) the session pauses reading until hs_poll() can
 * deliver it - the carrier stops reading and its flow control (TCP receive
 * window, L2CAP credits) pushes back on the host (§8.4).  While paused the
 * idle timeout does not run.
 *
 * Commands and PING are executed by the BT thread; RESPONSE and PONG come
 * back through the b2h queue, so every reply is in arrival order and
 * correctly interleaved with events.
 *
 * Writing: frames are copied whole from the b2h queue into the TX buffer
 * (only while b2h.gen equals the session's generation); the carrier hands
 * out the bytes and reports progress.  No progress for
 * write_stall_timeout_ms with data pending: abortive close request.
 *
 * Peer EOF while READY (half-close) is an orderly close: nothing more is
 * read, but the session stays the host session until every command it sent
 * has been answered and everything queued for it is out, for at most
 * close_linger_ms.
 *
 * Logging: sessions that never authenticated log at DEBUG (handshake
 * failures: one WARN per PREAUTH_LOG_MS per carrier), so an unauthenticated
 * client cannot flood the console.
 *
 * Fatal errors: ERROR(code) is appended behind the frames already in the TX
 * buffer; if there is no room, the frames that have not started to go out
 * are dropped (never a frame cut in half) - the session is ending anyway;
 * in an encrypted session only sealed frames are dropped and the TX counter
 * is rewound by their number (tx_drop_unsent, §4.6).
 * The session then enters CLOSING (hs_take_closing): the carrier flushes,
 * ends the stream and closes at EOF or at the linger deadline.  HS_TX_BUF is
 * sized for a whole frame in flight plus the largest ERROR frame.
 *
 * Races with the BT thread (see also bridge_manager.c):
 *   - A session publishes its generation (blink_host_claim) right after AUTH;
 *     all its later frames (commands, DATA) are tagged with / checked against
 *     it, so nothing it sends can be applied to another host's state.
 *   - Pre-emption within a carrier: the old READY session enters CLOSING (and
 *     stops being parsed) in the same step in which the new one becomes READY.
 *     Across carriers the old one may still be READY after the claim (its
 *     carrier is woken and it ends at its next hs_poll()).  Stale input is
 *     stopped at both layers (bridge_link.h "Claim point"):
 *       here, on_data / on_command check want_gen under the same lock as
 *       the h2b write / cmdq push: once another generation was claimed the
 *       frame is dropped (DATA counted in dropped_bytes) and the session ends
 *       with SESSION_REPLACED at once - so nothing it sends after the claim
 *       is queued at all;
 *       the BT thread (bridge_manager.c process_link / can_send) drops what
 *       was queued BEFORE the claim but is popped after it - this layer
 *       alone cannot recall entries already in cmdq / bytes already in h2b.
 *     Its frames still in b2h are flushed by the BT thread's attach, and
 *     b2h.gen guarantees they are never sent to the new session.
 *   - DATA is admitted into h2b only if the frame's session id equals
 *     h2b_session AND the session's gen equals h2b_gen, checked under the
 *     same lock as the write; the BT thread changes both (and clears the
 *     ring) under that lock when a session opens or closes.
 */
#include "host_session.h"

#include <string.h>

#include "bridge_enc.h"
#include "bridge_pairing.h"
#include "bt_port.h"

#define PREAUTH_LOG_MS   10000u   /* at most one WARN per this period for unauthenticated peers */

/* DLV_REPLACED: another generation claimed the host (want_gen != s->gen);
   the frame was dropped and the caller ends the session. */
typedef enum { DLV_DONE = 0, DLV_BLOCKED, DLV_CLOSED, DLV_REPLACED } dlv_t;

static uint64_t min_u64(uint64_t a, uint64_t b) { return a < b ? a : b; }

/* ------------------------------------------------------------------------ */
/* TX buffer: whole frames; tx_fstart tracks frame boundaries                */
/* ------------------------------------------------------------------------ */

static uint16_t tx_frame_len_at(const hs_session_t *s, uint16_t i)
{
    return (uint16_t)(BPROTO_HDR_LEN + bproto_get_u16(s->txbuf + i + 6));
}

static void tx_advance_fstart(hs_session_t *s)
{
    while (s->tx_fstart < s->tx_off) {
        uint16_t end = (uint16_t)(s->tx_fstart + tx_frame_len_at(s, s->tx_fstart));
        if (end > s->tx_off) {
            break;
        }
        s->tx_fstart = end;
    }
}

/* Move the frame in flight (header included) to the start of the buffer. */
static void tx_compact(hs_session_t *s)
{
    if (!hs_tx_pending(s)) {
        s->tx_fstart = s->tx_off = s->tx_len = s->tx_seal_off = 0;
        return;
    }
    tx_advance_fstart(s);
    if (s->tx_fstart == 0) {
        return;
    }
    uint16_t rem = (uint16_t)(s->tx_len - s->tx_fstart);
    memmove(s->txbuf, s->txbuf + s->tx_fstart, rem);
    s->tx_off = (uint16_t)(s->tx_off - s->tx_fstart);
    s->tx_len = rem;
    s->tx_seal_off = s->tx_seal_off > s->tx_fstart ? (uint16_t)(s->tx_seal_off - s->tx_fstart) : 0;
    s->tx_fstart = 0;
}

static uint16_t tx_space(hs_session_t *s)
{
    tx_compact(s);
    return (uint16_t)(HS_TX_BUF - s->tx_len);
}

/* Bytes a frame with a `len`-byte payload takes in the TX buffer. */
static size_t tx_cost(const hs_session_t *s, size_t len)
{
    return BPROTO_HDR_LEN + len + (s->enc_tx ? BPROTO_ENC_TAG_LEN : 0u);
}

/* Drop every frame that has not started to go out (to make room for the
   final ERROR).  §4.6 counters: a sealed frame is dropped only if NOT ONE of
   its bytes was handed to the carrier (hs_tx_peek / hs_tx_consume: the
   carrier consumes exactly what it gave to the socket / the LE backend), so
   no byte sealed with a dropped counter ever left the device; the sealed
   frames are the tail of the buffer in counter order, so rewinding tx_ctr by
   their number gives the next frame (the ERROR) the counter of the first
   dropped one and the frames on the wire keep contiguous counters.  A frame
   of which some bytes went out is never dropped or re-sealed.  In an
   encrypted session the plaintext handshake frames (HELLO_ACK,
   PAIR_RESPONSE, AUTH_OK; before tx_seal_off) are kept even if unsent - the
   host needs AUTH_OK to read the sealed ERROR - which costs at most
   290 + 40 + 40 bytes (static assertion below). */
static void tx_drop_unsent(hs_session_t *s)
{
    tx_advance_fstart(s);
    uint16_t cut;
    if (s->tx_fstart < s->tx_off) {
        cut = (uint16_t)(s->tx_fstart + tx_frame_len_at(s, s->tx_fstart));   /* keep the frame in flight */
    } else {
        cut = s->tx_off;
    }
    if (s->enc_tx && cut < s->tx_seal_off) {
        cut = s->tx_seal_off;
    }
    if (s->enc_tx) {
        uint64_t dropped = 0;
        for (uint16_t i = cut; i < s->tx_len; i = (uint16_t)(i + tx_frame_len_at(s, i))) {
            dropped++;   /* i >= tx_off and i >= tx_seal_off: sealed, nothing of it sent */
        }
        s->tx_ctr -= dropped;   /* dropped <= tx_ctr: each one was sealed with a counter below tx_ctr */
    }
    s->tx_len = cut;
}

/* §4.6: the session cannot seal: end it at once without another frame (a
   plaintext frame must never go out in its place). */
static void enc_fail(hs_session_t *s, uint64_t now, const char *why);

/* Seal the plaintext frame at txbuf[off] (its payload length is in its
   header, room for the tag behind it was reserved) with the next counter.
   Returns false on a platform failure (the frame must not be sent). */
static bool tx_seal_at(hs_session_t *s, uint16_t off)
{
    size_t n = benc_seal_frame(s->key_b2h, s->tx_ctr, s->txbuf + off, HS_TX_BUF - off);
    if (n == 0) {
        return false;
    }
    s->tx_ctr++;
    return true;
}

/* Append a complete frame (sealed when enc_tx); false if it does not fit. */
static bool tx_append(hs_session_t *s, uint64_t now, uint8_t type, uint16_t id,
                      const uint8_t *payload, size_t len)
{
    if (tx_space(s) < tx_cost(s, len)) {
        return false;
    }
    size_t n = bproto_frame(s->txbuf + s->tx_len, HS_TX_BUF - s->tx_len, type, id, payload, len);
    if (n == 0) {
        return false;
    }
    if (s->enc_tx) {
        if (!tx_seal_at(s, s->tx_len)) {
            enc_fail(s, now, "cannot seal a frame");
            return false;
        }
        n += BPROTO_ENC_TAG_LEN;
    }
    if (!hs_tx_pending(s)) {
        s->tx_since_ms = now;
    }
    s->tx_len = (uint16_t)(s->tx_len + n);
    return true;
}

size_t hs_tx_peek(const hs_session_t *s, const uint8_t **data)
{
    *data = s->txbuf + s->tx_off;
    return hs_tx_pending(s) ? (size_t)(s->tx_len - s->tx_off) : 0;
}

void hs_tx_consume(hs_session_t *s, size_t n, uint64_t now)
{
    if (n > 0) {
        s->tx_off = (uint16_t)(s->tx_off + (uint16_t)n);
        s->tx_since_ms = now;
    }
    if (!hs_tx_pending(s)) {
        s->tx_fstart = s->tx_off = s->tx_len = s->tx_seal_off = 0;
    } else {
        tx_advance_fstart(s);
    }
}

/* ------------------------------------------------------------------------ */
/* Lifecycle                                                                */
/* ------------------------------------------------------------------------ */

/* The session's pairing (if any) is over without a commit: give the slot
   back (a late X25519 result is then ignored) and wipe the secrets. */
static void pair_end(hs_session_t *s)
{
    if (s->pair_op != 0) {
        bpair_release(s->ctx->link, s->pair_op);
        s->pair_op = 0;
    }
    s->pair_keyed = false;
    bpair_wipe(s->pair_host_pub, sizeof(s->pair_host_pub));
    bpair_wipe(s->pair_psk, sizeof(s->pair_psk));
}

/* §4.6: the session's keys are no longer needed (it ended, or entered
   CLOSING after its last frame - the ERROR - was sealed into txbuf). */
static void enc_wipe(hs_session_t *s)
{
    bpair_wipe(s->key_h2b, sizeof(s->key_h2b));
    bpair_wipe(s->key_b2h, sizeof(s->key_b2h));
    s->enc_tx = false;
    s->enc_rx = false;
    s->tx_ctr = 0;
    s->rx_ctr = 0;
}

static void session_clear(hs_session_t *s)
{
    pair_end(s);
    enc_wipe(s);
    s->enc = false;
    s->hello_flags = 0;
    s->ack_flags = 0;
    s->tx_seal_off = 0;
    s->st = HS_IDLE;
    s->gen = 0;
    s->rx_blocked = false;
    s->peer_eof = false;
    s->was_ready = false;
    s->closing_event = false;
    s->close_req = HS_CLOSE_NONE;
    s->close_why = NULL;
    s->peer[0] = '\0';
    s->data_off = 0;
    s->tx_fstart = 0;
    s->tx_off = 0;
    s->tx_len = 0;
    bproto_parser_init(&s->parser, s->rxbuf, BPROTO_MAX_PAYLOAD);
}

void hs_ctx_init(hs_ctx_t *x, bridge_link_t *link, const bridge_rtcfg_t *cfg, const char *tag,
                 unsigned carrier, blink_wake_fn wake)
{
    memset(x, 0, sizeof(*x));
    x->link = link;
    x->cfg = cfg;
    x->tag = tag;
    x->carrier = carrier;
    blink_register_carrier(link, carrier, wake);
}

void hs_init(hs_session_t *s, hs_ctx_t *x, uint8_t *rxbuf, uint8_t *txbuf)
{
    memset(s, 0, sizeof(*s));
    s->ctx = x;
    s->rxbuf = rxbuf;
    s->txbuf = txbuf;
    if (x->nsessions < HS_MAX_SESSIONS) {
        x->sessions[x->nsessions++] = s;
    }
    session_clear(s);
}

void hs_open(hs_session_t *s, uint64_t now, uint32_t serial, const char *peer)
{
    session_clear(s);
    s->st = HS_HELLO;
    s->serial = serial;
    s->accepted_ms = now;
    s->last_rx_ms = now;
    size_t n = peer ? strlen(peer) : 0;
    if (n >= HS_PEER_LEN) {
        n = HS_PEER_LEN - 1;
    }
    memcpy(s->peer, peer ? peer : "", n);
    s->peer[n] = '\0';
}

/* The session stops being the host session (if it was): tell the BT
   thread.  The BT thread detaches when it sees want_gen change. */
static void release_gen(hs_session_t *s)
{
    if (s->gen == 0) {
        return;
    }
    blink_host_release(s->ctx->link, s->gen);
    s->gen = 0;
}

void hs_reset(hs_session_t *s)
{
    if (s->st == HS_IDLE) {
        return;
    }
    release_gen(s);
    session_clear(s);
}

static void begin_close(hs_session_t *s, uint64_t now)
{
    release_gen(s);
    pair_end(s);
    /* Nothing is sealed or opened in CLOSING (fatal() sealed the ERROR
       before calling this; CLOSING neither parses nor pulls from b2h). */
    enc_wipe(s);
    s->st = HS_CLOSING;
    s->rx_blocked = false;
    /* peer_eof is kept: a READY session that already saw the peer's EOF must
       not be read again (a second recv after FIN fails on lwIP and the
       abortive close would RST away the ERROR frame).  session_clear clears it. */
    s->close_deadline = now + s->ctx->cfg->c.close_linger_ms;
    s->closing_event = true;
}

/* Fatal error: ERROR frame (best effort), then CLOSING. */
static void fatal(hs_session_t *s, uint64_t now, uint16_t code, uint16_t detail, const char *msg)
{
    if (s->st == HS_IDLE || s->st == HS_CLOSING) {
        return;
    }
    hs_ctx_t *x = s->ctx;
    bplat_log_level_t lvl = BPLAT_LOG_WARN;
    if (!s->was_ready) {
        /* Handshake failures (bad MAC, timeout, garbage) come from clients
           that are not authenticated: at most one WARN per PREAUTH_LOG_MS
           (a wrong token stays visible), the rest at DEBUG. */
        if (x->preauth_logged && now - x->preauth_log_ms < PREAUTH_LOG_MS) {
            lvl = BPLAT_LOG_DEBUG;
        } else {
            x->preauth_logged = true;
            x->preauth_log_ms = now;
        }
    }
    BPLAT_LOG_AT(lvl, x->tag, "conn #%u%s%s fatal: %s (%s)", (unsigned)s->serial, s->was_ready ? "" : " from ",
                 s->was_ready ? "" : s->peer, bproto_error_name(code), msg);
    uint8_t body[BPROTO_ERROR_MIN + BPROTO_ERROR_MSG_MAX];
    bproto_error_t e;
    size_t ml = strlen(msg);
    e.code = code;
    e.detail = detail;
    e.msg = (const uint8_t *)msg;
    e.msg_len = (uint8_t)(ml > BPROTO_ERROR_MSG_MAX ? BPROTO_ERROR_MSG_MAX : ml);
    size_t n = bproto_enc_error(body, sizeof(body), &e);
    if (tx_space(s) < tx_cost(s, n)) {
        tx_drop_unsent(s);
    }
    /* Always fits now (buffer sizing); sealed in an encrypted session after
       AUTH_OK (§4.6), plaintext before. */
    (void)tx_append(s, now, BPROTO_T_ERROR, 0, body, n);
    if (s->st != HS_CLOSING) {
        begin_close(s, now);
    }
}

bool hs_take_closing(hs_session_t *s)
{
    bool ev = s->closing_event;
    s->closing_event = false;
    return ev;
}

hs_close_t hs_close_request(const hs_session_t *s, const char **why)
{
    if (why) {
        *why = s->close_why;
    }
    return s->close_req;
}

static void request_close(hs_session_t *s, bool abortive, const char *why)
{
    s->close_req = abortive ? HS_CLOSE_ABORTIVE : HS_CLOSE_GRACEFUL;
    s->close_why = why;
}

static void enc_fail(hs_session_t *s, uint64_t now, const char *why)
{
    BPLAT_LOGE(s->ctx->tag, "conn #%u: %s (platform AEAD failure): closing without a final frame",
               (unsigned)s->serial, why);
    if (s->st != HS_CLOSING && s->st != HS_IDLE) {
        begin_close(s, now);
    }
    request_close(s, true, why);
}

/* ------------------------------------------------------------------------ */
/* Handshake                                                                */
/* ------------------------------------------------------------------------ */

static dlv_t on_hello(hs_session_t *s, uint64_t now, const bproto_hdr_t *h, const uint8_t *pl)
{
    const bridge_rtcfg_t *cfg = s->ctx->cfg;
    bproto_hello_t m;
    if (h->type != BPROTO_T_HELLO) {
        fatal(s, now, BPROTO_UNEXPECTED_MESSAGE, 0, "expected HELLO");
        return DLV_CLOSED;
    }
    if (bproto_dec_hello(pl, h->length, &m) != 0 || m.name_len > BPROTO_HELLO_NAME_MAX) {
        fatal(s, now, BPROTO_UNEXPECTED_MESSAGE, 0, "malformed HELLO");
        return DLV_CLOSED;
    }
    uint8_t lo = m.min_version > BPROTO_VERSION_MIN ? m.min_version : (uint8_t)BPROTO_VERSION_MIN;
    uint8_t hi = m.max_version < BPROTO_VERSION_MAX ? m.max_version : (uint8_t)BPROTO_VERSION_MAX;
    if (m.min_version > m.max_version || lo > hi) {
        fatal(s, now, BPROTO_UNSUPPORTED_VERSION,
              (uint16_t)((BPROTO_VERSION_MIN << 8) | BPROTO_VERSION_MAX), "unsupported version");
        return DLV_CLOSED;
    }
    /* §4.6: encryption needs a PSK (auth_required); bridge_init() already
       turns both flags off without it, checked again for directly built
       configurations. */
    bool enc_supported = cfg->c.encryption_enable && cfg->c.auth_required;
    bool enc_requested = (m.flags & BPROTO_HELLO_ENCRYPTION) != 0;
    if (enc_supported && cfg->c.encryption_required && !enc_requested) {
        fatal(s, now, BPROTO_ENCRYPTION_REQUIRED, 0, "encryption required");
        return DLV_CLOSED;
    }
    memcpy(s->client_nonce, m.client_nonce, BPROTO_NONCE_LEN);
    bplat_random(s->server_nonce, BPROTO_NONCE_LEN);

    bproto_hello_ack_t a;
    a.version = hi;
    a.flags = cfg->c.auth_required ? BPROTO_HELLO_ACK_AUTH_REQUIRED : 0;
    a.flags |= bpair_hello_flags(s->ctx->link);   /* 0 unless pairing is supported */
    if (enc_supported && enc_requested) {
        a.flags |= BPROTO_HELLO_ACK_ENCRYPTED;
    }
    a.max_payload = BPROTO_MAX_PAYLOAD;
    a.idle_timeout_s = cfg->c.idle_timeout_s;
    memcpy(a.fw_version, cfg->c.fw_version, 3);
    memcpy(a.server_nonce, s->server_nonce, BPROTO_NONCE_LEN);
    a.name = (const uint8_t *)cfg->name;
    a.name_len = cfg->name_len;
    /* Encode straight into the TX buffer (normally empty at this point). */
    if (tx_space(s) < BPROTO_HDR_LEN + BPROTO_HELLO_ACK_MIN + a.name_len) {
        return DLV_BLOCKED;
    }
    uint8_t *f = s->txbuf + s->tx_len;
    size_t n = bproto_enc_hello_ack(f + BPROTO_HDR_LEN, HS_TX_BUF - s->tx_len - BPROTO_HDR_LEN, &a);
    bproto_hdr_encode(f, BPROTO_T_HELLO_ACK, 0, (uint16_t)n);
    if (!hs_tx_pending(s)) {
        s->tx_since_ms = now;
    }
    s->tx_len = (uint16_t)(s->tx_len + BPROTO_HDR_LEN + n);
    /* §4.6: both flag bytes as on the wire are KDF input. */
    s->hello_flags = m.flags;
    s->ack_flags = a.flags;
    s->enc = (a.flags & BPROTO_HELLO_ACK_ENCRYPTED) != 0;
    BPLAT_LOGD(s->ctx->tag, "conn #%u HELLO from \"%.*s\" (v%u..%u, flags 0x%02x) -> v%u, flags 0x%02x%s",
               (unsigned)s->serial, (int)m.name_len, (const char *)m.name, m.min_version, m.max_version, m.flags, hi,
               a.flags, s->enc ? " (encrypted)" : "");
    s->st = HS_AUTH;
    return DLV_DONE;
}

/* Claim the host and become READY.  psk_epoch: see blink_host_claim() (NULL
   when pairing is unsupported).  Returns false - nothing changed, nothing
   pre-empted - if the claim was refused because the PSK the AUTH was
   verified against has been replaced since. */
static bool promote(hs_session_t *s, uint64_t now, const uint32_t *psk_epoch)
{
    hs_ctx_t *x = s->ctx;
    /* Single-host policy (§4.4): the new authenticated host replaces the old
       one.  The old session of this carrier stops being parsed in this same
       step; one of another carrier is woken by blink_host_claim() and stops
       at its next hs_poll(), or at its next DATA / command frame if that
       comes first (claim point, see on_data / on_command).  The claim comes
       first: a refused claim must not pre-empt anybody.  The old session of
       this carrier ends right after it on this thread (its release finds
       want_gen already moved on), before anything else is read or sent. */
    uint32_t gen = blink_host_claim(x->link, x->carrier, psk_epoch);
    if (gen == 0) {
        return false;
    }
    for (unsigned i = 0; i < x->nsessions; i++) {
        hs_session_t *o = x->sessions[i];
        if (o != s && o->st == HS_READY) {
            fatal(o, now, BPROTO_SESSION_REPLACED, 0, "replaced by a new host");
        }
    }
    s->st = HS_READY;
    s->was_ready = true;
    s->last_rx_ms = now;
    s->gen = gen;
    BPLAT_LOGI(x->tag, "conn #%u from %s authenticated: host session %u%s", (unsigned)s->serial, s->peer,
               (unsigned)s->gen, s->enc ? " (encrypted)" : " (plaintext)");
    return true;
}

static void pair_poll(hs_session_t *s, uint64_t now);

/* PAIR_REQUEST in AUTH (pairing supported): take the slot and start the
   X25519 work.  §4.5: malformed / second request -> UNEXPECTED_MESSAGE,
   window closed / slot busy -> PAIRING_NOT_ALLOWED. */
static dlv_t on_pair_request(hs_session_t *s, uint64_t now, const bproto_hdr_t *h, const uint8_t *pl)
{
    bridge_link_t *l = s->ctx->link;
    if (s->pair_keyed || s->pair_op != 0) {
        fatal(s, now, BPROTO_UNEXPECTED_MESSAGE, 0, "second PAIR_REQUEST");
        return DLV_CLOSED;
    }
    if (!bproto_pair_request_valid(h->length)) {
        fatal(s, now, BPROTO_UNEXPECTED_MESSAGE, 0, "malformed PAIR_REQUEST");
        return DLV_CLOSED;
    }
    const char *why = NULL;
    uint32_t op = bpair_begin(l, s->ctx->carrier, &why);
    if (op == 0) {
        fatal(s, now, BPROTO_PAIRING_NOT_ALLOWED, 0, why ? why : "pairing not allowed");
        return DLV_CLOSED;
    }
    s->pair_op = op;
    memcpy(s->pair_host_pub, pl, BPROTO_PAIR_KEY_LEN);
    s->st = HS_PAIRING;
    BPLAT_LOGI(s->ctx->tag, "conn #%u from %s: PAIR_REQUEST accepted, computing the key", (unsigned)s->serial,
               s->peer);
    /* Returns at once; the result comes back through bpair_done() (on any
       thread, maybe already inside this call) and is collected by pair_poll()
       from hs_poll() after the carrier was woken - or right here if it is
       already there. */
    if (bplat_x25519_start(s->pair_host_pub, op) != 0) {
        bpair_done(l, op, -1, NULL, NULL);   /* nothing in flight after all */
        fatal(s, now, BPROTO_PAIRING_NOT_ALLOWED, 0, "key computation unavailable");
        return DLV_CLOSED;
    }
    pair_poll(s, now);
    return hs_reading(s) ? DLV_DONE : DLV_CLOSED;
}

/* PAIRING: collect the X25519 result if it is there; derive the PSK and send
   PAIR_RESPONSE.  AUTH after PAIR_RESPONSE: notice an aborted slot. */
static void pair_poll(hs_session_t *s, uint64_t now)
{
    bridge_link_t *l = s->ctx->link;
    int rc = -1;
    uint8_t own_pub[BPROTO_PAIR_KEY_LEN];
    uint8_t shared[32];
    bpair_result_t r = bpair_take_result(l, s->pair_op, &rc, own_pub, shared);
    if (r == BPAIR_R_LOST) {
        s->pair_op = 0;   /* not ours any more: nothing to release */
        fatal(s, now, BPROTO_PAIRING_NOT_ALLOWED, 0, "pairing aborted (binding cleared)");
        return;
    }
    if (r == BPAIR_R_PENDING) {
        return;   /* still computing (PAIRING), or waiting for AUTH (AUTH) */
    }
    if (rc != 0) {
        bpair_wipe(shared, sizeof(shared));
        fatal(s, now, BPROTO_PAIRING_NOT_ALLOWED, 0, "key computation failed");
        return;
    }
    if (bproto_all_zero(shared, sizeof(shared))) {
        fatal(s, now, BPROTO_UNEXPECTED_MESSAGE, 0, "invalid public key (shared secret all zero)");
        return;
    }
    int drc = bpair_derive_psk(shared, s->client_nonce, s->server_nonce, s->pair_host_pub, own_pub, s->pair_psk);
    bpair_wipe(shared, sizeof(shared));
    if (drc != 0) {
        fatal(s, now, BPROTO_PAIRING_NOT_ALLOWED, 0, "key derivation failed");
        return;
    }
    /* Fits: the TX buffer holds at most HELLO_ACK before this (see the
       static assertion below). */
    if (!tx_append(s, now, BPROTO_T_PAIR_RESPONSE, 0, own_pub, sizeof(own_pub))) {
        fatal(s, now, BPROTO_PAIRING_NOT_ALLOWED, 0, "no room for PAIR_RESPONSE");
        return;
    }
    s->pair_keyed = true;
    s->st = HS_AUTH;
    BPLAT_LOGD(s->ctx->tag, "conn #%u: PAIR_RESPONSE sent, waiting for AUTH with the new PSK", (unsigned)s->serial);
}

_Static_assert(HS_TX_BUF >= 2u * BPROTO_HDR_LEN + BPROTO_HELLO_ACK_MIN + 255u + BPROTO_PAIR_KEY_LEN +
                                BPROTO_HDR_LEN + BPROTO_ERROR_MIN + BPROTO_ERROR_MSG_MAX,
               "HELLO_ACK + PAIR_RESPONSE + ERROR must fit into the TX buffer");
/* §4.6: tx_drop_unsent keeps the plaintext handshake frames of an encrypted
   session; they and the sealed ERROR must fit. */
_Static_assert(HS_TX_BUF >= 3u * BPROTO_HDR_LEN + BPROTO_HELLO_ACK_MIN + 255u + BPROTO_PAIR_KEY_LEN + BPROTO_MAC_LEN +
                                BPROTO_HDR_LEN + BPROTO_ERROR_MIN + BPROTO_ERROR_MSG_MAX + BPROTO_ENC_TAG_LEN,
               "HELLO_ACK + PAIR_RESPONSE + AUTH_OK + sealed ERROR must fit into the TX buffer");
/* The largest b2h frame (DATA, §8.1) in flight plus the largest ERROR, both
   sealed (§4.6). */
_Static_assert(HS_TX_BUF >= BPROTO_HDR_LEN + BPROTO_DATA_EMIT_MAX + BPROTO_ENC_TAG_LEN + BPROTO_HDR_LEN +
                                BPROTO_ERROR_MIN + BPROTO_ERROR_MSG_MAX + BPROTO_ENC_TAG_LEN,
               "a sealed DATA frame in flight + a sealed ERROR must fit into the TX buffer");

static dlv_t on_auth(hs_session_t *s, uint64_t now, const bproto_hdr_t *h, const uint8_t *pl)
{
    const bridge_rtcfg_t *cfg = s->ctx->cfg;
    bridge_link_t *l = s->ctx->link;
    uint8_t msg[44];
    uint8_t mac[BPROTO_MAC_LEN];
    if (h->type == BPROTO_T_PAIR_REQUEST && bpair_supported(l)) {
        return on_pair_request(s, now, h, pl);
    }
    if (h->type != BPROTO_T_AUTH) {
        fatal(s, now, BPROTO_UNEXPECTED_MESSAGE, 0, "expected AUTH");
        return DLV_CLOSED;
    }
    if (h->length < BPROTO_AUTH_LEN) {
        fatal(s, now, BPROTO_UNEXPECTED_MESSAGE, 0, "malformed AUTH");
        return DLV_CLOSED;
    }
    if (tx_space(s) < BPROTO_HDR_LEN + BPROTO_MAC_LEN) {
        return DLV_BLOCKED;
    }
    /* PSK epoch the AUTH is verified against (pairing supported only): the
       claim is refused if the PSK was replaced in the meantime. */
    uint32_t epoch = 0;
    bool paired = false;
    if (cfg->c.auth_required) {
        /* The PSK in effect, or the one this handshake just derived (§4.5:
           AUTH / AUTH_OK of a pairing use the new PSK and this handshake's
           nonces). */
        uint8_t key[BRIDGE_PSK_MAX];
        size_t klen;
        if (s->pair_keyed) {
            klen = BPROTO_PAIR_PSK_LEN;
            memcpy(key, s->pair_psk, klen);
        } else {
            klen = bpair_current_psk(l, cfg, key, &epoch);
        }
        size_t ml = bproto_auth_msg(msg, true, s->client_nonce, s->server_nonce);
        bool ok = bplat_hmac_sha256(key, klen, msg, ml, mac) == 0 && bproto_ct_equal(mac, pl, BPROTO_MAC_LEN);
        bool hmac_ok = true;
        bool keys_ok = true;
        if (ok) {
            ml = bproto_auth_msg(msg, false, s->client_nonce, s->server_nonce);
            hmac_ok = bplat_hmac_sha256(key, klen, msg, ml, mac) == 0;
        }
        if (ok && hmac_ok && s->enc) {
            /* §4.6: the session keys come from the PSK this AUTH was just
               verified against (the derived one when pairing) - before a
               pairing commits, so a failure here changes nothing. */
            keys_ok = benc_derive_keys(key, klen, s->client_nonce, s->server_nonce, s->hello_flags, s->ack_flags,
                                       s->key_h2b, s->key_b2h) == 0;
        }
        bpair_wipe(key, sizeof(key));
        if (!ok) {
            fatal(s, now, BPROTO_AUTH_FAILED, 0, "bad mac");
            return DLV_CLOSED;
        }
        if (!hmac_ok || !keys_ok) {
            fatal(s, now, BPROTO_AUTH_FAILED, 0, hmac_ok ? "key derivation failure" : "hmac failure");
            return DLV_CLOSED;
        }
        if (s->pair_keyed) {
            /* Commit before AUTH_OK: persist, then switch the PSK, mark
               bound, close the window.  On failure nothing changed. */
            int crc = bpair_commit(l, s->pair_op, s->pair_psk, BPROTO_PAIR_PSK_LEN, &epoch);
            if (crc == BPAIR_E_WAIT) {
                /* The bound mark of another session's AUTH is storing (one
                   flash write): retry this frame when it ends (we are woken;
                   hs_poll re-delivers).  The handshake timer keeps running. */
                bpair_wipe(mac, sizeof(mac));
                return DLV_BLOCKED;
            }
            if (crc != 0) {
                if (crc == BPAIR_E_LOST) {
                    s->pair_op = 0;
                }
                fatal(s, now, BPROTO_PAIRING_NOT_ALLOWED, 0,
                      crc == BPAIR_E_LOST ? "pairing aborted (binding cleared)" : "cannot store the new PSK");
                return DLV_CLOSED;
            }
            s->pair_op = 0;   /* committed: the slot is already free */
            pair_end(s);
            paired = true;
            BPLAT_LOGI(s->ctx->tag, "conn #%u from %s: paired, new PSK in effect", (unsigned)s->serial, s->peer);
        }
    } else {
        memset(mac, 0, sizeof(mac));
    }
    /* Claim first (refused if the PSK was replaced after the check above,
       e.g. by a pairing commit of another carrier or a clear-binding), then
       AUTH_OK: it is in the TX buffer before this carrier can pull
       BRIDGE_READY (hs_tx_fill runs after this returns, on this thread). */
    if (!promote(s, now, bpair_supported(l) ? &epoch : NULL)) {
        fatal(s, now, BPROTO_AUTH_FAILED, 0, "PSK replaced during the handshake");
        return DLV_CLOSED;
    }
    (void)tx_append(s, now, BPROTO_T_AUTH_OK, 0, mac, sizeof(mac));   /* fits: checked above */
    if (s->enc) {
        /* §4.6: AUTH_OK is the last plaintext frame in both directions;
           everything this session queues from here on (BRIDGE_READY first,
           counter 0) is sealed, every frame the host sends after this AUTH is
           opened.  Nothing was read beyond the AUTH frame (the parser holds
           one frame at a time). */
        s->enc_tx = true;
        s->enc_rx = true;
        s->tx_ctr = 0;
        s->rx_ctr = 0;
        s->tx_seal_off = s->tx_len;
    }
    if (!paired) {
        /* §4.5: the first successful AUTH binds the bridge.  AFTER AUTH_OK is
           queued and the host claimed, so the session's outcome never
           depends on the store; it only delays this carrier's next write by
           one flash write (bplat_pairing_store with the unchanged PSK) - on
           the BT thread for the BLE carrier (~100 ms at worst), once per
           board lifetime (afterwards `bound` short-cuts it; no-op without
           pairing support). */
        bpair_auth_succeeded(l, epoch);
    }
    return DLV_DONE;
}

/* ------------------------------------------------------------------------ */
/* READY state                                                              */
/* ------------------------------------------------------------------------ */

static dlv_t on_data(hs_session_t *s, const bproto_hdr_t *h, const uint8_t *pl)
{
    bridge_link_t *l = s->ctx->link;
    if (h->length == 0) {
        return DLV_DONE;   /* §8.1: ignored */
    }
    bool post = false, blocked = false, replaced = false;
    blink_lock(l);
    if (l->want_gen != s->gen) {
        /* Another generation claimed the host (claim point, bridge_link.h):
           h2b_gen may still name ours until the BT thread detaches, so this
           check - in the same critical section as the write - is what keeps
           our bytes out of the ring from the claim on. */
        l->dropped_bytes += (uint32_t)(h->length - s->data_off);
        s->data_off = 0;
        replaced = true;
    } else if (l->h2b_session == 0 || h->id != l->h2b_session || l->h2b_gen != s->gen) {
        /* §8.2: stale session id (or no session): drop silently, count. */
        l->dropped_bytes += (uint32_t)(h->length - s->data_off);
        s->data_off = 0;
    } else {
        uint32_t n = bring_write(&l->h2b, pl + s->data_off, (uint32_t)(h->length - s->data_off));
        s->data_off = (uint16_t)(s->data_off + n);
        post = n > 0;
        if (s->data_off < h->length) {
            l->net_wait_h2b |= BLINK_BIT(s->ctx->carrier);
            blocked = true;
        } else {
            s->data_off = 0;
        }
    }
    blink_unlock(l);
    if (post) {
        bt_port_post();
    }
    if (replaced) {
        return DLV_REPLACED;
    }
    return blocked ? DLV_BLOCKED : DLV_DONE;
}

/* Commands and PING go through the command queue to the BT thread, which
   answers them (RESPONSE / PONG) through the b2h queue: replies therefore
   come back in arrival order, interleaved correctly with events. */
static dlv_t on_command(hs_session_t *s, const bproto_hdr_t *h, const uint8_t *pl)
{
    bridge_link_t *l = s->ctx->link;
    if (h->type == BPROTO_T_PING) {
        if (h->length > BPROTO_PING_MAX) {
            BPLAT_LOGW(s->ctx->tag, "conn #%u: ignoring PING with %u-byte payload (max 16)", (unsigned)s->serial,
                       h->length);
            return DLV_DONE;
        }
    } else if (h->id == 0) {
        /* §2: unknown command types with id 0 are ignored.  Known commands
           with the (forbidden) id 0 are ignored too: there is no way to
           address a RESPONSE to them. */
        BPLAT_LOGW(s->ctx->tag, "conn #%u: ignoring %s (type 0x%02x) with request id 0", (unsigned)s->serial,
                   bproto_type_name(h->type), h->type);
        return DLV_DONE;
    }
    bcmd_t cmd;
    cmd.gen = s->gen;
    cmd.id = h->id;
    cmd.len = h->length;
    cmd.type = h->type;
    size_t n = h->length < BCMD_MAX_BODY ? h->length : BCMD_MAX_BODY;
    memcpy(cmd.body, pl, n);
    if (n < BCMD_MAX_BODY) {
        memset(cmd.body + n, 0, BCMD_MAX_BODY - n);
    }
    blink_lock(l);
    if (l->want_gen != s->gen) {
        /* Claimed by another generation: never queued (see on_data). */
        blink_unlock(l);
        return DLV_REPLACED;
    }
    bool ok = bcmdq_push(&l->cmdq, &cmd);
    if (ok) {
        l->cmd_pushed++;
    } else {
        l->net_wait_cmd |= BLINK_BIT(s->ctx->carrier);
    }
    blink_unlock(l);
    if (!ok) {
        return DLV_BLOCKED;
    }
    bt_port_post();
    return DLV_DONE;
}

static dlv_t replaced_if(hs_session_t *s, uint64_t now, dlv_t r)
{
    if (r == DLV_REPLACED) {
        fatal(s, now, BPROTO_SESSION_REPLACED, 0, "replaced by a new host");
        return DLV_CLOSED;
    }
    return r;
}

static dlv_t on_ready(hs_session_t *s, uint64_t now, const bproto_hdr_t *h, const uint8_t *pl)
{
    switch (h->type) {
    case BPROTO_T_DATA:
        return replaced_if(s, now, on_data(s, h, pl));
    case BPROTO_T_PING:
        return replaced_if(s, now, on_command(s, h, pl));
    case BPROTO_T_ERROR: {
        bproto_error_t e;
        if (bproto_dec_error(pl, h->length, &e) == 0) {
            BPLAT_LOGI(s->ctx->tag, "conn #%u: host sent ERROR %s (0x%04x) \"%.*s\"", (unsigned)s->serial,
                       bproto_error_name(e.code), e.code, (int)e.msg_len, (const char *)e.msg);
        } else {
            BPLAT_LOGI(s->ctx->tag, "conn #%u: host sent a malformed ERROR", (unsigned)s->serial);
        }
        begin_close(s, now);   /* no ERROR in reply */
        return DLV_CLOSED;
    }
    case BPROTO_T_HELLO:
    case BPROTO_T_AUTH:
        fatal(s, now, BPROTO_UNEXPECTED_MESSAGE, 0, "handshake message after READY");
        return DLV_CLOSED;
    default:
        if (h->type >= BPROTO_CMD_TYPE_MIN && h->type <= BPROTO_CMD_TYPE_MAX) {
            return replaced_if(s, now, on_command(s, h, pl));
        }
        BPLAT_LOGD(s->ctx->tag, "conn #%u: ignoring frame type 0x%02x", (unsigned)s->serial, h->type);
        return DLV_DONE;   /* unknown / B->H-only types are ignored */
    }
}

static dlv_t deliver(hs_session_t *s, uint64_t now)
{
    const bproto_hdr_t *h = bproto_parser_hdr(&s->parser);
    const uint8_t *pl = bproto_parser_payload(&s->parser);
    switch (s->st) {
    case HS_HELLO:
        return on_hello(s, now, h, pl);
    case HS_AUTH:
        return on_auth(s, now, h, pl);
    case HS_PAIRING:
        /* §4.5: nothing may come between PAIR_REQUEST and our PAIR_RESPONSE. */
        fatal(s, now, BPROTO_UNEXPECTED_MESSAGE, 0, "frame before PAIR_RESPONSE");
        return DLV_CLOSED;
    case HS_READY:
        return on_ready(s, now, h, pl);
    default:
        return DLV_CLOSED;
    }
}

/* Deliver the complete frame held by the parser.  Returns false if the
   session left the reading states (CLOSING). */
static bool deliver_current(hs_session_t *s, uint64_t now)
{
    dlv_t r = deliver(s, now);
    if (r == DLV_CLOSED) {
        return false;
    }
    if (r == DLV_BLOCKED) {
        s->rx_blocked = true;
        return true;
    }
    s->rx_blocked = false;
    s->data_off = 0;
    s->last_rx_ms = now;
    bproto_parser_next(&s->parser);
    return true;
}

/* ------------------------------------------------------------------------ */
/* Receive                                                                  */
/* ------------------------------------------------------------------------ */

size_t hs_rx_want(hs_session_t *s, uint8_t **dst)
{
    if (!hs_reading(s) || s->rx_blocked) {
        return 0;
    }
    return bproto_parser_want(&s->parser, dst);
}

/* §4.6: open the complete frame in the parser in place, exactly once - here,
   when it has just become complete, before its first delivery (a delivery
   that pauses is re-run from hs_poll() on the already opened frame, never
   through this path).  On success the parser holds the plaintext frame
   (header length = plaintext length) and rx_ctr moved on; on failure the
   session ends with ERROR(DECRYPT_FAILED), sealed with the intact TX state. */
static bool rx_open(hs_session_t *s, uint64_t now)
{
    uint16_t wire = bproto_parser_hdr(&s->parser)->length;   /* <= 4096: checked by the parser */
    if (wire < BPROTO_ENC_TAG_LEN) {
        fatal(s, now, BPROTO_DECRYPT_FAILED, 0, "encrypted frame shorter than the tag");
        return false;
    }
    if (benc_open_frame(s->key_h2b, s->rx_ctr, s->rxbuf, (size_t)BPROTO_HDR_LEN + wire) != 0) {
        fatal(s, now, BPROTO_DECRYPT_FAILED, 0, "frame failed to decrypt");
        return false;
    }
    s->rx_ctr++;
    bproto_parser_shrink(&s->parser, BPROTO_ENC_TAG_LEN);
    return true;
}

bproto_parse_status_t hs_rx_commit(hs_session_t *s, size_t n, uint64_t now)
{
    s->last_rx_ms = now;
    bproto_parse_status_t st = bproto_parser_commit(&s->parser, n);
    if (st == BPROTO_PS_ERROR) {
        uint16_t code = bproto_parser_error(&s->parser);
        fatal(s, now, code, 0, code == BPROTO_BAD_MAGIC ? "bad magic" : "frame too large");
    } else if (st == BPROTO_PS_FRAME) {
        if (!s->enc_rx || rx_open(s, now)) {
            (void)deliver_current(s, now);
        }
    }
    return st;
}

size_t hs_rx_feed(hs_session_t *s, const uint8_t *data, size_t len, uint64_t now, bool *paused)
{
    size_t used = 0;
    while (used < len) {
        uint8_t *dst;
        size_t want = hs_rx_want(s, &dst);
        if (want == 0) {
            break;
        }
        if (want > len - used) {
            want = len - used;
        }
        memcpy(dst, data + used, want);
        used += want;
        if (hs_rx_commit(s, want, now) == BPROTO_PS_ERROR) {
            break;
        }
    }
    if (paused) {
        *paused = s->rx_blocked;
    }
    return used;
}

void hs_peer_finished(hs_session_t *s, uint64_t now)
{
    if (s->st == HS_READY && !s->peer_eof) {
        BPLAT_LOGI(s->ctx->tag, "conn #%u: peer closed its side; flushing pending output (up to %u ms)",
                   (unsigned)s->serial, (unsigned)s->ctx->cfg->c.close_linger_ms);
        s->close_deadline = now + s->ctx->cfg->c.close_linger_ms;
    }
    s->peer_eof = true;
}

/* ------------------------------------------------------------------------ */
/* Transmit                                                                 */
/* ------------------------------------------------------------------------ */

void hs_tx_fill(hs_session_t *s, uint64_t now)
{
    if (s->st != HS_READY) {
        return;
    }
    bridge_link_t *l = s->ctx->link;
    bool post = false;
    bool was_empty = !hs_tx_pending(s);
    uint32_t popped = 0;
    uint16_t space = tx_space(s);   /* compacts */
    /* §4.6: room for each frame's tag is reserved behind it while popping;
       the frames are sealed after the lock is released (keeps the critical
       section a memcpy). */
    uint16_t tag = s->enc_tx ? (uint16_t)BPROTO_ENC_TAG_LEN : 0u;
    uint16_t first = s->tx_len;
    uint16_t end = s->tx_len;
    blink_lock(l);
    if (l->b2h.gen == s->gen) {
        for (;;) {
            uint32_t len = b2hq_peek_len(&l->b2h);
            if (len == 0 || len + tag > space) {
                break;
            }
            uint32_t got = b2hq_pop(&l->b2h, s->txbuf + end, space);
            end = (uint16_t)(end + got + tag);
            space = (uint16_t)(space - got - tag);
            popped++;
        }
        if (popped && l->credit_starved) {
            l->credit_starved = false;
            post = true;
        }
        if (b2hq_empty(&l->b2h)) {
            l->net_wait_b2h |= BLINK_BIT(s->ctx->carrier);
        }
    } else {
        l->net_wait_b2h |= BLINK_BIT(s->ctx->carrier);   /* the BT thread wakes us when it attaches us */
    }
    blink_unlock(l);
    if (tag) {
        /* Seal the popped frames in order (counters assigned here, the moment
           they are committed to the wire order). */
        for (uint16_t i = first; i < end; i = (uint16_t)(i + tx_frame_len_at(s, i))) {
            if (!tx_seal_at(s, i)) {
                end = i;   /* this frame and the ones behind it never go out */
                enc_fail(s, now, "cannot seal a frame");
                break;
            }
        }
    }
    s->tx_len = end;
    if (popped && was_empty) {
        s->tx_since_ms = now;
    }
    if (post) {
        bt_port_post();
    }
}

/* ------------------------------------------------------------------------ */
/* Control                                                                  */
/* ------------------------------------------------------------------------ */

void hs_poll(hs_session_t *s, uint64_t now)
{
    if (!hs_reading(s)) {
        return;
    }
    bridge_link_t *l = s->ctx->link;
    if (s->st == HS_READY) {
        /* A DATA frame paused mid-way (h2b full): its remainder never reaches
           h2b if the session ends here. */
        const bproto_hdr_t *h = bproto_parser_hdr(&s->parser);
        bool data_paused = s->rx_blocked && h->type == BPROTO_T_DATA;
        blink_lock(l);
        bool kill = l->kill_gen != 0 && l->kill_gen == s->gen;
        uint16_t code = l->kill_code;
        if (kill) {
            l->kill_gen = 0;
        }
        /* want_gen only moves away from a READY session's generation when a
           session of another carrier claimed the host (same-carrier
           pre-emption already ended this one in promote()). */
        bool replaced = l->want_gen != s->gen;
        if ((kill || replaced) && data_paused) {
            l->dropped_bytes += (uint32_t)(h->length - s->data_off);   /* as on_data does */
            s->data_off = 0;
        }
        blink_unlock(l);
        if (kill) {
            fatal(s, now, code, 0, code == BPROTO_AUTH_FAILED ? "binding cleared: PSK revoked" : "host too slow");
            return;
        }
        if (replaced) {
            fatal(s, now, BPROTO_SESSION_REPLACED, 0, "replaced by a new host");
            return;
        }
    }
    if (s->pair_op != 0 && (s->st == HS_PAIRING || s->st == HS_AUTH)) {
        pair_poll(s, now);   /* X25519 result / aborted slot (§4.5) */
        if (!hs_reading(s)) {
            return;
        }
    }
    if (s->rx_blocked) {
        s->last_rx_ms = now;   /* no idle timeout while reads are paused */
        (void)deliver_current(s, now);
    }
}

/* READY + peer_eof: close once every command is answered and everything
   queued for this session is out, or when the linger time is over. */
static void eof_step(hs_session_t *s, uint64_t now)
{
    bool done = false;
    if (!s->rx_blocked && !hs_tx_pending(s)) {
        bridge_link_t *l = s->ctx->link;
        blink_lock(l);
        bool answered = l->cmd_done == l->cmd_pushed;
        done = answered && l->b2h.gen == s->gen && b2hq_empty(&l->b2h);
        if (!answered) {
            l->net_wait_cmd_done |= BLINK_BIT(s->ctx->carrier);   /* woken when the BT thread finishes one */
        }
        blink_unlock(l);
    }
    if (done) {
        request_close(s, false, "peer closed, pending output delivered");
    } else if (now >= s->close_deadline) {
        request_close(s, hs_tx_pending(s), "peer closed, linger time over");
    }
}

uint64_t hs_tick(hs_session_t *s, uint64_t now)
{
    const bridge_rtcfg_t *cfg = s->ctx->cfg;
    if (s->close_req != HS_CLOSE_NONE) {
        return now;   /* the carrier still has to act on it */
    }
    switch (s->st) {
    case HS_IDLE:
        break;
    case HS_CLOSING:
        if (now >= s->close_deadline) {
            request_close(s, hs_tx_pending(s), "linger time over");
        }
        break;
    default:
        if (s->st == HS_READY && s->peer_eof) {
            eof_step(s, now);   /* no idle timeout: it ends at close_deadline */
            break;
        }
        if (hs_handshaking(s)) {
            if (now - s->accepted_ms >= cfg->c.handshake_timeout_ms) {
                fatal(s, now, BPROTO_HANDSHAKE_TIMEOUT, 0, "handshake timeout");
                break;
            }
        } else if (cfg->c.idle_timeout_s && !s->rx_blocked) {
            if (now - s->last_rx_ms >= (uint64_t)cfg->c.idle_timeout_s * 1000u) {
                fatal(s, now, BPROTO_IDLE_TIMEOUT, 0, "idle timeout");
                break;
            }
        }
        if (hs_tx_pending(s) && now - s->tx_since_ms >= cfg->c.write_stall_timeout_ms) {
            BPLAT_LOGW(s->ctx->tag, "conn #%u: no TX progress for %u ms", (unsigned)s->serial,
                       (unsigned)cfg->c.write_stall_timeout_ms);
            request_close(s, true, "write stall");
        }
        break;
    }
    return hs_next_deadline(s, UINT64_MAX);
}

uint64_t hs_next_deadline(const hs_session_t *s, uint64_t limit)
{
    const bridge_rtcfg_t *cfg = s->ctx->cfg;
    uint64_t d = limit;
    switch (s->st) {
    case HS_HELLO:
    case HS_AUTH:
    case HS_PAIRING:
        d = min_u64(d, s->accepted_ms + cfg->c.handshake_timeout_ms);
        break;
    case HS_READY:
        if (s->peer_eof) {
            d = min_u64(d, s->close_deadline);
        } else if (cfg->c.idle_timeout_s && !s->rx_blocked) {
            d = min_u64(d, s->last_rx_ms + (uint64_t)cfg->c.idle_timeout_s * 1000u);
        }
        break;
    case HS_CLOSING:
        d = min_u64(d, s->close_deadline);
        break;
    default:
        return d;
    }
    if (hs_tx_pending(s) && s->st != HS_CLOSING) {
        d = min_u64(d, s->tx_since_ms + cfg->c.write_stall_timeout_ms);
    }
    return d;
}
