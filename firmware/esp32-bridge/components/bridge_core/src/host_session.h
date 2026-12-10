/*
 * host_session.h - the transport-independent ("sans-IO") host session:
 * handshake (HELLO / AUTH), promotion to READY, READY dispatch, ERROR frames
 * and the fatal-close decision, outbound framing from the b2h queue, and the
 * handshake / idle / write-stall / linger timers (BRIDGE_PROTOCOL.md §4, §8,
 * §9).  A carrier (tcp_transport.c; ble_transport.c, §14) owns the byte
 * stream and drives one hs_session_t per connection:
 *
 *   receive   n = hs_rx_want(s, &dst); <read at most n bytes into dst>;
 *             hs_rx_commit(s, got, now)            (zero copy, never reads
 *             beyond the current frame), or hs_rx_feed() (copy).  0 from
 *             hs_rx_want = do not read now (paused for backpressure, or not
 *             in a reading state).
 *   transmit  hs_tx_fill() pulls whole frames from b2h; hs_tx_peek() /
 *             hs_tx_consume() hand the bytes to the carrier.
 *   control   hs_poll() before writing, hs_tick() after; then act on
 *             hs_take_closing() (the session entered CLOSING: flush what is
 *             pending, then end the stream) and hs_close_request() (close
 *             now, abortively or not, with a reason).  hs_next_deadline()
 *             tells when hs_tick() must run next.
 *   end       hs_reset() once the carrier has closed the connection.
 *
 * No sockets, no select(), no threads, no allocation in here.
 *
 * Threading and locking:
 *   - Every function on the sessions of one hs_ctx_t (and on the ctx) must be
 *     called from one thread: the carrier's thread (TCP: the net thread).
 *   - They must be called WITHOUT the bridge_link mutex held.  They take it
 *     internally for short critical sections only, following the rules of
 *     bridge_link.h (h2b only written while session id and h2b_gen match;
 *     b2h only popped while b2h.gen equals the session's gen; every net_wait_*
 *     flag is tested and set in the same critical section as the condition).
 *   - They may call bt_port_post() and wake ANOTHER carrier
 *     (blink_host_claim(), on pre-emption), always after releasing the mutex.
 *   - A session is woken by the BT thread through the link's net_wait_*
 *     carrier masks (bit of its ctx's carrier): the carrier's wake function
 *     (TCP: wake fd), or, for a carrier driven from the BT thread, its
 *     service routine (blink_register_bt_carrier).  The carrier must then
 *     call hs_poll() / hs_tx_fill() / hs_tick() for its sessions.
 *
 * Usage contract for a carrier driven from the BT thread (BLE, §14):
 *   - init: hs_ctx_init(x, link, cfg, tag, carrier, NULL), hs_init() per
 *     slot, blink_register_bt_carrier(link, carrier, service);
 *   - every call into this API happens on the BT thread, outside the
 *     manager's own processing: from the service routine, or from the
 *     carrier's own stack callbacks / timers (never from inside a
 *     bt_port_callbacks_t callback of bridge_manager);
 *   - the service routine and the carrier's event handlers run the same
 *     steps as tcp_transport.c: hs_poll(), act on hs_take_closing() /
 *     hs_close_request(), loop hs_tx_fill() + write while the channel takes
 *     data, read while hs_rx_want() > 0, hs_tick();
 *   - a timer for hs_next_deadline() is the carrier's job (the service
 *     routine only runs when the carrier was woken, or at the deadline it
 *     registered with blink_set_bt_deadline());
 *   - write / read readiness of its own channel (e.g. L2CAP can-send,
 *     incoming SDUs) is the carrier's job too, not the manager's.
 *
 * Single host (§4.4, §14.6): promotion to READY claims the host generation in
 * the link (blink_host_claim).  Other READY sessions of the same ctx get
 * ERROR(SESSION_REPLACED) in that same step; a READY session of another carrier
 * is woken by the claim and ends at its next hs_poll() - or at once, if it
 * delivers a DATA / command frame first: from the claim on, nothing it sends
 * is queued (bridge_link.h "Claim point").  The "one handshaking connection"
 * limit is the carrier's business (per carrier).
 *
 * Pairing (§4.5, only when bpair_supported(link)): in AUTH a PAIR_REQUEST
 * takes the bridge-wide pairing slot (bpair_begin), the session enters
 * PAIRING and bplat_x25519_start() is called (returns at once).  The result
 * arrives through bridge_pairing_x25519_done() on any thread, which only
 * fills the link's mailbox and wakes this session's carrier; the session
 * collects it in hs_poll() (so the carrier must call hs_poll() after a
 * wake-up, as it already does), derives the PSK (HKDF, on the carrier's
 * thread), queues PAIR_RESPONSE and returns to AUTH, now checking AUTH with
 * the derived PSK.  A verified AUTH commits (bplat_pairing_store() on the
 * carrier's thread, then PSK / bound / window in the link) before AUTH_OK.
 * Ending the session in any way releases the slot and wipes the secrets.
 * Every AUTH (pairing or not) is tied to the PSK epoch it was verified
 * against; the claim is refused (ERROR(AUTH_FAILED), no AUTH_OK) if a commit
 * or clear-binding replaced the PSK in between.  The first successful normal
 * AUTH on an unbound bridge marks it bound (bpair_auth_succeeded(): one
 * bplat_pairing_store() on the carrier's thread, after AUTH_OK is queued).
 *
 * Session encryption (§4.6, bridge_enc.h; cfg encryption_enable /
 * encryption_required): HELLO_ACK carries ENCRYPTED iff the HELLO asked for
 * it, encryption is enabled and auth is required (encryption_required:
 * HELLOs without the request get ERROR(ENCRYPTION_REQUIRED)).  The keys are
 * derived on the carrier's thread when AUTH verifies (HKDF over the PSK the
 * AUTH was checked against - the derived one when pairing - and both flag
 * bytes as on the wire).  After AUTH_OK (plaintext) every frame placed into
 * the TX buffer is sealed in place at that moment (tx_append / hs_tx_fill:
 * the counter is assigned there, the tag room is reserved by the fit checks);
 * every frame received after AUTH is opened in place exactly once in
 * hs_rx_commit() before its first delivery (the parser then holds the
 * plaintext frame).  Wire length < 16 or a bad tag: ERROR(DECRYPT_FAILED),
 * sealed.  A platform seal failure closes abortively without a frame.  Keys
 * are wiped when the session enters CLOSING or is reset.  The carriers see
 * only wire bytes and need no change.
 */
#ifndef HOST_SESSION_H
#define HOST_SESSION_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "bridge_link.h"
#include "bridge_proto.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Per-session buffers (provided by the carrier, see hs_init). */
#define HS_RX_BUF   (BPROTO_HDR_LEN + BPROTO_MAX_PAYLOAD)   /* one whole frame */
/* One whole b2h frame in flight (largest: DATA 8 + 1024) plus the largest
   ERROR frame (8 + 5 + 64), so a fatal ERROR always fits behind it - both
   sealed in an encrypted session (+16 each, §4.6): 1048 + 93 = 1141. */
#define HS_TX_BUF   1144u

#define HS_MAX_SESSIONS 2u   /* sessions per ctx (same-carrier pre-emption) */
#define HS_PEER_LEN     16u  /* peer label for logs, NUL included */

typedef enum {
    HS_IDLE = 0,    /* no connection */
    HS_HELLO,       /* waiting for HELLO */
    HS_AUTH,        /* HELLO_ACK sent, waiting for AUTH (or PAIR_REQUEST, §4.5);
                       after PAIR_RESPONSE: waiting for AUTH with the new PSK */
    HS_READY,       /* the host session (holds a host generation) */
    HS_CLOSING,     /* ending: flush TX (ERROR last), no more parsing */
    HS_PAIRING      /* PAIR_REQUEST accepted, the platform computes X25519
                       (handshake state; appended last to keep the values) */
} hs_state_t;

typedef enum {
    HS_CLOSE_NONE = 0,
    HS_CLOSE_GRACEFUL,   /* end the stream normally */
    HS_CLOSE_ABORTIVE    /* end it at once (pending output cannot be delivered) */
} hs_close_t;

struct hs_session;

/* Per-carrier context.  Fields are private to host_session.c. */
typedef struct {
    bridge_link_t *link;
    const bridge_rtcfg_t *cfg;
    const char *tag;                 /* log tag */
    unsigned carrier;                /* index for blink_host_claim() */
    struct hs_session *sessions[HS_MAX_SESSIONS];
    unsigned nsessions;
    bool preauth_logged;             /* a handshake failure was logged at WARN ... */
    uint64_t preauth_log_ms;         /* ... at this time (rate limit) */
} hs_ctx_t;

/* One connection.  Fields are private to host_session.c (use the accessors). */
typedef struct hs_session {
    hs_ctx_t *ctx;
    hs_state_t st;
    uint32_t gen;              /* != 0 while READY */
    uint32_t serial;           /* for logs */
    uint64_t accepted_ms;      /* handshake timer start */
    uint64_t last_rx_ms;
    uint64_t tx_since_ms;      /* last write progress while TX data pending */
    uint64_t close_deadline;   /* CLOSING, or READY after the peer finished */
    bool rx_blocked;           /* current frame waits for the BT thread / TX space */
    bool peer_eof;             /* peer finished sending (READY: draining output) */
    bool was_ready;            /* authenticated at some point (log level) */
    bool closing_event;        /* entered CLOSING, not yet taken by the carrier */
    hs_close_t close_req;
    const char *close_why;
    char peer[HS_PEER_LEN];
    uint16_t data_off;         /* DATA frame: payload bytes already in h2b */
    bproto_parser_t parser;
    uint8_t *rxbuf;
    uint8_t *txbuf;
    uint16_t tx_fstart;        /* start of the frame that contains tx_off */
    uint16_t tx_off;           /* next byte to hand out */
    uint16_t tx_len;           /* end of data */
    uint8_t client_nonce[BPROTO_NONCE_LEN];
    uint8_t server_nonce[BPROTO_NONCE_LEN];
    /* Pairing (§4.5; bridge_pairing.h).  pair_op != 0: this session holds
       the bridge-wide pairing slot.  pair_keyed: PAIR_RESPONSE was sent and
       AUTH is checked against pair_psk (the derived PSK).  Secrets are wiped
       whenever the pairing ends (pair_end). */
    uint32_t pair_op;
    bool pair_keyed;
    uint8_t pair_host_pub[BPROTO_PAIR_KEY_LEN];
    char pair_psk[BPROTO_PAIR_PSK_LEN];
    /* Session encryption (§4.6; bridge_enc.h).  enc: negotiated (HELLO_ACK
       carried ENCRYPTED); the keys are derived when AUTH verifies.  enc_tx:
       every frame placed into txbuf from now on is sealed there, with
       tx_ctr (set right after AUTH_OK was queued); frames starting at or
       after txbuf offset tx_seal_off are sealed, the ones before it are the
       plaintext handshake frames.  enc_rx: every received frame is opened
       (with rx_ctr) exactly once, in hs_rx_commit(), before its first
       delivery (set when AUTH was accepted).  Keys and counters are wiped
       when the session ends (enc_wipe). */
    uint8_t hello_flags;       /* HELLO.flags as received (KDF info) */
    uint8_t ack_flags;         /* HELLO_ACK.flags as sent (KDF info) */
    bool enc;
    bool enc_tx;
    bool enc_rx;
    uint16_t tx_seal_off;
    uint64_t tx_ctr;           /* counter of the next frame sealed */
    uint64_t rx_ctr;           /* counter of the next frame opened */
    uint8_t key_h2b[BPROTO_ENC_KEY_LEN];
    uint8_t key_b2h[BPROTO_ENC_KEY_LEN];
} hs_session_t;

/* ---- setup -------------------------------------------------------------- */

/* Initialise a carrier context and register `wake` (thread-safe; may be NULL)
   for `carrier` in the link (blink_register_carrier).  Before any thread runs.
   A BT-thread carrier passes NULL and registers its service routine with
   blink_register_bt_carrier() (either order). */
void hs_ctx_init(hs_ctx_t *x, bridge_link_t *link, const bridge_rtcfg_t *cfg, const char *tag,
                 unsigned carrier, blink_wake_fn wake);
/* Attach a session slot to the ctx (at most HS_MAX_SESSIONS); rxbuf is
   HS_RX_BUF bytes, txbuf HS_TX_BUF bytes; both live forever.  State IDLE. */
void hs_init(hs_session_t *s, hs_ctx_t *x, uint8_t *rxbuf, uint8_t *txbuf);
/* A connection was established: IDLE -> HELLO; the handshake timer starts. */
void hs_open(hs_session_t *s, uint64_t now, uint32_t serial, const char *peer);
/* The carrier closed the connection: release the host generation (if any)
   and return to IDLE. */
void hs_reset(hs_session_t *s);

/* ---- queries ------------------------------------------------------------ */

static inline hs_state_t hs_state(const hs_session_t *s) { return s->st; }
static inline bool hs_handshaking(const hs_session_t *s)
{
    return s->st == HS_HELLO || s->st == HS_AUTH || s->st == HS_PAIRING;
}
/* HELLO, AUTH, PAIRING or READY: frames are parsed (reading may still be
   paused).  In PAIRING every frame is fatal (UNEXPECTED_MESSAGE): reading
   goes on so that a peer that goes away is noticed. */
static inline bool hs_reading(const hs_session_t *s)
{
    return (s->st >= HS_HELLO && s->st <= HS_READY) || s->st == HS_PAIRING;
}
/* Reading paused: the current frame waits for the BT thread (h2b / command
   queue full) or for TX space. */
static inline bool hs_rx_paused(const hs_session_t *s) { return s->rx_blocked; }
static inline bool hs_peer_eof(const hs_session_t *s) { return s->peer_eof; }
static inline bool hs_was_ready(const hs_session_t *s) { return s->was_ready; }
static inline uint32_t hs_serial(const hs_session_t *s) { return s->serial; }
static inline uint32_t hs_gen(const hs_session_t *s) { return s->gen; }
static inline bool hs_tx_pending(const hs_session_t *s) { return s->tx_len > s->tx_off; }
/* §4.6: this session negotiated encryption (HELLO_ACK carried ENCRYPTED). */
static inline bool hs_encrypted(const hs_session_t *s) { return s->enc; }

/* ---- receive ------------------------------------------------------------ */

/* Bytes the session accepts now (never beyond the current frame) and where
   to put them; 0 = do not read (paused, or not in a reading state). */
size_t hs_rx_want(hs_session_t *s, uint8_t **dst);
/* Account for n (1..want) bytes written at the hs_rx_want location; a
   completed frame is delivered at once.  Returns the parser status:
   BPROTO_PS_ERROR = the stream was bad (the session is CLOSING now). */
bproto_parse_status_t hs_rx_commit(hs_session_t *s, size_t n, uint64_t now);
/* Copying variant: consume up to len bytes; returns the number consumed.
   *paused (optional) = reading is paused for backpressure; keep the rest and
   feed it after the next hs_poll(). */
size_t hs_rx_feed(hs_session_t *s, const uint8_t *data, size_t len, uint64_t now, bool *paused);
/* The peer finished sending (half-close / EOF).  READY: stays the host
   session until every command it sent is answered and everything queued for
   it is out, for at most close_linger_ms (hs_tick decides); nothing more is
   read.  Other states only remember it (the carrier closes a handshaking
   connection itself). */
void hs_peer_finished(hs_session_t *s, uint64_t now);

/* ---- transmit ----------------------------------------------------------- */

/* READY: move whole frames from b2h into the TX buffer (only while b2h
   belongs to this session's generation); clears credit_starved (and posts)
   after popping; sets net_wait_b2h when there is nothing (more) for us. */
void hs_tx_fill(hs_session_t *s, uint64_t now);
/* Pending output: returns the byte count, *data points at it. */
size_t hs_tx_peek(const hs_session_t *s, const uint8_t **data);
/* n bytes of the peeked data were written (progress for the write-stall timer). */
void hs_tx_consume(hs_session_t *s, size_t n, uint64_t now);

/* ---- control ------------------------------------------------------------ */

/* Before writing: READY checks for a kill request of the BT thread
   (ERROR(kill_code)) and for pre-emption by another carrier
   (ERROR(SESSION_REPLACED)); a paused frame is retried (the idle timer does
   not run while paused). */
void hs_poll(hs_session_t *s, uint64_t now);
/* After writing: timers.  Handshake / idle timeout -> ERROR + CLOSING; READY
   after peer EOF: close request once everything is delivered or at the linger
   deadline; write stall -> abortive close request; CLOSING: abortive (TX still
   pending) or graceful close request at the linger deadline.  Returns
   `now` while a close request is pending (the carrier must act on it),
   otherwise hs_next_deadline(s, UINT64_MAX). */
uint64_t hs_tick(hs_session_t *s, uint64_t now);
/* min(limit, the next time hs_tick() has something to do). */
uint64_t hs_next_deadline(const hs_session_t *s, uint64_t limit);
/* True once after the session entered CLOSING (ERROR queued, or the host sent
   ERROR): flush the TX buffer, then end the stream (graceful); keep draining
   input; close at EOF or when hs_tick asks for it. */
bool hs_take_closing(hs_session_t *s);
/* Pending close request (HS_CLOSE_NONE if none); *why = reason for logs. */
hs_close_t hs_close_request(const hs_session_t *s, const char **why);

#ifdef __cplusplus
}
#endif

#endif /* HOST_SESSION_H */
