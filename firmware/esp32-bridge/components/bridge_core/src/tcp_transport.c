/*
 * tcp_transport.c - net thread: the TCP carrier.  See tcp_transport.h.
 *
 * One select() loop over the listening socket, TCPT_MAX_CONNS connection
 * slots and the wake fd.  Each slot is a socket plus a host session
 * (host_session.c), which holds all protocol state: FREE (session IDLE), in
 * the handshake (HELLO / AUTH), READY (the host session) or CLOSING.  At most
 * one slot is in the handshake (per carrier, §4.4 / §14.6); at most one is
 * READY.
 *
 * Reading: recv() never asks for more than hs_rx_want() (never beyond the
 * current frame).  While the session pauses reading (a frame waits for the
 * BT thread) the fd is removed from the read set - the TCP receive window
 * closes and the host's send() blocks (§8.4) - and the socket is probed once
 * per second so that a host that went away is still noticed.
 *
 * Writing: hs_tx_fill() / hs_tx_peek() supply whole frames, sent with
 * non-blocking send(); partial writes keep the remainder.
 *
 * EOF from a READY peer (it half-closed): hs_peer_finished(); nothing more is
 * read and the session decides when to close (hs_tick).  EOF in the
 * handshake: closed at once.
 *
 * CLOSING (the session queued ERROR or the host sent ERROR): flush the TX
 * buffer, shut the write side down once everything is out, read and discard
 * whatever the peer still sends (closing a socket with unread input makes
 * the stack send RST, which can make the peer discard the ERROR) and close at
 * EOF or at the session's linger deadline.  A CLOSING slot is reclaimed at
 * once when a new connection needs it.
 *
 * Wake-ups (wake fd, our wake function for BLINK_CARRIER_TCP): the BT thread
 * (our bit in the net_wait_* masks, attach, kill_gen) and another carrier
 * pre-empting our host session (blink_host_claim); the loop top services
 * every slot.
 */
#include "tcp_transport.h"

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#ifndef TCP_NODELAY
#include <netinet/tcp.h>   /* Linux; lwIP defines TCP_NODELAY in sys/socket.h */
#endif

#include "bridge_proto.h"

#define TAG "tcp"

_Static_assert(TCPT_MAX_CONNS <= HS_MAX_SESSIONS, "every connection needs a session slot in the shared hs ctx");

#ifdef MSG_NOSIGNAL
#define SEND_FLAGS MSG_NOSIGNAL   /* Linux: no SIGPIPE.  lwIP accepts and ignores it. */
#else
#define SEND_FLAGS 0
#endif

#define READ_BUDGET      32       /* recv() calls per connection per loop */
#define MAX_WAIT_MS      1000u    /* select() never sleeps longer than this */
#define LISTEN_RETRY_MS  1000u
#define ACCEPT_PAUSE_MS  200u
#define LISTEN_BACKLOG   2
#define PROBE_MS         1000u    /* liveness probe period while reads are paused */

typedef struct {
    int fd;
    bool shut_wr;              /* CLOSING: write side shut down */
    uint64_t probe_ms;         /* last liveness probe while reads are paused */
    hs_session_t s;
} conn_t;

static struct {
    bridge_link_t *link;
    const bridge_rtcfg_t *cfg;
    hs_ctx_t hs;
    int listen_fd;
    uint64_t listen_retry_ms;
    uint64_t accept_pause_until;
    conn_t conns[TCPT_MAX_CONNS];
    uint32_t serial;
    bool linger_warned;        /* SO_LINGER failure logged once */
} T;

/* ------------------------------------------------------------------------ */
/* Socket helpers                                                           */
/* ------------------------------------------------------------------------ */

static bool would_block(int e)
{
    return e == EAGAIN || e == EWOULDBLOCK;
}

static int set_nonblocking(int fd)
{
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0) {
        return -1;
    }
    return fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

/* Close with RST (SO_LINGER 0): the connection leaves the stack's table at
   once instead of lingering in FIN_WAIT / TIME_WAIT.  lwIP needs
   CONFIG_LWIP_SO_LINGER (sdkconfig.defaults); without it the close is a
   graceful FIN, which is logged once. */
static void close_abortive(int fd)
{
#ifdef SO_LINGER
    struct linger lg;
    lg.l_onoff = 1;
    lg.l_linger = 0;
    if (setsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg)) != 0 && !T.linger_warned) {
        int e = errno;
        T.linger_warned = true;
        BPLAT_LOGW(TAG, "setsockopt(SO_LINGER) failed (errno %d): forced closes are graceful FINs; "
                   "enable CONFIG_LWIP_SO_LINGER (logged once)", e);
    }
#endif
    close(fd);
}

static void fmt_ip(char out[16], uint32_t ip)
{
    /* no inet_ntoa: not reentrant on every libc */
    unsigned a = (unsigned)(ip >> 24), b = (unsigned)((ip >> 16) & 255u);
    unsigned c = (unsigned)((ip >> 8) & 255u), d = (unsigned)(ip & 255u);
    char *p = out;
    unsigned v[4] = { a, b, c, d };
    for (int i = 0; i < 4; i++) {
        unsigned x = v[i];
        if (x >= 100) {
            *p++ = (char)('0' + x / 100);
        }
        if (x >= 10) {
            *p++ = (char)('0' + (x / 10) % 10);
        }
        *p++ = (char)('0' + x % 10);
        *p++ = i < 3 ? '.' : '\0';
    }
}

/* ------------------------------------------------------------------------ */
/* Connection slots                                                         */
/* ------------------------------------------------------------------------ */

static bool conn_used(const conn_t *c)
{
    return hs_state(&c->s) != HS_IDLE;
}

/* Close now (peer closed / socket error / session request / linger over). */
static void conn_close(conn_t *c, bool abortive, const char *why)
{
    if (!conn_used(c)) {
        return;
    }
    /* Connections that never authenticated are logged at DEBUG only: an
       unauthenticated client must not be able to flood the console. */
    BPLAT_LOG_AT(hs_was_ready(&c->s) ? BPLAT_LOG_INFO : BPLAT_LOG_DEBUG, TAG, "conn #%u closed: %s",
                 (unsigned)hs_serial(&c->s), why);
    if (abortive) {
        close_abortive(c->fd);
    } else {
        close(c->fd);
    }
    hs_reset(&c->s);   /* releases the host generation */
    c->fd = -1;
    c->shut_wr = false;
}

/* Non-blocking send of the session's pending output.  Returns false if the
   slot was closed. */
static bool conn_flush(conn_t *c, uint64_t now)
{
    for (;;) {
        const uint8_t *p;
        size_t want = hs_tx_peek(&c->s, &p);
        if (want == 0) {
            break;
        }
        if (T.cfg->c.tcp_write_chunk && want > T.cfg->c.tcp_write_chunk) {
            want = T.cfg->c.tcp_write_chunk;
        }
        ssize_t n = send(c->fd, p, want, SEND_FLAGS);
        if (n > 0) {
            hs_tx_consume(&c->s, (size_t)n, now);
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n < 0 && would_block(errno)) {
            break;
        }
        conn_close(c, true, "send failed");
        return false;
    }
    return true;
}

static bool conn_closing_step(conn_t *c, uint64_t now);

/* Act on what the session asked for: a close request closes the socket; a
   session that just entered CLOSING starts flushing.  Must follow every
   session call that can end a session (hs_rx_commit, hs_poll, hs_tick).
   Returns false if the slot was closed. */
static bool conn_apply(conn_t *c, uint64_t now)
{
    const char *why;
    hs_close_t req = hs_close_request(&c->s, &why);
    if (req != HS_CLOSE_NONE) {
        conn_close(c, req == HS_CLOSE_ABORTIVE, why);
        return false;
    }
    if (hs_take_closing(&c->s)) {
        c->shut_wr = false;
        return conn_closing_step(c, now);
    }
    return true;
}

/* A delivered frame can end another slot too (promotion: SESSION_REPLACED). */
static void conn_apply_all(uint64_t now)
{
    for (int i = 0; i < (int)TCPT_MAX_CONNS; i++) {
        if (conn_used(&T.conns[i])) {
            (void)conn_apply(&T.conns[i], now);
        }
    }
}

/* CLOSING: flush, then half-close; close when the peer is done too or at
   the session's linger deadline.  Returns false if the slot was closed. */
static bool conn_closing_step(conn_t *c, uint64_t now)
{
    if (!conn_flush(c, now)) {
        return false;
    }
    if (!hs_tx_pending(&c->s) && !c->shut_wr) {
        shutdown(c->fd, SHUT_WR);
        c->shut_wr = true;
    }
    if (c->shut_wr && hs_peer_eof(&c->s)) {
        conn_close(c, false, "closed after draining");
        return false;
    }
    (void)hs_tick(&c->s, now);   /* linger deadline */
    return conn_apply(c, now);
}

/* CLOSING: read and discard. */
static void conn_drain(conn_t *c, uint64_t now)
{
    uint8_t junk[128];
    if (hs_peer_eof(&c->s)) {
        return;   /* FIN already seen: never recv() again */
    }
    for (int k = 0; k < 16; k++) {
        ssize_t r = recv(c->fd, junk, sizeof(junk), 0);
        if (r > 0) {
            continue;
        }
        if (r < 0 && errno == EINTR) {
            continue;
        }
        if (r < 0 && would_block(errno)) {
            return;
        }
        if (r == 0) {
            hs_peer_finished(&c->s, now);
            (void)conn_closing_step(c, now);
        } else {
            conn_close(c, true, "recv failed while closing");
        }
        return;
    }
}

/* ------------------------------------------------------------------------ */
/* Listening socket                                                         */
/* ------------------------------------------------------------------------ */

static void listen_open(uint64_t now)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        BPLAT_LOGE(TAG, "socket() failed: errno %d", errno);
        T.listen_retry_ms = now + LISTEN_RETRY_MS;
        return;
    }
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(T.cfg->c.tcp_port);
    sa.sin_addr.s_addr = htonl(T.cfg->c.bind_ipv4);
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(fd, LISTEN_BACKLOG) != 0 ||
        set_nonblocking(fd) != 0 || fd >= FD_SETSIZE) {
        BPLAT_LOGE(TAG, "cannot listen on port %u: errno %d; retrying", T.cfg->c.tcp_port, errno);
        close(fd);
        T.listen_retry_ms = now + LISTEN_RETRY_MS;
        return;
    }
    T.listen_fd = fd;
    BPLAT_LOGI(TAG, "listening on port %u (auth %s)", T.cfg->c.tcp_port,
               T.cfg->c.auth_required ? "required" : "DISABLED");
}

static void listen_reset(uint64_t now)
{
    if (T.listen_fd >= 0) {
        close(T.listen_fd);
        T.listen_fd = -1;
    }
    T.listen_retry_ms = now + LISTEN_RETRY_MS;
}

static void accept_ready(uint64_t now)
{
    for (int k = 0; k < 4; k++) {
        struct sockaddr_in peer;
        socklen_t plen = sizeof(peer);
        int fd = accept(T.listen_fd, (struct sockaddr *)&peer, &plen);
        if (fd < 0) {
            int e = errno;
            if (would_block(e)) {
                return;
            }
            if (e == EINTR || e == ECONNABORTED) {
                continue;
            }
            BPLAT_LOGW(TAG, "accept() failed: errno %d; pausing accepts", e);
            T.accept_pause_until = now + ACCEPT_PAUSE_MS;
            if (e == EBADF || e == EINVAL || e == ENOTSOCK) {
                listen_reset(now);
            }
            return;
        }
        char ip[16];
        fmt_ip(ip, ntohl(peer.sin_addr.s_addr));
        /* §4.4: one handshake at a time (on this carrier); a CLOSING slot is
           reclaimed - but only for a connection that is actually usable, so
           the checks on the new socket come first (reclaiming drops the
           CLOSING slot's pending ERROR frame). */
        conn_t *slot = NULL, *closing = NULL;
        bool handshaking = false;
        const char *reject = NULL;
        if (fd >= FD_SETSIZE) {
            reject = "descriptor number too large for select()";
        } else if (set_nonblocking(fd) != 0) {
            reject = "cannot make the socket non-blocking";
        } else {
            for (int i = 0; i < (int)TCPT_MAX_CONNS; i++) {
                conn_t *c = &T.conns[i];
                if (hs_handshaking(&c->s)) {
                    handshaking = true;
                } else if (!conn_used(c) && slot == NULL) {
                    slot = c;
                } else if (hs_state(&c->s) == HS_CLOSING && closing == NULL) {
                    closing = c;
                }
            }
            if (handshaking) {
                reject = "another handshake in progress";
            } else if (slot == NULL && closing == NULL) {
                reject = "no free slot";
            }
        }
        if (reject != NULL) {
            /* DEBUG: an unauthenticated client must not be able to flood the
               console.  Abortive: nothing was sent to it, and the RST frees
               the stack's connection entry at once. */
            BPLAT_LOGD(TAG, "rejecting connection from %s: %s", ip, reject);
            close_abortive(fd);
            continue;
        }
        if (slot == NULL) {
            conn_close(closing, true, "slot reclaimed for a new connection");
            slot = closing;
        }
        int one = 1;
        (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        /* Optional buffer sizes (test knobs; lwIP may not support them - a
           failing setsockopt is harmless). */
        if (T.cfg->c.tcp_sndbuf) {
            int v = (int)T.cfg->c.tcp_sndbuf;
            (void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &v, sizeof(v));
        }
        if (T.cfg->c.tcp_rcvbuf) {
            int v = (int)T.cfg->c.tcp_rcvbuf;
            (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &v, sizeof(v));
        }
        slot->fd = fd;
        slot->shut_wr = false;
        hs_open(&slot->s, now, ++T.serial, ip);
        BPLAT_LOGD(TAG, "conn #%u from %s:%u", (unsigned)hs_serial(&slot->s), ip,
                   (unsigned)ntohs(peer.sin_port));
    }
}

/* ------------------------------------------------------------------------ */
/* Reading and servicing                                                    */
/* ------------------------------------------------------------------------ */

static void conn_read(conn_t *c, uint64_t now)
{
    hs_session_t *s = &c->s;
    if (hs_state(s) == HS_CLOSING) {
        conn_drain(c, now);
        return;
    }
    for (int k = 0; k < READ_BUDGET; k++) {
        uint8_t *dst;
        size_t want = hs_rx_want(s, &dst);
        if (want == 0) {
            return;   /* paused, or not reading any more */
        }
        ssize_t r = recv(c->fd, dst, want, 0);
        if (r == 0) {
            if (hs_state(s) == HS_READY) {
                hs_peer_finished(s, now);   /* orderly close: flush what is pending first */
            } else {
                conn_close(c, false, "peer closed");
            }
            return;
        }
        if (r < 0) {
            int e = errno;
            if (e == EINTR) {
                continue;
            }
            if (would_block(e)) {
                return;
            }
            conn_close(c, true, "recv failed");
            return;
        }
        bproto_parse_status_t st = hs_rx_commit(s, (size_t)r, now);
        conn_apply_all(now);
        if (st == BPROTO_PS_ERROR) {
            return;
        }
        if (st != BPROTO_PS_FRAME && (size_t)r < want) {
            return;   /* socket drained */
        }
    }
}

/* Everything that does not need a readiness event. */
static void conn_service(conn_t *c, uint64_t now)
{
    hs_session_t *s = &c->s;
    if (!conn_used(c)) {
        return;
    }
    if (hs_state(s) == HS_CLOSING) {
        (void)conn_closing_step(c, now);
        return;
    }
    hs_poll(s, now);   /* kill / pre-emption / paused frame */
    conn_apply_all(now);
    if (!hs_reading(s)) {
        return;
    }
    if (hs_rx_paused(s) && !hs_peer_eof(s) && now - c->probe_ms >= PROBE_MS) {
        /* While paused the fd is not in the read set, so a host that closed
           the connection (FIN with nothing queued before it, or RST) would
           go unnoticed until the pause ends.  Peek one byte: 0 = EOF,
           error = reset; data = still alive. */
        uint8_t b;
        c->probe_ms = now;
        ssize_t r = recv(c->fd, &b, 1, MSG_PEEK);
        if (r == 0 && hs_state(s) == HS_READY) {
            hs_peer_finished(s, now);
        } else if (r == 0 || (r < 0 && errno != EINTR && !would_block(errno))) {
            conn_close(c, r != 0, "peer gone while reads were paused");
            return;
        }
    }
    /* Fill and flush until either the b2h queue has nothing more for us
       (hs_tx_fill then sets net_wait_b2h, so the next push wakes us) or the
       socket stops taking data (the fd goes into the write set).  Stopping
       anywhere else would leave queued frames with nothing to wake the
       thread.  Terminates: every round sends everything it popped or stops. */
    while (hs_state(s) == HS_READY) {
        hs_tx_fill(s, now);
        if (!hs_tx_pending(s)) {
            break;
        }
        if (!conn_flush(c, now)) {
            return;
        }
        if (hs_tx_pending(s)) {
            break;   /* would block */
        }
    }
    if (!hs_reading(s)) {
        return;
    }
    if (hs_handshaking(s) && hs_tx_pending(s) && !conn_flush(c, now)) {
        return;
    }
    (void)hs_tick(s, now);   /* timeouts, write stall, end of a half-closed session */
    (void)conn_apply(c, now);
}

static uint64_t next_deadline(uint64_t now)
{
    uint64_t d = now + MAX_WAIT_MS;
    if (T.listen_fd < 0 && T.listen_retry_ms < d) {
        d = T.listen_retry_ms;
    }
    if (T.accept_pause_until > now && T.accept_pause_until < d) {
        d = T.accept_pause_until;
    }
    for (int i = 0; i < (int)TCPT_MAX_CONNS; i++) {
        d = hs_next_deadline(&T.conns[i].s, d);
    }
    return d;
}

/* ------------------------------------------------------------------------ */
/* Thread                                                                   */
/* ------------------------------------------------------------------------ */

void tcpt_init(bridge_link_t *link, const bridge_rtcfg_t *cfg, uint8_t *bufs)
{
    memset(&T, 0, sizeof(T));
    T.link = link;
    T.cfg = cfg;
    T.listen_fd = -1;
    hs_ctx_init(&T.hs, link, cfg, TAG, BLINK_CARRIER_TCP, blink_wake_net);
    for (int i = 0; i < (int)TCPT_MAX_CONNS; i++) {
        uint8_t *rx = bufs + (size_t)i * (TCPT_RX_BUF + TCPT_TX_BUF);
        T.conns[i].fd = -1;
        hs_init(&T.conns[i].s, &T.hs, rx, rx + TCPT_RX_BUF);
    }
}

void tcpt_thread_main(void *arg)
{
    (void)arg;
    const int wake_fd = T.link->wake_fd;
    int select_errors = 0;
    BPLAT_LOGI(TAG, "net thread started");
    for (;;) {
        uint64_t now = bplat_now_ms();
        if (T.listen_fd < 0 && now >= T.listen_retry_ms) {
            listen_open(now);
        }
        for (int i = 0; i < (int)TCPT_MAX_CONNS; i++) {
            conn_service(&T.conns[i], now);
        }

        fd_set rfds, wfds;
        FD_ZERO(&rfds);
        FD_ZERO(&wfds);
        int maxfd = wake_fd;
        FD_SET(wake_fd, &rfds);
        bool listening = T.listen_fd >= 0 && now >= T.accept_pause_until;
        if (listening) {
            FD_SET(T.listen_fd, &rfds);
            if (T.listen_fd > maxfd) {
                maxfd = T.listen_fd;
            }
        }
        for (int i = 0; i < (int)TCPT_MAX_CONNS; i++) {
            conn_t *c = &T.conns[i];
            if (!conn_used(c)) {
                continue;
            }
            bool rd = !hs_peer_eof(&c->s) && (hs_state(&c->s) == HS_CLOSING || !hs_rx_paused(&c->s));
            if (rd) {
                FD_SET(c->fd, &rfds);
            }
            if (hs_tx_pending(&c->s)) {
                FD_SET(c->fd, &wfds);
            }
            if (c->fd > maxfd) {
                maxfd = c->fd;
            }
        }
        uint64_t dl = next_deadline(now);
        uint64_t wait = dl > now ? dl - now : 0;
        struct timeval tv;
        tv.tv_sec = (time_t)(wait / 1000u);
        tv.tv_usec = (int)((wait % 1000u) * 1000u);

        int n = select(maxfd + 1, &rfds, &wfds, NULL, &tv);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            /* Should not happen; avoid a hot loop and rebuild the listener. */
            BPLAT_LOGE(TAG, "select() failed: errno %d", errno);
            if (++select_errors >= 3) {
                listen_reset(bplat_now_ms());
                select_errors = 0;
            }
            bplat_sleep_ms(100);
            continue;
        }
        select_errors = 0;
        now = bplat_now_ms();
        if (FD_ISSET(wake_fd, &rfds)) {
            bplat_wake_drain(wake_fd);   /* state is re-checked at the loop top */
        }
        for (int i = 0; i < (int)TCPT_MAX_CONNS; i++) {
            conn_t *c = &T.conns[i];
            if (!conn_used(c)) {
                continue;
            }
            int fd = c->fd;
            if (FD_ISSET(fd, &wfds) && !conn_flush(c, now)) {
                continue;
            }
            if (conn_used(c) && c->fd == fd && FD_ISSET(fd, &rfds)) {
                conn_read(c, now);
            }
        }
        if (listening && T.listen_fd >= 0 && FD_ISSET(T.listen_fd, &rfds)) {
            accept_ready(now);
        }
    }
}
