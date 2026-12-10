/*
 * bridge_manager.c - BT-thread half of the bridge.
 *
 * Everything in this file runs on the BT thread (bt_port callbacks).  It owns
 * the RFCOMM session state machine, the host lifecycle as seen by the BT
 * side, all command handling, the policies of BRIDGE_PROTOCOL.md §9.3 /
 * FIRMWARE_ARCHITECTURE.md §6 and RFCOMM credit accounting (§4).
 *
 * ------------------------------------------------------------------------
 * Host lifecycle (attach / detach)
 * ------------------------------------------------------------------------
 * A carrier publishes `link->want_gen` (generation of the authenticated
 * connection, 0 = none) by claiming / releasing the host through
 * `blink_host_claim` / `blink_host_release`, and tags every command with the generation of the
 * connection that sent it.  The BT thread keeps its own `attached_gen` and
 * converges to want_gen ("sync_host"):
 *   - before executing a command whose gen differs from attached_gen: if the
 *     command's gen is the wanted one, attach it first; otherwise the command
 *     belongs to a connection that is already gone and is dropped;
 *   - after the command queue is drained.
 *   - a command popped after another generation was claimed is dropped even
 *     if its own generation is still attached (cmd_is_stale, "Claim point"
 *     in bridge_link.h).
 * Because a connection can only send commands after it set want_gen, every
 * command of generation G is executed after ATTACH(G) (so after its
 * BRIDGE_READY) and before any later attach: the lifecycle is strictly
 * ordered with the commands, as the architecture requires, without needing
 * queue slots for ATTACH / DETACH (which could not be guaranteed while the BT
 * thread is not running yet, e.g. before the stack starts).
 *
 * Attaching G resets the b2h queue to generation G and pushes BRIDGE_READY as
 * its first frame; the net thread only sends frames while b2h.gen equals its
 * connection's generation, so a new host never sees frames meant for an old
 * one and the snapshot is followed by every later event without a gap.
 *
 * SLOW_CONSUMER: if a non-DATA frame does not fit, the host is detached
 * locally (pending_kill, processed at the outermost callback level so that no
 * state machine is torn down while it is in the middle of a transition), its
 * generation is remembered in killed_gen (never re-attached even if want_gen
 * still names it) and the net thread is asked via kill_gen to send
 * ERROR(SLOW_CONSUMER) and close the connection.
 *
 * ------------------------------------------------------------------------
 * Ordering
 * ------------------------------------------------------------------------
 * All frames for the host are produced here, on one thread, into one FIFO,
 * so RFCOMM_OPENED -> DATA... -> RFCOMM_CLOSED holds by construction.
 * A RESPONSE must precede the events its command causes.  Backends normally
 * report results asynchronously, but to be robust against synchronous
 * callbacks every event emitted while a command executes is staged in
 * defer_buf and pushed right after the RESPONSE.
 *
 * ------------------------------------------------------------------------
 * Flow control (FIRMWARE_ARCHITECTURE.md §4)
 * ------------------------------------------------------------------------
 * RFCOMM -> host: one credit lets the peer send one packet of <= mtu bytes,
 * which becomes ceil(mtu / 1024) DATA frames: frame_cost = mtu + 8 * that.
 * Credits are only granted while
 *     b2h_used + (credits_out + n) * frame_cost <= b2h_capacity - reserve
 * and events may only use space not promised to outstanding credits:
 *     b2h_used + event_len + credits_out * frame_cost <= b2h_capacity.
 * The backend grants rfcomm_initial_credits by itself during channel setup,
 * outside this formula.  They are budgeted up front:
 *   - bridge_init() requires initial * frame_cost(max_frame) <= capacity - reserve;
 *   - an incoming channel is only accepted, and an outgoing connect only
 *     started, while b2h_used + initial * frame_cost(max_frame) <= capacity -
 *     reserve (otherwise: declined / BUSY).  b2h_used counts the queued events
 *     too: with no credits promised, events may use the whole queue, so
 *     counting only queued DATA would not be enough;
 *   - while the channel is being set up (INCOMING / CONNECTING) that space
 *     counts as promised for the event limit.
 * Hence received data always fits and is never dropped, DATA never eats the
 * event reserve, and events only fail when the host has not read for a long
 * time (-> SLOW_CONSUMER).
 *
 * credit_starved (set here, cleared by the net thread when it pops a frame,
 * which then posts): reading b2h_used, computing the grant and setting the
 * flag happen in ONE critical section.  Otherwise the net thread could pop
 * the rest of the queue between the read and the flag update, see the flag
 * still false and not post, leaving the peer at 0 credits with an empty
 * queue (lost wake-up).
 *
 * host -> RFCOMM: the net thread fills the h2b ring (stopping to read TCP
 * when it is full); here bt_port_rfcomm_request_send() is issued whenever the
 * ring is non-empty and on_rfcomm_can_send sends at most min(MTU,
 * rfcomm_tx_max_chunk) bytes straight out of the ring; the chunk is consumed
 * after bt_port_rfcomm_send() returns, so a can_send delivered from inside
 * that call is ignored (the outer call re-requests).  TX stall guard: ring full (net thread no longer reading TCP)
 * and no byte sent for tx_stall_timeout_ms -> RFCOMM_CLOSED(TX_STALL).
 * The carriers' wait flags (net_wait_h2b / net_wait_cmd / net_wait_b2h /
 * net_wait_cmd_done; one bit per carrier) follow the same rule: the
 * condition is tested and the bit is set in one critical section on the
 * carrier's side, and the whole mask is taken together with the change of
 * the condition here; exactly those carriers are woken
 * (blink_wake_carriers).  Carriers on the BT thread are serviced at the end
 * of on_post / on_tick (run_carrier_services).
 *
 * PING is executed here too (PONG through the same FIFO as RESPONSEs), so
 * the host sees every reply in the order it sent the requests.
 *
 * ------------------------------------------------------------------------
 * Inquiry (BRIDGE_PROTOCOL.md §5.11, §6.9, §6.10)
 * ------------------------------------------------------------------------
 * State lives here (M.inq*), not in the backend: IDLE -> ACTIVE (INQUIRY_START
 * accepted by bt_port_inquiry_start) -> [STOPPING (INQUIRY_CANCEL or host
 * gone; bt_port_inquiry_stop)] -> IDLE on on_inquiry_complete, on the
 * controller leaving WORKING, or when the guard (duration + 5 s, or 5 s after
 * a stop) expires.  Every way back to IDLE emits exactly one
 * INQUIRY_COMPLETE unless the inquiry is "silent" (its host is gone); an
 * on_inquiry_complete that arrives while IDLE is late / duplicate and is
 * ignored.  A silent inquiry still blocks INQUIRY_START (BUSY) for the next
 * host until it is idle, and never reports anything to that host.
 * Inquiry and RFCOMM exclude each other: INQUIRY_START needs the RFCOMM state
 * IDLE (any other state, silent ones included, -> BUSY); while an inquiry is
 * ACTIVE or STOPPING, RFCOMM_CONNECT gets BUSY and incoming channels are
 * declined.
 * INQUIRY_RESULT is droppable (see push_droppable()); results are
 * de-duplicated by address in a table of BMGR_INQUIRY_MAX_DEVICES entries
 * (first sighting wins, whether it was reported or dropped; exception: if the
 * first one had an empty name, one later sighting with a name is reported as
 * a "name upgrade"; a dropped upgrade leaves the entry open for a retry);
 * INQUIRY_COMPLETE
 * is a mandatory event and, being emitted after every result was pushed or
 * dropped, is ordered after all of them.
 */
#include "bridge_manager.h"

#include <string.h>

#include "bridge_pairing.h"
#include "bridge_proto.h"

#define TAG "bridge"

#define DEFER_CAP    256u
#define SCRATCH_CAP  (BPROTO_HDR_LEN + BPROTO_RESPONSE_MIN + BPROTO_STATUS_MIN + 255u)
#define EVENT_MAX_BODY 24u

typedef struct {
    bool used;
    uint8_t addr[6];
} acl_slot_t;

typedef struct {
    bool used;
    uint8_t addr[6];
    uint32_t deadline;
} confirm_slot_t;

static struct {
    bridge_link_t *link;
    const bridge_rtcfg_t *cfg;

    int depth;                 /* callback nesting depth */
    bool pending_kill;         /* SLOW_CONSUMER detected, detach at depth 1 */

    /* host lifecycle */
    uint32_t attached_gen;
    uint32_t killed_gen;

    /* controller / GAP */
    bt_port_state_t bt_state;
    bool boot_applied;
    bool connectable;
    bool pairing_mode;
    bool pairing_timed;
    uint32_t pairing_deadline;
    bool host_confirms;
    acl_slot_t acl[BMGR_MAX_ACL];
    int acl_last;              /* most recently connected slot, -1 = none */
    confirm_slot_t confirms[BMGR_MAX_CONFIRMS];
    struct {                   /* what the host last learned (BRIDGE_READY / BT_STATE) */
        bool valid;
        uint8_t state;
        uint8_t flags;
        uint8_t addr[6];
        bool timed;
        uint32_t deadline;
    } last_bt;

    /* RFCOMM */
    bmgr_rstate_t rs;
    bool silent;               /* host gone: no events for this session / connect */
    uint16_t session_id;       /* 0 unless OPEN / CLOSING with a host-visible session */
    uint16_t next_session_id;
    uint8_t peer[6];           /* session peer or outgoing target */
    uint8_t channel;
    uint8_t direction;
    uint8_t connect_mode;
    uint16_t mtu;
    uint32_t frame_cost;
    uint32_t credits_out;
    uint8_t close_reason;
    uint16_t cancel_error;
    uint32_t deadline;         /* guard for CONNECTING / CANCELLING / INCOMING / CLOSING */
    bool send_requested;
    bool in_send;              /* inside bt_port_rfcomm_send() (re-entry guard) */
    bool in_request_send;
    bool rerequest;
    bool send_retry;
    bool stall_armed;
    uint32_t stall_since;
    uint32_t ring_epoch;       /* bumped whenever the h2b ring is cleared */
    bool in_connect_call;
    bool sync_fail_valid;
    uint8_t sync_fail_stage;
    uint16_t sync_fail_error;
    uint8_t sync_fail_status;

    /* inquiry */
    bmgr_inq_t inq;
    bool inq_silent;           /* host gone: no events for this inquiry */
    bool inq_cancel;           /* the host cancelled: INQUIRY_COMPLETE reason 1 */
    uint32_t inq_deadline;     /* guard for ACTIVE / STOPPING */
    uint8_t inq_reported;
    uint8_t inq_dropped;       /* saturates at 255 */
    uint8_t inq_nseen;
    uint8_t inq_seen[BMGR_INQUIRY_MAX_DEVICES][6];
    uint32_t inq_named;         /* bit per inq_seen entry: no further upgrade attempts */
    uint32_t inq_first_dropped; /* bit per entry: the first sighting was dropped */
    _Static_assert(BMGR_INQUIRY_MAX_DEVICES <= 32, "inq_named / inq_first_dropped are 32-bit masks");
    uint32_t inq_ignored;      /* late / duplicate completes */

    /* RESPONSE-before-event staging */
    bool defer_active;
    uint16_t defer_len;
    uint8_t defer_buf[DEFER_CAP];

    /* statistics */
    uint32_t rx_discarded;
    uint32_t rx_overflow;
    uint32_t rx_no_credit;
    uint32_t send_failures;
    uint32_t last_stats_ms;

    uint8_t scratch[SCRATCH_CAP];
    bt_port_bond_t bonds[BMGR_MAX_BONDS];
} M;

/* ------------------------------------------------------------------------ */
/* Small helpers                                                            */
/* ------------------------------------------------------------------------ */

static uint32_t now_ms(void) { return bt_port_now_ms(); }

static bool expired(uint32_t deadline) { return (int32_t)(now_ms() - deadline) >= 0; }

static bool addr_eq(const uint8_t *a, const uint8_t *b) { return memcmp(a, b, 6) == 0; }

static bool host_ok(void) { return M.attached_gen != 0 && !M.pending_kill; }

/* A session the host knows about (it got RFCOMM_OPENED, not yet CLOSED). */
static bool session_visible(void)
{
    return !M.silent && (M.rs == BMGR_RS_OPEN || M.rs == BMGR_RS_CLOSING) && M.session_id != 0;
}

uint32_t bmgr_frame_cost(uint32_t mtu)
{
    uint32_t m = mtu ? mtu : 1u;
    return m + BPROTO_HDR_LEN * ((m + BPROTO_DATA_EMIT_MAX - 1u) / BPROTO_DATA_EMIT_MAX);
}

static uint32_t data_space(void)
{
    return M.cfg->c.b2h_capacity - M.cfg->c.b2h_event_reserve;
}

/* b2h bytes the initial credits of a channel that is being set up may use. */
static uint32_t initial_promise(void)
{
    return (uint32_t)M.cfg->c.rfcomm_initial_credits * bmgr_frame_cost(M.cfg->c.rfcomm_max_frame);
}

/* May a channel be accepted / an outgoing connect be started now?  The
   initial credits must fit into the data space next to what is queued. */
static bool initial_credits_fit(const char *what)
{
    bridge_link_t *l = M.link;
    blink_lock(l);
    uint32_t used = b2hq_used(&l->b2h);
    blink_unlock(l);
    if ((uint64_t)used + initial_promise() <= data_space()) {
        return true;
    }
    BPLAT_LOGI(TAG, "%s: b2h holds %u bytes the host has not read yet; %u initial credits need %u more "
               "(data space %u)", what, (unsigned)used, M.cfg->c.rfcomm_initial_credits,
               (unsigned)initial_promise(), (unsigned)data_space());
    return false;
}

static void enter(void) { M.depth++; }
static void process_pending_kill(void);
static void leave(void)
{
    if (M.depth == 1 && M.pending_kill) {
        process_pending_kill();
    }
    M.depth--;
}

/* ------------------------------------------------------------------------ */
/* Frame emission                                                           */
/* ------------------------------------------------------------------------ */

/* Bytes of b2h that events may use (everything not promised to credits:
   the outstanding ones of an open session, or the initial ones the backend
   grants while a channel for the host is being set up). */
static uint32_t event_limit(void)
{
    uint32_t cap = M.cfg->c.b2h_capacity;
    uint64_t promised = 0;
    if (session_visible()) {
        promised = (uint64_t)M.credits_out * M.frame_cost;
    } else if (!M.silent && (M.rs == BMGR_RS_INCOMING || M.rs == BMGR_RS_CONNECTING)) {
        promised = initial_promise();
    }
    return promised >= cap ? 0 : cap - (uint32_t)promised;
}

/* Push a complete non-DATA frame for the attached host. */
static void push_event_frame(const uint8_t *frame, uint32_t len)
{
    if (!host_ok()) {
        return;
    }
    bridge_link_t *l = M.link;
    uint32_t limit = event_limit();
    blink_lock(l);
    bool ok = b2hq_push_frame(&l->b2h, frame, len, limit);
    uint32_t used = b2hq_used(&l->b2h);
    uint8_t wake = 0;
    if (ok) {
        wake = l->net_wait_b2h;
        l->net_wait_b2h = 0;
    }
    blink_unlock(l);
    if (wake) {
        blink_wake_carriers(l, wake);
    }
    if (!ok) {
        BPLAT_LOGW(TAG, "b2h full (%u used, limit %u, frame %s %u bytes): host too slow -> SLOW_CONSUMER",
                   (unsigned)used, (unsigned)limit, bproto_type_name(frame[2]), (unsigned)len);
        M.pending_kill = true;
    }
}

/* Push a droppable frame (INQUIRY_RESULT).  It is treated like DATA: it may
   only use space below event_limit() - b2h_event_reserve, never the event
   reserve.  Margin: during an inquiry no RFCOMM channel exists or is being
   set up for the host (mutual exclusion), so event_limit() is the whole
   queue and at least b2h_event_reserve bytes (>= 400 by
   bridge_config_validate(), default 1024) stay free for mandatory frames
   after the last accepted result.  The mandatory frames that can occur until
   the inquiry ends are INQUIRY_COMPLETE (12 bytes), the RESPONSE to
   INQUIRY_CANCEL (12) and unrelated events such as BT_STATE (18), ACL_* (15),
   PAIRING_* (16 / 19): a few dozen bytes, well inside the minimum reserve.
   So results can only contribute to a SLOW_CONSUMER if the host also let
   more than b2h_event_reserve bytes of mandatory frames pile up after them -
   the same threshold that applies during an RFCOMM session at full credit.
   A result that does not fit is not an error: the caller counts it as
   dropped; pending_kill is never set here.  Returns true if pushed. */
static bool push_droppable(const uint8_t *frame, uint32_t len)
{
    if (!host_ok() || M.defer_active) {
        /* No host; or inside a command (a backend calling back
           synchronously): pushing now could overtake frames staged in
           defer_buf, so drop instead. */
        return false;
    }
    bridge_link_t *l = M.link;
    uint32_t limit = event_limit();
    uint32_t reserve = M.cfg->c.b2h_event_reserve;
    limit = limit > reserve ? limit - reserve : 0;
    uint8_t wake = 0;
    blink_lock(l);
    bool ok = b2hq_push_frame(&l->b2h, frame, len, limit);
    if (ok) {
        wake = l->net_wait_b2h;
        l->net_wait_b2h = 0;
    }
    blink_unlock(l);
    if (wake) {
        blink_wake_carriers(l, wake);
    }
    return ok;
}

/* Emit an event (id 0, small body). */
static void emit(uint8_t type, const uint8_t *body, size_t len)
{
    if (!host_ok()) {
        return;
    }
    uint8_t frame[BPROTO_HDR_LEN + EVENT_MAX_BODY];
    size_t n = bproto_frame(frame, sizeof(frame), type, 0, body, len);
    if (n == 0) {
        BPLAT_LOGE(TAG, "event %s too large (%u)", bproto_type_name(type), (unsigned)len);
        return;
    }
    if (M.defer_active) {
        if (M.defer_len + n <= DEFER_CAP) {
            memcpy(M.defer_buf + M.defer_len, frame, n);
            M.defer_len = (uint16_t)(M.defer_len + n);
            return;
        }
        /* Cannot happen with sane backends (it takes > 10 synchronous events
           inside one command).  Keep the event rather than lose it. */
        BPLAT_LOGE(TAG, "defer buffer full; %s emitted before its RESPONSE", bproto_type_name(type));
    }
    push_event_frame(frame, (uint32_t)n);
}

static void defer_begin(void)
{
    M.defer_active = true;
    M.defer_len = 0;
}

static void defer_end(void)
{
    M.defer_active = false;
    uint16_t off = 0;
    while (off + BPROTO_HDR_LEN <= M.defer_len) {
        uint32_t n = BPROTO_HDR_LEN + (uint32_t)bproto_get_u16(M.defer_buf + off + 6);
        push_event_frame(M.defer_buf + off, n);
        off = (uint16_t)(off + n);
    }
    M.defer_len = 0;
}

/* RESPONSE whose body (body_len bytes) is already at scratch + 12. */
static void send_response(uint16_t id, uint16_t status, uint16_t detail, size_t body_len)
{
    uint8_t *f = M.scratch;
    if (status != BPROTO_OK) {
        body_len = 0;
    }
    bproto_hdr_encode(f, BPROTO_T_RESPONSE, id, (uint16_t)(BPROTO_RESPONSE_MIN + body_len));
    bproto_put_u16(f + 8, status);
    bproto_put_u16(f + 10, detail);
    push_event_frame(f, (uint32_t)(BPROTO_HDR_LEN + BPROTO_RESPONSE_MIN + body_len));
}

/* ------------------------------------------------------------------------ */
/* Status                                                                   */
/* ------------------------------------------------------------------------ */

static int acl_find(const uint8_t addr[6])
{
    for (int i = 0; i < (int)BMGR_MAX_ACL; i++) {
        if (M.acl[i].used && addr_eq(M.acl[i].addr, addr)) {
            return i;
        }
    }
    return -1;
}

static uint8_t acl_count(void)
{
    uint8_t n = 0;
    for (int i = 0; i < (int)BMGR_MAX_ACL; i++) {
        n = (uint8_t)(n + (M.acl[i].used ? 1 : 0));
    }
    return n;
}

/* "Current ACL peer": the RFCOMM peer if it has an ACL, else the most recent. */
static bool current_acl_peer(uint8_t out[6])
{
    if ((M.rs == BMGR_RS_OPEN || M.rs == BMGR_RS_CLOSING || M.rs == BMGR_RS_CONNECTING) &&
        acl_find(M.peer) >= 0) {
        memcpy(out, M.peer, 6);
        return true;
    }
    if (M.acl_last >= 0 && M.acl[M.acl_last].used) {
        memcpy(out, M.acl[M.acl_last].addr, 6);
        return true;
    }
    for (int i = 0; i < (int)BMGR_MAX_ACL; i++) {
        if (M.acl[i].used) {
            memcpy(out, M.acl[i].addr, 6);
            return true;
        }
    }
    memset(out, 0, 6);
    return false;
}

static uint16_t pairing_remaining_s(void)
{
    if (!M.pairing_mode || !M.pairing_timed) {
        return 0;
    }
    int32_t rem = (int32_t)(M.pairing_deadline - now_ms());
    if (rem <= 0) {
        return 1;  /* expires on the next tick; 0 would mean "unlimited" */
    }
    uint32_t s = ((uint32_t)rem + 999u) / 1000u;
    return (uint16_t)(s > 0xFFFFu ? 0xFFFFu : s);
}

static uint8_t status_flags(void)
{
    uint8_t f = 0;
    bool working = M.bt_state == BT_PORT_WORKING;
    if (M.pairing_mode) {
        f |= BPROTO_SF_PAIRING_MODE;
        if (working) {
            f |= BPROTO_SF_DISCOVERABLE;
        }
    }
    if (M.connectable && working) {
        f |= BPROTO_SF_CONNECTABLE;
    }
    if (acl_count() > 0) {
        f |= BPROTO_SF_ACL_CONNECTED;
    }
    if (session_visible()) {
        f |= BPROTO_SF_RFCOMM_OPEN;
    }
    if (!M.silent && (M.rs == BMGR_RS_CONNECTING || M.rs == BMGR_RS_CONNECT_CANCELLING)) {
        f |= BPROTO_SF_CONNECTING;
    }
    if (M.host_confirms) {
        f |= BPROTO_SF_HOST_CONFIRMS;
    }
    return f;
}

/* Our BD_ADDR as reported to the host: zero unless the controller works. */
static void local_addr(uint8_t out[6])
{
    if (M.bt_state == BT_PORT_WORKING) {
        bt_port_get_local_addr(out);
    } else {
        memset(out, 0, 6);
    }
}

static size_t build_status(uint8_t *out, size_t cap)
{
    bproto_status_t s;
    bridge_link_t *l = M.link;
    memset(&s, 0, sizeof(s));
    s.bt_state = (uint8_t)M.bt_state;
    s.flags = status_flags();
    local_addr(s.local_addr);
    int bc = bt_port_bond_count();
    s.bond_count = (uint8_t)(bc < 0 ? 0 : (bc > 255 ? 255 : bc));
    s.server_channel = bt_port_get_server_channel();
    current_acl_peer(s.acl_peer);
    if (session_visible()) {
        s.session_id = M.session_id;
        memcpy(s.rfcomm_peer, M.peer, 6);
        s.rfcomm_channel = M.channel;
        s.rfcomm_direction = M.direction;
        s.rfcomm_mtu = M.mtu;
    }
    s.uptime_s = (uint32_t)(bplat_now_ms() / 1000u);
    s.free_heap = bplat_free_heap();
    s.min_free_heap = bplat_min_free_heap();
    blink_lock(l);
    s.rx_bytes = l->rx_bytes;
    s.tx_bytes = l->tx_bytes;
    s.dropped_bytes = l->dropped_bytes;
    s.b2h_used = (uint16_t)b2hq_used(&l->b2h);
    s.b2h_capacity = (uint16_t)l->b2h.cap;
    s.h2b_used = (uint16_t)bring_used(&l->h2b);
    s.h2b_capacity = (uint16_t)l->h2b.cap;
    blink_unlock(l);
    s.pairing_remaining_s = pairing_remaining_s();
    s.wifi_rssi = bplat_wifi_rssi();
    s.name = (const uint8_t *)M.cfg->name;
    s.name_len = M.cfg->name_len;
    return bproto_enc_status(out, cap, &s);
}

/* Remember the BT_STATE-relevant state the host now knows.  Returns true if
   it differs from what was recorded before. */
static bool record_bt_state(void)
{
    uint8_t addr[6];
    uint8_t flags = (uint8_t)(status_flags() & BPROTO_BT_STATE_FLAGS_MASK);
    bool timed = M.pairing_mode && M.pairing_timed;
    uint32_t deadline = timed ? M.pairing_deadline : 0;
    local_addr(addr);
    bool same = M.last_bt.valid && M.last_bt.state == (uint8_t)M.bt_state && M.last_bt.flags == flags &&
                addr_eq(M.last_bt.addr, addr) && M.last_bt.timed == timed && M.last_bt.deadline == deadline;
    M.last_bt.valid = true;
    M.last_bt.state = (uint8_t)M.bt_state;
    M.last_bt.flags = flags;
    memcpy(M.last_bt.addr, addr, 6);
    M.last_bt.timed = timed;
    M.last_bt.deadline = deadline;
    return !same;
}

/* BT_STATE when the controller state, scan modes, pairing mode (or its
   deadline) or HOST_CONFIRMS changed since the host last heard about them. */
static void maybe_emit_bt_state(void)
{
    if (!host_ok() || !record_bt_state()) {
        return;
    }
    bproto_bt_state_t e;
    uint8_t body[BPROTO_BT_STATE_LEN];
    e.bt_state = (uint8_t)M.bt_state;
    e.flags = M.last_bt.flags;
    memcpy(e.local_addr, M.last_bt.addr, 6);
    e.pairing_remaining_s = pairing_remaining_s();
    size_t n = bproto_enc_bt_state(body, sizeof(body), &e);
    emit(BPROTO_T_BT_STATE, body, n);
}

/* ------------------------------------------------------------------------ */
/* Credits and h2b sending                                                  */
/* ------------------------------------------------------------------------ */

static void maybe_grant_credits(void)
{
    if (M.rs != BMGR_RS_OPEN || M.silent || !host_ok() || M.frame_cost == 0) {
        return;
    }
    bridge_link_t *l = M.link;
    uint32_t space = data_space();
    uint32_t target = space / M.frame_cost;
    if (target > BMGR_MAX_CREDITS) {
        target = BMGR_MAX_CREDITS;
    }
    uint32_t n = 0;
    /* One critical section from reading b2h_used to publishing
       credit_starved (see "Flow control" at the top): every frame the net
       thread pops after this either was already accounted for in `used`, or
       is popped after the flag is visible and so produces a post. */
    blink_lock(l);
    uint32_t used = b2hq_used(&l->b2h);
    uint32_t avail = space > used ? space - used : 0;
    uint32_t allowed = avail / M.frame_cost;
    if (allowed > target) {
        allowed = target;
    }
    if (allowed > M.credits_out) {
        n = allowed - M.credits_out;
        /* Hysteresis: top up in batches unless the peer is out of credits. */
        if (M.credits_out != 0 && n < (target + 1u) / 2u) {
            n = 0;
        }
    }
    M.credits_out += n;
    l->credit_starved = M.credits_out < target;
    blink_unlock(l);
    if (n > 0) {
        /* The backend is never called with the lock held. */
        BPLAT_LOGV(TAG, "grant %u credits (outstanding %u, b2h used %u)",
                   (unsigned)n, (unsigned)M.credits_out, (unsigned)used);
        bt_port_rfcomm_grant_credits((uint8_t)n);
    }
}

static void request_send(void)
{
    if (M.send_requested) {
        return;
    }
    M.send_requested = true;
    if (M.in_request_send) {
        /* on_rfcomm_can_send ran synchronously inside request_send(); let
           the outer loop re-issue instead of recursing. */
        M.rerequest = true;
        return;
    }
    M.in_request_send = true;
    do {
        M.rerequest = false;
        bt_port_rfcomm_request_send();
    } while (M.rerequest);
    M.in_request_send = false;
}

/* TX stall guard (BRIDGE_PROTOCOL.md §8.4, FIRMWARE_ARCHITECTURE.md §4): it
   runs while the h2b ring is full - i.e. the net thread has stopped reading
   TCP because of it - and is restarted by every successful RFCOMM send.  A
   ring that is merely non-empty does not arm it. */
static void update_stall_state(void)
{
    if (M.rs != BMGR_RS_OPEN || M.silent) {
        M.stall_armed = false;
        return;
    }
    bridge_link_t *l = M.link;
    blink_lock(l);
    bool full = bring_free(&l->h2b) == 0 || l->net_wait_h2b != 0;
    blink_unlock(l);
    if (!full) {
        M.stall_armed = false;
    } else if (!M.stall_armed) {
        M.stall_armed = true;
        M.stall_since = now_ms();
    }
}

static void service_h2b(void)
{
    if (M.rs != BMGR_RS_OPEN || M.silent) {
        return;
    }
    bridge_link_t *l = M.link;
    blink_lock(l);
    uint32_t used = bring_used(&l->h2b);
    blink_unlock(l);
    update_stall_state();
    if (used > 0) {
        request_send();
    }
}

/* Drop everything queued host -> RFCOMM and stop accepting DATA for the
   current session.  Wakes the net thread if it was blocked on the ring. */
static void h2b_shutdown(void)
{
    bridge_link_t *l = M.link;
    uint8_t wake;
    blink_lock(l);
    bring_clear(&l->h2b);
    l->h2b_session = 0;
    l->h2b_gen = 0;
    l->session_id = 0;
    l->credit_starved = false;
    wake = l->net_wait_h2b;
    l->net_wait_h2b = 0;
    blink_unlock(l);
    M.ring_epoch++;
    if (wake) {
        blink_wake_carriers(l, wake);
    }
}

/* ------------------------------------------------------------------------ */
/* RFCOMM session state machine                                             */
/* ------------------------------------------------------------------------ */

static void end_session(void)
{
    h2b_shutdown();
    M.rs = BMGR_RS_IDLE;
    M.silent = false;
    M.session_id = 0;
    M.credits_out = 0;
    M.frame_cost = 0;
    M.mtu = 0;
    M.send_requested = false;
    M.send_retry = false;
    M.stall_armed = false;
    M.cancel_error = 0;
}

/* Locally initiated close of an open session.  RFCOMM_CLOSED(reason) is
   emitted when the backend confirms (or after the close guard). */
static void close_session(uint8_t reason)
{
    if (M.rs != BMGR_RS_OPEN) {
        return;
    }
    BPLAT_LOGI(TAG, "closing RFCOMM session %u (reason %u)", M.session_id, reason);
    M.rs = BMGR_RS_CLOSING;
    M.close_reason = reason;
    M.deadline = now_ms() + M.cfg->c.rfcomm_close_guard_ms;
    M.stall_armed = false;
    M.send_retry = false;
    h2b_shutdown();
    bt_port_rfcomm_disconnect();   /* state is final before the call: re-entrancy safe */
}

/* Close a channel nobody wants (no host / not expected) without events. */
static void close_silently(void)
{
    M.rs = BMGR_RS_CLOSING;
    M.silent = true;
    M.session_id = 0;
    M.credits_out = 0;
    M.close_reason = BPROTO_CLOSE_BRIDGE_ERROR;
    M.deadline = now_ms() + M.cfg->c.rfcomm_close_guard_ms;
    h2b_shutdown();
    bt_port_rfcomm_disconnect();
}

static void cancel_connect(uint16_t error)
{
    if (M.rs != BMGR_RS_CONNECTING) {
        return;
    }
    BPLAT_LOGI(TAG, "cancelling outgoing RFCOMM connection (%s)", bproto_error_name(error));
    M.rs = BMGR_RS_CONNECT_CANCELLING;
    M.cancel_error = error;
    M.deadline = now_ms() + M.cfg->c.rfcomm_close_guard_ms;
    bt_port_rfcomm_disconnect();
}

static void emit_connect_failed(uint16_t error, uint8_t bt_status, uint8_t stage)
{
    bproto_connect_failed_t e;
    uint8_t body[BPROTO_CONNECT_FAILED_LEN];
    memcpy(e.addr, M.peer, 6);
    e.error = error;
    e.bt_status = bt_status;
    e.stage = stage;
    emit(BPROTO_T_RFCOMM_CONNECT_FAILED, body, bproto_enc_connect_failed(body, sizeof(body), &e));
}

static void connect_failed(uint8_t stage, uint16_t error, uint8_t bt_status)
{
    if (M.rs == BMGR_RS_CONNECT_CANCELLING) {
        error = M.cancel_error;
    }
    BPLAT_LOGI(TAG, "outgoing RFCOMM connection failed: %s, bt_status 0x%02x, stage %u",
               bproto_error_name(error), bt_status, stage);
    if (!M.silent) {
        emit_connect_failed(error, bt_status, stage);
    }
    end_session();
}

static void emit_closed(uint8_t reason, uint8_t hci_reason)
{
    bproto_rfcomm_closed_t e = { M.session_id, reason, hci_reason };
    uint8_t body[BPROTO_RFCOMM_CLOSED_LEN];
    emit(BPROTO_T_RFCOMM_CLOSED, body, bproto_enc_rfcomm_closed(body, sizeof(body), &e));
}

/* The session (OPEN or CLOSING) is gone. */
static void session_closed(bool acl_lost, uint8_t hci_reason)
{
    uint8_t reason;
    if (M.rs == BMGR_RS_OPEN) {
        reason = acl_lost ? BPROTO_CLOSE_ACL_LOST : BPROTO_CLOSE_REMOTE;
    } else {
        reason = M.close_reason;
    }
    BPLAT_LOGI(TAG, "RFCOMM session %u closed (reason %u, hci 0x%02x)%s",
               M.session_id, reason, hci_reason, M.silent ? " [silent]" : "");
    if (session_visible()) {
        emit_closed(reason, reason == BPROTO_CLOSE_ACL_LOST ? hci_reason : 0);
    }
    end_session();
}

static void open_session(const uint8_t addr[6], uint8_t channel, uint16_t mtu,
                         uint8_t direction, uint8_t initial_credits)
{
    bridge_link_t *l = M.link;
    uint16_t sid = M.next_session_id;
    M.next_session_id = (uint16_t)(sid == 0xFFFFu ? 1u : sid + 1u);

    M.rs = BMGR_RS_OPEN;
    M.silent = false;
    M.session_id = sid;
    memcpy(M.peer, addr, 6);
    M.channel = channel;
    M.direction = direction;
    M.mtu = mtu;
    M.frame_cost = bmgr_frame_cost(mtu);
    M.credits_out = initial_credits;
    M.send_requested = false;
    M.send_retry = false;
    M.stall_armed = false;

    blink_lock(l);
    bring_clear(&l->h2b);
    l->h2b_session = sid;
    l->h2b_gen = M.attached_gen;
    l->session_id = sid;
    blink_unlock(l);
    M.ring_epoch++;

    BPLAT_LOGI(TAG, "RFCOMM session %u open: %02X:%02X:%02X:%02X:%02X:%02X ch %u %s mtu %u credits %u",
               sid, addr[0], addr[1], addr[2], addr[3], addr[4], addr[5], channel,
               direction ? "outgoing" : "incoming", mtu, initial_credits);

    bproto_rfcomm_opened_t e;
    uint8_t body[BPROTO_RFCOMM_OPENED_LEN];
    e.session_id = sid;
    memcpy(e.addr, addr, 6);
    e.channel = channel;
    e.direction = direction;
    e.mtu = mtu;
    emit(BPROTO_T_RFCOMM_OPENED, body, bproto_enc_rfcomm_opened(body, sizeof(body), &e));

    if (M.frame_cost > data_space()) {
        BPLAT_LOGE(TAG, "RFCOMM mtu %u needs %u bytes per credit but b2h data space is %u: closing",
                   mtu, (unsigned)M.frame_cost, (unsigned)data_space());
        close_session(BPROTO_CLOSE_BRIDGE_ERROR);
        return;
    }
    if (initial_credits > M.cfg->c.rfcomm_initial_credits || mtu > M.cfg->c.rfcomm_max_frame) {
        /* The space check before accepting / connecting assumed the
           configured values; a backend exceeding them can overflow b2h. */
        BPLAT_LOGW(TAG, "backend opened the channel with %u initial credits / mtu %u, configured %u / %u",
                   initial_credits, mtu, M.cfg->c.rfcomm_initial_credits, M.cfg->c.rfcomm_max_frame);
    }
    maybe_grant_credits();
}

/* ------------------------------------------------------------------------ */
/* Pairing                                                                  */
/* ------------------------------------------------------------------------ */

static void set_pairing_mode(bool enable, uint16_t timeout_s)
{
    M.pairing_mode = enable;
    M.pairing_timed = enable && timeout_s > 0;
    if (M.pairing_timed) {
        M.pairing_deadline = now_ms() + (uint32_t)timeout_s * 1000u;
    }
    if (M.bt_state == BT_PORT_WORKING) {
        bt_port_set_discoverable(enable);
        bt_port_set_pairing_allowed(enable);
    }
    BPLAT_LOGI(TAG, "pairing mode %s (timeout %u s, host confirms %d)", enable ? "on" : "off",
               timeout_s, M.host_confirms);
}

/* True while an outgoing connect is in progress, `addr` is its target and the
   Bridge holds NO link key for it (BRIDGE_PROTOCOL.md §5.3: the connect
   authorises pairing only for addresses without a stored link key). */
static bool outgoing_target_unbonded(const uint8_t addr[6])
{
    if (M.rs != BMGR_RS_CONNECTING || !addr_eq(addr, M.peer)) {
        return false;
    }
    int n = bt_port_bond_list(M.bonds, (int)BMGR_MAX_BONDS);
    if (n > (int)BMGR_MAX_BONDS) {
        n = (int)BMGR_MAX_BONDS;
    }
    for (int i = 0; i < n; i++) {
        if (addr_eq(M.bonds[i].addr, addr)) {
            return false;
        }
    }
    /* The list is truncated to the buffer: if the backend holds more bonds than
       were returned, the target may be among the unseen ones.  Fail closed:
       treat it as bonded (normal path, confirmation goes to the host). */
    if (bt_port_bond_count() > n) {
        return false;
    }
    return true;
}

/* Decision for a confirmation request the host cannot answer. */
static bool nohost_accept(const uint8_t addr[6])
{
    if (!M.host_confirms) {
        /* HOST_CONFIRMS off: the Bridge accepts; the backend's pairing gate
           (pairing mode / outgoing target) already decided whether this
           pairing may happen at all. */
        return true;
    }
    switch (M.cfg->c.nohost_policy) {
    case BRIDGE_NOHOST_REJECT:
        return false;
    case BRIDGE_NOHOST_ACCEPT:
        return true;
    case BRIDGE_NOHOST_ACCEPT_IN_PAIRING_MODE:
    default:
        return M.pairing_mode || outgoing_target_unbonded(addr);
    }
}

static int confirm_find(const uint8_t addr[6])
{
    for (int i = 0; i < (int)BMGR_MAX_CONFIRMS; i++) {
        if (M.confirms[i].used && addr_eq(M.confirms[i].addr, addr)) {
            return i;
        }
    }
    return -1;
}

static uint8_t confirm_count(void)
{
    uint8_t n = 0;
    for (int i = 0; i < (int)BMGR_MAX_CONFIRMS; i++) {
        n = (uint8_t)(n + (M.confirms[i].used ? 1 : 0));
    }
    return n;
}

/* ------------------------------------------------------------------------ */
/* Inquiry                                                                  */
/* ------------------------------------------------------------------------ */

static void inq_count_dropped(void)
{
    if (M.inq_dropped < 255u) {
        M.inq_dropped++;
    }
}

/* Back to IDLE; INQUIRY_COMPLETE unless the inquiry has no host. */
static void inquiry_finish(uint8_t reason, uint8_t bt_status)
{
    bool report = !M.inq_silent;
    BPLAT_LOGI(TAG, "inquiry finished: reason %u, bt_status 0x%02x, reported %u, dropped %u%s", reason,
               bt_status, M.inq_reported, M.inq_dropped, report ? "" : " [silent]");
    M.inq = BMGR_INQ_IDLE;
    M.inq_silent = false;
    M.inq_cancel = false;
    if (report) {
        bproto_inquiry_complete_t e = { reason, bt_status, M.inq_reported, M.inq_dropped };
        uint8_t body[BPROTO_INQUIRY_COMPLETE_LEN];
        emit(BPROTO_T_INQUIRY_COMPLETE, body, bproto_enc_inquiry_complete(body, sizeof(body), &e));
    }
}

/* Ask the backend to stop the ACTIVE inquiry; on_inquiry_complete follows. */
static void inquiry_stop(void)
{
    if (M.inq != BMGR_INQ_ACTIVE) {
        return;
    }
    M.inq = BMGR_INQ_STOPPING;
    M.inq_deadline = now_ms() + BMGR_INQUIRY_GUARD_MS;
    int rc = bt_port_inquiry_stop();   /* state is final before the call */
    if (rc != 0) {
        /* Not running any more: its on_inquiry_complete is on its way (the
           backend owes exactly one); the guard covers a backend that lost it. */
        BPLAT_LOGI(TAG, "bt_port_inquiry_stop: %s; waiting for the completion", bproto_error_name((uint16_t)rc));
    }
}

/* ------------------------------------------------------------------------ */
/* Host lifecycle                                                           */
/* ------------------------------------------------------------------------ */

static void host_detach(void)
{
    bridge_link_t *l = M.link;
    uint32_t gen = M.attached_gen;
    M.attached_gen = 0;
    BPLAT_LOGI(TAG, "host session %u detached", (unsigned)gen);

    /* §9.3: close the RFCOMM session / cancel the outgoing connection.  The
       host is gone, so nothing about them is reported any more. */
    switch (M.rs) {
    case BMGR_RS_CONNECTING:
        M.silent = true;
        cancel_connect(BPROTO_CANCELLED);
        break;
    case BMGR_RS_OPEN:
        M.silent = true;
        close_session(BPROTO_CLOSE_HOST_REQUEST);
        break;
    case BMGR_RS_CONNECT_CANCELLING:
    case BMGR_RS_INCOMING:      /* closed in on_rfcomm_opened if it opens */
    case BMGR_RS_CLOSING:
        M.silent = true;
        break;
    case BMGR_RS_IDLE:
    default:
        break;
    }

    /* §5.11: the inquiry is cancelled; its completion is swallowed.  It keeps
       INQUIRY_START / RFCOMM busy for the next host until it is idle. */
    if (M.inq != BMGR_INQ_IDLE) {
        M.inq_silent = true;
        inquiry_stop();
    }

    uint8_t wake;
    blink_lock(l);
    b2hq_reset(&l->b2h, 0);
    bring_clear(&l->h2b);
    l->h2b_session = 0;
    l->h2b_gen = 0;
    l->attached_gen = 0;
    l->credit_starved = false;
    wake = (uint8_t)(l->net_wait_h2b | l->net_wait_cmd);
    l->net_wait_h2b = 0;
    blink_unlock(l);
    M.ring_epoch++;
    if (wake) {
        blink_wake_carriers(l, wake);
    }

    /* Pending confirmations fall back to the no-host policy. */
    for (int i = 0; i < (int)BMGR_MAX_CONFIRMS; i++) {
        if (M.confirms[i].used) {
            M.confirms[i].used = false;
            bool acc = nohost_accept(M.confirms[i].addr);
            BPLAT_LOGI(TAG, "pairing confirmation pending at host detach: %s", acc ? "accept" : "reject");
            bt_port_pairing_reply(M.confirms[i].addr, acc);
        }
    }
}

static void host_attach(uint32_t gen)
{
    bridge_link_t *l = M.link;
    M.attached_gen = gen;
    blink_lock(l);
    b2hq_reset(&l->b2h, gen);
    l->attached_gen = gen;
    l->host_sessions++;
    blink_unlock(l);

    /* BRIDGE_READY = atomic snapshot; first frame of the new generation.  No
       other frame can get in between: only this thread pushes. */
    uint8_t *f = M.scratch;
    size_t n = build_status(f + BPROTO_HDR_LEN, sizeof(M.scratch) - BPROTO_HDR_LEN);
    bproto_hdr_encode(f, BPROTO_T_BRIDGE_READY, 0, (uint16_t)n);
    blink_lock(l);
    bool ok = b2hq_push_frame(&l->b2h, f, (uint32_t)(BPROTO_HDR_LEN + n), l->b2h.cap);
    l->net_wait_b2h = 0;
    blink_unlock(l);
    blink_wake_carriers(l, BLINK_ALL);   /* every carrier: the new host's may not have waited yet */
    (void)record_bt_state();   /* the snapshot told the host the current BT state */
    if (!ok) {
        BPLAT_LOGE(TAG, "BRIDGE_READY does not fit into b2h");
        M.pending_kill = true;
    }
    BPLAT_LOGI(TAG, "host session %u attached", (unsigned)gen);
}

static void sync_host(void)
{
    bridge_link_t *l = M.link;
    if (M.pending_kill) {
        process_pending_kill();   /* never let a pending kill hit the next host */
    }
    blink_lock(l);
    uint32_t want = l->want_gen;
    blink_unlock(l);
    if (want != 0 && want == M.killed_gen) {
        want = 0;   /* never re-attach a generation we killed */
    }
    if (want == M.attached_gen) {
        return;
    }
    if (M.attached_gen) {
        host_detach();
    }
    if (want) {
        host_attach(want);
    }
}

static void process_pending_kill(void)
{
    if (!M.pending_kill) {
        return;
    }
    bridge_link_t *l = M.link;
    uint32_t gen = M.attached_gen;
    M.pending_kill = false;
    if (gen == 0) {
        return;
    }
    M.killed_gen = gen;
    host_detach();
    blink_lock(l);
    l->kill_gen = gen;
    l->kill_code = BPROTO_SLOW_CONSUMER;
    blink_unlock(l);
    blink_wake_carriers(l, BLINK_ALL);   /* whichever carrier holds `gen` */
}

/* ------------------------------------------------------------------------ */
/* Commands                                                                 */
/* ------------------------------------------------------------------------ */

static uint16_t cmd_rfcomm_connect(const uint8_t *b, size_t len)
{
    bproto_rfcomm_connect_t c;
    if (bproto_dec_rfcomm_connect(b, len, &c) != 0 || c.mode > BPROTO_CONNECT_MODE_SDP ||
        (c.mode == BPROTO_CONNECT_MODE_CHANNEL && (c.channel < 1 || c.channel > 30)) ||
        bproto_addr_is_zero(c.addr)) {
        return BPROTO_INVALID_PARAM;
    }
    if (M.bt_state != BT_PORT_WORKING) {
        return BPROTO_BT_NOT_READY;
    }
    if (M.rs != BMGR_RS_IDLE) {
        return BPROTO_BUSY;
    }
    if (M.inq != BMGR_INQ_IDLE) {
        return BPROTO_BUSY;   /* §5.11: cancel the inquiry and wait for INQUIRY_COMPLETE */
    }
    if (!initial_credits_fit("RFCOMM_CONNECT -> BUSY")) {
        return BPROTO_BUSY;   /* temporary: the host reads, the space comes back (§5.3) */
    }
    M.rs = BMGR_RS_CONNECTING;
    M.silent = false;
    memcpy(M.peer, c.addr, 6);
    M.channel = c.mode == BPROTO_CONNECT_MODE_CHANNEL ? c.channel : 0;
    M.connect_mode = c.mode;
    M.cancel_error = 0;
    M.deadline = now_ms() + M.cfg->c.connect_guard_ms;
    M.sync_fail_valid = false;
    M.in_connect_call = true;
    uint16_t rc = bt_port_rfcomm_connect(c.addr, c.channel,
                                         c.mode == BPROTO_CONNECT_MODE_SDP ? c.uuid : NULL);
    M.in_connect_call = false;
    if (rc != BPROTO_OK) {
        if (M.rs == BMGR_RS_CONNECTING) {
            M.rs = BMGR_RS_IDLE;
        }
        M.sync_fail_valid = false;
        BPLAT_LOGI(TAG, "RFCOMM connect rejected by backend: %s", bproto_error_name(rc));
        return rc;
    }
    BPLAT_LOGI(TAG, "RFCOMM connect to %02X:%02X:%02X:%02X:%02X:%02X %s %u started",
               c.addr[0], c.addr[1], c.addr[2], c.addr[3], c.addr[4], c.addr[5],
               c.mode ? "via SDP" : "channel", c.mode ? 0 : c.channel);
    if (M.sync_fail_valid) {
        /* The backend failed synchronously; the event goes out after the
           RESPONSE thanks to the deferral. */
        M.sync_fail_valid = false;
        if (M.rs == BMGR_RS_CONNECTING || M.rs == BMGR_RS_CONNECT_CANCELLING) {
            connect_failed(M.sync_fail_stage, M.sync_fail_error, M.sync_fail_status);
        }
    }
    return BPROTO_OK;
}

static uint16_t cmd_rfcomm_disconnect(const uint8_t *b, size_t len)
{
    uint16_t sid;
    if (bproto_dec_u16(b, len, &sid) != 0) {
        return BPROTO_INVALID_PARAM;
    }
    if (M.silent) {
        return BPROTO_NOT_CONNECTED;
    }
    switch (M.rs) {
    case BMGR_RS_OPEN:
        if (sid != 0 && sid != M.session_id) {
            return BPROTO_NOT_CONNECTED;
        }
        close_session(BPROTO_CLOSE_HOST_REQUEST);
        return BPROTO_OK;
    case BMGR_RS_CLOSING:
        return (sid == 0 || sid == M.session_id) ? BPROTO_OK : BPROTO_NOT_CONNECTED;
    case BMGR_RS_CONNECTING:
        if (sid != 0) {
            return BPROTO_NOT_CONNECTED;
        }
        cancel_connect(BPROTO_CANCELLED);
        return BPROTO_OK;
    case BMGR_RS_CONNECT_CANCELLING:
        return sid == 0 ? BPROTO_OK : BPROTO_NOT_CONNECTED;
    default:
        return BPROTO_NOT_CONNECTED;
    }
}

static uint16_t cmd_bt_disconnect(const uint8_t *b, size_t len)
{
    uint8_t addr[6];
    if (bproto_dec_addr(b, len, addr) != 0) {
        return BPROTO_INVALID_PARAM;
    }
    if (bproto_addr_is_zero(addr)) {
        if (!current_acl_peer(addr)) {
            return BPROTO_NOT_CONNECTED;
        }
    } else if (acl_find(addr) < 0) {
        return BPROTO_NOT_CONNECTED;
    }
    /* The session on that link will end because the host asked for it:
       report RFCOMM_CLOSED(HOST_REQUEST), not ACL_LOST.  State first, then
       the backend call (re-entrancy). */
    bool session_on_link = M.rs == BMGR_RS_OPEN && addr_eq(M.peer, addr);
    bool connect_cancelled = false;
    if (session_on_link) {
        M.rs = BMGR_RS_CLOSING;
        M.close_reason = BPROTO_CLOSE_HOST_REQUEST;
        M.deadline = now_ms() + M.cfg->c.rfcomm_close_guard_ms;
        M.stall_armed = false;
        h2b_shutdown();
    } else if (M.rs == BMGR_RS_CONNECTING && addr_eq(M.peer, addr)) {
        /* An outgoing connection that uses this link is cancelled by the
           host's request: report CANCELLED, not a BT error. */
        cancel_connect(BPROTO_CANCELLED);
        connect_cancelled = true;
    }
    if (bt_port_acl_disconnect(addr) != 0) {
        BPLAT_LOGW(TAG, "backend has no ACL link that we track; table out of sync");
        if (session_on_link) {
            /* Still end the session the host asked to drop: RFCOMM_CLOSED
               (HOST_REQUEST) follows, so the command did take effect. */
            if (M.rs == BMGR_RS_CLOSING) {
                bt_port_rfcomm_disconnect();
            }
            return BPROTO_OK;
        }
        if (connect_cancelled) {
            /* The outgoing connection was cancelled (RFCOMM_CONNECT_FAILED
               (CANCELLED) follows): NOT_CONNECTED would contradict that. */
            return BPROTO_OK;
        }
        return BPROTO_NOT_CONNECTED;
    }
    BPLAT_LOGI(TAG, "ACL disconnect %02X:%02X:%02X:%02X:%02X:%02X requested",
               addr[0], addr[1], addr[2], addr[3], addr[4], addr[5]);
    return BPROTO_OK;
}

static uint16_t cmd_set_pairing_mode(const uint8_t *b, size_t len)
{
    bproto_set_pairing_t p;
    if (bproto_dec_set_pairing(b, len, &p) != 0) {
        return BPROTO_INVALID_PARAM;
    }
    if (M.bt_state != BT_PORT_WORKING) {
        return BPROTO_BT_NOT_READY;
    }
    M.host_confirms = (p.flags & BPROTO_PAIRING_HOST_CONFIRMS) != 0;
    set_pairing_mode((p.flags & BPROTO_PAIRING_ENABLE) != 0, p.timeout_s);
    maybe_emit_bt_state();
    return BPROTO_OK;
}

static uint16_t cmd_set_connectable(const uint8_t *b, size_t len)
{
    uint8_t v;
    if (bproto_dec_u8(b, len, &v) != 0 || v > 1) {
        return BPROTO_INVALID_PARAM;
    }
    if (M.bt_state != BT_PORT_WORKING) {
        return BPROTO_BT_NOT_READY;
    }
    M.connectable = v != 0;
    bt_port_set_connectable(M.connectable);
    BPLAT_LOGI(TAG, "connectable %s", M.connectable ? "on" : "off");
    maybe_emit_bt_state();
    return BPROTO_OK;
}

static uint16_t cmd_pairing_reply(const uint8_t *b, size_t len)
{
    bproto_pairing_reply_t r;
    if (bproto_dec_pairing_reply(b, len, &r) != 0 || r.accept > 1) {
        return BPROTO_INVALID_PARAM;
    }
    int i = confirm_find(r.addr);
    if (i < 0) {
        return BPROTO_NOT_FOUND;
    }
    M.confirms[i].used = false;
    BPLAT_LOGI(TAG, "host %s pairing", r.accept ? "accepted" : "rejected");
    bt_port_pairing_reply(r.addr, r.accept != 0);
    return BPROTO_OK;
}

static uint16_t cmd_inquiry_start(const uint8_t *b, size_t len)
{
    bproto_inquiry_start_t q;
    if (bproto_dec_inquiry_start(b, len, &q) != 0 || q.duration < BPROTO_INQUIRY_DURATION_MIN ||
        q.duration > BPROTO_INQUIRY_DURATION_MAX || q.flags != 0) {
        return BPROTO_INVALID_PARAM;
    }
    if (M.bt_state != BT_PORT_WORKING) {
        return BPROTO_BT_NOT_READY;
    }
    if (M.inq != BMGR_INQ_IDLE) {
        return BPROTO_BUSY;   /* ours, or a silent one of a previous host still stopping */
    }
    if (M.rs != BMGR_RS_IDLE) {
        return BPROTO_BUSY;   /* §5.11: RFCOMM session open / being set up / closing */
    }
    /* State first, then the backend call (re-entrancy). */
    M.inq = BMGR_INQ_ACTIVE;
    M.inq_silent = false;
    M.inq_cancel = false;
    M.inq_reported = 0;
    M.inq_dropped = 0;
    M.inq_nseen = 0;
    M.inq_deadline = now_ms() + (uint32_t)q.duration * 1280u + BMGR_INQUIRY_GUARD_MS;
    int rc = bt_port_inquiry_start(q.duration);
    if (rc != 0) {
        if (M.inq == BMGR_INQ_ACTIVE) {
            M.inq = BMGR_INQ_IDLE;
        }
        uint16_t st = (rc > 0 && rc <= 0xFFFF) ? (uint16_t)rc : (uint16_t)BPROTO_BT_ERROR;
        BPLAT_LOGI(TAG, "inquiry rejected by backend: %s", bproto_error_name(st));
        return st;
    }
    BPLAT_LOGI(TAG, "inquiry started (%u x 1.28 s)", q.duration);
    return BPROTO_OK;
}

static uint16_t cmd_inquiry_cancel(void)
{
    if (M.inq == BMGR_INQ_IDLE || M.inq_silent) {
        return BPROTO_NOT_CONNECTED;   /* nothing of this host's is running */
    }
    if (M.inq == BMGR_INQ_STOPPING) {
        return BPROTO_OK;              /* already cancelled: reason 1 follows */
    }
    BPLAT_LOGI(TAG, "inquiry cancel requested by the host");
    M.inq_cancel = true;
    inquiry_stop();
    return BPROTO_OK;
}

static size_t cmd_list_bonds(uint8_t *body, size_t cap)
{
    int n = bt_port_bond_list(M.bonds, (int)BMGR_MAX_BONDS);
    if (n < 0) {
        n = 0;
    }
    if (n > (int)BMGR_MAX_BONDS) {
        n = (int)BMGR_MAX_BONDS;
    }
    if (cap < 1 + (size_t)n * BPROTO_BOND_ENTRY_LEN) {
        return 0;
    }
    body[0] = (uint8_t)n;
    for (int i = 0; i < n; i++) {
        memcpy(body + 1 + i * 7, M.bonds[i].addr, 6);
        body[7 + i * 7] = M.bonds[i].link_key_type;
    }
    return 1 + (size_t)n * BPROTO_BOND_ENTRY_LEN;
}

static void execute(const bcmd_t *c)
{
    const uint8_t *b = c->body;
    size_t len = c->len < BCMD_MAX_BODY ? c->len : BCMD_MAX_BODY;
    uint8_t *body = M.scratch + BPROTO_HDR_LEN + BPROTO_RESPONSE_MIN;
    size_t body_cap = sizeof(M.scratch) - BPROTO_HDR_LEN - BPROTO_RESPONSE_MIN;
    size_t body_len = 0;
    uint16_t status = BPROTO_OK;

    if (c->type == BPROTO_T_PING) {
        /* PONG through the same FIFO as RESPONSEs: replies stay in order. */
        uint8_t frame[BPROTO_HDR_LEN + BPROTO_PING_MAX];
        size_t n = bproto_frame(frame, sizeof(frame), BPROTO_T_PONG, c->id, b,
                                len > BPROTO_PING_MAX ? BPROTO_PING_MAX : len);
        push_event_frame(frame, (uint32_t)n);
        return;
    }
    BPLAT_LOGD(TAG, "command %s id %u len %u", bproto_type_name(c->type), c->id, c->len);
    defer_begin();
    switch (c->type) {
    case BPROTO_T_GET_STATUS:
        body_len = build_status(body, body_cap);
        if (body_len == 0) {
            status = BPROTO_INTERNAL;
        }
        break;
    case BPROTO_T_RFCOMM_CONNECT:
        status = cmd_rfcomm_connect(b, len);
        break;
    case BPROTO_T_RFCOMM_DISCONNECT:
        status = cmd_rfcomm_disconnect(b, len);
        break;
    case BPROTO_T_BT_DISCONNECT:
        status = cmd_bt_disconnect(b, len);
        break;
    case BPROTO_T_SET_PAIRING_MODE:
        status = cmd_set_pairing_mode(b, len);
        break;
    case BPROTO_T_SET_CONNECTABLE:
        status = cmd_set_connectable(b, len);
        break;
    case BPROTO_T_PAIRING_REPLY:
        status = cmd_pairing_reply(b, len);
        break;
    case BPROTO_T_LIST_BONDS:
        body_len = cmd_list_bonds(body, body_cap);
        if (body_len == 0) {
            status = BPROTO_INTERNAL;
        }
        break;
    case BPROTO_T_DELETE_BOND: {
        uint8_t addr[6];
        if (bproto_dec_addr(b, len, addr) != 0) {
            status = BPROTO_INVALID_PARAM;
        } else {
            status = bt_port_bond_delete(addr) ? BPROTO_OK : BPROTO_NOT_FOUND;
        }
        break;
    }
    case BPROTO_T_CLEAR_BONDS:
        bt_port_bond_clear();
        BPLAT_LOGI(TAG, "all bonds cleared");
        break;
    case BPROTO_T_INQUIRY_START:
        status = cmd_inquiry_start(b, len);
        break;
    case BPROTO_T_INQUIRY_CANCEL:
        status = cmd_inquiry_cancel();
        break;
    default:
        status = BPROTO_UNSUPPORTED;
        break;
    }
    if (status != BPROTO_OK) {
        BPLAT_LOGD(TAG, "command %s id %u -> %s", bproto_type_name(c->type), c->id,
                   bproto_error_name(status));
    }
    send_response(c->id, status, 0, body_len);
    defer_end();
}

/* ------------------------------------------------------------------------ */
/* Link processing (commands, lifecycle, h2b, credits)                       */
/* ------------------------------------------------------------------------ */

/* Stale generations (bridge_link.h "Claim point").  The decision is taken
   here, at pop time, with `want` read in the same critical section as the
   pop: a command popped after a claim of another generation is dropped even
   though that generation is still attached (sync_host has not run yet).
   This is the layer that must do it - host_session also refuses to queue
   once it sees the claim, but cannot recall what was queued before; syncing
   first (detach before executing) would not be enough either, because the
   claim can happen between that sync and the pop.  A release (want 0) is
   not a claim: commands of the still-attached generation run as before. */
static bool cmd_is_stale(const bcmd_t *c, uint32_t want)
{
    if (want != 0 && c->gen != want) {
        return true;                       /* another generation was claimed */
    }
    return c->gen != M.attached_gen || !host_ok();
}

static void process_link(void)
{
    bridge_link_t *l = M.link;
    for (;;) {
        bcmd_t c;
        uint8_t wake = 0;
        blink_lock(l);
        bool got = bcmdq_pop(&l->cmdq, &c);
        if (got) {
            wake = l->net_wait_cmd;
            l->net_wait_cmd = 0;
        }
        uint32_t want = l->want_gen;
        blink_unlock(l);
        if (wake) {
            blink_wake_carriers(l, wake);
        }
        if (!got) {
            break;
        }
        if (want == M.killed_gen) {
            want = 0;
        }
        if (c.gen != M.attached_gen && c.gen == want) {
            sync_host();
        }
        if (cmd_is_stale(&c, want)) {
            BPLAT_LOGD(TAG, "dropping %s id %u of stale host %u", bproto_type_name(c.type), c.id,
                       (unsigned)c.gen);
        } else {
            execute(&c);
            if (M.pending_kill) {
                process_pending_kill();
            }
        }
        /* The command's reply (if any) is in b2h now. */
        blink_lock(l);
        l->cmd_done++;
        wake = l->net_wait_cmd_done;
        l->net_wait_cmd_done = 0;
        blink_unlock(l);
        if (wake) {
            blink_wake_carriers(l, wake);
        }
    }
    sync_host();
    service_h2b();
    maybe_grant_credits();
}

/* Service the carriers that run on the BT thread (bridge_link.h "Carriers").
   Every manager wake-up of such a carrier (blink_wake_carriers, from any
   callback here or from another thread) only marks it and posts, so the
   routine always runs from here: at the end of on_post / on_tick, at
   nesting depth 0, after this pass's link processing (commands executed,
   host synced, h2b / credits serviced) and without the mutex.  Hence the
   carrier never runs in the middle of a manager state transition, sees the
   state that pass produced, and whatever it queues is handled by the post
   it issues.  Deferring through the post costs one run-loop pass per wake-up
   but gives one path for all wakers (BT thread or net thread).  The tick
   only drains marks and due carrier deadlines (blink_set_bt_deadline: the
   carriers' timers) too (no unconditional calls: no polling).  A no-op
   without BT-thread carriers (TCP only). */
static void run_carrier_services(void)
{
    if (M.depth == 0) {   /* a backend calling on_post / on_tick re-entrantly: the outer one does it */
        blink_run_services(M.link);
    }
}

/* ------------------------------------------------------------------------ */
/* bt_port callbacks                                                        */
/* ------------------------------------------------------------------------ */

static void cb_on_state(bt_port_state_t state)
{
    enter();
    bt_port_state_t prev = M.bt_state;
    M.bt_state = state;
    BPLAT_LOGI(TAG, "BT state %d -> %d", (int)prev, (int)state);
    if (state == BT_PORT_WORKING) {
        if (!M.boot_applied) {
            M.boot_applied = true;
            int bonds = bt_port_bond_count();
            uint8_t bp = M.cfg->c.boot_pairing;
            if (bp == BRIDGE_BOOT_PAIRING_ALWAYS || (bp == BRIDGE_BOOT_PAIRING_IF_NO_BONDS && bonds <= 0)) {
                M.pairing_mode = true;
                M.pairing_timed = M.cfg->c.boot_pairing_timeout_s > 0;
                M.pairing_deadline = now_ms() + (uint32_t)M.cfg->c.boot_pairing_timeout_s * 1000u;
                BPLAT_LOGI(TAG, "entering pairing mode at boot (%d bonds, %u s)", bonds,
                           M.cfg->c.boot_pairing_timeout_s);
            }
        }
        /* (Re-)apply the GAP configuration every time the controller comes up. */
        bt_port_set_connectable(M.connectable);
        bt_port_set_discoverable(M.pairing_mode);
        bt_port_set_pairing_allowed(M.pairing_mode);
    } else if (M.pairing_mode) {
        /* Controller gone: pairing mode ends (HOST_CONFIRMS is kept).  The
           backend reports the loss of links / sessions itself. */
        M.pairing_mode = false;
        M.pairing_timed = false;
    }
    if (state != BT_PORT_WORKING && M.inq != BMGR_INQ_IDLE) {
        /* §5.11: the inquiry ends with the controller.  Whether or not the
           backend still delivers on_inquiry_complete, the host gets exactly
           one INQUIRY_COMPLETE (a later completion is ignored as late). */
        BPLAT_LOGW(TAG, "controller left WORKING during an inquiry");
        bool was_active = (M.inq == BMGR_INQ_ACTIVE);
        inquiry_finish(BPROTO_INQUIRY_ABORTED, 0);
        if (was_active) {
            (void)bt_port_inquiry_stop();   /* best effort; its completion is ignored */
        }
    }
    maybe_emit_bt_state();
    leave();
}

static void cb_on_acl_connected(const uint8_t addr[6], bool outgoing)
{
    enter();
    int i = acl_find(addr);
    if (i < 0) {
        for (i = 0; i < (int)BMGR_MAX_ACL && M.acl[i].used; i++) {
        }
        if (i == (int)BMGR_MAX_ACL) {
            BPLAT_LOGW(TAG, "ACL table full; forgetting the oldest entry");
            i = (M.acl_last + 1) % (int)BMGR_MAX_ACL;
        }
        M.acl[i].used = true;
        memcpy(M.acl[i].addr, addr, 6);
    }
    M.acl_last = i;
    BPLAT_LOGI(TAG, "ACL connected %02X:%02X:%02X:%02X:%02X:%02X (%s)",
               addr[0], addr[1], addr[2], addr[3], addr[4], addr[5], outgoing ? "outgoing" : "incoming");
    bproto_acl_event_t e;
    uint8_t body[BPROTO_ACL_CONNECTED_LEN];
    memcpy(e.addr, addr, 6);
    e.value = outgoing ? BPROTO_DIR_OUTGOING : BPROTO_DIR_INCOMING;
    emit(BPROTO_T_ACL_CONNECTED, body, bproto_enc_acl_event(body, sizeof(body), &e));
    leave();
}

static void cb_on_acl_disconnected(const uint8_t addr[6], uint8_t hci_reason)
{
    enter();
    if ((M.rs == BMGR_RS_OPEN || M.rs == BMGR_RS_CLOSING) && addr_eq(M.peer, addr)) {
        /* The backend must report on_rfcomm_closed first; if it did not,
           keep the documented order RFCOMM_CLOSED -> ACL_DISCONNECTED. */
        BPLAT_LOGW(TAG, "ACL lost without on_rfcomm_closed; closing session");
        session_closed(true, hci_reason);
    } else if (M.rs == BMGR_RS_INCOMING && addr_eq(M.peer, addr)) {
        end_session();
    }
    int i = acl_find(addr);
    if (i >= 0) {
        M.acl[i].used = false;
        if (M.acl_last == i) {
            M.acl_last = -1;
        }
    }
    int c = confirm_find(addr);
    if (c >= 0) {
        M.confirms[c].used = false;   /* link gone: nothing left to answer */
    }
    BPLAT_LOGI(TAG, "ACL disconnected %02X:%02X:%02X:%02X:%02X:%02X reason 0x%02x",
               addr[0], addr[1], addr[2], addr[3], addr[4], addr[5], hci_reason);
    bproto_acl_event_t e;
    uint8_t body[BPROTO_ACL_DISCONNECTED_LEN];
    memcpy(e.addr, addr, 6);
    e.value = hci_reason;
    emit(BPROTO_T_ACL_DISCONNECTED, body, bproto_enc_acl_event(body, sizeof(body), &e));
    leave();
}

static void cb_on_pairing_confirm(const uint8_t addr[6], uint32_t numeric, bool show_numeric)
{
    enter();
    if (outgoing_target_unbonded(addr)) {
        /* BRIDGE_PROTOCOL.md §5.3: the host's RFCOMM_CONNECT authorised
           pairing with its target (only because no link key is stored for it); the Bridge accepts by itself (no
           PAIRING_CONFIRM_REQUEST, whatever HOST_CONFIRMS says) and the user
           confirms on the phone.  PAIRING_COMPLETE follows as usual. */
        BPLAT_LOGI(TAG, "pairing confirmation for the target of the outgoing connection: accepted "
                   "(numeric %06u)", (unsigned)numeric);
        bt_port_pairing_reply(addr, true);
    } else if (host_ok() && M.host_confirms) {
        int i = confirm_find(addr);
        if (i < 0) {
            for (i = 0; i < (int)BMGR_MAX_CONFIRMS && M.confirms[i].used; i++) {
            }
        }
        if (i == (int)BMGR_MAX_CONFIRMS) {
            BPLAT_LOGW(TAG, "too many pending pairing confirmations; rejecting");
            bt_port_pairing_reply(addr, false);
        } else {
            M.confirms[i].used = true;
            memcpy(M.confirms[i].addr, addr, 6);
            M.confirms[i].deadline = now_ms() + M.cfg->c.pairing_confirm_timeout_ms;
            BPLAT_LOGI(TAG, "pairing confirmation forwarded to host (numeric %06u)", (unsigned)numeric);
            bproto_confirm_req_t e;
            uint8_t body[BPROTO_CONFIRM_REQ_LEN];
            memcpy(e.addr, addr, 6);
            e.numeric_value = numeric;
            e.flags = show_numeric ? BPROTO_CONFIRM_SHOW_NUMERIC : 0;
            emit(BPROTO_T_PAIRING_CONFIRM_REQUEST, body, bproto_enc_confirm_req(body, sizeof(body), &e));
        }
    } else {
        bool acc = nohost_accept(addr);
        BPLAT_LOGI(TAG, "pairing confirmation %s automatically (host %s, host_confirms %d)",
                   acc ? "accepted" : "rejected", host_ok() ? "attached" : "absent", M.host_confirms);
        bt_port_pairing_reply(addr, acc);
    }
    leave();
}

static void cb_on_pairing_complete(const uint8_t addr[6], uint8_t hci_status, bool bonded)
{
    enter();
    int i = confirm_find(addr);
    if (i >= 0) {
        M.confirms[i].used = false;
    }
    BPLAT_LOGI(TAG, "pairing complete %02X:%02X:%02X:%02X:%02X:%02X status 0x%02x bonded %d",
               addr[0], addr[1], addr[2], addr[3], addr[4], addr[5], hci_status, bonded);
    bproto_pairing_complete_t e;
    uint8_t body[BPROTO_PAIRING_COMPLETE_LEN];
    memcpy(e.addr, addr, 6);
    e.status = hci_status;
    e.bonded = bonded ? 1 : 0;
    emit(BPROTO_T_PAIRING_COMPLETE, body, bproto_enc_pairing_complete(body, sizeof(body), &e));
    leave();
}

static bool cb_on_rfcomm_incoming(const uint8_t addr[6], uint8_t channel)
{
    bool accept = false;
    enter();
    if (!host_ok()) {
        BPLAT_LOGI(TAG, "rejecting incoming RFCOMM on channel %u: no host session", channel);
    } else if (M.rs != BMGR_RS_IDLE) {
        BPLAT_LOGI(TAG, "rejecting incoming RFCOMM on channel %u: busy (state %d)", channel, (int)M.rs);
    } else if (M.inq != BMGR_INQ_IDLE) {
        BPLAT_LOGI(TAG, "rejecting incoming RFCOMM on channel %u: inquiry in progress", channel);
    } else if (!initial_credits_fit("rejecting incoming RFCOMM")) {
        /* The peer retries; by then the host has read the queue. */
    } else {
        accept = true;
        M.rs = BMGR_RS_INCOMING;
        M.silent = false;
        memcpy(M.peer, addr, 6);
        M.channel = channel;
        M.deadline = now_ms() + M.cfg->c.connect_guard_ms;
        BPLAT_LOGI(TAG, "accepting incoming RFCOMM on channel %u", channel);
    }
    leave();
    return accept;
}

static void cb_on_rfcomm_opened(const uint8_t addr[6], uint8_t channel, uint16_t mtu,
                                bool outgoing, uint8_t initial_credits)
{
    enter();
    bool expected = (M.rs == BMGR_RS_CONNECTING || M.rs == BMGR_RS_INCOMING) && !M.silent && host_ok();
    if (expected) {
        uint8_t dir = M.rs == BMGR_RS_CONNECTING ? BPROTO_DIR_OUTGOING : BPROTO_DIR_INCOMING;
        if ((dir == BPROTO_DIR_OUTGOING) != outgoing) {
            BPLAT_LOGW(TAG, "backend direction %d differs from state %d", outgoing, (int)M.rs);
        }
        open_session(addr, channel, mtu, dir, initial_credits);
    } else {
        if (M.rs == BMGR_RS_CONNECT_CANCELLING && !M.silent) {
            /* Opened while we were cancelling: report the cancel / timeout
               and drop the channel. */
            emit_connect_failed(M.cancel_error, 0, BPROTO_STAGE_RFCOMM);
        }
        BPLAT_LOGI(TAG, "closing unwanted RFCOMM channel (state %d, host %d)", (int)M.rs, host_ok());
        close_silently();
    }
    leave();
}

static void cb_on_rfcomm_connect_failed(const uint8_t addr[6], uint8_t stage, uint16_t error, uint8_t bt_status)
{
    (void)addr;
    enter();
    if (M.in_connect_call) {
        /* Reported from inside bt_port_rfcomm_connect(); handled after it
           returns so that a non-zero return code is not reported twice. */
        M.sync_fail_valid = true;
        M.sync_fail_stage = stage;
        M.sync_fail_error = error;
        M.sync_fail_status = bt_status;
    } else if (M.rs == BMGR_RS_CONNECTING || M.rs == BMGR_RS_CONNECT_CANCELLING) {
        connect_failed(stage, error, bt_status);
    } else {
        BPLAT_LOGD(TAG, "ignoring connect_failed in state %d", (int)M.rs);
    }
    leave();
}

static void cb_on_rfcomm_data(const uint8_t *data, uint16_t len)
{
    enter();
    if (M.credits_out > 0) {
        M.credits_out--;
    } else {
        M.rx_no_credit++;
    }
    if (len == 0) {
        leave();
        return;
    }
    if (!session_visible() || !host_ok()) {
        M.rx_discarded += len;
        BPLAT_LOGV(TAG, "discarding %u RFCOMM bytes (state %d silent %d)", len, (int)M.rs, M.silent);
        leave();
        return;
    }
    bridge_link_t *l = M.link;
    uint32_t chunks = ((uint32_t)len + BPROTO_DATA_EMIT_MAX - 1u) / BPROTO_DATA_EMIT_MAX;
    uint32_t need = (uint32_t)len + chunks * BPROTO_HDR_LEN;
    uint8_t wake = 0;
    bool ok;
    blink_lock(l);
    ok = b2hq_free(&l->b2h) >= need;
    if (ok) {
        uint32_t off = 0;
        while (off < len) {
            uint32_t n = len - off;
            if (n > BPROTO_DATA_EMIT_MAX) {
                n = BPROTO_DATA_EMIT_MAX;
            }
            b2hq_push(&l->b2h, BPROTO_T_DATA, M.session_id, data + off, (uint16_t)n, l->b2h.cap);
            off += n;
        }
        l->rx_bytes += len;
        wake = l->net_wait_b2h;
        l->net_wait_b2h = 0;
    }
    blink_unlock(l);
    if (wake) {
        blink_wake_carriers(l, wake);
    }
    if (!ok) {
        /* Only possible if the peer ignores RFCOMM credits (or the backend
           granted more than reported).  Dropping bytes silently would corrupt
           the stream, so the session is closed instead. */
        M.rx_overflow += len;
        BPLAT_LOGE(TAG, "RFCOMM data (%u bytes) does not fit into b2h: peer ignored credits; closing", len);
        close_session(BPROTO_CLOSE_BRIDGE_ERROR);
    } else {
        maybe_grant_credits();
    }
    leave();
}

static void cb_on_rfcomm_can_send(void)
{
    enter();
    M.send_requested = false;   /* whatever request this answers is used up */
    if (M.in_send) {
        /* Delivered from inside our own bt_port_rfcomm_send(): the chunk
           being sent is still at the head of the ring (consumed only after
           send returns), so sending here would transmit it twice.  The outer
           call requests a new can_send if more data is waiting. */
        BPLAT_LOGV(TAG, "on_rfcomm_can_send re-entered during bt_port_rfcomm_send; deferred");
    } else if (M.rs == BMGR_RS_OPEN && !M.silent) {
        bridge_link_t *l = M.link;
        const uint8_t *p;
        uint32_t epoch = M.ring_epoch;
        blink_lock(l);
        uint32_t n = bring_peek(&l->h2b, &p);
        /* Claim point (bridge_link.h): once another generation than the
           ring's owner was claimed, its bytes are never handed to RFCOMM;
           the claim's post makes sync_host detach, which clears the ring
           and closes the session.  Checked in the same critical section as
           the peek, so a send is either ordered before the claim or not
           made at all. */
        bool stale = l->want_gen != 0 && l->want_gen != l->h2b_gen;
        blink_unlock(l);
        if (n == 0) {
            M.stall_armed = false;
        } else if (stale) {
            BPLAT_LOGV(TAG, "h2b holds %u bytes of a replaced host: not sent", (unsigned)n);
        } else {
            /* At most one MTU, and at most rfcomm_tx_max_chunk (bridge.h:
               larger frames were seen to wedge the ESP32's link). */
            uint32_t lim = M.mtu ? M.mtu : 1u;
            uint32_t chunk = M.cfg->c.rfcomm_tx_max_chunk;
            if (chunk != 0 && chunk < lim) {
                lim = chunk;
            }
            if (n > lim) {
                n = lim;
            }
            /* p points into the ring; the net thread never writes into used
               space and only this thread consumes, so reading it without
               the lock is safe.  The backend copies before returning. */
            M.in_send = true;
            int rc = bt_port_rfcomm_send(p, (uint16_t)n);
            M.in_send = false;
            if (rc == 0) {
                uint32_t left = 0;
                uint8_t wake = 0;
                if (epoch == M.ring_epoch) {
                    blink_lock(l);
                    bring_consume(&l->h2b, n);
                    l->tx_bytes += n;
                    left = bring_used(&l->h2b);
                    wake = l->net_wait_h2b;
                    l->net_wait_h2b = 0;
                    blink_unlock(l);
                }
                if (wake) {
                    blink_wake_carriers(l, wake);
                }
                M.stall_since = now_ms();
                if (left > 0 && M.rs == BMGR_RS_OPEN) {
                    request_send();
                } else {
                    M.stall_armed = false;
                }
            } else {
                if ((M.send_failures++ & 63u) == 0) {
                    BPLAT_LOGW(TAG, "bt_port_rfcomm_send failed (%d); retrying on next tick", rc);
                }
                M.send_retry = true;
            }
        }
    }
    leave();
}

static void cb_on_rfcomm_closed(bool acl_lost, uint8_t hci_reason)
{
    enter();
    switch (M.rs) {
    case BMGR_RS_OPEN:
    case BMGR_RS_CLOSING:
        session_closed(acl_lost, hci_reason);
        break;
    case BMGR_RS_INCOMING:
        /* An accepted incoming channel failed before on_rfcomm_opened.  The
           host never saw RFCOMM_OPENED, so nothing is reported; back to IDLE
           releases the b2h space promised to the initial credits
           (event_limit() only reserves it while INCOMING / CONNECTING). */
        BPLAT_LOGI(TAG, "accepted incoming RFCOMM channel failed before opening (acl_lost %d, hci 0x%02x)",
                   acl_lost, hci_reason);
        end_session();
        break;
    case BMGR_RS_CONNECTING:
    case BMGR_RS_CONNECT_CANCELLING:
        connect_failed(BPROTO_STAGE_RFCOMM, BPROTO_BT_ERROR, hci_reason);
        break;
    case BMGR_RS_IDLE:
    default:
        BPLAT_LOGD(TAG, "on_rfcomm_closed while idle");
        break;
    }
    leave();
}

static void cb_on_inquiry_result(const uint8_t addr[6], uint32_t class_of_device, int8_t rssi,
                                 const uint8_t *name, uint8_t name_len)
{
    enter();
    if (M.inq == BMGR_INQ_IDLE || M.inq_silent || !host_ok()) {
        BPLAT_LOGV(TAG, "inquiry result ignored (inquiry %d, silent %d)", (int)M.inq, M.inq_silent);
        leave();
        return;
    }
    /* Name: at most 32 bytes, cut on a UTF-8 character boundary; invalid
       UTF-8 ends it at the last valid character. */
    size_t nl = name ? bproto_utf8_prefix(name, name_len, BPROTO_INQUIRY_NAME_MAX) : 0;

    /* §6.9: one report per address, plus one "name upgrade" if the reported
       result had no name and a later sighting has one. */
    bool upgrade = false;
    int slot = -1;
    for (uint8_t i = 0; i < M.inq_nseen; i++) {
        if (addr_eq(M.inq_seen[i], addr)) {
            slot = i;
            break;
        }
    }
    if (slot >= 0) {
        if (nl == 0 || (M.inq_named & (1u << slot))) {
            leave();
            return;
        }
        upgrade = true;
    } else {
        if (M.inq_nseen >= BMGR_INQUIRY_MAX_DEVICES) {
            inq_count_dropped();   /* table full: cannot even de-duplicate it */
            leave();
            return;
        }
        slot = M.inq_nseen++;
        memcpy(M.inq_seen[slot], addr, 6);
        M.inq_named &= ~(1u << slot);
        M.inq_first_dropped &= ~(1u << slot);
        if (nl > 0) {
            M.inq_named |= 1u << slot;   /* named at first sight: nothing to upgrade, sent or not */
        }
    }

    bproto_inquiry_result_t e;
    memcpy(e.addr, addr, 6);
    e.cod = class_of_device & 0xFFFFFFu;
    e.rssi = rssi;
    e.name = name;
    e.name_len = (uint8_t)nl;
    uint8_t frame[BPROTO_HDR_LEN + BPROTO_INQUIRY_RESULT_MIN + BPROTO_INQUIRY_NAME_MAX];
    size_t n = bproto_enc_inquiry_result(frame + BPROTO_HDR_LEN, sizeof(frame) - BPROTO_HDR_LEN, &e);
    bool ok = false;
    if (n > 0) {
        bproto_hdr_encode(frame, BPROTO_T_INQUIRY_RESULT, 0, (uint16_t)n);
        ok = push_droppable(frame, (uint32_t)(BPROTO_HDR_LEN + n));
    }
    if (ok) {
        if (M.inq_reported < 255u) {
            M.inq_reported++;
        }
        if (upgrade) {
            M.inq_named |= 1u << slot;
        }
    } else {
        /* A failed upgrade is only counted when the first sighting was lost
           too; the entry stays un-named so a later named sighting can retry. */
        if (!upgrade) {
            M.inq_first_dropped |= 1u << slot;
        }
        if (!upgrade || (M.inq_first_dropped & (1u << slot))) {
            inq_count_dropped();
        }
        BPLAT_LOGD(TAG, "inquiry result dropped (b2h space)");
    }
    leave();
}

static void cb_on_inquiry_complete(uint8_t bt_status, bool cancelled)
{
    enter();
    if (M.inq == BMGR_INQ_IDLE) {
        /* After a forced end (controller down, guard) or a duplicate. */
        M.inq_ignored++;
        BPLAT_LOGI(TAG, "late on_inquiry_complete ignored (bt_status 0x%02x)", bt_status);
    } else {
        uint8_t reason;
        if (M.inq_cancel) {
            reason = BPROTO_INQUIRY_CANCELLED;
        } else if (cancelled || bt_status != 0) {
            reason = BPROTO_INQUIRY_ABORTED;
        } else {
            reason = BPROTO_INQUIRY_DONE;
        }
        inquiry_finish(reason, bt_status);
    }
    leave();
}

static void log_stats(void)
{
    bridge_link_t *l = M.link;
    blink_lock(l);
    uint32_t rx = l->rx_bytes, tx = l->tx_bytes, drop = l->dropped_bytes;
    uint32_t b2h = b2hq_used(&l->b2h), b2h_hw = l->b2h.high_water;
    uint32_t h2b = bring_used(&l->h2b), h2b_hw = l->h2b.high_water;
    blink_unlock(l);
    BPLAT_LOGI(TAG, "stats: heap %u (min %u) host %u rfcomm state %d sid %u credits %u "
               "rx %u tx %u dropped %u b2h %u/%u (hw %u) h2b %u/%u (hw %u) discarded %u overflow %u",
               (unsigned)bplat_free_heap(), (unsigned)bplat_min_free_heap(), (unsigned)M.attached_gen,
               (int)M.rs, M.session_id, (unsigned)M.credits_out, (unsigned)rx, (unsigned)tx,
               (unsigned)drop, (unsigned)b2h, (unsigned)l->b2h.cap, (unsigned)b2h_hw, (unsigned)h2b,
               (unsigned)l->h2b.cap, (unsigned)h2b_hw, (unsigned)M.rx_discarded, (unsigned)M.rx_overflow);
}

static void cb_on_tick(void)
{
    enter();
    /* Pairing mode timeout. */
    if (M.pairing_mode && M.pairing_timed && expired(M.pairing_deadline)) {
        BPLAT_LOGI(TAG, "pairing mode timed out");
        set_pairing_mode(false, 0);
        maybe_emit_bt_state();
    }
    /* HOST_CONFIRMS auto-reject. */
    for (int i = 0; i < (int)BMGR_MAX_CONFIRMS; i++) {
        if (M.confirms[i].used && expired(M.confirms[i].deadline)) {
            M.confirms[i].used = false;
            BPLAT_LOGI(TAG, "host did not answer the pairing confirmation in time: rejecting");
            bt_port_pairing_reply(M.confirms[i].addr, false);
        }
    }
    /* RFCOMM guards. */
    switch (M.rs) {
    case BMGR_RS_CONNECTING:
        if (expired(M.deadline)) {
            BPLAT_LOGW(TAG, "outgoing RFCOMM connection guard expired");
            cancel_connect(BPROTO_TIMEOUT);
        }
        break;
    case BMGR_RS_CONNECT_CANCELLING:
        if (expired(M.deadline)) {
            BPLAT_LOGW(TAG, "backend did not confirm the cancel; giving up on it");
            connect_failed(M.connect_mode == BPROTO_CONNECT_MODE_SDP ? BPROTO_STAGE_SDP : BPROTO_STAGE_RFCOMM,
                           M.cancel_error, 0);
        }
        break;
    case BMGR_RS_INCOMING:
        if (expired(M.deadline)) {
            BPLAT_LOGW(TAG, "accepted incoming RFCOMM never opened");
            end_session();
        }
        break;
    case BMGR_RS_CLOSING:
        if (expired(M.deadline)) {
            BPLAT_LOGW(TAG, "backend did not confirm the RFCOMM close; reporting it closed");
            session_closed(false, 0);
        }
        break;
    case BMGR_RS_OPEN:
        update_stall_state();
        if (M.stall_armed && (uint32_t)(now_ms() - M.stall_since) >= M.cfg->c.tx_stall_timeout_ms) {
            BPLAT_LOGW(TAG, "host->RFCOMM stalled for %u ms", (unsigned)M.cfg->c.tx_stall_timeout_ms);
            close_session(BPROTO_CLOSE_TX_STALL);
        } else if (M.send_retry) {
            M.send_retry = false;
            M.send_requested = false;
            request_send();
        }
        break;
    case BMGR_RS_IDLE:
    default:
        break;
    }
    /* Inquiry guard. */
    if (M.inq != BMGR_INQ_IDLE && expired(M.inq_deadline)) {
        bool was_active = M.inq == BMGR_INQ_ACTIVE;
        BPLAT_LOGW(TAG, "backend did not complete the inquiry in time (%s); forcing it idle",
                   was_active ? "running" : "stopping");
        inquiry_finish(BPROTO_INQUIRY_ABORTED, 0);
        if (was_active) {
            (void)bt_port_inquiry_stop();   /* best effort; its completion is ignored */
        }
    }
    /* Safety net for lost posts; cheap when there is nothing to do. */
    process_link();
    /* Periodic statistics. */
    uint32_t iv = M.cfg->c.stats_log_interval_ms;
    if (iv && (uint32_t)(now_ms() - M.last_stats_ms) >= iv) {
        M.last_stats_ms = now_ms();
        log_stats();
    }
    leave();
    bpair_tick(M.link);   /* pairing window expiry -> bplat_pairing_state_changed() (no-op without pairing) */
    run_carrier_services();
}

static void cb_on_post(void)
{
    enter();
    process_link();
    leave();
    run_carrier_services();
}

static const bt_port_callbacks_t k_callbacks = {
    .on_state = cb_on_state,
    .on_acl_connected = cb_on_acl_connected,
    .on_acl_disconnected = cb_on_acl_disconnected,
    .on_pairing_confirm = cb_on_pairing_confirm,
    .on_pairing_complete = cb_on_pairing_complete,
    .on_rfcomm_incoming = cb_on_rfcomm_incoming,
    .on_rfcomm_opened = cb_on_rfcomm_opened,
    .on_rfcomm_connect_failed = cb_on_rfcomm_connect_failed,
    .on_rfcomm_data = cb_on_rfcomm_data,
    .on_rfcomm_can_send = cb_on_rfcomm_can_send,
    .on_rfcomm_closed = cb_on_rfcomm_closed,
    .on_inquiry_result = cb_on_inquiry_result,
    .on_inquiry_complete = cb_on_inquiry_complete,
    .on_tick = cb_on_tick,
    .on_post = cb_on_post,
};

/* ------------------------------------------------------------------------ */
/* Public                                                                   */
/* ------------------------------------------------------------------------ */

void bmgr_init(bridge_link_t *link, const bridge_rtcfg_t *cfg)
{
    memset(&M, 0, sizeof(M));
    M.link = link;
    M.cfg = cfg;
    M.acl_last = -1;
    M.next_session_id = 1;
    M.connectable = cfg->c.boot_connectable;
    M.bt_state = bt_port_get_state();
    M.last_stats_ms = now_ms();
}

const bt_port_callbacks_t *bmgr_callbacks(void)
{
    return &k_callbacks;
}

void bmgr_get_debug(bmgr_debug_t *out)
{
    memset(out, 0, sizeof(*out));
    out->rstate = M.rs;
    out->silent = M.silent;
    out->session_id = M.session_id;
    out->mtu = M.mtu;
    out->credits_out = M.credits_out;
    out->frame_cost = M.frame_cost;
    out->attached_gen = M.attached_gen;
    out->killed_gen = M.killed_gen;
    out->pairing_mode = M.pairing_mode;
    out->host_confirms = M.host_confirms;
    out->connectable = M.connectable;
    out->pending_confirms = confirm_count();
    out->acl_count = acl_count();
    out->rx_discarded = M.rx_discarded;
    out->rx_overflow = M.rx_overflow;
    out->inq = M.inq;
    out->inq_silent = M.inq_silent;
    out->inq_reported = M.inq_reported;
    out->inq_dropped = M.inq_dropped;
    out->inq_devices = M.inq_nseen;
    out->inq_ignored_completes = M.inq_ignored;
}
