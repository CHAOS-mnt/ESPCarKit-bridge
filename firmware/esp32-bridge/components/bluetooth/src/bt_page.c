/*
 * bt_page.c - outgoing page with a cached clock offset, and connect timing logs.
 *
 * Verified against BTstack 80847419689c627717684551d3dde0e8c47299cf.
 *
 * Why: when L2CAP needs an ACL it sends Create_Connection with Page_Scan_Repetition_Mode R0 and
 *   no clock offset (l2cap.c:1811-1817: "..., hci_usable_acl_packet_types(), 0, 0, 0,
 *   hci_get_allow_role_switch()"), a "blind" page. BTstack keeps no clock offset / PSR per peer
 *   and has no API to pass them into a connect.
 *
 * Clock-offset cache (RAM only - the controller's native clock restarts with the controller, so
 *   an offset from before a reboot / power cycle is meaningless; the cache is cleared whenever
 *   HCI_STATE_WORKING is reached):
 *   - HCI Read_Clock_Offset (hci_read_clock_offset, "H", hci_cmd.c:502-504) is sent once after
 *     every successful BR/EDR Connection Complete (either direction) and again when an RFCOMM
 *     channel to that peer opens. BTstack does not consume HCI_EVENT_READ_CLOCK_OFFSET_COMPLETE
 *     (0x1C); it reaches the registered handlers (hci.c:5316-5323), the event mask enables it
 *     (0xFFFFFFFF low word, hci.c:2244-2250).
 *   - HCI_EVENT_PAGE_SCAN_REPETITION_MODE_CHANGE (0x20) gives the peer's PSR. NOTE: BTstack
 *     declares it as "H1" (handle, mode; btstack_defines.h:451-456, getters btstack_event.h:820-831),
 *     but the Core spec (Vol 4 Part E 7.7.31) defines BD_ADDR(6) + Page_Scan_Repetition_Mode(1).
 *     It is parsed here by its length: 7 parameter bytes -> spec layout, 3 -> BTstack layout.
 *   - Clock_Offset (Read Clock Offset Complete, 7.7.28 and Create_Connection, 7.1.5) is
 *     "bits 16..2 of CLKN_Peripheral - CLK" (CLK = the Central's clock). Read while we are
 *     Central of the ACL it is exactly what a later page needs (remote - local). Read while we are
 *     Peripheral the spec-literal value is local - remote, so it is negated (mod 2^15) before use
 *     (PAGE_NEGATE_PERIPHERAL_READ). UNVERIFIED: whether the ESP32 controller follows the spec
 *     literally in the Peripheral role (or answers at all); the role of every read is logged and a
 *     "convention check" line compares reads in both roles. Each peer keeps its latest Central
 *     read and its latest Peripheral read separately; a page uses the Central read when it is
 *     within the max age, else the (negated) Peripheral read. With the cache off nothing is read.
 *
 * Use (bt_page_connect_start(), called by bt_rfcomm.c before the SDP query / RFCOMM channel):
 *   if no ACL (hci_connection_t) to the target exists and a fresh cached offset is known, this
 *   module sends Create_Connection itself with the cached PSR and offset | 0x8000 (valid flag),
 *   the same packet types and role-switch setting as L2CAP. BTstack intercepts the command
 *   (hci.c:8602-8653): it creates the hci_connection_t in SENT_CREATE_CONNECTION and tracks the
 *   outgoing address for the Command Status. bt_rfcomm.c starts the SDP query / RFCOMM channel only
 *   after the Command Status (bt_rfcomm_page_done()):
 *     - success: L2CAP's own Create_Connection then hits the existing connection and is not sent
 *       (hci.c:8643-8646, ACL_CONNECTION_ALREADY_EXISTS), the L2CAP channel stays in
 *       WAIT_CONNECTION_COMPLETE (l2cap.c:1814-1817) and is matched by address on Connection
 *       Complete (l2cap.c:3252-3261, 2785-2794);
 *     - error: hci.c frees the connection without a Connection Complete (hci.c:3609-3625,
 *       2845-2869), and the SDP query / channel then pages blind exactly as before;
 *     - no Command Status but a Connection Complete for the peer: success continues as above,
 *       failure ends the connect with the codes of a failed blind page (bt_rfcomm_page_failed());
 *     - neither: bt_rfcomm.c gives up waiting after RF_PAGE_LIMIT_MS and continues blind.
 *   Waiting for the Command Status matters: L2CAP's own Command Status handling uses its
 *   l2cap_outgoing_classic_addr (l2cap.c:3234-3245), which is left set when L2CAP's Create_Connection
 *   was swallowed as ACL_CONNECTION_ALREADY_EXISTS; an L2CAP channel created before our Command
 *   Status arrived could be failed by an error status meant for our command.
 *   hci_send_cmd() is only called while hci_can_send_command_packet_now() is true (it refuses
 *   otherwise, hci.c:8852-8856); a busy command slot is retried from a BTstack timer (same pattern
 *   as bt_gap.c's packet-type change).
 *
 * Page_Scan_Repetition_Mode when no 0x20 event was seen: R2 (PAGE_DEFAULT_PSR, see there).
 *
 * Timing: every outgoing connect is timed from bt_port_rfcomm_connect(); Command Status of
 *   Create_Connection and Connection Complete are taken from the EARLY HCI handler (before L2CAP,
 *   whose processing of a failed Connection Complete synchronously ends the SDP query / channel),
 *   SDP / RFCOMM milestones are reported by bt_rfcomm.c. One summary line per connect.
 *
 * Everything runs on the BTstack run loop.
 */
#include <stdio.h>
#include <string.h>

#include "esp_log.h"

#include "btstack_config.h" /* first: BTstack headers depend on ENABLE_CLASSIC etc. */
#include "bluetooth.h"
#include "btstack_defines.h"
#include "btstack_event.h"
#include "btstack_run_loop.h"
#include "btstack_util.h"
#include "gap.h"
#include "hci.h"
#include "hci_cmd.h"

#include "bt_internal.h"

#define TAG_T BT_TAG_RFCOMM /* connect timing: same tag as the RFCOMM client logs */
#define TAG_C BT_TAG_GAP    /* clock-offset cache: link-level information */

#define LINK_TYPE_ACL 0x01

#define CACHE_SIZE          4
#define READ_QUEUE_SIZE     2
#define RETRY_MS            20u    /* retry period while the HCI command slot is busy */
#define READ_GIVE_UP_MS     5000u  /* Read_Clock_Offset not sent / not answered within this */
#define PAGE_CMD_GIVE_UP_MS 1000u  /* cached Create_Connection not sent within this -> blind page */

/*
 * Page_Scan_Repetition_Mode used with a cached offset when the peer's PSR is unknown.
 * Core spec Vol 2 Part B 8.3.1-8.3.2: the scanner's interval is <= 1.28 s for R1 and <= 2.56 s for
 * R2 (R0: continuous scan); the pager repeats each 16-frequency train N_page >= 128 times (1.28 s)
 * for R1 and >= 256 times (2.56 s) for R2 before switching to the other train. With a correct
 * clock offset the peer's scan frequency lies in train A, which is sent first:
 *   - R2: train A for 2.56 s covers one scan window of an R1 AND of an R2 scanner -> found in
 *     <= 2.56 s either way; only with a WRONG offset does the switch to train B take 2.56 s
 *     instead of 1.28 s (<= 5.12 s).
 *   - R1: fine for an R1 scanner, but for an R2 scanner the trains alternate every 1.28 s while
 *     the scanner listens every 2.56 s, so the windows can stay phase-locked to the wrong train.
 * R2 is therefore the safe assumption for an unknown peer (BlueZ also defaults to R2 - from
 * memory, not verified here). The iPhone's actual page-scan interval is unknown.
 */
#define PAGE_DEFAULT_PSR 0x02

/* Negate offsets read while the ESP32 was Peripheral of the ACL (spec-literal sign, see top). */
#define PAGE_NEGATE_PERIPHERAL_READ 1

/*
 * Maximum age (BRIDGE_PAGE_CLOCK_OFFSET_MAX_AGE_S, default 24 h). The offset has a resolution of
 * 2 slots (1.25 ms, bits 16..2 of the 3.2 kHz native clock). The pager's train A covers the
 * estimated scan frequency plus 8 before / 7 after; the scan frequency moves every 1.28 s, so the
 * estimate of the peer's clock may be off by -8 x 1.28 s .. +7 x 1.28 s (about -10 s .. +9 s,
 * Vol 2 Part B 8.3.2) before train A misses. Native clocks drift by <= 20 ppm each while active
 * (<= 40 ppm relative): 9 s / 40e-6 = 62 h; a peer on its low-power clock (<= 250 ppm allowed)
 * could reach 9 s after about 9 h. 24 h is comfortably inside the crystal case. A stale or wrong
 * offset (drift, a reboot of the PEER - not detectable here - or a wrong sign of a peripheral
 * read) does not prevent the connection, but with PSR R2 it is SYSTEMATICALLY WORSE than
 * BTstack's R0 blind page: a train-A miss costs a full 2.56 s before train B is sent, roughly
 * +1.3 .. +2.5 s. A/B results must therefore be split by "read as central / peripheral" and by
 * age (both are in the connect log line).
 */

/* One clock-offset read, kept per role: the sign convention of reads taken as Peripheral is
 * unverified, so a Peripheral read never overwrites a Central read (and vice versa). */
typedef struct {
    bool valid;
    uint16_t raw;            /* as reported by Read Clock Offset Complete (15 bits) */
    uint16_t handle;         /* ACL it was read on */
    uint32_t ms;             /* when it was read */
} offset_read_t;

typedef struct {
    bool used;
    bd_addr_t addr;
    uint32_t updated_ms;     /* last update of any field (least-recently-updated replacement) */
    offset_read_t central;   /* read while the ESP32 was Central: paging convention as is */
    offset_read_t periph;    /* read while the ESP32 was Peripheral: negated for paging */
    bool psr_known;
    uint8_t psr;
    bool ab_blind_next;      /* A/B test: next connect to this peer pages blind */
} cache_entry_t;

typedef struct {
    bool used;
    bool sent;               /* in flight: Command Status / Read Clock Offset Complete expected */
    uint16_t handle;
    uint8_t role_at_send;
    uint32_t since_ms;       /* queued, or sent */
} read_req_t;

typedef enum {
    PG_IDLE = 0,
    PG_WAIT_SLOT,            /* cached Create_Connection to be sent when the command slot is free */
    PG_SENT,                 /* sent, waiting for its Command Status */
} pg_state_t;

static bool s_use_offset;
static uint32_t s_max_age_ms;
static bool s_ab_test;

static cache_entry_t s_cache[CACHE_SIZE];
static read_req_t s_rq[READ_QUEUE_SIZE];

static struct {
    pg_state_t state;
    bd_addr_t addr;
    uint8_t psr;
    uint16_t offset;
    uint32_t since_ms;
} s_pg;
static uint32_t s_attempt_gen; /* bumped by every bt_page_connect_start() */
static bool s_in_send;         /* inside hci_send_cmd() of pg_try_send(): failures are reported by the return value */
static bool s_cmd_ours;        /* our Create_Connection was sent, its Command Status has not been seen yet */

static struct {
    bool active;
    bd_addr_t addr;
    uint32_t t0;
    bool acl_done;
    uint32_t t_acl;
    bool sdp_done;
    uint32_t t_sdp;
    bool cached;             /* Create_Connection with the cached offset accepted (status 0) */
} s_tm;

static btstack_timer_source_t s_timer;
static bool s_timer_armed;

static void timer_handler(btstack_timer_source_t *ts);

/* ------------------------------------------------------------------------------------------ */

static const char *role_name(uint8_t role)
{
    return role == HCI_ROLE_MASTER ? "central" : role == HCI_ROLE_SLAVE ? "peripheral" : "?";
}

static void arm_timer(void)
{
    if (s_timer_armed) {
        return;
    }
    s_timer_armed = true;
    btstack_run_loop_set_timer_handler(&s_timer, &timer_handler);
    btstack_run_loop_set_timer(&s_timer, RETRY_MS);
    btstack_run_loop_add_timer(&s_timer);
}

static unsigned tm_rel(uint32_t now)
{
    return (unsigned)(uint32_t)(now - s_tm.t0);
}

static bool tm_matches(const uint8_t addr[6])
{
    return s_tm.active && memcmp(s_tm.addr, addr, 6) == 0;
}

/* "<ms>" or "-" */
static const char *fmt_ms(char *buf, size_t len, bool valid, uint32_t ms)
{
    if (!valid) {
        return "-";
    }
    snprintf(buf, len, "%u", (unsigned)ms);
    return buf;
}

static void tm_summary(uint32_t now, bool ok, uint8_t stage_is_sdp, uint16_t error, uint8_t bt_status)
{
    char b1[12], b2[12], b3[12];
    uint32_t page = s_tm.t_acl - s_tm.t0;
    uint32_t sdp = s_tm.t_sdp - s_tm.t_acl;
    uint32_t rf_start = s_tm.sdp_done ? s_tm.t_sdp : s_tm.t_acl;
    bool rf_valid = ok && s_tm.acl_done;
    const char *p = fmt_ms(b1, sizeof(b1), s_tm.acl_done, page);
    const char *s = fmt_ms(b2, sizeof(b2), s_tm.acl_done && s_tm.sdp_done, sdp);
    const char *r = fmt_ms(b3, sizeof(b3), rf_valid, now - rf_start);
    if (ok) {
        ESP_LOGI(TAG_T, "connect timing: page %s sdp %s rfcomm %s total %u (cached offset: %s)", p, s, r, tm_rel(now),
                 s_tm.cached ? "yes" : "no");
    } else {
        ESP_LOGI(TAG_T, "connect timing: page %s sdp %s rfcomm %s total %u (cached offset: %s) FAILED at %s, error 0x%04x, "
                        "bt status 0x%02x", p, s, r, tm_rel(now), s_tm.cached ? "yes" : "no",
                 stage_is_sdp ? "SDP" : "RFCOMM", error, bt_status);
    }
    s_tm.active = false;
}

/* ------------------------------------------------------------------------------------------ */
/* Cache                                                                                      */

static cache_entry_t *cache_find(const uint8_t addr[6])
{
    for (int i = 0; i < CACHE_SIZE; i++) {
        if (s_cache[i].used && memcmp(s_cache[i].addr, addr, 6) == 0) {
            return &s_cache[i];
        }
    }
    return NULL;
}

/* Entry for addr, created if needed (a free slot, else the least recently updated one). */
static cache_entry_t *cache_get(const uint8_t addr[6], uint32_t now)
{
    cache_entry_t *e = cache_find(addr);
    if (e != NULL) {
        return e;
    }
    for (int i = 0; i < CACHE_SIZE && e == NULL; i++) {
        if (!s_cache[i].used) {
            e = &s_cache[i];
        }
    }
    if (e == NULL) {
        e = &s_cache[0];
        for (int i = 1; i < CACHE_SIZE; i++) {
            if ((uint32_t)(now - s_cache[i].updated_ms) > (uint32_t)(now - e->updated_ms)) {
                e = &s_cache[i];
            }
        }
    }
    memset(e, 0, sizeof(*e));
    e->used = true;
    memcpy(e->addr, addr, 6);
    return e;
}

/* Raw Read Clock Offset value -> Clock_Offset for Create_Connection (bits 16..2 of
 * CLKN_remote - CLKN_local). */
static uint16_t paging_offset(uint16_t raw, bool read_as_peripheral)
{
#if PAGE_NEGATE_PERIPHERAL_READ
    if (read_as_peripheral) {
        return (uint16_t)((0x8000u - raw) & 0x7FFFu);
    }
#else
    (void)read_as_peripheral;
#endif
    return (uint16_t)(raw & 0x7FFFu);
}

static bool read_fresh(const offset_read_t *r, uint32_t now)
{
    return r->valid && (uint32_t)(now - r->ms) <= s_max_age_ms;
}

/* The read to page with: the Central read if fresh (sign convention per spec), else the
 * Peripheral read if fresh. NULL if neither. */
static const offset_read_t *cache_pick(const cache_entry_t *e, uint32_t now, bool *as_peripheral)
{
    if (read_fresh(&e->central, now)) {
        *as_peripheral = false;
        return &e->central;
    }
    if (read_fresh(&e->periph, now)) {
        *as_peripheral = true;
        return &e->periph;
    }
    return NULL;
}

static void cache_store_offset(const uint8_t addr[6], uint16_t handle, uint16_t raw, uint8_t role, uint32_t now)
{
    raw &= 0x7FFFu;
    bool as_peripheral = (role == HCI_ROLE_SLAVE);
    cache_entry_t *e = cache_get(addr, now);
    offset_read_t *r = as_peripheral ? &e->periph : &e->central;
    r->valid = true;
    r->raw = raw;
    r->handle = handle;
    r->ms = now;
    e->updated_ms = now;
    ESP_LOGI(TAG_C, "clock offset of %s: 0x%04x (read as %s, raw 0x%04x), PSR %s%u", bd_addr_to_str(addr),
             paging_offset(raw, as_peripheral), role_name(role), raw, e->psr_known ? "R" : "unknown, paging with R",
             (unsigned)(e->psr_known ? e->psr : PAGE_DEFAULT_PSR));
    /* Convention check: the offset between the two native clocks changes only by drift (and when
     * either side restarts), so a Central and a Peripheral read show the controller's sign
     * convention - most reliably when taken on the same ACL shortly after each other:
     * raw values equal -> the controller reports remote - local in both roles (then set
     * PAGE_NEGATE_PERIPHERAL_READ to 0); raw values summing to ~0 mod 2^15 -> spec-literal. */
    if (e->central.valid && e->periph.valid) {
        ESP_LOGI(TAG_C, "clock offset convention check: read as central 0x%04x (ACL 0x%04x, %u s ago), as peripheral "
                        "0x%04x (ACL 0x%04x, %u s ago): difference 0x%04x, sum 0x%04x mod 2^15",
                 e->central.raw, e->central.handle, (unsigned)((uint32_t)(now - e->central.ms) / 1000u), e->periph.raw,
                 e->periph.handle, (unsigned)((uint32_t)(now - e->periph.ms) / 1000u),
                 (unsigned)((e->central.raw - e->periph.raw) & 0x7FFF), (unsigned)((e->central.raw + e->periph.raw) & 0x7FFF));
    }
}

static void cache_store_psr(const uint8_t addr[6], uint8_t psr, uint32_t now)
{
    if (!s_use_offset) {
        return;
    }
    if (psr > 0x02) {
        ESP_LOGW(TAG_C, "page scan repetition mode change of %s: invalid mode 0x%02x ignored", bd_addr_to_str(addr), psr);
        return;
    }
    cache_entry_t *e = cache_get(addr, now);
    e->psr_known = true;
    e->psr = psr;
    e->updated_ms = now;
    ESP_LOGI(TAG_C, "page scan repetition mode of %s: R%u", bd_addr_to_str(addr), psr);
}

/* ------------------------------------------------------------------------------------------ */
/* Read_Clock_Offset queue                                                                    */

static void rq_add(uint16_t handle)
{
    if (!s_use_offset) {
        return; /* cache off: no clock-offset reads at all */
    }
    read_req_t *free_slot = NULL;
    for (int i = 0; i < READ_QUEUE_SIZE; i++) {
        if (s_rq[i].used && !s_rq[i].sent && s_rq[i].handle == handle) {
            return; /* already queued */
        }
        if (!s_rq[i].used && free_slot == NULL) {
            free_slot = &s_rq[i];
        }
    }
    if (free_slot == NULL) {
        ESP_LOGD(TAG_C, "ACL 0x%04x: clock offset read queue full, skipped", handle);
        return;
    }
    free_slot->used = true;
    free_slot->sent = false;
    free_slot->handle = handle;
    free_slot->since_ms = bt_port_now_ms();
}

static read_req_t *rq_sent(void)
{
    for (int i = 0; i < READ_QUEUE_SIZE; i++) {
        if (s_rq[i].used && s_rq[i].sent) {
            return &s_rq[i];
        }
    }
    return NULL;
}

static void rq_try_send(void)
{
    uint32_t now = bt_port_now_ms();
    read_req_t *sent = rq_sent();
    if (sent != NULL) {
        if ((uint32_t)(now - sent->since_ms) < READ_GIVE_UP_MS) {
            return; /* one read in flight at a time */
        }
        ESP_LOGW(TAG_C, "ACL 0x%04x: no Read Clock Offset Complete within %u ms", sent->handle, (unsigned)READ_GIVE_UP_MS);
        sent->used = false;
    }
    read_req_t *r = NULL;
    for (int i = 0; i < READ_QUEUE_SIZE; i++) {
        if (s_rq[i].used && !s_rq[i].sent && (r == NULL || (uint32_t)(now - s_rq[i].since_ms) > (uint32_t)(now - r->since_ms))) {
            r = &s_rq[i];
        }
    }
    if (r == NULL) {
        return;
    }
    if ((uint32_t)(now - r->since_ms) >= READ_GIVE_UP_MS) {
        ESP_LOGW(TAG_C, "ACL 0x%04x: Read Clock Offset not sent, HCI command slot busy for %u ms", r->handle,
                 (unsigned)READ_GIVE_UP_MS);
        r->used = false;
        return;
    }
    if (!bt_is_working() || !hci_can_send_command_packet_now()) {
        arm_timer();
        return;
    }
    uint8_t status = hci_send_cmd(&hci_read_clock_offset, r->handle);
    if (status != ERROR_CODE_SUCCESS) {
        ESP_LOGW(TAG_C, "ACL 0x%04x: Read Clock Offset send failed 0x%02x, retrying", r->handle, status);
        arm_timer();
        return;
    }
    r->sent = true;
    r->since_ms = now;
    r->role_at_send = (uint8_t)gap_get_role(r->handle);
}

static void rq_drop_handle(uint16_t handle)
{
    for (int i = 0; i < READ_QUEUE_SIZE; i++) {
        if (s_rq[i].used && s_rq[i].handle == handle) {
            s_rq[i].used = false;
        }
    }
}

static void handle_read_clock_offset_complete(const uint8_t *packet)
{
    uint8_t status = hci_event_read_clock_offset_complete_get_status(packet);
    uint16_t handle = hci_event_read_clock_offset_complete_get_handle(packet);
    uint16_t raw = hci_event_read_clock_offset_complete_get_clock_offset(packet);
    read_req_t *req = NULL;
    for (int i = 0; i < READ_QUEUE_SIZE; i++) {
        if (s_rq[i].used && s_rq[i].sent && s_rq[i].handle == handle) {
            req = &s_rq[i];
        }
    }
    uint8_t role_at_send = req != NULL ? req->role_at_send : (uint8_t)HCI_ROLE_INVALID;
    if (req != NULL) {
        req->used = false;
    }
    if (status != ERROR_CODE_SUCCESS) {
        ESP_LOGW(TAG_C, "ACL 0x%04x: Read Clock Offset failed, status 0x%02x", handle, status);
    } else {
        hci_connection_t *conn = hci_connection_for_handle(handle);
        uint8_t role = (uint8_t)gap_get_role(handle);
        if (conn == NULL || conn->address_type != BD_ADDR_TYPE_ACL) {
            ESP_LOGD(TAG_C, "clock offset for unknown handle 0x%04x ignored", handle);
        } else if (req != NULL && role != role_at_send) {
            /* a role switch completed while the read was running: the sign is ambiguous */
            ESP_LOGW(TAG_C, "ACL 0x%04x: clock offset 0x%04x discarded, role changed during the read (%s -> %s)",
                     handle, raw, role_name(role_at_send), role_name(role));
        } else {
            cache_store_offset(conn->address, handle, raw, role, bt_port_now_ms());
        }
    }
    rq_try_send();
}

/* ------------------------------------------------------------------------------------------ */
/* Cached Create_Connection                                                                   */

typedef enum { PG_SEND_DONE, PG_SEND_WAIT, PG_SEND_FAILED } pg_send_result_t;

static pg_send_result_t pg_try_send(void)
{
    uint32_t now = bt_port_now_ms();
    if ((uint32_t)(now - s_pg.since_ms) >= PAGE_CMD_GIVE_UP_MS) {
        ESP_LOGW(TAG_T, "connect +%u ms: Create_Connection with cached offset not sent, HCI command slot busy "
                        "for %u ms - blind page", tm_rel(now), (unsigned)PAGE_CMD_GIVE_UP_MS);
        s_pg.state = PG_IDLE;
        return PG_SEND_FAILED;
    }
    if (hci_connection_for_bd_addr_and_type(s_pg.addr, BD_ADDR_TYPE_ACL) != NULL) {
        /* an ACL (or its setup) to the peer appeared meanwhile, e.g. the peer connected to us */
        ESP_LOGI(TAG_T, "connect +%u ms: ACL to the peer appeared meanwhile, cached page not needed", tm_rel(now));
        s_pg.state = PG_IDLE;
        return PG_SEND_FAILED;
    }
    if (!bt_is_working() || !hci_can_send_command_packet_now()) {
        s_pg.state = PG_WAIT_SLOT;
        arm_timer();
        return PG_SEND_WAIT;
    }
    /* Same parameters as L2CAP (l2cap.c:1817) except PSR and Clock_Offset (bit 15 = valid).
     * May emit a failed Connection Complete synchronously and return an error (hci.c:8606-8619). */
    s_pg.state = PG_SENT;
    s_cmd_ours = true;
    uint32_t gen = s_attempt_gen;
    bool prev_in_send = s_in_send;
    s_in_send = true; /* a synchronous failed Connection Complete must not be reported from the event handler */
    uint8_t status = hci_send_cmd(&hci_create_connection, s_pg.addr, hci_usable_acl_packet_types(), s_pg.psr, 0,
                                  (uint16_t)(s_pg.offset | 0x8000u), hci_get_allow_role_switch());
    s_in_send = prev_in_send;
    if (status != ERROR_CODE_SUCCESS) {
        s_cmd_ours = false;
        if (gen != s_attempt_gen) {
            /* the failure was reported to the bridge from inside the call and a new attempt was started
             * meanwhile: it owns s_pg now, and the old attempt must not be reported a second time */
            return PG_SEND_DONE;
        }
        ESP_LOGW(TAG_T, "connect +%u ms: Create_Connection with cached offset failed to send (0x%02x) - blind page",
                 tm_rel(bt_port_now_ms()), status);
        s_pg.state = PG_IDLE;
        return PG_SEND_FAILED;
    }
    return PG_SEND_DONE;
}

static void timer_handler(btstack_timer_source_t *ts)
{
    (void)ts;
    s_timer_armed = false;
    if (s_pg.state == PG_WAIT_SLOT) {
        if (pg_try_send() == PG_SEND_FAILED) {
            bt_rfcomm_page_done(false);
        }
    }
    rq_try_send();
}

bool bt_page_connect_start(const uint8_t addr[6])
{
    uint32_t now = bt_port_now_ms();
    memset(&s_tm, 0, sizeof(s_tm));
    s_tm.active = true;
    memcpy(s_tm.addr, addr, 6);
    s_tm.t0 = now;
    if (s_pg.state != PG_IDLE) {
        /* cannot happen: bt_rfcomm.c runs one attempt at a time and cancels / releases via us */
        ESP_LOGW(TAG_T, "previous cached page still pending, forgotten");
        s_pg.state = PG_IDLE;
    }
    s_attempt_gen++;

    hci_connection_t *conn = hci_connection_for_bd_addr_and_type(addr, BD_ADDR_TYPE_ACL);
    if (conn != NULL) {
        bool up = conn->state == OPEN;
        if (up) {
            s_tm.acl_done = true;
            s_tm.t_acl = now;
        }
        ESP_LOGI(TAG_T, "connect +0 ms: requested to %s - ACL %s, no page", bd_addr_to_str(addr),
                 up ? "already up" : "ACL in transition (setup or teardown)");
        return false;
    }
    if (!s_use_offset) {
        ESP_LOGI(TAG_T, "connect +0 ms: requested to %s - clock-offset cache off, blind page", bd_addr_to_str(addr));
        return false;
    }
    cache_entry_t *e = cache_find(addr);
    bool as_peripheral = false;
    const offset_read_t *r = (e != NULL) ? cache_pick(e, now, &as_peripheral) : NULL;
    if (r == NULL) {
        /* expired reads are invalidated by bt_page_tick(), so "none" also covers "too old" */
        ESP_LOGI(TAG_T, "connect +0 ms: requested to %s - no cached clock offset, blind page", bd_addr_to_str(addr));
        return false;
    }
    uint32_t age_s = (uint32_t)(now - r->ms) / 1000u;
    uint16_t offset = paging_offset(r->raw, as_peripheral);
    uint8_t psr = e->psr_known ? e->psr : PAGE_DEFAULT_PSR;
    const char *role = as_peripheral ? "peripheral" : "central";
    if (s_ab_test) {
        bool blind = e->ab_blind_next;
        e->ab_blind_next = !blind;
        if (blind) {
            ESP_LOGI(TAG_T, "connect +0 ms: requested to %s - A/B test: BLIND page this time (cache: PSR R%u%s, "
                            "offset 0x%04x, read as %s, raw 0x%04x, age %u s)", bd_addr_to_str(addr), psr,
                     e->psr_known ? "" : " assumed", offset, role, r->raw, (unsigned)age_s);
            return false;
        }
    }
    ESP_LOGI(TAG_T, "connect +0 ms: requested to %s - %susing cached clock offset 0x%04x (read as %s, raw 0x%04x), "
                    "PSR R%u%s, age %u s", bd_addr_to_str(addr), s_ab_test ? "A/B test: CACHED page, " : "",
             offset, role, r->raw, psr, e->psr_known ? "" : " (assumed)", (unsigned)age_s);
    memcpy(s_pg.addr, addr, 6);
    s_pg.psr = psr;
    s_pg.offset = offset;
    s_pg.since_ms = now;
    s_pg.state = PG_WAIT_SLOT;
    return pg_try_send() != PG_SEND_FAILED;
}

bool bt_page_connect_cancel_unsent(void)
{
    if (s_pg.state == PG_WAIT_SLOT) {
        s_pg.state = PG_IDLE;
        return true;
    }
    return false;
}

void bt_page_connect_forget(void)
{
    s_pg.state = PG_IDLE; /* a late Command Status is then only logged */
}

void bt_page_timing_sdp_done(uint8_t status, uint8_t rfcomm_channel)
{
    if (!s_tm.active) {
        return;
    }
    uint32_t now = bt_port_now_ms();
    if (status == ERROR_CODE_SUCCESS) {
        s_tm.sdp_done = true;
        s_tm.t_sdp = now;
    }
    ESP_LOGI(TAG_T, "connect +%u ms: SDP done, status 0x%02x, RFCOMM channel %u", tm_rel(now), status, rfcomm_channel);
}

void bt_page_timing_rfcomm_open(const uint8_t addr[6])
{
    if (!tm_matches(addr)) {
        return;
    }
    uint32_t now = bt_port_now_ms();
    ESP_LOGI(TAG_T, "connect +%u ms: RFCOMM open", tm_rel(now));
    tm_summary(now, true, 0, 0, 0);
}

void bt_page_timing_failed(const uint8_t addr[6], bool stage_sdp, uint16_t error, uint8_t bt_status)
{
    if (!tm_matches(addr)) {
        return;
    }
    tm_summary(bt_port_now_ms(), false, stage_sdp ? 1 : 0, error, bt_status);
}

void bt_page_rfcomm_opened(uint16_t con_handle)
{
    rq_add(con_handle); /* fresher offset for the next page */
    rq_try_send();
}

/* ------------------------------------------------------------------------------------------ */
/* Events                                                                                     */

/* Early HCI handler (before L2CAP): timing only - only the read-only gap_get_role() is called. */
void bt_page_early_event(const uint8_t *packet, uint16_t size)
{
    if (size < 2) {
        return;
    }
    if (hci_event_packet_get_type(packet) == HCI_EVENT_COMMAND_STATUS) {
        /* handled even without an active timing: it must clear s_cmd_ours (commands are answered in order) */
        if (size >= 6 && hci_event_command_status_get_command_opcode(packet) == HCI_OPCODE_HCI_CREATE_CONNECTION) {
            bool ours = s_cmd_ours;
            s_cmd_ours = false;
            if (s_tm.active) {
                ESP_LOGI(TAG_T, "connect +%u ms: Create_Connection command status 0x%02x (%s)",
                         tm_rel(bt_port_now_ms()), hci_event_command_status_get_status(packet),
                         ours ? "cached offset" : "BTstack, blind");
            }
        }
        return;
    }
    if (!s_tm.active) {
        return;
    }
    switch (hci_event_packet_get_type(packet)) {
    case HCI_EVENT_CONNECTION_COMPLETE: {
        if (size < 13 || hci_event_connection_complete_get_link_type(packet) != LINK_TYPE_ACL) {
            break;
        }
        bd_addr_t addr;
        hci_event_connection_complete_get_bd_addr(packet, addr);
        if (!tm_matches(addr) || s_tm.acl_done) {
            break;
        }
        uint32_t now = bt_port_now_ms();
        uint8_t status = hci_event_connection_complete_get_status(packet);
        uint16_t handle = hci_event_connection_complete_get_connection_handle(packet);
        if (status == ERROR_CODE_SUCCESS) {
            s_tm.acl_done = true;
            s_tm.t_acl = now;
        }
        /* hci.c has already processed the event (role: set at creation, updated by Role Change) */
        ESP_LOGI(TAG_T, "connect +%u ms: Connection Complete status 0x%02x, handle 0x%04x, role %s", tm_rel(now),
                 status, handle, status == ERROR_CODE_SUCCESS ? role_name((uint8_t)gap_get_role(handle)) : "-");
        break;
    }
    default:
        break;
    }
}

/* Late HCI handler (after L2CAP). */
void bt_page_handle_event(const uint8_t *packet, uint16_t size)
{
    if (size < 2) {
        return;
    }
    uint32_t now = bt_port_now_ms();
    switch (hci_event_packet_get_type(packet)) {
    case HCI_EVENT_COMMAND_STATUS: {
        if (size < 6) {
            break;
        }
        uint16_t opcode = hci_event_command_status_get_command_opcode(packet);
        uint8_t status = hci_event_command_status_get_status(packet);
        if (opcode == HCI_OPCODE_HCI_CREATE_CONNECTION && s_pg.state == PG_SENT) {
            /* ours: commands are answered in order and L2CAP's was not sent (see top) */
            s_pg.state = PG_IDLE;
            if (status == ERROR_CODE_SUCCESS) {
                if (tm_matches(s_pg.addr)) {
                    s_tm.cached = true;
                }
            } else {
                ESP_LOGW(TAG_T, "Create_Connection with cached offset rejected (0x%02x) - blind page", status);
            }
            bt_rfcomm_page_done(status == ERROR_CODE_SUCCESS);
        } else if (opcode == HCI_OPCODE_HCI_READ_CLOCK_OFFSET && status != ERROR_CODE_SUCCESS) {
            read_req_t *r = rq_sent();
            ESP_LOGW(TAG_C, "ACL 0x%04x: Read Clock Offset rejected, status 0x%02x", r != NULL ? r->handle : 0xFFFFu,
                     status);
            if (r != NULL) {
                r->used = false;
            }
            rq_try_send();
        }
        break;
    }
    case HCI_EVENT_CONNECTION_COMPLETE: {
        if (size < 13 || hci_event_connection_complete_get_link_type(packet) != LINK_TYPE_ACL) {
            break;
        }
        uint8_t status = hci_event_connection_complete_get_status(packet);
        bd_addr_t addr;
        hci_event_connection_complete_get_bd_addr(packet, addr);
        if (!s_in_send && s_pg.state == PG_SENT && memcmp(addr, s_pg.addr, 6) == 0) {
            /* Connection Complete without the Command Status of our Create_Connection (should not
             * happen; must not leave bt_rfcomm.c waiting). No SDP query / channel exists yet. */
            ESP_LOGW(TAG_T, "Connection Complete (0x%02x) before the Command Status of the cached Create_Connection",
                     status);
            s_pg.state = PG_IDLE;
            s_cmd_ours = false; /* its Command Status never came (or was missed) */
            if (status == ERROR_CODE_SUCCESS) {
                /* Cannot tell for sure that this is the connection our command created (an incoming
                 * connection from the same peer could race it). BTstack creates outgoing ACLs as
                 * central and an incoming one is normally peripheral, so count it as cached only
                 * when we are central; a role switch before this event is not expected. */
                if (tm_matches(addr) &&
                    gap_get_role(hci_event_connection_complete_get_connection_handle(packet)) == HCI_ROLE_MASTER) {
                    s_tm.cached = true;
                }
                bt_rfcomm_page_done(true);
            } else {
                /* the page failed: end the connect with the codes a failed blind page produced
                 * before (not a second page, which would outlast the bridge's connect guard) */
                bt_rfcomm_page_failed(status);
            }
        }
        if (status == ERROR_CODE_SUCCESS) {
            rq_add(hci_event_connection_complete_get_connection_handle(packet));
            rq_try_send();
        }
        break;
    }
    case HCI_EVENT_DISCONNECTION_COMPLETE:
        if (size >= 6 && hci_event_disconnection_complete_get_status(packet) == ERROR_CODE_SUCCESS) {
            rq_drop_handle(hci_event_disconnection_complete_get_connection_handle(packet));
        }
        break;
    case HCI_EVENT_READ_CLOCK_OFFSET_COMPLETE:
        if (size >= 7) {
            handle_read_clock_offset_complete(packet);
        }
        break;
    case HCI_EVENT_ROLE_CHANGE:
        if (size >= 10) {
            bd_addr_t addr;
            hci_event_role_change_get_bd_addr(packet, addr);
            uint8_t status = hci_event_role_change_get_status(packet);
            if (tm_matches(addr)) {
                ESP_LOGI(TAG_T, "connect +%u ms: role change status 0x%02x, now %s", tm_rel(now), status,
                         role_name(hci_event_role_change_get_role(packet)));
            } else {
                ESP_LOGI(TAG_C, "role change with %s: status 0x%02x, now %s", bd_addr_to_str(addr), status,
                         role_name(hci_event_role_change_get_role(packet)));
            }
        }
        break;
    case HCI_EVENT_PAGE_SCAN_REPETITION_MODE_CHANGE:
        if (packet[1] >= 7 && size >= 9) {
            /* Core spec layout: BD_ADDR, Page_Scan_Repetition_Mode */
            bd_addr_t addr;
            reverse_bd_addr(&packet[2], addr);
            cache_store_psr(addr, packet[8], now);
        } else if (packet[1] >= 3 && size >= 5) {
            /* BTstack's declared layout: handle, mode */
            uint16_t handle = hci_event_page_scan_repetition_mode_change_get_handle(packet);
            hci_connection_t *conn = hci_connection_for_handle(handle);
            if (conn != NULL && conn->address_type == BD_ADDR_TYPE_ACL) {
                cache_store_psr(conn->address,
                                hci_event_page_scan_repetition_mode_change_get_page_scan_repetition_mode(packet), now);
            }
        }
        break;
    default:
        break;
    }
}

/* ------------------------------------------------------------------------------------------ */

void bt_page_init(const bt_backend_config_t *cfg)
{
    s_use_offset = cfg->page_use_clock_offset;
    s_max_age_ms = cfg->page_clock_offset_max_age_s * 1000u;
    s_ab_test = cfg->page_use_clock_offset && cfg->page_ab_test;
    memset(s_cache, 0, sizeof(s_cache));
    memset(s_rq, 0, sizeof(s_rq));
    memset(&s_pg, 0, sizeof(s_pg));
    memset(&s_tm, 0, sizeof(s_tm));
    s_in_send = false;
    s_cmd_ours = false;
    if (s_use_offset) {
        ESP_LOGI(TAG_C, "outgoing page: clock-offset cache on, max age %u s, default PSR R%u, A/B test %s",
                 (unsigned)cfg->page_clock_offset_max_age_s, (unsigned)PAGE_DEFAULT_PSR, s_ab_test ? "on" : "off");
    } else {
        ESP_LOGI(TAG_C, "outgoing page: clock-offset cache off (BTstack's page)");
    }
}

void bt_page_on_working(void)
{
    /* (re)started controller: its native clock restarted, every cached offset is meaningless,
     * and commands sent before the restart will never be answered */
    memset(s_cache, 0, sizeof(s_cache));
    memset(s_rq, 0, sizeof(s_rq));
    if (s_pg.state != PG_IDLE) {
        s_pg.state = PG_IDLE;
        bt_rfcomm_page_done(false);
    }
}

void bt_page_tick(uint32_t now_ms)
{
    for (int i = 0; i < CACHE_SIZE; i++) {
        cache_entry_t *e = &s_cache[i];
        /* expire here, not only on use, so the 32-bit ms age can never wrap (max age <= 7 days) */
        offset_read_t *reads[2] = { &e->central, &e->periph };
        for (int k = 0; k < 2; k++) {
            if (e->used && reads[k]->valid && (uint32_t)(now_ms - reads[k]->ms) > s_max_age_ms) {
                reads[k]->valid = false;
                ESP_LOGI(TAG_C, "cached clock offset of %s (read as %s) expired", bd_addr_to_str(e->addr),
                         k == 0 ? "central" : "peripheral");
            }
        }
    }
    read_req_t *r = rq_sent();
    if (r != NULL && (uint32_t)(now_ms - r->since_ms) >= READ_GIVE_UP_MS) {
        rq_try_send(); /* drops the stuck read and sends the next one */
    }
}
