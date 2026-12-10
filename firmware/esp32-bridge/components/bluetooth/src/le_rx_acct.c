/*
 * le_rx_acct.c - receive-side credit accounting for one LE CBM channel. See le_rx_acct.h.
 *
 * Every step cites the BTstack source it mirrors (commit 80847419689c627717684551d3dde0e8c47299cf).
 * "packet offsets" below are offsets in the packet BTstack hands to L2CAP: 4-byte HCI ACL header,
 * 4-byte L2CAP basic header (length, CID), payload (COMPLETE_L2CAP_HEADER = 8, l2cap.c:100).
 */
#include "le_rx_acct.h"

#include <string.h>

#define ACL_HDR 4u                    /* HCI_ACL_HEADER_SIZE, hci.h:80 */
#define L2CAP_HDR 4u                  /* L2CAP_HEADER_SIZE, bluetooth.h:531 */
#define COMPLETE_HDR (ACL_HDR + L2CAP_HDR)
#define ACL_BUFFER_SIZE (ACL_HDR + LRA_HCI_ACL_PAYLOAD_SIZE) /* HCI_ACL_BUFFER_SIZE, hci.h:112 */
#define MAX_CREDITS 0xffffu           /* l2cap.c:5477 */
#define FIRST_DYNAMIC_CID 0x40u       /* l2cap.c:1364 */

static uint16_t rd16(const uint8_t *p)
{
    return (uint16_t)(p[0] | (p[1] << 8));
}

static uint16_t estimate_kframes(const lra_t *a, uint16_t len)
{
    if (a->mps == 0u) {
        return 0;
    }
    return (uint16_t)(((uint32_t)len + 2u + a->mps - 1u) / a->mps);
}

void lra_reset(lra_t *a)
{
    memset(a, 0, sizeof(*a));
}

void lra_open(lra_t *a, uint16_t con_handle, uint16_t local_cid, uint16_t mps, uint16_t mtu,
              uint32_t initial_credits)
{
    lra_reset(a);
    a->open = true;
    a->con_handle = (uint16_t)(con_handle & 0x0fffu);
    a->local_cid = local_cid;
    a->mps = mps;
    a->mtu = mtu;
    (void)lra_granted(a, initial_credits);
}

uint32_t lra_peer_credits(const lra_t *a)
{
    /* modular: wrap-safe for the 32-bit counters; the difference is always <= 0xffff
     * (kframes only grows while peer credits > 0, grants are capped, see lra_granted) */
    return (uint32_t)(a->st.granted - a->st.kframes);
}

/* See le_rx_acct.h "reserved_bytes" (64 bits: peer_credits * mps alone can reach ~2^32). */
static uint64_t reserved_bytes64(const lra_t *a)
{
    uint64_t r = (uint64_t)lra_peer_credits(a) * a->mps;
    if (a->sdu_len != 0u) {
        r += a->sdu_pos; /* SDU in progress (BTstack's receive_sdu_len != 0) */
    }
    return r + a->pending_bytes + a->orphan_bytes;
}

uint32_t lra_reserved_bytes(const lra_t *a)
{
    uint64_t r = reserved_bytes64(a);
    return r > UINT32_MAX ? UINT32_MAX : (uint32_t)r;
}

uint32_t lra_grantable(const lra_t *a, uint32_t space, uint32_t max_peer_credits)
{
    if (!a->open || a->violated || a->mps == 0u) {
        return 0;
    }
    uint64_t reserved = reserved_bytes64(a);
    if (reserved >= space) {
        return 0;
    }
    uint64_t n = (space - reserved) / a->mps;
    uint32_t cap = max_peer_credits < MAX_CREDITS ? max_peer_credits : MAX_CREDITS;
    uint32_t peer = lra_peer_credits(a);
    if (peer >= cap) {
        return 0;
    }
    if (n > cap - peer) {
        n = cap - peer;
    }
    return (uint32_t)n;
}

bool lra_granted(lra_t *a, uint32_t credits)
{
    if (!a->open) {
        return false;
    }
    /* After a violation the channel is no longer OPEN: BTstack still queues the credits
     * (new_credits_incoming, l2cap.c:5466-5484) but only sends them in state OPEN
     * (l2cap.c:2216-2219, 2373-2378), so the peer never gets them. */
    /* Cap: credits_incoming + new_credits_incoming + credits <= 0xffff, else rejected
     * (l2cap.c:5474-5481); credits_incoming + new_credits_incoming == peer_credits here. */
    if (a->violated || credits > MAX_CREDITS || lra_peer_credits(a) + credits > MAX_CREDITS) {
        a->st.grants_ignored += credits;
        return false;
    }
    a->st.granted += credits;
    return true;
}

static lra_pdu_t violation(lra_t *a, lra_violation_t v)
{
    /* BTstack: channel->state = L2CAP_STATE_WILL_SEND_DISCONNECT_REQUEST; return.
     * Later PDUs are STILL processed: the LE dispatch (l2cap.c:5251-5256) looks the channel up
     * by CID and handle only (l2cap.c:1363-1369, no state check, unlike Classic l2cap.c:4916-4917)
     * and l2cap_credit_based_handle_pdu() never checks the state. The channel keeps receiving
     * until it is freed (disconnect response / HCI disconnect), with its credits frozen. */
    a->violated = true;
    a->st.violations++;
    a->st.last_violation = v;
    return LRA_PDU_VIOLATION;
}

/* Mirror of l2cap_credit_based_handle_pdu() (l2cap.c:5527-5586) for one complete L2CAP PDU on the
 * tracked CID. payload = L2CAP payload length as BTstack sees it (size - COMPLETE_L2CAP_HEADER);
 * hdr = its first two bytes (valid when payload >= 2). */
static lra_pdu_t handle_pdu(lra_t *a, uint16_t payload, const uint8_t hdr[2])
{
    /* l2cap.c:5529: ignore empty packets (no credit consumed) */
    if (payload == 0u) {
        a->st.empty_pdus++;
        return LRA_PDU_EMPTY;
    }
    /* l2cap.c:5532-5537: no credit -> violation, nothing consumed; else consume one */
    if (lra_peer_credits(a) == 0u) {
        return violation(a, LRA_V_NO_CREDIT);
    }
    a->st.kframes++;
    a->cur_kframes++;
    if (a->cur_n_sizes < LRA_SIZES_KEPT) {
        a->cur_sizes[a->cur_n_sizes++] = payload;
    }
    /* (l2cap.c:5540-5542 automatic credits: not supported, see header) */

    /* l2cap.c:5545-5558: first fragment iff receive_sdu_len == 0 (literally - so a K-frame that
     * follows a completed zero-length SDU, or a violation before the SDU length was stored,
     * starts a new SDU). */
    uint16_t frag = payload;
    if (a->sdu_len == 0u) {
        if (payload < 2u) {
            /* l2cap.c:5546: too short for the SDU length - return after consuming the credit.
             * The K-frame stays attributed to the next SDU (cur_kframes). */
            a->st.short_first++;
            return LRA_PDU_KFRAME;
        }
        uint16_t sdu_len = rd16(hdr);
        if (sdu_len > a->mtu) {
            return violation(a, LRA_V_SDU_TOO_LONG); /* l2cap.c:5548-5552, receive_sdu_len stays 0 */
        }
        a->sdu_len = sdu_len; /* l2cap.c:5553-5556 */
        a->sdu_pos = 0;
        frag = (uint16_t)(payload - 2u);
    }
    /* l2cap.c:5560-5567: fragment (without the SDU length) > local MPS */
    if (frag > a->mps) {
        return violation(a, LRA_V_KFRAME_TOO_LONG); /* receive_sdu_len / _pos keep their values */
    }
    /* l2cap.c:5569-5574: SDU overrun */
    if ((uint32_t)a->sdu_pos + frag > a->sdu_len) {
        return violation(a, LRA_V_SDU_OVERRUN);
    }
    a->sdu_pos = (uint16_t)(a->sdu_pos + frag); /* l2cap.c:5576-5579 */

    /* l2cap.c:5582-5585: done -> dispatch (synchronously), receive_sdu_len = 0 */
    if (a->sdu_pos < a->sdu_len) {
        return LRA_PDU_KFRAME;
    }
    lra_sdu_info_t rec;
    memset(&rec, 0, sizeof(rec));
    rec.len = a->sdu_len;
    rec.kframes = a->cur_kframes;
    rec.estimate = estimate_kframes(a, rec.len);
    rec.n_sizes = a->cur_n_sizes;
    memcpy(rec.kframe_payload, a->cur_sizes, sizeof(rec.kframe_payload));
    a->st.sdus++;
    if (rec.kframes != rec.estimate) {
        a->st.mismatches++;
    }
    if (a->fifo_count == LRA_FIFO_LEN) {
        /* drop the oldest record (only if takes were missed): its bytes stay reserved for good
         * (safe direction - it cannot be known whether BTstack has delivered it) */
        uint16_t dropped = a->fifo[a->fifo_head].len;
        a->pending_bytes -= dropped;
        a->orphan_bytes += dropped;
        a->fifo_head = (uint8_t)((a->fifo_head + 1u) % LRA_FIFO_LEN);
        a->fifo_count--;
        a->st.fifo_overflows++;
    }
    a->fifo[(a->fifo_head + a->fifo_count) % LRA_FIFO_LEN] = rec;
    a->fifo_count++;
    a->pending_bytes += rec.len; /* sdu_pos (== rec.len) moves from "in progress" to the record */
    a->sdu_len = 0;
    a->cur_kframes = 0;
    a->cur_n_sizes = 0;
    return LRA_PDU_SDU_COMPLETE;
}

/* l2cap_acl_handler() (l2cap.c:5267-5285) -> l2cap_acl_le_handler() (l2cap.c:5210-5264): the CID
 * selects the fixed channels (signaling 5, ATT 4, SM 6) or a dynamic channel looked up by local
 * CID (>= 0x40) and handle (l2cap.c:1363-1369). size >= 8 always holds here. */
static lra_pdu_t dispatch(lra_t *a, uint16_t cid, uint16_t payload, const uint8_t hdr[2])
{
    if (cid < FIRST_DYNAMIC_CID || cid != a->local_cid) {
        a->st.hci_ignored++;
        return LRA_PDU_IGNORED;
    }
    return handle_pdu(a, payload, hdr);
}

/* Copy the bytes of [off, off + n) that fall on packet offsets 8 and 9 (SDU length field). */
static void capture_sdu_hdr(lra_t *a, uint32_t off, const uint8_t *data, uint32_t n)
{
    for (uint32_t i = 0; i < 2u; i++) {
        uint32_t want = COMPLETE_HDR + i;
        if (want >= off && want < off + n) {
            a->rc_sdu_hdr[i] = data[want - off];
        }
    }
}

/* Mirror of acl_handler() (hci.c:1268-1378) for the tracked connection handle. */
lra_pdu_t lra_on_hci_acl_in(lra_t *a, const uint8_t *packet, uint16_t size)
{
    if (!a->open) {
        return LRA_PDU_IGNORED;
    }
    if (packet == NULL || size < ACL_HDR) {
        a->st.hci_garbled++; /* defensive: BTstack's packet_handler reads the header blindly */
        return LRA_PDU_IGNORED;
    }
    uint16_t handle = (uint16_t)(rd16(packet) & 0x0fffu); /* READ_ACL_CONNECTION_HANDLE, hci.h:195 */
    uint8_t pb = (uint8_t)((packet[1] >> 4) & 0x03u);   /* READ_ACL_FLAGS & 3, hci.h:198, hci.c:1300 */
    uint16_t acl_length = rd16(packet + 2);             /* READ_ACL_LENGTH, hci.h:199 */

    /* hci.c:1277-1280: other connections have their own reassembly state - not tracked */
    if (handle != a->con_handle) {
        a->st.hci_ignored++;
        return LRA_PDU_IGNORED;
    }
    /* hci.c:1283-1286: wrong size -> dropped, reassembly state untouched */
    if ((uint32_t)acl_length + ACL_HDR != size) {
        a->st.hci_garbled++;
        return LRA_PDU_IGNORED;
    }
    const uint8_t *data = packet + ACL_HDR;

    switch (pb) {
    case 0x01: { /* continuation, hci.c:1301-1327 */
        if (a->rc_pos == 0u) { /* hci.c:1304-1307: no first fragment -> dropped */
            a->st.hci_garbled++;
            return LRA_PDU_IGNORED;
        }
        if ((uint32_t)a->rc_pos + acl_length > ACL_HDR + ACL_BUFFER_SIZE) { /* hci.c:1308-1313 */
            a->rc_pos = 0;
            a->st.hci_garbled++;
            return LRA_PDU_IGNORED;
        }
        if (a->rc_cid == a->local_cid) {
            capture_sdu_hdr(a, a->rc_pos, data, acl_length);
        }
        a->rc_pos = (uint16_t)(a->rc_pos + acl_length); /* hci.c:1316-1319 */
        /* hci.c:1321-1326: complete when pos >= l2cap length + 8; BTstack emits ALL bytes
         * received (size = pos, possibly more than the L2CAP length says) */
        if ((uint32_t)a->rc_pos < (uint32_t)a->rc_len + COMPLETE_HDR) {
            return LRA_PDU_FRAGMENT;
        }
        uint16_t payload = (uint16_t)(a->rc_pos - COMPLETE_HDR);
        uint16_t cid = a->rc_cid;
        uint8_t hdr[2] = {a->rc_sdu_hdr[0], a->rc_sdu_hdr[1]};
        a->rc_pos = 0;
        a->rc_len = 0;
        return dispatch(a, cid, payload, hdr);
    }
    case 0x02: { /* first fragment, hci.c:1329-1370 */
        /* hci.c:1332-1338: stale fragments are dropped */
        a->rc_pos = 0;
        /* hci.c:1342-1345: must contain the complete L2CAP header */
        if (acl_length < L2CAP_HDR) {
            a->st.hci_garbled++;
            return LRA_PDU_IGNORED;
        }
        uint16_t l2cap_length = rd16(data);  /* READ_L2CAP_LENGTH, hci.h:208 */
        uint16_t cid = rd16(data + 2);       /* READ_L2CAP_CHANNEL_ID, hci.h:209 */
        if ((uint32_t)acl_length >= (uint32_t)l2cap_length + L2CAP_HDR) {
            /* hci.c:1351-1353: complete; emitted with size l2cap_length + 8 (extra bytes cut) */
            uint8_t hdr[2] = {0, 0};
            if (l2cap_length >= 2u) {
                hdr[0] = data[L2CAP_HDR];
                hdr[1] = data[L2CAP_HDR + 1u];
            }
            return dispatch(a, cid, l2cap_length, hdr);
        }
        /* hci.c:1356-1360: too large to store -> dropped (reassembly already reset) */
        if (acl_length > ACL_BUFFER_SIZE) {
            a->st.hci_garbled++;
            return LRA_PDU_IGNORED;
        }
        /* hci.c:1363-1367: store the first fragment */
        a->rc_pos = (uint16_t)(acl_length + ACL_HDR);
        a->rc_len = l2cap_length;
        a->rc_cid = cid;
        a->rc_sdu_hdr[0] = 0;
        a->rc_sdu_hdr[1] = 0;
        if (cid == a->local_cid) {
            capture_sdu_hdr(a, 0, packet, size);
        }
        return LRA_PDU_FRAGMENT;
    }
    default: /* hci.c:1372-1374: invalid packet boundary flags -> dropped, state untouched */
        a->st.hci_garbled++;
        return LRA_PDU_IGNORED;
    }
}

lra_take_t lra_take_sdu(lra_t *a, uint16_t len, lra_sdu_info_t *out)
{
    lra_sdu_info_t info;
    lra_take_t r;
    memset(&info, 0, sizeof(info));
    if (a->fifo_count == 0u) {
        /* No record: nothing is released. If the mirror still sees an SDU in progress, its
         * sdu_pos stays reserved (conservative: the reservation never drops below what BTstack
         * can still deliver). */
        info.len = len;
        info.estimate = estimate_kframes(a, len);
        a->st.take_none_pending++;
        r = LRA_TAKE_NONE_PENDING;
    } else {
        /* the oldest record is the SDU BTstack just delivered (ordering, le_rx_acct.h) */
        info = a->fifo[a->fifo_head];
        a->fifo_head = (uint8_t)((a->fifo_head + 1u) % LRA_FIFO_LEN);
        a->fifo_count--;
        a->pending_bytes -= info.len;
        if (info.len == len) {
            r = LRA_TAKE_OK;
        } else {
            a->st.take_len_mismatch++;
            r = LRA_TAKE_LEN_MISMATCH;
        }
    }
    if (out != NULL) {
        *out = info;
    }
    return r;
}

void lra_get_stats(const lra_t *a, lra_stats_t *out)
{
    *out = a->st;
    out->peer_credits = lra_peer_credits(a);
    out->reserved_bytes = lra_reserved_bytes(a);
    out->pending_bytes = a->pending_bytes;
    out->orphan_bytes = a->orphan_bytes;
    out->pending = a->fifo_count;
    out->violated = a->violated;
    out->cur_in_sdu = a->sdu_len != 0u;
    out->cur_sdu_len = a->sdu_len;
    out->cur_sdu_pos = a->sdu_len != 0u ? a->sdu_pos : 0u;
    out->cur_kframes = a->cur_kframes;
}

const char *lra_violation_name(lra_violation_t v)
{
    switch (v) {
    case LRA_V_NONE:
        return "none";
    case LRA_V_NO_CREDIT:
        return "no_credit";
    case LRA_V_SDU_TOO_LONG:
        return "sdu_too_long";
    case LRA_V_KFRAME_TOO_LONG:
        return "kframe_too_long";
    case LRA_V_SDU_OVERRUN:
        return "sdu_overrun";
    }
    return "?";
}
