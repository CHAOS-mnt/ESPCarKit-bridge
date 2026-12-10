/*
 * le_rx_acct.h - receive-side credit accounting for ONE LE credit-based (CBM) L2CAP channel,
 * fed with the raw incoming HCI ACL packets.
 *
 * Why: BTstack does not expose how many receive credits the peer still holds
 * (credits_incoming is private to l2cap.c). This module re-derives it by watching the incoming
 * HCI ACL packets (e.g. from a custom hci_dump_t, src/hci_dump.h) and mirroring, step by step,
 * what BTstack does with them:
 *   - HCI ACL reassembly: acl_handler(), hci.c:1268-1378;
 *   - L2CAP LE dispatch: l2cap_acl_handler() l2cap.c:5267-5285 -> l2cap_acl_le_handler()
 *     l2cap.c:5210-5264 -> l2cap_get_channel_for_local_cid_and_handle() l2cap.c:1363-1369;
 *   - K-frame handling: l2cap_credit_based_handle_pdu(), l2cap.c:5527-5586;
 *   - credit grants: l2cap_credit_based_provide_credits(), l2cap.c:5458-5489.
 * Verified against BTstack 80847419689c627717684551d3dde0e8c47299cf. Pure C11, no BTstack or
 * ESP-IDF dependency (host-tested in tests/host/test_le_rx_acct.c).
 *
 * Threading: not thread-safe; every function must be called from one thread - the BTstack run
 * loop thread (the hci_dump hook and the L2CAP packet handler both run there).
 *
 * Ordering assumption (hci.c:5506 / 5514): BTstack calls hci_dump_packet(type, in = 1, ...) for
 * every incoming HCI packet BEFORE acl_handler() reassembles it and L2CAP processes it, on the
 * same thread. So when lra_on_hci_acl_in() returns LRA_PDU_SDU_COMPLETE, BTstack delivers that
 * SDU (L2CAP_DATA_PACKET, zero-length SDUs included) synchronously right after the hook
 * returns, and the caller's packet handler calls lra_take_sdu() for it. The caller passes ONLY
 * incoming HCI ACL data packets (packet type and direction filtered by the caller).
 *
 * Credits: lra_open() takes the initial credits given to l2cap_cbm_accept_connection(), and
 * lra_granted() every later l2cap_cbm_provide_credits() (manual credits only; automatic
 * credits, 0xffff, are not supported). The module mirrors BTstack's 0xffff cap
 * (l2cap.c:5474-5481) and ignores grants after a violation (BTstack sends credits only in
 * state OPEN, l2cap.c:2216-2219 / 2373-2378, and a violation leaves OPEN for good).
 *   peer_credits   = granted - counted K-frames (what the peer may still send);
 *   reserved_bytes = sdu_pos (SDU data bytes received so far, while an SDU is in progress)
 *                    + bytes of completed SDUs not yet taken (lra_take_sdu)
 *                    + bytes of records dropped by a FIFO overflow (kept reserved for good)
 *                    + peer_credits * mps.
 * Safety argument: every byte BTstack can still deliver is either already received (sdu_pos of
 * the SDU in progress, a completed SDU not yet taken) or arrives in a future K-frame. Each future
 * K-frame consumes one of the peer's credits (BTstack drops a K-frame without credit,
 * l2cap.c:5532-5536) and adds at most `mps` bytes to the SDU (BTstack drops a K-frame whose data
 * part - without the 2-byte SDU length of a first K-frame - exceeds the MPS, l2cap.c:5560-5567).
 * So bytes still to be delivered <= reserved_bytes, in every state: a K-frame adding f <= mps
 * bytes moves f from "peer credit" to sdu_pos (reservation drops by mps - f >= 0); a 1-byte
 * first K-frame or a violating K-frame spends a credit and adds nothing; a completed SDU moves
 * sdu_pos (= its length; zero-length SDUs: 0) into a record; a take removes the record of the
 * SDU just delivered. lra_grantable() grants only while reserved_bytes + n * mps <= space; if the
 * caller lowers its space by exactly the delivered bytes (and raises it when it frees them),
 * delivered-but-unfreed data never exceeds the space.
 * Liveness: between deliveries no record is pending (BTstack delivers synchronously), so
 * reserved_bytes <= (mtu - 1) + peer_credits * mps; with the peer out of credits, one more
 * credit can be granted whenever space >= mtu + mps - 1, whatever the peer's segmentation.
 *
 * Known divergences from BTstack (documented, both on the safe side):
 *   - BTstack adds granted credits to credits_incoming only when the credit PDU is actually sent
 *     (l2cap.c:5491-5499, from l2cap_run()); this module counts them when reported. A peer that
 *     sends a K-frame while a grant is still unsent would get NO_CREDIT from BTstack but not here.
 *     A compliant peer cannot do that.
 *   - HCI reassembly state starts empty at lra_open(). This cannot matter in practice: lra_open()
 *     runs while BTstack processes a complete LE signaling PDU (the LE Credit Based Connection
 *     Request, delivered as L2CAP_EVENT_CBM_INCOMING_CONNECTION), so BTstack's HCI reassembly for
 *     that handle is idle at that moment. Were it not, a continuation of a PDU BTstack started
 *     before lra_open() would be counted as garbled here; it could never belong to the tracked
 *     channel, so the accounting would be unaffected.
 */
#ifndef LE_RX_ACCT_H
#define LE_RX_ACCT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Must equal btstack_config.h HCI_ACL_PAYLOAD_SIZE (the reassembly buffer limits of hci.c:1308
 * and hci.c:1356 depend on it); the integrating file should _Static_assert this. */
#ifndef LRA_HCI_ACL_PAYLOAD_SIZE
#define LRA_HCI_ACL_PAYLOAD_SIZE 1021u
#endif

#define LRA_FIFO_LEN 4u        /* completed SDUs waiting for lra_take_sdu() */
#define LRA_SIZES_KEPT 4u      /* K-frame payload sizes kept per SDU record */

typedef enum {
    LRA_V_NONE = 0,
    LRA_V_NO_CREDIT,      /* K-frame while the peer had no credit (l2cap.c:5532-5536) */
    LRA_V_SDU_TOO_LONG,   /* SDU length > local MTU (l2cap.c:5549-5553) */
    LRA_V_KFRAME_TOO_LONG, /* K-frame data > local MPS (l2cap.c:5562-5567) */
    LRA_V_SDU_OVERRUN,    /* K-frames longer than the SDU (l2cap.c:5569-5574) */
} lra_violation_t;

/* What one HCI ACL packet did (from the tracked channel's point of view). */
typedef enum {
    LRA_PDU_IGNORED = 0,  /* no channel, other handle, other CID, or dropped by the HCI checks */
    LRA_PDU_FRAGMENT,     /* HCI fragment stored, L2CAP PDU not complete yet */
    LRA_PDU_EMPTY,        /* empty K-frame: ignored by BTstack, no credit consumed */
    LRA_PDU_KFRAME,       /* K-frame consumed a credit, SDU not complete */
    LRA_PDU_SDU_COMPLETE, /* K-frame consumed a credit and completed an SDU: BTstack delivers it now */
    LRA_PDU_VIOLATION,    /* BTstack flags a violation and starts disconnecting the channel */
} lra_pdu_t;

typedef enum {
    LRA_TAKE_OK = 0,      /* oldest pending record matched the delivered length: popped */
    LRA_TAKE_NONE_PENDING, /* no record: nothing popped, nothing released (an SDU the mirror still
                              sees in progress keeps its sdu_pos reserved - conservative) */
    LRA_TAKE_LEN_MISMATCH, /* record length != delivered length: the record is popped anyway */
} lra_take_t;

typedef struct {
    uint16_t len;         /* SDU length (record's for OK / LEN_MISMATCH, delivered for NONE_PENDING) */
    uint16_t kframes;     /* K-frames attributed to the SDU (0 for NONE_PENDING) */
    uint16_t estimate;    /* ceil((len + 2) / mps): K-frames with minimal segmentation */
    uint8_t n_sizes;      /* valid entries in kframe_payload[] */
    uint16_t kframe_payload[LRA_SIZES_KEPT]; /* L2CAP payload sizes of the first K-frames */
} lra_sdu_info_t;

typedef struct {
    uint32_t granted;          /* initial + accepted later grants */
    uint32_t grants_ignored;   /* credits reported but not added (after a violation, or 0xffff cap) */
    uint32_t kframes;          /* K-frames that consumed a credit */
    uint32_t empty_pdus;
    uint32_t short_first;      /* first K-frame of an SDU with a 1-byte payload (credit lost) */
    uint32_t sdus;             /* completed SDUs */
    uint32_t mismatches;       /* completed SDUs whose K-frame count != estimate */
    uint32_t violations;
    lra_violation_t last_violation;
    uint32_t fifo_overflows;   /* completed SDU records dropped (oldest first; bytes stay reserved) */
    uint32_t take_none_pending;
    uint32_t take_len_mismatch;
    uint32_t hci_ignored;      /* other handle / CID, no channel */
    uint32_t hci_garbled;      /* dropped by the HCI checks (size, PB flags, reassembly) */
    uint32_t peer_credits;
    uint32_t reserved_bytes;   /* lra_reserved_bytes() */
    uint32_t pending_bytes;    /* bytes of the completed SDU records waiting for lra_take_sdu() */
    uint32_t orphan_bytes;     /* bytes of records dropped by FIFO overflows (reserved for good) */
    uint8_t pending;           /* completed SDU records waiting for lra_take_sdu() */
    bool violated;             /* a violation happened: BTstack is disconnecting the channel */
    /* SDU in progress (stall diagnostics) */
    bool cur_in_sdu;           /* BTstack's receive_sdu_len != 0 */
    uint16_t cur_sdu_len;
    uint16_t cur_sdu_pos;
    uint16_t cur_kframes;      /* K-frames consumed since the last completed SDU */
} lra_stats_t;

/* All state; treat as opaque. */
typedef struct {
    bool open;
    bool violated;
    uint16_t con_handle;
    uint16_t local_cid;
    uint16_t mps;
    uint16_t mtu;
    /* HCI reassembly for con_handle (mirror of acl_recombination_pos / _length) */
    uint16_t rc_pos;           /* 0 = idle; else bytes so far incl. the 4-byte ACL header */
    uint16_t rc_len;           /* L2CAP length from the first fragment */
    uint16_t rc_cid;
    uint8_t rc_sdu_hdr[2];     /* L2CAP payload bytes 0..1 (packet offsets 8, 9) */
    /* K-frame state (mirror of receive_sdu_len / receive_sdu_pos) */
    uint16_t sdu_len;
    uint16_t sdu_pos;
    uint16_t cur_kframes;
    uint8_t cur_n_sizes;
    uint16_t cur_sizes[LRA_SIZES_KEPT];
    /* completed SDU records */
    lra_sdu_info_t fifo[LRA_FIFO_LEN];
    uint8_t fifo_head;
    uint8_t fifo_count;
    uint32_t pending_bytes;    /* sum of fifo[].len */
    uint32_t orphan_bytes;     /* lengths of records dropped by FIFO overflows */
    lra_stats_t st;
} lra_t;

/* No channel: every packet is ignored, all counters cleared. */
void lra_reset(lra_t *a);

/* Start tracking local_cid on con_handle (clears everything first). Call in the same run-loop
 * turn as l2cap_cbm_accept_connection() (no K-frame can be processed in between); mps / mtu are
 * the channel's local MPS and MTU, initial_credits the accept's initial credits. */
void lra_open(lra_t *a, uint16_t con_handle, uint16_t local_cid, uint16_t mps, uint16_t mtu,
              uint32_t initial_credits);

/* Report credits passed to l2cap_cbm_provide_credits(). Returns false (and does not count
 * them) when BTstack would not send them: after a violation or above the 0xffff cap. */
bool lra_granted(lra_t *a, uint32_t credits);

/* Credits that can be granted now for a receive space of `space` bytes: the largest n with
 * lra_reserved_bytes() + n * mps <= space, capped so that the peer never holds more than
 * max_peer_credits (and never more than BTstack's 0xffff, l2cap.c:5474-5481). 0 when no channel
 * is tracked or after a violation. A grant of this many credits is always accepted by
 * lra_granted() (same thread, no K-frame in between). */
uint32_t lra_grantable(const lra_t *a, uint32_t space, uint32_t max_peer_credits);

/* Feed one incoming HCI ACL packet (4-byte header + data), before BTstack processes it. */
lra_pdu_t lra_on_hci_acl_in(lra_t *a, const uint8_t *packet, uint16_t size);

/* The caller received an SDU of len bytes (L2CAP_DATA_PACKET): pops the oldest completed SDU
 * record (OK / LEN_MISMATCH), which releases its bytes from the reservation; NONE_PENDING pops
 * and releases nothing. out (optional) describes the record (or the delivered SDU). */
lra_take_t lra_take_sdu(lra_t *a, uint16_t len, lra_sdu_info_t *out);

uint32_t lra_peer_credits(const lra_t *a);
/* Bytes that may still have to fit into the caller's receive space (header comment);
 * saturates at UINT32_MAX. */
uint32_t lra_reserved_bytes(const lra_t *a);
void lra_get_stats(const lra_t *a, lra_stats_t *out);
const char *lra_violation_name(lra_violation_t v);

#ifdef __cplusplus
}
#endif

#endif /* LE_RX_ACCT_H */
