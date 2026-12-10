/* le_rx_acct tests: HCI ACL reassembly + LE CBM K-frame accounting mirrored from BTstack. */
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "le_rx_acct.h"
#include "test_util.h"

#define H 0x0040u       /* tracked connection handle */
#define CID 0x0041u     /* tracked local CID */
#define MPS 247u
#define MTU 492u

static uint8_t s_pkt[2100];

/* HCI ACL packet: handle | PB << 12 (| BC 0), length, data. */
static lra_pdu_t feed_acl(lra_t *a, uint16_t handle, uint8_t pb, const uint8_t *data, uint16_t len)
{
    s_pkt[0] = (uint8_t)(handle & 0xffu);
    s_pkt[1] = (uint8_t)(((handle >> 8) & 0x0fu) | (uint8_t)(pb << 4));
    s_pkt[2] = (uint8_t)(len & 0xffu);
    s_pkt[3] = (uint8_t)(len >> 8);
    if (len > 0u) {
        memcpy(s_pkt + 4, data, len);
    }
    return lra_on_hci_acl_in(a, s_pkt, (uint16_t)(len + 4u));
}

/* L2CAP PDU (basic header + payload) into out; returns its size. */
static uint16_t mk_l2cap(uint8_t *out, uint16_t l2cap_len, uint16_t cid, const uint8_t *payload, uint16_t plen)
{
    out[0] = (uint8_t)(l2cap_len & 0xffu);
    out[1] = (uint8_t)(l2cap_len >> 8);
    out[2] = (uint8_t)(cid & 0xffu);
    out[3] = (uint8_t)(cid >> 8);
    if (plen > 0u) {
        memcpy(out + 4, payload, plen);
    }
    return (uint16_t)(plen + 4u);
}

/* K-frame payload: [SDU length if first] + data_len filler bytes. Returns payload length. */
static uint16_t mk_kframe_payload(uint8_t *out, bool first, uint16_t sdu_len, uint16_t data_len)
{
    uint16_t n = 0;
    if (first) {
        out[n++] = (uint8_t)(sdu_len & 0xffu);
        out[n++] = (uint8_t)(sdu_len >> 8);
    }
    for (uint16_t i = 0; i < data_len; i++) {
        out[n++] = (uint8_t)(0xa5u ^ i);
    }
    return n;
}

/* One K-frame on cid in a single HCI ACL packet of the tracked handle. */
static lra_pdu_t kf(lra_t *a, uint16_t cid, bool first, uint16_t sdu_len, uint16_t data_len)
{
    uint8_t payload[1100], l2[1100];
    uint16_t plen = mk_kframe_payload(payload, first, sdu_len, data_len);
    uint16_t n = mk_l2cap(l2, plen, cid, payload, plen);
    return feed_acl(a, H, 0x02, l2, n);
}

/* SDU of len bytes split into K-frames carrying data[i] SDU bytes each (first one adds the length). */
static lra_pdu_t send_sdu(lra_t *a, uint16_t len, const uint16_t *data, int n)
{
    lra_pdu_t r = LRA_PDU_IGNORED;
    for (int i = 0; i < n; i++) {
        r = kf(a, CID, i == 0, len, data[i]);
    }
    return r;
}

static void open_std(lra_t *a, uint32_t credits)
{
    lra_reset(a);
    lra_open(a, H, CID, MPS, MTU, credits);
}

static lra_stats_t stats(const lra_t *a)
{
    lra_stats_t s;
    lra_get_stats(a, &s);
    return s;
}

static uint32_t lra_stats_peek_violations(const lra_t *a)
{
    lra_stats_t s;
    lra_get_stats(a, &s);
    return s.violations;
}

static void test_minimal_segmentation(void)
{
    lra_t a;
    lra_sdu_info_t info;
    open_std(&a, 10);
    CHECK_EQ(lra_peer_credits(&a), 10);
    CHECK_EQ(lra_reserved_bytes(&a), 10 * MPS);
    CHECK_EQ(kf(&a, CID, true, 492, 245), LRA_PDU_KFRAME);
    CHECK_EQ(lra_peer_credits(&a), 9);
    CHECK_EQ(lra_reserved_bytes(&a), 9 * MPS + 245);  /* data bytes so far, not the SDU length */
    CHECK_EQ(stats(&a).cur_kframes, 1);
    CHECK_EQ(stats(&a).cur_sdu_len, 492);
    CHECK_EQ(stats(&a).cur_sdu_pos, 245);
    CHECK(stats(&a).cur_in_sdu);
    CHECK_EQ(kf(&a, CID, false, 0, 247), LRA_PDU_SDU_COMPLETE);
    CHECK_EQ(lra_peer_credits(&a), 8);
    CHECK_EQ(lra_reserved_bytes(&a), 8 * MPS + 492);
    CHECK_EQ(stats(&a).pending, 1);
    CHECK_EQ(stats(&a).pending_bytes, 492);
    CHECK(!stats(&a).cur_in_sdu);
    CHECK_EQ(lra_take_sdu(&a, 492, &info), LRA_TAKE_OK);
    CHECK_EQ(info.len, 492);
    CHECK_EQ(info.kframes, 2);
    CHECK_EQ(info.estimate, 2);
    CHECK_EQ(info.n_sizes, 2);
    CHECK_EQ(info.kframe_payload[0], 247);
    CHECK_EQ(info.kframe_payload[1], 247);
    CHECK_EQ(lra_reserved_bytes(&a), 8 * MPS);
    CHECK_EQ(stats(&a).pending_bytes, 0);

    CHECK_EQ(kf(&a, CID, true, 100, 100), LRA_PDU_SDU_COMPLETE);
    CHECK_EQ(lra_take_sdu(&a, 100, &info), LRA_TAKE_OK);
    CHECK_EQ(info.kframes, 1);
    CHECK_EQ(info.estimate, 1);
    CHECK_EQ(info.kframe_payload[0], 102);
    CHECK_EQ(lra_peer_credits(&a), 7);
    CHECK_EQ(lra_reserved_bytes(&a), 7 * MPS);
    lra_stats_t s = stats(&a);
    CHECK_EQ(s.reserved_bytes, 7 * MPS);
    CHECK_EQ(s.sdus, 2);
    CHECK_EQ(s.kframes, 3);
    CHECK_EQ(s.mismatches, 0);
    CHECK_EQ(s.violations, 0);
    CHECK_EQ(s.pending, 0);
    CHECK_EQ(s.hci_ignored, 0);
    CHECK_EQ(s.hci_garbled, 0);
}

static void test_finer_segmentation(void)
{
    lra_t a;
    lra_sdu_info_t info;
    static const uint16_t split[] = {200, 200, 92};
    open_std(&a, 10);
    CHECK_EQ(send_sdu(&a, 492, split, 3), LRA_PDU_SDU_COMPLETE);
    CHECK_EQ(lra_peer_credits(&a), 7);
    CHECK_EQ(lra_reserved_bytes(&a), 7 * MPS + 492);
    CHECK_EQ(lra_take_sdu(&a, 492, &info), LRA_TAKE_OK);
    CHECK_EQ(info.kframes, 3);
    CHECK_EQ(info.estimate, 2);
    CHECK_EQ(info.n_sizes, 3);
    CHECK_EQ(info.kframe_payload[0], 202);
    CHECK_EQ(info.kframe_payload[1], 200);
    CHECK_EQ(info.kframe_payload[2], 92);
    CHECK_EQ(stats(&a).mismatches, 1);
    CHECK_EQ(lra_peer_credits(&a), 7);
    CHECK_EQ(lra_reserved_bytes(&a), 7 * MPS);
    /* 245-byte SDU in two pieces: estimate 1, used 2 */
    static const uint16_t split2[] = {100, 145};
    CHECK_EQ(send_sdu(&a, 245, split2, 2), LRA_PDU_SDU_COMPLETE);
    CHECK_EQ(lra_take_sdu(&a, 245, &info), LRA_TAKE_OK);
    CHECK_EQ(info.kframes, 2);
    CHECK_EQ(info.estimate, 1);
    CHECK_EQ(stats(&a).mismatches, 2);
    CHECK_EQ(lra_peer_credits(&a), 5);
    CHECK_EQ(lra_reserved_bytes(&a), 5 * MPS);
    /* 6 K-frames, only 4 sizes kept */
    static const uint16_t split6[] = {10, 10, 10, 10, 10, 10};
    CHECK_EQ(send_sdu(&a, 60, split6, 6), LRA_PDU_VIOLATION);
    /* only 5 credits: the 6th K-frame is a NO_CREDIT violation */
    CHECK_EQ(stats(&a).last_violation, LRA_V_NO_CREDIT);
    CHECK_EQ(lra_peer_credits(&a), 0);
    CHECK_EQ(stats(&a).cur_kframes, 5);
    CHECK_EQ(stats(&a).cur_sdu_pos, 50);
    CHECK_EQ(lra_reserved_bytes(&a), 50);
    CHECK_EQ(lra_grantable(&a, 100000, 512), 0);    /* never after a violation */
}

static void test_lenient_first_kframe(void)
{
    lra_t a;
    lra_sdu_info_t info;
    open_std(&a, 4);
    /* 2-byte length + 247 data bytes = 249-byte K-frame: BTstack checks only the data against MPS */
    CHECK_EQ(kf(&a, CID, true, 247, 247), LRA_PDU_SDU_COMPLETE);
    CHECK_EQ(lra_take_sdu(&a, 247, &info), LRA_TAKE_OK);
    CHECK_EQ(info.kframes, 1);
    CHECK_EQ(info.estimate, 2);
    CHECK_EQ(info.kframe_payload[0], 249);
    CHECK_EQ(stats(&a).mismatches, 1);
    CHECK_EQ(lra_peer_credits(&a), 3);
    CHECK_EQ(lra_reserved_bytes(&a), 3 * MPS);
    /* 492 = 2 + 247 then 245 */
    static const uint16_t split[] = {247, 245};
    CHECK_EQ(send_sdu(&a, 492, split, 2), LRA_PDU_SDU_COMPLETE);
    CHECK_EQ(lra_take_sdu(&a, 492, &info), LRA_TAKE_OK);
    CHECK_EQ(info.kframes, 2);
    CHECK_EQ(stats(&a).violations, 0);
}

static void test_hci_fragmentation(void)
{
    lra_t a;
    lra_sdu_info_t info;
    uint8_t payload[600], l2[600];
    open_std(&a, 10);

    /* K-frame 1 of a 300-byte SDU: payload 2 + 245 = 247 bytes, split 5 / 1 / 100 / 145 */
    uint16_t plen = mk_kframe_payload(payload, true, 300, 245);
    uint16_t n = mk_l2cap(l2, plen, CID, payload, plen);
    CHECK_EQ(n, 251);
    CHECK_EQ(feed_acl(&a, H, 0x02, l2, 5), LRA_PDU_FRAGMENT);     /* header + low byte of SDU len */
    CHECK_EQ(lra_peer_credits(&a), 10);
    CHECK_EQ(feed_acl(&a, H, 0x01, l2 + 5, 1), LRA_PDU_FRAGMENT); /* high byte of SDU len */
    CHECK_EQ(feed_acl(&a, H, 0x01, l2 + 6, 100), LRA_PDU_FRAGMENT);
    CHECK_EQ(feed_acl(&a, H, 0x01, l2 + 106, 145), LRA_PDU_KFRAME);
    CHECK_EQ(lra_peer_credits(&a), 9);
    CHECK_EQ(stats(&a).cur_sdu_len, 300);
    CHECK_EQ(stats(&a).cur_sdu_pos, 245);

    /* K-frame 2: 55 bytes, first fragment carries only the L2CAP header (4 bytes) */
    plen = mk_kframe_payload(payload, false, 0, 55);
    n = mk_l2cap(l2, plen, CID, payload, plen);
    CHECK_EQ(feed_acl(&a, H, 0x02, l2, 4), LRA_PDU_FRAGMENT);
    CHECK_EQ(feed_acl(&a, H, 0x01, l2 + 4, (uint16_t)(n - 4)), LRA_PDU_SDU_COMPLETE);
    CHECK_EQ(lra_take_sdu(&a, 300, &info), LRA_TAKE_OK);
    CHECK_EQ(info.kframes, 2);
    CHECK_EQ(info.kframe_payload[0], 247);
    CHECK_EQ(info.kframe_payload[1], 55);

    /* first fragment of 4 bytes, SDU length split 1 + 1 across two continuations */
    plen = mk_kframe_payload(payload, true, 0x0102, 20);
    n = mk_l2cap(l2, plen, CID, payload, plen);
    CHECK_EQ(feed_acl(&a, H, 0x02, l2, 4), LRA_PDU_FRAGMENT);
    CHECK_EQ(feed_acl(&a, H, 0x01, l2 + 4, 1), LRA_PDU_FRAGMENT);
    CHECK_EQ(feed_acl(&a, H, 0x01, l2 + 5, 1), LRA_PDU_FRAGMENT);
    CHECK_EQ(feed_acl(&a, H, 0x01, l2 + 6, (uint16_t)(n - 6)), LRA_PDU_KFRAME);
    CHECK_EQ(stats(&a).cur_sdu_len, 0x0102);
    CHECK_EQ(stats(&a).cur_sdu_pos, 20);

    /* last continuation overshoots the L2CAP length: BTstack emits all received bytes, so the
     * K-frame is longer than its L2CAP length says (here 10 + 5 extra = 15 data bytes) */
    plen = mk_kframe_payload(payload, false, 0, 15);
    n = mk_l2cap(l2, 10, CID, payload, plen);
    CHECK_EQ(feed_acl(&a, H, 0x02, l2, 8), LRA_PDU_FRAGMENT);
    CHECK_EQ(feed_acl(&a, H, 0x01, l2 + 8, (uint16_t)(n - 8)), LRA_PDU_KFRAME);
    CHECK_EQ(stats(&a).cur_sdu_pos, 35);

    /* single ACL packet longer than the L2CAP PDU: the extra bytes are cut (size = len + 8) */
    plen = mk_kframe_payload(payload, false, 0, 30);
    n = mk_l2cap(l2, 10, CID, payload, plen);
    CHECK_EQ(feed_acl(&a, H, 0x02, l2, n), LRA_PDU_KFRAME);
    CHECK_EQ(stats(&a).cur_sdu_pos, 45);
    CHECK_EQ(stats(&a).hci_garbled, 0);
    CHECK_EQ(lra_peer_credits(&a), 5);
}

static void test_ignored_packets(void)
{
    lra_t a;
    uint8_t payload[600], l2[600];
    lra_reset(&a);
    /* no channel */
    CHECK_EQ(kf(&a, CID, true, 10, 10), LRA_PDU_IGNORED);
    CHECK_EQ(stats(&a).hci_ignored, 0);
    CHECK_EQ(stats(&a).kframes, 0);
    CHECK(!lra_granted(&a, 5));
    CHECK_EQ(lra_peer_credits(&a), 0);

    open_std(&a, 10);
    /* fixed channels and other dynamic CIDs on the tracked handle */
    CHECK_EQ(kf(&a, 0x0004, true, 10, 10), LRA_PDU_IGNORED);
    CHECK_EQ(kf(&a, 0x0005, true, 10, 10), LRA_PDU_IGNORED);
    CHECK_EQ(kf(&a, 0x0006, true, 10, 10), LRA_PDU_IGNORED);
    CHECK_EQ(kf(&a, 0x0042, true, 10, 10), LRA_PDU_IGNORED);
    CHECK_EQ(stats(&a).hci_ignored, 4);
    CHECK_EQ(lra_peer_credits(&a), 10);

    /* start a fragmented K-frame, interleave another handle (own reassembly state), PB 0x00 and
     * 0x03 (dropped, state untouched), a wrong-size packet; then finish it */
    uint16_t plen = mk_kframe_payload(payload, true, 40, 40);
    uint16_t n = mk_l2cap(l2, plen, CID, payload, plen);
    CHECK_EQ(feed_acl(&a, H, 0x02, l2, 10), LRA_PDU_FRAGMENT);
    CHECK_EQ(feed_acl(&a, 0x0041, 0x02, l2, n), LRA_PDU_IGNORED);
    CHECK_EQ(feed_acl(&a, 0x0041, 0x01, l2, 3), LRA_PDU_IGNORED);
    CHECK_EQ(feed_acl(&a, H, 0x00, l2 + 10, 5), LRA_PDU_IGNORED);
    CHECK_EQ(feed_acl(&a, H, 0x03, l2 + 10, 5), LRA_PDU_IGNORED);
    s_pkt[0] = (uint8_t)H;
    s_pkt[1] = 0x10;
    s_pkt[2] = 5;
    s_pkt[3] = 0;
    CHECK_EQ(lra_on_hci_acl_in(&a, s_pkt, 8), LRA_PDU_IGNORED);  /* length 5 but size 8 */
    CHECK_EQ(lra_on_hci_acl_in(&a, s_pkt, 3), LRA_PDU_IGNORED);  /* shorter than the header */
    CHECK_EQ(lra_on_hci_acl_in(&a, NULL, 0), LRA_PDU_IGNORED);
    CHECK_EQ(feed_acl(&a, H, 0x01, l2 + 10, (uint16_t)(n - 10)), LRA_PDU_SDU_COMPLETE);
    CHECK_EQ(lra_take_sdu(&a, 40, NULL), LRA_TAKE_OK);
    lra_stats_t s = stats(&a);
    CHECK_EQ(s.hci_ignored, 6);
    CHECK_EQ(s.hci_garbled, 5);
    CHECK_EQ(lra_peer_credits(&a), 9);

    /* continuation without a first fragment */
    CHECK_EQ(feed_acl(&a, H, 0x01, l2, 10), LRA_PDU_IGNORED);
    /* first fragment shorter than the L2CAP header: dropped (and resets the reassembly) */
    CHECK_EQ(feed_acl(&a, H, 0x02, l2, 10), LRA_PDU_FRAGMENT);
    CHECK_EQ(feed_acl(&a, H, 0x02, l2, 3), LRA_PDU_IGNORED);
    CHECK_EQ(feed_acl(&a, H, 0x01, l2 + 10, (uint16_t)(n - 10)), LRA_PDU_IGNORED);
    CHECK_EQ(stats(&a).hci_garbled, 8);

    /* new first fragment while one is unfinished: the stale PDU is dropped, never counted */
    CHECK_EQ(feed_acl(&a, H, 0x02, l2, 10), LRA_PDU_FRAGMENT);
    CHECK_EQ(kf(&a, CID, true, 5, 5), LRA_PDU_SDU_COMPLETE);
    CHECK_EQ(feed_acl(&a, H, 0x01, l2 + 10, (uint16_t)(n - 10)), LRA_PDU_IGNORED); /* no start */
    CHECK_EQ(lra_take_sdu(&a, 5, NULL), LRA_TAKE_OK);
    CHECK_EQ(lra_peer_credits(&a), 8);
    CHECK_EQ(stats(&a).sdus, 2);

    /* an ATT PDU in fragments followed by ours: ATT completes and is ignored */
    plen = mk_kframe_payload(payload, false, 0, 30);
    n = mk_l2cap(l2, plen, 0x0004, payload, plen);
    CHECK_EQ(feed_acl(&a, H, 0x02, l2, 6), LRA_PDU_FRAGMENT);
    CHECK_EQ(feed_acl(&a, H, 0x01, l2 + 6, (uint16_t)(n - 6)), LRA_PDU_IGNORED);
    CHECK_EQ(lra_peer_credits(&a), 8);
}

static void test_reassembly_limits(void)
{
    lra_t a;
    static uint8_t l2[2100];
    memset(l2, 0x11, sizeof(l2));
    open_std(&a, 10);
    /* L2CAP length 1100 (> HCI_ACL_PAYLOAD_SIZE 1021): a 1000-byte first fragment is stored
     * (<= HCI_ACL_BUFFER_SIZE 1025), then a continuation that would exceed 4 + 1025 resets */
    l2[0] = (uint8_t)(1100 & 0xff);
    l2[1] = (uint8_t)(1100 >> 8);
    l2[2] = (uint8_t)CID;
    l2[3] = 0;
    CHECK_EQ(feed_acl(&a, H, 0x02, l2, 1000), LRA_PDU_FRAGMENT);
    CHECK_EQ(feed_acl(&a, H, 0x01, l2, 25), LRA_PDU_FRAGMENT);   /* pos 1029: exactly the limit */
    CHECK_EQ(feed_acl(&a, H, 0x01, l2, 1), LRA_PDU_IGNORED);     /* 1030 > 1029: reset */
    CHECK_EQ(feed_acl(&a, H, 0x01, l2, 1), LRA_PDU_IGNORED);     /* no start any more */
    CHECK_EQ(stats(&a).hci_garbled, 2);
    /* incomplete first fragment larger than HCI_ACL_BUFFER_SIZE: dropped */
    l2[0] = (uint8_t)(2000 & 0xff);
    l2[1] = (uint8_t)(2000 >> 8);
    CHECK_EQ(feed_acl(&a, H, 0x02, l2, 1026), LRA_PDU_IGNORED);
    CHECK_EQ(feed_acl(&a, H, 0x01, l2, 1), LRA_PDU_IGNORED);
    CHECK_EQ(stats(&a).hci_garbled, 4);
    CHECK_EQ(lra_peer_credits(&a), 10);
    /* a complete 1100-byte single ACL packet is forwarded (no buffer needed): K-frame too long */
    l2[0] = (uint8_t)(1096 & 0xff);
    l2[1] = (uint8_t)(1096 >> 8);
    l2[4] = 10;
    l2[5] = 0;
    CHECK_EQ(feed_acl(&a, H, 0x02, l2, 1100), LRA_PDU_VIOLATION);
    CHECK_EQ(stats(&a).last_violation, LRA_V_KFRAME_TOO_LONG);
}

static void test_empty_and_zero_length(void)
{
    lra_t a;
    lra_sdu_info_t info;
    open_std(&a, 1);
    /* empty PDU: ignored before the credit check */
    CHECK_EQ(kf(&a, CID, false, 0, 0), LRA_PDU_EMPTY);
    CHECK_EQ(lra_peer_credits(&a), 1);
    /* zero-length SDU: one K-frame with just the length, delivered */
    CHECK_EQ(kf(&a, CID, true, 0, 0), LRA_PDU_SDU_COMPLETE);
    CHECK_EQ(lra_peer_credits(&a), 0);
    CHECK_EQ(kf(&a, CID, false, 0, 0), LRA_PDU_EMPTY);          /* even with no credit left */
    CHECK_EQ(stats(&a).empty_pdus, 2);
    CHECK_EQ(stats(&a).violations, 0);
    CHECK_EQ(lra_take_sdu(&a, 0, &info), LRA_TAKE_OK);
    CHECK_EQ(info.len, 0);
    CHECK_EQ(info.kframes, 1);
    CHECK_EQ(info.estimate, 1);
    CHECK_EQ(lra_reserved_bytes(&a), 0);

    /* empty PDU in the middle of an SDU does not change it */
    CHECK(lra_granted(&a, 5));
    CHECK_EQ(kf(&a, CID, true, 20, 10), LRA_PDU_KFRAME);
    CHECK_EQ(kf(&a, CID, false, 0, 0), LRA_PDU_EMPTY);
    CHECK_EQ(kf(&a, CID, false, 0, 10), LRA_PDU_SDU_COMPLETE);
    CHECK_EQ(lra_take_sdu(&a, 20, &info), LRA_TAKE_OK);
    CHECK_EQ(info.kframes, 2);

    /* zero-length SDU with data: receive_sdu_len 0 -> overrun; the next K-frame is a first one */
    CHECK_EQ(kf(&a, CID, true, 0, 3), LRA_PDU_VIOLATION);
    CHECK_EQ(stats(&a).last_violation, LRA_V_SDU_OVERRUN);
    CHECK(!stats(&a).cur_in_sdu);
    CHECK_EQ(kf(&a, CID, true, 4, 4), LRA_PDU_SDU_COMPLETE);
    CHECK_EQ(lra_take_sdu(&a, 4, &info), LRA_TAKE_OK);
    CHECK_EQ(info.kframes, 2);   /* the violating K-frame is attributed to this SDU */
    CHECK_EQ(lra_peer_credits(&a), 1);
    CHECK_EQ(lra_reserved_bytes(&a), MPS);
}

static void test_short_first(void)
{
    lra_t a;
    lra_sdu_info_t info;
    uint8_t one = 7, l2[16];
    open_std(&a, 4);
    uint16_t n = mk_l2cap(l2, 1, CID, &one, 1);
    CHECK_EQ(feed_acl(&a, H, 0x02, l2, n), LRA_PDU_KFRAME);   /* credit consumed, nothing else */
    CHECK_EQ(lra_peer_credits(&a), 3);
    CHECK_EQ(stats(&a).short_first, 1);
    CHECK(!stats(&a).cur_in_sdu);
    CHECK_EQ(stats(&a).cur_kframes, 1);
    CHECK_EQ(kf(&a, CID, true, 100, 100), LRA_PDU_SDU_COMPLETE);
    CHECK_EQ(lra_take_sdu(&a, 100, &info), LRA_TAKE_OK);
    CHECK_EQ(info.kframes, 2);
    CHECK_EQ(info.n_sizes, 2);
    CHECK_EQ(info.kframe_payload[0], 1);
    CHECK_EQ(info.kframe_payload[1], 102);
    CHECK_EQ(lra_reserved_bytes(&a), 2 * MPS);
    CHECK_EQ(stats(&a).violations, 0);
}

static void test_violation_no_credit(void)
{
    lra_t a;
    open_std(&a, 1);
    CHECK_EQ(kf(&a, CID, true, 10, 10), LRA_PDU_SDU_COMPLETE);
    CHECK_EQ(kf(&a, CID, true, 10, 10), LRA_PDU_VIOLATION);
    lra_stats_t s = stats(&a);
    CHECK_EQ(s.last_violation, LRA_V_NO_CREDIT);
    CHECK_EQ(s.kframes, 1);
    CHECK(s.violated);
    CHECK(!s.cur_in_sdu);
    /* the channel is no longer OPEN: BTstack never sends later grants */
    CHECK(!lra_granted(&a, 5));
    CHECK_EQ(stats(&a).grants_ignored, 5);
    CHECK_EQ(kf(&a, CID, true, 10, 10), LRA_PDU_VIOLATION);
    CHECK_EQ(stats(&a).violations, 2);
    CHECK_EQ(lra_peer_credits(&a), 0);
    CHECK_EQ(lra_take_sdu(&a, 10, NULL), LRA_TAKE_OK);
    CHECK_EQ(lra_reserved_bytes(&a), 0);
}

static void test_violation_sdu_too_long(void)
{
    lra_t a;
    lra_sdu_info_t info;
    open_std(&a, 5);
    CHECK_EQ(kf(&a, CID, true, 493, 245), LRA_PDU_VIOLATION);
    lra_stats_t s = stats(&a);
    CHECK_EQ(s.last_violation, LRA_V_SDU_TOO_LONG);
    CHECK_EQ(s.kframes, 1);            /* credit consumed before the check */
    CHECK(!s.cur_in_sdu);              /* receive_sdu_len stays 0 */
    CHECK_EQ(lra_peer_credits(&a), 4);
    /* BTstack keeps processing PDUs on the channel (no state check in the LE path) */
    CHECK_EQ(kf(&a, CID, true, 10, 10), LRA_PDU_SDU_COMPLETE);
    CHECK_EQ(lra_take_sdu(&a, 10, &info), LRA_TAKE_OK);
    CHECK_EQ(info.kframes, 2);
    CHECK(!lra_granted(&a, 1));
    CHECK_EQ(lra_peer_credits(&a), 3);
    CHECK_EQ(lra_reserved_bytes(&a), 3 * MPS);
    /* MTU itself is fine */
    open_std(&a, 5);
    static const uint16_t split[] = {245, 247};
    CHECK_EQ(send_sdu(&a, 492, split, 2), LRA_PDU_SDU_COMPLETE);
    CHECK_EQ(stats(&a).violations, 0);
}

static void test_violation_kframe_too_long(void)
{
    lra_t a;
    lra_sdu_info_t info;
    /* first K-frame: data 248 > MPS; the SDU length is already stored */
    open_std(&a, 5);
    CHECK_EQ(kf(&a, CID, true, 300, 248), LRA_PDU_VIOLATION);
    lra_stats_t s = stats(&a);
    CHECK_EQ(s.last_violation, LRA_V_KFRAME_TOO_LONG);
    CHECK(s.cur_in_sdu);
    CHECK_EQ(s.cur_sdu_len, 300);
    CHECK_EQ(s.cur_sdu_pos, 0);
    CHECK_EQ(s.kframes, 1);
    /* next K-frames continue that SDU */
    CHECK_EQ(kf(&a, CID, false, 0, 247), LRA_PDU_KFRAME);
    CHECK_EQ(kf(&a, CID, false, 0, 53), LRA_PDU_SDU_COMPLETE);
    CHECK_EQ(lra_take_sdu(&a, 300, &info), LRA_TAKE_OK);
    CHECK_EQ(info.kframes, 3);
    CHECK_EQ(lra_peer_credits(&a), 2);

    /* continuation K-frame of 248 */
    open_std(&a, 5);
    CHECK_EQ(kf(&a, CID, true, 492, 245), LRA_PDU_KFRAME);
    CHECK_EQ(kf(&a, CID, false, 0, 248), LRA_PDU_VIOLATION);
    CHECK_EQ(stats(&a).last_violation, LRA_V_KFRAME_TOO_LONG);
    CHECK_EQ(stats(&a).cur_sdu_pos, 245);
    CHECK_EQ(stats(&a).cur_kframes, 2);
    CHECK_EQ(lra_peer_credits(&a), 3);
}

static void test_violation_sdu_overrun(void)
{
    lra_t a;
    lra_sdu_info_t info;
    open_std(&a, 5);
    CHECK_EQ(kf(&a, CID, true, 100, 50), LRA_PDU_KFRAME);
    CHECK_EQ(kf(&a, CID, false, 0, 60), LRA_PDU_VIOLATION);
    lra_stats_t s = stats(&a);
    CHECK_EQ(s.last_violation, LRA_V_SDU_OVERRUN);
    CHECK_EQ(s.cur_sdu_pos, 50);       /* nothing copied */
    CHECK_EQ(s.kframes, 2);
    CHECK_EQ(kf(&a, CID, false, 0, 50), LRA_PDU_SDU_COMPLETE);
    CHECK_EQ(lra_take_sdu(&a, 100, &info), LRA_TAKE_OK);
    CHECK_EQ(info.kframes, 3);
    CHECK_EQ(lra_peer_credits(&a), 2);
    CHECK_EQ(lra_reserved_bytes(&a), 2 * MPS);
    CHECK_EQ(stats(&a).violations, 1);
    CHECK_EQ(strcmp(lra_violation_name(LRA_V_SDU_OVERRUN), "sdu_overrun"), 0);
    CHECK_EQ(strcmp(lra_violation_name(LRA_V_NO_CREDIT), "no_credit"), 0);
    CHECK_EQ(strcmp(lra_violation_name(LRA_V_SDU_TOO_LONG), "sdu_too_long"), 0);
    CHECK_EQ(strcmp(lra_violation_name(LRA_V_KFRAME_TOO_LONG), "kframe_too_long"), 0);
    CHECK_EQ(strcmp(lra_violation_name(LRA_V_NONE), "none"), 0);
    CHECK_EQ(strcmp(lra_violation_name((lra_violation_t)99), "?"), 0);
}

static void test_fifo_and_take(void)
{
    lra_t a;
    lra_sdu_info_t info;
    static const uint16_t two[] = {100, 100};
    open_std(&a, 30);
    /* 5 SDUs without take: 10, 200 (2 K-frames), 30, 40, 50 */
    CHECK_EQ(kf(&a, CID, true, 10, 10), LRA_PDU_SDU_COMPLETE);
    CHECK_EQ(send_sdu(&a, 200, two, 2), LRA_PDU_SDU_COMPLETE);
    CHECK_EQ(kf(&a, CID, true, 30, 30), LRA_PDU_SDU_COMPLETE);
    CHECK_EQ(kf(&a, CID, true, 40, 40), LRA_PDU_SDU_COMPLETE);
    CHECK_EQ(stats(&a).fifo_overflows, 0);
    CHECK_EQ(kf(&a, CID, true, 50, 50), LRA_PDU_SDU_COMPLETE);
    CHECK_EQ(stats(&a).fifo_overflows, 1);
    CHECK_EQ(stats(&a).pending, 4);
    CHECK_EQ(lra_peer_credits(&a), 24);
    /* the dropped record's 10 bytes stay reserved for good */
    CHECK_EQ(lra_reserved_bytes(&a), 24 * MPS + 200 + 30 + 40 + 50 + 10);
    CHECK_EQ(stats(&a).pending_bytes, 320);
    CHECK_EQ(stats(&a).orphan_bytes, 10);
    /* oldest (10) was dropped */
    CHECK_EQ(lra_take_sdu(&a, 200, &info), LRA_TAKE_OK);
    CHECK_EQ(info.kframes, 2);
    CHECK_EQ(lra_take_sdu(&a, 30, NULL), LRA_TAKE_OK);
    CHECK_EQ(lra_take_sdu(&a, 40, NULL), LRA_TAKE_OK);
    CHECK_EQ(lra_take_sdu(&a, 50, NULL), LRA_TAKE_OK);
    CHECK_EQ(lra_reserved_bytes(&a), 24 * MPS + 10);
    CHECK_EQ(stats(&a).pending, 0);
    CHECK_EQ(stats(&a).pending_bytes, 0);
    /* none pending: nothing released */
    CHECK_EQ(lra_take_sdu(&a, 300, &info), LRA_TAKE_NONE_PENDING);
    CHECK_EQ(info.len, 300);
    CHECK_EQ(info.estimate, 2);
    CHECK_EQ(info.kframes, 0);
    CHECK_EQ(lra_reserved_bytes(&a), 24 * MPS + 10);
    CHECK_EQ(lra_take_sdu(&a, 10, &info), LRA_TAKE_NONE_PENDING);
    CHECK_EQ(lra_reserved_bytes(&a), 24 * MPS + 10);
    CHECK_EQ(stats(&a).take_none_pending, 2);

    /* length mismatch: the record is popped (its bytes released) anyway */
    CHECK_EQ(send_sdu(&a, 200, two, 2), LRA_PDU_SDU_COMPLETE);
    CHECK_EQ(lra_reserved_bytes(&a), 22 * MPS + 200 + 10);
    CHECK_EQ(lra_take_sdu(&a, 199, &info), LRA_TAKE_LEN_MISMATCH);
    CHECK_EQ(info.len, 200);
    CHECK_EQ(info.kframes, 2);
    CHECK_EQ(stats(&a).take_len_mismatch, 1);
    CHECK_EQ(lra_reserved_bytes(&a), 22 * MPS + 10);
    CHECK_EQ(lra_peer_credits(&a), 22);

    /* none pending while an SDU is in progress: its received bytes stay reserved; the record
     * completed later is popped normally */
    CHECK_EQ(kf(&a, CID, true, 300, 100), LRA_PDU_KFRAME);
    CHECK_EQ(lra_reserved_bytes(&a), 21 * MPS + 100 + 10);
    CHECK_EQ(lra_take_sdu(&a, 5, &info), LRA_TAKE_NONE_PENDING);
    CHECK_EQ(info.kframes, 0);
    CHECK_EQ(lra_reserved_bytes(&a), 21 * MPS + 100 + 10);
    CHECK_EQ(kf(&a, CID, false, 0, 200), LRA_PDU_SDU_COMPLETE);
    CHECK_EQ(lra_reserved_bytes(&a), 20 * MPS + 300 + 10);
    CHECK_EQ(lra_take_sdu(&a, 300, &info), LRA_TAKE_OK);
    CHECK_EQ(info.kframes, 2);
    lra_stats_t s = stats(&a);
    CHECK_EQ(s.pending, 0);
    CHECK_EQ(s.reserved_bytes, 20 * MPS + 10);
}

static void test_long_sequence(void)
{
    lra_t a;
    lra_sdu_info_t info;
    uint32_t rng = 12345;
    uint32_t consumed = 0, granted = 20;
    open_std(&a, 20);
    for (int i = 0; i < 3000; i++) {
        rng = rng * 1103515245u + 12345u;
        uint16_t len = (uint16_t)((rng >> 8) % (MTU + 1u));
        /* random segmentation: first K-frame carries 0..min(len, MPS) data, the rest 1..MPS */
        uint16_t left = len, pieces[600];
        int n = 0;
        rng = rng * 1103515245u + 12345u;
        uint16_t first = (uint16_t)((rng >> 8) % ((left < MPS ? left : MPS) + 1u));
        if (len > 0 && first == 0 && (rng & 1u)) {
            first = 1;
        }
        pieces[n++] = first;
        left = (uint16_t)(left - first);
        while (left > 0) {
            rng = rng * 1103515245u + 12345u;
            uint16_t p = (uint16_t)(1u + (rng >> 8) % MPS);
            if (p > left) {
                p = left;
            }
            pieces[n++] = p;
            left = (uint16_t)(left - p);
        }
        /* make sure the peer has enough credits (grant before sending, as the module would) */
        while (lra_peer_credits(&a) < (uint32_t)n) {
            CHECK(lra_granted(&a, 3));
            granted += 3;
        }
        uint32_t pos = 0;
        for (int k = 0; k < n; k++) {
            uint32_t before = lra_reserved_bytes(&a);
            lra_pdu_t r = kf(&a, CID, k == 0, len, pieces[k]);
            CHECK_EQ(r, k == n - 1 ? LRA_PDU_SDU_COMPLETE : LRA_PDU_KFRAME);
            consumed++;
            pos += pieces[k];
            CHECK_EQ(lra_peer_credits(&a), granted - consumed);
            /* reserved = peer credits * MPS + SDU bytes received so far; a K-frame never raises it */
            CHECK_EQ(lra_reserved_bytes(&a), lra_peer_credits(&a) * MPS + pos);
            CHECK(lra_reserved_bytes(&a) <= before);
        }
        CHECK_EQ(lra_take_sdu(&a, len, &info), LRA_TAKE_OK);
        CHECK_EQ(info.kframes, n);
        CHECK_EQ(lra_reserved_bytes(&a), (granted - consumed) * MPS);
    }
    lra_stats_t s = stats(&a);
    CHECK_EQ(s.sdus, 3000);
    CHECK_EQ(s.kframes, consumed);
    CHECK_EQ(s.granted, granted);
    CHECK_EQ(s.violations, 0);
    CHECK_EQ(s.take_none_pending + s.take_len_mismatch + s.fifo_overflows, 0);
    CHECK(s.mismatches > 0);
}

static void test_reset_open_and_cap(void)
{
    lra_t a;
    open_std(&a, 2);
    CHECK_EQ(kf(&a, CID, true, 300, 100), LRA_PDU_KFRAME);
    CHECK_EQ(kf(&a, CID, true, 500, 100), LRA_PDU_KFRAME); /* a continuation: "500" is just data */
    CHECK_EQ(kf(&a, CID, true, 10, 10), LRA_PDU_VIOLATION);
    lra_reset(&a);
    lra_stats_t s = stats(&a);
    CHECK_EQ(s.granted, 0);
    CHECK_EQ(s.kframes, 0);
    CHECK_EQ(s.violations, 0);
    CHECK(!s.violated);
    CHECK(!s.cur_in_sdu);
    CHECK_EQ(s.pending, 0);
    /* reopen with a half-received fragment beforehand: reassembly state cleared */
    open_std(&a, 2);
    uint8_t payload[64], l2[64];
    uint16_t plen = mk_kframe_payload(payload, true, 10, 10);
    uint16_t n = mk_l2cap(l2, plen, CID, payload, plen);
    CHECK_EQ(feed_acl(&a, H, 0x02, l2, 6), LRA_PDU_FRAGMENT);
    lra_open(&a, H, CID, MPS, MTU, 2);
    CHECK_EQ(feed_acl(&a, H, 0x01, l2 + 6, (uint16_t)(n - 6)), LRA_PDU_IGNORED);
    CHECK_EQ(lra_peer_credits(&a), 2);
    CHECK_EQ(stats(&a).hci_garbled, 1);
    /* connection handle uses only 12 bits; a packet with the BC bits set still matches */
    s_pkt[0] = (uint8_t)H;
    s_pkt[1] = 0x20 | 0xc0;
    s_pkt[2] = (uint8_t)n;
    s_pkt[3] = 0;
    memcpy(s_pkt + 4, l2, n);
    CHECK_EQ(lra_on_hci_acl_in(&a, s_pkt, (uint16_t)(n + 4)), LRA_PDU_SDU_COMPLETE);

    /* 0xffff cap (l2cap.c:5477) */
    lra_open(&a, H, CID, MPS, MTU, 0xfffe);
    CHECK_EQ(lra_grantable(&a, 0xffffffffu, 0xffffffffu), 1);   /* 0xffff cap, not the space */
    CHECK(!lra_granted(&a, 2));
    CHECK(lra_granted(&a, 1));
    CHECK_EQ(lra_peer_credits(&a), 0xffff);
    CHECK_EQ(lra_grantable(&a, 0xffffffffu, 0xffffffffu), 0);
    CHECK_EQ(lra_reserved_bytes(&a), 0xffffu * MPS);
    CHECK(!lra_granted(&a, 1));
    CHECK_EQ(kf(&a, CID, true, 1, 1), LRA_PDU_SDU_COMPLETE);
    CHECK(lra_granted(&a, 1));
    CHECK_EQ(stats(&a).grants_ignored, 3);
    lra_open(&a, H, CID, MPS, MTU, 0x10000);
    CHECK_EQ(lra_peer_credits(&a), 0);
}

/* lra_grantable(): bytes reserved exactly, so an SDU split into more K-frames than
 * floor(space / MPS) still completes (the old whole-credit reservation could not). */
static void test_grantable(void)
{
    lra_t a;
    lra_reset(&a);
    CHECK_EQ(lra_grantable(&a, 10000, 512), 0);      /* no channel */
    open_std(&a, 0);
    CHECK_EQ(lra_grantable(&a, 0, 512), 0);
    CHECK_EQ(lra_grantable(&a, MPS - 1, 512), 0);
    CHECK_EQ(lra_grantable(&a, MPS, 512), 1);
    CHECK_EQ(lra_grantable(&a, 738, 512), 2);
    CHECK_EQ(lra_grantable(&a, 1536, 512), 6);
    CHECK_EQ(lra_grantable(&a, 1536, 4), 4);         /* max_peer_credits */
    CHECK_EQ(lra_grantable(&a, 1536, 0), 0);
    CHECK_EQ(lra_grantable(&a, 0xffffffffu, 0xffffffffu), 0xffffu); /* BTstack's 0xffff cap */

    /* space 738: a 492-byte SDU in three K-frames of 164 data bytes */
    const uint32_t space = 738;
    CHECK(lra_granted(&a, lra_grantable(&a, space, 512)));
    CHECK_EQ(lra_peer_credits(&a), 2);
    CHECK_EQ(kf(&a, CID, true, 492, 164), LRA_PDU_KFRAME);
    CHECK_EQ(lra_reserved_bytes(&a), MPS + 164);
    CHECK_EQ(lra_grantable(&a, space, 512), 1);      /* mid-SDU grant */
    CHECK(lra_granted(&a, 1));
    CHECK_EQ(kf(&a, CID, false, 0, 164), LRA_PDU_KFRAME);
    CHECK_EQ(lra_reserved_bytes(&a), MPS + 328);
    CHECK_EQ(lra_grantable(&a, space, 512), 0);      /* 738 - 575 < 247 */
    CHECK_EQ(kf(&a, CID, false, 0, 164), LRA_PDU_SDU_COMPLETE);
    CHECK_EQ(lra_peer_credits(&a), 0);
    CHECK_EQ(lra_reserved_bytes(&a), 492);
    CHECK_EQ(lra_grantable(&a, space, 512), 0);      /* 738 - 492 < 247 until it is taken */
    CHECK_EQ(lra_take_sdu(&a, 492, NULL), LRA_TAKE_OK);
    CHECK_EQ(lra_reserved_bytes(&a), 0);
    CHECK_EQ(lra_grantable(&a, space - 492, 512), 0); /* delivered, not yet freed */
    CHECK_EQ(lra_grantable(&a, space, 512), 2);      /* freed */

    /* liveness bound: at most MTU - 1 bytes of an SDU in progress + one credit = 738 */
    CHECK(lra_granted(&a, 2));
    CHECK_EQ(kf(&a, CID, true, 492, 245), LRA_PDU_KFRAME);
    CHECK_EQ(kf(&a, CID, false, 0, 246), LRA_PDU_KFRAME);
    CHECK_EQ(lra_reserved_bytes(&a), 491);
    CHECK_EQ(lra_grantable(&a, space, 512), 1);
    CHECK_EQ(lra_grantable(&a, space - 1, 512), 0);

    /* after a violation: nothing */
    CHECK(lra_granted(&a, 1));
    CHECK_EQ(kf(&a, CID, false, 0, 248), LRA_PDU_VIOLATION);
    CHECK_EQ(lra_grantable(&a, 100000, 512), 0);
    /* MPS 0 (never configured): nothing */
    lra_open(&a, H, CID, 0, MTU, 0);
    CHECK_EQ(lra_grantable(&a, 100000, 512), 0);
}

/* ---- Randomized closed loop: peer + HCI + module + consumer, grants from lra_grantable() ---- */

static uint32_t rnd(uint32_t *st)
{
    *st = *st * 1103515245u + 12345u;
    return *st >> 8;
}

/* One compliant peer (sends only while it holds credits), the HCI layer (optionally fragmenting
 * each K-frame), the module, and a consumer freeing delivered bytes at a random pace. Grants are
 * computed with lra_grantable() at random moments (mid-SDU too) and reported with lra_granted().
 * Asserts: reserved + unfreed <= space at every step (so delivered-but-unfreed data never
 * exceeds the space), and all n_sdus complete within a bounded number of steps.
 * trigger_only: grants happen ONLY where bt_le.c kicks one (never at random moments): after the
 * accept / open (initial credits), after every credit-consuming K-frame (hook result KFRAME or
 * SDU_COMPLETE; the SDU is taken before the kick runs), and after the consumer frees space
 * (bt_le_port_set_rx_space). A delivered SDU (handle_data) is always preceded by its K-frame. */
static void closed_loop(uint32_t seed, uint16_t mps, uint32_t space, uint16_t max_data, bool fragment,
                        int n_sdus, bool trigger_only)
{
    lra_t a;
    uint8_t payload[1100], l2[1100];
    uint32_t rng = seed;
    lra_reset(&a);
    lra_open(&a, H, CID, mps, MTU, 0);
    uint32_t peer = 0;                 /* credits as the peer sees them */
    uint32_t unfreed = 0;              /* delivered to the consumer, not yet freed */
    int started = 0, completed = 0;
    bool in_sdu = false;
    uint16_t sdu_len = 0, sent = 0;
    bool first_sent = false;
    uint32_t steps = 0, kframes = 0, grants = 0;
    const uint32_t max_steps = 20000000u;
    bool failed = false;

    {
        uint32_t n = lra_grantable(&a, space - unfreed, 512);
        CHECK(n > 0);
        CHECK(lra_granted(&a, n));
        peer += n;
    }
    while (completed < n_sdus && steps < max_steps && !failed) {
        steps++;
        uint32_t act = rnd(&rng) % 8u;
        bool grant_now = false;
        if (act <= 3u) {
            /* peer: next K-frame, if it holds a credit */
            if (!in_sdu && started < n_sdus) {
                uint32_t r = rnd(&rng);
                sdu_len = (uint16_t)(r % (MTU + 1u));
                if (r % 7u == 0u) {
                    sdu_len = (r % 2u) ? 0 : MTU;   /* the edges more often */
                }
                sent = 0;
                first_sent = false;
                in_sdu = true;
                started++;
            }
            if (!in_sdu || peer == 0) {
                continue;
            }
            uint16_t left = (uint16_t)(sdu_len - sent);
            uint16_t lim = left < max_data ? left : max_data;
            uint16_t d;
            if (!first_sent) {
                d = (uint16_t)(rnd(&rng) % (lim + 1u));     /* first: 0..lim data + the length */
            } else {
                d = (uint16_t)(1u + rnd(&rng) % lim);       /* lim >= 1 here */
            }
            uint16_t plen = mk_kframe_payload(payload, !first_sent, sdu_len, d);
            uint16_t n = mk_l2cap(l2, plen, CID, payload, plen);
            lra_pdu_t r;
            if (fragment && n > 4u && (rnd(&rng) % 2u) == 0u) {
                uint16_t off = (uint16_t)(4u + rnd(&rng) % (n - 4u + 1u)); /* first: >= L2CAP header */
                r = feed_acl(&a, H, 0x02, l2, off);
                while (off < n) {
                    CHECK_EQ(r, LRA_PDU_FRAGMENT);
                    uint16_t c = (uint16_t)(1u + rnd(&rng) % (n - off));
                    r = feed_acl(&a, H, 0x01, l2 + off, c);
                    off = (uint16_t)(off + c);
                }
            } else {
                r = feed_acl(&a, H, 0x02, l2, n);
            }
            peer--;
            kframes++;
            grant_now = trigger_only; /* trigger: credit-consuming K-frame (random mode: only at random moments) */
            first_sent = true;
            sent = (uint16_t)(sent + d);
            if (sent == sdu_len) {
                CHECK_EQ(r, LRA_PDU_SDU_COMPLETE);
                /* BTstack delivers it now; the caller takes it and the consumer holds it */
                CHECK_EQ(lra_take_sdu(&a, sdu_len, NULL), LRA_TAKE_OK);
                CHECK(sdu_len <= space - unfreed); /* never more than the reported space */
                unfreed += sdu_len;
                in_sdu = false;
                completed++;
            } else {
                CHECK_EQ(r, LRA_PDU_KFRAME);
            }
        } else if (act <= 5u) {
            /* grant from the current space at a random moment (random mode only) */
            grant_now = !trigger_only;
        } else {
            /* consumer frees a random part */
            if (unfreed > 0) {
                unfreed -= 1u + rnd(&rng) % unfreed;
                grant_now = trigger_only; /* trigger: set_rx_space */
            }
        }
        if (grant_now) {
            /* as bt_le.c's kick does */
            uint32_t n = lra_grantable(&a, space - unfreed, 512);
            if (n > 0) {
                CHECK(lra_granted(&a, n));
                peer += n;
                grants++;
            }
        }
        if (lra_peer_credits(&a) != peer || (uint64_t)lra_reserved_bytes(&a) + unfreed > space ||
            lra_stats_peek_violations(&a) != 0) {
            failed = true;
        }
        /* liveness: nothing held, peer out of credits -> one more credit must be possible */
        if (unfreed == 0 && peer == 0 && space >= (uint32_t)MTU + mps - 1u && lra_grantable(&a, space, 512) == 0) {
            failed = true;
        }
    }
    CHECK(!failed);
    CHECK_EQ(completed, n_sdus);           /* no deadlock within max_steps */
    CHECK(steps < max_steps);
    lra_stats_t st = stats(&a);
    CHECK_EQ(st.sdus, (uint32_t)n_sdus);
    CHECK_EQ(st.kframes, kframes);
    CHECK_EQ(st.violations, 0);
    CHECK_EQ(st.hci_garbled, 0);
    CHECK_EQ(st.take_none_pending + st.take_len_mismatch + st.fifo_overflows, 0);
    CHECK(grants > 0);
}

static void closed_loop_configs(bool t)
{
    for (uint32_t seed = 1; seed <= 4; seed++) {
        closed_loop(seed, MPS, 738, MPS, false, 400, t);
        closed_loop(seed + 100, MPS, 738, MPS, true, 400, t);
        closed_loop(seed + 200, MPS, 1536, MPS, true, 400, t);
    }
    /* extreme segmentation: 1-byte K-frames */
    closed_loop(301, MPS, 738, 1, false, 60, t);
    closed_loop(302, MPS, 738, 1, true, 60, t);
    closed_loop(303, MPS, 1536, 1, true, 60, t);
    /* 23-byte K-frames against the default space, and a small local MPS at its liveness bound */
    closed_loop(401, MPS, 1536, 23, true, 200, t);
    closed_loop(402, 23, MTU + 23 - 1, 23, true, 200, t);
}

static void test_closed_loop(void)
{
    closed_loop_configs(false);
}

/* Grants only at the points where bt_le.c grants (see closed_loop): no deadlock either */
static void test_closed_loop_triggers(void)
{
    closed_loop_configs(true);
}

void suite_le_rx_acct(void)
{
    RUN(test_minimal_segmentation);
    RUN(test_finer_segmentation);
    RUN(test_lenient_first_kframe);
    RUN(test_hci_fragmentation);
    RUN(test_ignored_packets);
    RUN(test_reassembly_limits);
    RUN(test_empty_and_zero_length);
    RUN(test_short_first);
    RUN(test_violation_no_credit);
    RUN(test_violation_sdu_too_long);
    RUN(test_violation_kframe_too_long);
    RUN(test_violation_sdu_overrun);
    RUN(test_fifo_and_take);
    RUN(test_long_sequence);
    RUN(test_reset_open_and_cap);
    RUN(test_grantable);
    RUN(test_closed_loop);
    RUN(test_closed_loop_triggers);
}
