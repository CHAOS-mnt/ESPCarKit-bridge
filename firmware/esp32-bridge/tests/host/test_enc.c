/* Session encryption (BRIDGE_PROTOCOL.md §4.6): the Linux ChaCha20-Poly1305
   against RFC 8439, bridge_enc.c against an independent Host implementation
   (enc_host.c) and tools/tests/vectors.json "encryption", and the host
   session on a hand-made link (two carriers, no manager) exactly as in
   test_session.c: the test plays the carrier, the Host (sealing / opening
   with its own keys and counters) and the BT thread. */
#include <stdlib.h>

#include "bridge.h"
#include "bridge_enc.h"
#include "bridge_link.h"
#include "bridge_proto.h"
#include "chachapoly.h"
#include "enc_host.h"
#include "fake_bt.h"
#include "host_platform.h"
#include "host_session.h"
#include "test_util.h"
#include "vectors.h"

#define PSK      "enc-test-psk"
#define H2B_CAP  1024u
#define CMDQ_CAP 4u

static bridge_link_t L;
static bridge_rtcfg_t CFG;
static uint8_t s_b2h[16384];
static uint8_t s_h2b[H2B_CAP];
static bcmd_t s_cmds[CMDQ_CAP];
static bplat_mutex_t *s_mutex;
static int s_wake = -1;

static hs_ctx_t XA, XB;
static hs_session_t SA0, SA1, SB;
static uint8_t s_rx[3][HS_RX_BUF];
static uint8_t s_tx[3][HS_TX_BUF];
static uint64_t s_now;

static const uint8_t CNONCE[BPROTO_NONCE_LEN] = { 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
                                                  0xc8, 0xc9, 0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf };

/* The Host end of one connection. */
typedef struct {
    hs_session_t *s;
    ehost_t k;
    bool enc;            /* HELLO_ACK carried ENCRYPTED */
    bool tx_sealed;      /* the host seals what it sends (after AUTH) */
    bool rx_sealed;      /* the host opens what it receives (after AUTH_OK) */
    uint8_t sn[BPROTO_NONCE_LEN];
    uint8_t hello_flags;
    uint8_t ack_flags;
    uint8_t in[16384];   /* bytes taken from the session, not parsed yet */
    size_t in_len;
} conn_t;

typedef struct {
    bool ok;             /* plaintext, or sealed and opened */
    uint8_t type;
    uint16_t id;
    uint16_t len;        /* plaintext payload length */
    size_t wire_len;     /* frame length on the wire */
    uint8_t p[BPROTO_MAX_PAYLOAD];
} rframe_t;

static conn_t CA0, CA1, CB;
static rframe_t F;
static uint8_t s_w[2 * BPROTO_MAX_FRAME];

/* ---- environment -------------------------------------------------------- */

static void wake_none(bridge_link_t *l) { (void)l; }

static void setup_cfg(bool auth, bool enable, bool required)
{
    if (!s_mutex) {
        s_mutex = bplat_mutex_create();
        s_wake = bplat_wake_create();
    }
    memset(&L, 0, sizeof(L));
    L.mutex = s_mutex;
    L.wake_fd = s_wake;
    b2hq_init(&L.b2h, s_b2h, sizeof(s_b2h));
    bring_init(&L.h2b, s_h2b, H2B_CAP);
    bcmdq_init(&L.cmdq, s_cmds, CMDQ_CAP);

    bridge_config_t c;
    bridge_config_set_defaults(&c);
    c.auth_required = auth;
    c.encryption_enable = enable;
    c.encryption_required = required;
    memset(&CFG, 0, sizeof(CFG));
    CFG.c = c;
    strcpy(CFG.name, "ESP32 Bridge");
    CFG.name_len = 12;
    CFG.c.bridge_name = CFG.name;
    memcpy(CFG.psk, PSK, strlen(PSK));
    CFG.psk_len = (uint8_t)strlen(PSK);

    fake_bt_reset();
    s_now = 1000;
    g_host_aead_fail = 0;
    hs_ctx_init(&XA, &L, &CFG, "encA", 0, wake_none);
    hs_init(&SA0, &XA, s_rx[0], s_tx[0]);
    hs_init(&SA1, &XA, s_rx[1], s_tx[1]);
    hs_ctx_init(&XB, &L, &CFG, "encB", 1, wake_none);
    hs_init(&SB, &XB, s_rx[2], s_tx[2]);
}

static void setup(void) { setup_cfg(true, true, false); }

static uint32_t want_gen(void)
{
    blink_lock(&L);
    uint32_t g = L.want_gen;
    blink_unlock(&L);
    return g;
}

/* BT thread: (attach generation `gen` and) queue a plaintext frame for it. */
static void bt_push(uint32_t gen, bool reset, uint8_t type, uint16_t id, const void *p, size_t len)
{
    static uint8_t f[BPROTO_MAX_FRAME];
    size_t n = bproto_frame(f, sizeof(f), type, id, (const uint8_t *)p, len);
    blink_lock(&L);
    if (reset) {
        b2hq_reset(&L.b2h, gen);
    }
    bool ok = b2hq_push_frame(&L.b2h, f, (uint32_t)n, L.b2h.cap);
    blink_unlock(&L);
    CHECK(ok);
}

static void attach_h2b(uint32_t gen, uint16_t sid)
{
    blink_lock(&L);
    L.h2b_session = sid;
    L.h2b_gen = gen;
    blink_unlock(&L);
}

/* BT thread: take up to max bytes out of h2b. */
static size_t drain_h2b(uint8_t *out, size_t max)
{
    size_t got = 0;
    blink_lock(&L);
    while (got < max && bring_used(&L.h2b) > 0) {
        const uint8_t *p;
        uint32_t k = bring_peek(&L.h2b, &p);
        if (k > max - got) {
            k = (uint32_t)(max - got);
        }
        memcpy(out + got, p, k);
        bring_consume(&L.h2b, k);
        got += k;
    }
    L.net_wait_h2b = 0;
    blink_unlock(&L);
    return got;
}

static bool all_zero(const uint8_t *p, size_t n)
{
    return bproto_all_zero(p, n);
}

/* ---- the Host ------------------------------------------------------------- */

static void conn_init(conn_t *c, hs_session_t *s)
{
    memset(c, 0, sizeof(*c));
    c->s = s;
}

/* Take up to max pending bytes from the session (the carrier writes them). */
static void pull_n(conn_t *c, size_t max)
{
    const uint8_t *p;
    size_t n = hs_tx_peek(c->s, &p);
    if (n > max) {
        n = max;
    }
    if (n > sizeof(c->in) - c->in_len) {
        n = sizeof(c->in) - c->in_len;
    }
    memcpy(c->in + c->in_len, p, n);
    c->in_len += n;
    hs_tx_consume(c->s, n, s_now);
}

static void pull(conn_t *c) { pull_n(c, (size_t)-1); }

/* Next complete wire frame of the stream (copied out), 0 if none. */
static size_t next_wire(conn_t *c, uint8_t *out)
{
    if (c->in_len < BPROTO_HDR_LEN) {
        return 0;
    }
    size_t n = BPROTO_HDR_LEN + bproto_get_u16(c->in + 6);
    if (c->in_len < n) {
        return 0;
    }
    memcpy(out, c->in, n);
    memmove(c->in, c->in + n, c->in_len - n);
    c->in_len -= n;
    return n;
}

/* Receive one frame: opened with the host's b2h key / counter once the
   session is sealed (after AUTH_OK).  False if there is no complete frame. */
static bool recv_frame(conn_t *c, rframe_t *f)
{
    pull(c);
    size_t n = next_wire(c, s_w);
    if (n == 0) {
        return false;
    }
    f->wire_len = n;
    f->ok = true;
    if (c->rx_sealed) {
        f->ok = ehost_open(&c->k, s_w, n);
    }
    f->type = s_w[2];
    f->id = bproto_get_u16(s_w + 4);
    f->len = bproto_get_u16(s_w + 6);
    if (f->ok) {
        memcpy(f->p, s_w + BPROTO_HDR_LEN, f->len);
    }
    if (!c->rx_sealed && f->type == BPROTO_T_AUTH_OK && c->enc) {
        c->rx_sealed = true;   /* AUTH_OK is the last plaintext frame */
    }
    return true;
}

static void expect(conn_t *c, uint8_t type)
{
    bool got = recv_frame(c, &F);
    CHECK(got);
    CHECK(F.ok);
    if (got && F.ok && F.type != type) {
        fprintf(stderr, "  expected %s, got %s\n", bproto_type_name(type), bproto_type_name(F.type));
    }
    CHECK_EQ(F.type, type);
}

static void expect_error(conn_t *c, uint16_t code)
{
    expect(c, BPROTO_T_ERROR);
    bproto_error_t e;
    memset(&e, 0, sizeof(e));
    bool ok = F.ok && F.type == BPROTO_T_ERROR && bproto_dec_error(F.p, F.len, &e) == 0;
    CHECK(ok);
    if (ok && e.code != code) {
        fprintf(stderr, "  ERROR %s \"%.*s\"\n", bproto_error_name(e.code), (int)e.msg_len, (const char *)e.msg);
    }
    CHECK_EQ(e.code, code);
}

static void expect_nothing(conn_t *c)
{
    bool got = recv_frame(c, &F);
    if (got) {
        fprintf(stderr, "  unexpected frame type 0x%02x\n", F.type);
    }
    CHECK(!got);
}

/* Build the frame the host sends (sealed when tx_sealed) into out. */
static size_t build(conn_t *c, uint8_t *out, uint8_t type, uint16_t id, const void *p, size_t len)
{
    if (c->tx_sealed) {
        return ehost_seal(&c->k, type, id, p, len, out);
    }
    return bproto_frame(out, 2 * BPROTO_MAX_FRAME, type, id, (const uint8_t *)p, len);
}

static size_t send_raw(conn_t *c, const uint8_t *w, size_t n) { return hs_rx_feed(c->s, w, n, s_now, NULL); }

static size_t send_frame(conn_t *c, uint8_t type, uint16_t id, const void *p, size_t len)
{
    static uint8_t w[2 * BPROTO_MAX_FRAME];
    size_t n = build(c, w, type, id, p, len);
    return send_raw(c, w, n);
}

static size_t hello_body(uint8_t *body, uint8_t flags)
{
    bproto_hello_t h;
    memset(&h, 0, sizeof(h));
    h.min_version = 1;
    h.max_version = 1;
    memcpy(h.client_nonce, CNONCE, BPROTO_NONCE_LEN);
    h.name = (const uint8_t *)"enc";
    h.name_len = 3;
    h.flags = flags;
    return bproto_enc_hello(body, 64, &h);
}

/* Open + HELLO; returns false if the session ended (ERROR pending). */
static bool do_hello(conn_t *c, hs_session_t *s, uint32_t serial, uint8_t flags)
{
    conn_init(c, s);
    hs_open(s, s_now, serial, "10.0.0.7");
    uint8_t body[64];
    size_t bl = hello_body(body, flags);
    CHECK_EQ(send_frame(c, BPROTO_T_HELLO, 0, body, bl), BPROTO_HDR_LEN + bl);
    if (hs_state(s) != HS_AUTH) {
        return false;
    }
    expect(c, BPROTO_T_HELLO_ACK);
    bproto_hello_ack_t a;
    CHECK_EQ(bproto_dec_hello_ack(F.p, F.len, &a), 0);
    memcpy(c->sn, a.server_nonce, BPROTO_NONCE_LEN);
    c->hello_flags = flags;
    c->ack_flags = a.flags;
    c->enc = (a.flags & BPROTO_HELLO_ACK_ENCRYPTED) != 0;
    if (c->enc) {
        ehost_derive(&c->k, (const uint8_t *)PSK, strlen(PSK), CNONCE, c->sn, flags, a.flags);
    }
    return true;
}

static void mac_for(bool host, const uint8_t sn[BPROTO_NONCE_LEN], uint8_t mac[BPROTO_MAC_LEN])
{
    uint8_t msg[44];
    size_t ml = bproto_auth_msg(msg, host, CNONCE, sn);
    CHECK_EQ(bplat_hmac_sha256((const uint8_t *)PSK, strlen(PSK), msg, ml, mac), 0);
}

/* AUTH (after do_hello); the host seals from now on. */
static void do_auth(conn_t *c)
{
    uint8_t mac[BPROTO_MAC_LEN];
    if (CFG.c.auth_required) {
        mac_for(true, c->sn, mac);
    } else {
        memset(mac, 0, sizeof(mac));
    }
    CHECK_EQ(send_frame(c, BPROTO_T_AUTH, 0, mac, sizeof(mac)), BPROTO_HDR_LEN + BPROTO_MAC_LEN);
    c->tx_sealed = c->enc;
}

static void take_auth_ok(conn_t *c)
{
    expect(c, BPROTO_T_AUTH_OK);
    CHECK_EQ(F.wire_len, BPROTO_HDR_LEN + BPROTO_MAC_LEN);   /* plaintext */
    if (CFG.c.auth_required) {
        uint8_t mac[BPROTO_MAC_LEN];
        mac_for(false, c->sn, mac);
        CHECK_MEM(F.p, mac, BPROTO_MAC_LEN);
    }
}

/* Full handshake; returns the session's generation. */
static uint32_t handshake(conn_t *c, hs_session_t *s, uint32_t serial, uint8_t flags)
{
    CHECK(do_hello(c, s, serial, flags));
    do_auth(c);
    CHECK_EQ(hs_state(s), HS_READY);
    take_auth_ok(c);
    return hs_gen(s);
}

/* ---- RFC 8439 ------------------------------------------------------------ */

#define SUNSCREEN "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, " \
                  "sunscreen would be it."

static void test_enc_rfc8439(void)
{
    uint8_t key[32], nonce[12], out[64], exp[300], buf[300], tag[16], etag[16], aad[16];
    for (int i = 0; i < 32; i++) {
        key[i] = (uint8_t)i;
    }
    /* §2.3.2 block function */
    CHECK_EQ(test_hex("000000090000004a00000000", nonce, 12), 12);
    chacha20_block(key, 1, nonce, out);
    CHECK_EQ(test_hex("10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
                      "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e", exp, 64), 64);
    CHECK_MEM(out, exp, 64);

    /* §2.4.2 encryption */
    CHECK_EQ(test_hex("000000000000004a00000000", nonce, 12), 12);
    size_t n = strlen(SUNSCREEN);
    CHECK_EQ(n, 114);
    memcpy(buf, SUNSCREEN, n);
    chacha20_xor(key, 1, nonce, buf, n);
    CHECK_EQ(test_hex("6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b"
                      "f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8"
                      "07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736"
                      "5af90bbf74a35be6b40b8eedf2785e42874d", exp, sizeof(exp)), 114);
    CHECK_MEM(buf, exp, 114);

    /* §2.5.2 Poly1305 */
    CHECK_EQ(test_hex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b", key, 32), 32);
    poly1305_mac(key, (const uint8_t *)"Cryptographic Forum Research Group", 34, tag);
    CHECK_EQ(test_hex("a8061dc1305136c6c22b8baf0c0127a9", etag, 16), 16);
    CHECK_MEM(tag, etag, 16);

    /* §2.8.2 AEAD */
    for (int i = 0; i < 32; i++) {
        key[i] = (uint8_t)(0x80 + i);
    }
    CHECK_EQ(test_hex("070000004041424344454647", nonce, 12), 12);
    CHECK_EQ(test_hex("50515253c0c1c2c3c4c5c6c7", aad, 12), 12);
    memcpy(buf, SUNSCREEN, n);
    CHECK_EQ(bplat_chachapoly_seal(key, nonce, aad, 12, buf, n, tag), 0);
    CHECK_EQ(test_hex("d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
                      "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
                      "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
                      "3ff4def08e4b7a9de576d26586cec64b6116", exp, sizeof(exp)), 114);
    CHECK_MEM(buf, exp, 114);
    CHECK_EQ(test_hex("1ae10b594f09e26a7e902ecbd0600691", etag, 16), 16);
    CHECK_MEM(tag, etag, 16);
    CHECK_EQ(bplat_chachapoly_open(key, nonce, aad, 12, buf, n, tag), 0);
    CHECK_MEM(buf, SUNSCREEN, n);
    /* tampering: ciphertext, AAD, tag */
    memcpy(buf, exp, n);
    buf[50] ^= 1;
    CHECK(bplat_chachapoly_open(key, nonce, aad, 12, buf, n, tag) != 0);
    memcpy(buf, exp, n);
    aad[0] ^= 1;
    CHECK(bplat_chachapoly_open(key, nonce, aad, 12, buf, n, tag) != 0);
    aad[0] ^= 1;
    tag[15] ^= 0x80;
    CHECK(bplat_chachapoly_open(key, nonce, aad, 12, buf, n, tag) != 0);

    /* Appendix A.5 AEAD decryption */
    static const char a5_plain[] =
        "Internet-Drafts are draft documents valid for a maximum of six months and may be updated, replaced, or "
        "obsoleted by other documents at any time. It is inappropriate to use Internet-Drafts as reference "
        "material or to cite them other than as /\xe2\x80\x9cwork in progress./\xe2\x80\x9d";
    CHECK_EQ(strlen(a5_plain), 265);
    CHECK_EQ(test_hex("1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0", key, 32), 32);
    CHECK_EQ(test_hex("000000000102030405060708", nonce, 12), 12);
    CHECK_EQ(test_hex("f33388860000000000004e91", aad, 12), 12);
    CHECK_EQ(test_hex("eead9d67890cbb22392336fea1851f38", etag, 16), 16);
    CHECK_EQ(test_hex(
        "64a0861575861af460f062c79be643bd5e805cfd345cf389f108670ac76c8cb2"
        "4c6cfc18755d43eea09ee94e382d26b0bdb7b73c321b0100d4f03b7f355894cf"
        "332f830e710b97ce98c8a84abd0b948114ad176e008d33bd60f982b1ff37c855"
        "9797a06ef4f0ef61c186324e2b3506383606907b6a7c02b0f9f6157b53c867e4"
        "b9166c767b804d46a59b5216cde7a4e99040c5a40433225ee282a1b0a06c523e"
        "af4534d7f83fa1155b0047718cbc546a0d072b04b3564eea1b422273f548271a"
        "0bb2316053fa76991955ebd63159434ecebb4e466dae5a1073a6727627097a10"
        "49e617d91d361094fa68f0ff77987130305beaba2eda04df997b714d6c6f2c29"
        "a6ad5cb4022b02709b", exp, sizeof(exp)), 265);
    memcpy(buf, exp, 265);
    CHECK_EQ(bplat_chachapoly_open(key, nonce, aad, 12, buf, 265, etag), 0);
    CHECK_MEM(buf, a5_plain, 265);
    memcpy(buf, a5_plain, 265);
    CHECK_EQ(bplat_chachapoly_seal(key, nonce, aad, 12, buf, 265, tag), 0);
    CHECK_MEM(buf, exp, 265);
    CHECK_MEM(tag, etag, 16);

    /* Empty plaintext round trip (an 8-byte-header-only frame). */
    CHECK_EQ(bplat_chachapoly_seal(key, nonce, aad, 8, buf, 0, tag), 0);
    CHECK_EQ(bplat_chachapoly_open(key, nonce, aad, 8, buf, 0, tag), 0);
    tag[0] ^= 1;
    CHECK(bplat_chachapoly_open(key, nonce, aad, 8, buf, 0, tag) != 0);
}

/* ---- bridge_enc.c -------------------------------------------------------- */

static void test_enc_helpers(void)
{
    uint8_t n[12], exp[64];
    benc_nonce(n, 0x0102030405060708ull);
    CHECK_EQ(test_hex("000000000102030405060708", exp, 12), 12);
    CHECK_MEM(n, exp, 12);
    benc_nonce(n, 0);
    CHECK(all_zero(n, 12));

    uint8_t info[BENC_INFO_LEN];
    CHECK_EQ(BENC_INFO_LEN, 15);
    benc_info(info, true, 0x01, 0x09);
    CHECK_MEM(info, "EBRG1 enc h2b\x01\x09", 15);
    benc_info(info, false, 0x81, 0x0f);
    CHECK_MEM(info, "EBRG1 enc b2h\x81\x0f", 15);

    /* KDF against the independent host implementation; every input matters. */
    static const uint8_t sn[16] = { 9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 1, 2, 3, 4, 5, 6 };
    uint8_t kh[32], kb[32];
    ehost_t h;
    CHECK_EQ(benc_derive_keys((const uint8_t *)PSK, strlen(PSK), CNONCE, sn, 0x01, 0x09, kh, kb), 0);
    ehost_derive(&h, (const uint8_t *)PSK, strlen(PSK), CNONCE, sn, 0x01, 0x09);
    CHECK_MEM(kh, h.kh2b, 32);
    CHECK_MEM(kb, h.kb2h, 32);
    CHECK(memcmp(kh, kb, 32) != 0);
    uint8_t k2h[32], k2b[32];
    CHECK_EQ(benc_derive_keys((const uint8_t *)PSK, strlen(PSK), CNONCE, sn, 0x01, 0x0b, k2h, k2b), 0);
    CHECK(memcmp(kh, k2h, 32) != 0 && memcmp(kb, k2b, 32) != 0);   /* HELLO_ACK.flags bound */
    CHECK_EQ(benc_derive_keys((const uint8_t *)PSK, strlen(PSK), CNONCE, sn, 0x03, 0x09, k2h, k2b), 0);
    CHECK(memcmp(kh, k2h, 32) != 0 && memcmp(kb, k2b, 32) != 0);   /* HELLO.flags bound */
    CHECK_EQ(benc_derive_keys((const uint8_t *)PSK, strlen(PSK), sn, CNONCE, 0x01, 0x09, k2h, k2b), 0);
    CHECK(memcmp(kh, k2h, 32) != 0);
    CHECK(benc_derive_keys((const uint8_t *)PSK, 0, CNONCE, sn, 0x01, 0x09, k2h, k2b) != 0);
    CHECK(all_zero(k2h, 32) && all_zero(k2b, 32));
    static uint8_t longpsk[BRIDGE_PSK_MAX];
    memset(longpsk, 'k', sizeof(longpsk));
    CHECK_EQ(benc_derive_keys(longpsk, sizeof(longpsk), CNONCE, sn, 1, 9, k2h, k2b), 0);   /* 128-byte PSK */
    ehost_derive(&h, longpsk, sizeof(longpsk), CNONCE, sn, 1, 9);
    CHECK_MEM(k2h, h.kh2b, 32);

    /* Seal = the host's seal; open restores the plaintext frame. */
    static uint8_t a[BPROTO_MAX_FRAME + 64], b[BPROTO_MAX_FRAME + 64];
    static uint8_t pl[BPROTO_ENC_MAX_PLAIN + 1];
    for (size_t i = 0; i < sizeof(pl); i++) {
        pl[i] = (uint8_t)(i * 13 + 1);
    }
    size_t lens[] = { 0, 1, 15, 16, 17, 1024, BPROTO_ENC_MAX_PLAIN };
    for (size_t t = 0; t < sizeof(lens) / sizeof(lens[0]); t++) {
        size_t len = lens[t];
        size_t pn = bproto_frame(a, sizeof(a), BPROTO_T_DATA, 0x1234, pl, len);
        size_t wn = benc_seal_frame(kb, 77 + t, a, sizeof(a));
        CHECK_EQ(wn, pn + 16);
        CHECK_EQ(bproto_get_u16(a + 6), len + 16);
        CHECK_EQ(ehost_seal_with(kb, 77 + t, BPROTO_T_DATA, 0x1234, pl, len, b), wn);
        CHECK_MEM(a, b, wn);
        CHECK(ehost_open_with(kb, 77 + t, b, wn));
        CHECK_EQ(benc_open_frame(kb, 77 + t, a, wn), 0);
        CHECK_EQ(bproto_get_u16(a + 6), len);
        CHECK_MEM(a + 8, pl, len);
        CHECK_MEM(a, b, 8 + len);
    }
    /* 4081 bytes of plaintext would make a 4097-byte wire frame. */
    size_t pn = bproto_frame(a, sizeof(a), BPROTO_T_DATA, 1, pl, BPROTO_ENC_MAX_PLAIN + 1);
    CHECK_EQ(benc_seal_frame(kb, 0, a, sizeof(a)), 0);
    CHECK_EQ(bproto_get_u16(a + 6), BPROTO_ENC_MAX_PLAIN + 1);   /* untouched */
    (void)pn;
    /* No room for the tag. */
    pn = bproto_frame(a, sizeof(a), BPROTO_T_PING, 1, pl, 4);
    CHECK_EQ(benc_seal_frame(kb, 0, a, pn + 15), 0);
    CHECK_EQ(benc_seal_frame(kb, 0, a, pn + 16), pn + 16);
    /* Open: wrong counter, wrong key, short, inconsistent length. */
    CHECK(benc_open_frame(kb, 1, a, pn + 16) != 0);
    CHECK_EQ(bproto_get_u16(a + 6), 4 + 16);                     /* header unchanged on failure */
    pn = bproto_frame(a, sizeof(a), BPROTO_T_PING, 1, pl, 4);
    CHECK_EQ(benc_seal_frame(kb, 0, a, sizeof(a)), pn + 16);
    CHECK(benc_open_frame(kh, 0, a, pn + 16) != 0);
    pn = bproto_frame(a, sizeof(a), BPROTO_T_PING, 1, pl, 4);
    CHECK_EQ(benc_seal_frame(kb, 0, a, sizeof(a)), pn + 16);
    CHECK(benc_open_frame(kb, 0, a, pn + 15) != 0);
    pn = bproto_frame(a, sizeof(a), BPROTO_T_PING, 1, pl, 15);   /* wire length 15 < tag */
    CHECK(benc_open_frame(kb, 0, a, pn) != 0);

    /* Parser shrink. */
    bproto_parser_t p;
    static uint8_t pb[BPROTO_MAX_FRAME];
    bproto_parser_init(&p, pb, BPROTO_MAX_PAYLOAD);
    pn = bproto_frame(a, sizeof(a), BPROTO_T_PING, 1, pl, 20);
    bproto_parse_status_t st;
    CHECK_EQ(bproto_parser_feed(&p, a, pn, &st), pn);
    CHECK_EQ(st, BPROTO_PS_FRAME);
    bproto_parser_shrink(&p, 16);
    CHECK_EQ(bproto_parser_hdr(&p)->length, 4);
    CHECK_EQ(bproto_get_u16(pb + 6), 4);
    CHECK_EQ(bproto_parser_status(&p), BPROTO_PS_FRAME);
    bproto_parser_shrink(&p, 5);                                 /* more than the payload: no-op */
    CHECK_EQ(bproto_parser_hdr(&p)->length, 4);
}

/* tools/tests/vectors.json "encryption" (§4.6): KDF, seal and open of every
   frame, the negative frames must not open. */
static void test_enc_vectors(void)
{
#if HAVE_VECTORS && HAVE_ENC_VECTORS
    static uint8_t buf[BPROTO_MAX_FRAME + 64];
    int n = (int)(sizeof(vec_enc_cases) / sizeof(vec_enc_cases[0]));
    CHECK(n > 0);
    for (int i = 0; i < n; i++) {
        const vec_enc_case_t *v = &vec_enc_cases[i];
        if (v->have_flags) {
            uint8_t kh[32], kb[32];
            CHECK_EQ(benc_derive_keys(v->psk, v->psk_len, v->client_nonce, v->server_nonce, v->hello_flags,
                                      v->hello_ack_flags, kh, kb), 0);
            CHECK_MEM(kh, v->key_h2b, 32);
            CHECK_MEM(kb, v->key_b2h, 32);
            uint8_t info[BENC_INFO_LEN];
            if (v->info_h2b) {
                benc_info(info, true, v->hello_flags, v->hello_ack_flags);
                CHECK_EQ(v->info_h2b_len, BENC_INFO_LEN);
                CHECK_MEM(info, v->info_h2b, BENC_INFO_LEN);
            }
            if (v->info_b2h) {
                benc_info(info, false, v->hello_flags, v->hello_ack_flags);
                CHECK_EQ(v->info_b2h_len, BENC_INFO_LEN);
                CHECK_MEM(info, v->info_b2h, BENC_INFO_LEN);
            }
        } else {
            fprintf(stderr, "  note: encryption vector \"%s\" has no hello_flags / hello_ack_flags: KDF not checked\n",
                    v->name);
        }
        if (v->prk && v->info_h2b) {
            uint8_t salt[32], prk[32], okm[32];
            memcpy(salt, v->client_nonce, 16);
            memcpy(salt + 16, v->server_nonce, 16);
            ehost_hkdf(salt, 32, v->psk, v->psk_len, v->info_h2b, v->info_h2b_len, prk, okm, 32);
            CHECK_EQ(v->prk_len, 32);
            CHECK_MEM(prk, v->prk, 32);
            CHECK_MEM(okm, v->key_h2b, 32);
        }
        for (int j = 0; j < v->nframes; j++) {
            const vec_enc_frame_t *f = &v->frames[j];
            const uint8_t *key = f->h2b ? v->key_h2b : v->key_b2h;
            CHECK_EQ(f->wire_len, f->plain_len + 16);
            CHECK(f->wire_len <= BPROTO_MAX_FRAME);
            if (f->nonce) {
                uint8_t nn[12];
                benc_nonce(nn, f->counter);
                CHECK_EQ(f->nonce_len, 12);
                CHECK_MEM(nn, f->nonce, 12);
            }
            if (f->aad) {
                CHECK_EQ(f->aad_len, 8);
                CHECK_MEM(f->wire, f->aad, 8);
            }
            if (f->tag) {
                CHECK_EQ(f->tag_len, 16);
                CHECK_MEM(f->wire + f->wire_len - 16, f->tag, 16);
            }
            memcpy(buf, f->plain, f->plain_len);
            CHECK_EQ(benc_seal_frame(key, f->counter, buf, sizeof(buf)), f->wire_len);
            CHECK_MEM(buf, f->wire, f->wire_len);
            memcpy(buf, f->wire, f->wire_len);
            CHECK_EQ(benc_open_frame(key, f->counter, buf, f->wire_len), 0);
            CHECK_MEM(buf, f->plain, f->plain_len);
            memcpy(buf, f->wire, f->wire_len);
            CHECK(benc_open_frame(key, f->counter + 1, buf, f->wire_len) != 0);
        }
        for (int j = 0; j < v->nneg; j++) {
            const vec_enc_neg_t *g = &v->neg[j];
            const uint8_t *key = g->h2b ? v->key_h2b : v->key_b2h;
            if (g->wire_len > sizeof(buf)) {
                continue;   /* larger than any frame: cannot open anyway */
            }
            memcpy(buf, g->wire, g->wire_len);
            bool opened = benc_open_frame(key, g->counter, buf, g->wire_len) == 0;
            if (opened) {
                fprintf(stderr, "  negative vector \"%s\" / \"%s\" opened\n", v->name, g->name);
            }
            CHECK(!opened);
        }
    }
#else
    fprintf(stderr, "  note: vectors.json has no \"encryption\" cases yet: vector test skipped\n");
#endif
}

/* ---- negotiation ---------------------------------------------------------- */

static void test_enc_negotiation(void)
{
    for (int auth = 0; auth <= 1; auth++) {
        for (int enable = 0; enable <= 1; enable++) {
            for (int required = 0; required <= enable; required++) {   /* required without enable: invalid */
                for (int req = 0; req <= 1; req++) {
                    setup_cfg(auth, enable, required);
                    bool want_err = auth && enable && required && !req;
                    bool want_enc = auth && enable && req;
                    bool alive = do_hello(&CA0, &SA0, 1, req ? BPROTO_HELLO_ENCRYPTION : 0);
                    CHECK_EQ(alive, !want_err);
                    if (!alive) {
                        CHECK_EQ(hs_state(&SA0), HS_CLOSING);
                        expect_error(&CA0, BPROTO_ENCRYPTION_REQUIRED);   /* plaintext */
                        expect_nothing(&CA0);
                        continue;
                    }
                    CHECK_EQ(CA0.enc, want_enc);
                    CHECK_EQ(hs_encrypted(&SA0), want_enc);
                    uint8_t base = (uint8_t)(auth ? BPROTO_HELLO_ACK_AUTH_REQUIRED : 0);
                    CHECK_EQ(CA0.ack_flags, base | (want_enc ? BPROTO_HELLO_ACK_ENCRYPTED : 0));
                    do_auth(&CA0);
                    CHECK_EQ(hs_state(&SA0), HS_READY);
                    take_auth_ok(&CA0);
                    uint32_t g = hs_gen(&SA0);
                    bt_push(g, true, BPROTO_T_BRIDGE_READY, 0, "status", 6);
                    hs_tx_fill(&SA0, s_now);
                    expect(&CA0, BPROTO_T_BRIDGE_READY);
                    CHECK_EQ(F.wire_len, 8u + 6u + (want_enc ? 16u : 0u));
                    CHECK_MEM(F.p, "status", 6);
                    CHECK_EQ(CA0.k.rx, want_enc ? 1 : 0);
                    CHECK_EQ(send_frame(&CA0, BPROTO_T_PING, 9, "pq", 2), 8u + 2u + (want_enc ? 16u : 0u));
                    bcmd_t c;
                    CHECK(bcmdq_pop(&L.cmdq, &c));
                    CHECK_EQ(c.type, BPROTO_T_PING);
                    CHECK_EQ(c.id, 9);
                    CHECK_EQ(c.len, 2);
                    CHECK_MEM(c.body, "pq", 2);
                    CHECK_EQ(hs_state(&SA0), HS_READY);
                    hs_reset(&SA0);
                }
            }
        }
    }
}

/* Reserved HELLO flag bits: the session is encrypted and the keys bind the
   flag bytes exactly as they were on the wire. */
static void test_enc_unknown_flag_bits(void)
{
    setup();
    (void)handshake(&CA0, &SA0, 1, 0xA5);   /* bit0 set + reserved bits */
    CHECK(CA0.enc);
    CHECK_EQ(CA0.ack_flags, BPROTO_HELLO_ACK_AUTH_REQUIRED | BPROTO_HELLO_ACK_ENCRYPTED);
    CHECK_MEM(SA0.key_h2b, CA0.k.kh2b, 32);
    CHECK_MEM(SA0.key_b2h, CA0.k.kb2h, 32);
    CHECK_EQ(SA0.hello_flags, 0xA5);
    CHECK_EQ(SA0.ack_flags, CA0.ack_flags);
    /* bit0 clear with reserved bits: plaintext */
    setup();
    (void)handshake(&CA0, &SA0, 1, 0xA4);
    CHECK(!CA0.enc);
    CHECK(all_zero(SA0.key_h2b, 32) && all_zero(SA0.key_b2h, 32));
}

/* A flag byte changed on the path (host and bridge disagree on it): the
   first sealed frame fails in both directions. */
static void test_enc_flags_bound(void)
{
    for (int which = 0; which < 2; which++) {
        setup();
        uint32_t g = handshake(&CA0, &SA0, 1, BPROTO_HELLO_ENCRYPTION);
        ehost_t good = CA0.k;
        uint8_t hf = CA0.hello_flags, af = CA0.ack_flags;
        if (which == 0) {
            hf ^= 0x02;   /* reserved HELLO bit flipped by somebody */
        } else {
            af ^= BPROTO_HELLO_ACK_PAIRING_OPEN;
        }
        ehost_derive(&CA0.k, (const uint8_t *)PSK, strlen(PSK), CNONCE, CA0.sn, hf, af);
        bt_push(g, true, BPROTO_T_BRIDGE_READY, 0, "status", 6);
        hs_tx_fill(&SA0, s_now);
        CHECK(recv_frame(&CA0, &F));
        CHECK(!F.ok);                       /* the host cannot open BRIDGE_READY */
        CHECK_EQ(send_frame(&CA0, BPROTO_T_PING, 1, NULL, 0), 8 + 16);
        CHECK_EQ(hs_state(&SA0), HS_CLOSING);
        CA0.k = good;                       /* the bridge's ERROR opens with the right keys */
        CA0.k.rx = 1;
        expect_error(&CA0, BPROTO_DECRYPT_FAILED);
        bcmd_t c;
        CHECK(!bcmdq_pop(&L.cmdq, &c));     /* nothing of the bad frame reached the BT thread */
    }
}

/* AUTH_OK in clear; BRIDGE_READY is the first sealed frame (counter 0),
   then 1, 2, ...; the wire carries ciphertext. */
static void test_enc_first_frames(void)
{
    setup();
    CHECK(do_hello(&CA0, &SA0, 1, BPROTO_HELLO_ENCRYPTION));
    do_auth(&CA0);
    uint32_t g = hs_gen(&SA0);
    CHECK(g != 0);
    bt_push(g, true, BPROTO_T_BRIDGE_READY, 0, "status-body", 11);
    bt_push(g, false, BPROTO_T_RESPONSE, 5, "\0\0\0\0", 4);
    bt_push(g, false, BPROTO_T_DATA, 3, "abc", 3);
    hs_tx_fill(&SA0, s_now);
    pull(&CA0);
    /* raw stream: AUTH_OK (40 bytes, plaintext MAC), then sealed frames */
    uint8_t mac[32];
    mac_for(false, CA0.sn, mac);
    CHECK_EQ(CA0.in[2], BPROTO_T_AUTH_OK);
    CHECK_EQ(bproto_get_u16(CA0.in + 6), 32);
    CHECK_MEM(CA0.in + 8, mac, 32);
    const uint8_t *r = CA0.in + 40;
    CHECK_EQ(r[2], BPROTO_T_BRIDGE_READY);
    CHECK_EQ(bproto_get_u16(r + 6), 11 + 16);
    CHECK(memcmp(r + 8, "status-body", 11) != 0);
    /* each frame opens with exactly its counter */
    uint8_t w[64];
    memcpy(w, r, 8 + 27);
    CHECK(!ehost_open_with(CA0.k.kb2h, 1, w, 8 + 27));
    memcpy(w, r, 8 + 27);
    CHECK(!ehost_open_with(CA0.k.kh2b, 0, w, 8 + 27));   /* not the other direction's key */
    memcpy(w, r, 8 + 27);
    CHECK(ehost_open_with(CA0.k.kb2h, 0, w, 8 + 27));
    take_auth_ok(&CA0);
    expect(&CA0, BPROTO_T_BRIDGE_READY);
    CHECK_MEM(F.p, "status-body", 11);
    expect(&CA0, BPROTO_T_RESPONSE);
    CHECK_EQ(F.id, 5);
    expect(&CA0, BPROTO_T_DATA);
    CHECK_MEM(F.p, "abc", 3);
    CHECK_EQ(CA0.k.rx, 3);
    CHECK_EQ(SA0.tx_ctr, 3);
}

/* AUTH is paused for lack of TX space for AUTH_OK and re-delivered later: the
   session keys / counters are set up once, at the delivery that succeeds
   (both directions start at 0).  The TX buffer is filled by hand with
   pending junk (the test plays the carrier that has not written yet). */
static void test_enc_auth_redelivery(void)
{
    setup();
    CHECK(do_hello(&CA0, &SA0, 1, BPROTO_HELLO_ENCRYPTION));
    CHECK(CA0.enc);
    SA0.tx_fstart = 0;
    SA0.tx_off = 0;
    SA0.tx_len = HS_TX_BUF - 10;
    uint8_t mac[BPROTO_MAC_LEN];
    mac_for(true, CA0.sn, mac);
    CHECK_EQ(send_frame(&CA0, BPROTO_T_AUTH, 0, mac, sizeof(mac)), BPROTO_HDR_LEN + BPROTO_MAC_LEN);
    CHECK_EQ(hs_state(&SA0), HS_AUTH);          /* paused, not failed */
    CHECK_EQ(SA0.tx_len, HS_TX_BUF - 10);       /* nothing appended */
    hs_poll(&SA0, s_now);
    CHECK_EQ(hs_state(&SA0), HS_AUTH);          /* still no room */
    pull(&CA0);                                  /* the carrier writes the junk out ... */
    CA0.in_len = 0;
    hs_poll(&SA0, s_now);                        /* ... and the paused AUTH is re-delivered */
    CHECK_EQ(hs_state(&SA0), HS_READY);
    CA0.tx_sealed = true;
    uint32_t g = hs_gen(&SA0);
    bt_push(g, true, BPROTO_T_BRIDGE_READY, 0, "status-body", 11);
    bt_push(g, false, BPROTO_T_DATA, 3, "abc", 3);
    hs_tx_fill(&SA0, s_now);
    take_auth_ok(&CA0);
    expect(&CA0, BPROTO_T_BRIDGE_READY);
    CHECK_MEM(F.p, "status-body", 11);
    expect(&CA0, BPROTO_T_DATA);
    CHECK_MEM(F.p, "abc", 3);
    CHECK_EQ(CA0.k.rx, 2);
    CHECK_EQ(SA0.tx_ctr, 2);
    /* host -> bridge frame, sealed with counter 0 */
    CHECK_EQ(send_frame(&CA0, BPROTO_T_PING, 0, NULL, 0), BPROTO_HDR_LEN + BPROTO_ENC_TAG_LEN);
    CHECK_EQ(hs_state(&SA0), HS_READY);
    CHECK_EQ(SA0.rx_ctr, 1);
}

/* Host frames are opened exactly once, also when their delivery pauses
   (h2b full: DATA delivered in parts from hs_poll; command queue full). */
static void test_enc_rx_paused(void)
{
    setup();
    uint32_t g = handshake(&CA0, &SA0, 1, BPROTO_HELLO_ENCRYPTION);
    attach_h2b(g, 7);
    static uint8_t payload[3000], got[3000];
    for (size_t i = 0; i < sizeof(payload); i++) {
        payload[i] = (uint8_t)(i * 7 + 1);
    }
    static uint8_t w[2 * BPROTO_MAX_FRAME];
    size_t n = build(&CA0, w, BPROTO_T_DATA, 7, payload, sizeof(payload));
    size_t n2 = build(&CA0, w + n, BPROTO_T_PING, 3, "x", 1);
    bool paused = false;
    CHECK_EQ(hs_rx_feed(&SA0, w, n + n2, s_now, &paused), n);   /* the PING stays out */
    CHECK(paused);
    CHECK_EQ(SA0.rx_ctr, 1);
    size_t ngot = 0;
    for (int i = 0; i < 10 && ngot < sizeof(payload); i++) {
        ngot += drain_h2b(got + ngot, sizeof(got) - ngot);
        s_now += 10;
        hs_poll(&SA0, s_now);                                    /* re-delivers the opened frame */
        CHECK_EQ(SA0.rx_ctr, 1);
        CHECK_EQ(hs_state(&SA0), HS_READY);
    }
    ngot += drain_h2b(got + ngot, sizeof(got) - ngot);
    CHECK_EQ(ngot, sizeof(payload));
    CHECK_MEM(got, payload, sizeof(payload));
    CHECK(!hs_rx_paused(&SA0));
    CHECK_EQ(L.dropped_bytes, 0);
    CHECK_EQ(hs_rx_feed(&SA0, w + n, n2, s_now, &paused), n2);
    CHECK(!paused);
    CHECK_EQ(SA0.rx_ctr, 2);
    bcmd_t c;
    CHECK(bcmdq_pop(&L.cmdq, &c));
    CHECK_EQ(c.id, 3);

    /* command queue full: 4 queued, the 5th waits opened in the parser */
    size_t off = 0;
    for (int i = 0; i < 6; i++) {
        off += build(&CA0, w + off, BPROTO_T_PING, (uint16_t)(10 + i), NULL, 0);
    }
    CHECK_EQ(hs_rx_feed(&SA0, w, off, s_now, &paused), 5 * 24);
    CHECK(paused);
    CHECK_EQ(SA0.rx_ctr, 7);
    hs_poll(&SA0, s_now);                                        /* still full */
    CHECK(hs_rx_paused(&SA0));
    CHECK_EQ(SA0.rx_ctr, 7);
    for (int i = 0; i < 4; i++) {
        CHECK(bcmdq_pop(&L.cmdq, &c));
        CHECK_EQ(c.id, 10 + i);
    }
    hs_poll(&SA0, s_now);
    CHECK(!hs_rx_paused(&SA0));
    CHECK_EQ(hs_rx_feed(&SA0, w + 5 * 24, 24, s_now, &paused), 24);
    CHECK_EQ(SA0.rx_ctr, 8);
    CHECK(bcmdq_pop(&L.cmdq, &c));
    CHECK_EQ(c.id, 14);
    CHECK(bcmdq_pop(&L.cmdq, &c));
    CHECK_EQ(c.id, 15);
    CHECK_EQ(hs_state(&SA0), HS_READY);
}

/* Wire length below the tag size: DECRYPT_FAILED (sealed), the session ends. */
static void test_enc_short_frames(void)
{
    static const size_t lens[] = { 0, 1, 15 };
    for (size_t i = 0; i < sizeof(lens) / sizeof(lens[0]); i++) {
        setup();
        (void)handshake(&CA0, &SA0, 1, BPROTO_HELLO_ENCRYPTION);
        uint8_t w[64];
        uint8_t junk[16];
        memset(junk, 0x33, sizeof(junk));
        size_t n = bproto_frame(w, sizeof(w), BPROTO_T_PING, 1, junk, lens[i]);
        CHECK_EQ(send_raw(&CA0, w, n), n);
        CHECK_EQ(hs_state(&SA0), HS_CLOSING);
        CHECK(hs_take_closing(&SA0));
        expect_error(&CA0, BPROTO_DECRYPT_FAILED);
        CHECK_EQ(CA0.k.rx, 1);                   /* counter 0: nothing sealed before */
        expect_nothing(&CA0);
        CHECK(all_zero(SA0.key_h2b, 32) && all_zero(SA0.key_b2h, 32));
        CHECK_EQ(want_gen(), 0);
    }
}

/* Any changed bit (header = AAD, ciphertext, tag) fails. */
static void test_enc_tamper(void)
{
    static const int pos[] = { 2, 3, 4, 5, 8, 9, 11, 12, 27 };   /* type, flags, id, ct, tag */
    for (size_t i = 0; i < sizeof(pos) / sizeof(pos[0]); i++) {
        setup();
        uint32_t g = handshake(&CA0, &SA0, 1, BPROTO_HELLO_ENCRYPTION);
        bt_push(g, true, BPROTO_T_BRIDGE_READY, 0, "s", 1);
        hs_tx_fill(&SA0, s_now);
        expect(&CA0, BPROTO_T_BRIDGE_READY);
        uint8_t w[64];
        size_t n = build(&CA0, w, BPROTO_T_PING, 0x0102, "abcd", 4);
        CHECK_EQ(n, 28);
        w[pos[i]] ^= 0x01;
        CHECK_EQ(send_raw(&CA0, w, n), n);
        CHECK_EQ(hs_state(&SA0), HS_CLOSING);
        expect_error(&CA0, BPROTO_DECRYPT_FAILED);   /* counter 1 */
        bcmd_t c;
        CHECK(!bcmdq_pop(&L.cmdq, &c));
    }
}

/* Replayed and swapped frames fail (the receiver's counter moved on / does
   not match). */
static void test_enc_replay_swap(void)
{
    setup();
    (void)handshake(&CA0, &SA0, 1, BPROTO_HELLO_ENCRYPTION);
    uint8_t w[64];
    size_t n = build(&CA0, w, BPROTO_T_PING, 1, "r", 1);
    CHECK_EQ(send_raw(&CA0, w, n), n);
    CHECK_EQ(hs_state(&SA0), HS_READY);
    CHECK_EQ(send_raw(&CA0, w, n), n);           /* replay */
    CHECK_EQ(hs_state(&SA0), HS_CLOSING);
    expect_error(&CA0, BPROTO_DECRYPT_FAILED);

    setup();
    (void)handshake(&CA0, &SA0, 1, BPROTO_HELLO_ENCRYPTION);
    uint8_t a[64], b[64];
    size_t na = build(&CA0, a, BPROTO_T_PING, 1, "a", 1);
    size_t nb = build(&CA0, b, BPROTO_T_PING, 2, "b", 1);
    CHECK_EQ(send_raw(&CA0, b, nb), nb);         /* counter 1 first */
    CHECK_EQ(hs_state(&SA0), HS_CLOSING);
    expect_error(&CA0, BPROTO_DECRYPT_FAILED);
    (void)na;

    /* A frame sealed for the other direction (reflection) fails as well. */
    setup();
    (void)handshake(&CA0, &SA0, 1, BPROTO_HELLO_ENCRYPTION);
    n = ehost_seal_with(CA0.k.kb2h, 0, BPROTO_T_PING, 1, "z", 1, w);
    CHECK_EQ(send_raw(&CA0, w, n), n);
    expect_error(&CA0, BPROTO_DECRYPT_FAILED);
}

/* Plaintext limit 4080: a 4096-byte wire frame is accepted, 4097 is
   FRAME_TOO_LARGE (checked before decryption; the ERROR is sealed). */
static void test_enc_limits(void)
{
    setup();
    uint32_t g = handshake(&CA0, &SA0, 1, BPROTO_HELLO_ENCRYPTION);
    attach_h2b(g, 7);
    static uint8_t payload[BPROTO_ENC_MAX_PLAIN], got[BPROTO_ENC_MAX_PLAIN];
    for (size_t i = 0; i < sizeof(payload); i++) {
        payload[i] = (uint8_t)(i ^ (i >> 8));
    }
    static uint8_t w[BPROTO_MAX_FRAME + 64];
    size_t n = build(&CA0, w, BPROTO_T_DATA, 7, payload, sizeof(payload));
    CHECK_EQ(n, BPROTO_MAX_FRAME);
    CHECK_EQ(send_raw(&CA0, w, n), n);
    size_t ngot = 0;
    for (int i = 0; i < 10 && ngot < sizeof(payload); i++) {
        ngot += drain_h2b(got + ngot, sizeof(got) - ngot);
        hs_poll(&SA0, s_now);
    }
    ngot += drain_h2b(got + ngot, sizeof(got) - ngot);
    CHECK_EQ(ngot, sizeof(payload));
    CHECK_MEM(got, payload, sizeof(payload));
    CHECK_EQ(hs_state(&SA0), HS_READY);

    /* 4097: only the header is read */
    uint8_t h[8];
    bproto_hdr_encode(h, BPROTO_T_DATA, 7, BPROTO_MAX_PAYLOAD + 1);
    CHECK_EQ(send_raw(&CA0, h, 8), 8);
    CHECK_EQ(hs_state(&SA0), HS_CLOSING);
    expect_error(&CA0, BPROTO_FRAME_TOO_LARGE);
    CHECK_EQ(CA0.k.rx, 1);
}

/* Fill the TX buffer with sealed frames none of which went out. */
static void fill_unsent(uint32_t g)
{
    static uint8_t big[BPROTO_DATA_EMIT_MAX];
    memset(big, 0x5C, sizeof(big));
    bt_push(g, true, BPROTO_T_BRIDGE_READY, 0, "status", 6);   /* 30 sealed */
    bt_push(g, false, BPROTO_T_DATA, 3, big, sizeof(big));     /* 1048 */
    bt_push(g, false, BPROTO_T_DATA, 3, big, 40);              /* 64 */
    bt_push(g, false, BPROTO_T_DATA, 3, big, 40);              /* does not fit */
    hs_tx_fill(&SA0, s_now);
}

/* tx_drop_unsent: the dropped frames' counters are reused by the ERROR so the
   wire stays contiguous; a frame partly handed out is kept; plaintext
   handshake frames are kept. */
static void test_enc_drop_rewind(void)
{
    /* (a) nothing sent: all dropped, the ERROR gets counter 0 */
    setup();
    uint32_t g = handshake(&CA0, &SA0, 1, BPROTO_HELLO_ENCRYPTION);
    fill_unsent(g);
    CHECK_EQ(SA0.tx_ctr, 3);
    CHECK_EQ(SA0.tx_len, 30 + 1048 + 64);
    uint8_t body[64];
    size_t bl = hello_body(body, 1);
    CHECK_EQ(send_frame(&CA0, BPROTO_T_HELLO, 0, body, bl), bl + 24);   /* HELLO after READY: fatal */
    CHECK_EQ(hs_state(&SA0), HS_CLOSING);
    expect_error(&CA0, BPROTO_UNEXPECTED_MESSAGE);
    CHECK_EQ(CA0.k.rx, 1);                       /* it opened with counter 0 */
    expect_nothing(&CA0);

    /* (b) the first frame partly handed out: kept whole, ERROR counter 1 */
    setup();
    g = handshake(&CA0, &SA0, 1, BPROTO_HELLO_ENCRYPTION);
    fill_unsent(g);
    pull_n(&CA0, 5);
    blink_lock(&L);
    L.kill_gen = g;
    L.kill_code = BPROTO_SLOW_CONSUMER;
    blink_unlock(&L);
    hs_poll(&SA0, s_now);
    CHECK_EQ(hs_state(&SA0), HS_CLOSING);
    expect(&CA0, BPROTO_T_BRIDGE_READY);
    CHECK_MEM(F.p, "status", 6);
    expect_error(&CA0, BPROTO_SLOW_CONSUMER);
    CHECK_EQ(CA0.k.rx, 2);
    expect_nothing(&CA0);

    /* (c) the big DATA (counter 1) partly out, BRIDGE_READY fully: DATA
       kept, the small one dropped, ERROR counter 2 */
    setup();
    g = handshake(&CA0, &SA0, 1, BPROTO_HELLO_ENCRYPTION);
    fill_unsent(g);
    pull_n(&CA0, 30 + 100);
    blink_lock(&L);
    L.kill_gen = g;
    L.kill_code = BPROTO_SLOW_CONSUMER;
    blink_unlock(&L);
    hs_poll(&SA0, s_now);
    expect(&CA0, BPROTO_T_BRIDGE_READY);
    expect(&CA0, BPROTO_T_DATA);
    CHECK_EQ(F.len, BPROTO_DATA_EMIT_MAX);
    expect_error(&CA0, BPROTO_SLOW_CONSUMER);
    CHECK_EQ(CA0.k.rx, 3);
    expect_nothing(&CA0);

    /* (d) AUTH_OK not taken yet: kept (plaintext), sealed ones dropped,
       ERROR counter 0 */
    setup();
    CHECK(do_hello(&CA0, &SA0, 1, BPROTO_HELLO_ENCRYPTION));
    do_auth(&CA0);
    g = hs_gen(&SA0);
    fill_unsent(g);
    CHECK_EQ(SA0.tx_ctr, 2);                     /* 40 (AUTH_OK) + 30 + 1048 fill the buffer */
    blink_lock(&L);
    L.kill_gen = g;
    L.kill_code = BPROTO_SLOW_CONSUMER;
    blink_unlock(&L);
    hs_poll(&SA0, s_now);
    take_auth_ok(&CA0);
    expect_error(&CA0, BPROTO_SLOW_CONSUMER);
    CHECK_EQ(CA0.k.rx, 1);
    expect_nothing(&CA0);
}

/* A full-size sealed DATA in flight plus the sealed ERROR fit (HS_TX_BUF). */
static void test_enc_full_size_fit(void)
{
    setup();
    uint32_t g = handshake(&CA0, &SA0, 1, BPROTO_HELLO_ENCRYPTION);
    static uint8_t big[BPROTO_DATA_EMIT_MAX];
    for (size_t i = 0; i < sizeof(big); i++) {
        big[i] = (uint8_t)(i * 3);
    }
    bt_push(g, true, BPROTO_T_DATA, 3, big, sizeof(big));
    bt_push(g, false, BPROTO_T_DATA, 3, big, 80);
    hs_tx_fill(&SA0, s_now);
    CHECK_EQ(SA0.tx_len, 1048);                  /* the sealed 80-byte DATA (104) does not fit behind it */
    pull_n(&CA0, 1);                             /* the big one is in flight */
    blink_lock(&L);
    L.kill_gen = g;
    L.kill_code = BPROTO_SLOW_CONSUMER;
    blink_unlock(&L);
    hs_poll(&SA0, s_now);
    CHECK_EQ(SA0.tx_len, 1048 + 8 + 5 + strlen("host too slow") + 16);   /* no drop needed */
    CHECK(SA0.tx_len <= HS_TX_BUF);
    expect(&CA0, BPROTO_T_DATA);
    CHECK_EQ(F.len, sizeof(big));
    CHECK_MEM(F.p, big, sizeof(big));
    expect_error(&CA0, BPROTO_SLOW_CONSUMER);   /* counter 1 */
    CHECK_EQ(CA0.k.rx, 2);
    CHECK(HS_TX_BUF >= 8 + 1024 + 16 + 8 + 5 + 64 + 16);
}

/* Pre-emption: the old session's SESSION_REPLACED is sealed with ITS keys
   and counter; keys / counters are per session (same and other carrier). */
static void test_enc_preempt(void)
{
    /* same carrier */
    setup();
    uint32_t g1 = handshake(&CA0, &SA0, 1, BPROTO_HELLO_ENCRYPTION);
    bt_push(g1, true, BPROTO_T_BRIDGE_READY, 0, "one", 3);
    hs_tx_fill(&SA0, s_now);
    expect(&CA0, BPROTO_T_BRIDGE_READY);
    CHECK(send_frame(&CA0, BPROTO_T_PING, 1, NULL, 0) == 24);
    uint32_t g2 = handshake(&CA1, &SA1, 2, BPROTO_HELLO_ENCRYPTION);
    CHECK(g2 != g1);
    CHECK(memcmp(CA0.k.kb2h, CA1.k.kb2h, 32) != 0);
    CHECK_EQ(hs_state(&SA0), HS_CLOSING);
    CHECK(all_zero(SA0.key_b2h, 32) && all_zero(SA0.key_h2b, 32));
    CHECK(recv_frame(&CA0, &F));
    CHECK(F.ok);                                  /* opened with CA0's key, counter 1 */
    CHECK_EQ(F.type, BPROTO_T_ERROR);
    CHECK_EQ(bproto_get_u16(F.p), BPROTO_SESSION_REPLACED);
    CHECK_EQ(CA0.k.rx, 2);
    bt_push(g2, true, BPROTO_T_BRIDGE_READY, 0, "two", 3);
    hs_tx_fill(&SA1, s_now);
    expect(&CA1, BPROTO_T_BRIDGE_READY);          /* counter 0 of the new session */
    CHECK_MEM(F.p, "two", 3);
    CHECK_EQ(CA1.k.rx, 1);
    CHECK_EQ(send_frame(&CA1, BPROTO_T_PING, 7, NULL, 0), 24);   /* its h2b counter starts at 0 */
    CHECK_EQ(hs_state(&SA1), HS_READY);

    /* other carrier, the new host plaintext: the old one still gets a sealed ERROR */
    setup();
    g1 = handshake(&CA0, &SA0, 1, BPROTO_HELLO_ENCRYPTION);
    bt_push(g1, true, BPROTO_T_BRIDGE_READY, 0, "one", 3);
    hs_tx_fill(&SA0, s_now);
    expect(&CA0, BPROTO_T_BRIDGE_READY);
    (void)handshake(&CB, &SB, 1, 0);
    CHECK(!CB.enc);
    CHECK_EQ(hs_state(&SA0), HS_READY);
    hs_poll(&SA0, s_now);
    CHECK_EQ(hs_state(&SA0), HS_CLOSING);
    expect_error(&CA0, BPROTO_SESSION_REPLACED);
    CHECK_EQ(CA0.k.rx, 2);

    /* other carrier, both encrypted */
    setup();
    g1 = handshake(&CA0, &SA0, 1, BPROTO_HELLO_ENCRYPTION);
    (void)handshake(&CB, &SB, 1, BPROTO_HELLO_ENCRYPTION);
    CHECK(memcmp(CA0.k.kh2b, CB.k.kh2b, 32) != 0);
    hs_poll(&SA0, s_now);
    expect_error(&CA0, BPROTO_SESSION_REPLACED);
    CHECK_EQ(CA0.k.rx, 1);
    CHECK_EQ(send_frame(&CB, BPROTO_T_PING, 7, NULL, 0), 24);
    CHECK_EQ(hs_state(&SB), HS_READY);
    (void)g1;
}

/* Keys and counters are wiped when the session ends. */
static void test_enc_keys_wiped(void)
{
    setup();
    (void)handshake(&CA0, &SA0, 1, BPROTO_HELLO_ENCRYPTION);
    CHECK(!all_zero(SA0.key_h2b, 32));
    CHECK(!all_zero(SA0.key_b2h, 32));
    hs_reset(&SA0);
    CHECK(all_zero(SA0.key_h2b, 32) && all_zero(SA0.key_b2h, 32));
    CHECK(!SA0.enc && !SA0.enc_tx && !SA0.enc_rx);
    CHECK_EQ(SA0.tx_ctr, 0);
    CHECK_EQ(SA0.rx_ctr, 0);

    /* host ERROR (sealed): closes, no reply, keys gone */
    setup();
    (void)handshake(&CA0, &SA0, 1, BPROTO_HELLO_ENCRYPTION);
    uint8_t body[16];
    bproto_error_t e = { BPROTO_AUTH_FAILED, 0, (const uint8_t *)"bad mac", 7 };
    size_t bl = bproto_enc_error(body, sizeof(body), &e);
    CHECK_EQ(send_frame(&CA0, BPROTO_T_ERROR, 0, body, bl), bl + 24);
    CHECK_EQ(hs_state(&SA0), HS_CLOSING);
    CHECK(!hs_tx_pending(&SA0));
    CHECK(all_zero(SA0.key_h2b, 32) && all_zero(SA0.key_b2h, 32));

    /* failed AUTH after an encrypted HELLO: ERROR in clear, nothing derived */
    setup();
    CHECK(do_hello(&CA0, &SA0, 1, BPROTO_HELLO_ENCRYPTION));
    uint8_t bad[32] = { 0 };
    CHECK_EQ(send_frame(&CA0, BPROTO_T_AUTH, 0, bad, 32), 40);
    expect_error(&CA0, BPROTO_AUTH_FAILED);
    CHECK_EQ(F.wire_len, 8 + 5 + strlen("bad mac"));
    CHECK(all_zero(SA0.key_h2b, 32) && all_zero(SA0.key_b2h, 32));
}

/* The platform cannot seal: no frame (in particular no plaintext one) goes
   out, the session is closed abortively. */
static void test_enc_aead_failure(void)
{
    setup();
    uint32_t g = handshake(&CA0, &SA0, 1, BPROTO_HELLO_ENCRYPTION);
    g_host_aead_fail = 1;
    bt_push(g, true, BPROTO_T_BRIDGE_READY, 0, "status", 6);
    hs_tx_fill(&SA0, s_now);
    g_host_aead_fail = 0;
    CHECK_EQ(hs_state(&SA0), HS_CLOSING);
    CHECK(!hs_tx_pending(&SA0));
    const char *why = NULL;
    CHECK_EQ(hs_close_request(&SA0, &why), HS_CLOSE_ABORTIVE);
    CHECK_EQ(want_gen(), 0);
    expect_nothing(&CA0);

    /* ... also for the final ERROR of a fatal error */
    setup();
    (void)handshake(&CA0, &SA0, 1, BPROTO_HELLO_ENCRYPTION);
    g_host_aead_fail = 1;
    uint8_t w[8];
    bproto_hdr_encode(w, BPROTO_T_PING, 0, 5);   /* short: DECRYPT_FAILED */
    (void)send_raw(&CA0, w, 8);
    uint8_t junk[5] = { 0 };
    (void)send_raw(&CA0, junk, 5);
    g_host_aead_fail = 0;
    CHECK_EQ(hs_state(&SA0), HS_CLOSING);
    CHECK(!hs_tx_pending(&SA0));
    CHECK_EQ(hs_close_request(&SA0, NULL), HS_CLOSE_ABORTIVE);
}

static void test_enc_config(void)
{
    bridge_config_t c;
    bridge_config_set_defaults(&c);
    CHECK(c.encryption_enable);
    CHECK(!c.encryption_required);
    c.psk = "x";
    CHECK_EQ(bridge_config_validate(&c), 0);
    c.encryption_required = true;
    CHECK_EQ(bridge_config_validate(&c), 0);
    c.encryption_enable = false;
    CHECK_EQ(bridge_config_validate(&c), -1);   /* required without enable */
    c.encryption_required = false;
    CHECK_EQ(bridge_config_validate(&c), 0);
    c.encryption_enable = true;
    c.encryption_required = true;
    c.auth_required = false;
    c.psk = NULL;
    CHECK_EQ(bridge_config_validate(&c), -1);   /* required without auth: fail closed */
    c.encryption_required = false;
    CHECK_EQ(bridge_config_validate(&c), 0);    /* optional offer without auth: accepted, bridge_init() turns it off */
    c.encryption_enable = false;
    CHECK_EQ(bridge_config_validate(&c), 0);    /* plaintext, no auth (dev mode) */
    c.auth_required = true;
    c.psk = "x";
    c.encryption_enable = true;
    c.encryption_required = true;
    CHECK_EQ(bridge_config_validate(&c), 0);    /* required with auth and enable */
    CHECK_EQ(BPROTO_ENCRYPTION_REQUIRED, 0x010B);
    CHECK_EQ(BPROTO_DECRYPT_FAILED, 0x010C);
    CHECK(strcmp(bproto_error_name(BPROTO_ENCRYPTION_REQUIRED), "ENCRYPTION_REQUIRED") == 0);
    CHECK(strcmp(bproto_error_name(BPROTO_DECRYPT_FAILED), "DECRYPT_FAILED") == 0);
    CHECK_EQ(BPROTO_ENC_MAX_PLAIN, 4080);
}

void suite_enc(void)
{
    g_test_name = "enc";
    RUN(test_enc_rfc8439);
    RUN(test_enc_helpers);
    RUN(test_enc_vectors);
    RUN(test_enc_config);
    RUN(test_enc_negotiation);
    RUN(test_enc_unknown_flag_bits);
    RUN(test_enc_flags_bound);
    RUN(test_enc_first_frames);
    RUN(test_enc_auth_redelivery);
    RUN(test_enc_rx_paused);
    RUN(test_enc_short_frames);
    RUN(test_enc_tamper);
    RUN(test_enc_replay_swap);
    RUN(test_enc_limits);
    RUN(test_enc_drop_rewind);
    RUN(test_enc_full_size_fit);
    RUN(test_enc_preempt);
    RUN(test_enc_keys_wiped);
    RUN(test_enc_aead_failure);
}
