/* Host pairing (BRIDGE_PROTOCOL.md §4.5): crypto (X25519 RFC 7748, HKDF RFC
   5869, the §4.5 KDF against tools/tests/vectors.json "pairing"), codec,
   the session state machine on a hand-made link (two carriers, no manager;
   the X25519 hook in its three modes, see host_pairing.h), the BLE transport
   with the REAL manager / link and a TCP stand-in, and bridge_init() with
   pairing (forked child).  Time: an injected clock (bplat_now_ms() and every
   `now` passed to the sessions are the same value). */
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

#include "ble_transport.h"
#include "bridge.h"
#include "bridge_link.h"
#include "bridge_manager.h"
#include "bridge_pairing.h"
#include "bridge_proto.h"
#include "enc_host.h"
#include "fake_ble.h"
#include "fake_bt.h"
#include "host_pairing.h"
#include "host_platform.h"
#include "host_session.h"
#include "sha256.h"
#include "test_util.h"
#include "vectors.h"
#include "x25519.h"

#define OLD_PSK  "configured-old-psk"
#define H2B_CAP  256u
#define CMDQ_CAP 4u
#define RXBUF    BRIDGE_BLE_RX_BUFFER_DEFAULT
#define T0       5000000u
#define TICK_MS  100u
#define WINDOW   60000u
#define CAR_A    0u           /* TCP-like (BLINK_CARRIER_TCP) */
#define CAR_B    1u           /* BLE-like (BLINK_CARRIER_BLE) */

static bridge_link_t L;
static bridge_rtcfg_t CFG;
static uint8_t s_b2h[8192];
static uint8_t s_h2b[H2B_CAP];
static bcmd_t s_cmds[CMDQ_CAP];
static bplat_mutex_t *s_mutex;
static int s_wake = -1;

static hs_ctx_t XA, XB;
static hs_session_t SA0, SA1, SB;
static uint8_t s_rx[3][HS_RX_BUF];
static uint8_t s_tx[3][HS_TX_BUF];
static int s_wakes[BLINK_MAX_CARRIERS];
static uint64_t s_now;

/* Host keys: RFC 7748 §6.1 Alice (the vector's Host). */
static const char HOST_PRIV_HEX[] = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
static const char BRIDGE_PRIV_HEX[] = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb";
static uint8_t HOST_PRIV[32], HOST_PUB[32];
static const uint8_t CNONCE[BPROTO_NONCE_LEN] = { 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80,
                                                  0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0, 0x01 };

typedef struct {
    uint8_t type;
    uint16_t id;
    uint16_t len;
    uint8_t p[BPROTO_MAX_PAYLOAD];
} pframe_t;

static pframe_t F;
static uint8_t s_buf[2 * BPROTO_MAX_FRAME];

static uint64_t clock_now(void) { return s_now; }
static void wake_a(bridge_link_t *l) { (void)l; s_wakes[0]++; }
static void wake_b(bridge_link_t *l) { (void)l; s_wakes[1]++; }

static void hex32(const char *h, uint8_t out[32]) { CHECK_EQ(test_hex(h, out, 32), 32); }

/* ------------------------------------------------------------------------ */
/* Host side, computed independently of bridge_pairing.c                    */
/* ------------------------------------------------------------------------ */

static void ref_hkdf(const uint8_t *salt, size_t sl, const uint8_t *ikm, size_t il, const uint8_t *info, size_t nl,
                     uint8_t *prk_out, uint8_t *okm, size_t olen)
{
    static const uint8_t zero[32];
    uint8_t prk[32], t[32], msg[32 + 256 + 1];
    hmac_sha256(sl ? salt : zero, sl ? sl : 32, ikm, il, prk);
    if (prk_out) {
        memcpy(prk_out, prk, 32);
    }
    size_t done = 0, tl = 0;
    for (unsigned i = 1; done < olen; i++) {
        memcpy(msg, t, tl);
        memcpy(msg + tl, info, nl);
        msg[tl + nl] = (uint8_t)i;
        hmac_sha256(prk, 32, msg, tl + nl + 1, t);
        tl = 32;
        size_t k = olen - done < 32 ? olen - done : 32;
        memcpy(okm + done, t, k);
        done += k;
    }
}

/* The Host's view of the derived PSK (§4.5), NUL-terminated. */
static void host_psk(const uint8_t sn[BPROTO_NONCE_LEN], const uint8_t bridge_pub[32], char psk[65])
{
    uint8_t shared[32], salt[32], info[74], okm[32];
    x25519(shared, HOST_PRIV, bridge_pub);
    memcpy(salt, CNONCE, 16);
    memcpy(salt + 16, sn, 16);
    memcpy(info, "EBRG1 pair", 10);
    memcpy(info + 10, HOST_PUB, 32);
    memcpy(info + 42, bridge_pub, 32);
    ref_hkdf(salt, 32, shared, 32, info, 74, NULL, okm, 32);
    for (int i = 0; i < 32; i++) {
        snprintf(psk + 2 * i, 3, "%02x", okm[i]);
    }
    psk[64] = '\0';
}

static void mac_for(const char *psk, bool host, const uint8_t sn[BPROTO_NONCE_LEN], uint8_t mac[32])
{
    uint8_t msg[44];
    size_t ml = bproto_auth_msg(msg, host, CNONCE, sn);
    hmac_sha256((const uint8_t *)psk, strlen(psk), msg, ml, mac);
}

/* ------------------------------------------------------------------------ */
/* Frames                                                                   */
/* ------------------------------------------------------------------------ */

static size_t mk(uint8_t *out, uint8_t type, uint16_t id, const void *p, size_t len)
{
    return bproto_frame(out, BPROTO_MAX_FRAME, type, id, (const uint8_t *)p, len);
}

static uint8_t s_hello_flags;   /* HELLO.flags of mk_hello (§4.6 test sets ENCRYPTION) */

static size_t mk_hello(uint8_t *out)
{
    bproto_hello_t h;
    uint8_t body[64];
    h.min_version = 1;
    h.max_version = 1;
    memcpy(h.client_nonce, CNONCE, BPROTO_NONCE_LEN);
    h.name = (const uint8_t *)"pair";
    h.name_len = 4;
    h.flags = s_hello_flags;
    return mk(out, BPROTO_T_HELLO, 0, body, bproto_enc_hello(body, sizeof(body), &h));
}

static void report_type(bool got, uint8_t type)
{
    if (got && F.type != type) {
        fprintf(stderr, "  expected %s, got %s\n", bproto_type_name(type), bproto_type_name(F.type));
    }
}

static bool take(hs_session_t *s, pframe_t *f)
{
    const uint8_t *p;
    size_t n = hs_tx_peek(s, &p);
    if (n < BPROTO_HDR_LEN) {
        return false;
    }
    uint16_t len = bproto_get_u16(p + 6);
    if (n < BPROTO_HDR_LEN + (size_t)len) {
        return false;
    }
    f->type = p[2];
    f->id = bproto_get_u16(p + 4);
    f->len = len;
    memcpy(f->p, p + BPROTO_HDR_LEN, len);
    hs_tx_consume(s, BPROTO_HDR_LEN + (size_t)len, s_now);
    return true;
}

static void expect_frame(hs_session_t *s, uint8_t type)
{
    bool got = take(s, &F);
    CHECK(got);
    report_type(got, type);
    CHECK_EQ(F.type, type);
}

static void expect_error(hs_session_t *s, uint16_t code)
{
    expect_frame(s, BPROTO_T_ERROR);
    bproto_error_t e;
    memset(&e, 0, sizeof(e));
    bool ok = F.type == BPROTO_T_ERROR && bproto_dec_error(F.p, F.len, &e) == 0;
    CHECK(ok);
    if (ok && e.code != code) {
        fprintf(stderr, "  ERROR %s \"%.*s\"\n", bproto_error_name(e.code), (int)e.msg_len, (const char *)e.msg);
    }
    CHECK_EQ(e.code, code);
}

static void send_frame(hs_session_t *s, uint8_t type, const void *p, size_t len)
{
    size_t n = mk(s_buf, type, 0, p, len);
    CHECK_EQ(hs_rx_feed(s, s_buf, n, s_now, NULL), n);
}

static void send_auth(hs_session_t *s, const uint8_t sn[BPROTO_NONCE_LEN], const char *psk)
{
    uint8_t mac[32];
    mac_for(psk, true, sn, mac);
    send_frame(s, BPROTO_T_AUTH, mac, sizeof(mac));
}

/* Open + HELLO; returns HELLO_ACK.flags, sn = server nonce. */
static uint8_t hello(hs_session_t *s, uint32_t serial, uint8_t sn[BPROTO_NONCE_LEN])
{
    hs_open(s, s_now, serial, "10.0.0.5");
    size_t n = mk_hello(s_buf);
    CHECK_EQ(hs_rx_feed(s, s_buf, n, s_now, NULL), n);
    expect_frame(s, BPROTO_T_HELLO_ACK);
    bproto_hello_ack_t a;
    CHECK_EQ(bproto_dec_hello_ack(F.p, F.len, &a), 0);
    memcpy(sn, a.server_nonce, BPROTO_NONCE_LEN);
    return a.flags;
}

/* Normal handshake with `psk`; returns the final state. */
static hs_state_t auth_with(hs_session_t *s, uint32_t serial, const char *psk)
{
    uint8_t sn[16];
    (void)hello(s, serial, sn);
    send_auth(s, sn, psk);
    if (hs_state(s) == HS_READY) {
        expect_frame(s, BPROTO_T_AUTH_OK);
        uint8_t mac[32];
        mac_for(psk, false, sn, mac);
        CHECK_MEM(F.p, mac, 32);
    }
    return hs_state(s);
}

/* PAIR_RESPONSE is in the TX buffer: take it, derive the Host's PSK. */
static void take_pair_response(hs_session_t *s, const uint8_t sn[16], char psk[65], uint8_t bridge_pub[32])
{
    expect_frame(s, BPROTO_T_PAIR_RESPONSE);
    CHECK_EQ(F.len, 32);
    memcpy(bridge_pub, F.p, 32);
    host_psk(sn, bridge_pub, psk);
}

/* AUTH with the derived PSK and the checks of a successful commit. */
static void finish_pairing(hs_session_t *s, const uint8_t sn[16], const char *psk)
{
    send_auth(s, sn, psk);
    expect_frame(s, BPROTO_T_AUTH_OK);
    uint8_t mac[32];
    mac_for(psk, false, sn, mac);
    CHECK_MEM(F.p, mac, 32);
    CHECK_EQ(hs_state(s), HS_READY);
}

static bridge_pairing_state_t pstate(void)
{
    bridge_pairing_state_t st;
    bpair_get_state(&L, &st);
    return st;
}

/* The PSK in effect, NUL-terminated. */
static const char *psk_now(void)
{
    static char out[BRIDGE_PSK_MAX + 1];
    uint8_t k[BRIDGE_PSK_MAX];
    uint32_t epoch;
    size_t n = bpair_current_psk(&L, &CFG, k, &epoch);
    memcpy(out, k, n);
    out[n] = '\0';
    return out;
}

static uint32_t want_gen_of(bridge_link_t *l)
{
    blink_lock(l);
    uint32_t g = l->want_gen;
    blink_unlock(l);
    return g;
}

static bool slot_free(void)
{
    blink_lock(&L);
    bool f = L.pair.op == 0 && L.pair.phase == BPAIR_PH_NONE;
    blink_unlock(&L);
    return f;
}

/* ------------------------------------------------------------------------ */
/* Setup: link + config (+ sessions on two carriers, no manager)           */
/* ------------------------------------------------------------------------ */

static void setup_link(bool auth, bool enable, bool bound, uint32_t auto_open)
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
    c.stats_log_interval_ms = 0;
    c.ble_enable = true;
    c.pairing_enable = enable;
    c.pairing_bound = bound;
    c.pairing_auto_open_ms = auto_open;
    memset(&CFG, 0, sizeof(CFG));
    CFG.c = c;
    strcpy(CFG.name, "ESP32 Bridge");
    CFG.name_len = 12;
    CFG.c.bridge_name = CFG.name;
    memcpy(CFG.psk, OLD_PSK, strlen(OLD_PSK));
    CFG.psk_len = (uint8_t)strlen(OLD_PSK);

    fake_bt_reset();
    hpair_reset();
    g_hpair.link = &L;
    s_now = T0;
    g_host_now_hook = clock_now;
    hex32(HOST_PRIV_HEX, HOST_PRIV);
    x25519_base(HOST_PUB, HOST_PRIV);
    memset(s_wakes, 0, sizeof(s_wakes));
}

/* Sessions: A (two slots, TCP-like, wake function) and B (one slot). */
static void setup_sessions(bool auth, bool enable, bool bound, uint32_t auto_open, bool available)
{
    setup_link(auth, enable, bound, auto_open);
    g_hpair.available = available;
    (void)bpair_init(&L, &CFG, bplat_pairing_available());
    hs_ctx_init(&XA, &L, &CFG, "pairA", CAR_A, wake_a);
    hs_init(&SA0, &XA, s_rx[0], s_tx[0]);
    hs_init(&SA1, &XA, s_rx[1], s_tx[1]);
    hs_ctx_init(&XB, &L, &CFG, "pairB", CAR_B, wake_b);
    hs_init(&SB, &XB, s_rx[2], s_tx[2]);
}

/* Supported, unbound, window open (auto-open), SYNC computation. */
static void setup(void) { setup_sessions(true, true, false, WINDOW, true); }

/* ------------------------------------------------------------------------ */
/* Crypto and codec                                                         */
/* ------------------------------------------------------------------------ */

static void test_pair_x25519_rfc7748(void)
{
    uint8_t k[32], u[32], out[32], exp[32];
    /* §5.2 */
    hex32("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4", k);
    hex32("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c", u);
    hex32("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552", exp);
    x25519(out, k, u);
    CHECK_MEM(out, exp, 32);
    hex32("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d", k);
    hex32("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493", u);
    hex32("95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957", exp);
    x25519(out, k, u);
    CHECK_MEM(out, exp, 32);
    /* §5.2 iterations: k = u = 9; k, u = X25519(k, u), k. */
    memset(k, 0, 32);
    k[0] = 9;
    memcpy(u, k, 32);
    /* Both vectors in every build (the sanitizer build too), so the normal
       and the sanitizer run execute the same number of checks. */
    for (int i = 1; i <= 1000; i++) {
        x25519(out, k, u);
        memcpy(u, k, 32);
        memcpy(k, out, 32);
        if (i == 1) {
            hex32("422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079", exp);
            CHECK_MEM(k, exp, 32);
        }
    }
    hex32("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51", exp);
    CHECK_MEM(k, exp, 32);
    /* §6.1 */
    uint8_t a[32], b[32], apub[32], bpub[32], s1[32], s2[32];
    hex32(HOST_PRIV_HEX, a);
    hex32(BRIDGE_PRIV_HEX, b);
    x25519_base(apub, a);
    x25519_base(bpub, b);
    hex32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", exp);
    CHECK_MEM(apub, exp, 32);
    hex32("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f", exp);
    CHECK_MEM(bpub, exp, 32);
    x25519(s1, a, bpub);
    x25519(s2, b, apub);
    hex32("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742", exp);
    CHECK_MEM(s1, exp, 32);
    CHECK_MEM(s2, exp, 32);
}

static void test_pair_hkdf_rfc5869(void)
{
    static const struct {
        const char *ikm, *salt, *info, *prk, *okm;
    } k_cases[] = {
        { "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b", "000102030405060708090a0b0c", "f0f1f2f3f4f5f6f7f8f9",
          "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
          "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865" },
        { "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f"
          "303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f",
          "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f"
          "909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
          "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf"
          "e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
          "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244",
          "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09"
          "da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87" },
        { "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b", "", "",
          "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
          "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8" },
    };
    for (size_t i = 0; i < sizeof(k_cases) / sizeof(k_cases[0]); i++) {
        uint8_t ikm[128], salt[128], info[128], prk[32], okm[128], got[128], rprk[32];
        size_t il = test_hex(k_cases[i].ikm, ikm, sizeof(ikm));
        size_t sl = test_hex(k_cases[i].salt, salt, sizeof(salt));
        size_t nl = test_hex(k_cases[i].info, info, sizeof(info));
        CHECK_EQ(test_hex(k_cases[i].prk, prk, sizeof(prk)), 32);
        size_t ol = test_hex(k_cases[i].okm, okm, sizeof(okm));
        memset(got, 0xAA, sizeof(got));
        CHECK_EQ(bpair_hkdf_sha256(salt, sl, ikm, il, info, nl, got, ol), 0);
        CHECK_MEM(got, okm, ol);
        CHECK_EQ(got[ol], 0xAA);   /* nothing written beyond L */
        /* the test's own reference agrees (PRK too) */
        ref_hkdf(salt, sl, ikm, il, info, nl, rprk, got, ol);
        CHECK_MEM(rprk, prk, 32);
        CHECK_MEM(got, okm, ol);
    }
    uint8_t x[32] = { 0 }, big[200] = { 0 }, out[64];
    CHECK_EQ(bpair_hkdf_sha256(x, 32, x, 32, big, 129, out, 32), -1);   /* info too long */
    CHECK_EQ(bpair_hkdf_sha256(x, 32, x, 32, big, 128, out, 32), 0);
    CHECK_EQ(bpair_hkdf_sha256(x, 32, x, 32, NULL, 0, NULL, 255u * 32u + 1u), -1);
}

static void test_pair_kdf_vector(void)
{
#if HAVE_VECTORS && HAVE_PAIRING_VECTOR
    uint8_t pub[32], shared[32], info[BPROTO_PAIR_INFO_LEN];
    char psk[BPROTO_PAIR_PSK_LEN + 1];
    x25519_base(pub, vec_pair_host_private_key);
    CHECK_MEM(pub, vec_pair_host_public_key, 32);
    x25519_base(pub, vec_pair_bridge_private_key);
    CHECK_MEM(pub, vec_pair_bridge_public_key, 32);
    x25519(shared, vec_pair_bridge_private_key, vec_pair_host_public_key);
    CHECK_MEM(shared, vec_pair_shared_secret, 32);
    x25519(shared, vec_pair_host_private_key, vec_pair_bridge_public_key);
    CHECK_MEM(shared, vec_pair_shared_secret, 32);
    CHECK_EQ(sizeof(vec_pair_hkdf_salt), 32);
    CHECK_MEM(vec_pair_hkdf_salt, vec_pair_client_nonce, 16);
    CHECK_MEM(vec_pair_hkdf_salt + 16, vec_pair_server_nonce, 16);
    CHECK_EQ(bproto_pair_info(info, vec_pair_host_public_key, vec_pair_bridge_public_key), sizeof(vec_pair_hkdf_info));
    CHECK_MEM(info, vec_pair_hkdf_info, sizeof(vec_pair_hkdf_info));
    uint8_t okm[32], prk[32];
    CHECK_EQ(bpair_hkdf_sha256(vec_pair_hkdf_salt, 32, vec_pair_shared_secret, 32, info, sizeof(info), okm, 32), 0);
    CHECK_MEM(okm, vec_pair_okm, 32);
    ref_hkdf(vec_pair_hkdf_salt, 32, vec_pair_shared_secret, 32, info, sizeof(info), prk, okm, 32);
    CHECK_MEM(prk, vec_pair_hkdf_prk, 32);
    memset(psk, 0, sizeof(psk));
    CHECK_EQ(bpair_derive_psk(vec_pair_shared_secret, vec_pair_client_nonce, vec_pair_server_nonce,
                              vec_pair_host_public_key, vec_pair_bridge_public_key, psk), 0);
    CHECK_EQ(strlen(vec_pair_psk), 64);
    CHECK_MEM(psk, vec_pair_psk, 64);
    /* AUTH / AUTH_OK with the derived PSK and this handshake's nonces. */
    uint8_t msg[44], mac[32], f[64];
    size_t ml = bproto_auth_msg(msg, true, vec_pair_client_nonce, vec_pair_server_nonce);
    CHECK_EQ(bplat_hmac_sha256((const uint8_t *)psk, 64, msg, ml, mac), 0);
    CHECK_MEM(mac, vec_pair_mac_host, 32);
    CHECK_EQ(bproto_frame(f, sizeof(f), BPROTO_T_AUTH, 0, mac, 32), sizeof(vec_pair_auth_frame));
    CHECK_MEM(f, vec_pair_auth_frame, sizeof(vec_pair_auth_frame));
    ml = bproto_auth_msg(msg, false, vec_pair_client_nonce, vec_pair_server_nonce);
    CHECK_EQ(bplat_hmac_sha256((const uint8_t *)psk, 64, msg, ml, mac), 0);
    CHECK_MEM(mac, vec_pair_mac_bridge, 32);
    CHECK_EQ(bproto_frame(f, sizeof(f), BPROTO_T_AUTH_OK, 0, mac, 32), sizeof(vec_pair_auth_ok_frame));
    CHECK_MEM(f, vec_pair_auth_ok_frame, sizeof(vec_pair_auth_ok_frame));
    uint8_t body[32];
    CHECK_EQ(bproto_enc_pair_key(body, sizeof(body), vec_pair_host_public_key), 32);
    CHECK_EQ(bproto_frame(f, sizeof(f), BPROTO_T_PAIR_REQUEST, 0, body, 32), sizeof(vec_pair_pair_request_frame));
    CHECK_MEM(f, vec_pair_pair_request_frame, sizeof(vec_pair_pair_request_frame));
    CHECK_EQ(bproto_frame(f, sizeof(f), BPROTO_T_PAIR_RESPONSE, 0, vec_pair_bridge_public_key, 32),
             sizeof(vec_pair_pair_response_frame));
    CHECK_MEM(f, vec_pair_pair_response_frame, sizeof(vec_pair_pair_response_frame));
    /* Every listed low-order key gives an all-zero shared secret. */
    CHECK(VEC_PAIR_ZERO_KEYS >= 1);
    for (int i = 0; i < VEC_PAIR_ZERO_KEYS; i++) {
        x25519(shared, vec_pair_bridge_private_key, vec_pair_zero_keys[i]);
        CHECK(bproto_all_zero(shared, 32));
    }
#else
    /* No shared vector: the same exchange against values computed
       independently (pure-Python RFC 7748 / RFC 5869 reference). */
    uint8_t cn[16], sn[16], hp[32], bp[32], sh[32];
    char psk[BPROTO_PAIR_PSK_LEN];
    for (int i = 0; i < 16; i++) {
        cn[i] = (uint8_t)i;
        sn[i] = (uint8_t)(0xf0 + i);
    }
    hex32("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", hp);
    hex32("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f", bp);
    hex32("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742", sh);
    CHECK_EQ(bpair_derive_psk(sh, cn, sn, hp, bp, psk), 0);
    CHECK_MEM(psk, "398a07fae2bdd3f80a533c86dd3e5695d65e9344d148be9998f745bd43eb4410", 64);
#endif
}

static void test_pair_codec(void)
{
    uint8_t key[32], out[40], got[32];
    for (int i = 0; i < 32; i++) {
        key[i] = (uint8_t)(i * 7 + 1);
    }
    CHECK_EQ(bproto_enc_pair_key(out, 31, key), 0);
    CHECK_EQ(bproto_enc_pair_key(out, sizeof(out), key), 32);
    CHECK_MEM(out, key, 32);
    CHECK_EQ(bproto_dec_pair_key(out, 31, got), BPROTO_E_SHORT);
    CHECK_EQ(bproto_dec_pair_key(out, 33, got), 0);   /* codec: trailing bytes ignored ... */
    CHECK_MEM(got, key, 32);
    CHECK(bproto_pair_request_valid(32));              /* ... but the Bridge accepts exactly 32 */
    CHECK(!bproto_pair_request_valid(31));
    CHECK(!bproto_pair_request_valid(33));
    CHECK(!bproto_pair_request_valid(0));
    CHECK_EQ(BPROTO_T_PAIR_REQUEST, 0x07);
    CHECK_EQ(BPROTO_T_PAIR_RESPONSE, 0x08);
    CHECK_EQ(BPROTO_PAIRING_NOT_ALLOWED, 0x010A);
    CHECK_EQ(BPROTO_HELLO_ACK_PAIRING_SUPPORTED, 0x02);
    CHECK_EQ(BPROTO_HELLO_ACK_PAIRING_OPEN, 0x04);
    CHECK(strcmp(bproto_type_name(BPROTO_T_PAIR_REQUEST), "PAIR_REQUEST") == 0);
    CHECK(strcmp(bproto_type_name(BPROTO_T_PAIR_RESPONSE), "PAIR_RESPONSE") == 0);
    CHECK(strcmp(bproto_error_name(BPROTO_PAIRING_NOT_ALLOWED), "PAIRING_NOT_ALLOWED") == 0);
    char text[64];
    uint8_t okm[32];
    for (int i = 0; i < 32; i++) {
        okm[i] = (uint8_t)(0xf0 + i);
    }
    bproto_pair_psk_text(text, okm);
    CHECK_MEM(text, "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff000102030405060708090a0b0c0d0e0f", 64);
    uint8_t z[32] = { 0 };
    CHECK(bproto_all_zero(z, 32));
    z[31] = 1;
    CHECK(!bproto_all_zero(z, 32));
}

/* ------------------------------------------------------------------------ */
/* Session state machine (hand-made link, two carriers, no manager)          */
/* ------------------------------------------------------------------------ */

/* Successful pairing (SYNC computation): HELLO_ACK flags, PAIR_RESPONSE,
   AUTH / AUTH_OK with the new PSK, commit (store once, bound, window closed,
   PSK replaced); then the old PSK fails and the new one works. */
static void test_pair_success(void)
{
    setup();
    int notes = g_hpair.notify_calls;
    uint8_t sn[16], bpub[32];
    char psk[65];
    CHECK_EQ(hello(&SA0, 1, sn), BPROTO_HELLO_ACK_AUTH_REQUIRED | BPROTO_HELLO_ACK_PAIRING_SUPPORTED |
                                     BPROTO_HELLO_ACK_PAIRING_OPEN);
    send_frame(&SA0, BPROTO_T_PAIR_REQUEST, HOST_PUB, 32);
    CHECK_EQ(g_hpair.start_calls, 1);
    CHECK_EQ(hs_state(&SA0), HS_AUTH);               /* SYNC: result collected at once */
    take_pair_response(&SA0, sn, psk, bpub);
    CHECK_MEM(bpub, g_hpair.last_own_pub, 32);
    CHECK(!slot_free());
    CHECK(pstate().in_progress);
    CHECK_EQ(g_hpair.store_calls, 0);
    finish_pairing(&SA0, sn, psk);
    CHECK_EQ(g_hpair.store_calls, 1);
    CHECK(strcmp(g_hpair.stored_psk, psk) == 0);
    CHECK_EQ(g_hpair.stored_len, 64);
    CHECK(g_hpair.stored_bound);
    CHECK(g_hpair.notify_calls > notes);
    bridge_pairing_state_t st = pstate();
    CHECK(st.supported);
    CHECK(st.bound);
    CHECK(!st.window_open);
    CHECK(!st.in_progress);
    CHECK(slot_free());
    CHECK(strcmp(psk_now(), psk) == 0);
    CHECK(bproto_all_zero(CFG.psk, sizeof(CFG.psk)));   /* the replaced token is wiped */
    CHECK_EQ(CFG.psk_len, 0);
    CHECK(hs_gen(&SA0) != 0);
    CHECK(SA0.pair_op == 0 && !SA0.pair_keyed);
    CHECK(bproto_all_zero((const uint8_t *)SA0.pair_psk, sizeof(SA0.pair_psk)));   /* wiped */

    /* The old PSK is refused, the new one works; the window is closed now. */
    CHECK_EQ(auth_with(&SB, 2, OLD_PSK), HS_CLOSING);
    expect_error(&SB, BPROTO_AUTH_FAILED);
    hs_reset(&SB);
    uint8_t flags = hello(&SB, 3, sn);
    CHECK_EQ(flags, BPROTO_HELLO_ACK_AUTH_REQUIRED | BPROTO_HELLO_ACK_PAIRING_SUPPORTED);
    hs_reset(&SB);
    CHECK_EQ(auth_with(&SB, 4, psk), HS_READY);
    CHECK_EQ(g_hpair.store_calls, 1);
}

/* MANUAL computation: the completion only fills the mailbox and wakes the
   carrier; the session advances in hs_poll() on its own thread. */
static void test_pair_async_completion(void)
{
    setup();
    g_hpair.mode = HPAIR_MANUAL;
    uint8_t sn[16], bpub[32];
    char psk[65];
    (void)hello(&SA0, 1, sn);
    send_frame(&SA0, BPROTO_T_PAIR_REQUEST, HOST_PUB, 32);
    CHECK_EQ(hs_state(&SA0), HS_PAIRING);
    CHECK(hs_handshaking(&SA0));
    CHECK(!hs_tx_pending(&SA0));
    CHECK_EQ(hs_next_deadline(&SA0, UINT64_MAX), T0 + CFG.c.handshake_timeout_ms);
    hs_poll(&SA0, s_now);
    CHECK_EQ(hs_state(&SA0), HS_PAIRING);               /* nothing yet */
    s_now += 700;
    int w = s_wakes[0];
    CHECK(hpair_finish());                              /* "worker thread" */
    CHECK_EQ(s_wakes[0], w + 1);                        /* carrier A woken ... */
    CHECK_EQ(s_wakes[1], 0);
    CHECK_EQ(hs_state(&SA0), HS_PAIRING);               /* ... but no session code ran */
    CHECK(!hs_tx_pending(&SA0));
    hs_poll(&SA0, s_now);
    CHECK_EQ(hs_state(&SA0), HS_AUTH);
    take_pair_response(&SA0, sn, psk, bpub);
    finish_pairing(&SA0, sn, psk);
    CHECK_EQ(g_hpair.store_calls, 1);
    CHECK(pstate().bound);
}

/* Real thread (HPAIR_THREAD): the completion arrives on another thread. */
static void test_pair_thread_completion(void)
{
    setup();
    g_hpair.mode = HPAIR_THREAD;
    g_hpair.hold = true;                                /* the worker waits for hpair_release() */
    g_hpair.delay_ms = 5;
    uint8_t sn[16], bpub[32];
    char psk[65];
    (void)hello(&SA0, 1, sn);
    int w = s_wakes[0];
    send_frame(&SA0, BPROTO_T_PAIR_REQUEST, HOST_PUB, 32);
    CHECK_EQ(hs_state(&SA0), HS_PAIRING);               /* held: nothing can have arrived */
    hs_poll(&SA0, s_now);
    CHECK_EQ(hs_state(&SA0), HS_PAIRING);
    /* Deterministic: let the worker go and wait until it returned (done()
       and its wake-up included); only then read what it wrote. */
    hpair_release();
    CHECK(hpair_join());
    blink_lock(&L);
    bool done = L.pair.phase == BPAIR_PH_COMPUTED;
    blink_unlock(&L);
    CHECK(done);
    CHECK_EQ(g_hpair.done_calls, 1);
    CHECK_EQ(s_wakes[0], w + 1);
    CHECK_EQ(hs_state(&SA0), HS_PAIRING);               /* the session only advances in hs_poll */
    hs_poll(&SA0, s_now);
    take_pair_response(&SA0, sn, psk, bpub);
    finish_pairing(&SA0, sn, psk);
    CHECK(pstate().bound);
}

static void expect_unchanged(int stores)
{
    CHECK_EQ(g_hpair.store_calls, stores);
    CHECK(strcmp(psk_now(), OLD_PSK) == 0);
    bridge_pairing_state_t st = pstate();
    CHECK(!st.bound);
    CHECK(!st.in_progress);
    CHECK(slot_free());
}

/* Window closed (never opened / closed by the API): PAIRING_NOT_ALLOWED. */
static void test_pair_window_closed(void)
{
    setup_sessions(true, true, true, WINDOW, true);   /* bound: no auto-open */
    CHECK(!pstate().window_open);
    uint8_t sn[16];
    CHECK_EQ(hello(&SA0, 1, sn), BPROTO_HELLO_ACK_AUTH_REQUIRED | BPROTO_HELLO_ACK_PAIRING_SUPPORTED);
    send_frame(&SA0, BPROTO_T_PAIR_REQUEST, HOST_PUB, 32);
    CHECK_EQ(hs_state(&SA0), HS_CLOSING);
    expect_error(&SA0, BPROTO_PAIRING_NOT_ALLOWED);
    CHECK_EQ(g_hpair.start_calls, 0);
    CHECK(slot_free());
    CHECK(pstate().bound);
    hs_reset(&SA0);

    /* opened, then closed by the API */
    CHECK_EQ(bpair_open_window(&L, 1000), 0);
    bpair_close_window(&L);
    (void)hello(&SA0, 2, sn);
    send_frame(&SA0, BPROTO_T_PAIR_REQUEST, HOST_PUB, 32);
    expect_error(&SA0, BPROTO_PAIRING_NOT_ALLOWED);
    CHECK_EQ(g_hpair.store_calls, 0);
}

/* Expiry: refused from the deadline on; the tick notifies once; re-opening
   makes pairing possible again. */
static void test_pair_window_expiry(void)
{
    setup_sessions(true, true, false, 1000, true);
    CHECK(pstate().window_open);
    CHECK_EQ(pstate().window_remaining_ms, 1000);
    int notes = g_hpair.notify_calls;
    s_now += 999;
    bpair_tick(&L);
    CHECK_EQ(g_hpair.notify_calls, notes);
    CHECK_EQ(pstate().window_remaining_ms, 1);
    s_now += 1;
    CHECK(!pstate().window_open);                       /* closed at the deadline, before any tick */
    uint8_t sn[16], bpub[32];
    char psk[65];
    CHECK_EQ(hello(&SA0, 1, sn) & BPROTO_HELLO_ACK_PAIRING_OPEN, 0);
    send_frame(&SA0, BPROTO_T_PAIR_REQUEST, HOST_PUB, 32);
    expect_error(&SA0, BPROTO_PAIRING_NOT_ALLOWED);
    hs_reset(&SA0);
    bpair_tick(&L);
    CHECK_EQ(g_hpair.notify_calls, notes + 1);
    bpair_tick(&L);
    CHECK_EQ(g_hpair.notify_calls, notes + 1);          /* once */

    CHECK_EQ(bpair_open_window(&L, 5000), 0);
    CHECK_EQ(g_hpair.notify_calls, notes + 2);
    CHECK(hello(&SA0, 2, sn) & BPROTO_HELLO_ACK_PAIRING_OPEN);
    send_frame(&SA0, BPROTO_T_PAIR_REQUEST, HOST_PUB, 32);
    take_pair_response(&SA0, sn, psk, bpub);
    finish_pairing(&SA0, sn, psk);
    CHECK(pstate().bound);
    CHECK(!pstate().window_open);
}

/* Malformed PAIR_REQUEST (31 / 33 bytes): UNEXPECTED_MESSAGE; nothing changes,
   the window stays open. */
static void test_pair_malformed(void)
{
    static const size_t k_lens[] = { 0, 31, 33 };
    for (size_t i = 0; i < 3; i++) {
        setup();
        uint8_t sn[16], body[40];
        memset(body, 0x42, sizeof(body));
        (void)hello(&SA0, 1, sn);
        send_frame(&SA0, BPROTO_T_PAIR_REQUEST, body, k_lens[i]);
        expect_error(&SA0, BPROTO_UNEXPECTED_MESSAGE);
        CHECK_EQ(g_hpair.start_calls, 0);
        expect_unchanged(0);
        CHECK(pstate().window_open);
    }
}

/* A second PAIR_REQUEST (after PAIR_RESPONSE, or while computing) and any
   other frame while computing: UNEXPECTED_MESSAGE; the slot is released and a
   late result ignored. */
static void test_pair_duplicate(void)
{
    setup();
    uint8_t sn[16], bpub[32];
    char psk[65];
    (void)hello(&SA0, 1, sn);
    send_frame(&SA0, BPROTO_T_PAIR_REQUEST, HOST_PUB, 32);
    take_pair_response(&SA0, sn, psk, bpub);
    send_frame(&SA0, BPROTO_T_PAIR_REQUEST, HOST_PUB, 32);
    expect_error(&SA0, BPROTO_UNEXPECTED_MESSAGE);
    expect_unchanged(0);
    CHECK(pstate().window_open);
    hs_reset(&SA0);

    static const uint8_t k_types[] = { BPROTO_T_PAIR_REQUEST, BPROTO_T_AUTH, BPROTO_T_PING };
    for (int i = 0; i < 3; i++) {
        g_hpair.mode = HPAIR_MANUAL;
        (void)hello(&SA0, (uint32_t)(2 + i), sn);
        send_frame(&SA0, BPROTO_T_PAIR_REQUEST, HOST_PUB, 32);
        CHECK_EQ(hs_state(&SA0), HS_PAIRING);
        uint8_t body[32] = { 0 };
        send_frame(&SA0, k_types[i], body, 32);
        expect_error(&SA0, BPROTO_UNEXPECTED_MESSAGE);
        CHECK(slot_free());
        int w = s_wakes[0];
        CHECK(hpair_finish());                          /* late: ignored */
        CHECK_EQ(s_wakes[0], w);
        CHECK(slot_free());
        hs_reset(&SA0);
    }
    expect_unchanged(0);
}

/* Misplaced: before HELLO -> UNEXPECTED_MESSAGE ("expected HELLO"); after
   READY -> ignored (§2, READY rule 4: only HELLO / AUTH are fatal there). */
static void test_pair_misplaced(void)
{
    setup();
    hs_open(&SA0, s_now, 1, "x");
    send_frame(&SA0, BPROTO_T_PAIR_REQUEST, HOST_PUB, 32);
    expect_error(&SA0, BPROTO_UNEXPECTED_MESSAGE);
    hs_reset(&SA0);
    CHECK_EQ(auth_with(&SA0, 2, OLD_PSK), HS_READY);
    send_frame(&SA0, BPROTO_T_PAIR_REQUEST, HOST_PUB, 32);
    CHECK_EQ(hs_state(&SA0), HS_READY);
    CHECK(!hs_tx_pending(&SA0));
    CHECK_EQ(g_hpair.start_calls, 0);
    /* the AUTH bound the bridge (§4.5) and so closed the automatic window;
       nothing else changed */
    CHECK_EQ(g_hpair.store_calls, 1);
    CHECK(pstate().bound);
    CHECK(!pstate().window_open);
    CHECK(strcmp(psk_now(), OLD_PSK) == 0);
    CHECK(slot_free());
}

/* Low-order public keys: all-zero shared secret -> UNEXPECTED_MESSAGE. */
static void test_pair_zero_shared(void)
{
    static const char *k_keys[] = {
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    };
    for (size_t i = 0; i < sizeof(k_keys) / sizeof(k_keys[0]); i++) {
        setup();
        uint8_t sn[16], key[32];
        hex32(k_keys[i], key);
        (void)hello(&SA0, 1, sn);
        send_frame(&SA0, BPROTO_T_PAIR_REQUEST, key, 32);
        expect_error(&SA0, BPROTO_UNEXPECTED_MESSAGE);
        CHECK_EQ(g_hpair.start_calls, 1);
        expect_unchanged(0);
        CHECK(pstate().window_open);
    }
#if HAVE_VECTORS && HAVE_PAIRING_VECTOR
    for (int i = 0; i < VEC_PAIR_ZERO_KEYS; i++) {
        setup();
        uint8_t sn[16];
        (void)hello(&SA0, 1, sn);
        send_frame(&SA0, BPROTO_T_PAIR_REQUEST, vec_pair_zero_keys[i], 32);
        expect_error(&SA0, BPROTO_UNEXPECTED_MESSAGE);
        expect_unchanged(0);
    }
#endif
}

/* AUTH after PAIR_RESPONSE with the OLD PSK (or garbage): AUTH_FAILED;
   nothing stored, window open, not bound. */
static void test_pair_wrong_auth(void)
{
    setup();
    uint8_t sn[16], bpub[32];
    char psk[65];
    (void)hello(&SA0, 1, sn);
    send_frame(&SA0, BPROTO_T_PAIR_REQUEST, HOST_PUB, 32);
    take_pair_response(&SA0, sn, psk, bpub);
    send_auth(&SA0, sn, OLD_PSK);
    expect_error(&SA0, BPROTO_AUTH_FAILED);
    expect_unchanged(0);
    CHECK(pstate().window_open);
    CHECK_EQ(want_gen_of(&L), 0);
}

/* Persistence fails: ERROR(PAIRING_NOT_ALLOWED) instead of AUTH_OK, no host
   claimed, nothing changes; a later pairing works. */
static void test_pair_store_failure(void)
{
    setup();
    g_hpair.store_rc = -5;
    uint8_t sn[16], bpub[32];
    char psk[65];
    (void)hello(&SA0, 1, sn);
    send_frame(&SA0, BPROTO_T_PAIR_REQUEST, HOST_PUB, 32);
    take_pair_response(&SA0, sn, psk, bpub);
    int notes = g_hpair.notify_calls;
    send_auth(&SA0, sn, psk);
    expect_error(&SA0, BPROTO_PAIRING_NOT_ALLOWED);
    CHECK(!hs_tx_pending(&SA0));                       /* no AUTH_OK */
    CHECK_EQ(hs_state(&SA0), HS_CLOSING);
    CHECK_EQ(hs_gen(&SA0), 0);
    CHECK_EQ(want_gen_of(&L), 0);
    CHECK_EQ(g_hpair.notify_calls, notes);
    expect_unchanged(1);
    CHECK(pstate().window_open);
    hs_reset(&SA0);
    CHECK_EQ(auth_with(&SA0, 2, OLD_PSK), HS_READY);   /* old PSK still in effect */
    CHECK_EQ(g_hpair.store_calls, 2);                  /* its bound mark failed too: still unbound */
    CHECK(!pstate().bound);
    hs_reset(&SA0);
    g_hpair.store_rc = 0;
    (void)hello(&SA1, 3, sn);
    send_frame(&SA1, BPROTO_T_PAIR_REQUEST, HOST_PUB, 32);
    take_pair_response(&SA1, sn, psk, bpub);
    finish_pairing(&SA1, sn, psk);
    CHECK_EQ(g_hpair.store_calls, 3);
    CHECK(pstate().bound);
}

/* The platform cannot start / fails the computation: PAIRING_NOT_ALLOWED,
   the slot is free again. */
static void test_pair_compute_failure(void)
{
    setup();
    uint8_t sn[16], bpub[32];
    char psk[65];
    g_hpair.start_rc = -1;
    (void)hello(&SA0, 1, sn);
    send_frame(&SA0, BPROTO_T_PAIR_REQUEST, HOST_PUB, 32);
    expect_error(&SA0, BPROTO_PAIRING_NOT_ALLOWED);
    expect_unchanged(0);
    hs_reset(&SA0);
    g_hpair.start_rc = 0;
    g_hpair.compute_rc = -7;
    g_hpair.mode = HPAIR_MANUAL;
    (void)hello(&SA0, 2, sn);
    send_frame(&SA0, BPROTO_T_PAIR_REQUEST, HOST_PUB, 32);
    CHECK(hpair_finish());
    hs_poll(&SA0, s_now);
    expect_error(&SA0, BPROTO_PAIRING_NOT_ALLOWED);
    expect_unchanged(0);
    hs_reset(&SA0);
    g_hpair.compute_rc = 0;
    g_hpair.mode = HPAIR_SYNC;
    (void)hello(&SA0, 3, sn);
    send_frame(&SA0, BPROTO_T_PAIR_REQUEST, HOST_PUB, 32);
    take_pair_response(&SA0, sn, psk, bpub);
    finish_pairing(&SA0, sn, psk);
    CHECK(pstate().bound);
}

/* Two carriers: the second PAIR_REQUEST while the first computes gets
   PAIRING_NOT_ALLOWED; the first completes normally. */
static void test_pair_concurrent(void)
{
    setup();
    g_hpair.mode = HPAIR_MANUAL;
    uint8_t sna[16], snb[16], bpub[32];
    char psk[65];
    (void)hello(&SA0, 1, sna);
    (void)hello(&SB, 2, snb);
    send_frame(&SA0, BPROTO_T_PAIR_REQUEST, HOST_PUB, 32);
    CHECK_EQ(hs_state(&SA0), HS_PAIRING);
    send_frame(&SB, BPROTO_T_PAIR_REQUEST, HOST_PUB, 32);
    expect_error(&SB, BPROTO_PAIRING_NOT_ALLOWED);
    CHECK_EQ(g_hpair.start_calls, 1);
    hs_reset(&SB);
    CHECK(hpair_finish());
    CHECK_EQ(s_wakes[1], 0);
    hs_poll(&SA0, s_now);
    take_pair_response(&SA0, sna, psk, bpub);
    /* still in progress (KEYED) until AUTH: B is refused again */
    (void)hello(&SB, 3, snb);
    send_frame(&SB, BPROTO_T_PAIR_REQUEST, HOST_PUB, 32);
    expect_error(&SB, BPROTO_PAIRING_NOT_ALLOWED);
    hs_reset(&SB);
    finish_pairing(&SA0, sna, psk);
    CHECK_EQ(g_hpair.store_calls, 1);
}

/* The session ends while the computation is in flight (carrier closed it,
   handshake timeout): the slot is released at once, but no new computation
   starts until the platform reported the old one; its late result is
   ignored and wakes nobody. */
static void test_pair_end_in_flight(void)
{
    for (int how = 0; how < 2; how++) {
        setup();
        g_hpair.mode = HPAIR_MANUAL;
        uint8_t sn[16], bpub[32];
        char psk[65];
        (void)hello(&SA0, 1, sn);
        send_frame(&SA0, BPROTO_T_PAIR_REQUEST, HOST_PUB, 32);
        uint32_t op1 = g_hpair.last_op;
        if (how == 0) {
            hs_reset(&SA0);                             /* peer went away */
        } else {
            s_now += CFG.c.handshake_timeout_ms;
            (void)hs_tick(&SA0, s_now);
            expect_error(&SA0, BPROTO_HANDSHAKE_TIMEOUT);
            hs_reset(&SA0);
        }
        CHECK(slot_free());
        CHECK(pstate().in_progress);                    /* not available: the computation is in flight */
        (void)hello(&SB, 2, sn);
        send_frame(&SB, BPROTO_T_PAIR_REQUEST, HOST_PUB, 32);
        expect_error(&SB, BPROTO_PAIRING_NOT_ALLOWED);   /* old computation still running */
        hs_reset(&SB);
        int w0 = s_wakes[0], w1 = s_wakes[1];
        CHECK(hpair_finish());
        CHECK_EQ(s_wakes[0], w0);                       /* stale: nobody woken */
        CHECK_EQ(s_wakes[1], w1);
        CHECK(slot_free());
        CHECK(!pstate().in_progress);
        /* now a new pairing works; a duplicate done() for the old op is ignored */
        g_hpair.mode = HPAIR_SYNC;
        s_now = T0 + 100;
        (void)hello(&SB, 3, sn);
        send_frame(&SB, BPROTO_T_PAIR_REQUEST, HOST_PUB, 32);
        uint8_t junk[32] = { 1 };
        bpair_done(&L, op1, 0, junk, junk);
        take_pair_response(&SB, sn, psk, bpub);
        finish_pairing(&SB, sn, psk);
        CHECK_EQ(g_hpair.store_calls, 1);
    }
}

/* A platform that never reports a computation blocks new pairings for
   BPAIR_COMPUTE_GUARD_MS at most. */
static void test_pair_compute_guard(void)
{
    setup_sessions(true, true, false, 10u * BPAIR_COMPUTE_GUARD_MS, true);
    g_hpair.mode = HPAIR_MANUAL;
    uint8_t sn[16];
    (void)hello(&SA0, 1, sn);
    send_frame(&SA0, BPROTO_T_PAIR_REQUEST, HOST_PUB, 32);
    hs_reset(&SA0);
    g_hpair.pending = false;                            /* lost by the platform */
    CHECK(pstate().in_progress);
    s_now += BPAIR_COMPUTE_GUARD_MS - 1;
    CHECK(pstate().in_progress);
    (void)hello(&SA0, 2, sn);
    send_frame(&SA0, BPROTO_T_PAIR_REQUEST, HOST_PUB, 32);
    expect_error(&SA0, BPROTO_PAIRING_NOT_ALLOWED);
    hs_reset(&SA0);
    s_now += 1;
    CHECK(!pstate().in_progress);                       /* same test as bpair_begin */
    (void)hello(&SA0, 3, sn);
    send_frame(&SA0, BPROTO_T_PAIR_REQUEST, HOST_PUB, 32);
    CHECK_EQ(hs_state(&SA0), HS_PAIRING);
    CHECK_EQ(g_hpair.start_calls, 2);
}

/* Platform without pairing support / authentication disabled: no flags,
   PAIR_REQUEST is an unknown handshake frame, AUTH works as before. */
static void test_pair_unsupported(void)
{
    for (int k = 0; k < 3; k++) {
        bool auth = k != 1;
        bool enable = k != 2;
        setup_sessions(auth, enable, false, WINDOW, k != 0);
        CHECK(!bpair_supported(&L));
        bridge_pairing_state_t st = pstate();
        CHECK(!st.supported && !st.window_open && !st.bound);
        CHECK_EQ(bpair_open_window(&L, 1000), -1);
        CHECK_EQ(bpair_clear_binding(&L, "x", 0), BPAIR_E_INVALID);
        uint8_t sn[16];
        CHECK_EQ(hello(&SA0, 1, sn), auth ? BPROTO_HELLO_ACK_AUTH_REQUIRED : 0);
        send_frame(&SA0, BPROTO_T_PAIR_REQUEST, HOST_PUB, 32);
        expect_error(&SA0, BPROTO_UNEXPECTED_MESSAGE);
        CHECK_EQ(g_hpair.start_calls, 0);
        hs_reset(&SA0);
        if (auth) {
            CHECK_EQ(auth_with(&SA0, 2, OLD_PSK), HS_READY);
        }
        bpair_tick(&L);
        CHECK_EQ(g_hpair.notify_calls, 0);
        CHECK_EQ(g_hpair.store_calls, 0);
    }
}

/* The pairing session pre-empts the READY host of the old PSK on another
   carrier (normal promotion, §4.4). */
static void test_pair_preempts_old_host(void)
{
    setup();
    CHECK_EQ(auth_with(&SB, 1, OLD_PSK), HS_READY);
    uint32_t gb = hs_gen(&SB);
    CHECK(!pstate().window_open);                       /* B bound the bridge: automatic window closed */
    CHECK_EQ(bpair_open_window(&L, WINDOW), 0);         /* short press */
    uint8_t sn[16], bpub[32];
    char psk[65];
    (void)hello(&SA0, 2, sn);
    send_frame(&SA0, BPROTO_T_PAIR_REQUEST, HOST_PUB, 32);
    take_pair_response(&SA0, sn, psk, bpub);
    int w = s_wakes[1];
    finish_pairing(&SA0, sn, psk);
    CHECK(hs_gen(&SA0) > gb);
    CHECK_EQ(s_wakes[1], w + 1);                        /* B woken by the claim */
    hs_poll(&SB, s_now);
    expect_error(&SB, BPROTO_SESSION_REPLACED);
}

/* Clear binding: stored first (bound = false), then PSK replaced, unbound,
   window open, the READY host ended with AUTH_FAILED. */
static void test_pair_clear_binding(void)
{
    setup_sessions(true, true, true, 0, true);
    CHECK_EQ(auth_with(&SA0, 1, OLD_PSK), HS_READY);
    uint32_t g = hs_gen(&SA0);
    CHECK_EQ(bpair_clear_binding(&L, "", 1000), BPAIR_E_INVALID);
    CHECK_EQ(bpair_clear_binding(&L, NULL, 1000), BPAIR_E_INVALID);
    char longtok[BRIDGE_PSK_MAX + 2];
    memset(longtok, 'a', sizeof(longtok) - 1);
    longtok[sizeof(longtok) - 1] = '\0';
    CHECK_EQ(bpair_clear_binding(&L, longtok, 1000), BPAIR_E_INVALID);

    g_hpair.store_rc = -1;                              /* store fails: nothing changes */
    CHECK_EQ(bpair_clear_binding(&L, "fresh-token-1", 1000), BPAIR_E_STORED);
    CHECK(pstate().bound);
    CHECK(!pstate().window_open);
    CHECK(strcmp(psk_now(), OLD_PSK) == 0);
    CHECK_MEM(CFG.psk, OLD_PSK, strlen(OLD_PSK));       /* still needed: not wiped */
    CHECK_EQ(L.kill_gen, 0);
    hs_poll(&SA0, s_now);
    CHECK_EQ(hs_state(&SA0), HS_READY);

    g_hpair.store_rc = 0;
    int w = s_wakes[0], notes = g_hpair.notify_calls;
    CHECK_EQ(bpair_clear_binding(&L, "fresh-token-2", 30000), 0);
    CHECK_EQ(g_hpair.store_calls, 2);
    CHECK(strcmp(g_hpair.stored_psk, "fresh-token-2") == 0);
    CHECK(!g_hpair.stored_bound);
    CHECK_EQ(g_hpair.notify_calls, notes + 1);
    bridge_pairing_state_t st = pstate();
    CHECK(!st.bound);
    CHECK(st.window_open);
    CHECK_EQ(st.window_remaining_ms, 30000);
    CHECK(strcmp(psk_now(), "fresh-token-2") == 0);
    CHECK(bproto_all_zero(CFG.psk, sizeof(CFG.psk)));   /* the replaced token is wiped */
    CHECK_EQ(CFG.psk_len, 0);
    CHECK_EQ(L.kill_gen, g);
    CHECK(s_wakes[0] > w);
    hs_poll(&SA0, s_now);
    expect_error(&SA0, BPROTO_AUTH_FAILED);
    CHECK_EQ(hs_state(&SA0), HS_CLOSING);
    CHECK_EQ(want_gen_of(&L), 0);
    hs_reset(&SA0);
    CHECK_EQ(auth_with(&SA0, 2, OLD_PSK), HS_CLOSING);
    expect_error(&SA0, BPROTO_AUTH_FAILED);
    hs_reset(&SA0);
    CHECK_EQ(auth_with(&SA0, 3, "fresh-token-2"), HS_READY);
    hs_reset(&SA0);
    /* no host on line: nothing to kill */
    CHECK_EQ(bpair_clear_binding(&L, "fresh-token-3", 0), 0);
    CHECK_EQ(L.kill_gen, 0);
    CHECK(st.window_open);
}

/* Clear binding aborts a pairing in progress (computing, or waiting for
   AUTH); a clear during a commit's store is refused with BUSY. */
static int s_busy_rc;
static void clear_during_store(void) { s_busy_rc = bpair_clear_binding(&L, "during-store", 0); }

static void test_pair_clear_aborts(void)
{
    setup();
    g_hpair.mode = HPAIR_MANUAL;
    uint8_t sn[16], bpub[32];
    char psk[65];
    (void)hello(&SA0, 1, sn);
    send_frame(&SA0, BPROTO_T_PAIR_REQUEST, HOST_PUB, 32);
    int w = s_wakes[0];
    CHECK_EQ(bpair_clear_binding(&L, "tok-a", WINDOW), 0);
    CHECK(s_wakes[0] > w);
    hs_poll(&SA0, s_now);
    expect_error(&SA0, BPROTO_PAIRING_NOT_ALLOWED);
    hs_reset(&SA0);
    CHECK(hpair_finish());                              /* late, ignored */
    CHECK(slot_free());

    /* waiting for AUTH: the commit finds the slot gone */
    g_hpair.mode = HPAIR_SYNC;
    (void)hello(&SA0, 2, sn);
    send_frame(&SA0, BPROTO_T_PAIR_REQUEST, HOST_PUB, 32);
    take_pair_response(&SA0, sn, psk, bpub);
    CHECK_EQ(bpair_clear_binding(&L, "tok-b", WINDOW), 0);
    send_auth(&SA0, sn, psk);                           /* before any hs_poll */
    expect_error(&SA0, BPROTO_PAIRING_NOT_ALLOWED);
    CHECK_EQ(g_hpair.store_calls, 2);                   /* the two clears only */
    CHECK(strcmp(psk_now(), "tok-b") == 0);
    CHECK(!pstate().bound);
    hs_reset(&SA0);

    /* a clear while the commit stores: BUSY, nothing changed by it */
    (void)hello(&SA0, 3, sn);
    send_frame(&SA0, BPROTO_T_PAIR_REQUEST, HOST_PUB, 32);
    take_pair_response(&SA0, sn, psk, bpub);
    g_hpair.store_hook = clear_during_store;
    s_busy_rc = 99;
    finish_pairing(&SA0, sn, psk);
    g_hpair.store_hook = NULL;
    CHECK_EQ(s_busy_rc, BPAIR_E_BUSY);
    CHECK(strcmp(psk_now(), psk) == 0);
    CHECK(pstate().bound);
}

/* §4.5 "已绑定": the first successful normal AUTH binds an unbound bridge
   (store with the unchanged PSK, bound = true), after AUTH_OK; the
   automatic window closes (test_pair_auth_closes_auto_window); later AUTHs
   store nothing. */
static void test_pair_auth_binds(void)
{
    setup();
    int notes = g_hpair.notify_calls;
    CHECK_EQ(auth_with(&SA0, 1, OLD_PSK), HS_READY);   /* AUTH_OK checked inside */
    CHECK_EQ(g_hpair.store_calls, 1);
    CHECK(strcmp(g_hpair.stored_psk, OLD_PSK) == 0);
    CHECK_EQ(g_hpair.stored_len, strlen(OLD_PSK));
    CHECK(g_hpair.stored_bound);
    CHECK_EQ(g_hpair.notify_calls, notes + 1);
    bridge_pairing_state_t st = pstate();
    CHECK(st.bound);
    CHECK(!st.window_open);                             /* the automatic window closed with it */
    CHECK(!st.in_progress);
    CHECK(strcmp(psk_now(), OLD_PSK) == 0);
    CHECK_MEM(CFG.psk, OLD_PSK, strlen(OLD_PSK));       /* not replaced: not wiped */
    CHECK(hs_gen(&SA0) != 0);
    /* second AUTH (other carrier): no further store */
    CHECK_EQ(auth_with(&SB, 2, OLD_PSK), HS_READY);
    CHECK_EQ(g_hpair.store_calls, 1);
    CHECK_EQ(g_hpair.notify_calls, notes + 1);
    hs_poll(&SA0, s_now);
    expect_error(&SA0, BPROTO_SESSION_REPLACED);
    hs_reset(&SA0);
    hs_reset(&SB);
    /* a pairing is still possible (window opened by a short press) and works
       on the bound bridge */
    CHECK_EQ(bpair_open_window(&L, WINDOW), 0);
    uint8_t sn[16], bpub[32];
    char psk[65];
    (void)hello(&SA0, 3, sn);
    send_frame(&SA0, BPROTO_T_PAIR_REQUEST, HOST_PUB, 32);
    take_pair_response(&SA0, sn, psk, bpub);
    finish_pairing(&SA0, sn, psk);
    CHECK_EQ(g_hpair.store_calls, 2);
    CHECK(!pstate().window_open);

    /* already bound at init: never stored */
    setup_sessions(true, true, true, WINDOW, true);
    CHECK_EQ(auth_with(&SA0, 1, OLD_PSK), HS_READY);
    CHECK_EQ(g_hpair.store_calls, 0);
}

/* The bound mark's store fails: AUTH still succeeds (AUTH_OK, READY), the
   bridge stays unbound, the next successful AUTH tries again. */
static void test_pair_auth_bind_store_fails(void)
{
    setup();
    g_hpair.store_rc = -4;
    int notes = g_hpair.notify_calls;
    CHECK_EQ(auth_with(&SA0, 1, OLD_PSK), HS_READY);
    CHECK_EQ(g_hpair.store_calls, 1);
    CHECK(!pstate().bound);
    CHECK(pstate().window_open);                        /* not bound: the automatic window stays */
    CHECK_EQ(g_hpair.notify_calls, notes);
    CHECK(hs_gen(&SA0) != 0);
    CHECK_EQ(want_gen_of(&L), hs_gen(&SA0));
    hs_reset(&SA0);
    g_hpair.store_rc = 0;
    CHECK_EQ(auth_with(&SA0, 2, OLD_PSK), HS_READY);
    CHECK_EQ(g_hpair.store_calls, 2);
    CHECK(g_hpair.stored_bound);
    CHECK(pstate().bound);
    CHECK(!pstate().window_open);                       /* bound now: closed */
    CHECK_EQ(g_hpair.notify_calls, notes + 1);
}

/* §4.5: the automatic window (bpair_init on an unbound bridge) closes when
   the first normal AUTH binds the bridge - one notification, nothing left to
   expire; a window opened on request (bpair_open_window = short press, or by
   a clear-binding) stays open with its deadline; a failed bound-mark store
   leaves the automatic window open (the next successful AUTH closes it). */
static void test_pair_auth_closes_auto_window(void)
{
    uint8_t sn[16];

    /* (1) the automatic window */
    setup();
    CHECK(pstate().window_open);
    int notes = g_hpair.notify_calls;
    CHECK_EQ(auth_with(&SA0, 1, OLD_PSK), HS_READY);
    CHECK_EQ(g_hpair.store_calls, 1);
    bridge_pairing_state_t st = pstate();
    CHECK(st.bound);
    CHECK(!st.window_open);
    CHECK_EQ(st.window_remaining_ms, 0);
    CHECK_EQ(g_hpair.notify_calls, notes + 1);          /* bound + closed: one notification */
    CHECK_EQ(hello(&SB, 2, sn), BPROTO_HELLO_ACK_AUTH_REQUIRED | BPROTO_HELLO_ACK_PAIRING_SUPPORTED);
    send_frame(&SB, BPROTO_T_PAIR_REQUEST, HOST_PUB, 32);
    expect_error(&SB, BPROTO_PAIRING_NOT_ALLOWED);
    hs_reset(&SB);
    s_now += WINDOW;
    bpair_tick(&L);
    CHECK_EQ(g_hpair.notify_calls, notes + 1);          /* nothing left to expire */

    /* (2) a short press replaced the automatic window before the AUTH */
    setup();
    s_now += 1000;
    CHECK_EQ(bpair_open_window(&L, 30000), 0);
    CHECK_EQ(auth_with(&SA0, 1, OLD_PSK), HS_READY);
    st = pstate();
    CHECK(st.bound);
    CHECK(st.window_open);
    CHECK_EQ(st.window_remaining_ms, 30000);

    /* (3) unbound without an automatic window; short press */
    setup_sessions(true, true, false, 0, true);
    CHECK(!pstate().window_open);
    CHECK_EQ(bpair_open_window(&L, WINDOW), 0);
    CHECK_EQ(auth_with(&SA0, 1, OLD_PSK), HS_READY);
    CHECK_EQ(g_hpair.store_calls, 1);
    CHECK(pstate().bound);
    CHECK(pstate().window_open);

    /* (4) the window of a clear-binding (the user asked for a new pairing) */
    setup_sessions(true, true, true, 0, true);
    CHECK_EQ(bpair_clear_binding(&L, "fresh-token", WINDOW), 0);
    CHECK(!pstate().bound);
    CHECK(pstate().window_open);
    CHECK_EQ(auth_with(&SA0, 1, "fresh-token"), HS_READY);
    CHECK_EQ(g_hpair.store_calls, 2);                   /* the clear, the bound mark */
    CHECK(pstate().bound);
    CHECK(pstate().window_open);

    /* (5) a clear-binding with window_ms = 0 leaves the automatic window as
       it is - still the automatic one */
    setup();
    CHECK_EQ(bpair_clear_binding(&L, "fresh-token", 0), 0);
    CHECK(pstate().window_open);
    CHECK_EQ(auth_with(&SA0, 1, "fresh-token"), HS_READY);
    CHECK(pstate().bound);
    CHECK(!pstate().window_open);

    /* (6) the bound mark's store fails: nothing changes, the window neither */
    setup();
    g_hpair.store_rc = -4;
    notes = g_hpair.notify_calls;
    CHECK_EQ(auth_with(&SA0, 1, OLD_PSK), HS_READY);
    st = pstate();
    CHECK(!st.bound);
    CHECK(st.window_open);
    CHECK_EQ(st.window_remaining_ms, WINDOW);
    CHECK_EQ(g_hpair.notify_calls, notes);
    hs_reset(&SA0);
    g_hpair.store_rc = 0;
    CHECK_EQ(auth_with(&SA0, 2, OLD_PSK), HS_READY);
    CHECK(pstate().bound);
    CHECK(!pstate().window_open);
}

/* Bound mark vs pairing commit: whichever stores first, the other neither
   fails nor runs concurrently. */
static uint8_t s_hook_sn[16];
static const char *s_hook_psk;
static void auth_b_during_store(void)
{
    g_hpair.store_hook = NULL;
    (void)hello(&SB, 9, s_hook_sn);
    send_auth(&SB, s_hook_sn, OLD_PSK);
}
static void auth_a_during_store(void)
{
    g_hpair.store_hook = NULL;
    send_auth(&SA0, s_hook_sn, s_hook_psk);
}

static void test_pair_auth_bind_vs_commit(void)
{
    /* (1) the commit stores; a normal AUTH completes meanwhile: its mark is
       skipped (`storing`), the commit binds anyway and pre-empts it. */
    setup();
    uint8_t sn[16], bpub[32];
    char psk[65];
    (void)hello(&SA0, 1, sn);
    send_frame(&SA0, BPROTO_T_PAIR_REQUEST, HOST_PUB, 32);
    take_pair_response(&SA0, sn, psk, bpub);
    g_hpair.store_hook = auth_b_during_store;
    finish_pairing(&SA0, sn, psk);
    CHECK_EQ(g_hpair.store_calls, 1);                   /* the commit only */
    CHECK(strcmp(g_hpair.stored_psk, psk) == 0);
    CHECK(pstate().bound);
    CHECK(!pstate().window_open);
    CHECK(!pstate().in_progress);
    expect_frame(&SB, BPROTO_T_AUTH_OK);                /* B was ordered before the commit ... */
    hs_poll(&SB, s_now);
    expect_error(&SB, BPROTO_SESSION_REPLACED);         /* ... and is replaced by it */
    CHECK_EQ(want_gen_of(&L), hs_gen(&SA0));

    /* (2) the mark stores; the pairing's AUTH arrives meanwhile: the commit
       waits (no AUTH_OK yet, frame paused) and completes once woken. */
    setup();
    (void)hello(&SA0, 1, sn);
    send_frame(&SA0, BPROTO_T_PAIR_REQUEST, HOST_PUB, 32);
    take_pair_response(&SA0, sn, psk, bpub);
    memcpy(s_hook_sn, sn, 16);
    s_hook_psk = psk;
    g_hpair.store_hook = auth_a_during_store;
    int w = s_wakes[0];
    CHECK_EQ(auth_with(&SB, 2, OLD_PSK), HS_READY);     /* its mark runs the hook */
    CHECK_EQ(g_hpair.store_calls, 1);                   /* the mark; the commit waited */
    CHECK(strcmp(g_hpair.stored_psk, OLD_PSK) == 0);
    CHECK(pstate().bound);
    CHECK(!pstate().window_open);                       /* automatic window closed by the mark; A's
                                                           pairing, accepted before, goes on (§4.5) */
    CHECK_EQ(hs_state(&SA0), HS_AUTH);
    CHECK(hs_rx_paused(&SA0));
    CHECK(!hs_tx_pending(&SA0));                        /* no AUTH_OK yet */
    CHECK_EQ(s_wakes[0], w + 1);                        /* woken when the mark ended */
    hs_poll(&SA0, s_now);                               /* re-delivers AUTH: commit */
    CHECK_EQ(g_hpair.store_calls, 2);
    CHECK(strcmp(g_hpair.stored_psk, psk) == 0);
    expect_frame(&SA0, BPROTO_T_AUTH_OK);
    CHECK_EQ(hs_state(&SA0), HS_READY);
    CHECK(strcmp(psk_now(), psk) == 0);
    CHECK(!pstate().window_open);
    hs_poll(&SB, s_now);
    expect_error(&SB, BPROTO_SESSION_REPLACED);
}

/* PSK epoch: a session whose AUTH was verified against a PSK that is
   replaced before it claims the host gets AUTH_FAILED (no AUTH_OK) and
   pre-empts nobody.  The interleaving point is the unlock right after the
   PSK was read (g_host_unlock_hook). */
static int s_epoch_case;
static uint8_t s_epoch_sn[16];
static char s_epoch_psk[65];
static void replace_psk_now(void)
{
    g_host_unlock_hook = NULL;
    if (s_epoch_case == 0) {
        finish_pairing(&SA0, s_epoch_sn, s_epoch_psk);  /* the other carrier's pairing commits */
    } else {
        CHECK_EQ(bpair_clear_binding(&L, "fresh-token", 0), 0);
    }
}

static void test_pair_epoch_race(void)
{
    for (s_epoch_case = 0; s_epoch_case < 2; s_epoch_case++) {
        setup();
        uint8_t bpub[32], snb[16];
        if (s_epoch_case == 0) {
            (void)hello(&SA0, 1, s_epoch_sn);
            send_frame(&SA0, BPROTO_T_PAIR_REQUEST, HOST_PUB, 32);
            take_pair_response(&SA0, s_epoch_sn, s_epoch_psk, bpub);
        }
        (void)hello(&SB, 2, snb);
        g_host_unlock_hook = replace_psk_now;
        send_auth(&SB, snb, OLD_PSK);                   /* verified against OLD_PSK ... */
        CHECK(g_host_unlock_hook == NULL);              /* (the hook ran) */
        expect_error(&SB, BPROTO_AUTH_FAILED);          /* ... refused at the claim */
        CHECK(!hs_tx_pending(&SB));                     /* no AUTH_OK before it */
        CHECK_EQ(hs_gen(&SB), 0);
        CHECK_EQ(hs_state(&SB), HS_CLOSING);
        CHECK_EQ(g_hpair.store_calls, 1);               /* commit / clear; no bound mark for B */
        if (s_epoch_case == 0) {
            CHECK_EQ(hs_state(&SA0), HS_READY);         /* the paired host is undisturbed */
            CHECK_EQ(want_gen_of(&L), hs_gen(&SA0));
            hs_poll(&SA0, s_now);
            CHECK_EQ(hs_state(&SA0), HS_READY);
            CHECK(!hs_tx_pending(&SA0));
            CHECK(strcmp(psk_now(), s_epoch_psk) == 0);
        } else {
            CHECK_EQ(want_gen_of(&L), 0);
            CHECK(strcmp(psk_now(), "fresh-token") == 0);
            hs_reset(&SB);
            CHECK_EQ(auth_with(&SB, 3, "fresh-token"), HS_READY);
        }
    }
    g_host_unlock_hook = NULL;
}

/* Cross-carrier: A is KEYED (PAIR_RESPONSE sent, AUTH pending).
   (1) B authenticates with the OLD PSK -> READY; A's AUTH commits and
       pre-empts B (SESSION_REPLACED).
   (2) B's AUTH is computed with A's candidate PSK -> AUTH_FAILED for B; A
       is undisturbed and completes. */
static void test_pair_cross_carrier_keyed(void)
{
    setup();
    uint8_t sna[16], snb[16], bpub[32];
    char psk[65];
    (void)hello(&SA0, 1, sna);
    send_frame(&SA0, BPROTO_T_PAIR_REQUEST, HOST_PUB, 32);
    take_pair_response(&SA0, sna, psk, bpub);
    CHECK_EQ(auth_with(&SB, 2, OLD_PSK), HS_READY);
    uint32_t gb = hs_gen(&SB);
    CHECK_EQ(want_gen_of(&L), gb);
    CHECK(!slot_free());                                /* A's pairing untouched ... */
    CHECK(!pstate().window_open);                       /* ... although B's bound mark closed the
                                                           automatic window */
    int w = s_wakes[1];
    finish_pairing(&SA0, sna, psk);
    CHECK(hs_gen(&SA0) > gb);
    CHECK_EQ(s_wakes[1], w + 1);
    hs_poll(&SB, s_now);
    expect_error(&SB, BPROTO_SESSION_REPLACED);
    CHECK(strcmp(psk_now(), psk) == 0);
    CHECK_EQ(g_hpair.store_calls, 2);                   /* B's bound mark, A's commit */

    setup();
    (void)hello(&SA0, 1, sna);
    send_frame(&SA0, BPROTO_T_PAIR_REQUEST, HOST_PUB, 32);
    take_pair_response(&SA0, sna, psk, bpub);
    (void)hello(&SB, 2, snb);
    send_auth(&SB, snb, psk);                           /* A's candidate PSK, B's nonces */
    expect_error(&SB, BPROTO_AUTH_FAILED);
    CHECK_EQ(want_gen_of(&L), 0);
    CHECK(!slot_free());
    CHECK_EQ(hs_state(&SA0), HS_AUTH);
    CHECK(!hs_tx_pending(&SA0));
    CHECK_EQ(g_hpair.store_calls, 0);
    finish_pairing(&SA0, sna, psk);
    CHECK_EQ(g_hpair.store_calls, 1);
    CHECK(pstate().bound);
}

static void test_pair_window_api(void)
{
    setup_sessions(true, true, true, WINDOW, true);
    int notes = g_hpair.notify_calls;
    CHECK_EQ(bpair_open_window(&L, 0), -1);
    CHECK_EQ(g_hpair.notify_calls, notes);
    CHECK_EQ(bpair_open_window(&L, 5000), 0);
    CHECK_EQ(g_hpair.notify_calls, notes + 1);
    s_now += 2000;
    CHECK_EQ(pstate().window_remaining_ms, 3000);
    CHECK_EQ(bpair_open_window(&L, 1000), 0);           /* replaces the deadline */
    CHECK_EQ(pstate().window_remaining_ms, 1000);
    bpair_close_window(&L);
    CHECK(!pstate().window_open);
    CHECK_EQ(pstate().window_remaining_ms, 0);
    CHECK_EQ(g_hpair.notify_calls, notes + 3);
    bpair_close_window(&L);
    CHECK_EQ(g_hpair.notify_calls, notes + 3);          /* no change, no notification */
    /* init: bound -> no auto-open; unbound + 0 -> none either */
    setup_sessions(true, true, false, 0, true);
    CHECK(!pstate().window_open);
    CHECK(!pstate().bound);
}

/* ------------------------------------------------------------------------ */
/* BLE transport, real manager, TCP stand-in                                 */
/* ------------------------------------------------------------------------ */

static const bt_port_callbacks_t *cb;
static uint8_t s_ble_bufs[BLET_BUF_BYTES(RXBUF)];
static int s_posts_seen;
static size_t s_rd;

static bool run(void)
{
    for (int i = 0; i < 200000; i++) {
        if (g_fbt.posts != s_posts_seen) {
            s_posts_seen = g_fbt.posts;
            cb->on_post();
            continue;
        }
        if (fake_ble_pump()) {
            continue;
        }
        return true;
    }
    return false;
}

static void advance(uint64_t ms)
{
    while (ms > 0) {
        uint64_t d = ms > TICK_MS ? TICK_MS : ms;
        s_now += d;
        g_fbt.now += (uint32_t)d;
        ms -= d;
        cb->on_tick();
        CHECK(run());
    }
}

static void setup_ble(bool bound, uint32_t auto_open)
{
    setup_link(true, true, bound, auto_open);
    (void)bpair_init(&L, &CFG, true);
    g_fbt.now = (uint32_t)s_now;
    bmgr_init(&L, &CFG);
    memset(s_wakes, 0, sizeof(s_wakes));
    hs_ctx_init(&XA, &L, &CFG, "tcpT", BLINK_CARRIER_TCP, wake_a);
    hs_init(&SA0, &XA, s_rx[0], s_tx[0]);
    fake_ble_reset(RXBUF);
    CHECK_EQ(blet_init(&L, &CFG, s_ble_bufs), 0);
    bt_port_set_callbacks(bmgr_callbacks());
    cb = bmgr_callbacks();
    cb->on_state(BT_PORT_WORKING);
    s_posts_seen = 0;
    s_rd = 0;
    CHECK(run());
}

static blet_debug_t dbg(void)
{
    blet_debug_t d;
    blet_get_debug(&d);
    return d;
}

static bool ble_take(pframe_t *f)
{
    size_t avail = g_fble.tx_len - s_rd;
    if (avail < BPROTO_HDR_LEN) {
        return false;
    }
    const uint8_t *p = g_fble.tx + s_rd;
    uint16_t len = bproto_get_u16(p + 6);
    if (avail < BPROTO_HDR_LEN + (size_t)len) {
        return false;
    }
    f->type = p[2];
    f->id = bproto_get_u16(p + 4);
    f->len = len;
    memcpy(f->p, p + BPROTO_HDR_LEN, len);
    s_rd += BPROTO_HDR_LEN + (size_t)len;
    return true;
}

static void ble_expect(uint8_t type)
{
    bool got = ble_take(&F);
    CHECK(got);
    report_type(got, type);
    CHECK_EQ(F.type, type);
}

static void ble_expect_error(uint16_t code)
{
    ble_expect(BPROTO_T_ERROR);
    bproto_error_t e;
    CHECK_EQ(bproto_dec_error(F.p, F.len, &e), 0);
    CHECK_EQ(e.code, code);
}

static void ble_send(uint8_t type, const void *p, size_t len)
{
    size_t n = mk(s_buf, type, 0, p, len);
    CHECK_EQ(fake_ble_write(s_buf, n, 9), n);           /* split SDUs */
    CHECK(run());
}

static void ble_hello(uint8_t sn[16], uint8_t *flags)
{
    fake_ble_connect();
    fake_ble_open(64, 64);
    CHECK(run());
    size_t n = mk_hello(s_buf);
    CHECK_EQ(fake_ble_write(s_buf, n, 9), n);
    CHECK(run());
    ble_expect(BPROTO_T_HELLO_ACK);
    bproto_hello_ack_t a;
    CHECK_EQ(bproto_dec_hello_ack(F.p, F.len, &a), 0);
    memcpy(sn, a.server_nonce, 16);
    if (flags) {
        *flags = a.flags;
    }
}

static void ble_auth(const uint8_t sn[16], const char *psk)
{
    uint8_t mac[32];
    mac_for(psk, true, sn, mac);
    ble_send(BPROTO_T_AUTH, mac, 32);
}

static void ble_close_channel(void)
{
    fake_ble_close(BT_LE_PORT_CLOSE_PEER, 0x13);
    fake_ble_disconnect(0x13);
    CHECK(run());
}

/* Pairing over the BLE carrier with the manager: the result arrives "on
   another thread" (MANUAL), is marshalled through service_pending + post to
   the BT thread's service routine, PAIR_RESPONSE goes out over the channel,
   AUTH_OK and BRIDGE_READY follow. */
static void test_pair_ble_success(void)
{
    setup_ble(false, WINDOW);
    g_hpair.mode = HPAIR_MANUAL;
    uint8_t sn[16], flags = 0;
    char psk[65];
    ble_hello(sn, &flags);
    CHECK_EQ(flags, 7);
    ble_send(BPROTO_T_PAIR_REQUEST, HOST_PUB, 32);
    CHECK_EQ(dbg().session, HS_PAIRING);
    CHECK(!ble_take(&F));
    CHECK(hpair_finish());
    CHECK(L.service_pending & BLINK_BIT(BLINK_CARRIER_BLE));   /* only marked + posted */
    CHECK_EQ(dbg().session, HS_PAIRING);
    CHECK(run());                                        /* BT thread: on_post -> service */
    CHECK_EQ(dbg().session, HS_AUTH);
    ble_expect(BPROTO_T_PAIR_RESPONSE);
    host_psk(sn, F.p, psk);
    ble_auth(sn, psk);
    ble_expect(BPROTO_T_AUTH_OK);
    uint8_t mac[32];
    mac_for(psk, false, sn, mac);
    CHECK_MEM(F.p, mac, 32);
    ble_expect(BPROTO_T_BRIDGE_READY);
    CHECK_EQ(dbg().session, HS_READY);
    CHECK_EQ(g_hpair.store_calls, 1);
    CHECK(pstate().bound);
    CHECK(!pstate().window_open);
    CHECK(strcmp(psk_now(), psk) == 0);
    /* the TCP stand-in: old PSK refused, the new one pre-empts BLE */
    CHECK_EQ(auth_with(&SA0, 1, OLD_PSK), HS_CLOSING);
    expect_error(&SA0, BPROTO_AUTH_FAILED);
    hs_reset(&SA0);
    CHECK_EQ(auth_with(&SA0, 2, psk), HS_READY);
    CHECK(run());
    ble_expect_error(BPROTO_SESSION_REPLACED);
    CHECK_EQ(g_fble.violations, 0);
}

/* Next frame of the BLE stream, opened with the host's b2h key / counter. */
static bool ble_take_open(ehost_t *k, pframe_t *f)
{
    static uint8_t w[BPROTO_MAX_FRAME];
    if (!ble_take(f)) {
        return false;
    }
    bproto_hdr_encode(w, f->type, f->id, f->len);
    memcpy(w + BPROTO_HDR_LEN, f->p, f->len);
    if (!ehost_open(k, w, BPROTO_HDR_LEN + (size_t)f->len)) {
        return false;
    }
    f->len = bproto_get_u16(w + 6);
    memcpy(f->p, w + BPROTO_HDR_LEN, f->len);
    return true;
}

/* §4.5 + §4.6 in one handshake over BLE with the real manager: the session
   keys come from the PSK the pairing just derived; PAIR_RESPONSE and AUTH_OK
   in clear, BRIDGE_READY sealed with counter 0, a sealed command is answered
   sealed; the TCP stand-in (encrypted too) pre-empts and the BLE session's
   SESSION_REPLACED is sealed with the BLE session's key. */
static void test_pair_ble_encrypted(void)
{
    s_hello_flags = BPROTO_HELLO_ENCRYPTION;
    setup_ble(false, WINDOW);
    uint8_t sn[16], flags = 0;
    char psk[65];
    ble_hello(sn, &flags);
    CHECK_EQ(flags, BPROTO_HELLO_ACK_AUTH_REQUIRED | BPROTO_HELLO_ACK_PAIRING_SUPPORTED |
                        BPROTO_HELLO_ACK_PAIRING_OPEN | BPROTO_HELLO_ACK_ENCRYPTED);
    ble_send(BPROTO_T_PAIR_REQUEST, HOST_PUB, 32);
    ble_expect(BPROTO_T_PAIR_RESPONSE);
    CHECK_EQ(F.len, 32);
    host_psk(sn, F.p, psk);
    ble_auth(sn, psk);
    ble_expect(BPROTO_T_AUTH_OK);
    uint8_t mac[32];
    mac_for(psk, false, sn, mac);
    CHECK_MEM(F.p, mac, 32);
    ehost_t k;
    ehost_derive(&k, (const uint8_t *)psk, 64, CNONCE, sn, BPROTO_HELLO_ENCRYPTION, flags);
    ehost_t wrong;
    ehost_derive(&wrong, (const uint8_t *)OLD_PSK, strlen(OLD_PSK), CNONCE, sn, BPROTO_HELLO_ENCRYPTION, flags);
    CHECK(memcmp(k.kb2h, wrong.kb2h, 32) != 0);
    CHECK(ble_take_open(&k, &F));
    CHECK_EQ(F.type, BPROTO_T_BRIDGE_READY);
    bproto_status_t st;
    CHECK_EQ(bproto_dec_status(F.p, F.len, &st), 0);
    CHECK_EQ(k.rx, 1);
    CHECK_EQ(g_hpair.store_calls, 1);
    CHECK(strcmp(psk_now(), psk) == 0);

    size_t n = ehost_seal(&k, BPROTO_T_GET_STATUS, 5, NULL, 0, s_buf);
    CHECK_EQ(fake_ble_write(s_buf, n, 7), n);
    CHECK(run());
    CHECK(ble_take_open(&k, &F));
    CHECK_EQ(F.type, BPROTO_T_RESPONSE);
    CHECK_EQ(F.id, 5);
    CHECK_EQ(bproto_get_u16(F.p), BPROTO_OK);

    CHECK_EQ(auth_with(&SA0, 2, psk), HS_READY);
    CHECK(hs_encrypted(&SA0));
    CHECK(run());
    CHECK(ble_take_open(&k, &F));
    CHECK_EQ(F.type, BPROTO_T_ERROR);
    CHECK_EQ(bproto_get_u16(F.p), BPROTO_SESSION_REPLACED);
    CHECK_EQ(k.rx, 3);
    CHECK_EQ(g_fble.violations, 0);
    s_hello_flags = 0;
}

/* SYNC computation inside the BT thread's own processing; TCP stand-in
   pairing with the real manager (BRIDGE_READY reaches it). */
static void test_pair_ble_sync_and_tcp(void)
{
    setup_ble(false, WINDOW);
    uint8_t sn[16], bpub[32];
    char psk[65];
    ble_hello(sn, NULL);
    ble_send(BPROTO_T_PAIR_REQUEST, HOST_PUB, 32);
    ble_expect(BPROTO_T_PAIR_RESPONSE);
    host_psk(sn, F.p, psk);
    ble_auth(sn, OLD_PSK);                               /* wrong PSK after pairing */
    ble_expect_error(BPROTO_AUTH_FAILED);
    CHECK(slot_free());
    CHECK(!pstate().bound);
    CHECK(pstate().window_open);
    fake_ble_finish_local_close();
    CHECK(run());

    (void)hello(&SA0, 1, sn);
    send_frame(&SA0, BPROTO_T_PAIR_REQUEST, HOST_PUB, 32);
    take_pair_response(&SA0, sn, psk, bpub);
    finish_pairing(&SA0, sn, psk);
    CHECK(run());
    hs_poll(&SA0, s_now);
    hs_tx_fill(&SA0, s_now);
    expect_frame(&SA0, BPROTO_T_BRIDGE_READY);
    CHECK(pstate().bound);
    CHECK_EQ(g_fble.violations, 0);
}

/* The channel closes while the key is computed: slot released, late result
   ignored, the next channel can pair. */
static void test_pair_ble_closed_in_flight(void)
{
    setup_ble(false, WINDOW);
    g_hpair.mode = HPAIR_MANUAL;
    uint8_t sn[16];
    char psk[65];
    ble_hello(sn, NULL);
    ble_send(BPROTO_T_PAIR_REQUEST, HOST_PUB, 32);
    CHECK_EQ(dbg().session, HS_PAIRING);
    ble_close_channel();
    CHECK_EQ(dbg().session, HS_IDLE);
    CHECK(slot_free());
    int posts = g_fbt.posts;
    CHECK(hpair_finish());
    CHECK_EQ(g_fbt.posts, posts);                        /* nobody to wake */
    CHECK_EQ(L.service_pending, 0);
    g_hpair.mode = HPAIR_SYNC;
    s_rd = g_fble.tx_len;
    ble_hello(sn, NULL);
    ble_send(BPROTO_T_PAIR_REQUEST, HOST_PUB, 32);
    ble_expect(BPROTO_T_PAIR_RESPONSE);
    host_psk(sn, F.p, psk);
    ble_auth(sn, psk);
    ble_expect(BPROTO_T_AUTH_OK);
    ble_expect(BPROTO_T_BRIDGE_READY);
    CHECK_EQ(g_hpair.store_calls, 1);
    CHECK_EQ(g_fble.violations, 0);
}

/* Handshake timeout over BLE while computing (the timer is the carrier's
   deadline, run by the manager's tick). */
static void test_pair_ble_timeout_in_flight(void)
{
    setup_ble(false, WINDOW);
    g_hpair.mode = HPAIR_MANUAL;
    uint8_t sn[16];
    ble_hello(sn, NULL);
    ble_send(BPROTO_T_PAIR_REQUEST, HOST_PUB, 32);
    advance(CFG.c.handshake_timeout_ms + TICK_MS);
    ble_expect_error(BPROTO_HANDSHAKE_TIMEOUT);
    CHECK(slot_free());
    CHECK(hpair_finish());
    CHECK_EQ(L.service_pending, 0);
    CHECK_EQ(g_hpair.store_calls, 0);
    CHECK_EQ(g_fble.violations, 0);
}

/* BLE computing, TCP PAIR_REQUEST: PAIRING_NOT_ALLOWED. */
static void test_pair_ble_tcp_concurrent(void)
{
    setup_ble(false, WINDOW);
    g_hpair.mode = HPAIR_MANUAL;
    uint8_t sn[16], snt[16];
    ble_hello(sn, NULL);
    ble_send(BPROTO_T_PAIR_REQUEST, HOST_PUB, 32);
    (void)hello(&SA0, 1, snt);
    send_frame(&SA0, BPROTO_T_PAIR_REQUEST, HOST_PUB, 32);
    expect_error(&SA0, BPROTO_PAIRING_NOT_ALLOWED);
    hs_reset(&SA0);
    CHECK(hpair_finish());
    CHECK(run());
    ble_expect(BPROTO_T_PAIR_RESPONSE);
    CHECK_EQ(g_fble.violations, 0);
}

/* The bound mark on the BLE carrier (BT thread, real manager): AUTH_OK then
   BRIDGE_READY as usual, the store happens once, the automatic window
   closes. */
static void test_pair_ble_auth_binds(void)
{
    setup_ble(false, WINDOW);
    uint8_t sn[16];
    ble_hello(sn, NULL);
    ble_auth(sn, OLD_PSK);
    ble_expect(BPROTO_T_AUTH_OK);
    ble_expect(BPROTO_T_BRIDGE_READY);
    CHECK_EQ(dbg().session, HS_READY);
    CHECK_EQ(g_hpair.store_calls, 1);
    CHECK(strcmp(g_hpair.stored_psk, OLD_PSK) == 0);
    CHECK(g_hpair.stored_bound);
    CHECK(pstate().bound);
    CHECK(!pstate().window_open);
    CHECK_EQ(g_fble.violations, 0);
}

/* Window expiry seen by the manager's tick (notification), and clear
   binding ending a READY BLE host with AUTH_FAILED. */
static void test_pair_ble_tick_and_clear(void)
{
    setup_ble(true, 0);
    CHECK(!pstate().window_open);
    CHECK_EQ(bpair_open_window(&L, 300), 0);
    int notes = g_hpair.notify_calls;
    advance(200);
    CHECK_EQ(g_hpair.notify_calls, notes);
    advance(200);
    CHECK_EQ(g_hpair.notify_calls, notes + 1);
    CHECK(!pstate().window_open);

    uint8_t sn[16];
    ble_hello(sn, NULL);
    ble_auth(sn, OLD_PSK);
    ble_expect(BPROTO_T_AUTH_OK);
    ble_expect(BPROTO_T_BRIDGE_READY);
    CHECK_EQ(bpair_clear_binding(&L, "new-random-token", WINDOW), 0);
    CHECK(run());
    ble_expect_error(BPROTO_AUTH_FAILED);
    CHECK_EQ(dbg().session, HS_IDLE);
    CHECK(!pstate().bound);
    CHECK(pstate().window_open);
    CHECK_EQ(g_fble.violations, 0);
}

/* ------------------------------------------------------------------------ */
/* bridge_init() with pairing (forked: bridge_init() runs once per process) */
/* ------------------------------------------------------------------------ */

static void child_init(bool bound, bool available, uint32_t auto_open)
{
    bridge_config_t c;
    bridge_config_set_defaults(&c);
    CHECK(!c.pairing_enable);
    CHECK(!c.pairing_bound);
    CHECK_EQ(c.pairing_auto_open_ms, 300000);
    c.psk = OLD_PSK;
    c.stats_log_interval_ms = 0;
    c.pairing_enable = true;
    c.pairing_bound = bound;
    c.pairing_auto_open_ms = auto_open;
    fake_bt_reset();
    hpair_reset();
    g_hpair.available = available;
    g_hpair.link = NULL;                                 /* done() through the public entry */
    s_now = T0;
    g_host_now_hook = clock_now;
    bridge_pairing_state_t st;
    bridge_pairing_get_state(&st);
    CHECK(!st.supported);                                /* before init */
    CHECK_EQ(bridge_pairing_open_window(1000), -1);
    CHECK_EQ(bridge_init(&c), 0);
    bridge_pairing_get_state(&st);
    CHECK_EQ(st.supported, available);
    if (!available) {
        CHECK_EQ(g_hpair.notify_calls, 0);
        CHECK_EQ(bridge_pairing_open_window(1000), -1);
        return;
    }
    CHECK_EQ(g_hpair.notify_calls, 1);
    CHECK_EQ(st.bound, bound);
    CHECK_EQ(st.window_open, !bound && auto_open != 0);
    CHECK_EQ(st.window_remaining_ms, st.window_open ? auto_open : 0);
    CHECK_EQ(bridge_pairing_open_window(60000), 0);
    bridge_pairing_get_state(&st);
    CHECK(st.window_open);
    CHECK_EQ(st.window_remaining_ms, 60000);
    bridge_pairing_close_window();
    bridge_pairing_get_state(&st);
    CHECK(!st.window_open);
    bridge_pairing_x25519_done(12345, 0, NULL, NULL);    /* unknown op: ignored */
    CHECK_EQ(bridge_pairing_clear_binding("token-from-platform", 1000), 0);
    bridge_pairing_get_state(&st);
    CHECK(!st.bound);
    CHECK(st.window_open);
    CHECK(strcmp(g_hpair.stored_psk, "token-from-platform") == 0);
    /* the manager's tick closes the window at its deadline */
    s_now += 1000;
    int notes = g_hpair.notify_calls;
    g_fbt.cb->on_tick();
    CHECK_EQ(g_hpair.notify_calls, notes + 1);
}

static void test_pair_bridge_init(void)
{
    static const struct {
        bool bound, available;
        uint32_t auto_open;
    } k_cases[] = { { false, true, 300000 }, { true, true, 300000 }, { false, true, 0 }, { false, false, 300000 } };
    for (size_t i = 0; i < sizeof(k_cases) / sizeof(k_cases[0]); i++) {
        fflush(NULL);
        pid_t pid = fork();
        CHECK(pid >= 0);
        if (pid == 0) {
            int before = g_test_failures;
            child_init(k_cases[i].bound, k_cases[i].available, k_cases[i].auto_open);
            fflush(NULL);
            _exit(g_test_failures != before ? 1 : 0);
        }
        if (pid > 0) {
            int status = 0;
            CHECK_EQ(waitpid(pid, &status, 0), pid);
            CHECK(WIFEXITED(status));
            CHECK_EQ(WIFEXITED(status) ? WEXITSTATUS(status) : -1, 0);
        }
    }
}

void suite_pairing(void)
{
    g_test_name = "pairing";
    RUN(test_pair_x25519_rfc7748);
    RUN(test_pair_hkdf_rfc5869);
    RUN(test_pair_kdf_vector);
    RUN(test_pair_codec);
    RUN(test_pair_success);
    RUN(test_pair_async_completion);
    RUN(test_pair_thread_completion);
    RUN(test_pair_window_closed);
    RUN(test_pair_window_expiry);
    RUN(test_pair_malformed);
    RUN(test_pair_duplicate);
    RUN(test_pair_misplaced);
    RUN(test_pair_zero_shared);
    RUN(test_pair_wrong_auth);
    RUN(test_pair_store_failure);
    RUN(test_pair_compute_failure);
    RUN(test_pair_concurrent);
    RUN(test_pair_end_in_flight);
    RUN(test_pair_compute_guard);
    RUN(test_pair_unsupported);
    RUN(test_pair_preempts_old_host);
    RUN(test_pair_clear_binding);
    RUN(test_pair_clear_aborts);
    RUN(test_pair_auth_binds);
    RUN(test_pair_auth_bind_store_fails);
    RUN(test_pair_auth_closes_auto_window);
    RUN(test_pair_auth_bind_vs_commit);
    RUN(test_pair_epoch_race);
    RUN(test_pair_cross_carrier_keyed);
    RUN(test_pair_window_api);
    RUN(test_pair_ble_success);
    RUN(test_pair_ble_encrypted);
    RUN(test_pair_ble_sync_and_tcp);
    RUN(test_pair_ble_closed_in_flight);
    RUN(test_pair_ble_timeout_in_flight);
    RUN(test_pair_ble_tcp_concurrent);
    RUN(test_pair_ble_auth_binds);
    RUN(test_pair_ble_tick_and_clear);
    RUN(test_pair_bridge_init);
    /* leave the shared platform state as the other suites expect it */
    hpair_reset();
    g_hpair.available = true;
    g_host_now_hook = NULL;
}
