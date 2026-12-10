/*
 * platform_aead.c - ChaCha20-Poly1305 (RFC 8439) for the session encryption (docs/BRIDGE_PROTOCOL.md
 * 4.6): the bplat_chachapoly_seal() / _open() hooks of bridge_platform.h and the start-up self-test.
 *
 * mbedTLS 3.6.x (ESP-IDF v5.4.5, components/mbedtls/mbedtls):
 *   - mbedtls_chachapoly_encrypt_and_tag() / _auth_decrypt() (library/chachapoly.c) are one-shot calls
 *     on a context set up with mbedtls_chachapoly_setkey(); input == output (in place) is fine: the
 *     encrypt path runs ChaCha20 and then Poly1305 over the output, the decrypt path runs Poly1305 over
 *     the input BEFORE ChaCha20 overwrites it (chachapoly_update), the tag is compared in constant time
 *     (mbedtls_ct_memcmp) and the output is wiped on a mismatch;
 *   - the context lives on the caller's stack: mbedtls_chachapoly_context = ChaCha20 context (~132 bytes)
 *     + Poly1305 context (~72 bytes) + 24 bytes, about 230 bytes, plus ~100-150 bytes of frames below
 *     it: budget 0.5 KiB per call. No heap, no locks, no shared mutable state: safe from any number of
 *     threads at once, never blocks (software ChaCha20 / Poly1305, no hardware accelerator involved);
 *   - without CONFIG_MBEDTLS_CHACHAPOLY_C both hooks still exist and fail (non-zero), so a build with
 *     BRIDGE_ENCRYPTION_ENABLE off links; bridge_core then never offers encryption.
 * The key is wiped (mbedtls_chachapoly_free zeroizes the context) and never logged.
 */
#include "platform_esp.h"
#include "platform_internal.h"

#include "sdkconfig.h"

#include <string.h>

#include "bridge_platform.h"

#if defined(CONFIG_MBEDTLS_CHACHAPOLY_C)

#include "esp_log.h"
#include "esp_timer.h"
#include "mbedtls/chachapoly.h"

#define TAG "aead"

int bplat_chachapoly_seal(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aad_len,
                          uint8_t *buf, size_t len, uint8_t tag[16])
{
    if (key == NULL || nonce == NULL || tag == NULL || (buf == NULL && len != 0) || (aad == NULL && aad_len != 0)) {
        return -1;
    }
    mbedtls_chachapoly_context ctx;
    mbedtls_chachapoly_init(&ctx);
    int rc = mbedtls_chachapoly_setkey(&ctx, key);
    if (rc == 0) {
        rc = mbedtls_chachapoly_encrypt_and_tag(&ctx, len, nonce, aad, aad_len, buf, buf, tag);
    }
    mbedtls_chachapoly_free(&ctx);
    return rc == 0 ? 0 : -1;
}

int bplat_chachapoly_open(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aad_len,
                          uint8_t *buf, size_t len, const uint8_t tag[16])
{
    if (key == NULL || nonce == NULL || tag == NULL || (buf == NULL && len != 0) || (aad == NULL && aad_len != 0)) {
        return -1;
    }
    mbedtls_chachapoly_context ctx;
    mbedtls_chachapoly_init(&ctx);
    int rc = mbedtls_chachapoly_setkey(&ctx, key);
    if (rc == 0) {
        rc = mbedtls_chachapoly_auth_decrypt(&ctx, len, nonce, aad, aad_len, tag, buf, buf);
    }
    mbedtls_chachapoly_free(&ctx);
    return rc == 0 ? 0 : -1;
}

/* RFC 8439 2.8.2 (the same vector as tests/host/test_enc.c) */
static const char k_plain[] = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the "
                              "future, sunscreen would be it.";
#define PLAIN_LEN 114u
static const uint8_t k_nonce[12] = { 0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47 };
static const uint8_t k_aad[12] = { 0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7 };
static const uint8_t k_cipher[PLAIN_LEN] = {
    0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb, 0x7b, 0x86, 0xaf, 0xbc, 0x53, 0xef, 0x7e, 0xc2,
    0xa4, 0xad, 0xed, 0x51, 0x29, 0x6e, 0x08, 0xfe, 0xa9, 0xe2, 0xb5, 0xa7, 0x36, 0xee, 0x62, 0xd6,
    0x3d, 0xbe, 0xa4, 0x5e, 0x8c, 0xa9, 0x67, 0x12, 0x82, 0xfa, 0xfb, 0x69, 0xda, 0x92, 0x72, 0x8b,
    0x1a, 0x71, 0xde, 0x0a, 0x9e, 0x06, 0x0b, 0x29, 0x05, 0xd6, 0xa5, 0xb6, 0x7e, 0xcd, 0x3b, 0x36,
    0x92, 0xdd, 0xbd, 0x7f, 0x2d, 0x77, 0x8b, 0x8c, 0x98, 0x03, 0xae, 0xe3, 0x28, 0x09, 0x1b, 0x58,
    0xfa, 0xb3, 0x24, 0xe4, 0xfa, 0xd6, 0x75, 0x94, 0x55, 0x85, 0x80, 0x8b, 0x48, 0x31, 0xd7, 0xbc,
    0x3f, 0xf4, 0xde, 0xf0, 0x8e, 0x4b, 0x7a, 0x9d, 0xe5, 0x76, 0xd2, 0x65, 0x86, 0xce, 0xc6, 0x4b,
    0x61, 0x16,
};
static const uint8_t k_tag[16] = { 0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a,
                                   0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06, 0x91 };

bool platform_aead_selftest(void)
{
    uint8_t key[32], buf[PLAIN_LEN], tag[16], bad[16];
    for (unsigned i = 0; i < sizeof(key); i++) {
        key[i] = (uint8_t)(0x80u + i);
    }
    int64_t t0 = esp_timer_get_time();
    bool ok = true;
    memcpy(buf, k_plain, PLAIN_LEN);
    if (bplat_chachapoly_seal(key, k_nonce, k_aad, sizeof(k_aad), buf, PLAIN_LEN, tag) != 0 ||
        memcmp(buf, k_cipher, PLAIN_LEN) != 0 || memcmp(tag, k_tag, sizeof(tag)) != 0) {
        ok = false;
    }
    if (ok && (bplat_chachapoly_open(key, k_nonce, k_aad, sizeof(k_aad), buf, PLAIN_LEN, tag) != 0 ||
               memcmp(buf, k_plain, PLAIN_LEN) != 0)) {
        ok = false;
    }
    if (ok) {   /* a flipped tag bit must be rejected */
        memcpy(buf, k_cipher, PLAIN_LEN);
        memcpy(bad, k_tag, sizeof(bad));
        bad[7] ^= 0x01;
        if (bplat_chachapoly_open(key, k_nonce, k_aad, sizeof(k_aad), buf, PLAIN_LEN, bad) == 0) {
            ok = false;
        }
    }
    unsigned us = (unsigned)(esp_timer_get_time() - t0);
    memset(key, 0, sizeof(key));
    if (ok) {
        ESP_LOGI(TAG, "ChaCha20-Poly1305 self-test (RFC 8439 2.8.2) passed in %u us", us);
    } else {
        ESP_LOGE(TAG, "ChaCha20-Poly1305 self-test (RFC 8439 2.8.2) FAILED after %u us", us);
    }
    return ok;
}

#else /* !CONFIG_MBEDTLS_CHACHAPOLY_C */

int bplat_chachapoly_seal(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aad_len,
                          uint8_t *buf, size_t len, uint8_t tag[16])
{
    (void)key; (void)nonce; (void)aad; (void)aad_len; (void)buf; (void)len; (void)tag;
    return -1;
}

int bplat_chachapoly_open(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aad_len,
                          uint8_t *buf, size_t len, const uint8_t tag[16])
{
    (void)key; (void)nonce; (void)aad; (void)aad_len; (void)buf; (void)len; (void)tag;
    return -1;
}

bool platform_aead_selftest(void)
{
    return false;
}

#endif
