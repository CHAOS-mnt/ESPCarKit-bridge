/*
 * bridge_enc.c - session encryption helpers (BRIDGE_PROTOCOL.md §4.6).  See
 * bridge_enc.h.
 */
#include "bridge_enc.h"

#include <string.h>

#include "bridge_pairing.h"   /* bpair_hkdf_sha256, bpair_wipe */
#include "bridge_platform.h"

void benc_info(uint8_t out[BENC_INFO_LEN], bool h2b, uint8_t hello_flags, uint8_t hello_ack_flags)
{
    memcpy(out, h2b ? "EBRG1 enc h2b" : "EBRG1 enc b2h", BENC_LABEL_LEN);
    out[BENC_LABEL_LEN] = hello_flags;
    out[BENC_LABEL_LEN + 1] = hello_ack_flags;
}

void benc_nonce(uint8_t out[BPROTO_ENC_NONCE_LEN], uint64_t counter)
{
    memset(out, 0, 4);
    for (unsigned i = 0; i < 8; i++) {
        out[4 + i] = (uint8_t)(counter >> (56 - 8 * i));
    }
}

int benc_derive_keys(const uint8_t *psk, size_t psk_len, const uint8_t client_nonce[BPROTO_NONCE_LEN],
                     const uint8_t server_nonce[BPROTO_NONCE_LEN], uint8_t hello_flags, uint8_t hello_ack_flags,
                     uint8_t key_h2b[BPROTO_ENC_KEY_LEN], uint8_t key_b2h[BPROTO_ENC_KEY_LEN])
{
    uint8_t salt[2 * BPROTO_NONCE_LEN];
    uint8_t info[BENC_INFO_LEN];
    memcpy(salt, client_nonce, BPROTO_NONCE_LEN);
    memcpy(salt + BPROTO_NONCE_LEN, server_nonce, BPROTO_NONCE_LEN);
    int rc = psk_len == 0 ? -1 : 0;
    if (rc == 0) {
        benc_info(info, true, hello_flags, hello_ack_flags);
        rc = bpair_hkdf_sha256(salt, sizeof(salt), psk, psk_len, info, sizeof(info), key_h2b, BPROTO_ENC_KEY_LEN);
    }
    if (rc == 0) {
        benc_info(info, false, hello_flags, hello_ack_flags);
        rc = bpair_hkdf_sha256(salt, sizeof(salt), psk, psk_len, info, sizeof(info), key_b2h, BPROTO_ENC_KEY_LEN);
    }
    if (rc != 0) {
        bpair_wipe(key_h2b, BPROTO_ENC_KEY_LEN);
        bpair_wipe(key_b2h, BPROTO_ENC_KEY_LEN);
    }
    return rc;
}

size_t benc_seal_frame(const uint8_t key[BPROTO_ENC_KEY_LEN], uint64_t counter, uint8_t *frame, size_t cap)
{
    uint16_t n = bproto_get_u16(frame + 6);
    if (n > BPROTO_ENC_MAX_PLAIN || cap < (size_t)BPROTO_HDR_LEN + n + BPROTO_ENC_TAG_LEN) {
        return 0;
    }
    uint8_t nonce[BPROTO_ENC_NONCE_LEN];
    benc_nonce(nonce, counter);
    bproto_put_u16(frame + 6, (uint16_t)(n + BPROTO_ENC_TAG_LEN));   /* H': the AAD */
    if (bplat_chachapoly_seal(key, nonce, frame, BPROTO_HDR_LEN, frame + BPROTO_HDR_LEN, n,
                              frame + BPROTO_HDR_LEN + n) != 0) {
        bproto_put_u16(frame + 6, n);
        return 0;
    }
    return (size_t)BPROTO_HDR_LEN + n + BPROTO_ENC_TAG_LEN;
}

int benc_open_frame(const uint8_t key[BPROTO_ENC_KEY_LEN], uint64_t counter, uint8_t *frame, size_t wire_len)
{
    uint16_t w = bproto_get_u16(frame + 6);
    if (w < BPROTO_ENC_TAG_LEN || wire_len != (size_t)BPROTO_HDR_LEN + w) {
        return -1;
    }
    uint16_t n = (uint16_t)(w - BPROTO_ENC_TAG_LEN);
    uint8_t nonce[BPROTO_ENC_NONCE_LEN];
    benc_nonce(nonce, counter);
    if (bplat_chachapoly_open(key, nonce, frame, BPROTO_HDR_LEN, frame + BPROTO_HDR_LEN, n,
                              frame + BPROTO_HDR_LEN + n) != 0) {
        return -1;
    }
    bproto_put_u16(frame + 6, n);
    return 0;
}
