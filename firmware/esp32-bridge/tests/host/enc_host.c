/* See enc_host.h. */
#include "enc_host.h"

#include <string.h>

#include "chachapoly.h"
#include "sha256.h"

void ehost_hkdf(const uint8_t *salt, size_t sl, const uint8_t *ikm, size_t il, const uint8_t *info, size_t nl,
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

void ehost_derive(ehost_t *h, const uint8_t *psk, size_t psk_len, const uint8_t cn[16], const uint8_t sn[16],
                  uint8_t hello_flags, uint8_t ack_flags)
{
    uint8_t salt[32], info[15];
    memcpy(salt, cn, 16);
    memcpy(salt + 16, sn, 16);
    memcpy(info, "EBRG1 enc h2b", 13);
    info[13] = hello_flags;
    info[14] = ack_flags;
    ehost_hkdf(salt, 32, psk, psk_len, info, 15, NULL, h->kh2b, 32);
    memcpy(info, "EBRG1 enc b2h", 13);
    ehost_hkdf(salt, 32, psk, psk_len, info, 15, NULL, h->kb2h, 32);
    h->tx = 0;
    h->rx = 0;
}

static void nonce_of(uint64_t c, uint8_t n[12])
{
    memset(n, 0, 12);
    for (int i = 0; i < 8; i++) {
        n[11 - i] = (uint8_t)(c >> (8 * i));
    }
}

size_t ehost_seal_with(const uint8_t key[32], uint64_t counter, uint8_t type, uint16_t id, const void *payload,
                       size_t len, uint8_t *out)
{
    uint8_t n[12];
    out[0] = 0x45;
    out[1] = 0x42;
    out[2] = type;
    out[3] = 0;
    out[4] = (uint8_t)(id >> 8);
    out[5] = (uint8_t)id;
    out[6] = (uint8_t)((len + 16) >> 8);
    out[7] = (uint8_t)(len + 16);
    if (len) {
        memcpy(out + 8, payload, len);
    }
    nonce_of(counter, n);
    chachapoly_seal(key, n, out, 8, out + 8, len, out + 8 + len);
    return 8 + len + 16;
}

size_t ehost_seal(ehost_t *h, uint8_t type, uint16_t id, const void *payload, size_t len, uint8_t *out)
{
    return ehost_seal_with(h->kh2b, h->tx++, type, id, payload, len, out);
}

bool ehost_open_with(const uint8_t key[32], uint64_t counter, uint8_t *frame, size_t wire_len)
{
    if (wire_len < 8 + 16) {
        return false;
    }
    size_t w = ((size_t)frame[6] << 8) | frame[7];
    if (w + 8 != wire_len) {
        return false;
    }
    uint8_t n[12];
    nonce_of(counter, n);
    if (chachapoly_open(key, n, frame, 8, frame + 8, w - 16, frame + 8 + w - 16) != 0) {
        return false;
    }
    frame[6] = (uint8_t)((w - 16) >> 8);
    frame[7] = (uint8_t)(w - 16);
    return true;
}

bool ehost_open(ehost_t *h, uint8_t *frame, size_t wire_len)
{
    if (!ehost_open_with(h->kb2h, h->rx, frame, wire_len)) {
        return false;
    }
    h->rx++;
    return true;
}
