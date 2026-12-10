/* ChaCha20-Poly1305 (RFC 8439) for the Linux host build.  See chachapoly.h.
   Poly1305 uses 26-bit limbs (the well-known "donna" 32-bit layout). */
#include "chachapoly.h"

#include <string.h>

static uint32_t ld32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void st32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

/* ---- ChaCha20 ------------------------------------------------------------ */

#define ROTL(v, n) (((v) << (n)) | ((v) >> (32 - (n))))
#define QR(a, b, c, d)                                   \
    do {                                                 \
        a += b; d ^= a; d = ROTL(d, 16);                 \
        c += d; b ^= c; b = ROTL(b, 12);                 \
        a += b; d ^= a; d = ROTL(d, 8);                  \
        c += d; b ^= c; b = ROTL(b, 7);                  \
    } while (0)

void chacha20_block(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12], uint8_t out[64])
{
    uint32_t in[16], x[16];
    in[0] = 0x61707865u;
    in[1] = 0x3320646eu;
    in[2] = 0x79622d32u;
    in[3] = 0x6b206574u;
    for (int i = 0; i < 8; i++) {
        in[4 + i] = ld32(key + 4 * i);
    }
    in[12] = counter;
    in[13] = ld32(nonce);
    in[14] = ld32(nonce + 4);
    in[15] = ld32(nonce + 8);
    memcpy(x, in, sizeof(x));
    for (int r = 0; r < 10; r++) {
        QR(x[0], x[4], x[8], x[12]);
        QR(x[1], x[5], x[9], x[13]);
        QR(x[2], x[6], x[10], x[14]);
        QR(x[3], x[7], x[11], x[15]);
        QR(x[0], x[5], x[10], x[15]);
        QR(x[1], x[6], x[11], x[12]);
        QR(x[2], x[7], x[8], x[13]);
        QR(x[3], x[4], x[9], x[14]);
    }
    for (int i = 0; i < 16; i++) {
        st32(out + 4 * i, x[i] + in[i]);
    }
}

void chacha20_xor(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12], uint8_t *buf, size_t len)
{
    uint8_t ks[64];
    while (len > 0) {
        chacha20_block(key, counter++, nonce, ks);
        size_t n = len < 64 ? len : 64;
        for (size_t i = 0; i < n; i++) {
            buf[i] ^= ks[i];
        }
        buf += n;
        len -= n;
    }
    memset(ks, 0, sizeof(ks));
}

/* ---- Poly1305 ------------------------------------------------------------ */

typedef struct {
    uint32_t r[5];
    uint32_t h[5];
    uint32_t pad[4];
    uint8_t buf[16];
    size_t have;
} poly_t;

static void poly_init(poly_t *p, const uint8_t key[32])
{
    p->r[0] = ld32(key + 0) & 0x3ffffffu;
    p->r[1] = (ld32(key + 3) >> 2) & 0x3ffff03u;
    p->r[2] = (ld32(key + 6) >> 4) & 0x3ffc0ffu;
    p->r[3] = (ld32(key + 9) >> 6) & 0x3f03fffu;
    p->r[4] = (ld32(key + 12) >> 8) & 0x00fffffu;
    memset(p->h, 0, sizeof(p->h));
    for (int i = 0; i < 4; i++) {
        p->pad[i] = ld32(key + 16 + 4 * i);
    }
    p->have = 0;
}

/* One 16-byte block; hibit = 1 << 24 for a full block, 0 for the padded
   final partial block (its 0x01 terminator is already in the data). */
static void poly_block(poly_t *p, const uint8_t m[16], uint32_t hibit)
{
    const uint32_t r0 = p->r[0], r1 = p->r[1], r2 = p->r[2], r3 = p->r[3], r4 = p->r[4];
    const uint32_t s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;
    uint32_t h0 = p->h[0], h1 = p->h[1], h2 = p->h[2], h3 = p->h[3], h4 = p->h[4];
    h0 += ld32(m + 0) & 0x3ffffffu;
    h1 += (ld32(m + 3) >> 2) & 0x3ffffffu;
    h2 += (ld32(m + 6) >> 4) & 0x3ffffffu;
    h3 += (ld32(m + 9) >> 6) & 0x3ffffffu;
    h4 += (ld32(m + 12) >> 8) | hibit;
    uint64_t d0 = (uint64_t)h0 * r0 + (uint64_t)h1 * s4 + (uint64_t)h2 * s3 + (uint64_t)h3 * s2 + (uint64_t)h4 * s1;
    uint64_t d1 = (uint64_t)h0 * r1 + (uint64_t)h1 * r0 + (uint64_t)h2 * s4 + (uint64_t)h3 * s3 + (uint64_t)h4 * s2;
    uint64_t d2 = (uint64_t)h0 * r2 + (uint64_t)h1 * r1 + (uint64_t)h2 * r0 + (uint64_t)h3 * s4 + (uint64_t)h4 * s3;
    uint64_t d3 = (uint64_t)h0 * r3 + (uint64_t)h1 * r2 + (uint64_t)h2 * r1 + (uint64_t)h3 * r0 + (uint64_t)h4 * s4;
    uint64_t d4 = (uint64_t)h0 * r4 + (uint64_t)h1 * r3 + (uint64_t)h2 * r2 + (uint64_t)h3 * r1 + (uint64_t)h4 * r0;
    uint32_t c;
    c = (uint32_t)(d0 >> 26); h0 = (uint32_t)d0 & 0x3ffffffu;
    d1 += c; c = (uint32_t)(d1 >> 26); h1 = (uint32_t)d1 & 0x3ffffffu;
    d2 += c; c = (uint32_t)(d2 >> 26); h2 = (uint32_t)d2 & 0x3ffffffu;
    d3 += c; c = (uint32_t)(d3 >> 26); h3 = (uint32_t)d3 & 0x3ffffffu;
    d4 += c; c = (uint32_t)(d4 >> 26); h4 = (uint32_t)d4 & 0x3ffffffu;
    h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffffu;
    h1 += c;
    p->h[0] = h0; p->h[1] = h1; p->h[2] = h2; p->h[3] = h3; p->h[4] = h4;
}

static void poly_update(poly_t *p, const uint8_t *m, size_t len)
{
    while (len > 0) {
        if (p->have == 0 && len >= 16) {
            poly_block(p, m, 1u << 24);
            m += 16;
            len -= 16;
            continue;
        }
        size_t n = 16 - p->have < len ? 16 - p->have : len;
        memcpy(p->buf + p->have, m, n);
        p->have += n;
        m += n;
        len -= n;
        if (p->have == 16) {
            poly_block(p, p->buf, 1u << 24);
            p->have = 0;
        }
    }
}

static void poly_finish(poly_t *p, uint8_t tag[16])
{
    if (p->have > 0) {
        p->buf[p->have] = 1;
        memset(p->buf + p->have + 1, 0, 16 - p->have - 1);
        poly_block(p, p->buf, 0);
    }
    uint32_t h0 = p->h[0], h1 = p->h[1], h2 = p->h[2], h3 = p->h[3], h4 = p->h[4], c;
    c = h1 >> 26; h1 &= 0x3ffffffu;
    h2 += c; c = h2 >> 26; h2 &= 0x3ffffffu;
    h3 += c; c = h3 >> 26; h3 &= 0x3ffffffu;
    h4 += c; c = h4 >> 26; h4 &= 0x3ffffffu;
    h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffffu;
    h1 += c;
    /* g = h + 5 - 2^130; use g if h >= p */
    uint32_t g0 = h0 + 5; c = g0 >> 26; g0 &= 0x3ffffffu;
    uint32_t g1 = h1 + c; c = g1 >> 26; g1 &= 0x3ffffffu;
    uint32_t g2 = h2 + c; c = g2 >> 26; g2 &= 0x3ffffffu;
    uint32_t g3 = h3 + c; c = g3 >> 26; g3 &= 0x3ffffffu;
    uint32_t g4 = h4 + c - (1u << 26);
    uint32_t mask = (g4 >> 31) - 1u;   /* all ones if g4 did not go negative */
    h0 = (h0 & ~mask) | (g0 & mask);
    h1 = (h1 & ~mask) | (g1 & mask);
    h2 = (h2 & ~mask) | (g2 & mask);
    h3 = (h3 & ~mask) | (g3 & mask);
    h4 = (h4 & ~mask) | (g4 & mask);
    /* h % 2^128, then + pad */
    uint32_t w0 = h0 | (h1 << 26);
    uint32_t w1 = (h1 >> 6) | (h2 << 20);
    uint32_t w2 = (h2 >> 12) | (h3 << 14);
    uint32_t w3 = (h3 >> 18) | (h4 << 8);
    uint64_t f;
    f = (uint64_t)w0 + p->pad[0]; st32(tag + 0, (uint32_t)f);
    f = (uint64_t)w1 + p->pad[1] + (f >> 32); st32(tag + 4, (uint32_t)f);
    f = (uint64_t)w2 + p->pad[2] + (f >> 32); st32(tag + 8, (uint32_t)f);
    f = (uint64_t)w3 + p->pad[3] + (f >> 32); st32(tag + 12, (uint32_t)f);
    memset(p, 0, sizeof(*p));
}

void poly1305_mac(const uint8_t key[32], const uint8_t *msg, size_t len, uint8_t tag[16])
{
    poly_t p;
    poly_init(&p, key);
    poly_update(&p, msg, len);
    poly_finish(&p, tag);
}

/* ---- AEAD ---------------------------------------------------------------- */

static void aead_tag(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aad_len,
                     const uint8_t *ct, size_t len, uint8_t tag[16])
{
    static const uint8_t zero[16] = { 0 };
    uint8_t otk[64];
    uint8_t lens[16];
    chacha20_block(key, 0, nonce, otk);
    poly_t p;
    poly_init(&p, otk);
    poly_update(&p, aad, aad_len);
    if (aad_len % 16) {
        poly_update(&p, zero, 16 - aad_len % 16);
    }
    poly_update(&p, ct, len);
    if (len % 16) {
        poly_update(&p, zero, 16 - len % 16);
    }
    for (int i = 0; i < 8; i++) {
        lens[i] = (uint8_t)((uint64_t)aad_len >> (8 * i));
        lens[8 + i] = (uint8_t)((uint64_t)len >> (8 * i));
    }
    poly_update(&p, lens, sizeof(lens));
    poly_finish(&p, tag);
    memset(otk, 0, sizeof(otk));
}

void chachapoly_seal(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aad_len,
                     uint8_t *buf, size_t len, uint8_t tag[16])
{
    chacha20_xor(key, 1, nonce, buf, len);
    aead_tag(key, nonce, aad, aad_len, buf, len, tag);
}

int chachapoly_open(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aad_len,
                    uint8_t *buf, size_t len, const uint8_t tag[16])
{
    uint8_t t[16];
    aead_tag(key, nonce, aad, aad_len, buf, len, t);
    uint8_t d = 0;
    for (int i = 0; i < 16; i++) {
        d |= (uint8_t)(t[i] ^ tag[i]);
    }
    if (d != 0) {
        return -1;
    }
    chacha20_xor(key, 1, nonce, buf, len);
    return 0;
}
