/* ChaCha20, Poly1305 and the ChaCha20-Poly1305 AEAD (RFC 8439) for the Linux
   host build (bplat_chachapoly_* in platform_linux.c).  Plain portable C, no
   claim of constant-time behaviour beyond the tag comparison; tests only. */
#ifndef CHACHAPOLY_H
#define CHACHAPOLY_H

#include <stddef.h>
#include <stdint.h>

/* One 64-byte ChaCha20 block (RFC 8439 §2.3). */
void chacha20_block(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12], uint8_t out[64]);
/* XOR buf with the keystream starting at block `counter` (§2.4). */
void chacha20_xor(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12], uint8_t *buf, size_t len);
/* Poly1305 one-shot MAC (§2.5). */
void poly1305_mac(const uint8_t key[32], const uint8_t *msg, size_t len, uint8_t tag[16]);
/* AEAD (§2.8), in place. */
void chachapoly_seal(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aad_len,
                     uint8_t *buf, size_t len, uint8_t tag[16]);
/* 0 if the tag verifies (buf then decrypted), -1 otherwise (buf untouched). */
int chachapoly_open(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aad_len,
                    uint8_t *buf, size_t len, const uint8_t tag[16]);

#endif
