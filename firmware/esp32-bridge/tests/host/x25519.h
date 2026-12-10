/* Compact, portable X25519 (RFC 7748) for the Linux host tests and the
   simulator only - the device uses mbedTLS.  Field arithmetic in the style of
   TweetNaCl (public domain): 16 limbs of 16 bits in int64_t, constant-time
   Montgomery ladder.  Not optimised; about a millisecond per scalar
   multiplication on a PC.  Verified by test_pairing.c against RFC 7748 §5.2
   (including the 1 and 1000 iteration results) and §6.1. */
#ifndef HOST_X25519_H
#define HOST_X25519_H

#include <stdint.h>

/* out = X25519(scalar, u): the scalar is clamped, the top bit of u masked. */
void x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t u[32]);
/* out = X25519(scalar, 9): the public key of a private key. */
void x25519_base(uint8_t out[32], const uint8_t scalar[32]);

#endif
