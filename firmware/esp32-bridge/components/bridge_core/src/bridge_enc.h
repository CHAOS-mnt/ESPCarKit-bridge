/*
 * bridge_enc.h - session encryption (BRIDGE_PROTOCOL.md §4.6): key derivation
 * and sealing / opening of whole frames in place.  Pure functions over the
 * platform's HMAC-SHA256 and ChaCha20-Poly1305 hooks (bridge_platform.h); no
 * state, no locking, any thread.  Used by host_session.c; the counters and
 * keys live in the session.
 *
 * Frame transform (§4.6): plaintext frame H || P (H.length = n) becomes the
 * wire frame H' || C || T with H'.length = n + 16, AAD = H' (8 bytes),
 * nonce = 00 00 00 00 || counter (u64 big endian).
 */
#ifndef BRIDGE_ENC_H
#define BRIDGE_ENC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "bridge_proto.h"

#ifdef __cplusplus
extern "C" {
#endif

/* HKDF info: 13-byte label "EBRG1 enc h2b" / "EBRG1 enc b2h" || HELLO.flags ||
   HELLO_ACK.flags (both as on the wire). */
#define BENC_LABEL_LEN 13u
#define BENC_INFO_LEN  (BENC_LABEL_LEN + 2u)

/* Build the HKDF info of one direction (h2b = Host -> Bridge). */
void benc_info(uint8_t out[BENC_INFO_LEN], bool h2b, uint8_t hello_flags, uint8_t hello_ack_flags);

/* Nonce of `counter`: 00 00 00 00 || counter (big endian). */
void benc_nonce(uint8_t out[BPROTO_ENC_NONCE_LEN], uint64_t counter);

/* key_h2b / key_b2h = HKDF-SHA256(ikm = psk, salt = client_nonce ||
   server_nonce, info = benc_info(...), L = 32).  psk_len 1..128.  Returns 0,
   or -1 (both keys wiped). */
int benc_derive_keys(const uint8_t *psk, size_t psk_len, const uint8_t client_nonce[BPROTO_NONCE_LEN],
                     const uint8_t server_nonce[BPROTO_NONCE_LEN], uint8_t hello_flags, uint8_t hello_ack_flags,
                     uint8_t key_h2b[BPROTO_ENC_KEY_LEN], uint8_t key_b2h[BPROTO_ENC_KEY_LEN]);

/* Seal the plaintext frame at `frame` (header length n <= 4080) in place
   into the wire frame (n + 24 bytes; cap must allow it).  Returns the wire
   frame length, or 0 (n too large / no room / platform failure: the frame
   is then unusable and must not be sent). */
size_t benc_seal_frame(const uint8_t key[BPROTO_ENC_KEY_LEN], uint64_t counter, uint8_t *frame, size_t cap);

/* Open the wire frame of wire_len bytes at `frame` in place: on success
   (returns 0) the buffer holds the plaintext frame (header length rewritten
   to n = wire length - 16, payload = plaintext, the tag bytes behind it are
   garbage).  Non-zero: header length < 16, wire_len inconsistent with the
   header, or the tag does not verify (payload contents then unspecified,
   header unchanged). */
int benc_open_frame(const uint8_t key[BPROTO_ENC_KEY_LEN], uint64_t counter, uint8_t *frame, size_t wire_len);

#ifdef __cplusplus
}
#endif

#endif /* BRIDGE_ENC_H */
