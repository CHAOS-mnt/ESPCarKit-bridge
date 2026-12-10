/* The Host side of §4.6 session encryption for the unit tests, written
   independently of bridge_enc.c (HKDF on sha256.c's HMAC, AEAD from
   chachapoly.c directly), so the bridge is checked against a second
   implementation of the spec, not against itself. */
#ifndef ENC_HOST_H
#define ENC_HOST_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint8_t kh2b[32];   /* Host -> Bridge */
    uint8_t kb2h[32];   /* Bridge -> Host */
    uint64_t tx;        /* next counter the host seals with */
    uint64_t rx;        /* next counter the host opens with */
} ehost_t;

/* RFC 5869 HKDF-SHA256 (reference). */
void ehost_hkdf(const uint8_t *salt, size_t sl, const uint8_t *ikm, size_t il, const uint8_t *info, size_t nl,
                uint8_t *prk_out, uint8_t *okm, size_t olen);
/* Both keys from the PSK, nonces and the two flag bytes; counters reset. */
void ehost_derive(ehost_t *h, const uint8_t *psk, size_t psk_len, const uint8_t cn[16], const uint8_t sn[16],
                  uint8_t hello_flags, uint8_t ack_flags);
/* Seal the frame (type, id, payload) with key / counter into out (cap >= len
   + 24); returns the wire length. */
size_t ehost_seal_with(const uint8_t key[32], uint64_t counter, uint8_t type, uint16_t id, const void *payload,
                       size_t len, uint8_t *out);
/* Same with h->kh2b / h->tx (h->tx advances). */
size_t ehost_seal(ehost_t *h, uint8_t type, uint16_t id, const void *payload, size_t len, uint8_t *out);
/* Open the wire frame (wire_len bytes, header included) in place with key /
   counter; true on success (header length rewritten to the plaintext
   length). */
bool ehost_open_with(const uint8_t key[32], uint64_t counter, uint8_t *frame, size_t wire_len);
/* Same with h->kb2h / h->rx (h->rx advances on success). */
bool ehost_open(ehost_t *h, uint8_t *frame, size_t wire_len);

#endif
