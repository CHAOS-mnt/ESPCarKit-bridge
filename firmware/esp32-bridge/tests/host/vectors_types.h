/* Types used by the generated build/vectors.h (see gen_vectors.py). */
#ifndef VECTORS_TYPES_H
#define VECTORS_TYPES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "bridge_proto.h"

typedef struct { const uint8_t *p; size_t n; } vec_bytes_t;
typedef struct { uint16_t v; } vec_u16_t;
typedef struct { uint8_t v; } vec_u8_t;
typedef struct { uint8_t addr[6]; } vec_addr_t;
typedef struct { uint8_t count; const uint8_t *entries; } vec_bonds_t;   /* entries: count * 7 wire bytes */

enum { VEC_BODY_NONE = 0, VEC_BODY_STATUS = 1, VEC_BODY_BONDS = 2 };

typedef struct {
    const char *name;
    uint8_t type;
    uint16_t id;
    const uint8_t *frame;
    size_t frame_len;
    const void *expect;        /* type-specific, see gen_vectors.py; NULL for empty bodies */
    int body_type;             /* RESPONSE only */
    const void *body_expect;   /* bproto_status_t / vec_bonds_t */
    bool trailing;             /* from "trailing_bytes": decode only, no re-encode */
} vec_frame_t;

typedef struct {
    const char *name;
    uint8_t type;
    size_t min_length;
    const uint8_t *payload;
    size_t len;
    int body_type;
} vec_short_t;

typedef struct {
    const char *name;
    const uint8_t *bytes;
    size_t len;
    uint16_t error_code;
    int frames_before_error;
} vec_invalid_t;

typedef struct {
    uint8_t type;
    uint16_t id;
    const uint8_t *payload;
    size_t len;
} vec_sframe_t;

typedef struct {
    const char *name;
    const uint8_t *bytes;
    size_t len;
    const vec_sframe_t *frames;
    int nframes;
} vec_stream_t;

/* §4.6 session encryption ("encryption" in vectors.json). */
typedef struct {
    bool h2b;                  /* direction: true = Host -> Bridge (key_h2b) */
    uint64_t counter;
    const uint8_t *plain;      /* complete plaintext frame incl. header */
    size_t plain_len;
    const uint8_t *wire;       /* complete sealed frame */
    size_t wire_len;
    const uint8_t *nonce;      /* optional (NULL / 0) */
    size_t nonce_len;
    const uint8_t *aad;        /* optional */
    size_t aad_len;
    const uint8_t *tag;        /* optional */
    size_t tag_len;
} vec_enc_frame_t;

typedef struct {
    const char *name;
    bool h2b;
    uint64_t counter;
    const uint8_t *wire;       /* must NOT open with that direction's key and counter */
    size_t wire_len;
} vec_enc_neg_t;

typedef struct {
    const char *name;
    const uint8_t *psk;
    size_t psk_len;
    uint8_t client_nonce[16];
    uint8_t server_nonce[16];
    bool have_flags;           /* hello_flags / hello_ack_flags present (KDF input) */
    uint8_t hello_flags;
    uint8_t hello_ack_flags;
    uint8_t key_h2b[32];
    uint8_t key_b2h[32];
    const uint8_t *prk;        /* optional */
    size_t prk_len;
    const uint8_t *info_h2b;   /* optional */
    size_t info_h2b_len;
    const uint8_t *info_b2h;   /* optional */
    size_t info_b2h_len;
    const vec_enc_frame_t *frames;
    int nframes;
    const vec_enc_neg_t *neg;
    int nneg;
} vec_enc_case_t;

#endif
