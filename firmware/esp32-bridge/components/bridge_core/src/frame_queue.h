/*
 * frame_queue.h - bounded buffers shared between the BT and net threads.
 *
 *   b2hq_t   Bridge -> Host queue of complete frames (header + payload) in a
 *            byte ring.  Single writer (BT thread), single reader (net thread).
 *            Carries a generation tag: the host connection the frames are for.
 *   bring_t  Host -> Bridge byte ring for DATA payload.  Single writer (net
 *            thread), single reader (BT thread).
 *   bcmdq_t  Host -> Bridge command queue of fixed-size entries.
 *
 * None of these types lock; every call must be made with the bridge_link
 * mutex held (see bridge_link.h).  The one documented exception is reading
 * the bytes returned by bring_peek() without the lock, which is safe because
 * only the single reader ever consumes them and the writer never touches
 * used space.  Buffers are supplied by the caller (allocated once at init).
 */
#ifndef FRAME_QUEUE_H
#define FRAME_QUEUE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- b2h frame queue ---- */

typedef struct {
    uint8_t *buf;
    uint32_t cap;
    uint32_t rd;          /* index of the first byte of the oldest frame */
    uint32_t used;        /* bytes in use */
    uint32_t frames;      /* frames in the queue */
    uint32_t gen;         /* owner generation; 0 = none */
    uint32_t high_water;  /* max `used` seen since init */
} b2hq_t;

void     b2hq_init(b2hq_t *q, uint8_t *buf, uint32_t cap);
/* Drop every queued frame and set the owner generation. */
void     b2hq_reset(b2hq_t *q, uint32_t gen);
static inline uint32_t b2hq_used(const b2hq_t *q) { return q->used; }
static inline uint32_t b2hq_free(const b2hq_t *q) { return q->cap - q->used; }
static inline bool     b2hq_empty(const b2hq_t *q) { return q->frames == 0; }

/* Append the frame header(type, id, len) + payload if afterwards
   used <= limit (limit is clamped to cap).  All or nothing; returns false
   and leaves the queue unchanged if it does not fit. */
bool     b2hq_push(b2hq_t *q, uint8_t type, uint16_t id, const uint8_t *payload,
                   uint16_t len, uint32_t limit);
/* Append an already encoded frame (header included). */
bool     b2hq_push_frame(b2hq_t *q, const uint8_t *frame, uint32_t len, uint32_t limit);
/* Total length (header + payload) of the oldest frame, 0 if empty. */
uint32_t b2hq_peek_len(const b2hq_t *q);
/* Copy the oldest frame to out and remove it.  Returns its length, or 0 if
   the queue is empty or the frame does not fit in out_cap (nothing removed). */
uint32_t b2hq_pop(b2hq_t *q, uint8_t *out, uint32_t out_cap);

/* ---- h2b byte ring ---- */

typedef struct {
    uint8_t *buf;
    uint32_t cap;
    uint32_t rd;
    uint32_t used;
    uint32_t high_water;
} bring_t;

void     bring_init(bring_t *r, uint8_t *buf, uint32_t cap);
static inline uint32_t bring_used(const bring_t *r) { return r->used; }
static inline uint32_t bring_free(const bring_t *r) { return r->cap - r->used; }
/* Copy up to len bytes in (as many as fit); returns bytes written. */
uint32_t bring_write(bring_t *r, const uint8_t *data, uint32_t len);
/* Pointer to the oldest bytes and the length of the contiguous run (which
   ends at the wrap point); 0 if empty. */
uint32_t bring_peek(const bring_t *r, const uint8_t **p);
/* Drop n (<= used) bytes from the front. */
void     bring_consume(bring_t *r, uint32_t n);
void     bring_clear(bring_t *r);

/* ---- command queue ---- */

#define BCMD_MAX_BODY 32u

typedef struct {
    uint32_t gen;                 /* host generation that sent the command */
    uint16_t id;                  /* request id */
    uint16_t len;                 /* body length on the wire (may exceed BCMD_MAX_BODY) */
    uint8_t type;
    uint8_t body[BCMD_MAX_BODY];  /* first min(len, BCMD_MAX_BODY) bytes */
} bcmd_t;

typedef struct {
    bcmd_t *slots;
    uint16_t cap;
    uint16_t head;
    uint16_t count;
} bcmdq_t;

void bcmdq_init(bcmdq_t *q, bcmd_t *slots, uint16_t cap);
static inline bool bcmdq_full(const bcmdq_t *q) { return q->count >= q->cap; }
static inline uint16_t bcmdq_count(const bcmdq_t *q) { return q->count; }
bool bcmdq_push(bcmdq_t *q, const bcmd_t *c);
bool bcmdq_pop(bcmdq_t *q, bcmd_t *out);
void bcmdq_clear(bcmdq_t *q);

#ifdef __cplusplus
}
#endif

#endif /* FRAME_QUEUE_H */
