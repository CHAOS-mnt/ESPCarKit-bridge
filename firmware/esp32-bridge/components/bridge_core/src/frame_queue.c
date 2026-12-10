/*
 * frame_queue.c - bounded buffers.  See frame_queue.h.
 */
#include "frame_queue.h"

#include <string.h>

#include "bridge_proto.h"

/* ---- ring helpers -------------------------------------------------------- */

/* Copy len bytes into ring buf (capacity cap) starting at index pos. */
static void ring_put(uint8_t *buf, uint32_t cap, uint32_t pos, const uint8_t *src, uint32_t len)
{
    uint32_t first = cap - pos;
    if (first > len) {
        first = len;
    }
    memcpy(buf + pos, src, first);
    if (len > first) {
        memcpy(buf, src + first, len - first);
    }
}

/* Copy len bytes out of the ring starting at index pos. */
static void ring_get(const uint8_t *buf, uint32_t cap, uint32_t pos, uint8_t *dst, uint32_t len)
{
    uint32_t first = cap - pos;
    if (first > len) {
        first = len;
    }
    memcpy(dst, buf + pos, first);
    if (len > first) {
        memcpy(dst + first, buf, len - first);
    }
}

static uint32_t ring_idx(uint32_t cap, uint32_t a, uint32_t b)
{
    /* (a + b) mod cap with a < cap and b <= cap, without overflow. */
    return (b >= cap - a) ? b - (cap - a) : a + b;
}

/* ---- b2h frame queue ----------------------------------------------------- */

void b2hq_init(b2hq_t *q, uint8_t *buf, uint32_t cap)
{
    q->buf = buf;
    q->cap = cap;
    q->high_water = 0;
    b2hq_reset(q, 0);
}

void b2hq_reset(b2hq_t *q, uint32_t gen)
{
    q->rd = 0;
    q->used = 0;
    q->frames = 0;
    q->gen = gen;
}

static bool b2hq_fits(const b2hq_t *q, uint32_t len, uint32_t limit)
{
    if (limit > q->cap) {
        limit = q->cap;
    }
    return len <= limit && q->used <= limit - len;
}

static void b2hq_account(b2hq_t *q, uint32_t len)
{
    q->used += len;
    q->frames++;
    if (q->used > q->high_water) {
        q->high_water = q->used;
    }
}

bool b2hq_push(b2hq_t *q, uint8_t type, uint16_t id, const uint8_t *payload,
               uint16_t len, uint32_t limit)
{
    uint32_t total = BPROTO_HDR_LEN + (uint32_t)len;
    if (len > BPROTO_MAX_PAYLOAD || !b2hq_fits(q, total, limit)) {
        return false;
    }
    uint8_t hdr[BPROTO_HDR_LEN];
    bproto_hdr_encode(hdr, type, id, len);
    uint32_t wr = ring_idx(q->cap, q->rd, q->used);
    ring_put(q->buf, q->cap, wr, hdr, BPROTO_HDR_LEN);
    if (len) {
        ring_put(q->buf, q->cap, ring_idx(q->cap, wr, BPROTO_HDR_LEN), payload, len);
    }
    b2hq_account(q, total);
    return true;
}

bool b2hq_push_frame(b2hq_t *q, const uint8_t *frame, uint32_t len, uint32_t limit)
{
    if (len < BPROTO_HDR_LEN || len != BPROTO_HDR_LEN + (uint32_t)bproto_get_u16(frame + 6) ||
        !b2hq_fits(q, len, limit)) {
        return false;
    }
    ring_put(q->buf, q->cap, ring_idx(q->cap, q->rd, q->used), frame, len);
    b2hq_account(q, len);
    return true;
}

uint32_t b2hq_peek_len(const b2hq_t *q)
{
    if (q->frames == 0) {
        return 0;
    }
    uint8_t len_be[2];
    ring_get(q->buf, q->cap, ring_idx(q->cap, q->rd, 6), len_be, 2);
    return BPROTO_HDR_LEN + (uint32_t)bproto_get_u16(len_be);
}

uint32_t b2hq_pop(b2hq_t *q, uint8_t *out, uint32_t out_cap)
{
    uint32_t len = b2hq_peek_len(q);
    if (len == 0 || len > out_cap || len > q->used) {
        return 0;
    }
    ring_get(q->buf, q->cap, q->rd, out, len);
    q->rd = ring_idx(q->cap, q->rd, len);
    q->used -= len;
    q->frames--;
    if (q->frames == 0) {
        q->rd = 0;  /* keep frames contiguous when possible */
    }
    return len;
}

/* ---- h2b byte ring ------------------------------------------------------- */

void bring_init(bring_t *r, uint8_t *buf, uint32_t cap)
{
    r->buf = buf;
    r->cap = cap;
    r->high_water = 0;
    bring_clear(r);
}

uint32_t bring_write(bring_t *r, const uint8_t *data, uint32_t len)
{
    uint32_t space = r->cap - r->used;
    if (len > space) {
        len = space;
    }
    if (len == 0) {
        return 0;
    }
    ring_put(r->buf, r->cap, ring_idx(r->cap, r->rd, r->used), data, len);
    r->used += len;
    if (r->used > r->high_water) {
        r->high_water = r->used;
    }
    return len;
}

uint32_t bring_peek(const bring_t *r, const uint8_t **p)
{
    if (r->used == 0) {
        *p = NULL;
        return 0;
    }
    uint32_t run = r->cap - r->rd;
    if (run > r->used) {
        run = r->used;
    }
    *p = r->buf + r->rd;
    return run;
}

void bring_consume(bring_t *r, uint32_t n)
{
    if (n > r->used) {
        n = r->used;
    }
    r->rd = ring_idx(r->cap, r->rd, n);
    r->used -= n;
    if (r->used == 0) {
        r->rd = 0;
    }
}

void bring_clear(bring_t *r)
{
    r->rd = 0;
    r->used = 0;
}

/* ---- command queue ------------------------------------------------------- */

void bcmdq_init(bcmdq_t *q, bcmd_t *slots, uint16_t cap)
{
    q->slots = slots;
    q->cap = cap;
    bcmdq_clear(q);
}

bool bcmdq_push(bcmdq_t *q, const bcmd_t *c)
{
    if (q->count >= q->cap) {
        return false;
    }
    uint16_t idx = (uint16_t)((q->head + q->count) % q->cap);
    q->slots[idx] = *c;
    q->count++;
    return true;
}

bool bcmdq_pop(bcmdq_t *q, bcmd_t *out)
{
    if (q->count == 0) {
        return false;
    }
    *out = q->slots[q->head];
    q->head = (uint16_t)((q->head + 1) % q->cap);
    q->count--;
    return true;
}

void bcmdq_clear(bcmdq_t *q)
{
    q->head = 0;
    q->count = 0;
}
