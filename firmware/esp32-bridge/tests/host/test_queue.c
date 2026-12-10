/* frame_queue tests: b2h frame queue, h2b ring, command queue. */
#include "bridge_proto.h"
#include "frame_queue.h"
#include "test_util.h"

static uint32_t s_rng = 777;
static uint32_t rnd(void)
{
    s_rng ^= s_rng << 13;
    s_rng ^= s_rng >> 17;
    s_rng ^= s_rng << 5;
    return s_rng;
}

static void test_b2hq_basic(void)
{
    uint8_t mem[64], out[64];
    b2hq_t q;
    b2hq_init(&q, mem, sizeof(mem));
    CHECK(b2hq_empty(&q));
    CHECK_EQ(b2hq_peek_len(&q), 0);
    CHECK_EQ(b2hq_pop(&q, out, sizeof(out)), 0);
    /* fill exactly */
    CHECK(b2hq_push(&q, BPROTO_T_DATA, 1, (const uint8_t *)"0123456789abcdefghijklmn", 24, q.cap)); /* 32 */
    CHECK(b2hq_push(&q, BPROTO_T_DATA, 2, (const uint8_t *)"ABCDEFGHIJKLMNOPQRSTUVWX", 24, q.cap)); /* 64 */
    CHECK_EQ(b2hq_used(&q), 64);
    CHECK_EQ(q.frames, 2);
    CHECK(!b2hq_push(&q, BPROTO_T_PING, 0, NULL, 0, q.cap));   /* full: all or nothing */
    CHECK_EQ(b2hq_used(&q), 64);
    /* limit below capacity */
    CHECK_EQ(b2hq_pop(&q, out, 31), 0);                        /* does not fit: nothing removed */
    CHECK_EQ(q.frames, 2);
    CHECK_EQ(b2hq_pop(&q, out, sizeof(out)), 32);
    CHECK_EQ(out[2], BPROTO_T_DATA);
    CHECK_EQ(bproto_get_u16(out + 4), 1);
    CHECK_MEM(out + 8, "0123456789abcdefghijklmn", 24);
    CHECK(!b2hq_push(&q, BPROTO_T_DATA, 3, out + 8, 24, 63));   /* 32 + 32 > 63 */
    CHECK(b2hq_push(&q, BPROTO_T_DATA, 3, out + 8, 24, 64));    /* wraps around */
    CHECK_EQ(b2hq_pop(&q, out, sizeof(out)), 32);
    CHECK_EQ(bproto_get_u16(out + 4), 2);
    CHECK_EQ(b2hq_pop(&q, out, sizeof(out)), 32);
    CHECK_EQ(bproto_get_u16(out + 4), 3);
    CHECK_MEM(out + 8, "0123456789abcdefghijklmn", 24);
    CHECK(b2hq_empty(&q));
    CHECK_EQ(q.high_water, 64);
}

static void test_b2hq_generation_reset(void)
{
    uint8_t mem[128], out[128];
    b2hq_t q;
    b2hq_init(&q, mem, sizeof(mem));
    b2hq_reset(&q, 7);
    CHECK_EQ(q.gen, 7);
    CHECK(b2hq_push(&q, BPROTO_T_BT_STATE, 0, (const uint8_t *)"0123456789", 10, q.cap));
    b2hq_reset(&q, 8);
    CHECK_EQ(q.gen, 8);
    CHECK(b2hq_empty(&q));
    CHECK_EQ(b2hq_used(&q), 0);
    CHECK_EQ(b2hq_pop(&q, out, sizeof(out)), 0);
    /* push_frame validates the header length */
    uint8_t f[16];
    size_t n = bproto_frame(f, sizeof(f), BPROTO_T_PONG, 5, (const uint8_t *)"ab", 2);
    CHECK(b2hq_push_frame(&q, f, (uint32_t)n, q.cap));
    CHECK(!b2hq_push_frame(&q, f, (uint32_t)n - 1, q.cap));
    CHECK_EQ(b2hq_pop(&q, out, sizeof(out)), n);
    CHECK_MEM(out, f, n);
}

/* Random push / pop sequence against a reference model, many wraps. */
static void test_b2hq_random(void)
{
    static uint8_t mem[1000], out[1100];
    static uint8_t model[4096];
    static uint32_t model_len[512];
    b2hq_t q;
    b2hq_init(&q, mem, sizeof(mem));
    int head = 0, tail = 0;            /* model frame ring indexes */
    uint32_t mhead = 0, mtail = 0;     /* model byte positions (mod 4096) */
    uint8_t seq = 0;
    for (int it = 0; it < 20000; it++) {
        if (rnd() % 2) {
            uint16_t len = (uint16_t)(rnd() % 300);
            uint8_t payload[300];
            for (uint16_t k = 0; k < len; k++) {
                payload[k] = seq++;
            }
            uint32_t limit = 500 + rnd() % 501;
            bool fits = q.used + 8u + len <= limit;
            bool ok = b2hq_push(&q, BPROTO_T_DATA, (uint16_t)it, payload, len, limit);
            CHECK_EQ(ok, fits);
            if (ok) {
                uint8_t hdr[8];
                bproto_hdr_encode(hdr, BPROTO_T_DATA, (uint16_t)it, len);
                for (int k = 0; k < 8; k++) {
                    model[(mtail++) % sizeof(model)] = hdr[k];
                }
                for (uint16_t k = 0; k < len; k++) {
                    model[(mtail++) % sizeof(model)] = payload[k];
                }
                model_len[(tail++) % 512] = 8u + len;
            } else {
                seq = (uint8_t)(seq - len);
            }
        } else if (head != tail) {
            uint32_t n = b2hq_pop(&q, out, sizeof(out));
            uint32_t exp = model_len[(head++) % 512];
            CHECK_EQ(n, exp);
            bool same = true;
            for (uint32_t k = 0; k < n; k++) {
                if (out[k] != model[(mhead + k) % sizeof(model)]) {
                    same = false;
                }
            }
            mhead += n;
            CHECK(same);
        }
        CHECK(q.used <= q.cap);
        CHECK_EQ(q.used, mtail - mhead);
    }
}

static void test_bring(void)
{
    uint8_t mem[16];
    const uint8_t *p;
    bring_t r;
    bring_init(&r, mem, sizeof(mem));
    CHECK_EQ(bring_peek(&r, &p), 0);
    CHECK_EQ(bring_write(&r, (const uint8_t *)"0123456789", 10), 10);
    CHECK_EQ(bring_write(&r, (const uint8_t *)"abcdefghij", 10), 6);   /* full */
    CHECK_EQ(bring_free(&r), 0);
    CHECK_EQ(bring_write(&r, (const uint8_t *)"x", 1), 0);
    CHECK_EQ(bring_peek(&r, &p), 16);
    CHECK_MEM(p, "0123456789abcdef", 16);
    bring_consume(&r, 12);
    CHECK_EQ(bring_used(&r), 4);
    CHECK_EQ(bring_write(&r, (const uint8_t *)"WXYZ0123", 8), 8);       /* wraps */
    CHECK_EQ(bring_peek(&r, &p), 4);                                   /* contiguous run to the end */
    CHECK_MEM(p, "cdef", 4);
    bring_consume(&r, 4);
    CHECK_EQ(bring_peek(&r, &p), 8);
    CHECK_MEM(p, "WXYZ0123", 8);
    bring_consume(&r, 100);                                            /* clamps */
    CHECK_EQ(bring_used(&r), 0);
    CHECK_EQ(r.rd, 0);                                                 /* rewinds when empty */
    bring_write(&r, (const uint8_t *)"abc", 3);
    bring_clear(&r);
    CHECK_EQ(bring_used(&r), 0);
    CHECK_EQ(r.high_water, 16);
}

static void test_bring_random(void)
{
    static uint8_t mem[777];
    bring_t r;
    bring_init(&r, mem, sizeof(mem));
    uint32_t wseq = 0, rseq = 0;
    for (int it = 0; it < 50000; it++) {
        if (rnd() % 2) {
            uint8_t buf[300];
            uint32_t n = rnd() % 300;
            for (uint32_t k = 0; k < n; k++) {
                buf[k] = (uint8_t)(wseq + k);
            }
            uint32_t w = bring_write(&r, buf, n);
            CHECK(w <= n);
            wseq += w;
        } else {
            const uint8_t *p;
            uint32_t n = bring_peek(&r, &p);
            uint32_t take = n ? rnd() % (n + 1) : 0;
            bool ok = true;
            for (uint32_t k = 0; k < take; k++) {
                if (p[k] != (uint8_t)(rseq + k)) {
                    ok = false;
                }
            }
            CHECK(ok);
            bring_consume(&r, take);
            rseq += take;
        }
        CHECK_EQ(bring_used(&r), wseq - rseq);
    }
}

static void test_cmdq(void)
{
    bcmd_t slots[3], c, out;
    bcmdq_t q;
    bcmdq_init(&q, slots, 3);
    memset(&c, 0, sizeof(c));
    for (int i = 0; i < 3; i++) {
        c.id = (uint16_t)i;
        CHECK(bcmdq_push(&q, &c));
    }
    CHECK(bcmdq_full(&q));
    c.id = 99;
    CHECK(!bcmdq_push(&q, &c));
    for (int round = 0; round < 10; round++) {   /* wrap many times */
        CHECK(bcmdq_pop(&q, &out));
        CHECK_EQ(out.id, round);
        c.id = (uint16_t)(round + 3);
        CHECK(bcmdq_push(&q, &c));
    }
    bcmdq_clear(&q);
    CHECK(!bcmdq_pop(&q, &out));
    CHECK_EQ(bcmdq_count(&q), 0);
}

void suite_queue(void)
{
    RUN(test_b2hq_basic);
    RUN(test_b2hq_generation_reset);
    RUN(test_b2hq_random);
    RUN(test_bring);
    RUN(test_bring_random);
    RUN(test_cmdq);
}
