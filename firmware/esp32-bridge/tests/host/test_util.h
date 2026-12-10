/* Minimal unit test helpers. */
#ifndef TEST_UTIL_H
#define TEST_UTIL_H

#include <stdio.h>
#include <string.h>

extern int g_test_checks;
extern int g_test_failures;
extern const char *g_test_name;

#define CHECK(cond)                                                                    \
    do {                                                                               \
        g_test_checks++;                                                               \
        if (!(cond)) {                                                                 \
            g_test_failures++;                                                         \
            fprintf(stderr, "  FAIL %s (%s:%d): %s\n", g_test_name, __FILE__, __LINE__, #cond); \
        }                                                                              \
    } while (0)

#define CHECK_EQ(a, b)                                                                 \
    do {                                                                               \
        long long _a = (long long)(a), _b = (long long)(b);                            \
        g_test_checks++;                                                               \
        if (_a != _b) {                                                                \
            g_test_failures++;                                                         \
            fprintf(stderr, "  FAIL %s (%s:%d): %s == %s (%lld != %lld)\n", g_test_name, \
                    __FILE__, __LINE__, #a, #b, _a, _b);                               \
        }                                                                              \
    } while (0)

#define CHECK_MEM(a, b, n)                                                             \
    do {                                                                               \
        g_test_checks++;                                                               \
        if (memcmp((a), (b), (n)) != 0) {                                              \
            g_test_failures++;                                                         \
            fprintf(stderr, "  FAIL %s (%s:%d): memcmp(%s, %s, %s)\n", g_test_name,    \
                    __FILE__, __LINE__, #a, #b, #n);                                   \
        }                                                                              \
    } while (0)

typedef void (*test_fn_t)(void);
void test_run(const char *name, test_fn_t fn);
#define RUN(fn) test_run(#fn, fn)

/* Suites */
void suite_proto(void);
void suite_queue(void);
void suite_manager(void);
void suite_session(void);
void suite_carriers(void);
void suite_ble(void);
void suite_pairing(void);
void suite_enc(void);
void suite_le_rx_acct(void);

/* Hex helper: parse "45 42 ..." / "4542..." into out; returns length. */
size_t test_hex(const char *hex, unsigned char *out, size_t cap);

#endif
