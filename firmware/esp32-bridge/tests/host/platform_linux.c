/* bridge_platform.h for Linux (host tests and bridge_sim). */
#define _GNU_SOURCE
#include "host_platform.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/random.h>
#include <time.h>
#include <unistd.h>

#include "chachapoly.h"
#include "sha256.h"

volatile int g_host_log_level = BPLAT_LOG_INFO;
volatile uint32_t g_host_free_heap = 152000;
volatile uint32_t g_host_min_free_heap = 148000;
volatile int8_t g_host_wifi_rssi = -55;

struct bplat_mutex {
    pthread_mutex_t m;
};

bplat_mutex_t *bplat_mutex_create(void)
{
    bplat_mutex_t *m = malloc(sizeof(*m));
    if (m && pthread_mutex_init(&m->m, NULL) != 0) {
        free(m);
        return NULL;
    }
    return m;
}

void (*volatile g_host_unlock_hook)(void) = NULL;

void bplat_mutex_lock(bplat_mutex_t *m) { pthread_mutex_lock(&m->m); }

void bplat_mutex_unlock(bplat_mutex_t *m)
{
    pthread_mutex_unlock(&m->m);
    void (*hook)(void) = g_host_unlock_hook;
    if (hook) {
        hook();
    }
}

int bplat_wake_create(void)
{
    return eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
}

void bplat_wake_signal(int fd)
{
    uint64_t one = 1;
    ssize_t r = write(fd, &one, sizeof(one));   /* EAGAIN only if the counter saturates: still readable */
    (void)r;
}

void bplat_wake_drain(int fd)
{
    uint64_t v;
    while (read(fd, &v, sizeof(v)) == (ssize_t)sizeof(v)) {
    }
}

uint64_t (*volatile g_host_now_hook)(void) = NULL;

uint64_t bplat_now_ms(void)
{
    uint64_t (*hook)(void) = g_host_now_hook;
    if (hook) {
        return hook();
    }
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

void bplat_sleep_ms(uint32_t ms)
{
    struct timespec ts = { (time_t)(ms / 1000u), (long)(ms % 1000u) * 1000000L };
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {
    }
}

void bplat_random(uint8_t *buf, size_t len)
{
    while (len > 0) {
        ssize_t n = getrandom(buf, len, 0);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) {
                continue;
            }
            abort();   /* the contract says this cannot fail */
        }
        buf += n;
        len -= (size_t)n;
    }
}

int bplat_hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t msg_len, uint8_t out[32])
{
    hmac_sha256(key, key_len, msg, msg_len, out);
    return 0;
}

volatile int g_host_aead_fail = 0;

int bplat_chachapoly_seal(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aad_len,
                          uint8_t *buf, size_t len, uint8_t tag[16])
{
    if (g_host_aead_fail) {
        return -1;
    }
    chachapoly_seal(key, nonce, aad, aad_len, buf, len, tag);
    return 0;
}

int bplat_chachapoly_open(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aad_len,
                          uint8_t *buf, size_t len, const uint8_t tag[16])
{
    return chachapoly_open(key, nonce, aad, aad_len, buf, len, tag);
}

void bplat_log(bplat_log_level_t level, const char *tag, const char *fmt, ...)
{
    if ((int)level > g_host_log_level) {
        return;
    }
    static const char lv[] = "?EWIDV";
    char line[512];
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    int n = snprintf(line, sizeof(line), "%5ld.%03ld %c %-6s: ", (long)(ts.tv_sec % 100000),
                     ts.tv_nsec / 1000000L, lv[level <= 5 ? level : 0], tag);
    va_list ap;
    va_start(ap, fmt);
    if (n > 0 && (size_t)n < sizeof(line)) {
        vsnprintf(line + n, sizeof(line) - (size_t)n, fmt, ap);
    }
    va_end(ap);
    fprintf(stderr, "%s\n", line);   /* one call: lines from both threads stay whole */
}

uint32_t bplat_free_heap(void) { return g_host_free_heap; }
uint32_t bplat_min_free_heap(void) { return g_host_min_free_heap; }
int8_t bplat_wifi_rssi(void) { return g_host_wifi_rssi; }

typedef struct {
    void (*entry)(void *);
    void *arg;
} thread_start_t;

static void *thread_tramp(void *p)
{
    thread_start_t s = *(thread_start_t *)p;
    free(p);
    s.entry(s.arg);
    return NULL;
}

int bplat_thread_start(const char *name, uint32_t stack_bytes, int priority,
                       void (*entry)(void *arg), void *arg)
{
    (void)priority;
    (void)stack_bytes;   /* glibc + sanitizers need far more than the device; see Makefile 'stack' */
    pthread_attr_t attr;
    pthread_t t;
    thread_start_t *s = malloc(sizeof(*s));
    if (!s) {
        return -1;
    }
    s->entry = entry;
    s->arg = arg;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&attr, 1u << 20);
    int rc = pthread_create(&t, &attr, thread_tramp, s);
    pthread_attr_destroy(&attr);
    if (rc != 0) {
        free(s);
        return -1;
    }
    pthread_setname_np(t, name);
    return 0;
}
