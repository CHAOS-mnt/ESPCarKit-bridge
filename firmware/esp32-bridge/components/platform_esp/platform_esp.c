/*
 * platform_esp.c - ESP-IDF v5.4 implementation of bridge_platform.h (bplat_*).
 *
 * Contracts: components/bridge_core/include/bridge_platform.h.
 * Reference implementation for Linux: tests/host/platform_linux.c.
 */
#include "platform_esp.h"

#include "sdkconfig.h"

#include <errno.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/lock.h>
#include <unistd.h>

#include "esp_bt.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "esp_vfs_eventfd.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "mbedtls/md.h"

#include "bridge_platform.h"
#include "platform_internal.h"
#include "wifi_manager.h"

#define TAG "bplat"

/* Task priority used for bplat_thread_start(..., priority = 0, ...): the same value as
   bridge_core's default net_task_priority and ESP-IDF's default pthread priority. */
#define PLATFORM_ESP_DEFAULT_TASK_PRIO 5

/* Longest formatted bplat_log() message (without prefix); longer ones are cut and get "...".
   Lives on the caller's stack (BT thread / net thread). */
#define PLATFORM_ESP_LOG_LINE_MAX 256

/* ------------------------------------------------------------------------ */
/* Mutex                                                                    */
/* ------------------------------------------------------------------------ */

/*
 * FreeRTOS mutex rather than pthread_mutex: it is non-recursive and has priority inheritance,
 * which is exactly what the contract asks for; ESP-IDF's pthread_mutex is itself a wrapper
 * around a FreeRTOS mutex (plus a separate heap allocation and an extra layer), and this way
 * the component does not depend on the pthread component. The semaphore storage is embedded
 * in the handle struct (xSemaphoreCreateMutexStatic) so creation is a single allocation.
 * Must not be used from an ISR (bridge_core only locks from tasks).
 */
struct bplat_mutex {
    StaticSemaphore_t storage;
    SemaphoreHandle_t handle;
};

bplat_mutex_t *bplat_mutex_create(void)
{
    bplat_mutex_t *m = calloc(1, sizeof(*m));
    if (m == NULL) {
        return NULL;
    }
    m->handle = xSemaphoreCreateMutexStatic(&m->storage);
    if (m->handle == NULL) {
        free(m);
        return NULL;
    }
    return m;
}

void bplat_mutex_lock(bplat_mutex_t *m)
{
    /* portMAX_DELAY with INCLUDE_vTaskSuspend (always set in ESP-IDF) waits forever, so this
       cannot time out; a failure would mean a corrupted handle. */
    if (xSemaphoreTake(m->handle, portMAX_DELAY) != pdTRUE) {
        abort();
    }
}

void bplat_mutex_unlock(bplat_mutex_t *m)
{
    (void)xSemaphoreGive(m->handle);
}

/* ------------------------------------------------------------------------ */
/* Wake fd (ESP-IDF eventfd VFS)                                            */
/* ------------------------------------------------------------------------ */

/*
 * Facts from .deps/esp-idf/components/vfs/vfs_eventfd.c (v5.4.5), which this code relies on:
 *   - eventfd() fails (errno EACCES) until esp_vfs_eventfd_register() has been called, and
 *     esp_vfs_eventfd_register() returns ESP_ERR_INVALID_STATE if it was already called;
 *     hence the idempotent wrapper below.
 *   - eventfd() accepts only the flag EFD_SUPPORT_ISR (there is no EFD_NONBLOCK). Without it,
 *     write() / read() protect the counter with a per-fd recursive newlib lock, i.e. they are
 *     for task context only. The BT thread (BTstack run loop task) is a task, so no
 *     EFD_SUPPORT_ISR (which would also disable interrupts on every access).
 *   - write() never blocks (beyond that short lock): it adds the value to the counter, marks
 *     the fd readable and wakes every select() waiting on it.
 *   - read() never blocks either: it returns the counter (0 if nothing was pending), clears it
 *     and makes the fd non-readable. Unlike Linux it never fails with EAGAIN, so draining is
 *     exactly one read() - a "read until EAGAIN" loop as on Linux would never terminate.
 *   - select() support (start_select/end_select) is compiled only with
 *     CONFIG_VFS_SUPPORT_SELECT=y. That option depends on !CONFIG_LWIP_USE_ONLY_LWIP_SELECT;
 *     with the VFS select(), eventfds and lwIP sockets can be mixed in one select() call.
 *     Both are the ESP-IDF defaults (and the values in this project's sdkconfig).
 */
#if !CONFIG_VFS_SUPPORT_SELECT
#error "platform_esp needs CONFIG_VFS_SUPPORT_SELECT=y (and CONFIG_LWIP_USE_ONLY_LWIP_SELECT=n) for select() on the wake eventfd"
#endif

static _lock_t s_eventfd_lock;     /* newlib lock: a zero-initialised static is created lazily
                                      (thread-safe) on first acquire, see newlib/locks.c */
static bool s_eventfd_registered;  /* protected by s_eventfd_lock */

esp_err_t platform_esp_eventfd_init(void)
{
    esp_err_t err = ESP_OK;
    _lock_acquire(&s_eventfd_lock);
    if (!s_eventfd_registered) {
        const esp_vfs_eventfd_config_t cfg = { .max_fds = PLATFORM_ESP_EVENTFD_MAX_FDS };
        err = esp_vfs_eventfd_register(&cfg);
        if (err == ESP_ERR_INVALID_STATE) {
            /* registered by someone else already (with their max_fds): usable as is */
            err = ESP_OK;
        }
        if (err == ESP_OK) {
            s_eventfd_registered = true;
        }
    }
    _lock_release(&s_eventfd_lock);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "esp_vfs_eventfd_register failed: %s", esp_err_to_name(err));
    }
    return err;
}

int bplat_wake_create(void)
{
    if (platform_esp_eventfd_init() != ESP_OK) {
        return -1;
    }
    int fd = eventfd(0, 0);
    if (fd < 0) {
        ESP_LOGE(TAG, "eventfd() failed: errno %d (all %d eventfd slots in use?)", errno,
                 PLATFORM_ESP_EVENTFD_MAX_FDS);
        return -1;
    }
    return fd;
}

void bplat_wake_signal(int fd)
{
    const uint64_t one = 1;
    /* Can only fail for an invalid fd (EBADF / EINVAL), i.e. a programming error. Not logged:
       this may be called while bridge_core holds its mutex. */
    ssize_t r = write(fd, &one, sizeof(one));
    (void)r;
}

void bplat_wake_drain(int fd)
{
    uint64_t v;
    /* One read clears the whole counter and never blocks (see above). */
    ssize_t r = read(fd, &v, sizeof(v));
    (void)r;
}

/* ------------------------------------------------------------------------ */
/* Time                                                                     */
/* ------------------------------------------------------------------------ */

uint64_t bplat_now_ms(void)
{
    /* esp_timer_get_time(): microseconds since boot, 64 bit, monotonic, independent of the
       wall clock (settimeofday / SNTP). */
    return (uint64_t)esp_timer_get_time() / 1000u;
}

void bplat_sleep_ms(uint32_t ms)
{
    /* Round up so that a short non-zero sleep is never 0 ticks. */
    uint64_t ticks = ((uint64_t)ms * (uint64_t)configTICK_RATE_HZ + 999u) / 1000u;
    if (ticks > (uint64_t)(portMAX_DELAY - 1)) {
        ticks = (uint64_t)(portMAX_DELAY - 1);
    }
    vTaskDelay((TickType_t)ticks);
}

/* ------------------------------------------------------------------------ */
/* Crypto                                                                   */
/* ------------------------------------------------------------------------ */

void bplat_random(uint8_t *buf, size_t len)
{
    /* esp_fill_random() is a true hardware RNG only while the RF subsystem (Wi-Fi or the
       Bluetooth controller) is running, or while bootloader_random_enable() is active.
       Otherwise it returns pseudo-random numbers. bridge_core uses this for authentication
       nonces after Wi-Fi / Bluetooth are up; the access token is generated by
       platform_token_get(), which runs before Wi-Fi / Bluetooth and enables the
       SAR-ADC entropy source itself (bootloader_random_enable()) for that one call. */
    esp_fill_random(buf, len);
}

int bplat_hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t msg_len, uint8_t out[32])
{
    static const uint8_t empty[1] = { 0 };
    if ((key == NULL && key_len != 0) || (msg == NULL && msg_len != 0) || out == NULL) {
        return -1;
    }
    const mbedtls_md_info_t *info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (info == NULL) {
        return -1;
    }
    /* mbedtls_md_hmac() keeps only an mbedtls_md_context_t and a 64-byte block on the stack;
       the SHA-256 and HMAC pad contexts are heap-allocated by mbedtls_md_setup(). */
    int rc = mbedtls_md_hmac(info, key ? key : empty, key_len, msg ? msg : empty, msg_len, out);
    return rc == 0 ? 0 : -1;
}

bool platform_rf_entropy_active(void)
{
    wifi_mgr_state_t ws = wifi_manager_get_state();
    if (ws != WIFI_MGR_STATE_OFF && ws != WIFI_MGR_STATE_NOT_CONFIGURED) {
        return true;
    }
    /* esp_bt.h: ENABLED = initialised and enabled (a plain read of the controller's state) */
    return esp_bt_controller_get_status() == ESP_BT_CONTROLLER_STATUS_ENABLED;
}

/* ------------------------------------------------------------------------ */
/* Host pairing hooks (BRIDGE_PROTOCOL.md 4.5)                              */
/* ------------------------------------------------------------------------ */

/*
 * Strong definitions overriding bridge_core's weak "unsupported" defaults (bplat_pairing_weak.c).
 * They MUST be in this file: it is always linked (it defines bplat_mutex_create & co., which
 * bridge_core pulls with "-u"); a separate archive member holding only these four would never be
 * loaded because the weak defaults already satisfy the references (bridge_platform.h). The work is
 * in platform_pairing.c, which these references pull in. Without CONFIG_BRIDGE_PAIRING_ENABLE the
 * weak defaults stay in effect and nothing of platform_pairing.c is linked.
 */
#ifdef CONFIG_BRIDGE_PAIRING_ENABLE
bool bplat_pairing_available(void)
{
    return platform_pairing_hook_available();
}

int bplat_x25519_start(const uint8_t peer_pub[32], uint32_t op)
{
    return platform_pairing_hook_x25519_start(peer_pub, op);
}

int bplat_pairing_store(const char *psk, size_t psk_len, bool bound)
{
    return platform_pairing_hook_store(psk, psk_len, bound);
}

void bplat_pairing_state_changed(void)
{
    platform_pairing_hook_state_changed();
}
#endif

/* ------------------------------------------------------------------------ */
/* Logging                                                                  */
/* ------------------------------------------------------------------------ */

/* bplat_log_level_t and esp_log_level_t use the same numbers (ERROR = 1 ... VERBOSE = 5). */
_Static_assert((int)BPLAT_LOG_ERROR == (int)ESP_LOG_ERROR && (int)BPLAT_LOG_WARN == (int)ESP_LOG_WARN &&
               (int)BPLAT_LOG_INFO == (int)ESP_LOG_INFO && (int)BPLAT_LOG_DEBUG == (int)ESP_LOG_DEBUG &&
               (int)BPLAT_LOG_VERBOSE == (int)ESP_LOG_VERBOSE,
               "bplat and ESP log levels differ");

void bplat_log(bplat_log_level_t level, const char *tag, const char *fmt, ...)
{
    int lvl = (int)level;
    if (lvl < (int)BPLAT_LOG_ERROR) {
        lvl = (int)BPLAT_LOG_ERROR;
    } else if (lvl > (int)BPLAT_LOG_VERBOSE) {
        lvl = (int)BPLAT_LOG_VERBOSE;
    }
    if (tag == NULL) {
        tag = TAG;
    }
    /* Three filters, cheapest first, before anything is formatted:
       the bplat compile-time ceiling (BPLAT_LOG_MAX_LEVEL; the BPLAT_LOGx macros already drop
       higher levels at compile time, this covers direct calls), ESP-IDF's compile-time
       ceiling (LOG_LOCAL_LEVEL = CONFIG_LOG_MAXIMUM_LEVEL) and the runtime per-tag level
       (esp_log_level_set(tag, ...)). */
    if (lvl > BPLAT_LOG_MAX_LEVEL || lvl > LOG_LOCAL_LEVEL || (int)esp_log_level_get(tag) < lvl) {
        return;
    }

    char line[PLATFORM_ESP_LOG_LINE_MAX];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);
    if (n < 0) {
        return;
    }
    const char *cut = ((size_t)n >= sizeof(line)) ? "..." : "";

    /* ESP_LOG_LEVEL adds the same prefix (level letter, timestamp source, tag, colours) and
       newline as ESP_LOGx; a single esp_log_write() keeps lines from different tasks whole. */
    esp_log_level_t esp_level = (esp_log_level_t)lvl;
    ESP_LOG_LEVEL(esp_level, tag, "%s%s", line, cut);
}

/* ------------------------------------------------------------------------ */
/* System statistics                                                        */
/* ------------------------------------------------------------------------ */

uint32_t bplat_free_heap(void)
{
    return esp_get_free_heap_size();
}

uint32_t bplat_min_free_heap(void)
{
    return esp_get_minimum_free_heap_size();
}

int8_t bplat_wifi_rssi(void)
{
    /* 0 unless the Wi-Fi manager is CONNECTED; otherwise esp_wifi_sta_get_rssi(), documented
       as returning the RSSI "received from last beacon" (a stored value, no scan). The driver
       is closed source, so "never blocks" cannot be verified beyond that documentation. */
    return wifi_manager_get_rssi();
}

/* ------------------------------------------------------------------------ */
/* Threads                                                                  */
/* ------------------------------------------------------------------------ */

typedef struct {
    void (*entry)(void *arg);
    void *arg;
} thread_start_t;

static void thread_trampoline(void *p)
{
    thread_start_t s = *(thread_start_t *)p;
    free(p);
    s.entry(s.arg);
    /* The contract says entry never returns; a FreeRTOS task function must not return. */
    ESP_LOGE(TAG, "task \"%s\" returned; deleting it", pcTaskGetName(NULL));
    vTaskDelete(NULL);
}

int bplat_thread_start(const char *name, uint32_t stack_bytes, int priority,
                       void (*entry)(void *arg), void *arg)
{
    if (entry == NULL || priority < 0 || stack_bytes < (uint32_t)configMINIMAL_STACK_SIZE) {
        ESP_LOGE(TAG, "thread_start: invalid arguments (stack %" PRIu32 ", priority %d)", stack_bytes, priority);
        return -1;
    }
    UBaseType_t prio = (priority == 0) ? (UBaseType_t)PLATFORM_ESP_DEFAULT_TASK_PRIO : (UBaseType_t)priority;
    if (prio >= (UBaseType_t)configMAX_PRIORITIES) {
        ESP_LOGW(TAG, "thread_start: priority %d capped to %d", priority, (int)configMAX_PRIORITIES - 1);
        prio = (UBaseType_t)configMAX_PRIORITIES - 1;
    }
    thread_start_t *s = malloc(sizeof(*s));
    if (s == NULL) {
        return -1;
    }
    s->entry = entry;
    s->arg = arg;
    /* ESP-IDF's xTaskCreate takes the stack depth in bytes. No core affinity (tskNO_AFFINITY). */
    if (xTaskCreate(thread_trampoline, name ? name : "bplat", stack_bytes, s, prio, NULL) != pdPASS) {
        free(s);
        ESP_LOGE(TAG, "xTaskCreate(%s, %" PRIu32 " bytes) failed", name ? name : "bplat", stack_bytes);
        return -1;
    }
    return 0;
}
