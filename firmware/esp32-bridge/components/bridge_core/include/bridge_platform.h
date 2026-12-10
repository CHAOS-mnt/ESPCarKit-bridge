/*
 * bridge_platform.h - the small platform abstraction used by bridge_core.
 *
 * bridge_core contains no ESP-IDF / BTstack / OS specific code.  Everything it
 * needs from the platform is declared here.  Implementations:
 *   - ESP-IDF: components/platform_esp (pthread or FreeRTOS, esp_vfs_eventfd,
 *     esp_timer, esp_fill_random, mbedtls, ESP_LOG, esp_wifi);
 *   - Linux:   tests/host/platform_linux.c (host tests and bridge_sim).
 *
 * Unless stated otherwise every function:
 *   - may be called from any thread,
 *   - never blocks for longer than a short critical section,
 *   - is called only after bridge_init() has started (no static constructors).
 *
 * Naming: every symbol is prefixed bplat_ / BPLAT_.
 */
#ifndef BRIDGE_PLATFORM_H
#define BRIDGE_PLATFORM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------------ */
/* Mutex                                                                    */
/* ------------------------------------------------------------------------ */

/* Opaque, non-recursive mutex. */
typedef struct bplat_mutex bplat_mutex_t;

/* Create a mutex.  Called only during bridge_init() (may allocate).
   Returns NULL on failure. */
bplat_mutex_t *bplat_mutex_create(void);

/* Lock / unlock.  bridge_core never locks recursively and never calls into
   the Bluetooth stack, sockets or logging while holding the lock, so the
   lock is only ever held for a few microseconds (memcpy of <= 4 KiB).
   The implementation must not be an ISR-unsafe spinlock that disables
   scheduling; a normal blocking mutex (pthread_mutex / FreeRTOS mutex with
   priority inheritance) is the intended implementation. */
void bplat_mutex_lock(bplat_mutex_t *m);
void bplat_mutex_unlock(bplat_mutex_t *m);

/* ------------------------------------------------------------------------ */
/* Wake fd: BT thread -> net thread notification usable with select()      */
/* ------------------------------------------------------------------------ */

/* Create a wake descriptor.  Called once during bridge_init().
   Returns a file descriptor >= 0 that
     - can be put into the read set of select() together with sockets
       (on ESP-IDF: esp_vfs_eventfd_register() + eventfd(0, 0)),
     - becomes readable after bplat_wake_signal() and stays readable until
       bplat_wake_drain() is called.
   Returns -1 on failure. */
int bplat_wake_create(void);

/* Make the fd readable.  Any thread, never blocks, may be called many times
   before the fd is drained (signals coalesce; no count is needed). */
void bplat_wake_signal(int fd);

/* Consume all pending signals so that the fd is no longer readable.  Only
   called by the net thread, right after select() reported it readable.
   Must not block, even if nothing is pending. */
void bplat_wake_drain(int fd);

/* ------------------------------------------------------------------------ */
/* Time                                                                     */
/* ------------------------------------------------------------------------ */

/* Monotonic milliseconds since boot (or since an arbitrary fixed point at
   process start).  Never wraps in practice (64 bit), never goes backwards,
   unaffected by wall-clock changes (esp_timer_get_time() / 1000 on ESP-IDF,
   CLOCK_MONOTONIC on Linux).  Used for the host sessions' timeouts (net
   thread; BT thread for the BLE carrier) and uptime_s. */
uint64_t bplat_now_ms(void);

/* Sleep the calling thread.  Only used by the net thread to back off after
   socket errors (never by the BT thread). */
void bplat_sleep_ms(uint32_t ms);

/* ------------------------------------------------------------------------ */
/* Crypto                                                                   */
/* ------------------------------------------------------------------------ */

/* Fill buf with cryptographically secure random bytes (esp_fill_random()
   on ESP-IDF, which is a true RNG while Wi-Fi or BT is running; getrandom()
   on Linux).  Must not fail. */
void bplat_random(uint8_t *buf, size_t len);

/* HMAC-SHA256(key, msg) -> out[32].  key_len may be 0..128.  msg_len is at
   most 256 (authentication: 44; HKDF-SHA256 of the pairing key derivation,
   bridge_pairing.c: up to 32 + 128 + 1).  Returns 0 on success, non-zero on
   failure (out is then undefined and authentication / the pairing fails).
   Called on the net thread (TCP) and on the BT thread (BLE carrier,
   ble_transport.c); stack usage of the implementation should stay below
   ~1 KiB (mbedtls_md_hmac() with MBEDTLS_MD_SHA256 is fine). */
int bplat_hmac_sha256(const uint8_t *key, size_t key_len,
                      const uint8_t *msg, size_t msg_len, uint8_t out[32]);

/* Session encryption (BRIDGE_PROTOCOL.md §4.6): ChaCha20-Poly1305 AEAD
   (RFC 8439), one shot, in place (buf holds the plaintext on entry of seal /
   the ciphertext on entry of open; len 0..4080; aad_len is 8 - the frame
   header).  Called for every frame of an encrypted session: on the net
   thread (TCP) and on the BT thread (BLE carrier), never with the bridge
   mutex held.  Must not block; keep the stack use modest (a
   mbedtls_chachapoly_context on the stack is fine, ~0.3 KiB).  Required
   (no weak default): bridge_core always references them.
   On the ESP32: mbedtls_chachapoly_setkey() +
   mbedtls_chachapoly_encrypt_and_tag() / _auth_decrypt(), which work in
   place (input == output).  Both return 0 on success (open: 0 iff the tag
   verifies; buf is then the plaintext, otherwise unspecified). */
int bplat_chachapoly_seal(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aad_len,
                          uint8_t *buf, size_t len, uint8_t tag[16]);
int bplat_chachapoly_open(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aad_len,
                          uint8_t *buf, size_t len, const uint8_t tag[16]);

/* ------------------------------------------------------------------------ */
/* Host pairing (BRIDGE_PROTOCOL.md §4.5)                                   */
/* ------------------------------------------------------------------------ */
/*
 * Optional.  bridge_core carries WEAK default definitions of the four hooks
 * below (src/bplat_pairing_weak.c: "no pairing support"), so a platform that
 * does not implement them still links and runs exactly as before.
 * A platform that implements them must put the (strong) definitions into an
 * object file the linker loads anyway - e.g. the file that defines
 * bplat_mutex_create() - because a definition in an archive member that
 * nothing else needs is never pulled in when the weak default already
 * satisfies the reference (and "-u symbol" does not help: it may pull the weak
 * one).  bridge_init() logs an error if pairing is enabled in the config but
 * bplat_pairing_available() returns false (e.g. the weak default won).
 *
 * The core entry points the platform calls (bridge_pairing_*) are declared in
 * bridge.h.
 */

/* True if the platform implements the hooks below.  Called once by
   bridge_init().  Weak default: false. */
bool bplat_pairing_available(void);

/* Start the X25519 work of one pairing, asynchronously, and return at once
   (never block: it is called on the carrier's thread - the net thread for
   TCP, the BT thread for BLE).  The platform must
     1. generate a fresh ephemeral private key (32 bytes from a CSPRNG, e.g.
        bplat_random()),
     2. compute own_pub = X25519(priv, 9) and shared = X25519(priv, peer_pub)
        (RFC 7748; no check of peer_pub, the core checks shared for all-zero),
     3. call bridge_pairing_x25519_done(op, 0, own_pub, shared) - from ANY
        thread (a worker task), also from inside this call if it computes
        synchronously - or bridge_pairing_x25519_done(op, rc != 0, NULL, NULL)
        on failure,
     4. wipe the private key and its copies of shared.
   Return 0 if the work was started (then done() must be called exactly once
   for this op), non-zero if it cannot be started (then done() must NOT be
   called; the pairing fails with ERROR(PAIRING_NOT_ALLOWED)).
   `peer_pub` is valid only for the duration of this call: a platform that
   computes later (on a worker) must copy the 32 bytes before returning.
   `op` is an opaque non-zero ticket; done() for an op the core no longer
   waits for is ignored, so the platform never needs to cancel anything.
   The core never starts a second computation before done() of the previous
   one was called (bridge-wide), so a worker with a queue of depth 1 suffices
   (a computation without done() is forgotten after BPAIR_COMPUTE_GUARD_MS).
   Weak default: returns -1. */
int bplat_x25519_start(const uint8_t peer_pub[32], uint32_t op);

/* Persist the PSK (psk_len bytes, not NUL terminated, 1..128) and the
   "bound" mark together, replacing what was stored.  Three callers:
     - bound = true after a successful pairing (psk is the 64-character
       derived token);
     - bound = true with the UNCHANGED PSK (the token in effect, e.g. the
       configured / serial-console one) after the first successful normal
       AUTH on an unbound bridge (§4.5: any successful authentication binds
       the bridge).  At most once per successful AUTH while unbound; retried
       at the next successful AUTH if it failed;
     - bound = false for bridge_pairing_clear_binding() (psk is the new token
       the platform generated).
   Must be idempotent: storing the PSK / mark that is already stored must
   succeed (writing it again, or detecting that nothing changed, are both
   fine).  Return 0 only once both are durably stored; non-zero = not
   stored, and what was stored before must still be in effect (the core then
   changes nothing).  May block for the duration of a flash write (NVS,
   tens of ms): it is called synchronously on the carrier's thread (net thread
   or BT thread) when a pairing commits or a normal AUTH marks the bridge
   bound, or on the thread that called bridge_pairing_clear_binding().
   Never called concurrently with itself (the core serialises), never with
   the bridge mutex held.  Must not call bridge_* functions.  Weak default:
   returns -1. */
int bplat_pairing_store(const char *psk, size_t psk_len, bool bound);

/* Notification: the pairing state (bridge_pairing_get_state(): window open /
   closed, bound) changed.  Carries no data on purpose: read the current
   state with bridge_pairing_get_state() (allowed from here), so
   notifications that race between threads can never leave a stale state
   behind.  Called from whichever thread made the change (BT thread for the
   window expiry - detected by the manager's tick, at most one tick late -,
   carrier thread for a pairing commit or the bound mark of a normal AUTH
   (see bplat_pairing_store), the caller's thread for
   bridge_pairing_open_window / _close_window / _clear_binding, the BT thread
   during bridge_init), without the bridge mutex; may be called when nothing
   visible changed.  Must not block (post to the LED / mDNS / BLE code), must
   not call any other bridge_* function.  Weak default: does nothing. */
void bplat_pairing_state_changed(void);

/* ------------------------------------------------------------------------ */
/* Logging                                                                  */
/* ------------------------------------------------------------------------ */

typedef enum {
    BPLAT_LOG_ERROR = 1,
    BPLAT_LOG_WARN = 2,
    BPLAT_LOG_INFO = 3,
    BPLAT_LOG_DEBUG = 4,
    BPLAT_LOG_VERBOSE = 5
} bplat_log_level_t;

/* printf-style log line.  The implementation adds level, timestamp, tag and
   the trailing newline (fmt has no '\n').  Must be callable from the BT
   thread and the net thread, never while bridge_core holds its mutex (it
   doesn't).  Filtering per tag / level is the implementation's business
   (ESP_LOG: esp_log_level_get(tag) / esp_log_writev()).  Tags used:
   "bridge" (bridge_manager), "tcp" (tcp_transport), "ble" (ble_transport),
   "pair" (bridge_pairing), "bproto". */
void bplat_log(bplat_log_level_t level, const char *tag, const char *fmt, ...)
#if defined(__GNUC__)
    __attribute__((format(printf, 3, 4)))
#endif
    ;

/* Compile-time ceiling; levels above it are compiled out. */
#ifndef BPLAT_LOG_MAX_LEVEL
#define BPLAT_LOG_MAX_LEVEL BPLAT_LOG_DEBUG
#endif

#define BPLAT_LOG_AT(lvl, tag, ...)                                   \
    do {                                                              \
        if ((lvl) <= BPLAT_LOG_MAX_LEVEL) bplat_log((lvl), (tag), __VA_ARGS__); \
    } while (0)
#define BPLAT_LOGE(tag, ...) BPLAT_LOG_AT(BPLAT_LOG_ERROR, tag, __VA_ARGS__)
#define BPLAT_LOGW(tag, ...) BPLAT_LOG_AT(BPLAT_LOG_WARN, tag, __VA_ARGS__)
#define BPLAT_LOGI(tag, ...) BPLAT_LOG_AT(BPLAT_LOG_INFO, tag, __VA_ARGS__)
#define BPLAT_LOGD(tag, ...) BPLAT_LOG_AT(BPLAT_LOG_DEBUG, tag, __VA_ARGS__)
#define BPLAT_LOGV(tag, ...) BPLAT_LOG_AT(BPLAT_LOG_VERBOSE, tag, __VA_ARGS__)

/* ------------------------------------------------------------------------ */
/* System statistics                                                        */
/* ------------------------------------------------------------------------ */

/* Current free heap in bytes (esp_get_free_heap_size()). */
uint32_t bplat_free_heap(void);
/* Minimum free heap since boot (esp_get_minimum_free_heap_size()). */
uint32_t bplat_min_free_heap(void);
/* RSSI of the associated access point in dBm, or 0 when not associated /
   unknown (esp_wifi_sta_get_ap_info()).  Called on the BT thread; must not
   block. */
int8_t bplat_wifi_rssi(void);

/* ------------------------------------------------------------------------ */
/* Threads                                                                  */
/* ------------------------------------------------------------------------ */

/* Start a detached thread running entry(arg); the thread never returns.
   stack_bytes is the requested stack size in bytes (FreeRTOS: pass bytes,
   ESP-IDF xTaskCreate takes bytes as well).  priority is the FreeRTOS task
   priority; 0 means "platform default" (implementations on Linux ignore
   it).  Correctness does not depend on the relative priority of the BT and
   net threads.  Returns 0 on success, non-zero on failure. */
int bplat_thread_start(const char *name, uint32_t stack_bytes, int priority,
                       void (*entry)(void *arg), void *arg);

#ifdef __cplusplus
}
#endif

#endif /* BRIDGE_PLATFORM_H */
