/*
 * platform_pairing.c - ESP-IDF side of the Host pairing (docs/BRIDGE_PROTOCOL.md 4.5): the X25519
 * worker, the bound-mark storage hook, the pairing button, the indicator LED and the mDNS TXT
 * "pair". Contracts: bridge_platform.h (hooks), bridge.h (bridge_pairing_*), platform_esp.h.
 *
 * ---- X25519 with mbedTLS 3.6.7 (ESP-IDF v5.4.5, components/mbedtls/mbedtls/library/ecp.c) --------
 *   PSA (psa_raw_key_agreement) is compiled in too, but needs psa_crypto_init() and key import for
 *   one multiplication; the ecp module does RFC 7748 directly:
 *   - scalar: clamped here exactly as RFC 7748 decodeScalar25519 (k[0] &= 248, k[31] &= 127,
 *     k[31] |= 64) and read little-endian (mbedtls_mpi_read_binary_le) - the same as
 *     mbedtls_ecp_read_key() does for Curve25519 (ecp.c:3243-3265). mbedtls_ecp_mul() insists on a
 *     clamped scalar (mbedtls_ecp_check_privkey, ecp.c:3056-3070, called at ecp.c:2647);
 *   - u-coordinate: mbedtls_ecp_point_read_binary() reads 32 bytes little-endian and clears bit 255
 *     (ecp.c:783-798, "as prescribed in RFC7748 §5"); it does NOT reduce mod p: a non-canonical
 *     u in [p, 2^255) is accepted (ecp_check_pubkey_mx only checks the size, ecp.c:2997-3014) and
 *     reduced inside the ladder (MOD_ADD, ecp.c:2562-2563); covered by the self-test (p + 9);
 *   - low order: mbedtls_ecp_check_pubkey() rejects u = 0, 1, p-1 and the two order-8 points,
 *     each after reduction mod p (ecp_check_bad_points_mx, ecp.c:2940-2991) with
 *     MBEDTLS_ERR_ECP_INVALID_KEY, and mbedtls_ecp_mul() would fail the same way (ecp.c:2648).
 *     These five residues are exactly the u for which RFC 7748 X25519 with a clamped scalar (a
 *     multiple of the cofactor 8) yields 0. So x25519_mul() checks first and maps that one error to
 *     the RFC result, an all-zero output with success: bridge_core then answers
 *     ERROR(UNEXPECTED_MESSAGE) as the protocol requires, instead of PAIRING_NOT_ALLOWED for a
 *     "computation failure". Every other mbedTLS error is a failure (bridge_pairing_x25519_done
 *     with rc != 0);
 *   - output: mbedtls_ecp_point_write_binary() writes X/Z little-endian, 32 bytes (ecp.c:707-716).
 *   The check relies on mbedTLS's software ECP (no MBEDTLS_ECP_VERIFY_ALT / MBEDTLS_ECP_MUL_ALT;
 *   the original ESP32 has no ECC accelerator) - enforced below at compile time. Big-number
 *   multiplication uses the RSA accelerator (MBEDTLS_MPI_MUL_MPI_ALT, CONFIG_MBEDTLS_HARDWARE_MPI).
 *
 * ---- RNG ----------------------------------------------------------------------------------------
 *   mbedTLS's entropy source in ESP-IDF IS esp_fill_random() (MBEDTLS_ENTROPY_HARDWARE_ALT,
 *   port/esp_hardware.c mbedtls_hardware_poll), so a CTR_DRBG on top would add no entropy. The
 *   ephemeral key comes from esp_fill_random() directly (64 bytes condensed with SHA-256), and only
 *   while the RF subsystem runs (platform_rf_entropy_active(): Wi-Fi started or BT controller
 *   enabled; random.rst). That always holds when a PAIR_REQUEST can arrive - it came over Wi-Fi
 *   (TCP) or over BLE - so the check is a guard: if it fails the request is refused
 *   (bplat_x25519_start returns -1 -> PAIRING_NOT_ALLOWED) and an ERROR is logged.
 *   bootloader_random_enable() (SAR ADC) is never used here: it must not run while the RF does.
 *
 * ---- Tasks --------------------------------------------------------------------------------------
 *   "x25519"  : priority 1, X25519_TASK_STACK bytes. Self-test, then one job at a time from a queue
 *               of depth 1 (the core never has two computations in flight).
 *   "pair_ui" : priority 2, UI_TASK_STACK bytes. Notifications from bplat_pairing_state_changed /
 *               the store hook / platform_pairing_refresh; polls the button every UI_POLL_MS (no
 *               ISR, nothing runs in interrupt context) and drives the LED. Calls no bridge_pairing_*
 *               before the first platform_pairing_refresh() (= bridge core initialised). Button
 *               actions happen on release; a long press counts only if released within
 *               long_press_ms .. 3 x long_press_ms (button_poll).
 */
#include "platform_esp.h"
#include "platform_internal.h"

#include "sdkconfig.h"

#ifdef CONFIG_BRIDGE_PAIRING_ENABLE

#include <inttypes.h>
#include <string.h>

#include "driver/gpio.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "mbedtls/bignum.h"
#include "mbedtls/ecp.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/sha256.h"

#include "bridge.h"
#include "bridge_mdns.h"

#define TAG "hpair"

#if !defined(MBEDTLS_ECP_C) || !defined(MBEDTLS_ECP_DP_CURVE25519_ENABLED)
#error "Host pairing needs mbedTLS ECP with Curve25519 (CONFIG_MBEDTLS_ECP_C, CONFIG_MBEDTLS_ECP_DP_CURVE25519_ENABLED)"
#endif
#if defined(MBEDTLS_ECP_VERIFY_ALT) || defined(MBEDTLS_ECP_VERIFY_ALT_SOFT_FALLBACK) || defined(MBEDTLS_ECP_MUL_ALT) || \
    defined(MBEDTLS_ECP_MUL_ALT_SOFT_FALLBACK)
#error "platform_pairing.c relies on mbedTLS's software low-order check for X25519 (see the header comment)"
#endif

/* Stacks. -fstack-usage of this build (GCC 14.2, -Os): x25519_task 304 (self-test and job
   inlined), x25519_exchange 128, x25519_mul 128, mbedtls_ecp_mul 48,
   ecp_mul_restartable_internal 176 (ladder inlined), mbedtls_mpi_mul_mpi 48 ->
   mpi_mult_mpi_overlong 64 / esp_mpi_mul_mpi_mod 64, ecp_mod_p255 64, inversion
   (mbedtls_mpi_inv_mod 48 -> _odd 48 -> core_gcd_modinv_odd 80), mbedtls_mpi_div_mpi 144:
   about 1.3 KiB of frames on the deepest computation path, plus heap allocation (mbedtls_mpi
   limbs live on the heap) and an exception frame; the deepest path overall is ESP_LOGx from the
   task function (newlib vfprintf, ~1.5 KiB). 4096 leaves > 1 KiB; the high-water mark is logged
   after the self-test. pair_ui: ui_task 112, then NVS writes (bridge_pairing_clear_binding ->
   bplat_pairing_store -> platform_token_store: ~300 bytes of buffers + nvs_flash), mDNS TXT update
   (queues the announcement for the mdns task) and ESP_LOGx; its high-water mark is logged after
   every button action. */
#define X25519_TASK_STACK 4096u
#define X25519_TASK_PRIO 1
#define UI_TASK_STACK 4096u
#define UI_TASK_PRIO 2
#define SELFTEST_WAIT_MS 15000u

#define UI_POLL_MS 20u
#define DEBOUNCE_MS 50u
#define CLEAR_BUSY_RETRY_MS 100u
#define CLEAR_BUSY_TRIES 50u
#define LED_BLINK_HALF_MS 250u
#define LED_PAIRED_MS 1500u        /* solid on after a successful pairing */
#define LED_CLEARED_FLASH_MS 100u  /* 3 short flashes after clearing the binding */
#define LED_CLEARED_MS 600u

/* pair_ui notification bits */
#define EVT_STATE   (1u << 0)
#define EVT_REFRESH (1u << 1)
#define EVT_PAIRED  (1u << 2)

typedef struct {
    uint32_t op;
    uint8_t peer[32];   /* public value */
} job_t;

static platform_pairing_config_t s_cfg;
static QueueHandle_t s_jobs;
static SemaphoreHandle_t s_selftest_done;
static volatile bool s_selftest_ok;
static int s_available = -1;            /* bplat_pairing_available() result, decided once */
static TaskHandle_t s_ui_task;

/* ======================================================================== */
/* X25519                                                                   */
/* ======================================================================== */

/* f_rng for mbedtls_ecp_mul(): only used to randomise the ladder's projective coordinates
   (ecp_randomize_mxz, side-channel blinding), not for key material. */
static int rng_cb(void *ctx, unsigned char *buf, size_t len)
{
    (void)ctx;
    esp_fill_random(buf, len);
    return 0;
}

/* out = X25519(scalar, u), RFC 7748 section 5. grp: Curve25519 loaded. 0 on success (also for a
   low-order u: out is then all zero, see the header comment), else an mbedTLS error (out zeroed). */
static int x25519_mul(mbedtls_ecp_group *grp, uint8_t out[32], const uint8_t scalar[32], const uint8_t u[32])
{
    uint8_t k[32];
    mbedtls_mpi d;
    mbedtls_ecp_point P, R;
    mbedtls_mpi_init(&d);
    mbedtls_ecp_point_init(&P);
    mbedtls_ecp_point_init(&R);

    memcpy(k, scalar, sizeof(k));
    k[0] &= 248u;
    k[31] &= 127u;
    k[31] |= 64u;
    int rc = mbedtls_mpi_read_binary_le(&d, k, sizeof(k));
    if (rc == 0) {
        rc = mbedtls_ecp_point_read_binary(grp, &P, u, 32);
    }
    if (rc == 0) {
        rc = mbedtls_ecp_check_pubkey(grp, &P);
        if (rc == MBEDTLS_ERR_ECP_INVALID_KEY) {
            memset(out, 0, 32);   /* low order: X25519 = 0 */
            rc = 0;
            goto done;
        }
    }
    if (rc == 0) {
        rc = mbedtls_ecp_mul(grp, &R, &d, &P, rng_cb, NULL);
    }
    if (rc == 0) {
        size_t olen = 0;
        rc = mbedtls_ecp_point_write_binary(grp, &R, MBEDTLS_ECP_PF_UNCOMPRESSED, &olen, out, 32);
        if (rc == 0 && olen != 32) {
            rc = MBEDTLS_ERR_ECP_BAD_INPUT_DATA;
        }
    }
done:
    mbedtls_platform_zeroize(k, sizeof(k));
    mbedtls_mpi_free(&d);   /* mbedtls_mpi_free zeroizes the limbs (bignum.c:191-203) */
    mbedtls_ecp_point_free(&P);
    mbedtls_ecp_point_free(&R);
    if (rc != 0) {
        mbedtls_platform_zeroize(out, 32);
    }
    return rc;
}

/* own_pub = X25519(priv, 9), shared = X25519(priv, peer): the computation of one pairing. */
static int x25519_exchange(const uint8_t priv[32], const uint8_t peer[32], uint8_t own_pub[32], uint8_t shared[32])
{
    static const uint8_t k_base[32] = { 9 };
    mbedtls_ecp_group grp;
    mbedtls_ecp_group_init(&grp);
    int rc = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_CURVE25519);
    if (rc == 0) {
        rc = x25519_mul(&grp, own_pub, priv, k_base);
    }
    if (rc == 0) {
        rc = x25519_mul(&grp, shared, priv, peer);
    }
    mbedtls_ecp_group_free(&grp);
    return rc;
}

/* ---- self-test (RFC 7748 6.1; Bob's role is the bridge's) ---- */

static const uint8_t k_alice_pub[32] = {
    0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e, 0xf7, 0x5a,
    0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e, 0xaa, 0x9b, 0x4e, 0x6a,
};
static const uint8_t k_bob_priv[32] = {
    0x5d, 0xab, 0x08, 0x7e, 0x62, 0x4a, 0x8a, 0x4b, 0x79, 0xe1, 0x7f, 0x8b, 0x83, 0x80, 0x0e, 0xe6,
    0x6f, 0x3b, 0xb1, 0x29, 0x26, 0x18, 0xb6, 0xfd, 0x1c, 0x2f, 0x8b, 0x27, 0xff, 0x88, 0xe0, 0xeb,
};
static const uint8_t k_bob_pub[32] = {
    0xde, 0x9e, 0xdb, 0x7d, 0x7b, 0x7d, 0xc1, 0xb4, 0xd3, 0x5b, 0x61, 0xc2, 0xec, 0xe4, 0x35, 0x37,
    0x3f, 0x83, 0x43, 0xc8, 0x5b, 0x78, 0x67, 0x4d, 0xad, 0xfc, 0x7e, 0x14, 0x6f, 0x88, 0x2b, 0x4f,
};
static const uint8_t k_shared[32] = {
    0x4a, 0x5d, 0x9d, 0x5b, 0xa4, 0xce, 0x2d, 0xe1, 0x72, 0x8e, 0x3b, 0xf4, 0x80, 0x35, 0x0f, 0x25,
    0xe0, 0x7e, 0x21, 0xc9, 0x47, 0xd1, 0x9e, 0x33, 0x76, 0xf0, 0x9b, 0x3c, 0x1e, 0x16, 0x17, 0x42,
};

static bool selftest(void)
{
    uint8_t pub[32], sh[32], u[32], zero[32] = { 0 };
    bool ok = true;

    /* 1. the production path: own_pub = Bob's public key, shared = K */
    int rc = x25519_exchange(k_bob_priv, k_alice_pub, pub, sh);
    if (rc != 0 || memcmp(pub, k_bob_pub, 32) != 0 || memcmp(sh, k_shared, 32) != 0) {
        ESP_LOGE(TAG, "X25519 self-test: RFC 7748 6.1 vector FAILED (rc -0x%04x)", (unsigned)-rc);
        ok = false;
    }

    mbedtls_ecp_group grp;
    mbedtls_ecp_group_init(&grp);
    rc = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_CURVE25519);
    if (rc != 0) {
        ok = false;
    }
    /* 2. non-canonical u = p + 9 = 2^255 - 10, with bit 255 set as well (must be masked):
          X25519(b, p + 9) = X25519(b, 9) = Bob's public key */
    if (ok) {
        memset(u, 0xff, sizeof(u));
        u[0] = 0xf6;
        rc = x25519_mul(&grp, sh, k_bob_priv, u);
        if (rc != 0 || memcmp(sh, k_bob_pub, 32) != 0) {
            ESP_LOGE(TAG, "X25519 self-test: non-canonical / masked u FAILED (rc -0x%04x)", (unsigned)-rc);
            ok = false;
        }
    }
    /* 3. low order: u = 1 and u = p + 1 (non-canonical form of 1) -> all-zero output, success */
    if (ok) {
        memset(u, 0, sizeof(u));
        u[0] = 1;
        rc = x25519_mul(&grp, sh, k_bob_priv, u);
        bool ok1 = (rc == 0 && memcmp(sh, zero, 32) == 0);
        memset(u, 0xff, sizeof(u));
        u[0] = 0xee;
        u[31] = 0x7f;
        rc = x25519_mul(&grp, sh, k_bob_priv, u);
        if (!ok1 || rc != 0 || memcmp(sh, zero, 32) != 0) {
            ESP_LOGE(TAG, "X25519 self-test: low-order input not mapped to an all-zero result (rc -0x%04x)",
                     (unsigned)-rc);
            ok = false;
        }
    }
    mbedtls_ecp_group_free(&grp);
    return ok;
}

static void x25519_job(const job_t *j)
{
    uint8_t pool[64], priv[32], pub[32], sh[32];
    int64_t t0 = esp_timer_get_time();
    esp_fill_random(pool, sizeof(pool));
    int rc = mbedtls_sha256(pool, sizeof(pool), priv, 0);
    mbedtls_platform_zeroize(pool, sizeof(pool));
    if (rc == 0) {
        rc = x25519_exchange(priv, j->peer, pub, sh);
    }
    mbedtls_platform_zeroize(priv, sizeof(priv));
    unsigned ms = (unsigned)((esp_timer_get_time() - t0) / 1000);
    if (rc == 0) {
        bridge_pairing_x25519_done(j->op, 0, pub, sh);
        ESP_LOGI(TAG, "X25519 for pairing op %" PRIu32 " done in %u ms", j->op, ms);
    } else {
        bridge_pairing_x25519_done(j->op, rc, NULL, NULL);
        ESP_LOGE(TAG, "X25519 for pairing op %" PRIu32 " failed: mbedTLS -0x%04x", j->op, (unsigned)-rc);
    }
    mbedtls_platform_zeroize(sh, sizeof(sh));
    mbedtls_platform_zeroize(pub, sizeof(pub));
}

static void x25519_task(void *arg)
{
    (void)arg;
    int64_t t0 = esp_timer_get_time();
    s_selftest_ok = selftest();
    unsigned ms = (unsigned)((esp_timer_get_time() - t0) / 1000);
    if (s_selftest_ok) {
        ESP_LOGI(TAG, "X25519 self-test passed in %u ms (3 scalar multiplications; stack %u of %u bytes unused)",
                 ms, (unsigned)uxTaskGetStackHighWaterMark(NULL), (unsigned)X25519_TASK_STACK);
    }
    xSemaphoreGive(s_selftest_done);
    for (;;) {
        job_t j;
        if (xQueueReceive(s_jobs, &j, portMAX_DELAY) == pdTRUE) {
            x25519_job(&j);
        }
    }
}

/* ======================================================================== */
/* Hooks (called from platform_esp.c)                                       */
/* ======================================================================== */

bool platform_pairing_hook_available(void)
{
    /* Called once by bridge_init() on the main task; waits for the worker's self-test. */
    if (s_available < 0) {
        bool ok = false;
        if (s_selftest_done == NULL) {
            ok = false;   /* platform_pairing_init() not called (or failed) */
        } else if (xSemaphoreTake(s_selftest_done, pdMS_TO_TICKS(SELFTEST_WAIT_MS)) != pdTRUE) {
            ESP_LOGE(TAG, "X25519 self-test did not finish within %u ms: Host pairing DISABLED",
                     (unsigned)SELFTEST_WAIT_MS);
        } else if (!s_selftest_ok) {
            ESP_LOGE(TAG, "X25519 self-test FAILED: Host pairing DISABLED (the result would never match a Host)");
        } else {
            ok = true;
        }
        s_available = ok ? 1 : 0;
    }
    return s_available == 1;
}

int platform_pairing_hook_x25519_start(const uint8_t peer_pub[32], uint32_t op)
{
    if (s_jobs == NULL || s_available != 1) {
        return -1;
    }
    if (!platform_rf_entropy_active()) {
        ESP_LOGE(TAG, "pairing refused: neither Wi-Fi nor the Bluetooth controller runs, no true RNG for the key");
        return -1;
    }
    job_t j = { .op = op };
    memcpy(j.peer, peer_pub, sizeof(j.peer));
    /* Never blocks (timeout 0). The core never has two computations in flight, so a full slot
       means the previous job is still running after the core gave up on it: refuse. */
    if (xQueueSend(s_jobs, &j, 0) != pdTRUE) {
        ESP_LOGW(TAG, "pairing refused: the X25519 worker is still busy");
        return -1;
    }
    return 0;
}

int platform_pairing_hook_store(const char *psk, size_t psk_len, bool bound)
{
    bool changed = false;
    esp_err_t err = platform_token_store(psk, psk_len, bound, &changed);
    if (err != ESP_OK) {
        return -1;   /* logged by platform_token_store */
    }
    if (bound && changed) {
        ESP_LOGI(TAG, "a Host was paired: its new access token replaced the previous one (bridge bound)");
        if (s_ui_task != NULL) {
            xTaskNotify(s_ui_task, EVT_PAIRED, eSetBits);
        }
    } else if (bound) {
        ESP_LOGI(TAG, "bridge marked as bound (a Host authenticated with the current access token)");
    } else {
        ESP_LOGI(TAG, "binding cleared: new access token stored (bridge not bound)");
    }
    return 0;
}

void platform_pairing_hook_state_changed(void)
{
    /* Any thread, must not block: xTaskNotify() from a task never blocks. s_ui_task is set before
       bridge_init(), i.e. before any thread that can call this exists (or runs bridge code). */
    if (s_ui_task != NULL) {
        xTaskNotify(s_ui_task, EVT_STATE, eSetBits);
    }
}

void platform_pairing_refresh(void)
{
    if (s_ui_task != NULL) {
        xTaskNotify(s_ui_task, EVT_REFRESH, eSetBits);
    }
}

/* ======================================================================== */
/* pair_ui task: state -> LED / mDNS; button                                */
/* ======================================================================== */

typedef enum { PAT_NONE = 0, PAT_PAIRED, PAT_CLEARED } led_pattern_t;

/* The press in progress, by how long it has been held so far (see button_poll). */
typedef enum {
    HOLD_NONE = 0,   /* not pressed, or a press that is ignored (locked) */
    HOLD_SHORT,      /* < long_press_ms: a release now is a short press */
    HOLD_ARMED,      /* long_press_ms .. 3 x long_press_ms: a release now clears the binding */
    HOLD_TOO_LONG    /* >= 3 x long_press_ms: a release now does nothing */
} hold_t;

#define LONG_PRESS_MAX_FACTOR 3u

/* pair_ui task state (only this task touches it) */
static bool s_ready;                 /* the bridge core is initialised: first EVT_REFRESH seen */
static bool s_window_open;
static int s_mdns_pushed = -1;       /* value last accepted by bridge_mdns, -1 = none */
static led_pattern_t s_pattern;
static uint64_t s_pattern_start;
static int s_led_level = -1;
static bool s_btn_raw;               /* true = pressed (level low) */
static uint64_t s_btn_raw_since;
static bool s_btn_stable;
static bool s_btn_locked;            /* held at boot / pressed before s_ready: ignored until released */
static uint64_t s_btn_press_start;
static hold_t s_btn_hold;

static uint64_t now_ms(void)
{
    return (uint64_t)esp_timer_get_time() / 1000u;
}

static void refresh_state(bool force_push)
{
    bridge_pairing_state_t st;
    bridge_pairing_get_state(&st);
    s_window_open = st.supported && st.window_open;
    if (!st.supported) {
        return;   /* no "pair" TXT at all */
    }
    int want = s_window_open ? 1 : 0;
    if (force_push || want != s_mdns_pushed) {
        /* ESP_ERR_INVALID_STATE before bridge_mdns_start() / NOT_SUPPORTED without mDNS: nothing
           advertised yet; main calls platform_pairing_refresh() after the start. */
        s_mdns_pushed = (bridge_mdns_set_pairing_open(s_window_open) == ESP_OK) ? want : -1;
    }
}

static void led_start_pattern(led_pattern_t p)
{
    s_pattern = p;
    s_pattern_start = now_ms();
}

static void led_update(uint64_t now)
{
    if (s_cfg.led_gpio < 0) {
        return;
    }
    bool on;
    uint64_t t = now - s_pattern_start;
    if (s_btn_hold == HOLD_ARMED) {
        on = true;    /* button held long enough: releasing it now clears the binding */
    } else if (s_btn_hold == HOLD_TOO_LONG) {
        on = false;   /* held past the limit: releasing it does nothing */
    } else if (s_pattern == PAT_PAIRED && t < LED_PAIRED_MS) {
        on = true;
    } else if (s_pattern == PAT_CLEARED && t < LED_CLEARED_MS) {
        on = ((t / LED_CLEARED_FLASH_MS) % 2u) == 0;
    } else {
        s_pattern = PAT_NONE;
        on = s_window_open && ((now / LED_BLINK_HALF_MS) % 2u) == 0;
    }
    int level = (on != s_cfg.led_active_low) ? 1 : 0;
    if (level != s_led_level) {
        gpio_set_level((gpio_num_t)s_cfg.led_gpio, (uint32_t)level);
        s_led_level = level;
    }
}

static void short_press(void)
{
    ESP_LOGI(TAG, "button: short press -> pairing window for %u s", (unsigned)(s_cfg.window_ms / 1000u));
    if (bridge_pairing_open_window(s_cfg.window_ms) != 0) {
        ESP_LOGW(TAG, "button: Host pairing is not available");
    }
}

static void long_press(void)
{
    ESP_LOGW(TAG, "button: long press -> clearing the Host binding (new access token)");
    char token[PLATFORM_TOKEN_GENERATED_LEN + 1];
    if (platform_token_generate(token, sizeof(token)) != ESP_OK) {
        ESP_LOGE(TAG, "button: no new token could be generated; binding NOT cleared");
        return;
    }
    int rc = -2;
    for (unsigned i = 0; i < CLEAR_BUSY_TRIES && rc == -2; i++) {
        if (i != 0) {
            vTaskDelay(pdMS_TO_TICKS(CLEAR_BUSY_RETRY_MS));   /* a pairing commit is storing right now */
        }
        rc = bridge_pairing_clear_binding(token, s_cfg.clear_window_ms);
    }
    if (rc == 0) {
        /* A newly generated token is always shown once (as at first boot, platform_token.c). */
        ESP_LOGW("token", "================================================================");
        ESP_LOGW("token", "Binding cleared. New Host access token (stored in NVS):");
        ESP_LOGW("token", "    ACCESS TOKEN: %s", token);
        ESP_LOGW("token", "Pair a Host, or COPY the token into the Host app.");
        ESP_LOGW("token", "================================================================");
        led_start_pattern(PAT_CLEARED);
    } else {
        ESP_LOGE(TAG, "button: clearing the binding failed (%d: %s); nothing changed", rc,
                 rc == -1 ? "pairing not supported" : rc == -2 ? "pairing commit still busy" : "storing failed");
    }
    mbedtls_platform_zeroize(token, sizeof(token));
}

static void log_stack(void)
{
    ESP_LOGI(TAG, "pair_ui stack: %u of %u bytes unused", (unsigned)uxTaskGetStackHighWaterMark(NULL),
             (unsigned)UI_TASK_STACK);
}

static hold_t hold_class(uint64_t held_ms)
{
    uint64_t lp = s_cfg.long_press_ms;
    return held_ms < lp ? HOLD_SHORT : held_ms < LONG_PRESS_MAX_FACTOR * lp ? HOLD_ARMED : HOLD_TOO_LONG;
}

/* Every action happens on RELEASE (debounced edges), decided by the hold time:
     < long_press_ms                        short press: open the window
     long_press_ms .. 3 x long_press_ms     long press: clear the binding
     >= 3 x long_press_ms                   nothing (logged)
   The default button is GPIO0 = BOOT, which is also held for many seconds to flash the board while
   the old firmware still runs: that hold ends in a reset (never released here) or lasts longer
   than the limit, so flashing never clears the binding. A press that began at boot or before the
   bridge core was ready (s_ready) is ignored until it is released. */
static void button_poll(uint64_t now)
{
    if (s_cfg.button_gpio < 0) {
        return;
    }
    bool raw = gpio_get_level((gpio_num_t)s_cfg.button_gpio) == 0;
    if (raw != s_btn_raw) {
        s_btn_raw = raw;
        s_btn_raw_since = now;
    }
    if (raw != s_btn_stable && now - s_btn_raw_since >= DEBOUNCE_MS) {
        s_btn_stable = raw;
        if (raw) {
            if (!s_btn_locked && !s_ready) {
                s_btn_locked = true;
                ESP_LOGI(TAG, "button pressed before the bridge is ready: ignored until released");
            }
            if (!s_btn_locked) {
                s_btn_press_start = now;
                s_btn_hold = HOLD_SHORT;
            }
        } else if (s_btn_locked) {
            s_btn_locked = false;
            if (s_ready) {
                ESP_LOGI(TAG, "button released: active from now on");
            }
        } else {
            uint64_t held = now - s_btn_press_start;
            hold_t h = hold_class(held);
            s_btn_hold = HOLD_NONE;
            if (h == HOLD_SHORT) {
                short_press();
                log_stack();
            } else if (h == HOLD_ARMED) {
                long_press();
                log_stack();
            } else {
                ESP_LOGI(TAG, "button held too long (%u s, limit %u s), ignored", (unsigned)(held / 1000u),
                         (unsigned)(LONG_PRESS_MAX_FACTOR * s_cfg.long_press_ms / 1000u));
            }
        }
    }
    /* While held: the LED shows whether a release would clear the binding (led_update). */
    if (s_btn_stable && !s_btn_locked) {
        hold_t h = hold_class(now - s_btn_press_start);
        if (h != s_btn_hold) {
            if (h == HOLD_ARMED) {
                ESP_LOGI(TAG, "button held %u s: release now to clear the binding (holding on past %u s cancels)",
                         (unsigned)(s_cfg.long_press_ms / 1000u),
                         (unsigned)(LONG_PRESS_MAX_FACTOR * s_cfg.long_press_ms / 1000u));
            }
            s_btn_hold = h;
        }
    }
}

static void ui_task(void *arg)
{
    (void)arg;
    bool periodic = s_cfg.button_gpio >= 0 || s_cfg.led_gpio >= 0;
    TickType_t wait = periodic ? pdMS_TO_TICKS(UI_POLL_MS) : portMAX_DELAY;
    if (wait == 0) {
        wait = 1;
    }
    for (;;) {
        uint32_t bits = 0;
        (void)xTaskNotifyWait(0, UINT32_MAX, &bits, wait);
        /* Nothing here calls bridge_pairing_* before the bridge core is initialised: main sends
           the first EVT_REFRESH (platform_pairing_refresh) only after bridge_init() returned, and
           the task notification orders that for this task (it is the only reader of s_ready).
           Without a successful bridge_init() with pairing supported no EVT_REFRESH ever comes and
           the button stays inert. An EVT_STATE before that is dropped: the refresh reads all. */
        if (bits & EVT_REFRESH) {
            s_ready = true;
        }
        if (s_ready && (bits & (EVT_STATE | EVT_REFRESH))) {
            refresh_state((bits & EVT_REFRESH) != 0);
        }
        if (bits & EVT_PAIRED) {
            led_start_pattern(PAT_PAIRED);
        }
        uint64_t now = now_ms();
        button_poll(now);
        led_update(now);
    }
}

/* ======================================================================== */
/* Init                                                                     */
/* ======================================================================== */

/* NULL if the pin may be used, else the reason it may not. */
static const char *gpio_unusable(int gpio, bool output)
{
    if (gpio < 0 || gpio >= GPIO_PIN_COUNT || !GPIO_IS_VALID_GPIO(gpio)) {
        return "no such GPIO";
    }
    if (gpio >= 6 && gpio <= 11) {
        return "SPI flash pin of the WROOM modules";
    }
    if (gpio == 1 || gpio == 3) {
        return "UART0 TX/RX (serial console and flashing)";
    }
    if (output && !GPIO_IS_VALID_OUTPUT_GPIO(gpio)) {
        return "input-only pin (GPIO 34-39)";
    }
    return NULL;
}

esp_err_t platform_pairing_init(const platform_pairing_config_t *cfg)
{
    if (cfg == NULL || s_jobs != NULL || cfg->window_ms == 0 || cfg->long_press_ms == 0) {
        return ESP_ERR_INVALID_ARG;
    }
    s_cfg = *cfg;

    /* Button: input, internal pull-up, active low, no interrupt (polled). GPIO0 is a strapping pin
       (boot mode); it is only read here, after boot, which does not affect strapping. Input-only
       pads (GPIO 34-39) have no internal pull-up: none is requested there (gpio_pullup_en() would
       refuse it with an error log, esp_driver_gpio/src/gpio.c), an external one is required. */
    const char *why;
    if (s_cfg.button_gpio >= 0) {
        if ((why = gpio_unusable(s_cfg.button_gpio, false)) != NULL) {
            ESP_LOGE(TAG, "pairing button GPIO %d not usable (%s): no button", s_cfg.button_gpio, why);
            s_cfg.button_gpio = -1;
        } else {
            bool input_only = !GPIO_IS_VALID_OUTPUT_GPIO(s_cfg.button_gpio);
            gpio_config_t io = {
                .pin_bit_mask = 1ULL << s_cfg.button_gpio,
                .mode = GPIO_MODE_INPUT,
                .pull_up_en = input_only ? GPIO_PULLUP_DISABLE : GPIO_PULLUP_ENABLE,
                .pull_down_en = GPIO_PULLDOWN_DISABLE,
                .intr_type = GPIO_INTR_DISABLE,
            };
            esp_err_t err = gpio_config(&io);
            if (err != ESP_OK) {
                ESP_LOGE(TAG, "gpio_config(button %d): %s: no button", s_cfg.button_gpio, esp_err_to_name(err));
                s_cfg.button_gpio = -1;
            } else if (input_only) {
                ESP_LOGW(TAG, "pairing button GPIO %d is input-only, without internal pull-up: an external pull-up "
                              "is required", s_cfg.button_gpio);
            }
        }
    }
    if (s_cfg.led_gpio >= 0) {
        why = gpio_unusable(s_cfg.led_gpio, true);
        if (why == NULL && s_cfg.led_gpio == s_cfg.button_gpio) {
            why = "same pin as the button";
        }
        if (why != NULL) {
            ESP_LOGE(TAG, "pairing LED GPIO %d not usable (%s): no LED", s_cfg.led_gpio, why);
            s_cfg.led_gpio = -1;
        } else {
            gpio_config_t io = {
                .pin_bit_mask = 1ULL << s_cfg.led_gpio,
                .mode = GPIO_MODE_OUTPUT,
                .pull_up_en = GPIO_PULLUP_DISABLE,
                .pull_down_en = GPIO_PULLDOWN_DISABLE,
                .intr_type = GPIO_INTR_DISABLE,
            };
            esp_err_t err = gpio_config(&io);
            if (err != ESP_OK) {
                ESP_LOGE(TAG, "gpio_config(LED %d): %s: no LED", s_cfg.led_gpio, esp_err_to_name(err));
                s_cfg.led_gpio = -1;
            } else {
                s_led_level = s_cfg.led_active_low ? 1 : 0;
                gpio_set_level((gpio_num_t)s_cfg.led_gpio, (uint32_t)s_led_level);   /* off */
            }
        }
    }
    if (s_cfg.button_gpio >= 0) {
        /* A press already active now (pin held low by a flashing setup, or the button held while
           powering up) is ignored until it has been released. Pull-up settling: the pad was just
           configured; read after a short delay. */
        vTaskDelay(pdMS_TO_TICKS(2));
        uint64_t now = now_ms();
        s_btn_raw = s_btn_stable = gpio_get_level((gpio_num_t)s_cfg.button_gpio) == 0;
        s_btn_raw_since = now;
        s_btn_locked = s_btn_stable;
        if (s_btn_locked) {
            ESP_LOGW(TAG, "pairing button (GPIO %d) is pressed at boot: ignored until released", s_cfg.button_gpio);
        }
    }

    s_selftest_done = xSemaphoreCreateBinary();
    s_jobs = xQueueCreate(1, sizeof(job_t));
    if (s_selftest_done == NULL || s_jobs == NULL) {
        goto fail;
    }
    if (xTaskCreate(ui_task, "pair_ui", UI_TASK_STACK, NULL, UI_TASK_PRIO, &s_ui_task) != pdPASS) {
        s_ui_task = NULL;
        goto fail;
    }
    if (xTaskCreate(x25519_task, "x25519", X25519_TASK_STACK, NULL, X25519_TASK_PRIO, NULL) != pdPASS) {
        goto fail_ui;
    }
    ESP_LOGI(TAG, "Host pairing support: button GPIO %d, LED GPIO %d, window %u s, long press = release after "
                  "%u-%u s",
             s_cfg.button_gpio, s_cfg.led_gpio, (unsigned)(s_cfg.window_ms / 1000u),
             (unsigned)(s_cfg.long_press_ms / 1000u),
             (unsigned)(LONG_PRESS_MAX_FACTOR * s_cfg.long_press_ms / 1000u));
    return ESP_OK;

fail_ui:
    vTaskDelete(s_ui_task);
    s_ui_task = NULL;
fail:
    ESP_LOGE(TAG, "Host pairing support could not be started (out of memory)");
    if (s_jobs != NULL) {
        vQueueDelete(s_jobs);
        s_jobs = NULL;
    }
    if (s_selftest_done != NULL) {
        vSemaphoreDelete(s_selftest_done);
        s_selftest_done = NULL;
    }
    return ESP_ERR_NO_MEM;
}

#else /* !CONFIG_BRIDGE_PAIRING_ENABLE */

esp_err_t platform_pairing_init(const platform_pairing_config_t *cfg)
{
    (void)cfg;
    return ESP_ERR_NOT_SUPPORTED;
}

void platform_pairing_refresh(void)
{
}

#endif
