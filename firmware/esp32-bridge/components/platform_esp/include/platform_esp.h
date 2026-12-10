/*
 * platform_esp.h - ESP-IDF specific setup that goes with the bplat_* implementation
 * (bridge_core/include/bridge_platform.h).
 *
 * Three things live here because bridge_core must stay platform independent:
 *   - the one-time registration of the eventfd VFS driver used for the bplat wake fd;
 *   - the Host access token (PSK): from the build configuration, or generated once and kept
 *     in NVS, replaced by a Host pairing or a "clear binding";
 *   - the Host pairing support (X25519 worker, button, LED, mDNS "pair").
 */
#ifndef PLATFORM_ESP_H
#define PLATFORM_ESP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------------ */
/* eventfd VFS                                                              */
/* ------------------------------------------------------------------------ */

/* Number of eventfd slots requested when this component performs the registration.
   bridge_core needs exactly one wake fd. */
#define PLATFORM_ESP_EVENTFD_MAX_FDS 2

/* Register the ESP-IDF eventfd VFS driver (esp_vfs_eventfd_register) so that eventfd() works.
   Idempotent and thread-safe: the first successful call registers, later calls return ESP_OK.
   If some other code already registered the driver (with its own max_fds), that is accepted
   too. bplat_wake_create() calls this itself, so calling it explicitly is optional; call it
   early in app_main if you want a registration failure reported at a well-defined point.
   Returns ESP_OK, or the esp_vfs_eventfd_register() error (e.g. ESP_ERR_NO_MEM when
   CONFIG_VFS_MAX_COUNT is exhausted). */
esp_err_t platform_esp_eventfd_init(void);

/* ------------------------------------------------------------------------ */
/* Access token                                                             */
/* ------------------------------------------------------------------------ */

/* Length of a generated token: 16 random bytes as lowercase hex. */
#define PLATFORM_TOKEN_GENERATED_LEN 32

/* NVS location of the generated token (string). */
#define PLATFORM_TOKEN_NVS_NAMESPACE "bridge"
#define PLATFORM_TOKEN_NVS_KEY       "access_token"

/* Obtain the Host access token (PSK) and copy it, NUL-terminated, into out[cap].
 *
 *   configured  token from the build configuration (app_config: cfg->net.access_token, i.e.
 *               CONFIG_BRIDGE_ACCESS_TOKEN). NULL or "" means "not configured".
 *   log_stored_token  (app_config: cfg->net.log_stored_token, CONFIG_BRIDGE_TOKEN_LOG_AT_BOOT)
 *               true: a token loaded from NVS (case 2) is logged at WARN on every boot.
 *
 * Order:
 *   1. configured is non-empty      -> copied to out; NVS is not touched.
 *   2. a non-empty token is in NVS  -> copied to out (PLATFORM_TOKEN_NVS_NAMESPACE /
 *                                      PLATFORM_TOKEN_NVS_KEY).
 *   3. otherwise                    -> 16 bytes from esp_fill_random() (generated between
 *                                      bootloader_random_enable() and _disable()), stored in NVS as 32
 *                                      lowercase hex characters, copied to out, and logged
 *                                      at WARN level (tag "token") so the user can copy it,
 *                                      regardless of log_stored_token.
 * A configured token (case 1) must be at least 16 characters (shorter: ESP_ERR_INVALID_ARG).
 * A configured token (case 1) is never logged. A token from NVS (case 2) is logged at WARN as
 * a single line "ACCESS TOKEN: <token>" only if log_stored_token is true; otherwise only its
 * length is logged.
 *
 * REQUIREMENTS (the caller controls when this runs):
 *   - nvs_flash_init() has succeeded (cases 2 and 3).
 *   - Call it BEFORE Wi-Fi and Bluetooth are started. Case 3 enables the internal entropy
 *     source (bootloader_random_enable()) for the duration of the call and disables it again
 *     before returning; that must not overlap with the RF subsystem, the ADC or I2S being in
 *     use (bootloader_random.h). Without that source (and without a running radio) the ESP32
 *     hardware RNG is only pseudo-random. Nothing else may use the ADC while it runs.
 *   - Call it once during start-up from one task; it is not meant to be called concurrently.
 *
 * Returns
 *   ESP_OK                 out holds the token;
 *   ESP_ERR_INVALID_ARG    out is NULL or cap is 0, or the configured token is shorter than 16
 *                          characters;
 *   ESP_ERR_INVALID_SIZE   the token (configured or stored) does not fit into cap
 *                          (cap >= PLATFORM_TOKEN_GENERATED_LEN + 1 suffices for generated
 *                          tokens; bridge_core accepts PSKs up to 128 bytes, so cap = 129
 *                          covers everything);
 *   other esp_err_t        NVS errors (nvs_open / nvs_get_str / nvs_set_str / nvs_commit).
 * On any error out is set to "" (if out/cap are valid). */
esp_err_t platform_token_get(const char *configured, bool log_stored_token, char *out, size_t cap);

/* NVS key of the "bound" mark of the Host pairing (BRIDGE_PROTOCOL.md 4.5), same namespace: a 16-byte
 * blob = the first 16 bytes of SHA-256(token). The mark only ever vouches for the exact token it was
 * computed from, so a mark left over from an older token (power cut between the two NVS writes of
 * platform_token_store(), see there) can never make a different token look bound. */
#define PLATFORM_TOKEN_NVS_KEY_BOUND "token_bound"

/* Is the bridge bound with this token (the token from platform_token_get(), not a configured one)?
 * True iff the NVS mark matches token. Missing mark: false (fresh board / binding cleared). An NVS
 * error other than "not found" is logged and answered with true: a bridge that cannot tell must not
 * open the pairing window on its own. Any task (NVS is thread-safe). */
bool platform_token_is_bound(const char *token);

/* Persist token (len bytes, not NUL terminated, 1..128, no NUL byte) and the bound mark - the
 * storage behind bplat_pairing_store(). Writes, in this order and only what differs from NVS:
 *   bound = true:  1. mark = SHA-256(token)[0..15], 2. the token;
 *   bound = false: 1. the token, 2. the mark is erased.
 * Each NVS item is replaced atomically by NVS itself (nvs_flash.rst: a power-off loses at most the
 * key-value pair being written); nvs_set_* writes through (nvs_commit() is a no-op in v5.4,
 * nvs_handle_simple.cpp), so the two items are NOT updated atomically together. Effect of a power
 * cut between them: pairing -> old token with a mark that does not match it = old token, unbound
 * (the old Host still authenticates; the window opens at boot); clear -> new token with the old
 * mark = new token, unbound (as intended). A token never looks bound because of a stale mark.
 * On failure the previous state stays in effect: when bound = true has to write both items it first
 * checks (nvs_get_stats) that NVS has room for both and fails with ESP_ERR_NVS_NOT_ENOUGH_SPACE
 * before writing anything otherwise; a failed token write after the mark was changed (fragmented
 * NVS) restores the old mark (best effort; if that fails too, the old token is merely unbound).
 * *changed (may be NULL) = the token differed from the stored one. Returns ESP_OK or the NVS error.
 * Not concurrently with itself. */
esp_err_t platform_token_store(const char *token, size_t len, bool bound, bool *changed);

/* Generate a fresh access token at run time (the long press of the pairing button): 16 bytes as
 * 32 lowercase hex characters, NUL terminated, into out[cap >= 33]; NOT stored (the caller passes it
 * to bridge_pairing_clear_binding(), which stores it through bplat_pairing_store()). Uses
 * esp_fill_random() and therefore requires the RF subsystem to be running (Wi-Fi started or the
 * Bluetooth controller enabled; ESP-IDF random.rst): returns ESP_ERR_INVALID_STATE otherwise. Unlike
 * platform_token_get() it never touches the SAR-ADC entropy source (bootloader_random_enable must not
 * be used while the RF runs). Any task. */
esp_err_t platform_token_generate(char *out, size_t cap);

/* ------------------------------------------------------------------------ */
/* Host pairing (BRIDGE_PROTOCOL.md 4.5): the bplat_pairing_* hooks         */
/* ------------------------------------------------------------------------ */
/*
 * Built only with CONFIG_BRIDGE_PAIRING_ENABLE; without it the hooks are bridge_core's weak
 * "unsupported" defaults and platform_pairing_init() returns ESP_ERR_NOT_SUPPORTED.
 *
 * platform_pairing_init() creates two tasks:
 *   "x25519"  the X25519 worker behind bplat_x25519_start() (request slot of depth 1). It first runs
 *             a known-answer self-test (RFC 7748 6.1 through the production code path, plus
 *             non-canonical / masked / low-order inputs); bplat_pairing_available() waits for it and
 *             answers false (ERROR log) if it failed.
 *   "pair_ui" button (short press: open the window; long press: new token + clear binding), the
 *             indicator LED, and the mDNS TXT "pair" update. bplat_pairing_state_changed() only
 *             notifies this task.
 * Call it once, from the main task, BEFORE bridge_init() (bridge_init calls
 * bplat_pairing_available()). Nothing here is called from an ISR.
 */
typedef struct {
    int button_gpio;             /* -1 = no button; active low, internal pull-up enabled (none on the
                                    input-only GPIO 34-39: external pull-up); GPIO 1, 3, 6-11 refused */
    int led_gpio;                /* -1 = no LED; GPIO 1, 3, 6-11 and 34-39 refused */
    bool led_active_low;
    uint32_t window_ms;          /* short press: bridge_pairing_open_window(window_ms) */
    uint32_t long_press_ms;      /* long press = released after long_press_ms .. 3 x long_press_ms (acts on
                                    release; a longer hold is ignored, see platform_pairing.c) */
    uint32_t clear_window_ms;    /* window opened by the long press (0 = leave the window alone) */
} platform_pairing_config_t;

esp_err_t platform_pairing_init(const platform_pairing_config_t *cfg);

/* Make the "pair_ui" task re-read the pairing state and push it to the LED and to mDNS even if it
 * did not change (call after bridge_mdns_start()). Any task; no-op before platform_pairing_init(). */
void platform_pairing_refresh(void);

/* Session encryption (docs/BRIDGE_PROTOCOL.md 4.6): self-test of the bplat_chachapoly_* hooks with the
 * RFC 8439 2.8.2 vector (seal, open, and a flipped tag bit must be rejected). Logs one INFO / ERROR
 * line (tag "aead") with the elapsed time. Returns false if it failed, or if the build has no
 * ChaCha20-Poly1305 (CONFIG_MBEDTLS_CHACHAPOLY_C). Any task; needs ~0.7 KiB of stack. */
bool platform_aead_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* PLATFORM_ESP_H */
