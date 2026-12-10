/*
 * platform_token.c - Host access token (PSK): build configuration, else NVS, else generated
 * once. See platform_token_get() in include/platform_esp.h. Also the storage side of the Host
 * pairing (bound mark, platform_token_store) and the run-time token generator.
 */
#include "platform_esp.h"
#include "platform_internal.h"

#include "sdkconfig.h"

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "bootloader_random.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_rom_sys.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/sha256.h"
#include "nvs.h"

#define TAG "token"

/* A newly generated token is only ever shown through ESP_LOGW(). With the compile-time maximum
   log level below WARN (CONFIG_LOG_MAXIMUM_LEVEL: 0 none, 1 error, 2 warning, ...) the line
   would be compiled out and the generated token could never be read. 2 == ESP_LOG_WARN. */
#if CONFIG_LOG_MAXIMUM_LEVEL < 2
#error "platform_token.c: CONFIG_LOG_MAXIMUM_LEVEL is below WARN; a generated access token is logged at WARN and would be unreadable. Set Component config -> Log -> Maximum log verbosity to Warning or higher (this check applies even if CONFIG_BRIDGE_ACCESS_TOKEN is set)."
#endif

/* Shortest accepted configured token. */
#define TOKEN_MIN_CONFIGURED_LEN 16

#define TOKEN_RANDOM_BYTES (PLATFORM_TOKEN_GENERATED_LEN / 2)

static esp_err_t generate_and_store(nvs_handle_t h, char *out, size_t cap)
{
    static const char hexdig[] = "0123456789abcdef";

    if (cap < PLATFORM_TOKEN_GENERATED_LEN + 1) {
        ESP_LOGE(TAG, "token buffer too small (%u < %u)", (unsigned)cap, (unsigned)(PLATFORM_TOKEN_GENERATED_LEN + 1));
        return ESP_ERR_INVALID_SIZE;
    }

    /* The hardware RNG is only a true RNG while an entropy source runs. Without the RF
       subsystem that is the SAR ADC source, enabled only for this call (documented in
       api-reference/system/random.rst). It must be disabled again before Wi-Fi / Bluetooth
       start, so this runs before them, from the main task (see platform_esp.h and
       bootloader_random.h: not safe while anything else uses the RF subsystem or the ADC).

       Pacing: esp_fill_random() on ESP32 reads WDEV_RND_REG with only ~16 APB cycles between
       words, which is meant for the RF entropy source. The SAR-ADC source feeds the RNG far
       more slowly: bootloader_random.c states "1 bit of entropy per 40 APB cycles", and the
       bootloader's own bootloader_fill_random() waits RNG_CPU_WAIT_CYCLE_NUM = 80*32*2 CPU
       cycles (~64 us at 80 MHz) per 32-bit word (the first read follows the enable call).
       So: let the source settle for 1 ms, then read one word at a time with 100 us before
       each (above the bootloader's pacing), collect 128 bytes and condense them with SHA-256;
       the first 16 digest bytes are the token. Cost: ~1 ms + 32 * 100 us = ~4.2 ms, first
       boot only. esp_rom_delay_us() busy-waits, fine this early (no scheduler dependency).
       NOTE: compiled but not yet run on hardware. */
    uint8_t raw[128];
    uint8_t digest[32];
    uint8_t rnd[TOKEN_RANDOM_BYTES];
    bootloader_random_enable();
    esp_rom_delay_us(1000);
    for (size_t i = 0; i < sizeof(raw) / sizeof(uint32_t); i++) {
        esp_rom_delay_us(100);
        uint32_t w = esp_random();
        memcpy(raw + i * sizeof(w), &w, sizeof(w));
    }
    bootloader_random_disable();

    int rc = mbedtls_sha256(raw, sizeof(raw), digest, 0);
    mbedtls_platform_zeroize(raw, sizeof(raw));
    if (rc != 0) {
        mbedtls_platform_zeroize(digest, sizeof(digest));
        ESP_LOGE(TAG, "SHA-256 of the entropy failed (%d)", rc);
        return ESP_FAIL;
    }
    memcpy(rnd, digest, sizeof(rnd));
    mbedtls_platform_zeroize(digest, sizeof(digest));
    for (size_t i = 0; i < sizeof(rnd); i++) {
        out[2 * i] = hexdig[rnd[i] >> 4];
        out[2 * i + 1] = hexdig[rnd[i] & 0x0f];
    }
    out[PLATFORM_TOKEN_GENERATED_LEN] = '\0';
    mbedtls_platform_zeroize(rnd, sizeof(rnd));

    esp_err_t err = nvs_set_str(h, PLATFORM_TOKEN_NVS_KEY, out);
    if (err == ESP_OK) {
        err = nvs_commit(h);
    }
    if (err != ESP_OK) {
        /* Not persisted: do not hand out (or print) a token that would change on every boot. */
        mbedtls_platform_zeroize(out, cap);
        ESP_LOGE(TAG, "storing the generated access token in NVS failed: %s", esp_err_to_name(err));
        return err;
    }

    /* Logged right after it was generated and stored (always, whatever log_stored_token says). */
    ESP_LOGW(TAG, "================================================================");
    ESP_LOGW(TAG, "Generated a new Host access token (stored in NVS):");
    ESP_LOGW(TAG, "    ACCESS TOKEN: %s", out);
    ESP_LOGW(TAG, "COPY IT into the Host app.");
    ESP_LOGW(TAG, "================================================================");
    return ESP_OK;
}

esp_err_t platform_token_get(const char *configured, bool log_stored_token, char *out, size_t cap)
{
    if (out == NULL || cap == 0) {
        return ESP_ERR_INVALID_ARG;
    }
    out[0] = '\0';

    /* 1. Build configuration (CONFIG_BRIDGE_ACCESS_TOKEN via app_config). */
    if (configured != NULL && configured[0] != '\0') {
        size_t n = strlen(configured);
        if (n < TOKEN_MIN_CONFIGURED_LEN) {
            ESP_LOGE(TAG, "configured access token too short (%u characters, minimum %u): "
                          "fix CONFIG_BRIDGE_ACCESS_TOKEN or leave it empty to generate one",
                     (unsigned)n, (unsigned)TOKEN_MIN_CONFIGURED_LEN);
            return ESP_ERR_INVALID_ARG;
        }
        if (n >= cap) {
            ESP_LOGE(TAG, "configured access token too long (%u characters, buffer %u)", (unsigned)n, (unsigned)cap);
            return ESP_ERR_INVALID_SIZE;
        }
        memcpy(out, configured, n + 1);
        ESP_LOGI(TAG, "using the access token from the build configuration");
        return ESP_OK;
    }

    /* 2. NVS. */
    nvs_handle_t h;
    esp_err_t err = nvs_open(PLATFORM_TOKEN_NVS_NAMESPACE, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "nvs_open(\"%s\") failed: %s", PLATFORM_TOKEN_NVS_NAMESPACE, esp_err_to_name(err));
        return err;
    }

    size_t len = cap;
    err = nvs_get_str(h, PLATFORM_TOKEN_NVS_KEY, out, &len);
    if (err == ESP_OK && out[0] != '\0') {
        nvs_close(h);
        if (log_stored_token) {
            ESP_LOGW(TAG, "ACCESS TOKEN: %s", out);
        } else {
            ESP_LOGI(TAG, "using the access token stored in NVS (%u characters)", (unsigned)strlen(out));
        }
        return ESP_OK;
    }
    out[0] = '\0';
    if (err == ESP_ERR_NVS_INVALID_LENGTH) {
        nvs_close(h);
        ESP_LOGE(TAG, "access token stored in NVS does not fit the buffer (%u bytes)", (unsigned)cap);
        return ESP_ERR_INVALID_SIZE;
    }
    if (err != ESP_OK && err != ESP_ERR_NVS_NOT_FOUND) {
        nvs_close(h);
        ESP_LOGE(TAG, "reading the access token from NVS failed: %s", esp_err_to_name(err));
        return err;
    }

    /* 3. Nothing stored (or an empty string): generate, store, print. */
    err = generate_and_store(h, out, cap);
    nvs_close(h);
    if (err != ESP_OK) {
        out[0] = '\0';
    }
    return err;
}

/* ------------------------------------------------------------------------ */
/* Host pairing: bound mark, store, run-time generation                     */
/* ------------------------------------------------------------------------ */

#define TOKEN_MAX_LEN 128u   /* bridge_core's BRIDGE_PSK_MAX */
#define MARK_LEN 16u

static int mark_of(const char *token, size_t len, uint8_t mark[MARK_LEN])
{
    uint8_t digest[32];
    int rc = mbedtls_sha256((const unsigned char *)token, len, digest, 0);
    if (rc == 0) {
        memcpy(mark, digest, MARK_LEN);
    }
    mbedtls_platform_zeroize(digest, sizeof(digest));
    return rc;
}

/* Read the mark. ESP_OK (present, 16 bytes), ESP_ERR_NVS_NOT_FOUND, or another error (a blob of a
   different length counts as corrupt: ESP_ERR_INVALID_SIZE). */
static esp_err_t mark_read(nvs_handle_t h, uint8_t mark[MARK_LEN])
{
    size_t n = MARK_LEN;
    esp_err_t err = nvs_get_blob(h, PLATFORM_TOKEN_NVS_KEY_BOUND, mark, &n);
    if (err == ESP_ERR_NVS_INVALID_LENGTH || (err == ESP_OK && n != MARK_LEN)) {
        err = ESP_ERR_INVALID_SIZE;
    }
    return err;
}

/* NVS space needed by the bound path of platform_token_store() when it writes BOTH items (mark,
   then token), checked before the first write so that a full NVS cannot leave the old token with
   the mark of the new one. Entry sizes (ESP-IDF v5.4.5 nvs_flash): every item takes whole 32-byte
   entries, one header entry plus ceil(data / 32) (Page::writeItem, nvs_page.cpp); the mark is a
   blob, stored as a BLOB_DATA item (16 bytes: 1 + 1 entries) plus a BLOB_IDX item (1 entry)
   (Storage::writeMultiPageBlob, nvs_storage.cpp); the token a string of len + 1 bytes. A replaced
   value is erased only after the new one was written (Storage::writeItem), so the full size counts
   when overwriting too. A variable-length item never spans pages: when the active page's tail is
   too short it is skipped (up to span - 1 entries); doubling the sum covers that. Compared with
   nvs_stats_t.available_entries (free and erased entries minus the page NVS keeps for garbage
   collection, PageManager::fillStats). This catches a full NVS; it cannot exclude a failure by
   fragmentation (nvs.h, nvs_set_str), for which the undo in platform_token_store() remains. */
#define NVS_ENTRY_BYTES 32u
#define MARK_NVS_ENTRIES 3u

static size_t token_nvs_entries(size_t len)
{
    return 1u + (len + 1u + NVS_ENTRY_BYTES - 1u) / NVS_ENTRY_BYTES;
}

static esp_err_t check_space_for_mark_and_token(size_t token_len)
{
    nvs_stats_t st;
    esp_err_t err = nvs_get_stats(NULL, &st);   /* NULL: the default partition, the one nvs_open() uses */
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "store: nvs_get_stats failed: %s; nothing written", esp_err_to_name(err));
        return err;
    }
    size_t need = 2u * (MARK_NVS_ENTRIES + token_nvs_entries(token_len));
    if (st.available_entries < need) {
        ESP_LOGE(TAG, "store: NVS is (nearly) full: %u entries available, %u needed for the token and its "
                      "pairing mark; nothing written",
                 (unsigned)st.available_entries, (unsigned)need);
        return ESP_ERR_NVS_NOT_ENOUGH_SPACE;
    }
    return ESP_OK;
}

/* Constant-time compare (the mark is derived from the secret token). */
static bool mark_equal(const uint8_t a[MARK_LEN], const uint8_t b[MARK_LEN])
{
    uint8_t d = 0;
    for (size_t i = 0; i < MARK_LEN; i++) {
        d |= (uint8_t)(a[i] ^ b[i]);
    }
    return d == 0;
}

bool platform_token_is_bound(const char *token)
{
    if (token == NULL || token[0] == '\0') {
        return false;
    }
    nvs_handle_t h;
    esp_err_t err = nvs_open(PLATFORM_TOKEN_NVS_NAMESPACE, NVS_READONLY, &h);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "pairing mark: nvs_open failed (%s); treating the bridge as bound", esp_err_to_name(err));
        return true;
    }
    uint8_t stored[MARK_LEN];
    uint8_t want[MARK_LEN];
    err = mark_read(h, stored);
    nvs_close(h);
    bool bound;
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        bound = false;
    } else if (err != ESP_OK) {
        ESP_LOGW(TAG, "pairing mark unreadable (%s); treating the bridge as bound", esp_err_to_name(err));
        bound = true;
    } else if (mark_of(token, strlen(token), want) != 0) {
        ESP_LOGW(TAG, "pairing mark: SHA-256 failed; treating the bridge as bound");
        bound = true;
    } else {
        bound = mark_equal(stored, want);
        if (!bound) {
            /* a power cut between the two writes of platform_token_store(), see platform_esp.h */
            ESP_LOGW(TAG, "pairing mark belongs to another token: bridge NOT bound");
        }
    }
    mbedtls_platform_zeroize(stored, sizeof(stored));
    mbedtls_platform_zeroize(want, sizeof(want));
    return bound;
}

esp_err_t platform_token_store(const char *token, size_t len, bool bound, bool *changed)
{
    if (changed != NULL) {
        *changed = false;
    }
    if (token == NULL || len == 0 || len > TOKEN_MAX_LEN || memchr(token, '\0', len) != NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    char nt[TOKEN_MAX_LEN + 1];   /* NUL-terminated copy for nvs_set_str */
    char cur[TOKEN_MAX_LEN + 1];  /* stored token */
    uint8_t mark[MARK_LEN];
    uint8_t old_mark[MARK_LEN];
    memcpy(nt, token, len);
    nt[len] = '\0';

    nvs_handle_t h;
    esp_err_t err = nvs_open(PLATFORM_TOKEN_NVS_NAMESPACE, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "store: nvs_open failed: %s", esp_err_to_name(err));
        mbedtls_platform_zeroize(nt, sizeof(nt));
        return err;
    }

    size_t cl = sizeof(cur);
    esp_err_t cerr = nvs_get_str(h, PLATFORM_TOKEN_NVS_KEY, cur, &cl);
    bool same = (cerr == ESP_OK && strcmp(cur, nt) == 0);
    esp_err_t merr = mark_read(h, old_mark);
    bool had_mark = (merr == ESP_OK);
    bool mark_changed = false;

    if (mark_of(nt, len, mark) != 0) {
        err = ESP_FAIL;
        goto out;
    }

    if (bound) {
        bool write_mark = !had_mark || !mark_equal(old_mark, mark);
        /* 0. both items to write: room for both first (one item alone fails atomically) */
        if (write_mark && !same) {
            err = check_space_for_mark_and_token(len);
            if (err != ESP_OK) {
                goto out;
            }
        }
        /* 1. mark for the new token (skipped if it already vouches for it: idempotent) */
        if (write_mark) {
            err = nvs_set_blob(h, PLATFORM_TOKEN_NVS_KEY_BOUND, mark, MARK_LEN);
            if (err != ESP_OK) {
                ESP_LOGE(TAG, "store: writing the pairing mark failed: %s", esp_err_to_name(err));
                goto out;
            }
            mark_changed = true;
        }
        /* 2. the token (NVS also skips an identical value itself, nvs_storage.cpp writeItem) */
        if (!same) {
            err = nvs_set_str(h, PLATFORM_TOKEN_NVS_KEY, nt);
            if (err != ESP_OK) {
                ESP_LOGE(TAG, "store: writing the token failed: %s", esp_err_to_name(err));
                if (mark_changed) {
                    /* undo step 1 (best effort): the old token keeps its old bound state */
                    esp_err_t uerr = had_mark ? nvs_set_blob(h, PLATFORM_TOKEN_NVS_KEY_BOUND, old_mark, MARK_LEN)
                                              : nvs_erase_key(h, PLATFORM_TOKEN_NVS_KEY_BOUND);
                    if (uerr != ESP_OK) {
                        ESP_LOGW(TAG, "store: restoring the pairing mark failed (%s): the current token counts as "
                                      "unbound after the next boot", esp_err_to_name(uerr));
                    }
                }
                goto out;
            }
        }
    } else {
        /* 1. the token: this is the step that makes the change */
        if (!same) {
            err = nvs_set_str(h, PLATFORM_TOKEN_NVS_KEY, nt);
            if (err != ESP_OK) {
                ESP_LOGE(TAG, "store: writing the token failed: %s", esp_err_to_name(err));
                goto out;
            }
        }
        /* 2. erase the mark. If it vouched for the old token it cannot match the new one anyway,
              so a failure here is harmless unless the token did not change. */
        if (had_mark || (merr != ESP_ERR_NVS_NOT_FOUND)) {
            esp_err_t eerr = nvs_erase_key(h, PLATFORM_TOKEN_NVS_KEY_BOUND);
            if (eerr != ESP_OK && eerr != ESP_ERR_NVS_NOT_FOUND) {
                if (same) {
                    ESP_LOGE(TAG, "store: erasing the pairing mark failed: %s", esp_err_to_name(eerr));
                    err = eerr;
                    goto out;
                }
                ESP_LOGW(TAG, "store: erasing the stale pairing mark failed (%s); it does not match the new token",
                         esp_err_to_name(eerr));
            }
        }
    }
    err = nvs_commit(h);   /* one commit for both items (a no-op in this NVS version, see platform_esp.h) */
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "store: nvs_commit failed: %s", esp_err_to_name(err));
    } else if (changed != NULL) {
        *changed = !same;
    }

out:
    nvs_close(h);
    mbedtls_platform_zeroize(nt, sizeof(nt));
    mbedtls_platform_zeroize(cur, sizeof(cur));
    mbedtls_platform_zeroize(mark, sizeof(mark));
    mbedtls_platform_zeroize(old_mark, sizeof(old_mark));
    return err;
}

esp_err_t platform_token_generate(char *out, size_t cap)
{
    static const char hexdig[] = "0123456789abcdef";
    if (out == NULL || cap < PLATFORM_TOKEN_GENERATED_LEN + 1) {
        return ESP_ERR_INVALID_ARG;
    }
    out[0] = '\0';
    if (!platform_rf_entropy_active()) {
        ESP_LOGE(TAG, "cannot generate a token now: neither Wi-Fi nor the Bluetooth controller is running "
                      "(the hardware RNG would only be pseudo-random)");
        return ESP_ERR_INVALID_STATE;
    }
    /* RF entropy is mixed into the RNG continuously (random.rst); esp_fill_random() paces its
       reads for that source (hw_random.c). 64 bytes are condensed with SHA-256, as at first boot. */
    uint8_t raw[64];
    uint8_t digest[32];
    esp_fill_random(raw, sizeof(raw));
    int rc = mbedtls_sha256(raw, sizeof(raw), digest, 0);
    mbedtls_platform_zeroize(raw, sizeof(raw));
    if (rc != 0) {
        mbedtls_platform_zeroize(digest, sizeof(digest));
        return ESP_FAIL;
    }
    for (size_t i = 0; i < TOKEN_RANDOM_BYTES; i++) {
        out[2 * i] = hexdig[digest[i] >> 4];
        out[2 * i + 1] = hexdig[digest[i] & 0x0f];
    }
    out[PLATFORM_TOKEN_GENERATED_LEN] = '\0';
    mbedtls_platform_zeroize(digest, sizeof(digest));
    return ESP_OK;
}
