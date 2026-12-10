/*
 * echo_test.c - see echo_test.h. Runs entirely on the BT thread (bt_port callbacks).
 *
 * Flow control mirrors what bridge_manager does (docs/FIRMWARE_ARCHITECTURE.md section 4):
 * credits are only granted while (outstanding + n) * mtu fits into the free space of the echo
 * buffer, so received data always fits; data is sent back one MTU-sized chunk per
 * on_rfcomm_can_send, requesting the next slot while data remains.
 */
#include "echo_test.h"

#include <stdio.h>
#include <string.h>

#include "bt_port.h"
#include "esp_log.h"
#include "esp_system.h"
#include "wifi_manager.h"

#define TAG "echo"

#define ECHO_BUF_SIZE 8192u
#define MAX_MTU       1012u

static const app_config_t *s_cfg;

static uint8_t s_ring[ECHO_BUF_SIZE];
static uint32_t s_head;   /* read position */
static uint32_t s_count;  /* bytes buffered */
static uint8_t s_tx[MAX_MTU];

static struct {
    bool open;
    uint8_t addr[6];
    uint16_t mtu;
    int32_t outstanding;  /* credits granted, not yet used by the peer */
    bool send_pending;
} s_sess;

static bool s_policy_applied;
static bool s_pairing;
static uint32_t s_pairing_deadline; /* 0 = unlimited */
static uint32_t s_next_stats_ms;
static uint32_t s_rx_bytes;
static uint32_t s_tx_bytes;
static uint32_t s_overflow_bytes;

static const char *addr_str(const uint8_t a[6])
{
    static char buf[18];
    snprintf(buf, sizeof(buf), "%02X:%02X:%02X:%02X:%02X:%02X", a[0], a[1], a[2], a[3], a[4], a[5]);
    return buf;
}

/* ---- ring buffer ---------------------------------------------------------------------------- */

static void ring_reset(void)
{
    s_head = 0;
    s_count = 0;
}

static uint32_t ring_write(const uint8_t *data, uint32_t len)
{
    uint32_t space = ECHO_BUF_SIZE - s_count;
    if (len > space) {
        len = space;
    }
    uint32_t tail = (s_head + s_count) % ECHO_BUF_SIZE;
    uint32_t first = ECHO_BUF_SIZE - tail;
    if (first > len) {
        first = len;
    }
    memcpy(&s_ring[tail], data, first);
    memcpy(&s_ring[0], data + first, len - first);
    s_count += len;
    return len;
}

static uint32_t ring_peek(uint8_t *out, uint32_t len)
{
    if (len > s_count) {
        len = s_count;
    }
    uint32_t first = ECHO_BUF_SIZE - s_head;
    if (first > len) {
        first = len;
    }
    memcpy(out, &s_ring[s_head], first);
    memcpy(out + first, &s_ring[0], len - first);
    return len;
}

static void ring_consume(uint32_t len)
{
    s_head = (s_head + len) % ECHO_BUF_SIZE;
    s_count -= len;
}

/* ---- flow control --------------------------------------------------------------------------- */

static void maybe_grant_credits(void)
{
    if (!s_sess.open || s_sess.mtu == 0) {
        return;
    }
    int32_t affordable = (int32_t)((ECHO_BUF_SIZE - s_count) / s_sess.mtu);
    int32_t n = affordable - s_sess.outstanding;
    if (n <= 0) {
        return;
    }
    if (n > 32) {
        n = 32;
    }
    s_sess.outstanding += n;
    bt_port_rfcomm_grant_credits((uint8_t)n);
    ESP_LOGD(TAG, "granted %ld credits (outstanding %ld)", (long)n, (long)s_sess.outstanding);
}

static void request_send(void)
{
    if (!s_sess.open || s_sess.send_pending || s_count == 0) {
        return;
    }
    s_sess.send_pending = true;          /* set first: the callback may run synchronously */
    bt_port_rfcomm_request_send();
}

/* ---- pairing policy ------------------------------------------------------------------------- */

static void set_pairing_mode(bool on)
{
    s_pairing = on;
    bt_port_set_pairing_allowed(on);
    bt_port_set_discoverable(on);
    if (on && s_cfg->pairing.duration_s > 0) {
        s_pairing_deadline = bt_port_now_ms() + s_cfg->pairing.duration_s * 1000u;
        if (s_pairing_deadline == 0) {
            s_pairing_deadline = 1;
        }
    } else {
        s_pairing_deadline = 0;
    }
    ESP_LOGI(TAG, "pairing mode %s%s", on ? "ON" : "off",
             (on && s_pairing_deadline) ? " (time limited)" : "");
}

static void apply_boot_policy(void)
{
    int bonds = bt_port_bond_count();
    bool enter = s_cfg->pairing.at_boot == APP_PAIRING_AT_BOOT_ALWAYS ||
                 (s_cfg->pairing.at_boot == APP_PAIRING_AT_BOOT_IF_NO_BONDS && bonds == 0);
    ESP_LOGI(TAG, "%d bonded device(s)", bonds);
    set_pairing_mode(enter);
}

/* ---- bt_port callbacks ---------------------------------------------------------------------- */

static void on_state(bt_port_state_t state)
{
    static const char *const names[] = { "OFF", "INITIALIZING", "WORKING", "ERROR" };
    ESP_LOGI(TAG, "Bluetooth state %s", (unsigned)state < 4 ? names[state] : "?");
    if (state == BT_PORT_WORKING) {
        uint8_t addr[6];
        bt_port_get_local_addr(addr);
        ESP_LOGI(TAG, "ready: %s \"%s\", RFCOMM server channel %u", addr_str(addr), bt_port_get_local_name(),
                 bt_port_get_server_channel());
        if (!s_policy_applied) {
            s_policy_applied = true;
            apply_boot_policy();
        }
    }
}

static void on_acl_connected(const uint8_t addr[6], bool outgoing)
{
    ESP_LOGI(TAG, "ACL connected %s (%s)", addr_str(addr), outgoing ? "outgoing" : "incoming");
}

static void on_acl_disconnected(const uint8_t addr[6], uint8_t hci_reason)
{
    ESP_LOGI(TAG, "ACL disconnected %s, reason 0x%02x", addr_str(addr), hci_reason);
}

static void on_pairing_confirm(const uint8_t addr[6], uint32_t numeric, bool show_numeric)
{
    bool accept = s_pairing && s_cfg->pairing.auto_accept_without_host;
    ESP_LOGI(TAG, "pairing confirmation %s: %06lu%s -> %s", addr_str(addr), (unsigned long)numeric,
             show_numeric ? " (compare on the peer)" : " (just works)", accept ? "accept" : "reject");
    bt_port_pairing_reply(addr, accept);
}

static void on_pairing_complete(const uint8_t addr[6], uint8_t hci_status, bool bonded)
{
    ESP_LOGI(TAG, "pairing complete %s: status 0x%02x, bonded %d", addr_str(addr), hci_status, bonded ? 1 : 0);
}

static bool on_rfcomm_incoming(const uint8_t addr[6], uint8_t channel)
{
    bool accept = !s_sess.open;
    ESP_LOGI(TAG, "RFCOMM request from %s on channel %u -> %s", addr_str(addr), channel,
             accept ? "accept" : "decline");
    return accept;
}

static void on_rfcomm_opened(const uint8_t addr[6], uint8_t channel, uint16_t mtu, bool outgoing,
                             uint8_t initial_credits)
{
    memset(&s_sess, 0, sizeof(s_sess));
    s_sess.open = true;
    memcpy(s_sess.addr, addr, 6);
    s_sess.mtu = (mtu > MAX_MTU) ? MAX_MTU : mtu;
    s_sess.outstanding = initial_credits;
    ring_reset();
    ESP_LOGI(TAG, "RFCOMM open %s channel %u (%s), mtu %u, initial credits %u", addr_str(addr), channel,
             outgoing ? "outgoing" : "incoming", mtu, initial_credits);
    if ((uint32_t)initial_credits * s_sess.mtu > ECHO_BUF_SIZE) {
        ESP_LOGW(TAG, "initial credits x mtu exceed the echo buffer (%u bytes)", (unsigned)ECHO_BUF_SIZE);
    }
    maybe_grant_credits();
}

static void on_rfcomm_connect_failed(const uint8_t addr[6], uint8_t stage, uint16_t error, uint8_t bt_status)
{
    ESP_LOGW(TAG, "RFCOMM connect to %s failed: stage %u, error 0x%04x, bt status 0x%02x", addr_str(addr), stage,
             error, bt_status);
}

static void on_rfcomm_data(const uint8_t *data, uint16_t len)
{
    if (!s_sess.open) {
        return;
    }
    if (s_sess.outstanding > 0) {
        s_sess.outstanding--;
    }
    s_rx_bytes += len;
    if (s_cfg->diag.log_payload) {
        ESP_LOG_BUFFER_HEXDUMP(TAG, data, len, ESP_LOG_INFO);
    }
    uint32_t stored = ring_write(data, len);
    if (stored < len) {
        /* only possible if the peer ignores credit flow control */
        s_overflow_bytes += len - stored;
        ESP_LOGE(TAG, "echo buffer overflow: %u bytes lost (%lu total)", (unsigned)(len - stored),
                 (unsigned long)s_overflow_bytes);
    }
    request_send();
}

static void on_rfcomm_can_send(void)
{
    s_sess.send_pending = false;
    if (!s_sess.open || s_count == 0) {
        return;
    }
    uint32_t n = ring_peek(s_tx, s_sess.mtu);
    int rc = bt_port_rfcomm_send(s_tx, (uint16_t)n);
    if (rc == 0) {
        ring_consume(n);
        s_tx_bytes += n;
        maybe_grant_credits();
    } else {
        ESP_LOGW(TAG, "send failed (%d), retrying on next slot", rc);
    }
    request_send();
}

static void on_rfcomm_closed(bool acl_lost, uint8_t hci_reason)
{
    ESP_LOGI(TAG, "RFCOMM closed (%s, reason 0x%02x), %lu bytes still buffered dropped",
             acl_lost ? "ACL lost" : "channel closed", hci_reason, (unsigned long)s_count);
    memset(&s_sess, 0, sizeof(s_sess));
    ring_reset();
}

static void log_stats(void)
{
    wifi_mgr_state_t ws = wifi_manager_get_state();
    ESP_LOGI(TAG, "stats: heap %lu (min %lu), wifi %s rssi %d, bt %d, session %s, rx %lu, tx %lu, buffered %lu",
             (unsigned long)esp_get_free_heap_size(), (unsigned long)esp_get_minimum_free_heap_size(),
             wifi_manager_state_name(ws), wifi_manager_get_rssi(), (int)bt_port_get_state(),
             s_sess.open ? addr_str(s_sess.addr) : "none", (unsigned long)s_rx_bytes, (unsigned long)s_tx_bytes,
             (unsigned long)s_count);
}

static void on_tick(void)
{
    uint32_t now = bt_port_now_ms();
    if (s_pairing && s_pairing_deadline != 0 && (int32_t)(now - s_pairing_deadline) >= 0) {
        set_pairing_mode(false);
    }
    if (s_cfg->diag.stats_period_s > 0 && (int32_t)(now - s_next_stats_ms) >= 0) {
        s_next_stats_ms = now + s_cfg->diag.stats_period_s * 1000u;
        log_stats();
    }
}

static void on_post(void)
{
    /* nothing is posted in the echo test */
}

static const bt_port_callbacks_t s_callbacks = {
    .on_state = on_state,
    .on_acl_connected = on_acl_connected,
    .on_acl_disconnected = on_acl_disconnected,
    .on_pairing_confirm = on_pairing_confirm,
    .on_pairing_complete = on_pairing_complete,
    .on_rfcomm_incoming = on_rfcomm_incoming,
    .on_rfcomm_opened = on_rfcomm_opened,
    .on_rfcomm_connect_failed = on_rfcomm_connect_failed,
    .on_rfcomm_data = on_rfcomm_data,
    .on_rfcomm_can_send = on_rfcomm_can_send,
    .on_rfcomm_closed = on_rfcomm_closed,
    .on_tick = on_tick,
    .on_post = on_post,
};

void echo_test_install(const app_config_t *cfg)
{
    s_cfg = cfg;
    s_next_stats_ms = bt_port_now_ms() + cfg->diag.stats_period_s * 1000u;
    bt_port_set_callbacks(&s_callbacks);
    ESP_LOGI(TAG, "standalone RFCOMM echo test installed");
}
