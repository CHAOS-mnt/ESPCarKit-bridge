/* Fake bt_le_port backend.  See fake_ble.h. */
#include "fake_ble.h"

#include <string.h>

#include "test_util.h"

fake_ble_t g_fble;
static uint8_t s_tx[FAKE_BLE_TX_CAP];

#define VIOLATION(cond)              \
    do {                             \
        if (!(cond)) {               \
            g_fble.violations++;     \
        }                            \
        CHECK(cond);                 \
    } while (0)

void fake_ble_reset(size_t space_limit)
{
    memset(&g_fble, 0, sizeof(g_fble));
    g_fble.space_limit = space_limit;
    g_fble.tx = s_tx;
}

void fake_ble_connect(void)
{
    static const uint8_t central[6] = { 0x7E, 0x11, 0x22, 0x33, 0x44, 0x55 };
    g_fble.link_up = true;
    g_fble.in_callback++;
    g_fble.cb->on_connected(central, 1);
    g_fble.in_callback--;
}

void fake_ble_open(uint16_t peer_mtu, uint16_t max_send)
{
    g_fble.link_up = true;
    g_fble.channel_open = true;
    g_fble.close_requested = false;
    g_fble.send_requested = false;
    g_fble.sdu_in_flight = false;
    g_fble.max_send = max_send;
    g_fble.in_callback++;
    g_fble.cb->on_channel_opened(peer_mtu, max_send);
    g_fble.in_callback--;
}

size_t fake_ble_write(const uint8_t *data, size_t len, size_t sdu)
{
    size_t off = 0;
    while (off < len && g_fble.channel_open) {
        if (g_fble.close_requested) {
            g_fble.rx_after_close += len - off;   /* the module discards it */
            return len;
        }
        size_t n = len - off;
        if (n > sdu) {
            n = sdu;
        }
        if (n > BT_LE_PORT_RX_MTU) {
            n = BT_LE_PORT_RX_MTU;
        }
        if (n > g_fble.space) {
            n = g_fble.space;   /* out of credits */
        }
        if (n == 0) {
            break;
        }
        g_fble.space -= n;
        g_fble.rx_delivered += n;
        g_fble.in_callback++;
        g_fble.cb->on_data(data + off, (uint16_t)n);
        g_fble.in_callback--;
        off += n;
    }
    return off;
}

bool fake_ble_pump(void)
{
    if (g_fble.sdu_in_flight && !g_fble.stall) {
        g_fble.sdu_in_flight = false;   /* L2CAP_EVENT_PACKET_SENT */
    }
    if (!g_fble.send_requested || !g_fble.channel_open || g_fble.close_requested || g_fble.sdu_in_flight) {
        return false;
    }
    g_fble.send_requested = false;
    g_fble.in_can_send = true;
    g_fble.sent_in_slot = false;
    g_fble.can_send_count++;
    g_fble.in_callback++;
    g_fble.cb->on_can_send();
    g_fble.in_callback--;
    g_fble.in_can_send = false;
    return true;
}

void fake_ble_close(bt_le_port_close_reason_t reason, uint8_t hci_reason)
{
    bool was_open = g_fble.channel_open;
    g_fble.channel_open = false;
    g_fble.send_requested = false;
    g_fble.sdu_in_flight = false;
    g_fble.close_requested = false;
    if (was_open) {
        g_fble.in_callback++;
        g_fble.cb->on_channel_closed(reason, hci_reason);
        g_fble.in_callback--;
    }
}

void fake_ble_disconnect(uint8_t hci_reason)
{
    if (g_fble.channel_open) {
        fake_ble_close(BT_LE_PORT_CLOSE_LINK_LOST, hci_reason);
    }
    g_fble.link_up = false;
    g_fble.in_callback++;
    g_fble.cb->on_disconnected(hci_reason);
    g_fble.in_callback--;
}

void fake_ble_finish_local_close(void)
{
    if (!g_fble.close_requested) {
        return;
    }
    fake_ble_close(BT_LE_PORT_CLOSE_LOCAL, 0);
    fake_ble_disconnect(0x16);   /* connection terminated by local host */
}

/* ---- bt_le_port.h ------------------------------------------------------- */

int bt_le_port_start(const bt_le_port_callbacks_t *cb, uint8_t version_min, uint8_t version_max)
{
    VIOLATION(g_fble.in_callback == 0);
    g_fble.start_calls++;
    if (g_fble.started) {
        return -2;
    }
    g_fble.cb = cb;
    g_fble.ver_min = version_min;
    g_fble.ver_max = version_max;
    if (g_fble.start_rc == 0) {
        g_fble.started = true;
    }
    return g_fble.start_rc;
}

void bt_le_port_stop(void)
{
    VIOLATION(g_fble.in_callback == 0);
    g_fble.stop_calls++;
    g_fble.started = false;
}

bool bt_le_port_is_started(void) { return g_fble.started; }

void bt_le_port_set_rx_space(size_t bytes)
{
    g_fble.set_space_calls++;
    VIOLATION(g_fble.space_limit == 0 || bytes <= g_fble.space_limit);   /* never more than it can hold */
    VIOLATION(bytes >= g_fble.space);                                      /* granted space is not revoked */
    g_fble.space = bytes;
    g_fble.last_reported = bytes;
}

void bt_le_port_request_send(void)
{
    g_fble.request_send_calls++;
    if (g_fble.channel_open && !g_fble.close_requested) {
        g_fble.send_requested = true;
    }
}

int bt_le_port_send(const uint8_t *data, uint16_t len)
{
    g_fble.send_calls++;
    bool ok = g_fble.in_can_send && !g_fble.sent_in_slot && g_fble.channel_open && !g_fble.close_requested;
    VIOLATION(ok);
    VIOLATION(data != NULL && len >= 1 && len <= g_fble.max_send);
    if (!ok || data == NULL || len == 0 || len > g_fble.max_send) {
        return -1;
    }
    if (g_fble.send_fail_count > 0) {
        g_fble.send_fail_count--;
        g_fble.send_failed++;
        return g_fble.send_fail_rc;   /* BTstack refused: nothing was sent, the slot stays unused */
    }
    g_fble.sent_in_slot = true;
    g_fble.sdu_in_flight = true;
    if (g_fble.tx_len + len <= FAKE_BLE_TX_CAP) {
        memcpy(g_fble.tx + g_fble.tx_len, data, len);
    }
    g_fble.tx_len += len;
    g_fble.nsdus++;
    if (len > g_fble.max_sdu) {
        g_fble.max_sdu = len;
    }
    return 0;
}

static void local_close(void)
{
    if (!g_fble.close_requested) {
        g_fble.tx_len_at_close = g_fble.tx_len;
    }
    g_fble.close_requested = true;
    g_fble.send_requested = false;
}

void bt_le_port_close(void)
{
    g_fble.close_calls++;
    local_close();
}

void bt_le_port_abort(void)
{
    g_fble.abort_calls++;
    local_close();
}
