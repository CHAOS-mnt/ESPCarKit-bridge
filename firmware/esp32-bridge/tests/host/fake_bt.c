/* Scripted fake bt_port backend.  See fake_bt.h. */
#include "fake_bt.h"

#include <stdlib.h>
#include <string.h>

#include "bridge_proto.h"

fake_bt_t g_fbt;
static uint8_t s_sent[FAKE_SENT_CAP];

void fake_bt_reset(void)
{
    const bt_port_callbacks_t *cb = g_fbt.cb;
    memset(&g_fbt, 0, sizeof(g_fbt));
    g_fbt.cb = cb;
    g_fbt.state = BT_PORT_WORKING;
    static const uint8_t la[6] = { 0x24, 0x0A, 0xC4, 0x00, 0x00, 0x01 };
    memcpy(g_fbt.local_addr, la, 6);
    g_fbt.name = "ESP32 Bridge";
    g_fbt.server_channel = 1;
    g_fbt.now = 1000;
    g_fbt.sent = s_sent;
}

bool fake_bt_pump_send(void)
{
    if (!g_fbt.send_pending) {
        return false;
    }
    g_fbt.send_pending = false;
    g_fbt.cb->on_rfcomm_can_send();
    return true;
}

void bt_port_set_callbacks(const bt_port_callbacks_t *cb) { g_fbt.cb = cb; }
bt_port_state_t bt_port_get_state(void) { return g_fbt.state; }
void bt_port_get_local_addr(uint8_t addr[6]) { memcpy(addr, g_fbt.local_addr, 6); }
const char *bt_port_get_local_name(void) { return g_fbt.name; }
uint8_t bt_port_get_server_channel(void) { return g_fbt.server_channel; }
uint32_t bt_port_now_ms(void) { return g_fbt.now; }

void bt_port_set_discoverable(bool enable)
{
    g_fbt.discoverable = enable;
    g_fbt.set_calls++;
}

void bt_port_set_connectable(bool enable)
{
    g_fbt.connectable = enable;
    g_fbt.set_calls++;
}

void bt_port_set_pairing_allowed(bool allowed)
{
    g_fbt.pairing_allowed = allowed;
    g_fbt.set_calls++;
}

void bt_port_pairing_reply(const uint8_t addr[6], bool accept)
{
    g_fbt.pairing_replies++;
    memcpy(g_fbt.reply_addr, addr, 6);
    g_fbt.reply_accept = accept;
}

int bt_port_acl_disconnect(const uint8_t addr[6])
{
    g_fbt.acl_disconnect_calls++;
    memcpy(g_fbt.acl_disc_addr, addr, 6);
    return g_fbt.acl_disconnect_rc;
}

int bt_port_bond_count(void) { return g_fbt.nbonds; }

int bt_port_bond_list(bt_port_bond_t *out, int max)
{
    int n = g_fbt.nbonds < max ? g_fbt.nbonds : max;
    memcpy(out, g_fbt.bonds, sizeof(bt_port_bond_t) * (size_t)n);
    return n;
}

bool bt_port_bond_delete(const uint8_t addr[6])
{
    for (int i = 0; i < g_fbt.nbonds; i++) {
        if (memcmp(g_fbt.bonds[i].addr, addr, 6) == 0) {
            memmove(&g_fbt.bonds[i], &g_fbt.bonds[i + 1], sizeof(bt_port_bond_t) * (size_t)(g_fbt.nbonds - i - 1));
            g_fbt.nbonds--;
            return true;
        }
    }
    return false;
}

void bt_port_bond_clear(void) { g_fbt.nbonds = 0; }

uint16_t bt_port_rfcomm_connect(const uint8_t addr[6], uint8_t channel, const uint8_t *uuid128)
{
    g_fbt.connect_calls++;
    memcpy(g_fbt.connect_addr, addr, 6);
    g_fbt.connect_channel = channel;
    g_fbt.connect_has_uuid = uuid128 != NULL;
    if (uuid128) {
        memcpy(g_fbt.connect_uuid, uuid128, 16);
    }
    if (g_fbt.connect_fail_sync) {
        g_fbt.cb->on_rfcomm_connect_failed(addr, BPROTO_STAGE_SDP, BPROTO_NOT_FOUND, 0);
    }
    return g_fbt.connect_rc;
}

void bt_port_rfcomm_disconnect(void)
{
    g_fbt.disconnect_calls++;
    g_fbt.send_pending = false;
    if (g_fbt.disconnect_sync_close) {
        g_fbt.cb->on_rfcomm_closed(false, 0);
    } else if (g_fbt.disconnect_sync_cancel) {
        g_fbt.cb->on_rfcomm_connect_failed(g_fbt.connect_addr, BPROTO_STAGE_RFCOMM, BPROTO_CANCELLED, 0);
    }
}

void bt_port_rfcomm_grant_credits(uint8_t credits)
{
    g_fbt.credits_granted += credits;
    g_fbt.grant_calls++;
}

void bt_port_rfcomm_request_send(void)
{
    g_fbt.request_send_calls++;
    g_fbt.send_pending = true;
    if (g_fbt.sync_can_send) {
        fake_bt_pump_send();
    }
}

int bt_port_rfcomm_send(const uint8_t *data, uint16_t len)
{
    g_fbt.send_calls++;
    if (g_fbt.send_rc != 0) {
        return g_fbt.send_rc;
    }
    if (len > g_fbt.max_send) {
        g_fbt.max_send = len;
    }
    if (g_fbt.sent_len + len <= FAKE_SENT_CAP) {
        memcpy(g_fbt.sent + g_fbt.sent_len, data, len);
    }
    g_fbt.sent_len += len;
    if (g_fbt.nsend_lens < FAKE_SEND_LOG) {
        g_fbt.send_lens[g_fbt.nsend_lens] = len;
    }
    g_fbt.nsend_lens++;
    if (g_fbt.reenter_on_send && g_fbt.send_depth == 0) {
        /* A backend whose send immediately reports that it can send again
           (bt_port.h: the manager tolerates synchronous callbacks). */
        g_fbt.send_depth++;
        g_fbt.send_pending = false;
        g_fbt.cb->on_rfcomm_can_send();
        g_fbt.send_depth--;
    }
    return 0;
}

int bt_port_inquiry_start(uint8_t duration_units)
{
    g_fbt.inquiry_start_calls++;
    g_fbt.inquiry_duration = duration_units;
    return g_fbt.inquiry_start_rc;
}

int bt_port_inquiry_stop(void)
{
    g_fbt.inquiry_stop_calls++;
    if (g_fbt.inquiry_stop_sync) {
        /* A backend violating "from a later run-loop pass". */
        static const uint8_t late[6] = { 0x77, 0x77, 0x77, 0x77, 0x77, 0x77 };
        g_fbt.cb->on_inquiry_result(late, 0x200404u, -40, (const uint8_t *)"Sync", 4);
        g_fbt.cb->on_inquiry_complete(0, true);
    }
    return g_fbt.inquiry_stop_rc;
}

void bt_port_post(void) { g_fbt.posts++; }
