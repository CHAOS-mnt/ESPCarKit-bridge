/*
 * bt_bonding.c - Secure Simple Pairing, the pairing gate, link key management.
 *
 * Verified against BTstack 80847419689c627717684551d3dde0e8c47299cf.
 *
 * Pairing gate (ENABLE_EXPLICIT_IO_CAPABILITIES_REPLY in btstack_config.h):
 *   BTstack forwards HCI_EVENT_IO_CAPABILITY_REQUEST to the application and waits
 *   ("Await IO capabilities reply from application", hci.c:4430) for
 *   gap_ssp_io_capabilities_response() / _negative() (hci.c:10543-10551). The negative reply is
 *   sent with reason PAIRING_NOT_ALLOWED (0x18, hci.c:8198).
 *   The gate allows pairing only when
 *     - pairing is allowed (pairing mode, bt_port_set_pairing_allowed) - for any device, or
 *     - outside pairing mode: the peer is the target of the host-initiated outgoing connection
 *       in progress (bt_port_rfcomm_connect, bt_rfcomm_is_pairing_target()) AND no link key is
 *       stored for its address (gap_get_link_key_for_bd_addr).
 *   Everything else is rejected, in particular every bonded address outside pairing mode -
 *   also while the bridge is connecting to it. Reconnecting with an existing bond never
 *   reaches this point: the controller asks for the stored key (HCI_EVENT_LINK_KEY_REQUEST)
 *   and BTstack answers from the link key DB (hci.c:4910-4926, 8130-8142); if both sides still
 *   have the key, authentication completes without any IO capability exchange. An
 *   IO Capability Request for a bonded address therefore means a *new* pairing: either the
 *   peer lost its key, or the stored key is too weak for the requested security level, or a
 *   device is impersonating the bonded address (e.g. answering the page while the bridge
 *   connects to the real phone). Accepting it would let an impersonator replace the stored
 *   link key (Just Works needs no user action, and the confirmation is auto-accepted for the
 *   target of a host-initiated connect), so it is rejected. A bonded device whose key no
 *   longer works must have its bond deleted first (bt_port_bond_delete) - it is then an
 *   unbonded target again - or be re-paired in pairing mode.
 *
 *   Not handled: BTstack's own assessment of the request (hci_ssp_assess_security_on_io_cap_
 *   request, hci.c:4346-4439) runs in hci_run() only AFTER the event has been forwarded
 *   (hci.c:5320-5339, 8152-8156), so when the gate runs BTstack has not decided anything yet
 *   and no public API exposes the outcome. If that assessment later rejects (only possible
 *   here with security level 3 and a peer that cannot do MITM, hci.c:4383-4415), a positive
 *   reply set by the gate is sent first (hci.c:8158 is checked before 8196).
 *
 * Replies to user confirmation / PIN / passkey requests:
 *   gap_ssp_confirmation_response/_negative, gap_ssp_passkey_negative and gap_pin_code_negative
 *   share one BTstack slot and return ERROR_CODE_COMMAND_DISALLOWED while a previous reply is
 *   still waiting to be sent or for its Command Complete (gap_pairing_state != IDLE,
 *   hci.c:10483-10531, 6792-6825, 3301-3304). Such a reply stays in s_replies and is retried from
 *   bt_bonding_tick() until BTstack takes it, the pairing completes or the ACL is gone.
 *   s_replies also remembers the confirmations waiting for bt_port_pairing_reply(), one per
 *   address (2 entries, as in bridge_manager).
 *
 * Legacy (PIN) pairing is rejected (gap_pin_code_negative).
 *
 * Pairing result and "link key stored":
 *   GAP_EVENT_PAIRING_COMPLETE is emitted by hci_pairing_complete() (hci.c:543-561) on
 *   Simple Pairing Complete (hci.c:5223-5235), on Link Key Notification (hci.c:4935, before the
 *   key is stored), on Authentication Complete or on disconnect (hci.c:4590). The link key is
 *   stored in the DB while BTstack processes HCI_EVENT_LINK_KEY_NOTIFICATION (hci.c:4929-4966)
 *   - only if bondable, if either side requested bonding and if the key is strong enough -
 *   and the raw event is forwarded to the application only after that (hci.c:5320-5323).
 *   So: failure -> report immediately (bonded = false); success -> wait for the forwarded
 *   Link Key Notification and report bonded = (DB now holds exactly this key for the peer).
 *   If no notification arrives (disconnect or 2 s timeout), bonded = false.
 */
#include <string.h>

#include "esp_log.h"

#include "btstack_config.h" /* first: BTstack headers depend on ENABLE_CLASSIC etc. */
#include "btstack_defines.h"
#include "btstack_event.h"
#include "btstack_util.h"
#include "gap.h"
#include "hci.h"

#include "bt_internal.h"

#define TAG BT_TAG_BOND

/* bridge_core lists at most BMGR_MAX_BONDS (= 32, private to bridge_manager.h) bonds; more would
 * be invisible to it. Keep in sync with BMGR_MAX_BONDS. */
_Static_assert(NVM_NUM_LINK_KEYS <= 32, "NVM_NUM_LINK_KEYS exceeds bridge_core's bond buffer (BMGR_MAX_BONDS)");

#define LINK_KEY_WAIT_MS 2000u
#define IO_CAP_KEYBOARD_DISPLAY 4 /* HCI value; not defined in BTstack's bluetooth.h */

/* Pending replies: one entry per address. 2 = BMGR_MAX_CONFIRMS in bridge_manager.c and the
 * controller's default CONFIG_BTDM_CTRL_BR_EDR_MAX_ACL_CONN. */
#define MAX_PENDING_REPLIES 2

typedef enum {
    REPLY_NONE = 0,
    REPLY_AWAIT_USER,      /* confirmation waiting for bt_port_pairing_reply() */
    REPLY_CONFIRM_ACCEPT,  /* to send: gap_ssp_confirmation_response */
    REPLY_CONFIRM_REJECT,  /* to send: gap_ssp_confirmation_negative */
    REPLY_PASSKEY_REJECT,  /* to send: gap_ssp_passkey_negative */
    REPLY_PIN_REJECT,      /* to send: gap_pin_code_negative */
} reply_state_t;

typedef struct {
    reply_state_t state;
    bool deferred_logged;
    bd_addr_t addr;
} pending_reply_t;

static bt_backend_io_cap_t s_io_cap;
static bool s_pairing_allowed;

static pending_reply_t s_replies[MAX_PENDING_REPLIES];

static struct {
    bool valid;
    bd_addr_t addr;
    uint8_t io_cap;
} s_remote_io;

static struct {
    bool active;
    bd_addr_t addr;
    uint32_t since_ms;
} s_report; /* pairing succeeded, waiting for the link key notification */

/* ------------------------------------------------------------------------------------------ */

void bt_bonding_init(const bt_backend_config_t *cfg)
{
    s_io_cap = cfg->io_capability;
    s_pairing_allowed = false;

    gap_ssp_set_enable(1);
    gap_ssp_set_io_capability((int)s_io_cap);
    /* Request MITM protection when it is achievable on our side (numeric comparison needs a
     * yes/no input): a peer with a display then shows the number to compare. With a
     * NoInputNoOutput peer the controllers fall back to Just Works; at security level 2 that
     * key is still accepted. */
    bool request_mitm = cfg->require_mitm || s_io_cap == BT_BACKEND_IO_CAP_DISPLAY_YES_NO;
    gap_ssp_set_authentication_requirement(request_mitm ? SSP_IO_AUTHREQ_MITM_PROTECTION_REQUIRED_GENERAL_BONDING
                                                        : SSP_IO_AUTHREQ_MITM_PROTECTION_NOT_REQUIRED_GENERAL_BONDING);
    gap_ssp_set_auto_accept(0);
    /* Bondable stays on: the gate above decides who may pair; gap_set_bondable_mode(0) would
     * not reject general bonding, it would only skip storing the key (hci.c:4952). */
    gap_set_bondable_mode(1);
    /* RFCOMM services (and outgoing RFCOMM) require an authenticated + encrypted link:
     * LEVEL_2 = SSP (any association model) + encryption; LEVEL_3 additionally MITM. */
    gap_set_security_level(cfg->require_mitm ? LEVEL_3 : LEVEL_2);

    ESP_LOGI(TAG, "SSP: io capability %d, MITM %s, security level %d", (int)s_io_cap,
             request_mitm ? "requested" : "not requested", cfg->require_mitm ? 3 : 2);
}

/* ------------------------------------------------------------------------------------------ */

static bool io_cap_has_display(uint8_t io_cap)
{
    return io_cap == SSP_IO_CAPABILITY_DISPLAY_ONLY || io_cap == SSP_IO_CAPABILITY_DISPLAY_YES_NO ||
           io_cap == IO_CAP_KEYBOARD_DISPLAY;
}

/* SHOW_NUMERIC (BRIDGE_PROTOCOL.md 6.4): the peer also shows the six digits, so comparing them
 * is meaningful. False for Just Works (no display on one side, or display-only on both). */
static bool show_numeric_for(const bd_addr_t addr)
{
    if (!s_remote_io.valid || memcmp(s_remote_io.addr, addr, 6) != 0) {
        return false;
    }
    uint8_t local = (uint8_t)s_io_cap;
    uint8_t remote = s_remote_io.io_cap;
    if (!io_cap_has_display(local) || !io_cap_has_display(remote)) {
        return false;
    }
    if (local == SSP_IO_CAPABILITY_DISPLAY_ONLY && remote == SSP_IO_CAPABILITY_DISPLAY_ONLY) {
        return false;
    }
    return true;
}

static bool db_has_key(const bd_addr_t addr, const uint8_t *key_or_null)
{
    bd_addr_t a;
    link_key_t key;
    link_key_type_t type;
    memcpy(a, addr, 6);
    if (!gap_get_link_key_for_bd_addr(a, key, &type)) {
        return false;
    }
    bool match = (key_or_null == NULL) || (memcmp(key, key_or_null, 16) == 0);
    memset(key, 0, sizeof(key));
    return match;
}

static void report(const bd_addr_t addr, uint8_t status, bool bonded)
{
    if (status == ERROR_CODE_SUCCESS) {
        ESP_LOGI(TAG, "pairing with %s complete, link key %s", bd_addr_to_str(addr),
                 bonded ? "stored" : "NOT stored");
    } else {
        ESP_LOGW(TAG, "pairing with %s failed, status 0x%02x", bd_addr_to_str(addr), status);
    }
    if (bt_cb()->on_pairing_complete) {
        bt_cb()->on_pairing_complete(addr, status, bonded);
    }
}

static void flush_report(bool bonded)
{
    if (!s_report.active) {
        return;
    }
    s_report.active = false;
    report(s_report.addr, ERROR_CODE_SUCCESS, bonded);
}

/* ------------------------------------------------------------------------------------------ */
/* Pending replies                                                                            */

static const char *reply_name(reply_state_t st)
{
    switch (st) {
    case REPLY_CONFIRM_ACCEPT: return "confirmation";
    case REPLY_CONFIRM_REJECT: return "confirmation negative";
    case REPLY_PASSKEY_REJECT: return "passkey negative";
    case REPLY_PIN_REJECT: return "PIN negative";
    default: return "?";
    }
}

static pending_reply_t *reply_find(const bd_addr_t addr)
{
    for (int i = 0; i < MAX_PENDING_REPLIES; i++) {
        if (s_replies[i].state != REPLY_NONE && memcmp(s_replies[i].addr, addr, 6) == 0) {
            return &s_replies[i];
        }
    }
    return NULL;
}

/* The entry of addr (a newer request of the same peer supersedes the older one), else a free one. */
static pending_reply_t *reply_alloc(const bd_addr_t addr)
{
    pending_reply_t *r = reply_find(addr);
    for (int i = 0; i < MAX_PENDING_REPLIES && r == NULL; i++) {
        if (s_replies[i].state == REPLY_NONE) {
            r = &s_replies[i];
        }
    }
    if (r != NULL) {
        memset(r, 0, sizeof(*r));
        memcpy(r->addr, addr, 6);
    }
    return r;
}

static void reply_drop_addr(const bd_addr_t addr)
{
    pending_reply_t *r = reply_find(addr);
    if (r != NULL) {
        if (r->state != REPLY_AWAIT_USER) {
            ESP_LOGW(TAG, "%s reply to %s dropped: pairing ended or link gone before it could be sent",
                     reply_name(r->state), bd_addr_to_str(addr));
        }
        r->state = REPLY_NONE;
    }
}

static int send_reply(reply_state_t st, const bd_addr_t addr)
{
    bd_addr_t a;
    memcpy(a, addr, 6); /* gap_pin_code_negative() takes a non-const address */
    switch (st) {
    case REPLY_CONFIRM_ACCEPT: return gap_ssp_confirmation_response(a);
    case REPLY_CONFIRM_REJECT: return gap_ssp_confirmation_negative(a);
    case REPLY_PASSKEY_REJECT: return gap_ssp_passkey_negative(a);
    case REPLY_PIN_REJECT: return gap_pin_code_negative(a);
    default: return ERROR_CODE_SUCCESS;
    }
}

/* Hand the reply of r to BTstack. Stays pending (retried from bt_bonding_tick) while BTstack
 * is still busy with a previous reply; anything else ends the entry. */
static void reply_try_send(pending_reply_t *r)
{
    reply_state_t st = r->state;
    if (st == REPLY_NONE || st == REPLY_AWAIT_USER) {
        return;
    }
    bd_addr_t addr;
    memcpy(addr, r->addr, 6);
    /* hci_run() inside may emit events synchronously (GAP_EVENT_PAIRING_COMPLETE), which can
     * end this entry; only finish it below if it is still the same one. */
    int status = send_reply(st, addr);
    bool same = r->state == st && memcmp(r->addr, addr, 6) == 0;
    if (status == ERROR_CODE_COMMAND_DISALLOWED) {
        if (same && !r->deferred_logged) {
            r->deferred_logged = true;
            ESP_LOGI(TAG, "%s reply to %s deferred: previous pairing reply still in progress",
                     reply_name(st), bd_addr_to_str(addr));
        }
        return;
    }
    if (status != ERROR_CODE_SUCCESS) {
        ESP_LOGE(TAG, "%s reply to %s failed: 0x%02x", reply_name(st), bd_addr_to_str(addr), status);
    } else if (same && r->deferred_logged) {
        ESP_LOGI(TAG, "%s reply to %s sent", reply_name(st), bd_addr_to_str(addr));
    }
    if (same) {
        r->state = REPLY_NONE;
    }
}

/* Queue a reply to send now or, if BTstack is busy, from the tick. */
static void reply_queue(const bd_addr_t addr, reply_state_t st)
{
    pending_reply_t *r = reply_alloc(addr);
    if (r == NULL) {
        /* more simultaneous pairings than ACLs: try once, cannot retry */
        int status = send_reply(st, addr);
        if (status != ERROR_CODE_SUCCESS) {
            ESP_LOGE(TAG, "%s reply to %s dropped (0x%02x): too many pending pairing replies",
                     reply_name(st), bd_addr_to_str(addr), status);
        }
        return;
    }
    r->state = st;
    reply_try_send(r);
}

/* ------------------------------------------------------------------------------------------ */

static void handle_io_capability_request(const uint8_t *packet)
{
    bd_addr_t addr;
    hci_event_io_capability_request_get_bd_addr(packet, addr);
    bool bonded = db_has_key(addr, NULL);
    bool target = bt_rfcomm_is_pairing_target(addr);
    const char *why = NULL;
    if (s_pairing_allowed) {
        why = "pairing allowed";
    } else if (target && !bonded) {
        why = "unbonded target of host-initiated connect";
    }
    if (why != NULL) {
        uint8_t status = gap_ssp_io_capabilities_response(addr);
        ESP_LOGI(TAG, "pairing request %s: accepted (%s%s)", bd_addr_to_str(addr), why,
                 bonded ? ", replaces the stored bond" : "");
        if (status != ERROR_CODE_SUCCESS) {
            ESP_LOGE(TAG, "gap_ssp_io_capabilities_response: 0x%02x", status);
        }
        return;
    }
    if (bonded) {
        /* A real bonded peer would have authenticated with the stored key. */
        ESP_LOGW(TAG, "pairing request %s: rejected - this address is bonded but asks to pair again "
                      "(the device lost or rejected the stored link key, or another device is using its "
                      "address). To re-pair it, delete its bond (DELETE_BOND) or turn pairing mode on, "
                      "then connect again.%s",
                 bd_addr_to_str(addr), target ? " Pairing is not granted to a bonded connect target." : "");
    } else {
        ESP_LOGW(TAG, "pairing request %s: rejected - pairing mode is off and the device is not the target "
                      "of a host-initiated connect. Turn pairing mode on to pair it.",
                 bd_addr_to_str(addr));
    }
    uint8_t status = gap_ssp_io_capabilities_negative(addr);
    if (status != ERROR_CODE_SUCCESS) {
        ESP_LOGE(TAG, "gap_ssp_io_capabilities_negative: 0x%02x", status);
    }
}

static void handle_user_confirmation_request(const uint8_t *packet)
{
    bd_addr_t addr;
    hci_event_user_confirmation_request_get_bd_addr(packet, addr);
    uint32_t numeric = hci_event_user_confirmation_request_get_numeric_value(packet);
    bool show = show_numeric_for(addr);
    ESP_LOGI(TAG, "confirm pairing with %s: %06lu (%s)", bd_addr_to_str(addr), (unsigned long)numeric,
             show ? "numeric comparison" : "just works");
    if (bt_cb()->on_pairing_confirm == NULL) {
        reply_queue(addr, REPLY_CONFIRM_REJECT);
        return;
    }
    pending_reply_t *r = reply_alloc(addr);
    if (r == NULL) {
        ESP_LOGW(TAG, "too many pending pairing confirmations, rejecting %s", bd_addr_to_str(addr));
        reply_queue(addr, REPLY_CONFIRM_REJECT);
        return;
    }
    r->state = REPLY_AWAIT_USER;
    /* may call bt_port_pairing_reply() synchronously */
    bt_cb()->on_pairing_confirm(addr, numeric, show);
}

static void handle_pairing_complete(const uint8_t *packet)
{
    bd_addr_t addr;
    gap_event_pairing_complete_get_bd_addr(packet, addr);
    uint8_t status = gap_event_pairing_complete_get_status(packet);
    reply_drop_addr(addr);
    if (s_report.active && memcmp(s_report.addr, addr, 6) != 0) {
        flush_report(false); /* stale report of another peer */
    }
    if (status != ERROR_CODE_SUCCESS) {
        if (s_report.active) {
            s_report.active = false; /* same peer: superseded by this result */
        }
        report(addr, status, false);
        return;
    }
    s_report.active = true;
    memcpy(s_report.addr, addr, 6);
    s_report.since_ms = bt_port_now_ms();
}

static void handle_link_key_notification(const uint8_t *packet)
{
    bd_addr_t addr;
    /* Link Key Notification: BD_ADDR (6), Link_Key (16), Key_Type (1); BTstack reads the
     * address with the link key request accessor as well (hci.c:4931). */
    hci_event_link_key_request_get_bd_addr(packet, addr);
    const uint8_t *key = &packet[8];
    uint8_t type = packet[24];
    if (s_report.active && memcmp(s_report.addr, addr, 6) == 0) {
        s_report.active = false;
        report(addr, ERROR_CODE_SUCCESS, db_has_key(addr, key));
    } else {
        ESP_LOGI(TAG, "link key update for %s, type %u, stored %d", bd_addr_to_str(addr), type,
                 db_has_key(addr, key) ? 1 : 0);
    }
}

void bt_bonding_handle_event(uint8_t *packet, uint16_t size)
{
    bd_addr_t addr;
    switch (hci_event_packet_get_type(packet)) {
    case HCI_EVENT_IO_CAPABILITY_REQUEST:
        if (size >= 8) {
            handle_io_capability_request(packet);
        }
        break;
    case HCI_EVENT_IO_CAPABILITY_RESPONSE:
        if (size >= 11) {
            hci_event_io_capability_response_get_bd_addr(packet, s_remote_io.addr);
            s_remote_io.io_cap = hci_event_io_capability_response_get_io_capability(packet);
            s_remote_io.valid = true;
            ESP_LOGD(TAG, "peer io capability %u, auth req 0x%02x", s_remote_io.io_cap,
                     hci_event_io_capability_response_get_authentication_requirements(packet));
        }
        break;
    case HCI_EVENT_USER_CONFIRMATION_REQUEST:
        if (size >= 12) {
            handle_user_confirmation_request(packet);
        }
        break;
    case HCI_EVENT_USER_PASSKEY_REQUEST:
        if (size >= 8) {
            /* only possible with a keyboard IO capability, which we never announce */
            hci_event_user_passkey_request_get_bd_addr(packet, addr);
            ESP_LOGW(TAG, "passkey entry requested by %s - not supported, rejecting", bd_addr_to_str(addr));
            reply_queue(addr, REPLY_PASSKEY_REJECT);
        }
        break;
    case HCI_EVENT_USER_PASSKEY_NOTIFICATION:
        if (size >= 12) {
            /* Peer is keyboard-only: the user must type this passkey on the peer. bt_port.h has
             * no event for it, so it is only logged. */
            hci_event_user_passkey_notification_get_bd_addr(packet, addr);
            ESP_LOGW(TAG, "enter passkey %06lu on %s",
                     (unsigned long)hci_event_user_passkey_notification_get_numeric_value(packet),
                     bd_addr_to_str(addr));
        }
        break;
    case HCI_EVENT_PIN_CODE_REQUEST:
        if (size >= 8) {
            hci_event_pin_code_request_get_bd_addr(packet, addr);
            ESP_LOGW(TAG, "legacy PIN pairing requested by %s - rejected", bd_addr_to_str(addr));
            reply_queue(addr, REPLY_PIN_REJECT);
        }
        break;
    case GAP_EVENT_PAIRING_STARTED:
        if (size >= 12) {
            gap_event_pairing_started_get_bd_addr(packet, addr);
            ESP_LOGI(TAG, "pairing started with %s (ssp %u, initiator %u)", bd_addr_to_str(addr),
                     gap_event_pairing_started_get_ssp(packet), gap_event_pairing_started_get_initiator(packet));
        }
        break;
    case GAP_EVENT_PAIRING_COMPLETE:
        if (size >= 11) {
            handle_pairing_complete(packet);
        }
        break;
    case HCI_EVENT_LINK_KEY_NOTIFICATION:
        if (size >= 25) {
            handle_link_key_notification(packet);
        }
        break;
    case HCI_EVENT_DISCONNECTION_COMPLETE:
        if (size >= 6 && hci_event_disconnection_complete_get_status(packet) == ERROR_CODE_SUCCESS &&
            bt_gap_addr_for_handle(hci_event_disconnection_complete_get_connection_handle(packet), addr)) {
            if (s_report.active && memcmp(s_report.addr, addr, 6) == 0) {
                flush_report(false);
            }
            reply_drop_addr(addr);
        }
        break;
    default:
        break;
    }
}

void bt_bonding_tick(uint32_t now_ms)
{
    if (s_report.active && (uint32_t)(now_ms - s_report.since_ms) >= LINK_KEY_WAIT_MS) {
        ESP_LOGW(TAG, "no link key notification after pairing with %s", bd_addr_to_str(s_report.addr));
        flush_report(false);
    }
    /* Retry replies BTstack refused with COMMAND_DISALLOWED. Bounded: the entry ends when BTstack
     * takes the reply, on GAP_EVENT_PAIRING_COMPLETE (the controller times out a pairing that
     * gets no reply) or when the ACL is gone. */
    for (int i = 0; i < MAX_PENDING_REPLIES; i++) {
        pending_reply_t *r = &s_replies[i];
        if (r->state == REPLY_NONE || r->state == REPLY_AWAIT_USER) {
            continue;
        }
        if (!bt_gap_acl_exists(r->addr)) {
            reply_drop_addr(r->addr);
            continue;
        }
        reply_try_send(r);
    }
}

/* ------------------------------------------------------------------------------------------ */
/* bt_port                                                                                    */

void bt_port_set_pairing_allowed(bool allowed)
{
    if (allowed != s_pairing_allowed) {
        ESP_LOGI(TAG, "pairing %s", allowed ? "allowed" : "not allowed");
    }
    s_pairing_allowed = allowed;
}

void bt_port_pairing_reply(const uint8_t addr[6], bool accept)
{
    pending_reply_t *r = reply_find(addr);
    if (r == NULL || r->state != REPLY_AWAIT_USER) {
        ESP_LOGW(TAG, "pairing reply for %s: no confirmation pending", bd_addr_to_str(addr));
        return;
    }
    ESP_LOGI(TAG, "pairing with %s %s by user", bd_addr_to_str(addr), accept ? "confirmed" : "rejected");
    r->state = accept ? REPLY_CONFIRM_ACCEPT : REPLY_CONFIRM_REJECT;
    r->deferred_logged = false;
    reply_try_send(r); /* COMMAND_DISALLOWED -> retried from bt_bonding_tick() */
}

/* Bond list / delete / clear through the public link key iterator API. The port's TLV link
 * key DB (btstack_link_key_db_tlv.c) keeps NVM_NUM_LINK_KEYS entries in NVS. */

int bt_port_bond_count(void)
{
    return bt_port_bond_list(NULL, 0x7fff);
}

int bt_port_bond_list(bt_port_bond_t *out, int max)
{
    if (!bt_is_initialized() || max <= 0) {
        return 0;
    }
    btstack_link_key_iterator_t it;
    if (!gap_link_key_iterator_init(&it)) {
        return 0;
    }
    bd_addr_t addr;
    link_key_t key;
    link_key_type_t type;
    int n = 0;
    while (n < max && gap_link_key_iterator_get_next(&it, addr, key, &type)) {
        if (out != NULL) {
            memcpy(out[n].addr, addr, 6);
            out[n].link_key_type = (uint8_t)type;
        }
        n++;
    }
    gap_link_key_iterator_done(&it);
    memset(key, 0, sizeof(key));
    return n;
}

bool bt_port_bond_delete(const uint8_t addr[6])
{
    if (!bt_is_initialized()) {
        return false;
    }
    bd_addr_t a;
    memcpy(a, addr, 6);
    if (!db_has_key(a, NULL)) {
        return false;
    }
    /* also invalidates the key cached in an active connection (hci.c:569-579) */
    gap_drop_link_key_for_bd_addr(a);
    ESP_LOGI(TAG, "bond %s deleted", bd_addr_to_str(a));
    return true;
}

void bt_port_bond_clear(void)
{
    if (!bt_is_initialized()) {
        return;
    }
    gap_delete_all_link_keys();
    ESP_LOGI(TAG, "all bonds deleted");
}
