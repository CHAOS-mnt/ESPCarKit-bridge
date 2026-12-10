/*
 * bt_gap.c - local name, Class of Device, EIR, scan modes, ACL connection tracking.
 *
 * Role switch / link policy / supervision timeout stay at BTstack's defaults (hci.c:5727-5746):
 * nothing in the bridge's use case needs different values.
 *
 * ACL packet types (diagnostic knobs acl_allow_5slot / acl_allow_3mbps of bt_backend_config_t):
 *   when either is false, HCI Change Connection Packet Type (hci_change_connection_packet_type,
 *   format "H2" = handle, packet type; hci_cmd.c:434-436) is sent for every BR/EDR ACL after its
 *   successful Connection Complete, incoming or outgoing. hci_send_cmd() may only be used while
 *   hci_can_send_command_packet_now() is true (it returns COMMAND_DISALLOWED otherwise,
 *   hci.c:8852-8856); if the command slot is busy, the command is retried from a static BTstack
 *   timer of this module (bt_controller.c owns the shared tick) for at most PTYPE_GIVE_UP_MS.
 *   One pending handle is enough: the bridge serves one phone. The results are logged from
 *   HCI_EVENT_COMMAND_STATUS and HCI_EVENT_CONNECTION_PACKET_TYPE_CHANGED (0x1D); also
 *   HCI_EVENT_MAX_SLOTS_CHANGED (0x1B, btstack_defines.h:424/441). BTstack has no case for the
 *   latter two in its event_handler() and forwards every event it does not swallow
 *   (hci.c:5316-5323); the event mask enables them (hci.c:2244-2250).
 */
#include <string.h>

#include "esp_log.h"

#include "btstack_config.h" /* first: BTstack headers depend on ENABLE_CLASSIC etc. */
#include "bluetooth.h"
#include "bluetooth_data_types.h"
#include "btstack_defines.h"
#include "btstack_event.h"
#include "btstack_run_loop.h"
#include "btstack_util.h"
#include "gap.h"
#include "hci.h"
#include "hci_cmd.h"

#include "bt_internal.h"

#define TAG BT_TAG_GAP

#define EIR_LEN       240  /* EXTENDED_INQUIRY_RESPONSE_DATA_LEN; gap_set_extended_inquiry_response() reads 240 bytes */
#define MAX_ACL       4    /* >= CONFIG_BTDM_CTRL_BR_EDR_MAX_ACL_CONN (2 by default) */
#define MAX_INCOMING  2
#define LINK_TYPE_ACL 0x01 /* HCI link type in Connection Request / Complete */

#define PTYPE_RETRY_MS     20u   /* retry period while the HCI command slot is busy */
#define PTYPE_GIVE_UP_MS 5000u

typedef struct {
    bool used;
    uint16_t handle;
    bd_addr_t addr;
    bool outgoing;
} acl_entry_t;

typedef struct {
    bool used;
    bd_addr_t addr;
} incoming_entry_t;

/* gap_set_local_name() and gap_set_extended_inquiry_response() keep the pointers. */
static char s_name[BT_NAME_MAX + 1];
static char s_name_resolved[BT_NAME_MAX + 1];
static uint8_t s_eir[EIR_LEN];

static acl_entry_t s_acl[MAX_ACL];
static incoming_entry_t s_incoming[MAX_INCOMING];

static bool s_acl_allow_5slot = true;
static bool s_acl_allow_3mbps = true;

static struct {
    bool pending;              /* command still to be sent for 'handle' */
    uint16_t handle;
    uint32_t since_ms;
    bool timer_armed;
    bool sent;                 /* command sent, Command Status / Packet Type Changed expected */
    uint16_t sent_handle;
    uint16_t sent_mask;
} s_ptype;
static btstack_timer_source_t s_ptype_timer;

/* ------------------------------------------------------------------------------------------ */

bool bt_gap_init(const bt_backend_config_t *cfg)
{
    s_acl_allow_5slot = cfg->acl_allow_5slot;
    s_acl_allow_3mbps = cfg->acl_allow_3mbps;
    if (!s_acl_allow_5slot || !s_acl_allow_3mbps) {
        ESP_LOGW(TAG, "ACL packet types restricted (diagnostic): 5-slot %s, 3 Mb/s %s",
                 s_acl_allow_5slot ? "allowed" : "OFF", s_acl_allow_3mbps ? "allowed" : "OFF");
    }
    size_t len = strlen(cfg->local_name);
    if (len > BT_NAME_MAX) {
        ESP_LOGW(TAG, "Bluetooth name longer than %d bytes, truncated", BT_NAME_MAX);
        len = BT_NAME_MAX;
    }
    memcpy(s_name, cfg->local_name, len);
    s_name[len] = '\0';
    memcpy(s_name_resolved, s_name, len + 1);

    gap_set_local_name(s_name);
    gap_set_class_of_device(cfg->class_of_device);
    gap_discoverable_control(0);
    gap_connectable_control(cfg->connectable_at_boot ? 1 : 0);
    ESP_LOGI(TAG, "name \"%s\", CoD 0x%06lx, connectable %d", s_name,
             (unsigned long)cfg->class_of_device, cfg->connectable_at_boot ? 1 : 0);
    return true;
}

/* EIR: complete (or shortened) local name, complete lists of 16- and 128-bit service class
 * UUIDs of the registered profiles. Multi-octet values in EIR are little-endian. */
void bt_gap_update_eir(void)
{
    uint16_t uuid16[4];
    uint8_t uuid128[4][16];
    int n16 = bt_profiles_uuid16_list(uuid16, 4);
    int n128 = bt_profiles_uuid128_list(uuid128, 4);
    size_t pos = 0;

    memset(s_eir, 0, sizeof(s_eir));

    size_t uuid_bytes = (n16 > 0 ? 2u + 2u * (size_t)n16 : 0u) + (n128 > 0 ? 2u + 16u * (size_t)n128 : 0u);
    size_t name_room = sizeof(s_eir) - uuid_bytes - 2u;
    size_t name_len = strlen(s_name);
    uint8_t name_type = BLUETOOTH_DATA_TYPE_COMPLETE_LOCAL_NAME;
    if (name_len > name_room) {
        name_len = name_room;
        name_type = BLUETOOTH_DATA_TYPE_SHORTENED_LOCAL_NAME;
    }
    s_eir[pos++] = (uint8_t)(1u + name_len);
    s_eir[pos++] = name_type;
    memcpy(&s_eir[pos], s_name, name_len);
    pos += name_len;

    if (n16 > 0) {
        s_eir[pos++] = (uint8_t)(1 + 2 * n16);
        s_eir[pos++] = BLUETOOTH_DATA_TYPE_COMPLETE_LIST_OF_16_BIT_SERVICE_CLASS_UUIDS;
        for (int i = 0; i < n16; i++) {
            little_endian_store_16(s_eir, (uint16_t)pos, uuid16[i]);
            pos += 2;
        }
    }
    if (n128 > 0) {
        s_eir[pos++] = (uint8_t)(1 + 16 * n128);
        s_eir[pos++] = BLUETOOTH_DATA_TYPE_COMPLETE_LIST_OF_128_BIT_SERVICE_CLASS_UUIDS;
        for (int i = 0; i < n128; i++) {
            reverse_128(uuid128[i], &s_eir[pos]);
            pos += 16;
        }
    }
    gap_set_extended_inquiry_response(s_eir);
    ESP_LOGI(TAG, "EIR: name (%u bytes%s), %d x UUID16, %d x UUID128, %u of %u bytes used",
             (unsigned)name_len, name_type == BLUETOOTH_DATA_TYPE_SHORTENED_LOCAL_NAME ? ", shortened" : "",
             n16, n128, (unsigned)pos, (unsigned)sizeof(s_eir));
}

void bt_gap_on_working(void)
{
    bd_addr_t addr;
    gap_local_bd_addr(addr);
    size_t len = strlen(s_name);
    memcpy(s_name_resolved, s_name, len + 1);
    /* same expansion BTstack applies to the name it sends to the controller (hci.c:1827) */
    btstack_replace_bd_addr_placeholder((uint8_t *)s_name_resolved, (uint16_t)len, addr);
    ESP_LOGI(TAG, "local BD_ADDR %s, name \"%s\"", bd_addr_to_str(addr), s_name_resolved);
}

const char *bt_port_get_local_name(void)
{
    return s_name_resolved;
}

void bt_port_set_discoverable(bool enable)
{
    if (!bt_is_initialized()) {
        return;
    }
    ESP_LOGI(TAG, "discoverable %d", enable ? 1 : 0);
    gap_discoverable_control(enable ? 1 : 0);
}

void bt_port_set_connectable(bool enable)
{
    if (!bt_is_initialized()) {
        return;
    }
    ESP_LOGI(TAG, "connectable %d", enable ? 1 : 0);
    gap_connectable_control(enable ? 1 : 0);
}

/* ------------------------------------------------------------------------------------------ */
/* ACL tracking                                                                               */

static acl_entry_t *acl_by_handle(uint16_t handle)
{
    for (int i = 0; i < MAX_ACL; i++) {
        if (s_acl[i].used && s_acl[i].handle == handle) {
            return &s_acl[i];
        }
    }
    return NULL;
}

static acl_entry_t *acl_by_addr(const uint8_t addr[6])
{
    for (int i = 0; i < MAX_ACL; i++) {
        if (s_acl[i].used && memcmp(s_acl[i].addr, addr, 6) == 0) {
            return &s_acl[i];
        }
    }
    return NULL;
}

bool bt_gap_addr_for_handle(uint16_t con_handle, uint8_t addr[6])
{
    acl_entry_t *e = acl_by_handle(con_handle);
    if (e == NULL) {
        return false;
    }
    memcpy(addr, e->addr, 6);
    return true;
}

bool bt_gap_acl_exists(const uint8_t addr[6])
{
    return acl_by_addr(addr) != NULL;
}

/* ------------------------------------------------------------------------------------------ */
/* ACL packet types                                                                           */

/*
 * Packet_Type parameter of HCI Change Connection Packet Type (Core spec Vol 4, Part E, 7.1.14;
 * same encoding as HCI Create Connection). Bit values = ACL_PACKET_TYPES_* in BTstack's
 * bluetooth.h:427-446. The EDR bits have INVERTED meaning in this parameter; BTstack's own
 * mask is "set = may be used" for all types and flips the EDR bits with XOR 0x3306 when it
 * builds Create Connection (hci_usable_acl_packet_types(), hci.c:1481-1485).
 *
 *   bit  value   type   slots  rate     a SET bit in the HCI parameter means
 *    0   0x0001  -      -      -        reserved, 0
 *    1   0x0002  2-DH1  1      2 Mb/s   shall NOT be used
 *    2   0x0004  3-DH1  1      3 Mb/s   shall NOT be used
 *    3   0x0008  DM1    1      1 Mb/s   may be used
 *    4   0x0010  DH1    1      1 Mb/s   may be used
 *   5-7  0x00E0  -      -      -        reserved, 0
 *    8   0x0100  2-DH3  3      2 Mb/s   shall NOT be used
 *    9   0x0200  3-DH3  3      3 Mb/s   shall NOT be used
 *   10   0x0400  DM3    3      1 Mb/s   may be used
 *   11   0x0800  DH3    3      1 Mb/s   may be used
 *   12   0x1000  2-DH5  5      2 Mb/s   shall NOT be used
 *   13   0x2000  3-DH5  5      3 Mb/s   shall NOT be used
 *   14   0x4000  DM5    5      1 Mb/s   may be used
 *   15   0x8000  DH5    5      1 Mb/s   may be used
 *
 * supported: types the local controller/host can use at all, "set = may be used" encoding
 * (BTstack's usable types); the host shall not enable unsupported types. DM1/DH1 are always
 * enabled; the knobs never remove 2-DH1/2-DH3 or the 3-slot basic-rate types.
 * Pure function (no BTstack state).
 */
static uint16_t acl_packet_type_param(bool allow_5slot, bool allow_3mbps, uint16_t supported)
{
    const uint16_t edr = (uint16_t)(ACL_PACKET_TYPES_EDR2 | ACL_PACKET_TYPES_EDR3); /* 0x3306 */
    uint16_t may_use = (uint16_t)ACL_PACKET_TYPES_ALL;                              /* 0xFF1E */
    if (!allow_5slot) {
        may_use &= (uint16_t)~ACL_PACKET_TYPES_SLOTS5; /* DM5 DH5 2-DH5 3-DH5 */
    }
    if (!allow_3mbps) {
        may_use &= (uint16_t)~ACL_PACKET_TYPES_EDR3;   /* 3-DH1 3-DH3 3-DH5 */
    }
    may_use &= supported;
    may_use |= (uint16_t)(ACL_PACKET_TYPES_DM1 | ACL_PACKET_TYPES_DH1);
    return (uint16_t)(may_use ^ edr); /* EDR bits: set = shall NOT be used */
}

static void ptype_timer_handler(btstack_timer_source_t *ts);

static void ptype_arm_timer(void)
{
    if (s_ptype.timer_armed) {
        return;
    }
    s_ptype.timer_armed = true;
    btstack_run_loop_set_timer_handler(&s_ptype_timer, &ptype_timer_handler);
    btstack_run_loop_set_timer(&s_ptype_timer, PTYPE_RETRY_MS);
    btstack_run_loop_add_timer(&s_ptype_timer);
}

static void ptype_try_send(void)
{
    if (!s_ptype.pending) {
        return;
    }
    if ((uint32_t)(bt_port_now_ms() - s_ptype.since_ms) >= PTYPE_GIVE_UP_MS) {
        s_ptype.pending = false;
        ESP_LOGW(TAG, "ACL 0x%04x: Change Connection Packet Type not sent, HCI command slot busy for %u ms",
                 s_ptype.handle, (unsigned)PTYPE_GIVE_UP_MS);
        return;
    }
    if (!bt_is_working() || !hci_can_send_command_packet_now()) {
        ptype_arm_timer();
        return;
    }
    /* BTstack's usable types, back to "set = may be used" for every type */
    uint16_t supported = (uint16_t)(hci_usable_acl_packet_types() ^ (ACL_PACKET_TYPES_EDR2 | ACL_PACKET_TYPES_EDR3));
    uint16_t mask = acl_packet_type_param(s_acl_allow_5slot, s_acl_allow_3mbps, supported);
    uint8_t status = hci_send_cmd(&hci_change_connection_packet_type, s_ptype.handle, mask);
    if (status != ERROR_CODE_SUCCESS) {
        ESP_LOGW(TAG, "ACL 0x%04x: Change Connection Packet Type send failed 0x%02x, retrying", s_ptype.handle, status);
        ptype_arm_timer();
        return;
    }
    s_ptype.pending = false;
    s_ptype.sent = true;
    s_ptype.sent_handle = s_ptype.handle;
    s_ptype.sent_mask = mask;
    ESP_LOGI(TAG, "ACL 0x%04x: Change Connection Packet Type 0x%04x (5-slot %s, 3 Mb/s %s; supported 0x%04x)",
             s_ptype.handle, mask, s_acl_allow_5slot ? "allowed" : "off", s_acl_allow_3mbps ? "allowed" : "off",
             supported);
}

static void ptype_timer_handler(btstack_timer_source_t *ts)
{
    (void)ts;
    s_ptype.timer_armed = false;
    ptype_try_send();
}

static void ptype_on_acl_connected(uint16_t handle)
{
    if (s_acl_allow_5slot && s_acl_allow_3mbps) {
        return; /* controller default: all supported types */
    }
    if (s_ptype.pending && s_ptype.handle != handle) {
        ESP_LOGW(TAG, "ACL 0x%04x: Change Connection Packet Type superseded by ACL 0x%04x", s_ptype.handle, handle);
    }
    s_ptype.pending = true;
    s_ptype.handle = handle;
    s_ptype.since_ms = bt_port_now_ms();
    ptype_try_send();
}

static void ptype_on_acl_disconnected(uint16_t handle)
{
    if (s_ptype.pending && s_ptype.handle == handle) {
        s_ptype.pending = false; /* the timer, if armed, finds nothing to do */
    }
    if (s_ptype.sent && s_ptype.sent_handle == handle) {
        s_ptype.sent = false;
    }
}

static void ptype_handle_event(const uint8_t *packet, uint16_t size)
{
    switch (hci_event_packet_get_type(packet)) {
    case HCI_EVENT_COMMAND_STATUS:
        /* Change Connection Packet Type is answered with Command Status (no Command Complete) */
        if (size >= 6 && hci_event_command_status_get_command_opcode(packet) ==
                             HCI_OPCODE_HCI_CHANGE_CONNECTION_PACKET_TYPE) {
            uint8_t status = hci_event_command_status_get_status(packet);
            if (status != ERROR_CODE_SUCCESS) {
                ESP_LOGW(TAG, "ACL 0x%04x: Change Connection Packet Type 0x%04x rejected, status 0x%02x",
                         s_ptype.sent ? s_ptype.sent_handle : 0xFFFFu, s_ptype.sent_mask, status);
                s_ptype.sent = false;
            } else {
                ESP_LOGD(TAG, "Change Connection Packet Type: command status OK");
            }
        }
        break;
    case HCI_EVENT_CONNECTION_PACKET_TYPE_CHANGED:
        if (size >= 7) {
            uint8_t status = hci_event_connection_packet_type_changed_get_status(packet);
            uint16_t handle = hci_event_connection_packet_type_changed_get_handle(packet);
            uint16_t types = hci_event_connection_packet_type_changed_get_packet_types(packet);
            bool ours = s_ptype.sent && s_ptype.sent_handle == handle;
            if (status != ERROR_CODE_SUCCESS) {
                ESP_LOGW(TAG, "ACL 0x%04x: packet type change failed, status 0x%02x, packet types 0x%04x",
                         handle, status, types);
            } else {
                ESP_LOGI(TAG, "ACL 0x%04x: packet types now 0x%04x (requested 0x%04x)", handle, types,
                         ours ? s_ptype.sent_mask : 0u);
            }
            if (ours) {
                s_ptype.sent = false;
            }
        }
        break;
    case HCI_EVENT_MAX_SLOTS_CHANGED:
        if (size >= 5) {
            /* LMP max slots for baseband packets the LOCAL device transmits on this link */
            ESP_LOGI(TAG, "ACL 0x%04x: max slots for packets we send now %u",
                     hci_event_max_slots_changed_get_handle(packet),
                     hci_event_max_slots_changed_get_lmp_max_slots(packet));
        }
        break;
    default:
        break;
    }
}

/* ------------------------------------------------------------------------------------------ */

/* Direction: an incoming ACL is announced by HCI_EVENT_CONNECTION_REQUEST before the
 * Connection Complete event; an outgoing one (BTstack sent Create Connection) is not. */
static void remember_incoming(const bd_addr_t addr)
{
    static int s_next_overwrite;
    int slot = -1;
    for (int i = 0; i < MAX_INCOMING && slot < 0; i++) {
        if (s_incoming[i].used && memcmp(s_incoming[i].addr, addr, 6) == 0) {
            slot = i;
        }
    }
    for (int i = 0; i < MAX_INCOMING && slot < 0; i++) {
        if (!s_incoming[i].used) {
            slot = i;
        }
    }
    if (slot < 0) { /* all used (requests that never completed): overwrite round-robin */
        slot = s_next_overwrite;
        s_next_overwrite = (s_next_overwrite + 1) % MAX_INCOMING;
    }
    s_incoming[slot].used = true;
    memcpy(s_incoming[slot].addr, addr, 6);
}

static bool take_incoming(const bd_addr_t addr)
{
    for (int i = 0; i < MAX_INCOMING; i++) {
        if (s_incoming[i].used && memcmp(s_incoming[i].addr, addr, 6) == 0) {
            s_incoming[i].used = false;
            return true;
        }
    }
    return false;
}

static void handle_connection_complete(const uint8_t *packet)
{
    bd_addr_t addr;
    hci_event_connection_complete_get_bd_addr(packet, addr);
    if (hci_event_connection_complete_get_link_type(packet) != LINK_TYPE_ACL) {
        return;
    }
    bool outgoing = !take_incoming(addr);
    uint8_t status = hci_event_connection_complete_get_status(packet);
    if (status != ERROR_CODE_SUCCESS) {
        ESP_LOGW(TAG, "ACL %s %s failed, status 0x%02x", outgoing ? "to" : "from", bd_addr_to_str(addr), status);
        return;
    }
    uint16_t handle = hci_event_connection_complete_get_connection_handle(packet);
    acl_entry_t *e = acl_by_addr(addr);
    if (e == NULL) {
        for (int i = 0; i < MAX_ACL; i++) {
            if (!s_acl[i].used) {
                e = &s_acl[i];
                break;
            }
        }
    }
    if (e != NULL) {
        e->used = true;
        e->handle = handle;
        memcpy(e->addr, addr, 6);
        e->outgoing = outgoing;
    } else {
        ESP_LOGW(TAG, "ACL table full, %s not tracked", bd_addr_to_str(addr));
    }
    ESP_LOGI(TAG, "ACL connected %s (%s), handle 0x%04x", bd_addr_to_str(addr),
             outgoing ? "outgoing" : "incoming", handle);
    ptype_on_acl_connected(handle);
    if (bt_cb()->on_acl_connected) {
        bt_cb()->on_acl_connected(addr, outgoing);
    }
}

static void handle_disconnection_complete(const uint8_t *packet)
{
    if (hci_event_disconnection_complete_get_status(packet) != ERROR_CODE_SUCCESS) {
        return;
    }
    uint16_t handle = hci_event_disconnection_complete_get_connection_handle(packet);
    uint8_t reason = hci_event_disconnection_complete_get_reason(packet);
    ptype_on_acl_disconnected(handle);
    acl_entry_t *e = acl_by_handle(handle);
    if (e == NULL) {
        return; /* SCO or untracked */
    }
    bd_addr_t addr;
    memcpy(addr, e->addr, 6);
    e->used = false;
    ESP_LOGI(TAG, "ACL disconnected %s, reason 0x%02x", bd_addr_to_str(addr), reason);
    if (bt_cb()->on_acl_disconnected) {
        bt_cb()->on_acl_disconnected(addr, reason);
    }
}

void bt_gap_handle_event(uint8_t *packet, uint16_t size)
{
    ptype_handle_event(packet, size);
    switch (hci_event_packet_get_type(packet)) {
    case HCI_EVENT_CONNECTION_REQUEST:
        if (size >= 12 && hci_event_connection_request_get_link_type(packet) == LINK_TYPE_ACL) {
            bd_addr_t addr;
            hci_event_connection_request_get_bd_addr(packet, addr);
            remember_incoming(addr);
        }
        break;
    case HCI_EVENT_CONNECTION_COMPLETE:
        if (size >= 13) {
            handle_connection_complete(packet);
        }
        break;
    case HCI_EVENT_DISCONNECTION_COMPLETE:
        if (size >= 6) {
            handle_disconnection_complete(packet);
        }
        break;
    case BTSTACK_EVENT_SCAN_MODE_CHANGED:
        if (size >= 4) {
            ESP_LOGD(TAG, "scan mode: discoverable %u, connectable %u", packet[2], packet[3]);
        }
        break;
    default:
        break;
    }
}

int bt_port_acl_disconnect(const uint8_t addr[6])
{
    acl_entry_t *e = acl_by_addr(addr);
    if (e == NULL || !bt_is_working()) {
        return -1;
    }
    uint8_t status = gap_disconnect(e->handle);
    if (status != ERROR_CODE_SUCCESS) {
        ESP_LOGW(TAG, "gap_disconnect(0x%04x) failed: 0x%02x", e->handle, status);
        return -1;
    }
    ESP_LOGI(TAG, "disconnecting ACL %s", bd_addr_to_str(e->addr));
    return 0;
}
