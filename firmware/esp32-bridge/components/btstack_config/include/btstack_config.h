/*
 * btstack_config.h for the ESP32 Bluetooth Classic Bridge.
 *
 * Overrides the default port/esp32/components/btstack_config of BTstack: project components take
 * precedence over EXTRA_COMPONENT_DIRS in ESP-IDF, so this file is the one every BTstack source
 * file includes.
 *
 * Verified against BTstack commit 80847419689c627717684551d3dde0e8c47299cf.
 */

#ifndef BTSTACK_CONFIG_H
#define BTSTACK_CONFIG_H

#include "sdkconfig.h"

/* ------------------------------------------------------------------------------------------
 * Port related features (as in the port default, minus stdin / UART / audio, which we don't use)
 * ------------------------------------------------------------------------------------------ */
#define HAVE_ASSERT
#define HAVE_EMBEDDED_TIME_MS
#define HAVE_FREERTOS_INCLUDE_PREFIX
#define HAVE_FREERTOS_TASK_NOTIFICATIONS
/* BTstack allocates its connection / channel / service structs with malloc (port default). This
 * happens per connection setup, never per data packet. */
#define HAVE_MALLOC

/* ------------------------------------------------------------------------------------------
 * Logging (compile-time switches inside BTstack; output goes through printf)
 * ------------------------------------------------------------------------------------------ */
#define ENABLE_LOG_ERROR
#if defined(CONFIG_BRIDGE_BTSTACK_LOG_INFO) && CONFIG_BRIDGE_BTSTACK_LOG_INFO
#define ENABLE_LOG_INFO
#endif
#define ENABLE_PRINTF_HEXDUMP

/* ------------------------------------------------------------------------------------------
 * Bluetooth Classic
 *
 * The ESP32 controller runs in dual mode (CONFIG_BTDM_CTRL_MODE_BTDM) because the port's
 * components/btstack/CMakeLists.txt only compiles src/classic when that option is set.
 * ------------------------------------------------------------------------------------------ */
#define ENABLE_CLASSIC

/* The application answers HCI_EVENT_IO_CAPABILITY_REQUEST itself (gap_ssp_io_capabilities_response
 * / _negative): this is the pairing gate (bt_bonding.c). gap_set_bondable_mode(0) would not
 * reject SSP general bonding. */
#define ENABLE_EXPLICIT_IO_CAPABILITIES_REPLY

/* Page scan is controlled only by the application (bt_port_set_connectable). Without this,
 * l2cap_init() turns page scan off and l2cap_register_service() turns it on (l2cap.c:1074-1077,
 * 5357-5380). */
#define ENABLE_EXPLICIT_CONNECTABLE_MODE_CONTROL

/* Number of link keys kept by the TLV link key DB (NVS namespace "BTstack"). The least
 * recently stored entry is replaced when the DB is full (btstack_link_key_db_tlv.c:119-180). */
#define NVM_NUM_LINK_KEYS 16

/* ------------------------------------------------------------------------------------------
 * BLE: minimal configuration required to COMPILE the port. Without CONFIG_BRIDGE_BLE_ENABLE the
 * Host never uses BLE; the optional BLE carrier is described after this block.
 *
 * Tried first without ENABLE_BLE (and without Mesh / LE Audio). That does not build without
 * modifying BTstack: port/esp32/components/btstack/CMakeLists.txt compiles every file in
 * src/ble, src/ble/gatt-service and src/mesh unconditionally (SRC_DIRS), and these need BLE
 * declarations that btstack_event.h / btstack_memory.h only provide with ENABLE_BLE /
 * ENABLE_MESH (e.g. gatt_event_* accessors in hids_host.c, btstack_memory_mesh_* in mesh.c).
 * Smallest set that compiles, found by iterating on the compiler errors:
 *   ENABLE_BLE                  - the gatt-service sources, att_db/att_server/gatt_client, sm.c,
 *                                 le_device_db_memory.c / le_device_db_tlv.c
 *   ENABLE_LE_PERIPHERAL        - sm.c: "#error ... neither ENABLE_LE_PERIPHERAL nor
 *                                 ENABLE_LE_CENTRAL defined" (one role is required; peripheral
 *                                 adds no extra controller commands to the init sequence,
 *                                 central would read the white list size, hci.c:2497-2520)
 *   NVM_NUM_DEVICE_DB_ENTRIES   - le_device_db_tlv.c #error if missing or 0
 *   MAX_NR_LE_DEVICE_DB_ENTRIES - le_device_db_memory.c #error if missing
 *   ENABLE_MESH, ENABLE_MESH_PROVISIONER, MAX_NR_MESH_... - the src/mesh sources
 *                                 (btstack_memory_mesh_..., pb_adv_create_link); these switches
 *                                 affect only the mesh sources and btstack_memory.c/h
 * Runtime effect: BTstack runs its LE init commands (LE Read Buffer Size, Write LE Host
 * Supported, LE Set Event Mask; hci.c:2430-2470) and the port configures an LE device DB in
 * the TLV. Nothing ever starts advertising or scanning (gap_advertisements_enable /
 * gap_start_scan are never called), sm_init() / att_server_init() / mesh_init() are never
 * called, so no LE connection can be established and the unused BLE / Mesh code is not
 * linked (all of this without CONFIG_BRIDGE_BLE_ENABLE; the carrier below calls sm_init() and
 * att_server_init()). Cross-transport key derivation stays off (ENABLE_CROSS_TRANSPORT_KEY_DERIVATION not
 * defined): the BR/EDR SMP fixed channel is not announced (l2cap.c:2089-2094) and SMP requests
 * on it are answered with "pairing not supported" (l2cap.c:5183-5188).
 * ENABLE_LE_SECURE_CONNECTIONS, LE data length extension, L2CAP LE credit-based mode, LE audio
 * and the GATT client/server features of the port default are not enabled.
 * ------------------------------------------------------------------------------------------ */
#define ENABLE_BLE
#define ENABLE_LE_PERIPHERAL
#define NVM_NUM_DEVICE_DB_ENTRIES   1
#define MAX_NR_LE_DEVICE_DB_ENTRIES 1
#define ENABLE_MESH
#define ENABLE_MESH_PROVISIONER
#define MAX_NR_MESH_SUBNETS           1
#define MAX_NR_MESH_TRANSPORT_KEYS    1
#define MAX_NR_MESH_VIRTUAL_ADDRESSES 1
#define MAX_NR_MESH_NETWORK_KEYS      (MAX_NR_MESH_SUBNETS + 1)

/* ------------------------------------------------------------------------------------------
 * Optional BLE carrier (CONFIG_BRIDGE_BLE_ENABLE, docs/BRIDGE_PROTOCOL.md section 14,
 * components/bluetooth/src/bt_le.c). Only with the option on - with it off the BTstack build is
 * exactly the one described above.
 *   ENABLE_L2CAP_LE_CREDIT_BASED_FLOW_CONTROL_MODE - l2cap_cbm_* API and the LE credit-based
 *     signalling (l2cap.c:2182-2235, 4721-4867, 5389-5705). Only l2cap.c tests this flag; the
 *     Classic paths are unchanged (L2CAP_USES_CHANNELS is already set by ENABLE_CLASSIC,
 *     l2cap.c:149-155; ECBM, the only credit-based mode on BR/EDR, stays off).
 * Deliberately NOT enabled:
 *   ENABLE_LE_DATA_LENGTH_EXTENSION - would add LE Read Maximum Data Length / Set Data Length
 *     commands to the init sequence and per connection (hci.c:2473-2485, 8420-8426); iOS as
 *     central requests a longer data length itself, which the controller answers without the
 *     host. Not needed for the low data rate of the bridge.
 *   ENABLE_LE_SECURE_CONNECTIONS - LE pairing is not supported by design (spec section 14.3).
 * sm_init() IS called with the carrier enabled (bt_le.c bt_le_init / sm_setup): att_server does
 * not answer any ATT request until the Security Manager has finished the peer identity lookup
 * (att_server.c:697-705 -> sm.c:5680-5700). SM is configured to refuse every pairing request
 * (no STK generation method accepted, no bonding, no LTK reconstruction).
 * ------------------------------------------------------------------------------------------ */
#if defined(CONFIG_BRIDGE_BLE_ENABLE) && CONFIG_BRIDGE_BLE_ENABLE
#define ENABLE_L2CAP_LE_CREDIT_BASED_FLOW_CONTROL_MODE
#endif

/* ------------------------------------------------------------------------------------------
 * Buffer sizes
 *
 * HCI_ACL_PAYLOAD_SIZE = 1021 = maximum payload of one 3-DH5 baseband packet.
 *   l2cap_max_mtu()        = HCI_ACL_PAYLOAD_SIZE - L2CAP_HEADER_SIZE(4) = 1017   (l2cap.c:1719)
 *   RFCOMM max frame size  = L2CAP MTU - 5 = 1012                                  (rfcomm.c:378,
 *                            rfcomm_max_frame_size_for_l2cap_mtu: addr + ctrl + 2-byte len + FCS)
 *   One full RFCOMM data frame: 4 (L2CAP) + 4 (RFCOMM header; data frames never carry a credit
 *   byte, rfcomm_send_uih_prepared, rfcomm.c:621-651) + 1012 + 1 (FCS) = 1021 bytes = one
 *   3-DH5 packet, and one HCI ACL packet if the controller's ACL buffer is >= 1021 bytes.
 *   A full frame also stays below the 1024-byte DATA payload limit of the Bridge Protocol.
 * The port default (1691 + 4, sized for BNEP/PAN) would only waste RAM here.
 * ------------------------------------------------------------------------------------------ */
#define HCI_ACL_PAYLOAD_SIZE 1021

#if defined(CONFIG_BTSTACK_INTERNAL_BT)
/* HCI Controller-to-Host flow control, required for VHCI (as in the port default): the VHCI
 * transport stores incoming packets in a ring buffer sized from these values and drops packets
 * that do not fit (hci_transport_esp32_vhci.c:85-91, 134-163). The controller never sends more
 * than HCI_HOST_ACL_PACKET_NUM packets of at most HCI_HOST_ACL_PACKET_LEN bytes before the host
 * reports them completed.
 * - ACL packet length = HCI_ACL_PAYLOAD_SIZE: a larger value could let the controller send
 *   packets bigger than BTstack's incoming packet buffer.
 * - 10 packets (port default: 20 x 1024) keeps the ring buffer at about 10 KiB; RFCOMM credit
 *   flow control limits the data in flight well below that.
 * - SCO values as in the port default (SCO is never used; ~0.7 KiB). */
#define ENABLE_HCI_CONTROLLER_TO_HOST_FLOW_CONTROL
#define HCI_HOST_ACL_PACKET_LEN HCI_ACL_PAYLOAD_SIZE
#define HCI_HOST_ACL_PACKET_NUM 10
#define HCI_HOST_SCO_PACKET_LEN 60
#define HCI_HOST_SCO_PACKET_NUM 10

/* The VHCI transport copies every incoming packet INCLUDING its H4 packet-type byte into a
 * buffer of HCI_INCOMING_PACKET_BUFFER_SIZE bytes (hci_transport_esp32_vhci.c:94-95, 179-193),
 * but hci.h sizes that buffer for ACL header + payload only (hci.h:114-128); the generic H4
 * transport adds the type byte itself (hci_transport_h4.c:153). With HCI_HOST_ACL_PACKET_LEN ==
 * HCI_ACL_PAYLOAD_SIZE a maximum-size ACL packet from the controller would overflow the VHCI
 * receive buffer by one byte, so the byte is reserved here (hci.h allows the override). */
#define HCI_INCOMING_PACKET_BUFFER_SIZE (4 + HCI_ACL_PAYLOAD_SIZE + 1)
#endif

#endif /* BTSTACK_CONFIG_H */
