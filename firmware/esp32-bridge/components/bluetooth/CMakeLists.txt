# BTstack implementation of bt_port.h (Bluetooth Classic: GAP, SSP/bonding, SDP, RFCOMM) and of
# bt_le_port.h (optional BLE carrier).
#
# Requirements:
#   bridge_core - bt_port.h, the contract implemented here. PRIV: the public headers of this
#                 component (bt_backend.h, bt_sdp.h) do not include it. bridge_core does not
#                 require this component back (no cycle); its "-u bt_port_*" link options make
#                 the linker take the definitions from this component's archive.
#   btstack     - the Bluetooth host stack (out-of-tree BTstack ESP32 port).
#   esp_timer   - monotonic clock for bt_port_now_ms().
idf_component_register(
    SRCS
        "src/bt_controller.c"
        "src/bt_gap.c"
        "src/bt_bonding.c"
        "src/bt_sdp.c"
        "src/bt_rfcomm.c"
        "src/bt_page.c"      # outgoing page with a cached clock offset; connect timing logs
        "src/bt_profiles.c"
        "src/bt_inquiry.c"
        "src/bt_le.c"        # optional BLE carrier (bt_le_port.h); no-op stubs without CONFIG_BRIDGE_BLE_ENABLE
        "src/le_rx_acct.c"   # LE CBM receive credit accounting from raw HCI ACL (pure C, host-tested)
    INCLUDE_DIRS "include"
    PRIV_INCLUDE_DIRS "src"
    PRIV_REQUIRES bridge_core btstack esp_timer)

# This project's own sources are held to -Wall -Wextra (ESP-IDF disables
# -Wunused-parameter and -Wsign-compare globally; re-enable them here).
target_compile_options(${COMPONENT_LIB} PRIVATE -Wall -Wextra -Wunused-parameter -Wsign-compare)
