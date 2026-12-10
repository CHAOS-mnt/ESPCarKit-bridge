# bridge_core - platform-independent core of the bridge (protocol, buffers,
# session state machine, TCP and BLE transports).  No ESP-IDF / BTstack headers are
# used by these sources; the same files are compiled for Linux by
# tests/host/Makefile.
#
# Requirements:
#   PRIV_REQUIRES lwip  - <sys/socket.h>, <netinet/in.h>, <arpa/inet.h> and the
#                         socket functions come from lwIP (which itself pulls in
#                         vfs for select()/fcntl()/close() on sockets and the
#                         eventfd used as wake fd).  Only the .c files need them,
#                         hence PRIV.  newlib is a common requirement.
#
# bt_port.h, bt_le_port.h and bridge_platform.h are *implemented* by other components
# (components/bluetooth and components/platform_esp).  Those components
# REQUIRE bridge_core for the headers, so bridge_core must not REQUIRE them
# back (that would make a cycle).  Because bridge_core is the one calling the
# functions, the archive order on the link line could leave them unresolved;
# the "-u <symbol>" options below make the linker pull the definitions from
# wherever they are, independent of order (ESP-IDF build-system guide,
# "Circular Dependencies / Advanced Workaround: Undefined Symbols").
idf_component_register(
    SRCS
        "src/ble_transport.c"
        "src/bplat_pairing_weak.c"
        "src/bridge.c"
        "src/bridge_enc.c"
        "src/bridge_pairing.c"
        "src/bridge_manager.c"
        "src/bridge_proto.c"
        "src/frame_queue.c"
        "src/host_session.c"
        "src/tcp_transport.c"
    INCLUDE_DIRS "include"
    PRIV_INCLUDE_DIRS "src"
    PRIV_REQUIRES lwip)

set(bridge_core_external_symbols
    # bt_port.h
    bt_port_set_callbacks
    bt_port_get_state
    bt_port_get_local_addr
    bt_port_get_local_name
    bt_port_get_server_channel
    bt_port_now_ms
    bt_port_set_discoverable
    bt_port_set_connectable
    bt_port_set_pairing_allowed
    bt_port_pairing_reply
    bt_port_acl_disconnect
    bt_port_bond_count
    bt_port_bond_list
    bt_port_bond_delete
    bt_port_bond_clear
    bt_port_rfcomm_connect
    bt_port_rfcomm_disconnect
    bt_port_rfcomm_grant_credits
    bt_port_rfcomm_request_send
    bt_port_rfcomm_send
    bt_port_inquiry_start
    bt_port_inquiry_stop
    bt_port_post
    # bt_le_port.h (ble_transport.c)
    bt_le_port_start
    bt_le_port_set_rx_space
    bt_le_port_request_send
    bt_le_port_send
    bt_le_port_close
    bt_le_port_abort
    # bridge_platform.h
    bplat_mutex_create
    bplat_mutex_lock
    bplat_mutex_unlock
    bplat_wake_create
    bplat_wake_signal
    bplat_wake_drain
    bplat_now_ms
    bplat_sleep_ms
    bplat_random
    bplat_hmac_sha256
    bplat_chachapoly_seal
    bplat_chachapoly_open
    bplat_log
    bplat_free_heap
    bplat_min_free_heap
    bplat_wifi_rssi
    bplat_thread_start)
# Deliberately NOT listed: the pairing hooks (bplat_pairing_available,
# bplat_x25519_start, bplat_pairing_store, bplat_pairing_state_changed).
# bridge_core has weak defaults for them (src/bplat_pairing_weak.c), and "-u"
# could pull those instead of a platform's strong definitions; a platform that
# implements them puts them into an object that is linked anyway (see
# bridge_platform.h).

foreach(sym ${bridge_core_external_symbols})
    target_link_libraries(${COMPONENT_LIB} INTERFACE "-u ${sym}")
endforeach()
