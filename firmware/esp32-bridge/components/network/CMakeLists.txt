# Wi-Fi station manager and optional mDNS advertisement.
# espressif/mdns is a managed component (idf_component.yml); it is only downloaded and linked
# when CONFIG_BRIDGE_MDNS_ENABLE is set (rule in idf_component.yml).
idf_component_register(
    SRCS "wifi_manager.c" "bridge_mdns.c"
    INCLUDE_DIRS "include"
    PRIV_REQUIRES esp_wifi esp_netif esp_event esp_timer)

target_compile_options(${COMPONENT_LIB} PRIVATE -Wall -Wextra -Wunused-parameter -Wsign-compare)
