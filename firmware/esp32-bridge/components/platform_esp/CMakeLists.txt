# platform_esp - ESP-IDF implementation of bridge_core's bridge_platform.h (bplat_*), plus the
# access-token handling (NVS) and the one-time eventfd VFS registration (include/platform_esp.h).
#
# Requirements:
#   bridge_core  - bridge_platform.h (the contract implemented here). PRIV: the public header
#                  platform_esp.h does not include it. bridge_core must not require this
#                  component back; its "-u bplat_*" link options resolve the symbols.
#   vfs          - esp_vfs_eventfd.h (wake fd usable with select() together with lwIP sockets).
#   esp_timer    - esp_timer_get_time() for the 64-bit monotonic clock.
#   mbedtls      - HMAC-SHA256 (mbedtls_md_hmac), mbedtls_platform_zeroize, ChaCha20-Poly1305 (platform_aead.c).
#   nvs_flash    - persistent access token.
#   network      - wifi_manager_get_rssi() / wifi_manager_get_state().
#   bootloader_support - bootloader_random_enable() / _disable(): entropy source for the token
#                  generation without the RF subsystem.
#   bt           - esp_bt_controller_get_status() (is the RF running, i.e. is the RNG a true RNG).
#   esp_driver_gpio - pairing button and LED (platform_pairing.c, CONFIG_BRIDGE_PAIRING_ENABLE).
#   network      - also bridge_mdns_set_pairing_open() (mDNS TXT "pair").
# freertos, log, esp_hw_support (esp_fill_random), esp_system (heap statistics) are common
# requirements of every component.
idf_component_register(
    SRCS
        "platform_aead.c"
        "platform_esp.c"
        "platform_pairing.c"
        "platform_token.c"
    INCLUDE_DIRS "include"
    REQUIRES esp_common
    PRIV_REQUIRES bridge_core vfs esp_timer mbedtls nvs_flash network bootloader_support bt esp_driver_gpio)

# Same warning policy as the project's other components (ESP-IDF disables -Wunused-parameter
# and -Wsign-compare globally; re-enable them here).
target_compile_options(${COMPONENT_LIB} PRIVATE -Wall -Wextra -Wunused-parameter -Wsign-compare)
