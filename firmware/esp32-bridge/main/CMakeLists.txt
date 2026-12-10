# main - entry point, Kconfig -> typed configuration, the two application modes.
#
# Requirements:
#   bluetooth, network - public: app_config.h includes bt_backend.h and wifi_manager.h.
#   bridge_core        - bridge.h (bridge mode) and bt_port.h (echo test).
#   platform_esp       - eventfd registration and the access token (bridge mode).
# Both modes are compiled from the same requirement list; the sources select the mode with
# CONFIG_BRIDGE_APP_MODE_* (component requirements cannot depend on Kconfig values).
idf_component_register(
    SRCS
        "main.c"
        "app_config.c"
        "bridge_app.c"
        "echo_test.c"
    INCLUDE_DIRS "."
    REQUIRES bluetooth network
    PRIV_REQUIRES bridge_core platform_esp nvs_flash esp_app_format)

target_compile_options(${COMPONENT_LIB} PRIVATE -Wall -Wextra -Wunused-parameter -Wsign-compare)
