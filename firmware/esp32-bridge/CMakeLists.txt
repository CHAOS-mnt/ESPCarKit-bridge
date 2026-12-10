cmake_minimum_required(VERSION 3.16)

# BTstack is used out-of-tree (see .deps/btstack/port/esp32/project-skeleton).
# scripts/build-firmware.ps1 / .sh set BTSTACK_ROOT to <repo>/.deps/btstack.
if(NOT DEFINED ENV{BTSTACK_ROOT} OR "$ENV{BTSTACK_ROOT}" STREQUAL "")
    message(FATAL_ERROR
        "BTSTACK_ROOT is not set.\n"
        "Build with scripts/build-firmware.ps1 (Windows) or scripts/build-firmware.sh (Linux), "
        "or set BTSTACK_ROOT to <repo>/.deps/btstack (BTstack commit 80847419689c627717684551d3dde0e8c47299cf).")
endif()

# Normalise to forward slashes; the value is also read again from the environment by the
# BTstack port's CMake files (including the requirement-expansion pass ESP-IDF runs in a
# child CMake process, which inherits this environment).
file(TO_CMAKE_PATH "$ENV{BTSTACK_ROOT}" _btstack_root)
set(ENV{BTSTACK_ROOT} "${_btstack_root}")

if(NOT EXISTS "${_btstack_root}/port/esp32/components/btstack/cmake/BTstack_project.cmake")
    message(FATAL_ERROR
        "BTSTACK_ROOT='${_btstack_root}' does not contain port/esp32/components/btstack. "
        "Run scripts/build-firmware.ps1 to fetch the pinned BTstack checkout.")
endif()

include($ENV{IDF_PATH}/tools/cmake/project.cmake)
include(${_btstack_root}/port/esp32/components/btstack/cmake/BTstack_project.cmake)

# Build only main and what it requires (transitively). Keeps components that are not wired in
# yet - e.g. bridge_core, integrated in a later step - out of the build.
set(COMPONENTS main)

project(esp32-bridge)
