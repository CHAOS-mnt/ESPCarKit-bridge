#!/usr/bin/env bash
# Reproducible build of the ESP32 Bluetooth Classic Bridge firmware - Linux / macOS variant of
# scripts/build-firmware.ps1.
#
# NOTE: untested. Only the PowerShell script has been run (Windows 11, PowerShell 7). This is a
# straight translation; please report problems.
#
# Usage: scripts/build-firmware.sh [--skip-deps-check] [idf.py args...]   (default: build)
#   scripts/build-firmware.sh
#   scripts/build-firmware.sh menuconfig
#   scripts/build-firmware.sh -p /dev/ttyUSB0 flash monitor
#   scripts/build-firmware.sh fullclean
#
# Everything (ESP-IDF, its tools, BTstack, pip cache) lives in <repo>/.deps; nothing is
# installed system-wide.
set -euo pipefail

IDF_REPO=https://github.com/espressif/esp-idf.git
IDF_TAG=v5.4.5
IDF_COMMIT=5e2c8faca4791cfcd64457a26109ab64b2c7dfc4
BTSTACK_REPO=https://github.com/bluekitchen/btstack.git
BTSTACK_COMMIT=80847419689c627717684551d3dde0e8c47299cf
TARGET=esp32

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEPS_DIR="$REPO_ROOT/.deps"
IDF_DIR="$DEPS_DIR/esp-idf"
TOOLS_DIR="$DEPS_DIR/espressif"
BTSTACK_DIR="$DEPS_DIR/btstack"
PIP_CACHE="$DEPS_DIR/pip-cache"
COMPONENT_CACHE="$DEPS_DIR/component-cache"
PROJECT_DIR="$REPO_ROOT/firmware/esp32-bridge"
BUILD_DIR="$PROJECT_DIR/build"

step() { printf '==> %s\n' "$*"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

tree_clean() { git -C "$1" -c core.filemode=false diff --quiet HEAD --; }

SKIP_DEPS=0
if [[ "${1:-}" == "--skip-deps-check" ]]; then SKIP_DEPS=1; shift; fi
IDF_ARGS=("$@")
[[ ${#IDF_ARGS[@]} -eq 0 ]] && IDF_ARGS=(build)

# A relative -B / --build-dir is resolved by idf.py against the caller's current directory.
# Rewrite it to an absolute path under the project directory (generated headers there contain
# the Wi-Fi password) and use it as the effective build directory.
resolve_build_dir() { case "$1" in /*) printf '%s' "$1" ;; *) printf '%s' "$PROJECT_DIR/$1" ;; esac; }
NEW_ARGS=()
i=0
while [[ $i -lt ${#IDF_ARGS[@]} ]]; do
    a="${IDF_ARGS[$i]}"
    if [[ ( "$a" == "-B" || "$a" == "--build-dir" ) && $((i + 1)) -lt ${#IDF_ARGS[@]} ]]; then
        BUILD_DIR="$(resolve_build_dir "${IDF_ARGS[$((i + 1))]}")"
        NEW_ARGS+=("$a" "$BUILD_DIR")
        i=$((i + 1))
    elif [[ "$a" == --build-dir=?* ]]; then
        BUILD_DIR="$(resolve_build_dir "${a#--build-dir=}")"
        NEW_ARGS+=("--build-dir=$BUILD_DIR")
    elif [[ "$a" == -B?* ]]; then
        BUILD_DIR="$(resolve_build_dir "${a#-B}")"
        NEW_ARGS+=(-B "$BUILD_DIR")
    else
        NEW_ARGS+=("$a")
    fi
    i=$((i + 1))
done
IDF_ARGS=("${NEW_ARGS[@]}")
while [[ "$BUILD_DIR" == */?* && "$BUILD_DIR" == */ ]]; do BUILD_DIR="${BUILD_DIR%/}"; done
# Refuse a build directory that is the project directory or one of its ancestors: "idf.py fullclean"
# there could delete the project, including the user's sdkconfig.
norm_path() {
    local out=() part parts=()
    IFS=/ read -ra parts <<<"$1"
    for part in ${parts[@]+"${parts[@]}"}; do
        case "$part" in
            ''|.) ;;
            ..) if [[ ${#out[@]} -gt 0 ]]; then unset 'out[${#out[@]}-1]'; fi ;;
            *) out+=("$part") ;;
        esac
    done
    if [[ ${#out[@]} -eq 0 ]]; then printf '/'; else printf '/%s' "${out[@]}"; fi
}
_nb="$(norm_path "$BUILD_DIR")"; _np="$(norm_path "$PROJECT_DIR")"
if [[ "$_nb" == "/" || "$_np" == "$_nb" || "$_np" == "$_nb"/* ]]; then
    die "refusing build directory '$_nb': it is the firmware project directory '$_np' or one of its parents (fullclean could delete the project and your sdkconfig). Use a separate directory such as 'build'."
fi
case "$(basename "$BUILD_DIR")" in
    build*) ;;
    *) echo "WARNING: build directory '$BUILD_DIR' does not start with 'build': it is not covered by .gitignore and will contain generated headers with the Wi-Fi password. Do not commit it." >&2 ;;
esac
IS_CLEAN=0
for a in "${IDF_ARGS[@]}"; do [[ "$a" == "fullclean" || "$a" == "clean" ]] && IS_CLEAN=1; done

mkdir -p "$DEPS_DIR" "$PIP_CACHE"
export IDF_TOOLS_PATH="$TOOLS_DIR" IDF_PATH="$IDF_DIR" BTSTACK_ROOT="$BTSTACK_DIR" PIP_CACHE_DIR="$PIP_CACHE"
export IDF_COMPONENT_CACHE_PATH="$COMPONENT_CACHE"

if [[ $SKIP_DEPS -eq 0 ]]; then
    # ESP-IDF
    if [[ ! -f "$IDF_DIR/tools/idf.py" ]]; then
        [[ -e "$IDF_DIR" ]] && die "$IDF_DIR exists but is not an ESP-IDF checkout"
        step "Cloning ESP-IDF $IDF_TAG (with submodules)"
        git clone --branch "$IDF_TAG" --depth 1 --recursive --shallow-submodules "$IDF_REPO" "$IDF_DIR"
    fi
    head="$(git -C "$IDF_DIR" rev-parse HEAD)"
    if [[ "$head" != "$IDF_COMMIT" ]]; then
        tree_clean "$IDF_DIR" || die "ESP-IDF has local modifications at $head; expected $IDF_TAG"
        step "Checking out ESP-IDF $IDF_TAG (was $head)"
        git -C "$IDF_DIR" fetch --depth 1 origin tag "$IDF_TAG"
        git -C "$IDF_DIR" checkout --detach "$IDF_TAG"
        git -C "$IDF_DIR" submodule update --init --recursive --depth 1
        [[ "$(git -C "$IDF_DIR" rev-parse HEAD)" == "$IDF_COMMIT" ]] || die "ESP-IDF $IDF_TAG is not $IDF_COMMIT"
    fi
    tree_clean "$IDF_DIR" || echo "WARNING: ESP-IDF tree has local content modifications" >&2
    bad_sub="$(git -C "$IDF_DIR" submodule status --recursive 2>/dev/null | grep -E '^[-+U]' || true)"
    if [[ -n "$bad_sub" ]]; then
        echo "WARNING: ESP-IDF submodules not at the recorded commit / not initialised / conflicted:" >&2
        echo "$bad_sub" >&2
    fi
    step "ESP-IDF $IDF_TAG OK"

    # BTstack
    if [[ ! -d "$BTSTACK_DIR/port/esp32/components/btstack" ]]; then
        [[ -e "$BTSTACK_DIR" ]] && die "$BTSTACK_DIR exists but is not a BTstack checkout"
        step "Cloning BTstack"
        git clone "$BTSTACK_REPO" "$BTSTACK_DIR"
    fi
    head="$(git -C "$BTSTACK_DIR" rev-parse HEAD)"
    if [[ "$head" != "$BTSTACK_COMMIT" ]]; then
        tree_clean "$BTSTACK_DIR" || die "BTstack has local modifications at $head; expected $BTSTACK_COMMIT"
        step "Checking out BTstack $BTSTACK_COMMIT (was $head)"
        git -C "$BTSTACK_DIR" cat-file -e "$BTSTACK_COMMIT^{commit}" 2>/dev/null || git -C "$BTSTACK_DIR" fetch origin
        git -C "$BTSTACK_DIR" checkout --detach "$BTSTACK_COMMIT"
    fi
    tree_clean "$BTSTACK_DIR" || echo "WARNING: BTstack tree has local content modifications" >&2
    step "BTstack OK"
fi

# ESP-IDF tools (into .deps/espressif)
if ! ls -d "$TOOLS_DIR"/python_env/idf5.4_py*_env >/dev/null 2>&1 || [[ ! -d "$TOOLS_DIR/tools/xtensa-esp-elf" ]]; then
    step "Installing ESP-IDF tools for $TARGET into $TOOLS_DIR"
    python3 "$IDF_DIR/tools/idf_tools.py" --idf-path "$IDF_DIR" install --targets="$TARGET"
    python3 "$IDF_DIR/tools/idf_tools.py" --idf-path "$IDF_DIR" install-python-env
fi

step "Activating ESP-IDF environment"
# shellcheck disable=SC1091
. "$IDF_DIR/export.sh" >/dev/null
export IDF_TOOLS_PATH="$TOOLS_DIR" IDF_PATH="$IDF_DIR" BTSTACK_ROOT="$BTSTACK_DIR"
export IDF_COMPONENT_CACHE_PATH="$COMPONENT_CACHE"

# Never run "idf.py set-target": it renames sdkconfig to sdkconfig.old and regenerates it from the
# defaults, wiping the user's local credentials. The target is selected with IDF_TARGET instead
# (sdkconfig.defaults also sets it); a plain build configures a fresh build directory.
if [[ -f "$PROJECT_DIR/sdkconfig" ]]; then
    cur_target="$(sed -n 's/^CONFIG_IDF_TARGET="\(.*\)"[[:space:]]*$/\1/p' "$PROJECT_DIR/sdkconfig" | head -n1)"
    if [[ -n "$cur_target" && "$cur_target" != "$TARGET" ]]; then
        die "$PROJECT_DIR/sdkconfig is configured for target '$cur_target', this project needs '$TARGET'. Not touching it: move or delete it yourself and re-run."
    fi
fi
# fullclean / clean are the commands that recover from a target mismatch: do not block them.
if [[ $IS_CLEAN -eq 0 && -f "$BUILD_DIR/CMakeCache.txt" ]]; then
    cache_target="$(sed -n 's/^IDF_TARGET:STRING=\(.*\)$/\1/p' "$BUILD_DIR/CMakeCache.txt" | head -n1)"
    if [[ -n "$cache_target" && "$cache_target" != "$TARGET" ]]; then
        die "The build directory was configured for target '$cache_target'. Run 'fullclean' first (this does not touch sdkconfig)."
    fi
fi
export IDF_TARGET="$TARGET"

step "idf.py ${IDF_ARGS[*]}"
idf.py -C "$PROJECT_DIR" "${IDF_ARGS[@]}"

if [[ -f "$BUILD_DIR/esp32-bridge.bin" ]]; then
    step "Artifacts"
    for f in "$BUILD_DIR/esp32-bridge.bin" "$BUILD_DIR/esp32-bridge.elf" \
             "$BUILD_DIR/bootloader/bootloader.bin" "$BUILD_DIR/partition_table/partition-table.bin"; do
        [[ -f "$f" ]] && printf '  %10d bytes  %s\n' "$(wc -c < "$f")" "$f"
    done
    part_hex="$(awk -F, '/^[[:space:]]*factory[[:space:]]*,/ { gsub(/[[:space:]]/, "", $5); print $5 }' "$PROJECT_DIR/partitions.csv")"
    if [[ -n "$part_hex" ]]; then
        part=$((part_hex))
        app=$(wc -c < "$BUILD_DIR/esp32-bridge.bin")
        printf "  app partition 'factory': %d bytes, image %d bytes, free %d bytes\n" "$part" "$app" $((part - app))
    fi
fi
