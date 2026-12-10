#!/usr/bin/env bash
# Build bridge_core for Linux and run the unit tests, plus the
# AddressSanitizer/UBSan build when the installed gcc supports it.
# Writes only below tests/host/build/.
#
#   bash run_tests.sh            # normal + sanitizer (if available)
#   bash run_tests.sh --no-asan  # normal build only
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$HERE"
mkdir -p build

echo "== build"
make -s all
echo "== unit tests"
./build/unit_tests

if [ "${1:-}" = "--no-asan" ]; then
    exit 0
fi
printf 'int main(void){return 0;}\n' > build/asan_probe.c
if gcc -fsanitize=address,undefined build/asan_probe.c -o build/asan_probe >/dev/null 2>&1 && ./build/asan_probe; then
    echo "== unit tests (-fsanitize=address,undefined)"
    make -s asan
    ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 \
        ./build/asan/unit_tests
else
    echo "== sanitizers not available with this gcc: skipped"
fi
