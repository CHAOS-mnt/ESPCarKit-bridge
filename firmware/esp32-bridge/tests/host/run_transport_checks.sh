#!/usr/bin/env bash
# Build bridge_sim and run transport_checks.py (timeouts and policies that
# tools/host_test.py does not cover).
#
#   bash run_transport_checks.sh [--asan] [check-name ...]
#
# Simulator logs: build/check_sim.<port>.log.  Writes only below build/.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$HERE"
SIM=build/bridge_sim
TARGET=all
if [ "${1:-}" = "--asan" ]; then
    SIM=build/asan/bridge_sim
    TARGET=asan
    shift
fi
make -s "$TARGET" || exit 2
export ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1
PYTHONDONTWRITEBYTECODE=1 python3 -B transport_checks.py --sim "$SIM" "$@"
RC=$?
# Plaintext Host path (the client defaults to encrypted sessions): a few checks again with --encryption off
# (only when no check names were given).
if [ $# -eq 0 ]; then
    echo "=== plaintext pass (--encryption off) ==="
    PYTHONDONTWRITEBYTECODE=1 python3 -B transport_checks.py --sim "$SIM" --encryption off \
        one-handshake idle-timeout half-close tx-max-chunk
    RC2=$?
    [ "$RC" = 0 ] && RC=$RC2
fi
if grep -l -E "ERROR: AddressSanitizer|runtime error:" build/check_sim.*.log 2>/dev/null; then
    echo "sanitizer findings in the logs above" >&2
    RC=1
fi
exit "$RC"
