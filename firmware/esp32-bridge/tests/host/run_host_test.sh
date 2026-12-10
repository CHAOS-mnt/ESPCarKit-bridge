#!/usr/bin/env bash
# Run the test suite of tools/host_test.py against bridge_sim (the real
# bridge_core with a simulated phone in echo mode), like against the mock:
#
#   bash run_host_test.sh [--asan] [--no-auth] [test-name] [extra 'host_test.py test' args]
#   bash run_host_test.sh [--asan] [--no-auth] --raw <host_test.py command and args>
#
# test-name defaults to "all".  Uses 127.0.0.1:$BRIDGE_SIM_PORT (default 17654).
# Extra simulator options can be given in $SIM_EXTRA, the log level in
# $SIM_LOG_LEVEL.  The simulator log goes to build/bridge_sim.<port>.log.
# Writes only below build/.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../../../.." && pwd)"
cd "$HERE"

SIM=build/bridge_sim
TARGET=all
if [ "${1:-}" = "--asan" ]; then
    SIM=build/asan/bridge_sim
    TARGET=asan
    shift
fi
AUTH=(--psk sim-test-psk)
CLIENT_AUTH=(--psk sim-test-psk)
if [ "${1:-}" = "--no-auth" ]; then
    AUTH=(--no-auth)
    CLIENT_AUTH=(--no-auth)
    shift
fi
RAW=0
if [ "${1:-}" = "--raw" ]; then
    RAW=1
    shift
else
    NAME="${1:-all}"
    [ $# -gt 0 ] && shift
fi

make -s "$TARGET" || exit 2
PORT="${BRIDGE_SIM_PORT:-17654}"
LOG="build/bridge_sim.$PORT.log"
SIM_ARGS=(--bind 127.0.0.1 --port "$PORT" "${AUTH[@]}" --no-console --log-level "${SIM_LOG_LEVEL:-3}")
[ -n "${SIM_EXTRA:-}" ] && read -r -a EXTRA <<< "$SIM_EXTRA" && SIM_ARGS+=("${EXTRA[@]}")

ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 \
    "$SIM" "${SIM_ARGS[@]}" > "$LOG" 2>&1 &
PID=$!
cleanup() {
    kill "$PID" 2>/dev/null
    wait "$PID" 2>/dev/null
}
trap cleanup EXIT

for _ in $(seq 100); do
    if (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null; then
        break
    fi
    if ! kill -0 "$PID" 2>/dev/null; then
        echo "bridge_sim exited early; log:" >&2
        cat "$LOG" >&2
        exit 2
    fi
    sleep 0.1
done

if [ "$RAW" = 1 ]; then
    PYTHONDONTWRITEBYTECODE=1 python3 -B "$ROOT/tools/host_test.py" --port "$PORT" "${CLIENT_AUTH[@]}" "$@"
else
    PYTHONDONTWRITEBYTECODE=1 python3 -B "$ROOT/tools/host_test.py" --port "$PORT" "${CLIENT_AUTH[@]}" \
        test "$NAME" --addr AA:BB:CC:DD:EE:FF "$@"
fi
RC=$?
# The client defaults to --encryption auto, so the pass above ran encrypted sessions (with a PSK).  "all" adds
# a plaintext pass (--encryption off) so the plaintext Host path stays covered.  Skipped with --no-auth
# (plaintext anyway), with --raw or a single test, and when the simulator requires encryption.
if [ "$RAW" = 0 ] && [ "$NAME" = all ] && [ "${AUTH[0]}" != --no-auth ] &&
   [[ " ${SIM_EXTRA:-} " != *" --require-encryption "* ]]; then
    echo "=== plaintext pass (--encryption off) ==="
    PYTHONDONTWRITEBYTECODE=1 python3 -B "$ROOT/tools/host_test.py" --port "$PORT" "${CLIENT_AUTH[@]}" \
        --encryption off test "$NAME" --addr AA:BB:CC:DD:EE:FF "$@"
    RC2=$?
    [ "$RC" = 0 ] && RC=$RC2
fi
if ! kill -0 "$PID" 2>/dev/null; then
    echo "bridge_sim died during the test run; log tail:" >&2
    tail -n 40 "$LOG" >&2
    RC=1
fi
if grep -q -E "ERROR: (AddressSanitizer|LeakSanitizer)|runtime error:" "$LOG"; then
    echo "sanitizer findings in $LOG" >&2
    RC=1
fi
exit "$RC"
