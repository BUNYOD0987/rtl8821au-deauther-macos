#!/bin/sh
# Exercises the menu bar app against the mock daemon. Never touches the dongle, the real service,
# /Applications, launchctl or ~/Library: everything lives in the project's build/test directory.
#
#   tools/test_app.sh [--scratch-path PATH] [--no-build]
#
# 1. builds build/DongleWiFi.app (unless --no-build)
# 2. starts tools/mock_daemon/mock_daemon.py on build/test/mock.sock
# 3. runs  DongleWiFi --selftest --full   (PMK vectors, parsers, menu logic, stub servers, login item
#    against a fake launchctl, and every protocol command against the mock)
# 4. prints a few menu layouts with --dump-menu
# 5. launches the real app for a few seconds against the mock and checks that it kept polling
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BUILD=1
SCRATCH_ARGS=""
while [ $# -gt 0 ]; do
    case "$1" in
        --scratch-path) SCRATCH_ARGS="--scratch-path $2"; shift 2 ;;
        --no-build) BUILD=0; shift ;;
        *) echo "test_app.sh: unknown argument $1" >&2; exit 2 ;;
    esac
done

cd "$ROOT"
APP="$ROOT/build/DongleWiFi.app/Contents/MacOS/DongleWiFi"
TESTDIR="$ROOT/build/test"
SOCK="$TESTDIR/mock.sock"
mkdir -p "$TESTDIR/scratch"

if [ "$BUILD" = 1 ]; then
    # shellcheck disable=SC2086
    tools/build_app.sh $SCRATCH_ARGS
fi
[ -x "$APP" ] || { echo "test_app.sh: $APP is missing, build first" >&2; exit 1; }

MOCK_PID=""
cleanup() { [ -n "$MOCK_PID" ] && kill "$MOCK_PID" 2>/dev/null || true; }
trap cleanup EXIT INT TERM

python3 -I tools/mock_daemon/mock_daemon.py "$SOCK" --log "$TESTDIR/mock.log" --exit-after 300 >"$TESTDIR/mock.out" 2>&1 &
MOCK_PID=$!
i=0
while [ ! -S "$SOCK" ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
[ -S "$SOCK" ] || { echo "test_app.sh: the mock did not start" >&2; cat "$TESTDIR/mock.out" >&2; exit 1; }

query() {
    python3 -I - "$SOCK" "$1" <<'EOF'
import json, socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(5)
s.connect(sys.argv[1])
s.sendall((sys.argv[2] + "\n").encode())
buf = b""
while not buf.endswith(b"\n"):
    chunk = s.recv(65536)
    if not chunk:
        break
    buf += chunk
print(buf.decode().strip())
EOF
}

echo "== selftest --full"
"$APP" --selftest --full --socket "$SOCK" --scratch-dir "$TESTDIR/scratch"

echo
echo "== menu layouts"
for scenario in connected idle down; do "$APP" --dump-menu "$scenario" | head -12; echo; done

echo "== launching the app against the mock for 7 seconds"
query '{"cmd":"_mock","action":"reset"}' >/dev/null
"$APP" --socket "$SOCK" --lock-file "$TESTDIR/app.lock" --print-menu-after 3 --quit-after 7
STATS=$(query '{"cmd":"_mock","action":"stats"}')
echo "mock saw: $STATS"
POLLS=$(printf '%s' "$STATS" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["counts"].get("status", 0))')
if [ "$POLLS" -ge 3 ]; then echo "PASS: the app polled status $POLLS times"; else echo "FAIL: only $POLLS status polls"; exit 1; fi
echo "All done."
