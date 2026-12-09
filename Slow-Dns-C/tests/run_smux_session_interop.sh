#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p build
(cd ../Slow-Dns && go build -o ../Slow-Dns-C/build/smux_noise_server ../Slow-Dns-C/tests/httpcustom_noise_server.go)
./build/smux_noise_server > build/smux_noise_server.log 2>&1 &
server_pid=$!
cleanup() {
    kill "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || true
}
trap cleanup EXIT INT TERM
tries=0
while [ "$tries" -lt 50 ]; do
    if grep -q '^READY ' build/smux_noise_server.log; then break; fi
    if ! kill -0 "$server_pid" 2>/dev/null; then cat build/smux_noise_server.log; exit 1; fi
    sleep 0.1
    tries=$((tries + 1))
done
ready="$(awk '/^READY / {print $2 " " $3; exit}' build/smux_noise_server.log)"
[ -n "$ready" ] || { cat build/smux_noise_server.log; exit 1; }
endpoint="$(printf '%s\n' "$ready" | cut -d' ' -f1)"
pubkey="$(printf '%s\n' "$ready" | cut -d' ' -f2)"
if ! ./build/test_smux_session "$endpoint" "$pubkey"; then
    cat build/smux_noise_server.log
    exit 1
fi
kill "$server_pid" 2>/dev/null || true
wait "$server_pid" 2>/dev/null || true
