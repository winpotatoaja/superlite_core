#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p build
(cd ../Slow-Dns && go build -o ../Slow-Dns-C/build/smux_server ../Slow-Dns-C/tests/smux_server.go)
./build/smux_server > build/smux_server.log 2>&1 &
server_pid=$!
cleanup() { kill "$server_pid" 2>/dev/null || true; wait "$server_pid" 2>/dev/null || true; }
trap cleanup EXIT INT TERM
tries=0
while [ "$tries" -lt 50 ]; do
    if grep -q '^READY
    if ! kill -0 "$server_pid" 2>/dev/null; then cat build/smux_server.log; exit 1; fi
    sleep 0.1
    tries=$((tries + 1))
done
./build/test_smux
wait "$server_pid"
 build/smux_server.log; then break; fi
    if ! kill -0 "$server_pid" 2>/dev/null; then cat build/smux_server.log; exit 1; fi
    sleep 0.1
    tries=$((tries + 1))
done
./build/test_smux
wait "$server_pid"
