#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p build
(cd ../Slow-Dns && go build -o ../Slow-Dns-C/build/noise_server ../Slow-Dns-C/tests/noise_server.go)
./build/noise_server > build/noise_server.log 2>&1 &
server_pid=$!
cleanup() { kill "$server_pid" 2>/dev/null || true; wait "$server_pid" 2>/dev/null || true; }
trap cleanup EXIT INT TERM
tries=0
while [ "$tries" -lt 50 ]; do
  grep -q '^READY ' build/noise_server.log && break
  kill -0 "$server_pid" 2>/dev/null || { cat build/noise_server.log; exit 1; }
  sleep 0.1; tries=$((tries+1))
done
pubkey="$(awk '/^READY / {print $2;exit}' build/noise_server.log)"
[ -n "$pubkey" ] || { cat build/noise_server.log; exit 1; }
./build/test_noise "$pubkey"
wait "$server_pid"
