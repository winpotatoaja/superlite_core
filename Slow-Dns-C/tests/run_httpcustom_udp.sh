#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p build
(cd ../Slow-Dns && go build -o ../Slow-Dns-C/build/httpcustom_dns_echo_server ../Slow-Dns-C/tests/httpcustom_dns_echo_server.go)
./build/httpcustom_dns_echo_server > build/httpcustom_dns_echo_server.log 2>&1 &
server_pid=$!
cleanup() {
    kill "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || true
}
trap cleanup EXIT INT TERM
tries=0
while [ "$tries" -lt 50 ]; do
    if grep -q '^READY ' build/httpcustom_dns_echo_server.log; then break; fi
    if ! kill -0 "$server_pid" 2>/dev/null; then cat build/httpcustom_dns_echo_server.log; exit 1; fi
    sleep 0.1
    tries=$((tries + 1))
done
endpoint="$(awk '/^READY / {print $2; exit}' build/httpcustom_dns_echo_server.log)"
[ -n "$endpoint" ] || { cat build/httpcustom_dns_echo_server.log; exit 1; }
if ! ./build/test_httpcustom_udp "$endpoint"; then
    cat build/httpcustom_dns_echo_server.log
    exit 1
fi
kill "$server_pid" 2>/dev/null || true
wait "$server_pid" 2>/dev/null || true
