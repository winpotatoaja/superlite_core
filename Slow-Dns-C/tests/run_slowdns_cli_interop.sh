#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p build

(cd ../Slow-Dns && go build -o ../Slow-Dns-C/build/slowdns_tcp_echo_server ../Slow-Dns-C/tests/httpcustom_tcp_echo_server.go)
./build/slowdns_tcp_echo_server > build/slowdns_tcp_echo_server.log 2>&1 &
server_pid=$!
client_pid=
cleanup() {
    if [ -n "$client_pid" ]; then
        kill "$client_pid" 2>/dev/null || true
        wait "$client_pid" 2>/dev/null || true
    fi
    rm -f build/slowdns-tunnel.ready
    kill "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

tries=0
while [ "$tries" -lt 100 ]; do
    if grep -q '^READY ' build/slowdns_tcp_echo_server.log; then break; fi
    if ! kill -0 "$server_pid" 2>/dev/null; then
        cat build/slowdns_tcp_echo_server.log
        exit 1
    fi
    sleep 0.1
    tries=$((tries + 1))
done
ready="$(awk '/^READY / {print $2 " " $3; exit}' build/slowdns_tcp_echo_server.log)"
[ -n "$ready" ] || { cat build/slowdns_tcp_echo_server.log; exit 1; }
endpoint="$(printf '%s\n' "$ready" | cut -d' ' -f1)"
pubkey="$(printf '%s\n' "$ready" | cut -d' ' -f2)"
local_port="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"

./build/slowdns -udp "$endpoint" -pubkey "$pubkey" -qtype ns \
    -status-file build/slowdns-tunnel.ready \
    ns.test.example.com "127.0.0.1:$local_port" \
    > build/slowdns-client.log 2>&1 &
client_pid=$!

tries=0
while [ "$tries" -lt 200 ]; do
    if grep -q 'local TCP listener ready' build/slowdns-client.log; then break; fi
    if ! kill -0 "$client_pid" 2>/dev/null; then
        cat build/slowdns-client.log
        cat build/slowdns_tcp_echo_server.log
        exit 1
    fi
    sleep 0.1
    tries=$((tries + 1))
done
grep -q 'local TCP listener ready' build/slowdns-client.log || {
    cat build/slowdns-client.log
    cat build/slowdns_tcp_echo_server.log
    exit 1
}

python3 - "$local_port" <<'PY'
import socket
import sys

port = int(sys.argv[1])
payload = bytes((i * 31 + i // 7 + 0x5A) & 0xFF for i in range(400_123))
sock = socket.create_connection(("127.0.0.1", port), timeout=30)
sock.settimeout(60)
sock.sendall(payload)
sock.shutdown(socket.SHUT_WR)
received = bytearray()
while True:
    block = sock.recv(32768)
    if not block:
        break
    received.extend(block)
sock.close()
if bytes(received) != payload:
    limit = min(len(received), len(payload))
    mismatch = next((i for i in range(limit) if received[i] != payload[i]), limit)
    raise SystemExit(
        f"TCP echo mismatch: sent={len(payload)} received={len(received)} first_mismatch={mismatch}"
    )
print(f"SlowDNS C CLI TCP half-close echo: PASS ({len(payload)} bytes)")
PY

grep -q 'Noise NK and smux v2 session ready' build/slowdns-client.log
grep -q 'local TCP listener ready' build/slowdns-client.log
test -s build/slowdns-tunnel.ready
