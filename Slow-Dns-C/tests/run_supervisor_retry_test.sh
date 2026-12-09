#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p build

udp_port="$(python3 -c 'import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"
local_port="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"

python3 - "$udp_port" > build/supervisor-fake-dns.log 2>&1 <<'PY' &
import socket
import sys

port = int(sys.argv[1])
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("127.0.0.1", port))
print(f"READY 127.0.0.1:{port}", flush=True)
while True:
    packet, peer = sock.recvfrom(4096)
    sock.sendto(b"\x00", peer)
PY
resolver_pid=$!
client_pid=
cleanup() {
    if [ -n "$client_pid" ]; then
        kill "$client_pid" 2>/dev/null || true
        wait "$client_pid" 2>/dev/null || true
    fi
    kill "$resolver_pid" 2>/dev/null || true
    wait "$resolver_pid" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

tries=0
while [ "$tries" -lt 50 ]; do
    if grep -q '^READY ' build/supervisor-fake-dns.log; then break; fi
    if ! kill -0 "$resolver_pid" 2>/dev/null; then
        cat build/supervisor-fake-dns.log
        exit 1
    fi
    sleep 0.1
    tries=$((tries + 1))
done
grep -q '^READY ' build/supervisor-fake-dns.log

./build/slowdns -udp "127.0.0.1:$udp_port" \
    -pubkey "0000000000000000000000000000000000000000000000000000000000000000" \
    -qtype ns ns-ten.duduls.my.id "127.0.0.1:$local_port" \
    > build/supervisor-client.log 2>&1 &
client_pid=$!

tries=0
while [ "$tries" -lt 150 ]; do
    attempts="$(grep -c 'starting Noise NK handshake' build/supervisor-client.log || true)"
    if [ "$attempts" -ge 3 ] &&
       grep -q 'reconnect in ' build/supervisor-client.log; then
        break
    fi
    if ! kill -0 "$client_pid" 2>/dev/null; then
        cat build/supervisor-client.log
        exit 1
    fi
    sleep 0.1
    tries=$((tries + 1))
done

attempts="$(grep -c 'starting Noise NK handshake' build/supervisor-client.log || true)"
[ "$attempts" -ge 3 ] || {
    cat build/supervisor-client.log
    echo "supervisor did not retry failed Noise handshakes"
    exit 1
}
[ "$(grep -c 'local TCP listener ready' build/supervisor-client.log)" -eq 1 ] || {
    cat build/supervisor-client.log
    echo "local TCP listener was not kept as a single persistent socket"
    exit 1
}

python3 - "$local_port" <<'PY'
import errno
import socket
import sys

sock = socket.socket()
try:
    sock.bind(("127.0.0.1", int(sys.argv[1])))
except OSError as exc:
    if exc.errno not in (errno.EADDRINUSE, errno.EACCES):
        raise
else:
    raise SystemExit("local TCP listener was not bound during reconnect attempts")
finally:
    sock.close()
PY

kill -TERM "$client_pid"
wait "$client_pid"
client_pid=
grep -q 'SlowDNS C stopped' build/supervisor-client.log
echo "SlowDNS reconnect supervisor: PASS (retry/backoff, persistent listener, SIGTERM)"
