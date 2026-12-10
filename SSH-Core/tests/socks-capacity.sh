#!/usr/bin/env bash
set -eu

MAX_CLIENTS="${MAX_CLIENTS:-256}"
RUN_DIR="${RUNNER_TEMP:-/tmp}"
CORE_BIN="$RUN_DIR/passwall-ssh-core"
CORE_LOG="$RUN_DIR/core.log"
CORE_STDOUT="$RUN_DIR/core.stdout"
SSHD_LOG="$RUN_DIR/sshd.log"
HOSTKEY_FILE="/tmp/passwall-ssh-core-capacity-hostkey"

case "$MAX_CLIENTS" in
  ''|*[!0-9]*) echo "Invalid MAX_CLIENTS: $MAX_CLIENTS"; exit 2 ;;
esac
if [ "$MAX_CLIENTS" -lt 1 ] || [ "$MAX_CLIENTS" -gt 256 ]; then
  echo "MAX_CLIENTS must be between 1 and 256"; exit 2
fi

cat > "$RUN_DIR/libssh2_diag_stub.c" <<'EOF'
#include <string.h>
#include "libssh2_diag.h"

void libssh2_session_set_chacha_workers(LIBSSH2_SESSION *session,
                                        unsigned int workers)
{
    (void)session;
    (void)workers;
}

int libssh2_session_set_chacha_threshold(LIBSSH2_SESSION *session,
                                         unsigned int threshold_bytes)
{
    (void)session;
    (void)threshold_bytes;
    return 0;
}

void libssh2_session_diag_timing_enable(LIBSSH2_SESSION *session,
                                        int enabled)
{
    (void)session;
    (void)enabled;
}

int libssh2_session_diag_timing_snapshot(LIBSSH2_SESSION *session,
                                         LIBSSH2_DIAG_TIMING *timing,
                                         int reset)
{
    (void)session;
    (void)reset;
    if (timing) memset(timing, 0, sizeof(*timing));
    return 0;
}
EOF

echo "===== BUILD SSH-CORE ====="
cc -O2 -std=gnu11 -pthread -Wall -Wextra -I SSH-Core -o "$CORE_BIN" \
  SSH-Core/ssh-core.c SSH-Core/tls_engine.c SSH-Core/io_worker_pool.c \
  SSH-Core/client_lifetime.c SSH-Core/io_worker_completion_tracker.c \
  "$RUN_DIR/libssh2_diag_stub.c" \
  $(pkg-config --cflags --libs libssh2 openssl) -lz
"$CORE_BIN" --help

echo "===== PREPARE LOCAL SSH SERVER ====="
if ! id coretest >/dev/null 2>&1; then
  sudo useradd --create-home --shell /bin/bash coretest
fi
echo 'coretest:CoreStress_2026!' | sudo chpasswd
sudo mkdir -p /run/sshd
sudo ssh-keygen -A
sudo /usr/sbin/sshd -D -e -p 2222 -o ListenAddress=127.0.0.1 \
  -o PasswordAuthentication=yes -o KbdInteractiveAuthentication=no \
  -o PermitEmptyPasswords=no -o UsePAM=no -o AllowUsers=coretest \
  > "$SSHD_LOG" 2>&1 &
SSHD_PID=$!

cat > "$RUN_DIR/echo-server.py" <<'PY'
import socket
import threading

def handle(conn):
    try:
        while True:
            data = conn.recv(65536)
            if not data:
                break
            conn.sendall(data)
    finally:
        conn.close()

server = socket.socket()
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("127.0.0.1", 3333))
server.listen(512)
while True:
    conn, _ = server.accept()
    threading.Thread(target=handle, args=(conn,), daemon=True).start()
PY
python3 -u "$RUN_DIR/echo-server.py" > "$RUN_DIR/echo.log" 2>&1 &
ECHO_PID=$!

CORE_PID=""
cleanup() {
  if [ -n "$CORE_PID" ]; then
    kill "$CORE_PID" 2>/dev/null || true
    wait "$CORE_PID" 2>/dev/null || true
  fi
  kill "$ECHO_PID" "$SSHD_PID" 2>/dev/null || true
  wait "$ECHO_PID" "$SSHD_PID" 2>/dev/null || true
}
trap cleanup EXIT

for i in $(seq 1 30); do
  if timeout 1 bash -c '</dev/tcp/127.0.0.1/2222' 2>/dev/null; then break; fi
  sleep 1
done
timeout 1 bash -c '</dev/tcp/127.0.0.1/2222'

cat > "$RUN_DIR/core.env" <<'ENV'
TRANSPORT=SSH
HOST=127.0.0.1
HOST_PORT=2222
USERNAME=coretest
PASSWORD=CoreStress_2026!
SOCKS_ADDR=127.0.0.1:1080
KEEPALIVE=15
VERIFY_TLS=0
HOSTKEY_AUTO_PIN=1
HOSTKEY_FILE=/tmp/passwall-ssh-core-capacity-hostkey
ENV

echo "===== START SSH-CORE (MAX_CLIENTS=$MAX_CLIENTS) ====="
if [ "$MAX_CLIENTS" = "256" ]; then
  "$CORE_BIN" -env "$RUN_DIR/core.env" -log "$CORE_LOG" > "$CORE_STDOUT" 2>&1 &
else
  "$CORE_BIN" -env "$RUN_DIR/core.env" -max-clients "$MAX_CLIENTS" \
    -log "$CORE_LOG" > "$CORE_STDOUT" 2>&1 &
fi
CORE_PID=$!

for i in $(seq 1 60); do
  if grep -q 'SOCKS5 Listening' "$CORE_LOG" "$CORE_STDOUT" 2>/dev/null; then break; fi
  if ! kill -0 "$CORE_PID" 2>/dev/null; then
    cat "$CORE_LOG" "$CORE_STDOUT" 2>/dev/null || true
    exit 1
  fi
  sleep 1
done
if ! grep -q 'SOCKS5 Listening' "$CORE_LOG" "$CORE_STDOUT" 2>/dev/null; then
  cat "$CORE_LOG" "$CORE_STDOUT" 2>/dev/null || true
  echo "SSH-Core did not start its SOCKS listener"
  exit 1
fi

echo "===== RUN CONCURRENT SOCKS TEST ====="
python3 - "$MAX_CLIENTS" <<'PY'
import socket
import sys
import threading
import time

limit = int(sys.argv[1])
results = []
lock = threading.Lock()
payload = b"Passwall-SSH-Core-capacity-test-" * 2048

def recv_exact(sock, count):
    data = bytearray()
    while len(data) < count:
        part = sock.recv(count - len(data))
        if not part:
            break
        data.extend(part)
    return bytes(data)

def one(index):
    sock = None
    try:
        sock = socket.create_connection(("127.0.0.1", 1080), timeout=10)
        sock.settimeout(60)
        sock.sendall(b"\x05\x01\x00")
        greeting = recv_exact(sock, 2)
        if greeting != b"\x05\x00":
            raise RuntimeError("SOCKS greeting rejected: " + repr(greeting))
        sock.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + (3333).to_bytes(2, "big"))
        reply = recv_exact(sock, 10)
        if len(reply) != 10 or reply[1] != 0:
            raise RuntimeError("SOCKS CONNECT failed: " + repr(reply))
        sock.sendall(payload)
        received = bytearray()
        while len(received) < len(payload):
            part = sock.recv(min(65536, len(payload) - len(received)))
            if not part:
                raise RuntimeError("early EOF during echo")
            received.extend(part)
        if received != payload:
            raise RuntimeError("payload mismatch")
        with lock:
            results.append((index, "PASS"))
        time.sleep(3)
    except Exception as exc:
        with lock:
            results.append((index, "FAIL " + str(exc)))
    finally:
        if sock:
            sock.close()

threads = [threading.Thread(target=one, args=(i,)) for i in range(limit)]
for thread in threads:
    thread.start()
for thread in threads:
    thread.join()

passed = sum(1 for _, result in results if result == "PASS")
failed = [(index, result) for index, result in results if result != "PASS"]
print(f"MAX_CLIENTS={limit} SUCCESS={passed} FAILED={len(failed)}")
for index, result in failed[:30]:
    print(f"client {index}: {result}")
if passed != limit:
    sys.exit(1)
print("PASS: all simultaneous SOCKS clients connected and transferred data successfully")
PY

echo "===== CORE LOG ====="
cat "$CORE_LOG" 2>/dev/null || cat "$CORE_STDOUT"
