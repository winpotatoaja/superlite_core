#!/usr/bin/env bash
set -euo pipefail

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
if [ "$MAX_CLIENTS" -lt 1 ] || [ "$MAX_CLIENTS" -gt 1024 ]; then
  echo "MAX_CLIENTS must be between 1 and 1024"; exit 2
fi

# The 1024-client test opens many independent sockets in the test client,
# SSH-Core, sshd and the echo server. Ubuntu runners may default to a soft
# RLIMIT_NOFILE of 1024, which makes the test server fail before SSH-Core's
# configured capacity is reached. Raise the shared test-step limit explicitly.
TEST_NOFILE_LIMIT=8192
HARD_NOFILE_LIMIT="$(ulimit -Hn)"
if [ "$HARD_NOFILE_LIMIT" != "unlimited" ]; then
  case "$HARD_NOFILE_LIMIT" in
    ''|*[!0-9]*)
      echo "Unable to parse hard RLIMIT_NOFILE: $HARD_NOFILE_LIMIT"
      exit 2
      ;;
  esac
  if [ "$HARD_NOFILE_LIMIT" -lt "$TEST_NOFILE_LIMIT" ]; then
    echo "Runner hard RLIMIT_NOFILE=$HARD_NOFILE_LIMIT is below required $TEST_NOFILE_LIMIT"
    exit 2
  fi
fi
if ! ulimit -Sn "$TEST_NOFILE_LIMIT"; then
  echo "Unable to raise test soft RLIMIT_NOFILE to $TEST_NOFILE_LIMIT"
  exit 2
fi
echo "TEST_RLIMIT_NOFILE soft=$(ulimit -Sn) hard=$(ulimit -Hn)"

echo "===== TEST RAM AND FILE DESCRIPTOR CAPACITY POLICY ====="
cc -std=c11 -Wall -Wextra -Werror \
  -o "$RUN_DIR/client-capacity-test" SSH-Core/tests/client-capacity-test.c
"$RUN_DIR/client-capacity-test"

LIBSSH2_VERSION="1.11.1"
LIBSSH2_SHA256="9954cb54c4f548198a7cbebad248bdc87dd64bd26185708a294b2b50771e3769"
LIBSSH2_ARCHIVE="$RUN_DIR/libssh2-$LIBSSH2_VERSION.tar.xz"
LIBSSH2_SRC="$RUN_DIR/libssh2-$LIBSSH2_VERSION"
LIBSSH2_BUILD="$RUN_DIR/libssh2-build"
LIBSSH2_PREFIX="$RUN_DIR/libssh2-install"

echo "===== DOWNLOAD PINNED LIBSSH2 $LIBSSH2_VERSION ====="
curl -fL --retry 3 --connect-timeout 20 --max-time 300 \
  "https://www.libssh2.org/download/libssh2-$LIBSSH2_VERSION.tar.xz" \
  -o "$LIBSSH2_ARCHIVE"
printf '%s  %s\n' "$LIBSSH2_SHA256" "$LIBSSH2_ARCHIVE" | sha256sum -c -
tar -xJf "$LIBSSH2_ARCHIVE" -C "$RUN_DIR"
test -d "$LIBSSH2_SRC"

echo "===== APPLY THE SAME LIBSSH2 PATCH SET AS PRODUCTION ====="
sh SSH-Core/tools/prepare-libssh2.sh "$LIBSSH2_SRC"

echo "===== BUILD PATCHED LIBSSH2 SHARED LIBRARY ====="
cmake -S "$LIBSSH2_SRC" -B "$LIBSSH2_BUILD" \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_INSTALL_PREFIX="$LIBSSH2_PREFIX" \
  -DCMAKE_INSTALL_LIBDIR=lib \
  -DBUILD_SHARED_LIBS=ON \
  -DBUILD_STATIC_LIBS=OFF \
  -DCRYPTO_BACKEND=OpenSSL \
  -DENABLE_ZLIB_COMPRESSION=ON \
  -DLIBSSH2_NO_DEPRECATED=OFF \
  2>&1 | tee "$RUN_DIR/libssh2-cmake-configure.log"
cmake --build "$LIBSSH2_BUILD" --parallel 2 \
  2>&1 | tee "$RUN_DIR/libssh2-build.log"
cmake --install "$LIBSSH2_BUILD"

LIBSSH2_LIB="$LIBSSH2_PREFIX/lib/libssh2.so.1.0.1"
LIBSSH2_LIBDIR="$LIBSSH2_PREFIX/lib"
test -s "$LIBSSH2_LIB"
test -e "$LIBSSH2_LIBDIR/libssh2.so.1"
for symbol in \
  libssh2_session_pump \
  libssh2_keepalive_send_now \
  libssh2_keepalive_get_reply \
  libssh2_session_diag_timing_enable \
  libssh2_session_diag_timing_snapshot \
  libssh2_session_set_chacha_workers \
  libssh2_session_set_chacha_threshold; do
  nm -D --defined-only "$LIBSSH2_LIB" | grep -F "$symbol" >/dev/null
  echo "PASS: patched libssh2 exports $symbol"
done

echo "===== BUILD SSH-CORE AGAINST PATCHED LIBSSH2 ====="
cc -O2 -std=gnu11 -pthread -Wall -Wextra \
  -Werror=implicit-function-declaration \
  -I"$LIBSSH2_PREFIX/include" -I SSH-Core \
  -o "$CORE_BIN" \
  SSH-Core/ssh-core.c SSH-Core/tls_engine.c SSH-Core/io_worker_pool.c \
  SSH-Core/client_lifetime.c SSH-Core/io_worker_completion_tracker.c \
  -L"$LIBSSH2_LIBDIR" -Wl,-rpath,"$LIBSSH2_LIBDIR" \
  -lssh2 -lssl -lcrypto -lz
LD_LIBRARY_PATH="$LIBSSH2_LIBDIR${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
  "$CORE_BIN" --help
ldd "$CORE_BIN" | tee "$RUN_DIR/core-ldd.log"
grep -F "$LIBSSH2_LIBDIR" "$RUN_DIR/core-ldd.log"

echo "===== PREPARE LOCAL SSH SERVER ====="
if ! id coretest >/dev/null 2>&1; then
  sudo useradd --create-home --shell /bin/bash coretest
fi
TEST_PASSWORD="$(openssl rand -hex 24)"
printf "coretest:%s\\n" "$TEST_PASSWORD" | sudo chpasswd
sudo mkdir -p /run/sshd
sudo ssh-keygen -A
sudo sh -c '
  ulimit -Sn "$1" || exit 1
  echo "SSHD_RLIMIT_NOFILE soft=$(ulimit -Sn) hard=$(ulimit -Hn)"
  exec /usr/sbin/sshd -D -e -p 2222 -o ListenAddress=127.0.0.1 \
    -o PasswordAuthentication=yes -o KbdInteractiveAuthentication=no \
    -o PermitEmptyPasswords=no -o UsePAM=no -o AllowUsers=coretest
' sshd "$TEST_NOFILE_LIMIT" > "$SSHD_LOG" 2>&1 &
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
server.listen(2048)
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

cat > "$RUN_DIR/core.env" <<ENV
TRANSPORT=SSH
HOST=127.0.0.1
HOST_PORT=2222
USERNAME=coretest
PASSWORD=$TEST_PASSWORD
SOCKS_ADDR=127.0.0.1:1080
KEEPALIVE=15
VERIFY_TLS=0
HOSTKEY_AUTO_PIN=1
HOSTKEY_FILE=/tmp/passwall-ssh-core-capacity-hostkey
MAX_CLIENTS=$MAX_CLIENTS
ENV

echo "===== START SSH-CORE (MAX_CLIENTS=$MAX_CLIENTS) ====="
"$CORE_BIN" -env "$RUN_DIR/core.env" -max-clients "$MAX_CLIENTS" \
  -log "$CORE_LOG" > "$CORE_STDOUT" 2>&1 &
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

limit = int(sys.argv[1])
results = []
active = {}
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

def connect_client(index):
    sock = None
    keep = False
    try:
        sock = socket.create_connection(("127.0.0.1", 1080), timeout=10)
        sock.settimeout(60)
        sock.sendall(bytes((5, 1, 0)))
        if recv_exact(sock, 2) != bytes((5, 0)):
            raise RuntimeError("SOCKS greeting rejected")
        request = bytes((5, 1, 0, 1, 127, 0, 0, 1, 3333 >> 8, 3333 & 255))
        sock.sendall(request)
        reply = recv_exact(sock, 10)
        if len(reply) != 10 or reply[1] != 0:
            raise RuntimeError("SOCKS CONNECT failed: " + repr(reply))
        sock.sendall(payload)
        if recv_exact(sock, len(payload)) != payload:
            raise RuntimeError("initial echo mismatch or early EOF")
        with lock:
            active[index] = sock
            results.append((index, "PASS"))
        keep = True
    except Exception as exc:
        with lock:
            results.append((index, "FAIL " + str(exc)))
    finally:
        if sock and not keep:
            sock.close()

threads = [threading.Thread(target=connect_client, args=(i,)) for i in range(limit)]
for thread in threads:
    thread.start()
for thread in threads:
    thread.join()

passed = sum(result == "PASS" for _, result in results)
failed = [(index, result) for index, result in results if result != "PASS"]
print(f"ACTIVE_CLIENTS={limit} SUCCESS={passed} FAILED={len(failed)}")
for index, result in failed[:30]:
    print(f"client {index}: {result}")
if passed != limit:
    for sock in active.values():
        sock.close()
    sys.exit(1)
print(f"PASS: all {limit} SOCKS clients remain active")

try:
    print(f"===== PROBE CONNECTION {limit + 1} AT CAPACITY =====")
    probe = socket.create_connection(("127.0.0.1", 1080), timeout=10)
    try:
        probe.settimeout(10)
        try:
            extra = probe.recv(1)
        except (ConnectionResetError, ConnectionAbortedError):
            extra = b""
        if extra != b"":
            raise RuntimeError("overflow socket was not closed: " + repr(extra))
    finally:
        probe.close()
    print(f"PASS: connection {limit + 1} was closed by the capacity guard")

    print(f"===== VERIFY EXISTING CLIENTS AFTER OVERFLOW =====")
    checked = 0
    for index in range(limit):
        sock = active[index]
        check = f"after-overflow-client-{index:03d}".encode()
        sock.sendall(check)
        if recv_exact(sock, len(check)) != check:
            raise RuntimeError(f"existing client {index} failed after overflow rejection")
        checked += 1
    print(f"PASS: {checked}/{limit} existing clients still transferred data")
finally:
    for sock in active.values():
        try:
            sock.close()
        except OSError:
            pass
PY

if grep -Fq "max clients reached" "$CORE_LOG" "$CORE_STDOUT" 2>/dev/null; then
  echo "FAIL: routine capacity rejection leaked into SSH-Core logs"
  exit 1
fi
echo "PASS: capacity rejection remains silent in SSH-Core logs"

echo "===== VERIFY RUNTIME AUTO-DETECTION (NO MAX_CLIENTS OVERRIDE) ====="
AUTO_EXPECTED="$("$RUN_DIR/client-capacity-test" --host-expected)"
case "$AUTO_EXPECTED" in
  ''|*[!0-9]*) echo "Invalid host auto-detection expectation: $AUTO_EXPECTED"; exit 2 ;;
esac
kill "$CORE_PID"
wait "$CORE_PID" 2>/dev/null || true
CORE_PID=""
cat > "$RUN_DIR/core-auto.env" <<ENV
TRANSPORT=SSH
HOST=127.0.0.1
HOST_PORT=2222
USERNAME=coretest
PASSWORD=$TEST_PASSWORD
SOCKS_ADDR=127.0.0.1:1080
KEEPALIVE=15
VERIFY_TLS=0
HOSTKEY_AUTO_PIN=1
HOSTKEY_FILE=/tmp/passwall-ssh-core-capacity-hostkey
ENV
if grep -q '^MAX_CLIENTS=' "$RUN_DIR/core-auto.env"; then
  echo "FAIL: auto-detection environment unexpectedly contains MAX_CLIENTS"
  exit 1
fi
: > "$CORE_LOG"
: > "$CORE_STDOUT"
"$CORE_BIN" -env "$RUN_DIR/core-auto.env" -log "$CORE_LOG" \
  > "$CORE_STDOUT" 2>&1 &
CORE_PID=$!
for i in $(seq 1 60); do
  if grep -q 'SOCKS5 Listening' "$CORE_LOG" "$CORE_STDOUT" 2>/dev/null; then break; fi
  if ! kill -0 "$CORE_PID" 2>/dev/null; then
    cat "$CORE_LOG" "$CORE_STDOUT" 2>/dev/null || true
    echo "FAIL: SSH-Core auto-detection startup exited early"
    exit 1
  fi
  sleep 1
done
if ! grep -q 'SOCKS5 Listening' "$CORE_LOG" "$CORE_STDOUT" 2>/dev/null; then
  cat "$CORE_LOG" "$CORE_STDOUT" 2>/dev/null || true
  echo "FAIL: SSH-Core auto-detection startup did not open SOCKS"
  exit 1
fi
if ! grep -Fq "SOCKS client capacity: $AUTO_EXPECTED" "$CORE_LOG" "$CORE_STDOUT" 2>/dev/null; then
  cat "$CORE_LOG" "$CORE_STDOUT" 2>/dev/null || true
  echo "FAIL: runtime auto-detected capacity did not match sysinfo/RLIMIT_NOFILE"
  echo "EXPECTED_AUTO_CAPACITY=$AUTO_EXPECTED"
  exit 1
fi
echo "PASS: runtime auto-detection selected $AUTO_EXPECTED clients without MAX_CLIENTS or -max-clients"

echo "===== CORE LOG ====="
cat "$CORE_LOG" 2>/dev/null || cat "$CORE_STDOUT"
