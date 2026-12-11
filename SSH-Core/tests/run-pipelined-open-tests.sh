#!/usr/bin/env bash
set -euo pipefail

BIN_DIR="$(cd -- "$(dirname -- "$0")" && pwd)"
WORK_DIR="\${RUNNER_TEMP:-/tmp}/passwall-pipelined-open-test"
mkdir -p "$WORK_DIR"
HOSTKEY="$WORK_DIR/ssh_host_ecdsa_key"
SERVER_LOG="$WORK_DIR/server.log"
SERVER_PID=""

cleanup() {
  if [[ -n "$SERVER_PID" ]]; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT

ssh-keygen -q -t ecdsa -b 256 -N '' -f "$HOSTKEY"

run_case() {
  local mode="$1" client_mode="$2" port="$3"
  local attempt
  "$BIN_DIR/pipelined-open-test-server" "$port" "$mode" "$HOSTKEY" \
    >"$SERVER_LOG" 2>&1 &
  SERVER_PID=$!
  for attempt in $(seq 1 100); do
    if grep -q 'listening on' "$SERVER_LOG" 2>/dev/null; then
      break
    fi
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then
      cat "$SERVER_LOG"
      echo "FAIL: test server exited before listening" >&2
      return 1
    fi
    sleep 0.05
  done
  if ! grep -q 'listening on' "$SERVER_LOG" 2>/dev/null; then
    cat "$SERVER_LOG"
    echo "FAIL: test server did not become ready" >&2
    return 1
  fi

  set +e
  "$BIN_DIR/pipelined-open-test-client" "$client_mode" "$port"
  local client_rc=$?
  wait "$SERVER_PID"
  local server_rc=$?
  set -e
  SERVER_PID=""
  cat "$SERVER_LOG"
  if [[ $client_rc -ne 0 || $server_rc -ne 0 ]]; then
    echo "FAIL: mode=$mode client_rc=$client_rc server_rc=$server_rc" >&2
    return 1
  fi
}

run_case reverse reverse 22441
run_case late late 22442
run_case hold timeout 22443
run_case pump pump 22444

echo "PASS: all pipelined direct-tcpip OPEN integration tests"
