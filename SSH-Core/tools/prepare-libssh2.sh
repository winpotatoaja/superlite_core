#!/bin/sh
set -eu

if [ "$#" -ne 1 ]; then
    echo "Usage: $0 <libssh2-source-directory>" >&2
    exit 2
fi

LIBSSH2_SRC=$(CDPATH= cd -- "$1" && pwd)
SSH_CORE_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
PROJECT_ROOT=$(CDPATH= cd -- "$SSH_CORE_ROOT/.." && pwd)
PATCH_DIR="$SSH_CORE_ROOT/tools/libssh2/patches"

[ -d "$LIBSSH2_SRC/src" ] || {
    echo "Invalid libssh2 source directory: $LIBSSH2_SRC" >&2
    exit 2
}

run_patch() {
    script=$1
    shift
    python3 "$PATCH_DIR/$script" "$LIBSSH2_SRC" "$@"
}

# The patch sequence is intentionally explicit: later changes rely on
# structures and helpers introduced by earlier patches.
run_patch 01-timing-and-queue-diagnostics.py
run_patch 02-parallel-chacha-decrypt.py
run_patch 03-worker-owned-decrypt.py
run_patch 04-poly1305-worker-pipeline.py
run_patch 05-authenticate-before-decrypt.py
run_patch 06-mips32-crypto-compiler-flags.py
run_patch 07-worker-lifecycle-hardening.py
run_patch 08-mips32-chacha-assembly.py "$PROJECT_ROOT"
run_patch 09-mips32-poly1305-assembly.py "$PROJECT_ROOT"
run_patch 10-out-of-place-authenticated-decrypt.py
run_patch 11-reduce-padding-copy.py
run_patch 12-crypto-path-accounting.py
run_patch 13-owner-poly1305-execution.py
run_patch 14-worker-hotpath-cleanup.py
run_patch 15-channel-window-control.py
run_patch 16-runtime-worker-controls.py
run_patch 17-transport-and-worker-hardening.py "$PROJECT_ROOT"
run_patch 18-aes-ctr-bulk-and-transport.py "$PROJECT_ROOT"
run_patch 19-crypto-diagnostics.py "$PROJECT_ROOT"
run_patch 20-hmac-context-reuse.py "$PROJECT_ROOT"
run_patch 21-crypto-error-path-hardening.py
run_patch 22-session-idle-pump-keepalive-ack.py
run_patch 23-pipelined-direct-tcpip-open.py

test -s "$LIBSSH2_SRC/src/transport.c"
test -s "$LIBSSH2_SRC/src/cipher-chachapoly.c"
test -s "$SSH_CORE_ROOT/libssh2_diag.h"

echo "PASS: libssh2 production patch set prepared."
