#!/usr/bin/env python3
"""Source-level regression guards for six SSH-Core follow-up fixes."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
core = (ROOT / "ssh-core.c").read_text()
tls = (ROOT / "tls_engine.c").read_text()
patch15 = (ROOT / "tools/libssh2/patches/15-channel-window-control.py").read_text()
patch22 = (ROOT / "tools/libssh2/patches/22-session-idle-pump-keepalive-ack.py").read_text()
patch23 = (ROOT / "tools/libssh2/patches/23-pipelined-direct-tcpip-open.py").read_text()

def require(condition, message):
    if not condition:
        raise SystemExit("FAIL: " + message)

# 1. A remote target timeout fails only its local SOCKS request.
require("g_pending_op == PENDING_OPEN &&\n                        g_pending_client == c" in core,
        "hard timeout is not scoped to the exact transport-blocked OPEN")
require("remote target timed out" in core and
        "send_socks_err_and_close(epfd, c, 0x04)" in core,
        "remote target timeout does not fail its SOCKS owner")
require("libssh2_channel_direct_tcpip_open_is_sent(c->open_request)" in core,
        "remote-target timeout can fire before the OPEN packet is sent")
require("if (libssh2_channel_direct_tcpip_open_is_sent(c->open_request) &&" in core,
        "target timeout isn't gated by the OPEN SENT state")
require("libssh2_channel_direct_tcpip_open_is_sent" in patch23,
        "libssh2 SENT-state query API is missing")

# 2. Preserve TLS Engine memory for callbacks: stop/join, terminal flags,
# session_free, then destroy the engine.
tail = core[core.index("int tls_engine_joined = (uctx.tls == NULL);"):]
order = [
    tail.index("tls_engine_stop(uctx.tls"),
    tail.index("tls_engine_join(uctx.tls)"),
    tail.index("uctx.tx_terminal = 1;"),
    tail.index("session_free_with_deadline(\n            &session"),
    tail.index("tls_engine_destroy(uctx.tls)"),
]
require(order == sorted(order), "TLS/libssh2 shutdown lifetime order is unsafe")
require("Local close_notify is sent" in tls,
        "TLS shutdown still waits for peer close_notify")

# 3. Capacity is sixteen global with at most eight outstanding for one target.
require("#define SSH_CORE_DIRECT_TCPIP_OPEN_MAX 16U" in core and
        "#define SSH_CORE_DIRECT_TCPIP_OPEN_PER_TARGET_MAX 8U" in core,
        "SSH-Core global/per-target OPEN limits are missing")
require("pending_opens_for_target(c)" in core and
        "next_eligible_open_client()" in core and
        "start_queued_open_clients(" in core,
        "OPEN scheduler does not isolate a saturated destination")

# 4. O(N) snapshot and correct round-robin cursor.
require("client_conn_t *relay_rr_clients[MAX_CLIENTS_LIMIT]" in core and
        "relay_rr_clients[relay_rr_index++]" in core,
        "scheduler still does repeated linked-list lookup")
require("relay_rr_clients[next_index]->client_id" in core,
        "round-robin cursor does not resume at the next unprocessed client")

# 5. Session pump reports progress when 1..63 packets precede inbound EAGAIN.
require("return packets > 0U ? 1 : 0;" in patch22,
        "session packet pump loses progress before EAGAIN")

# 6. 16 KiB initial window and 8 KiB min quantum based on active relay channels.
require("#define S2C_SSH_WINDOW_INITIAL_SIZE 16384U" in core and
        "#define S2C_SSH_READ_QUANTUM_MIN_BYTES 8192U" in core and
        "uint64_t active_relays = 0U;" in core,
        "SSH-Core active-relay window budget is not synchronized")
require("WINDOW_BYTES = 16 * 1024" in patch15,
        "libssh2 direct-tcpip initial window is not 16 KiB")
require("MAX_INFLIGHT = 16" in patch23 and
        "#define LIBSSH2_DIRECT_TCPIP_OPEN_MAX    16U" in patch23,
        "libssh2 direct-tcpip OPEN pipeline is not sixteen")

print("PASS: six SSH-Core regression guard groups")
