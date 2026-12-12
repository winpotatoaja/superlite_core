#!/usr/bin/env python3
"""Source-level regression guards for SSH-Core lifecycle and scheduling fixes."""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
core = (ROOT / "ssh-core.c").read_text()
tls = (ROOT / "tls_engine.c").read_text()
patch15 = (ROOT / "tools/libssh2/patches/15-channel-window-control.py").read_text()
patch22 = (ROOT / "tools/libssh2/patches/22-session-idle-pump-keepalive-ack.py").read_text()
patch23 = (ROOT / "tools/libssh2/patches/23-pipelined-direct-tcpip-open.py").read_text()


def require(condition, message):
    if not condition:
        raise SystemExit("FAIL: " + message)


def section(source, start, end):
    begin = source.find(start)
    finish = source.find(end, begin + 1) if begin >= 0 else -1
    require(begin >= 0 and finish > begin,
            "source section missing: " + start)
    return source[begin:finish]


# 1. OPEN timeout states: only the actual send owner can pin the session;
# queued-behind tokens are canceled locally; orphan recovery is capacity-based.
require(re.search(r"g_pending_op\s*==\s*PENDING_OPEN\s*&&\s*g_pending_client\s*==\s*c", core) is not None and
        "|| send_owner" in core,
        "transport-blocked OPEN timeout is not scoped to the exact send owner")
require("libssh2_channel_direct_tcpip_open_is_sent(c->open_request)" in core,
        "remote-target timeout is not gated by SENT state")
require("send_socks_err_and_close(epfd, c, 0x04)" in core,
        "remote target timeout does not fail only its SOCKS request")
require("SSH_OPEN_ORPHAN_MAX_MS" not in core and
        "count_orphan_sent_direct_tcpip_opens()" in core and
        "all direct-tcpip OPEN pipeline slots orphaned" in core and
        "libssh2_session_pending_direct_tcpip_opens(session) >=" in core,
        "orphan recovery is not gated by full pipeline exhaustion and queued demand")
require("libssh2_channel_direct_tcpip_open_is_waiting_send_turn" in core and
        "libssh2_channel_direct_tcpip_open_cancel_queued" in core and
        "SSH_OPEN_SOFT_TO_MS" in core,
        "accepted but unsent queued OPEN tokens lack safe local timeout/cancel")
require("libssh2_channel_direct_tcpip_open_is_send_owner" in core,
        "hard OPEN timeout is not scoped to the actual serialized send owner")
require("SSH_CORE_DIRECT_TCPIP_OPEN_DNS_RESERVED 4U" in core and
        "c->target_port != 53U" in core,
        "DNS OPEN capacity is not reserved against web-target blackholes")
require("#define SSH_CORE_OPEN_TARGET_HASH_CAPACITY 2048U" in core and
        "open_target_hash(" in core and "open_target_slot_for(" in core and
        "g_open_target_slots" in core,
        "OPEN scheduler lacks its worker-local destination index")
require("pending_opens_for_target(" not in core and
        "queued_target_is_oldest(" not in core,
        "quadratic per-candidate OPEN destination scans remain")
start_closing = section(core, "static void start_closing_client",
                        "static int client_read_epoll_allowed")
require("release_client_admission_slot(c);" in start_closing,
        "OPEN orphan does not release local client admission capacity")
require("libssh2_channel_direct_tcpip_open_cancel_queued" in start_closing,
        "closing a queued-behind OPEN does not cancel its unsent token")
require("client_slot_reserved" in core and
        "release_client_admission_slot(c);" in core,
        "global client admission slot can be released more than once")

# 2. Queued OPEN EAGAIN must not inherit a stale session OUTBOUND flag.
pump = section(core, "static int pump_ssh_channels",
               "static int has_readable_relay_channel")
opening = section(pump, "if (c->state == ST_SSH_OPENING)",
                  "} else if (c->state == ST_RELAY)")
require("libssh2_channel_direct_tcpip_open_is_waiting_send_turn" in opening and
        opening.find("is_waiting_send_turn") <
        opening.find("libssh2_session_block_directions(session)"),
        "queued-behind OPEN EAGAIN can still become PENDING_OPEN from stale directions")

opening_wait_turn_start = opening.find(
    "} else if (open_rc == LIBSSH2_ERROR_EAGAIN) {"
)
opening_failure_start = opening.find(
    "} else {\n                    if (g_opening_client == c)",
    opening_wait_turn_start + 1
)
require(opening_wait_turn_start >= 0 and
        opening_failure_start > opening_wait_turn_start and
        "if (!libssh2_channel_direct_tcpip_open_is_waiting_send_turn" in
            opening[opening_wait_turn_start:opening_failure_start] and
        "must not close its SOCKS socket" in
            opening[opening_wait_turn_start:opening_failure_start],
        "queued-behind OPEN EAGAIN can still fall through to the SOCKS failure path")
require("libssh2_channel_direct_tcpip_open_is_waiting_send_turn" in patch23 and
        "libssh2_channel_direct_tcpip_open_is_send_owner" in patch23 and
        "libssh2_channel_direct_tcpip_open_cancel_queued" in patch23,
        "libssh2 OPEN API lacks send-turn ownership and safe cancellation")

# 3. Live round-robin cursor: unlink repairs it before storage can be freed.
unlink = section(core, "static void unlink_client_from_active_list",
                 "static int free_client_storage")
require("g_relay_rr_cursor == c" in unlink and
        "g_relay_rr_cursor = (rr_next == c) ? NULL : rr_next" in unlink,
        "unlink does not repair a cursor pointing at the removed client")
require("client_conn_t *relay_rr_start = g_relay_rr_cursor" in pump and
        "g_relay_rr_cursor = next;" in pump and
        "relay_rr_visited < relay_rr_limit" in pump,
        "relay scheduler does not walk using its live cursor")
require("relay_rr_cursor->client_id == relay_rr_start_id" in pump and
        "g_relay_rr_cursor = g_relay_rr_cursor->next" in pump,
        "a completed round-robin pass does not rotate")
require("relay_rr_clients[" not in pump and
        "g_relay_rr_next_client_id" not in core,
        "stale pointer/old ID snapshot scheduler remains")

# 4. No forced zero-timeout epoll spin while a serialized SSH operation waits.
force_block = section(core, "/* No zero-timeout epoll spin",
                      "uint32_t want_up = upstream_epoll_interest")
require("if (g_pending_op == PENDING_NONE &&" in force_block and
        "force_next_tick = 1;" in force_block,
        "force-next-tick is not gated while a libssh2 operation is pending")

# 5. S2C read quantum is computed once per scheduler pass and tracks S2C only.
require("long long      last_s2c_rx_ms;" in core and
        "#define S2C_ACTIVITY_WINDOW_MS 1000LL" in core,
        "S2C activity timestamp/window is missing")
require("c->last_s2c_rx_ms = c->last_activity_ms;" in pump and
        "c->last_s2c_rx_ms" in core,
        "S2C activity is not recorded when SSH payload arrives")
require("size_t s2c_read_quantum = s2c_read_quantum_for_clients();" in pump and
        pump.count("s2c_read_quantum_for_clients()") == 1 and
        "s2c_read_quantum_for_clients()" not in pump[pump.find("while (c &&"):],
        "S2C quantum is still recomputed inside the relay loop")
require("(c->s2c.used > 0U || recent_s2c_activity)" in core,
        "C2S-only traffic or generic activity still consumes S2C budget")

# 6. Session pump preserves progress on both inbound EAGAIN and no-new-packet
# returns after earlier packets were consumed in the same call.
require(patch22.count("return packets > 0U ? 1 : 0;") == 2,
        "session pump loses progress on one of its drained-input return paths")
pump_start = patch22.find("LIBSSH2_API int\nlibssh2_session_pump")
pump_end = patch22.find("\n'''", pump_start)
require(pump_start >= 0 and pump_end > pump_start and
        "if(rc >= 0)" in patch22[pump_start:pump_end] and
        "if(rc > 0)" not in patch22[pump_start:pump_end],
        "session pump still ignores zero-return packets consumed by transport_read")

# The session-free path must discard an incomplete OPEN transport packet
# before freeing its borrowed request buffer, and close remaining channels
# locally instead of retrying a mismatched partial packet forever.
session_free_patch = section(patch23, "def patch_session_free",
                             "def patch_public_header")
require("session->direct_open_send_pending" in session_free_patch and
        "session->packet.olen = 0;" in session_free_patch and
        "session->packet.odata = NULL;" in session_free_patch and
        "session->packet.osent = 0;" in session_free_patch and
        "session->packet.ototal_num = 0;" in session_free_patch and
        "session->socket_state = LIBSSH2_SOCKET_DISCONNECTED;" in session_free_patch,
        "session-free does not discard a pending OPEN transport buffer before token cleanup")

# 7. Pending direct-tcpip channel teardown removes queued DATA packets and
# rejects malformed OPEN confirmations with a zero remote packet size.
release_channel = section(patch23, "static void direct_open_release_channel",
                          "static void direct_open_release_request")
require("SSH_MSG_CHANNEL_DATA" in release_channel and
        "SSH_MSG_CHANNEL_EXTENDED_DATA" in release_channel and
        "_libssh2_packet_ask" in release_channel,
        "abandoned OPEN channel does not remove queued payload packets")
require("channel->local.close = 1;" in release_channel and
        "channel->remote.close = 1;" in release_channel,
        "abandoned OPEN channel is not marked closed before release")
require("remote_packet_size == 0U" in patch23 and
        "Invalid zero channel packet size" in patch23,
        "OPEN confirmation does not reject zero remote packet size")

# 8. Pipeline bounds and packet window values agree between daemon and patches.
require("#define SSH_CORE_DIRECT_TCPIP_OPEN_MAX 16U" in core and
        "#define SSH_CORE_DIRECT_TCPIP_OPEN_PER_TARGET_MAX 8U" in core,
        "SSH-Core global/per-target OPEN limits are missing")

# Local FIFO admission time must not consume the libssh2 OPEN response budget.
require(core.count("c->open_started_ms = now_ms();") == 1 and
        "if (c->open_request) {\n            /*\n             * This request has entered libssh2's OPEN pipeline." in core,
        "OPEN timeout starts before a queued request is admitted by libssh2")
require("MAX_INFLIGHT = 16" in patch23 and
        "#define LIBSSH2_DIRECT_TCPIP_OPEN_MAX    16U" in patch23,
        "libssh2 direct-tcpip OPEN limit is not sixteen")
require("WINDOW_BYTES = 2 * 1024 * 1024" in patch15 and
        "initial receive window 2 MiB" in patch15,
        "patch 15 values or diagnostic labels are not synchronized")
require("#define S2C_SSH_WINDOW_INITIAL_SIZE (2U * 1024U * 1024U)" in core and
        "#define S2C_SSH_READ_QUANTUM_MIN_BYTES 8192U" in core and
        "budget += active_relays * S2C_SSH_WINDOW_INITIAL_SIZE;" in core and
        "active_relays * (S2C_SSH_WINDOW_INITIAL_SIZE +" in core,
        "SSH-Core 2 MiB receive-window policy/budget is not synchronized")

# 9. Shutdown does not treat an ordinary ST_CLOSING channel as pinned caller
# memory, and session_free does not wait on a stopped TLS notify fd.
shutdown_guard = section(core, "static int has_pending_libssh2_work_for_shutdown",
                         "/* ============================================================")
require("g_pending_op != PENDING_NONE" in shutdown_guard and
        "c->write_pending && !c->write_waiting_window" in shutdown_guard and
        "c->state == ST_CLOSING" not in shutdown_guard,
        "shutdown skip predicate still treats all closing channels as pinned")
free_helper = section(core, "static int session_free_terminal_transport",
                      "static void on_sig")
require("libssh2_session_free(*session)" in free_helper and
        "wait_upstream_event" not in free_helper and
        "while (" not in free_helper,
        "terminal session_free still waits after TLS owner join")
shutdown_tail = core[core.find("int tls_engine_joined = (uctx.tls == NULL);"):]
order = [
    shutdown_tail.find("tls_engine_stop(uctx.tls"),
    shutdown_tail.find("tls_engine_join(uctx.tls)"),
    shutdown_tail.find("uctx.tx_terminal = 1;"),
    shutdown_tail.find("session_free_terminal_transport(&session)"),
    shutdown_tail.find("tls_engine_destroy(uctx.tls)"),
]
require(all(pos >= 0 for pos in order) and order == sorted(order),
        "TLS/libssh2 shutdown lifetime ordering is unsafe")
require("Local close_notify is sent" in tls,
        "TLS shutdown still waits for peer close_notify")

# 10. Upstream liveness is based on bytes received from the peer, not local TX.
recv_cb = section(core, "static ssize_t ssh_recv_cb_impl",
                  "/* Time the callback")
require("long long last_peer_rx_ms;" in core and
        ".last_peer_rx_ms = now_ms()" in core,
        "peer-RX liveness timestamp is not declared and initialized")
require(recv_cb.count("u->last_peer_rx_ms = received_at;") == 3 and
        recv_cb.count("u->last_activity_ms = received_at;") == 3,
        "one or more successful SSH receive paths do not refresh peer-RX time")
keepalive_scheduler = section(core, "int keepalive_due =",
                              "/* No zero-timeout epoll spin")
require("now_msec - uctx.last_peer_rx_ms" in keepalive_scheduler and
        "last_activity_ms" not in keepalive_scheduler,
        "keepalive scheduling still lets local TX activity postpone peer probes")
drain_helper = section(core, "static int settle_terminal_channel_read",
                       "static long long keepalive_reply_timeout_ms")
require("S2C drain forced: channel EOF" not in drain_helper and
        "upstream_read_stalled = 1;" in drain_helper,
        "per-channel forced-drain log spam remains")
require('log_red("Upstream forced teardown:' in core and
        "stalled_channels" in core and "incomplete_channels" in core,
        "aggregate upstream teardown diagnostics are missing")

# 11. Runtime uses 3-second SSH probes with a bounded 12-second reply timeout.
apply_script = (ROOT.parent / "package/passwall-ssh/files/usr/share/passwall-ssh/passwall-ssh-apply.sh").read_text()
timeout_helper = section(core, "static long long keepalive_reply_timeout_ms",
                         "static void note_keepalive_probe_sent")
require('write_env KEEPALIVE "3"' in apply_script,
        "runtime SSH keepalive interval is not three seconds")
require("interval * 3000LL" in timeout_helper and
        "timeout_ms < 12000LL" in timeout_helper and
        "timeout_ms = 12000LL" in timeout_helper,
        "3-second keepalive reply timeout is not bounded at twelve seconds")

# 12. TLS endpoint fallback covers the address pool with a bounded total budget.
require("#define TCP_CONNECT_MAX_ADDRS 32" in core and
        "#define TLS_CONNECT_MAX_ADDR_ATTEMPTS TCP_CONNECT_MAX_ADDRS" in core,
        "TLS fallback does not cover the full TCP candidate address limit")
require("#define TLS_CONNECT_TOTAL_TIMEOUT_MS 25000" in core and
        "#define TLS_HANDSHAKE_ATTEMPT_TIMEOUT_MS 4000" in core and
        "long long overall_deadline_ms" in core and
        "tls_connect_deadline_ms" in core,
        "TLS fallback lacks a shared deadline and bounded per-address handshake")
require('log_red("[TLS] TLS Engine handshake failed error=' not in core,
        "per-address TLS handshake failure details still flood the main log")

print("PASS: twelve SSH-Core regression guard groups")
