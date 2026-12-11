#!/usr/bin/env python3
"""Exercise the production SSH-Core daemon against a loopback libssh server."""
import concurrent.futures
import os
import re
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time


def read_exact(sock, length):
    chunks = bytearray()
    while len(chunks) < length:
        part = sock.recv(length - len(chunks))
        if not part:
            raise RuntimeError("SOCKS peer closed before the full reply arrived")
        chunks.extend(part)
    return bytes(chunks)


def file_text(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as stream:
            return stream.read()
    except FileNotFoundError:
        return ""


def wait_for_log(path, needle, process, timeout=12.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if needle in file_text(path):
            return
        if process.poll() is not None:
            raise RuntimeError(
                "process exited before log marker " + repr(needle) +
                "\n" + file_text(path)
            )
        time.sleep(0.05)
    raise RuntimeError(
        "timed out waiting for " + repr(needle) + "\n" + file_text(path)
    )


def wait_for_log_count(path, needle, count, process, timeout=12.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if file_text(path).count(needle) >= count:
            return
        if process.poll() is not None:
            raise RuntimeError(
                "process exited before log marker count " + repr(needle) +
                " x" + str(count) + "\\n" + file_text(path)
            )
        time.sleep(0.05)
    raise RuntimeError(
        "timed out waiting for " + repr(needle) + " x" + str(count) +
        "\\n" + file_text(path)
    )


def wait_for_log_count(path, needle, count, process, timeout=12.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if file_text(path).count(needle) >= count:
            return
        if process.poll() is not None:
            raise RuntimeError(
                "process exited before log marker count " + repr(needle) +
                " x" + str(count) + "\\n" + file_text(path)
            )
        time.sleep(0.05)
    raise RuntimeError(
        "timed out waiting for " + repr(needle) + " x" + str(count) +
        "\\n" + file_text(path)
    )


def wait_for_port(port, process, log_path, timeout=15.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError("SSH-Core exited during startup:\n" + file_text(log_path))
        try:
            probe = socket.create_connection(("127.0.0.1", port), timeout=0.2)
            probe.close()
            return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError("SSH-Core SOCKS listener did not become ready:\n" + file_text(log_path))


def start_server(server_bin, port, mode, hostkey, log_path):
    log_file = open(log_path, "w", encoding="utf-8")
    process = subprocess.Popen(
        [server_bin, str(port), mode, hostkey],
        stdout=log_file,
        stderr=subprocess.STDOUT,
    )
    wait_for_log(log_path, "SERVER: listening on", process)
    return process, log_file


def start_daemon(daemon_bin, ssh_port, socks_port, log_path, temp_dir):
    env = os.environ.copy()
    env["ASAN_OPTIONS"] = "detect_leaks=0:abort_on_error=1:strict_string_checks=1"
    env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
    process = subprocess.Popen(
        [
            daemon_bin,
            "-workers", "1",
            "-transport", "TCP",
            "-host", "127.0.0.1",
            "-port", str(ssh_port),
            "-user", "pipeline-test",
            "-pass", "pipeline-test",
            "-socks", "127.0.0.1:" + str(socks_port),
            "-max-clients", "64",
            "-idle-timeout", "0",
            "-keepalive", "0",
            "-log-backpressure", "1",
            "-log", log_path,
        ],
        stdout=open(log_path + ".stdout", "w"),
        stderr=subprocess.STDOUT,
        env=env,
    )
    wait_for_port(socks_port, process, log_path)
    return process


def open_socks(port, destination_port, wait_open=True, timeout=18.0):
    sock = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    sock.settimeout(timeout)
    sock.sendall(b"\x05\x01\x00")
    if read_exact(sock, 2) != b"\x05\x00":
        sock.close()
        raise RuntimeError("SOCKS5 no-auth negotiation failed")
    request = (
        b"\x05\x01\x00\x01\x7f\x00\x00\x01" +
        struct.pack("!H", destination_port)
    )
    sock.sendall(request)
    if wait_open:
        reply = read_exact(sock, 10)
        if reply[0] != 5 or reply[1] != 0:
            sock.close()
            raise RuntimeError(
                "direct-tcpip OPEN failed for target port " +
                str(destination_port) + ": " + reply.hex()
            )
    return sock


def close_with_reset(sock):
    if sock is None:
        return
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    except OSError:
        pass
    try:
        sock.close()
    except OSError:
        pass


def wait_daemon_exit(process, log_path, timeout=10.0):
    try:
        rc = process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=2.0)
        raise RuntimeError("SSH-Core did not stop within the shutdown budget:\n" +
                           file_text(log_path))
    return rc


def check_sanitizer_log(path):
    content = file_text(path) + "\n" + file_text(path + ".stdout")
    forbidden = ("ERROR: AddressSanitizer", "AddressSanitizer:DEADLYSIGNAL",
                 "runtime error:", "UndefinedBehaviorSanitizer:", "LeakSanitizer:")
    for marker in forbidden:
        if marker in content:
            raise RuntimeError("sanitizer finding " + marker + ":\n" + content[-8000:])


def phase_echo(server_bin, daemon_bin, hostkey, work_dir):
    server_log = os.path.join(work_dir, "echo-server.log")
    daemon_log = os.path.join(work_dir, "echo-daemon.log")
    server, server_file = start_server(server_bin, 22451, "echo", hostkey, server_log)
    daemon = None
    sockets = []
    try:
        daemon = start_daemon(daemon_bin, 22451, 1081, daemon_log, work_dir)
        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=32) as executor:
                sockets = list(executor.map(
                    lambda index: open_socks(1081, 41000),
                    range(32)
                ))
        except Exception as exc:
            raise RuntimeError(
                "SOCKS echo connect failed: " + str(exc) +
                "\\n--- echo SSH server log ---\\n" + file_text(server_log) +
                "\\n--- SSH-Core daemon log ---\\n" + file_text(daemon_log)
            ) from exc

        # Reset half of the live relay clients while the other half continues
        # carrying data. This exercises list unlink, round-robin cursor repair,
        # and continued scheduling of the surviving channels.
        for sock in sockets[:16]:
            close_with_reset(sock)
        time.sleep(0.15)

        def echo_round(item):
            index, sock = item
            payload = (("relay-%02d:" % index).encode("ascii") +
                       bytes([index]) * (16 * 1024))
            sock.sendall(payload)
            received = read_exact(sock, len(payload))
            if received != payload:
                raise RuntimeError("loopback echo mismatch on client " + str(index))

        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as executor:
            list(executor.map(echo_round, enumerate(sockets[16:], start=16)))

        # Leave live channels present while requesting daemon shutdown. The
        # server socket remains up so the normal disconnect path is exercised.
        daemon.send_signal(signal.SIGTERM)
        shutdown_rc = wait_daemon_exit(daemon, daemon_log)
        if shutdown_rc != 0:
            raise RuntimeError("graceful SSH-Core shutdown returned " + str(shutdown_rc) +
                               "\\n" + file_text(daemon_log) +
                               "\\n" + file_text(daemon_log + ".stdout"))
        daemon = None
        for sock in sockets[16:]:
            try:
                sock.close()
            except OSError:
                pass
        sockets = []
        check_sanitizer_log(daemon_log)
    finally:
        for sock in sockets:
            close_with_reset(sock)
        if daemon is not None and daemon.poll() is None:
            daemon.send_signal(signal.SIGTERM)
            try:
                daemon.wait(timeout=3)
            except subprocess.TimeoutExpired:
                daemon.kill()
                daemon.wait(timeout=2)
        if server.poll() is None:
            server.send_signal(signal.SIGTERM)
            try:
                server.wait(timeout=3)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait(timeout=2)
        server_file.close()


def phase_dns_reserve(server_bin, daemon_bin, hostkey, work_dir):
    server_log = os.path.join(work_dir, "dns-reserve-server.log")
    daemon_log = os.path.join(work_dir, "dns-reserve-daemon.log")
    server, server_file = start_server(
        server_bin, 22452, "dns-reserve", hostkey, server_log
    )
    daemon = None
    pending_sockets = []
    dns_socket = None
    try:
        daemon = start_daemon(daemon_bin, 22452, 1082, daemon_log, work_dir)

        # Nine concurrent OPENs to one target must produce only eight
        # server-side requests; the ninth stays queued behind the per-target cap.
        for _ in range(9):
            pending_sockets.append(open_socks(1082, 50000, wait_open=False))

        wait_for_log(server_log, "holding non-DNS OPEN #8", server, timeout=12.0)
        time.sleep(0.2)
        same_target = re.findall(
            r"holding non-DNS OPEN #\d+ port=50000", file_text(server_log)
        )
        if len(same_target) != 8:
            raise RuntimeError(
                "per-target OPEN cap was not eight; observed=" +
                repr(same_target) + "\n" + file_text(server_log)
            )

        # The ninth same-target request is locally queued by the per-target
        # admission cap. Holding the first eight OPEN confirmations for longer
        # than SSH_OPEN_SOFT_TO_MS must not expire this ninth local waiter:
        # it has not entered libssh2 and has no remote OPEN deadline yet.
        time.sleep(16.0)
        queued_socket = pending_sockets[8]
        queued_socket.settimeout(0.2)
        try:
            early_reply = queued_socket.recv(10)
        except socket.timeout:
            early_reply = None
        if early_reply is not None:
            raise RuntimeError(
                "per-target FIFO waiter expired before libssh2 admission; "
                "unexpected SOCKS reply/close=" + repr(early_reply) +
                "\\n--- SSH-Core daemon log ---\\n" + file_text(daemon_log)
            )
        queued_socket.settimeout(18.0)

        # Four other unique non-DNS destinations fill the remaining four
        # non-DNS slots (global ceiling 12); four more slots stay reserved for DNS.
        for index in range(4):
            pending_sockets.append(
                open_socks(1082, 50001 + index, wait_open=False)
            )

        wait_for_log(server_log, "holding non-DNS OPEN #12", server, timeout=12.0)
        time.sleep(0.3)
        held = re.findall(r"holding non-DNS OPEN #(\d+)", file_text(server_log))
        unique_target_counts = [
            len(re.findall(r"holding non-DNS OPEN #\d+ port=" + str(port),
                           file_text(server_log)))
            for port in range(50001, 50005)
        ]
        if (not held or max(int(value) for value in held) != 12 or
                len(same_target) != 8 or unique_target_counts != [1, 1, 1, 1]):
            raise RuntimeError(
                "per-target/global non-DNS OPEN limits were violated; held=" +
                repr(held) + " same_target=" + repr(same_target) +
                " unique_targets=" + repr(unique_target_counts) +
                "\n" + file_text(server_log)
            )

        try:
            dns_socket = open_socks(1082, 53, wait_open=True, timeout=8.0)
        except Exception as exc:
            raise RuntimeError(
                "reserved DNS SOCKS connect failed: " + str(exc) +
                "\\n--- DNS-reserve SSH server log ---\\n" + file_text(server_log) +
                "\\n--- SSH-Core daemon log ---\\n" + file_text(daemon_log)
            ) from exc
        probe = b"DNS-PORT-53-RESERVED-SLOT"
        dns_socket.sendall(probe)
        if read_exact(dns_socket, len(probe)) != probe:
            raise RuntimeError("reserved DNS channel did not relay its payload")

        # The held OPEN tokens must remain owned until their SSH session is
        # reclaimed; closing local SOCKS sockets must not free/reuse those IDs.
        for sock in pending_sockets:
            close_with_reset(sock)
        pending_sockets = []
        dns_socket.close()
        dns_socket = None

        # Drop the SSH transport with orphan OPENs still outstanding, then
        # ask the production daemon to tear down the session immediately.
        server.kill()
        server.wait(timeout=3)
        daemon.send_signal(signal.SIGTERM)
        shutdown_rc = wait_daemon_exit(daemon, daemon_log, timeout=10.0)
        if shutdown_rc < 0:
            raise RuntimeError("SSH-Core was terminated by signal " + str(-shutdown_rc) +
                               "\\n" + file_text(daemon_log) +
                               "\\n" + file_text(daemon_log + ".stdout"))
        daemon = None
        check_sanitizer_log(daemon_log)
    finally:
        for sock in pending_sockets:
            close_with_reset(sock)
        if dns_socket is not None:
            close_with_reset(dns_socket)
        if daemon is not None and daemon.poll() is None:
            daemon.send_signal(signal.SIGTERM)
            try:
                daemon.wait(timeout=3)
            except subprocess.TimeoutExpired:
                daemon.kill()
                daemon.wait(timeout=2)
        if server.poll() is None:
            server.kill()
            server.wait(timeout=2)
        server_file.close()



def phase_orphan_capacity(server_bin, daemon_bin, hostkey, work_dir):
    server_log = os.path.join(work_dir, "orphan-capacity-server.log")
    daemon_log = os.path.join(work_dir, "orphan-capacity-daemon.log")
    server, server_file = start_server(
        server_bin, 22453, "orphan-hold", hostkey, server_log
    )
    daemon = None
    queued_socket = None
    try:
        daemon = start_daemon(daemon_bin, 22453, 1083, daemon_log, work_dir)

        # The policy reserves four global slots for DNS: fill twelve unique
        # non-DNS targets and four DNS OPENs to reach all sixteen in-flight slots.
        for index in range(16):
            destination_port = 51000 + index if index < 12 else 53
            sock = open_socks(1083, destination_port, wait_open=False)
            wait_for_log(
                server_log, "holding OPEN #" + str(index + 1), server, timeout=8.0
            )
            close_with_reset(sock)
            target_marker = "target=127.0.0.1:" + str(destination_port)
            if destination_port == 53:
                wait_for_log_count(
                    daemon_log, target_marker, index - 11, daemon, timeout=5.0
                )
            else:
                wait_for_log(daemon_log, target_marker, daemon, timeout=5.0)
            if index == 0 and daemon.poll() is not None:
                raise RuntimeError("one orphan OPEN incorrectly stopped SSH-Core")
            time.sleep(0.05)

        if daemon.poll() is not None:
            raise RuntimeError("SSH-Core stopped before the OPEN pipeline was exhausted")

        # Sixteen SENT orphan tokens consume every slot. New demand must now
        # initiate one controlled session recovery, not age out individual IDs.
        queued_socket = open_socks(1083, 52000, wait_open=False)
        wait_for_log(
            daemon_log,
            "all 16 pipeline slots are orphaned and new requests are queued",
            daemon,
            timeout=8.0,
        )
        recovery_rc = wait_daemon_exit(daemon, daemon_log, timeout=8.0)
        if recovery_rc != 1:
            raise RuntimeError(
                "orphan-capacity recovery returned " + str(recovery_rc) +
                " instead of controlled session restart\n" +
                file_text(daemon_log) + "\n" + file_text(daemon_log + ".stdout")
            )
        daemon = None
        close_with_reset(queued_socket)
        queued_socket = None
        check_sanitizer_log(daemon_log)
    finally:
        if queued_socket is not None:
            close_with_reset(queued_socket)
        if daemon is not None and daemon.poll() is None:
            daemon.send_signal(signal.SIGTERM)
            try:
                daemon.wait(timeout=3)
            except subprocess.TimeoutExpired:
                daemon.kill()
                daemon.wait(timeout=2)
        if server.poll() is None:
            server.kill()
            server.wait(timeout=2)
        server_file.close()


def main():
    if len(sys.argv) != 3:
        raise SystemExit("usage: run-production-daemon-tests.py SERVER_BIN SSH_CORE_BIN")
    server_bin, daemon_bin = sys.argv[1:]
    work_dir = tempfile.mkdtemp(prefix="passwall-ssh-core-daemon-test-")
    hostkey = os.path.join(work_dir, "ssh_host_ecdsa_key")
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ecdsa", "-b", "256", "-N", "", "-f", hostkey],
        check=True,
    )
    phase_echo(server_bin, daemon_bin, hostkey, work_dir)
    phase_dns_reserve(server_bin, daemon_bin, hostkey, work_dir)
    phase_orphan_capacity(server_bin, daemon_bin, hostkey, work_dir)
    print("PASS: production SSH-Core SOCKS/SSH loopback, scheduler, DNS reserve and orphan capacity tests")


if __name__ == "__main__":
    main()
