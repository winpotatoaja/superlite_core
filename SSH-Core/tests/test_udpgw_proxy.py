#!/usr/bin/env python3
"""Host-side end-to-end test for the C HEV SOCKS5/UDPGW adapter."""
import socket
import struct
import subprocess
import sys
import threading
import time


def recv_exact(sock, length):
    data = bytearray()
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        if not chunk:
            raise EOFError("unexpected EOF")
        data.extend(chunk)
    return bytes(data)


def socks_handshake(sock):
    sock.sendall(b"\x05\x01\x00")
    if recv_exact(sock, 2) != b"\x05\x00":
        raise AssertionError("local SOCKS5 no-auth negotiation failed")


def read_socks_address(sock, atyp):
    if atyp == 1:
        return recv_exact(sock, 4)
    if atyp == 4:
        return recv_exact(sock, 16)
    if atyp == 3:
        length = recv_exact(sock, 1)
        return length + recv_exact(sock, length[0])
    raise AssertionError(f"unknown upstream SOCKS5 ATYP: {atyp}")


def main(binary):
    upstream = socket.socket()
    upstream.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    upstream.bind(("127.0.0.1", 0))
    upstream.listen(8)
    upstream_port = upstream.getsockname()[1]
    upstream.settimeout(0.2)

    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    listen_port = probe.getsockname()[1]
    probe.close()

    results = {"tcp": False, "udp": False}
    errors = []
    stop = threading.Event()

    def upstream_session(conn):
        try:
            conn.settimeout(4)
            if recv_exact(conn, 3) != b"\x05\x01\x00":
                raise AssertionError("adapter did not request upstream no-auth")
            conn.sendall(b"\x05\x00")
            header = recv_exact(conn, 4)
            if header[:3] != b"\x05\x01\x00":
                raise AssertionError(f"unexpected upstream command: {header!r}")
            address = read_socks_address(conn, header[3])
            port = struct.unpack("!H", recv_exact(conn, 2))[0]
            conn.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")

            if header[3] == 1 and address == socket.inet_aton("127.0.0.1") and port == 7300:
                frame_len = struct.unpack("<H", recv_exact(conn, 2))[0]
                packet = recv_exact(conn, frame_len)
                if packet[0] != 0 or packet[3:7] != socket.inet_aton("8.8.8.8"):
                    raise AssertionError(f"unexpected UDPGW flags or destination: {packet!r}")
                if struct.unpack("!H", packet[7:9])[0] != 53 or packet[9:] != b"query":
                    raise AssertionError(f"unexpected UDPGW port or payload: {packet!r}")
                reply = (b"\x00" + packet[1:3] + socket.inet_aton("203.0.113.53") +
                         struct.pack("!H", 53) + b"answer")
                conn.sendall(struct.pack("<H", len(reply)) + reply)
                results["udp"] = True
                while not stop.is_set():
                    time.sleep(0.05)
            elif header[3] == 1 and address == socket.inet_aton("203.0.113.8") and port == 8080:
                payload = recv_exact(conn, len(b"tcp-check"))
                conn.sendall(payload)
                results["tcp"] = payload == b"tcp-check"
            else:
                raise AssertionError(f"unexpected upstream CONNECT target: {address!r}:{port}")
        except (EOFError, OSError):
            pass
        except Exception as exc:
            errors.append(exc)
        finally:
            conn.close()

    def accept_upstream():
        while not stop.is_set():
            try:
                conn, _ = upstream.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=upstream_session, args=(conn,), daemon=True).start()

    threading.Thread(target=accept_upstream, daemon=True).start()
    process = subprocess.Popen(
        [binary, "-listen", f"127.0.0.1:{listen_port}", "-upstream",
         f"127.0.0.1:{upstream_port}", "-udpgw-port", "7300"],
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    )
    try:
        deadline = time.time() + 5
        while True:
            try:
                tcp = socket.create_connection(("127.0.0.1", listen_port), timeout=0.2)
                break
            except OSError:
                if time.time() >= deadline:
                    stderr = process.stderr.read().decode("utf-8", "replace")
                    raise AssertionError(f"C adapter did not listen: {stderr}")
                time.sleep(0.05)

        tcp.settimeout(3)
        socks_handshake(tcp)
        tcp.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("203.0.113.8") + struct.pack("!H", 8080))
        reply = recv_exact(tcp, 10)
        if reply[:2] != b"\x05\x00":
            raise AssertionError(f"local TCP CONNECT refused: {reply!r}; mock_errors={errors}")
        tcp.sendall(b"tcp-check")
        if recv_exact(tcp, 9) != b"tcp-check":
            raise AssertionError("TCP CONNECT relay did not return echo payload")
        tcp.close()

        control = socket.create_connection(("127.0.0.1", listen_port), timeout=2)
        control.settimeout(3)
        socks_handshake(control)
        control.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        reply = recv_exact(control, 10)
        if reply[:4] != b"\x05\x00\x00\x01":
            raise AssertionError(f"UDP ASSOCIATE failed: {reply!r}")
        udp_port = struct.unpack("!H", reply[8:10])[0]

        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.settimeout(4)
        request = (b"\x00\x00\x00\x01" + socket.inet_aton("8.8.8.8") +
                   struct.pack("!H", 53) + b"query")
        udp.sendto(request, ("127.0.0.1", udp_port))
        response, _ = udp.recvfrom(1024)
        if response[:4] != b"\x00\x00\x00\x01":
            raise AssertionError(f"invalid SOCKS5 UDP response header: {response!r}")
        if socket.inet_ntoa(response[4:8]) != "203.0.113.53":
            raise AssertionError(f"invalid UDPGW response source address: {response!r}")
        if struct.unpack("!H", response[8:10])[0] != 53 or response[10:] != b"answer":
            raise AssertionError(f"invalid UDPGW response source port or data: {response!r}")
        udp.close()
        control.close()

        deadline = time.time() + 2
        while time.time() < deadline and not all(results.values()):
            if errors:
                raise errors[0]
            time.sleep(0.02)
        if errors:
            raise errors[0]
        if not all(results.values()):
            raise AssertionError(f"integration checks incomplete: {results}")
        print("PASS: C adapter SOCKS5 CONNECT relay")
        print("PASS: C adapter UDP ASSOCIATE -> SSH SOCKS5 CONNECT -> UDPGW framing -> UDP response")
    finally:
        stop.set()
        upstream.close()
        process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=2)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(f"Usage: {sys.argv[0]} /path/to/passwall-ssh-udpgw-proxy")
    main(sys.argv[1])
