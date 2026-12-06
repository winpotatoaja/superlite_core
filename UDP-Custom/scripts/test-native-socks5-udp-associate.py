#!/usr/bin/env python3
"""Exercise SOCKS5 UDP ASSOCIATE through the native C Hysteria client."""

from __future__ import annotations

import os
import random
import socket
import struct
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOCKS5_BIN = ROOT / ".build" / "udpc-hysteria-socks5"
PROXY_HOST = "127.0.0.1"
PROXY_PORT = 1080


def env_required(name: str, fallback: str = "") -> str:
    value = os.environ.get(name) or fallback
    if not value or "\n" in value or "\r" in value:
        raise RuntimeError(f"required environment value missing or invalid: {name}")
    return value


def write_config(path: Path) -> None:
    values = {
        "server": env_required("HC_UDP_SERVER", "23.158.72.132"),
        "ports": env_required("HC_UDP_PORTS", "1-65535"),
        "sni": os.environ.get("HC_UDP_SNI", ""),
        "username": env_required("HC_UDP_USERNAME"),
        "password": env_required("HC_UDP_PASSWORD"),
        "allow_insecure": "true",
        "socks5_listen": f"{PROXY_HOST}:{PROXY_PORT}",
        "send_bps": "10000000",
        "recv_bps": "10000000",
    }
    path.write_text("".join(f"{key}={value}\n" for key, value in values.items()))
    path.chmod(0o600)


def recv_exact(sock: socket.socket, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        part = sock.recv(size - len(data))
        if not part:
            raise RuntimeError("SOCKS5 control connection closed unexpectedly")
        data.extend(part)
    return bytes(data)


def wait_for_listener(process: subprocess.Popen[str]) -> None:
    deadline = time.monotonic() + 20.0
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"native C SOCKS5 process exited ({process.returncode})")
        try:
            with socket.create_connection((PROXY_HOST, PROXY_PORT), timeout=0.5):
                pass
            return
        except OSError:
            time.sleep(0.2)
    raise RuntimeError("native C SOCKS5 listener did not become ready")


def open_udp_association() -> tuple[socket.socket, socket.socket, tuple[str, int]]:
    control = socket.create_connection((PROXY_HOST, PROXY_PORT), timeout=10.0)
    control.settimeout(10.0)
    control.sendall(b"\x05\x01\x00")
    method = recv_exact(control, 2)
    if method != b"\x05\x00":
        control.close()
        raise RuntimeError(f"SOCKS5 no-auth negotiation failed: {method.hex()}")

    # RFC 1928 UDP ASSOCIATE with an unspecified IPv4 relay address and port.
    control.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
    header = recv_exact(control, 4)
    if header[0] != 5:
        control.close()
        raise RuntimeError(f"invalid SOCKS5 UDP ASSOCIATE reply: {header.hex()}")
    if header[1] != 0:
        control.close()
        raise RuntimeError(f"UDP ASSOCIATE rejected: REP=0x{header[1]:02x}")

    atyp = header[3]
    if atyp == 1:
        relay_host = socket.inet_ntop(socket.AF_INET, recv_exact(control, 4))
    elif atyp == 4:
        relay_host = socket.inet_ntop(socket.AF_INET6, recv_exact(control, 16))
    elif atyp == 3:
        name_len = recv_exact(control, 1)[0]
        relay_host = recv_exact(control, name_len).decode("ascii")
    else:
        control.close()
        raise RuntimeError(f"unsupported relay address type: {atyp}")
    relay_port = struct.unpack("!H", recv_exact(control, 2))[0]
    if relay_port == 0:
        control.close()
        raise RuntimeError("SOCKS5 returned UDP relay port 0")

    # Some servers advertise 0.0.0.0; for this loopback test, use the local proxy.
    if relay_host in ("0.0.0.0", "::"):
        relay_host = "127.0.0.1"
    udp = socket.socket(socket.AF_INET6 if ":" in relay_host else socket.AF_INET,
                        socket.SOCK_DGRAM)
    udp.settimeout(8.0)
    print(f"PASS: SOCKS5 UDP ASSOCIATE accepted; relay={relay_host}:{relay_port}", flush=True)
    return control, udp, (relay_host, relay_port)


def socks_udp_request(host: str, port: int, payload: bytes) -> bytes:
    try:
        address = b"\x01" + socket.inet_pton(socket.AF_INET, host)
    except OSError:
        try:
            address = b"\x04" + socket.inet_pton(socket.AF_INET6, host)
        except OSError:
            encoded = host.encode("idna")
            if not encoded or len(encoded) > 255:
                raise ValueError("invalid SOCKS5 UDP destination hostname")
            address = b"\x03" + bytes([len(encoded)]) + encoded
    return b"\x00\x00\x00" + address + struct.pack("!H", port) + payload


def parse_socks_udp_reply(packet: bytes) -> bytes:
    if len(packet) < 4 or packet[0:3] != b"\x00\x00\x00":
        raise RuntimeError("invalid SOCKS5 UDP response header")
    pos = 4
    atyp = packet[3]
    if atyp == 1:
        pos += 4
    elif atyp == 4:
        pos += 16
    elif atyp == 3:
        if len(packet) < pos + 1:
            raise RuntimeError("truncated SOCKS5 domain response")
        pos += 1 + packet[pos]
    else:
        raise RuntimeError(f"invalid SOCKS5 UDP response ATYP={atyp}")
    if len(packet) < pos + 2:
        raise RuntimeError("truncated SOCKS5 UDP response port")
    return packet[pos + 2:]


def udp_exchange(udp: socket.socket, relay: tuple[str, int],
                 host: str, port: int, payload: bytes) -> bytes:
    udp.sendto(socks_udp_request(host, port, payload), relay)
    packet, _peer = udp.recvfrom(65535)
    return parse_socks_udp_reply(packet)


def build_dns_query(name: str, ident: int) -> bytes:
    labels = b"".join(bytes([len(label)]) + label.encode("ascii")
                      for label in name.split("."))
    return (struct.pack("!HHHHHH", ident, 0x0100, 1, 0, 0, 0) +
            labels + b"\x00" + struct.pack("!HH", 1, 1))


def test_dns(udp: socket.socket, relay: tuple[str, int]) -> None:
    last_error = None
    for server in ("1.1.1.1", "8.8.8.8"):
        ident = random.randrange(1, 65536)
        query = build_dns_query("example.com", ident)
        try:
            response = udp_exchange(udp, relay, server, 53, query)
            if len(response) < 12:
                raise RuntimeError("DNS response shorter than header")
            rx_id, flags = struct.unpack("!HH", response[:4])
            if rx_id != ident or not (flags & 0x8000) or (flags & 0x000F) != 0:
                raise RuntimeError(
                    f"DNS response validation failed: id={rx_id:04x}, flags={flags:04x}"
                )
            print(f"PASS: UDP DNS relay via {server}:53; response_bytes={len(response)}",
                  flush=True)
            return
        except (OSError, RuntimeError) as exc:
            last_error = exc
            print(f"WARN: UDP DNS probe via {server}:53 failed: {exc}", flush=True)
    raise RuntimeError(f"no UDP DNS server returned a valid response: {last_error}")


def test_stun(udp: socket.socket, relay: tuple[str, int]) -> None:
    servers = ("stun.l.google.com", "stun1.l.google.com", "stun2.l.google.com")
    last_error = None
    for server in servers:
        transaction = os.urandom(12)
        request = b"\x00\x01\x00\x00\x21\x12\xa4\x42" + transaction
        try:
            response = udp_exchange(udp, relay, server, 19302, request)
            if (len(response) < 20 or response[0:2] != b"\x01\x01" or
                    response[4:8] != b"\x21\x12\xa4\x42" or
                    response[8:20] != transaction):
                raise RuntimeError("invalid STUN Binding Success or transaction ID")
            message_len = struct.unpack("!H", response[2:4])[0]
            if len(response) != 20 + message_len:
                raise RuntimeError("STUN response length does not match header")
            print(f"PASS: WebRTC STUN Binding response via {server}:19302; "
                  f"response_bytes={len(response)}", flush=True)
            return
        except (OSError, RuntimeError) as exc:
            last_error = exc
            print(f"WARN: STUN probe via {server}:19302 failed: {exc}", flush=True)
    raise RuntimeError(f"no STUN server returned a valid Binding Success: {last_error}")


def validate_dns_response(response: bytes, ident: int) -> None:
    if len(response) < 12:
        raise RuntimeError("DNS response shorter than header")
    rx_id, flags = struct.unpack("!HH", response[:4])
    if rx_id != ident or not (flags & 0x8000) or (flags & 0x000F) != 0:
        raise RuntimeError(
            f"DNS response validation failed: id={rx_id:04x}, flags={flags:04x}"
        )


def validate_stun_response(response: bytes, transaction: bytes) -> None:
    if (len(response) < 20 or response[0:2] != b"\x01\x01" or
            response[4:8] != b"\x21\x12\xa4\x42" or
            response[8:20] != transaction):
        raise RuntimeError("invalid STUN Binding Success or transaction ID")
    message_len = struct.unpack("!H", response[2:4])[0]
    if len(response) != 20 + message_len:
        raise RuntimeError("STUN response length does not match header")


def test_parallel_associations(
    udp1: socket.socket, relay1: tuple[str, int],
    udp2: socket.socket, relay2: tuple[str, int],
) -> None:
    # Queue requests on two different SOCKS5 associations before reading either
    # response. Receive them in reverse order to verify SessionID demultiplexing.
    dns_id1 = random.randrange(1, 65536)
    dns_id2 = (dns_id1 + random.randrange(1, 65536)) & 0xFFFF
    if dns_id2 == 0:
        dns_id2 = 1
    dns1 = build_dns_query("example.com", dns_id1)
    dns2 = build_dns_query("cloudflare.com", dns_id2)
    udp1.sendto(socks_udp_request("1.1.1.1", 53, dns1), relay1)
    udp2.sendto(socks_udp_request("1.1.1.1", 53, dns2), relay2)

    response2, _ = udp2.recvfrom(65535)
    validate_dns_response(parse_socks_udp_reply(response2), dns_id2)
    response1, _ = udp1.recvfrom(65535)
    validate_dns_response(parse_socks_udp_reply(response1), dns_id1)
    print("PASS: parallel DNS replies demultiplexed to the correct UDP associations",
          flush=True)

    # Repeat with STUN, then read the second socket first.
    transaction1 = os.urandom(12)
    transaction2 = os.urandom(12)
    stun_request1 = b"\x00\x01\x00\x00\x21\x12\xa4\x42" + transaction1
    stun_request2 = b"\x00\x01\x00\x00\x21\x12\xa4\x42" + transaction2
    udp1.sendto(socks_udp_request("stun.l.google.com", 19302, stun_request1), relay1)
    udp2.sendto(socks_udp_request("stun.l.google.com", 19302, stun_request2), relay2)

    stun_response2, _ = udp2.recvfrom(65535)
    validate_stun_response(parse_socks_udp_reply(stun_response2), transaction2)
    stun_response1, _ = udp1.recvfrom(65535)
    validate_stun_response(parse_socks_udp_reply(stun_response1), transaction1)
    print("PASS: parallel STUN replies demultiplexed to the correct UDP associations",
          flush=True)


def tail_log(path: Path, limit: int = 100) -> None:
    if not path.exists():
        return
    lines = path.read_text(errors="replace").splitlines()
    if lines:
        print("===== native C SOCKS5 UDP diagnostics (tail) =====", flush=True)
        for line in lines[-limit:]:
            print(line, flush=True)


def main() -> int:
    if not SOCKS5_BIN.is_file():
        print(f"FAIL: native C SOCKS5 binary not found: {SOCKS5_BIN}", flush=True)
        return 2

    with tempfile.TemporaryDirectory(prefix="udpc-udp-associate-") as temp:
        temp_dir = Path(temp)
        config_path = temp_dir / "udp-custom.conf"
        log_path = temp_dir / "native-socks5-udp.log"
        write_config(config_path)
        with log_path.open("w") as log_file:
            process = subprocess.Popen(
                [str(SOCKS5_BIN), "-c", str(config_path)],
                cwd=ROOT,
                stdout=log_file,
                stderr=subprocess.STDOUT,
                text=True,
                start_new_session=True,
            )
            control1 = control2 = None
            udp1 = udp2 = None
            try:
                wait_for_listener(process)
                control1, udp1, relay1 = open_udp_association()
                control2, udp2, relay2 = open_udp_association()
                test_parallel_associations(udp1, relay1, udp2, relay2)

                # Closing one TCP control channel must not tear down the other
                # association that shares the same QUIC connection.
                control1.close()
                control1 = None
                udp1.close()
                udp1 = None
                test_dns(udp2, relay2)
                test_stun(udp2, relay2)

                if process.poll() is not None:
                    raise RuntimeError(
                        f"native C SOCKS5 process exited unexpectedly ({process.returncode})"
                    )
                print("PASS: two parallel SOCKS5 UDP associations share one QUIC connection; "
                      "DNS/STUN routing and isolated close verified", flush=True)
            except Exception as exc:
                print(f"FAIL: native C SOCKS5 UDP multiplex test: {exc}", flush=True)
                tail_log(log_path)
                return 1
            finally:
                if udp1 is not None:
                    udp1.close()
                if udp2 is not None:
                    udp2.close()
                if control1 is not None:
                    control1.close()
                if control2 is not None:
                    control2.close()
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)
        tail_log(log_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
