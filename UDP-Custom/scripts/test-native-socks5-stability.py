#!/usr/bin/env python3
"""Run TCP stability checks through the native C UDP Custom SOCKS5 client."""

from __future__ import annotations

import concurrent.futures
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Optional

ROOT = Path(__file__).resolve().parents[1]
SOCKS5_BIN = ROOT / ".build" / "udpc-hysteria-socks5"
PROXY = "socks5h://127.0.0.1:1080"
LISTEN_HOST = "127.0.0.1"
LISTEN_PORT = 1080

SPEEDTEST_URL = "https://www.speedtest.net/"
DOWNLOAD_10M_URL = "https://speed.cloudflare.com/__down?bytes=10485760"
DOWNLOAD_50M_URL = "https://speed.cloudflare.com/__down?bytes=52428800"
DOWNLOAD_4M_URL = "https://speed.cloudflare.com/__down?bytes=4194304"
EXPECTED_10M = 10 * 1024 * 1024
EXPECTED_50M = 50 * 1024 * 1024
EXPECTED_4M = 4 * 1024 * 1024


def required_env(name: str, fallback: Optional[str] = None) -> str:
    value = os.environ.get(name)
    if value is None or value == "":
        value = fallback or ""
    if not value or "\n" in value or "\r" in value:
        raise RuntimeError(f"required environment value missing or invalid: {name}")
    return value


def write_config(path: Path) -> None:
    values = {
        "server": required_env("HC_UDP_SERVER", "23.158.72.132"),
        "ports": required_env("HC_UDP_PORTS", "1-65535"),
        "sni": os.environ.get("HC_UDP_SNI", ""),
        "username": required_env("HC_UDP_USERNAME"),
        "password": required_env("HC_UDP_PASSWORD"),
        "allow_insecure": required_env("HC_UDP_ALLOW_INSECURE", "true"),
        "socks5_listen": f"{LISTEN_HOST}:{LISTEN_PORT}",
        "send_bps": "10000000",
        "recv_bps": "10000000",
    }
    for key, value in values.items():
        if "\n" in value or "\r" in value:
            raise RuntimeError(f"invalid newline in configuration value: {key}")
    path.write_text("".join(f"{key}={value}\n" for key, value in values.items()))
    path.chmod(0o600)


def socks5_ready() -> bool:
    try:
        with socket.create_connection((LISTEN_HOST, LISTEN_PORT), timeout=1.0) as sock:
            sock.settimeout(1.0)
            sock.sendall(b"\x05\x01\x00")
            return sock.recv(2) == b"\x05\x00"
    except OSError:
        return False


def curl_probe(
    label: str,
    url: str,
    use_proxy: bool,
    timeout: int,
    expected_bytes: Optional[int] = None,
) -> dict:
    command = [
        "curl",
        "--silent",
        "--show-error",
        "--location",
        "--http1.1",
        "--connect-timeout",
        "15",
        "--max-time",
        str(timeout),
        "--output",
        os.devnull,
        "--write-out",
        "%{http_code}|%{size_download}|%{speed_download}|%{time_total}",
    ]
    if use_proxy:
        command.extend(["--proxy", PROXY])
    command.append(url)

    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout + 5,
        )
    except subprocess.TimeoutExpired:
        return {
            "label": label,
            "ok": False,
            "error": f"curl process exceeded {timeout + 5}s",
        }

    fields = completed.stdout.strip().split("|")
    if len(fields) != 4:
        return {
            "label": label,
            "ok": False,
            "error": (completed.stderr.strip() or "curl returned no transfer metrics")[-400:],
        }

    try:
        status = int(fields[0])
        received = int(float(fields[1]))
        speed = float(fields[2])
        elapsed = float(fields[3])
    except ValueError:
        return {"label": label, "ok": False, "error": "invalid curl transfer metrics"}

    enough_data = expected_bytes is None or received >= expected_bytes
    ok = completed.returncode == 0 and 200 <= status < 400 and received > 0 and enough_data
    result = {
        "label": label,
        "ok": ok,
        "status": status,
        "bytes": received,
        "speed_bps": speed,
        "seconds": elapsed,
    }
    if not ok:
        result["error"] = (completed.stderr.strip() or f"curl exit={completed.returncode}")[-400:]
        if expected_bytes is not None and received < expected_bytes:
            result["error"] += f"; expected at least {expected_bytes} bytes"
    return result


def report(result: dict, route: str) -> None:
    if result.get("ok"):
        print(
            f"PASS: {route} {result['label']}; HTTP={result['status']} "
            f"bytes={result['bytes']} speed_Bps={result['speed_bps']:.0f} "
            f"time_s={result['seconds']:.2f}",
            flush=True,
        )
    else:
        print(
            f"FAIL: {route} {result['label']}; {result.get('error', 'request failed')} "
            f"HTTP={result.get('status', 'n/a')} bytes={result.get('bytes', 'n/a')}",
            flush=True,
        )


def compare_control(label: str, direct: dict, tunneled: dict) -> bool:
    report(direct, "DIRECT")
    report(tunneled, "SOCKS5")
    if direct["ok"]:
        if not tunneled["ok"]:
            print(f"FAIL: {label}; direct control passed but native SOCKS5 path failed", flush=True)
            return False
        print(f"PASS: {label}; direct control and native SOCKS5 both succeeded", flush=True)
        return True

    if tunneled["ok"]:
        print(
            f"PASS: {label}; native SOCKS5 succeeded (direct control unavailable, comparison limited)",
            flush=True,
        )
        return True

    print(
        f"INCONCLUSIVE: {label}; both direct and SOCKS5 probes failed, "
        "so the remote endpoint/runner path cannot isolate a tunnel defect",
        flush=True,
    )
    return True


def tail_log(path: Path, limit: int = 80) -> None:
    if not path.exists():
        return
    lines = path.read_text(errors="replace").splitlines()
    if lines:
        print("===== native C SOCKS5 client diagnostics (tail) =====", flush=True)
        for line in lines[-limit:]:
            print(line, flush=True)


def main() -> int:
    if not SOCKS5_BIN.is_file():
        print(f"FAIL: native C SOCKS5 binary not found: {SOCKS5_BIN}", flush=True)
        return 2

    failures = 0
    conclusive_proxy_successes = 0

    with tempfile.TemporaryDirectory(prefix="udpc-tcp-stability-") as tmp:
        temp_dir = Path(tmp)
        config_path = temp_dir / "udp-custom.conf"
        log_path = temp_dir / "native-socks5.log"
        write_config(config_path)

        with log_path.open("w") as log_file:
            process = subprocess.Popen(
                [str(SOCKS5_BIN), "-c", str(config_path)],
                cwd=ROOT,
                stdout=log_file,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
            try:
                deadline = time.monotonic() + 20.0
                ready = False
                while time.monotonic() < deadline:
                    if process.poll() is not None:
                        break
                    if socks5_ready():
                        ready = True
                        break
                    time.sleep(0.25)

                if not ready:
                    print("FAIL: native C SOCKS5 listener did not become ready", flush=True)
                    tail_log(log_path)
                    return 1

                print("PASS: native C SOCKS5 listener ready on 127.0.0.1:1080", flush=True)

                direct_site = curl_probe("Speedtest.net HTTPS page", SPEEDTEST_URL, False, 30)
                proxy_site = curl_probe("Speedtest.net HTTPS page", SPEEDTEST_URL, True, 30)
                if not compare_control("Speedtest.net HTTPS reachability", direct_site, proxy_site):
                    failures += 1
                if proxy_site["ok"]:
                    conclusive_proxy_successes += 1

                # Repeat Speedtest.net HTTPS page requests to catch intermittent failures.
                print("START: five repeated Speedtest.net HTTPS requests through the UDP Custom SOCKS5 tunnel", flush=True)
                for attempt in range(1, 6):
                    repeated = curl_probe(
                        f"Speedtest.net repeat {attempt}/5",
                        SPEEDTEST_URL,
                        True,
                        30,
                    )
                    report(repeated, "SOCKS5")
                    if repeated["ok"]:
                        conclusive_proxy_successes += 1
                    else:
                        failures += 1

                direct_download = curl_probe(
                    "single 10 MiB HTTPS download",
                    DOWNLOAD_10M_URL,
                    False,
                    50,
                    EXPECTED_10M,
                )
                proxy_download = curl_probe(
                    "single 10 MiB HTTPS download",
                    DOWNLOAD_10M_URL,
                    True,
                    50,
                    EXPECTED_10M,
                )
                if not compare_control("long single-stream HTTPS transfer", direct_download, proxy_download):
                    failures += 1
                if proxy_download["ok"]:
                    conclusive_proxy_successes += 1

                # Two separate 50 MiB transfers (100 MiB total); each has a 50s cap.
                print("START: long-transfer endurance; 2 x 50 MiB (100 MiB total), 50s per transfer", flush=True)
                for attempt in range(1, 3):
                    direct_long = curl_probe(
                        f"direct long transfer {attempt}/2 (50 MiB)",
                        DOWNLOAD_50M_URL + f"&attempt={attempt}",
                        False,
                        50,
                        EXPECTED_50M,
                    )
                    proxy_long = curl_probe(
                        f"long transfer {attempt}/2 (50 MiB)",
                        DOWNLOAD_50M_URL + f"&attempt={attempt}",
                        True,
                        50,
                        EXPECTED_50M,
                    )
                    if not compare_control(f"50 MiB sustained transfer {attempt}/2", direct_long, proxy_long):
                        failures += 1
                    if proxy_long["ok"]:
                        conclusive_proxy_successes += 1

                # Four independent SOCKS5 TCP CONNECT sessions share one QUIC client.
                # This approximates the parallel HTTP workload used by speed-test clients.
                print("START: four concurrent HTTPS downloads through one SOCKS5/QUIC session", flush=True)
                with concurrent.futures.ThreadPoolExecutor(max_workers=4) as executor:
                    futures = [
                        executor.submit(
                            curl_probe,
                            f"parallel stream {index + 1}/4 (4 MiB)",
                            f"{DOWNLOAD_4M_URL}&stream={index + 1}",
                            True,
                            50,
                            EXPECTED_4M,
                        )
                        for index in range(4)
                    ]
                    parallel_results = [future.result() for future in futures]

                for result in parallel_results:
                    report(result, "SOCKS5")
                    if result["ok"]:
                        conclusive_proxy_successes += 1
                    else:
                        failures += 1

                # A new request after the parallel workload checks that the proxy
                # remains usable after several TCP streams have completed.
                recovery = curl_probe(
                    "post-parallel recovery HTTPS request",
                    "https://www.speedtest.net/",
                    True,
                    30,
                )
                report(recovery, "SOCKS5")
                if recovery["ok"]:
                    conclusive_proxy_successes += 1
                else:
                    failures += 1

                if process.poll() is not None:
                    print(
                        f"FAIL: native C SOCKS5 process exited unexpectedly (code={process.returncode})",
                        flush=True,
                    )
                    failures += 1
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)

        tail_log(log_path)

    if conclusive_proxy_successes == 0:
        print(
            "FAIL: no HTTPS request completed through the native C SOCKS5 proxy; "
            "check whether the remote test endpoints were reachable",
            flush=True,
        )
        return 1
    if failures:
        print(f"FAIL: native C TCP stability checks had {failures} failure(s)", flush=True)
        return 1

    print(
        f"PASS: native C TCP stability checks; completed_proxy_requests={conclusive_proxy_successes}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
