# SlowDNS C port

The Go client under \`../Slow-Dns\` remains the production reference and fallback. This directory is a separate C implementation track; it is not installed or selected by the OpenWrt package yet.

## Implemented and verified

- HTTP Custom QNAME framing: 8-byte ClientID, E3 data / E8 poll markers, random padding, one-byte KCP datagram size, lower-case unpadded Base32 and 63-octet labels.
- DNS query construction with independent random transaction IDs and an EDNS0 OPT record (UDP payload 4096).
- DNS response parser and NS name-carrier decoder, including compressed names and the observed `dnstt.invalid` RDATA suffix.
- HTTP Custom NS UDP transport with a random ClientID, response queue, timeout-driven E8 polls and one RX-driven E8 poll per answer; verified with the C/Go DNS echo test.
- NS transport MTU derived from the configured domain. The MTU is calculated at runtime from the supplied DNS zone; the test zone `ns.test.example.com` calculates to 130 bytes.
- KCP tunnel with a 10 ms update worker, DNS RX/poll worker, 512/512 windows, stream mode, immediate ACK flush and configured nodelay profile.
- KCP short-read buffering and synchronized tunnel shutdown; verified by the C transport loopback test.
- KCP C source pinned to skywind3000/kcp commit `7346e366f1928dd727ecbb53253454fdaecaebb7`.
- Noise_NK_25519_ChaChaPoly_BLAKE2s C client and encrypted stream, verified against the Go Noise server and over KCP/HTTP Custom NS. BLAKE2s-256 is provided by the bundled RFC 7693 implementation so the client does not require the optional `EVP_blake2s256` symbol from OpenWrt libcrypto; OpenSSL remains required for X25519 and ChaCha20-Poly1305.
- smux v2 C session verified against `github.com/xtaci/smux v1.5.58`: odd client IDs, even server IDs, wire-arrival-ordered accept, per-stream flow control, FIN half-close lifecycle, and 10-second NOP keepalive.
- Shared receive memory is capped at 4 MiB; PSH frames are FIFO-scheduled while SYN/FIN/UPD/NOP control frames retain priority and FIFO ordering.
- C/Go interop covers five concurrent client streams, two server-created streams, and 7.5 MiB of aggregate response data, including shared-buffer backpressure, flow-control and stream cleanup.
- Unit, cross-language interoperability, AddressSanitizer, and UndefinedBehaviorSanitizer tests.
## Standalone CLI

Build and run the C client:

```sh
make -C Slow-Dns-C
Slow-Dns-C/build/slowdns -udp 1.1.1.1:53 -pubkey-file server.pub -qtype ns \
  YOUR_DNS_ZONE 127.0.0.1:7000
```

- `-pubkey` accepts a 64-digit hexadecimal server public key; `-pubkey-file` accepts the same key on one line.
- The current C DNS transport supports `-qtype ns` only. AUTO/TXT/NULL/CNAME modes are not enabled in this C CLI.
- KCP currently uses the verified native profile, 512/512 windows and domain-derived NS MTU.
- Each accepted local TCP connection gets one smux v2 stream. TCP EOF is forwarded as smux FIN, and remote FIN becomes TCP write-side EOF.
- The TCP listener is created once and remains bound while the tunnel reconnects. During an outage, new TCP connections wait in the kernel listen backlog; already-active client streams are closed when their session fails.
- Failed initial handshakes and disconnected sessions are retried automatically with exponential backoff from 1 to 30 seconds. The backoff resets after a session remains established for at least 30 seconds.
- Noise NK handshake has a 60-second overall deadline and checks SIGINT/SIGTERM cancellation every 250 ms. After connection, KCP dead-link detection marks a session failed when the peer stops acknowledging retransmissions, allowing the supervisor to reconnect.
- SIGINT/SIGTERM stop retrying and close the listener. Signals received during the handshake are checked every 250 ms; established client workers are shut down and joined before session memory is released.

## Current KCP profile

No-delay 1, interval 20 ms, fast-resend 2, no congestion window, stream mode, 512 send/receive windows, ACK no-delay enabled, and MTU derived from the domain's DNS wire-name capacity.

## Verified TCP/CLI coverage

- CLI help and argument validation, hex public-key parsing, QTYPE restriction and invalid DNS-zone checks.
- Reconnect supervisor test using a deliberately malformed DNS responder: repeated handshake failures trigger retry/backoff while the local TCP listener remains bound, SIGTERM cancels an in-progress handshake promptly, and the process exits cleanly.
- C CLI against a Go HTTP Custom NS + KCP + Noise NK + smux v2 echo peer.
- 400,123-byte TCP echo through the full C tunnel, with TCP half-close and response-to-EOF validation.
- The C binary is built by the test workflow; the OpenWrt workflow also runs protocol, TCP echo, ASan and UBSan checks.
## Still to port before a production replacement

- OpenWrt package/UCI/procd integration and target-native C binary packaging.
- End-to-end validation against the real DNS tunnel server, including throughput and stability tests on x86_64 and MT7621 hardware.
Do not replace \`/usr/bin/slowdns\` with this test-stage source. The Go binary remains the known-good implementation until the complete C client passes an end-to-end test against the real server.
