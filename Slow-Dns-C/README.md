# SlowDNS C port

The Go client under \`../Slow-Dns\` remains the production reference and fallback. This directory is a separate C implementation track; it is not installed or selected by the OpenWrt package yet.

## Implemented and verified

- HTTP Custom QNAME framing: 8-byte ClientID, E3 data / E8 poll markers, random padding, one-byte KCP datagram size, lower-case unpadded Base32 and 63-octet labels.
- DNS query construction with independent random transaction IDs and an EDNS0 OPT record (UDP payload 4096).
- DNS response parser and NS name-carrier decoder, including compressed names and the observed `dnstt.invalid` RDATA suffix.
- HTTP Custom NS UDP transport with a random ClientID, response queue, timeout-driven E8 polls and one RX-driven E8 poll per answer; verified with the C/Go DNS echo test.
- NS transport MTU derived from the configured domain. For `ns-ten.duduls.my.id`, the calculated MTU is 130 bytes.
- KCP tunnel with a 10 ms update worker, DNS RX/poll worker, 512/512 windows, stream mode, immediate ACK flush and configured nodelay profile.
- KCP short-read buffering and synchronized tunnel shutdown; verified by the C transport loopback test.
- KCP C source pinned to skywind3000/kcp commit `7346e366f1928dd727ecbb53253454fdaecaebb7`.
- Noise_NK_25519_ChaChaPoly_BLAKE2s C client and encrypted stream, verified against the Go Noise server and over KCP/HTTP Custom NS.
- smux v2 C session verified against `github.com/xtaci/smux v1.5.58`: odd client IDs, even server IDs, wire-arrival-ordered accept, per-stream flow control, FIN half-close lifecycle, and 10-second NOP keepalive.
- Shared receive memory is capped at 4 MiB; PSH frames are FIFO-scheduled while SYN/FIN/UPD/NOP control frames retain priority and FIFO ordering.
- C/Go interop covers five concurrent client streams, two server-created streams, and 7.5 MiB of aggregate response data, including shared-buffer backpressure, flow-control and stream cleanup.
- Unit, cross-language interoperability, AddressSanitizer, and UndefinedBehaviorSanitizer tests.
## Current KCP profile

No-delay 1, interval 20 ms, fast-resend 2, no congestion window, stream mode, 512 send/receive windows, ACK no-delay enabled, and MTU derived from the domain's DNS wire-name capacity.

## Still to port before a usable C client

- TCP listener/local forwarding and command-line compatibility with the Go client.
- Long-lived session supervision, reconnect/restart behavior and signal handling.
- OpenWrt package/UCI/procd integration and production binary selection.
- End-to-end validation against the real DNS tunnel server, including throughput and stability tests on x86_64 and MT7621 hardware.
Do not replace \`/usr/bin/slowdns\` with this test-stage source. The Go binary remains the known-good implementation until the complete C client passes an end-to-end test against the real server.
