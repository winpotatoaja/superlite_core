# SlowDNS C port

C port in progress. The Go implementation at \`../Slow-Dns\` remains the behavioral reference.

Current milestone:
- Vendored KCP C source pinned to skywind3000/kcp commit \`7346e366f1928dd727ecbb53253454fdaecaebb7\`.
- Native profile setup is intended to match the Go client: no-delay 1, interval 20 ms, fast resend 2, no congestion window, stream mode, windows 512, MTU derived from HTTP Custom DNS name capacity.
- Added ACK-only immediate flush matching kcp-go's \`SetACKNoDelay(true)\`. It does not force a full KCP flush, retransmit PUSH data, or flush probes.
- Unit test verifies immediate ACK on input when enabled and deferred ACK when disabled.

This is not a working replacement binary yet. HTTP Custom DNS framing/NS decoding, Noise_NK, smux v2, local TCP listener, and the UDP event loop remain to be ported and tested.
