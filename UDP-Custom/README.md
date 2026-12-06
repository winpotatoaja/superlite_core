# UDP Custom — native C client

UDP Custom is the native C Hysteria/ePro transport used by the Passwall-SSH
application. It provides a local SOCKS5 endpoint and forwards TCP CONNECT and
UDP ASSOCIATE sessions over one QUIC connection.

## Runtime integration

The production entry point is
`cmd/udpc-hysteria-socks5/main.c`. Shared protocol, TLS/QUIC, fragmentation,
port-hopping, and SOCKS5 code lives in `src/` and `include/`.

The UDP Custom runtime consists of:

- `usr/bin/udp-custom`
- `usr/lib/libngtcp2*.so*`
- `usr/lib/libngtcp2_crypto_gnutls*.so*`

`scripts/build-openwrt-matrix.sh` cross-compiles the client and its ngtcp2
GnuTLS libraries for the selected OpenWrt SDK target. It writes the result to
`core-output/<openwrt-version>/<architecture>/usr/`. The runtime matrix used
by Passwall-SSH covers OpenWrt 24.10.8 and 25.12.5 across the supported package
architectures. The application package embeds the matching binary and
libraries for each target.
The MT7621 script below is a cross-build path; it is not evidence of a
successful physical-router test.

## Runtime behavior

- TLS 1.3 with ALPN `h3`, GnuTLS, certificate validation, and explicit
  Allow Insecure behavior.
- QUIC v1 with Hysteria/ePro-compatible ClientHello, TCP stream forwarding,
  UDP DATAGRAM frames, XPlus wrapping, and sequential UDP port hopping.
- One event loop owns the QUIC connection. SOCKS5 TCP CONNECT and UDP
  ASSOCIATE are non-blocking; multiple UDP associations are demultiplexed by
  their server-issued SessionID.
- TCP stream uploads use bounded queues and fair round-robin QUIC writes.
  Half-close and stream backpressure are handled asynchronously.
- Receive flow-control defaults in the Passwall-SSH configuration are
  16 MiB per stream and 40 MiB per QUIC connection.
- Optional diagnostic output is controlled by `UDPC_DEBUG=1`.

## Build and tests

Build the pinned ngtcp2 1.7.0 GnuTLS dependency, then run the native unit and
transport tests:

```sh
./scripts/build-ngtcp2-gnutls.sh
make test
make -f quic.mk test-quic
make -f quic-runtime.mk \
  test-quic-transport \
  test-hysteria-client \
  test-hysteria-datagram \
  test-socks5 \
  build-hysteria-socks5 \
  build-hysteria-udp-echo \
  build-raw-udp-echo-server
```

The manual GitHub Actions workflow
`.github/workflows/udp-custom-c-size-sweep.yml` runs these tests and optional
live endpoint checks. It uses repository Actions secrets for live credentials;
credential values are not written into the test logs.

To build the standalone OpenWrt 25.12.5 x86_64 test APK, use
`scripts/openwrt25-x86_64/build.sh` with `OPENWRT_SDK_ROOT` set. This
standalone APK is a test artifact; Passwall-SSH packages its runtime from
`CORE/`.

For a local OpenWrt 24.10.6 MT7621 cross-build, use
`scripts/build-openwrt-mt7621.sh` with the matching SDK. Cross-compilation
does not replace execution on physical MT7621 hardware.

## Live-test helpers

The CI-only UDP echo client and allowlisted raw UDP echo receiver are built
from `cmd/udpc-hysteria-udp-echo/` and
`cmd/udpc-raw-udp-echo-server/`. The raw receiver requires
`UDPC_ECHO_ALLOWED_SOURCE`; do not run it as an unrestricted public UDP
reflector.

The old Go prototype and one-off packet-dump / handshake utilities have been
removed from the working tree. Their previous revisions remain available in
Git history.
