# BadVPN tun2socks for Passwall-SSH

This package builds the existing BadVPN `badvpn-tun2socks` runtime with native
SOCKS5 UDP ASSOCIATE support. It preserves the BadVPN 1.999.130 version line and
pins upstream source to commit
[`96b98372776371aff4b8cad312615c8c1e3b75f7`](https://github.com/ambrop72/badvpn/commit/96b98372776371aff4b8cad312615c8c1e3b75f7).

The published `1.999.130` release tag predates SOCKS5 UDP. The pinned source
contains the upstream `SocksUdpClient` implementation, the `BSocksClient`
UDP ASSOCIATE support, and follow-up fixes that remove the localhost-only
restriction and fix assertion-enabled builds.

The two UDP modes remain available:
- `--udpgw-remote-server-addr` keeps the legacy BadVPN UDP gateway mode.
- `--socks5-udp` enables direct SOCKS5 UDP ASSOCIATE when no UDPGW endpoint is
  specified.

The CMake compatibility patch keeps this older source line buildable with the
CMake 4 toolchains used by recent OpenWrt SDKs.

The matrix workflow builds OpenWrt 24.10.8 and 25.12.5 runtimes for the eight
unique target architectures, then updates all 18 runtime directories in
`CORE/openwrt` (including the existing Cortex-A7 and Cortex-A9 aliases).
