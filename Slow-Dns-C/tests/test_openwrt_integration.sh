#!/bin/sh
set -eu

ROOT="$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"

OPENWRT_PACKAGE="Slow-Dns-C/openwrt/Makefile"

grep -Fq 'PKG_NAME:=slowdns' "$OPENWRT_PACKAGE"
grep -Fq 'define Package/slowdns' "$OPENWRT_PACKAGE"
grep -Fq '$(PKG_BUILD_DIR)/slowdns' "$OPENWRT_PACKAGE"
grep -Fq '$(INSTALL_BIN) $(PKG_BUILD_DIR)/slowdns $(1)/usr/bin/slowdns' "$OPENWRT_PACKAGE"
! grep -Fq 'slowdns-c' "$OPENWRT_PACKAGE"
grep -Fq 'HC_QTYPE_AUTO' 'Slow-Dns-C/include/httpcustom.h'
grep -Fq 'HC_QTYPE_TXT' 'Slow-Dns-C/include/httpcustom.h'
grep -Fq 'hc_next_auto_qtype' 'Slow-Dns-C/src/httpcustom.c'
grep -Fq 'sd_hc_dns_open_qtype' 'Slow-Dns-C/src/httpcustom_udp.c'
grep -Fq 'sd_smux_session_open_cancellable_qtype' 'Slow-Dns-C/src/main.c'
grep -Fq '$(PKG_BUILD_DIR)/src/blake2s.c' "$OPENWRT_PACKAGE"
! grep -Fq 'EVP_blake2s256' 'Slow-Dns-C/src/noise.c'
! grep -R -Fq 'ns-ten.duduls.my.id' Slow-Dns-C
echo "SlowDNS standalone OpenWrt packaging checks: PASS"
