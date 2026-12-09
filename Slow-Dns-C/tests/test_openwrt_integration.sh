#!/bin/sh
set -eu

ROOT="$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"

CONFIG="package/passwall-ssh/files/etc/config/passwall-ssh"
EDIT="package/passwall-ssh/files/usr/lib/lua/luci/model/cbi/passwall-ssh/edit.lua"
APPLY="package/passwall-ssh/files/usr/share/passwall-ssh/passwall-ssh-slowdns-apply.sh"
SUPERVISOR="package/passwall-ssh/files/usr/share/passwall-ssh/passwall-ssh-slowdns-supervisor.sh"
MAIN_INIT="package/passwall-ssh/files/etc/init.d/passwall-ssh"
C_INIT="package/passwall-ssh/files/etc/init.d/passwall-ssh-slowdns-c"
PACKAGE="package/passwall-ssh/Makefile"

for script in "$APPLY" "$SUPERVISOR" "$MAIN_INIT" "$C_INIT"; do
    sh -n "$script"
done

grep -Fq "option slowdns_engine 'go'" "$CONFIG"
grep -Fq 'sd_engine:value("go", "Go (Stable)")' "$EDIT"
grep -Fq 'sd_engine:value("c", "C (Experimental — NS only)")' "$EDIT"
grep -Fq 'DNS_ENGINE=$(uci_value slowdns_engine)' "$APPLY"
grep -Fq 'experimental C core currently supports NS QTYPE only' "$APPLY"
grep -Fq '[ -f "$REQUEST_FILE" ] || return 0' "$C_INIT"
grep -Fq 'LOG_FILE="$RUN/slowdns.log"' "$C_INIT"
grep -Fq 'exec "$@" >> "$log" 2>&1' "$C_INIT"
! grep -Fq 'procd_add_reload_trigger' "$C_INIT"
grep -Fq 'resolveip -4 -t 5 "$resolver_host"' "$C_INIT"
grep -Fq -- '-status-file "$STATUS_FILE"' "$C_INIT"
grep -Fq 'if [ "$DNS_ENGINE" != "c" ]; then' "$SUPERVISOR"
grep -Fq '[ -s "$C_STATUS_FILE" ]' "$SUPERVISOR"
grep -Fq 'dnstt_process_alive' "$SUPERVISOR"
grep -Fq 'stop_c_client' "$SUPERVISOR"
grep -Fq 'passwall-ssh-slowdns-c' "$MAIN_INIT"
grep -Fq 'pidof slowdns-c' "package/passwall-ssh/files/usr/lib/lua/luci/controller/passwall-ssh.lua"
grep -Fq 'SlowDNS core output (last 100 lines)' "package/passwall-ssh/files/usr/lib/lua/luci/controller/passwall-ssh.lua"
grep -Fq 'chmod 0755 $(1)/etc/init.d/passwall-ssh-slowdns-c' "$PACKAGE"

# Keep the legacy Go CLI invocation intact and preserve its default path.
grep -Fq '"$DNSTT_BIN" \' "$SUPERVISOR"
grep -Fq -- '-noise-timeout "$DNSTT_NOISE_TIMEOUT"' "$SUPERVISOR"
grep -Fq -- '-kcp-window 512' "$SUPERVISOR"

grep -Fq '$(PKG_BUILD_DIR)/src/blake2s.c' 'Slow-Dns-C/openwrt/Makefile'
! grep -Fq 'EVP_blake2s256' 'Slow-Dns-C/src/noise.c'
grep -Fq 'PKG_RELEASE:=2' 'Slow-Dns-C/openwrt/Makefile'
! grep -R -Fq 'ns-ten.duduls.my.id' Slow-Dns-C/src Slow-Dns-C/README.md
grep -Fq 'ns.test.example.com' 'Slow-Dns-C/tests/test_httpcustom.c'
echo "SlowDNS OpenWrt UCI/procd integration checks: PASS"
