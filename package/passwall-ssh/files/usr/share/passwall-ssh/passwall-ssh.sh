#!/bin/sh
#⚡⚡⚡
TUN_DEV="tun0"
TUN_IP="172.25.0.1/30"
TUN_NET="172.25.0.0/30"
UDP_TUN_DEV="tun1"
UDP_TUN_IP="172.26.0.2/30"
UDP_TUN_NET="172.26.0.0/30"
LOG="/tmp/etc/passwall-ssh.log"
NFT_TABLE="tunfw"
ROUTE_TABLE="100"
UDP_ROUTE_TABLE="101"
BYPASS_PREF="11520"
ROUTE_PREF="11530"
UDP_ROUTE_PREF="11531"
BADVPN_BIN="/usr/bin/badvpn-tun2socks"
BADVPN_LOG="/var/run/passwall-ssh-udpcustom/badvpn.log"
UDP_TUN2SOCKS_PID="/var/run/passwall-ssh-udpgw-tun.pid"
UDP_TUN2SOCKS_LOG="/var/run/passwall-ssh-udpgw-tun.log"
UDPGW_FORWARD_BIN="/usr/bin/passwall-ssh-udpgw-forward"
UDPGW_FORWARD_PORT="17300"
UDPGW_FORWARD_PID="/var/run/passwall-ssh-udpgw-forward.pid"
UDPGW_FORWARD_LOG="/var/run/passwall-ssh-udpgw-forward.log"
HEV_BIN="/usr/bin/hev-socks5-tunnel"
HEV_CONF="/var/run/passwall-ssh-hev.yml"
HEV_LOG="/var/run/passwall-ssh-hev.log"
UDPCUSTOM_IPS_FILE="/var/run/passwall-ssh-udpcustom/server.ips"
UDPCUSTOM_CORE_LOG="/var/run/passwall-ssh-udpcustom/udp-custom.log"
TUN2SOCKS_PID="/var/run/passwall-ssh-tun2socks.pid"
# Historical PID path is retained for passwall-ssh init cleanup.
SMARTDNS_PID="/var/run/passwall-ssh-smartdns.pid"
SMARTDNS_CONF="/var/run/passwall-ssh-smartdns.conf"
SMARTDNS_LOG="/var/run/passwall-ssh-smartdns.log"
ROUTE_START_PID="/var/run/passwall-ssh-route-start.pid"
RP_FILTER_BACKUP="/var/run/passwall-ssh-rp_filter.all"
DNSMASQ_HELPER="/usr/share/passwall-ssh/passwall-ssh-dnsmasq.sh"

SELECTED="$(uci -q get passwall-ssh.main.selected_profile 2>/dev/null)"
MODE=""
if [ -n "$SELECTED" ]; then
    MODE="$(uci -q get "passwall-ssh.$SELECTED.type" 2>/dev/null)"
fi
[ -n "$MODE" ] || MODE="$(uci -q get passwall-ssh.main.transport_mode 2>/dev/null)"
[ -n "$MODE" ] || MODE="ssh"

if [ "$MODE" = "udpcustom" ]; then
    DIAL_HOST="$(uci -q get "passwall-ssh.$SELECTED.server" 2>/dev/null)"
    [ -n "$DIAL_HOST" ] || DIAL_HOST="$(awk -F= '/^server=/{print $2; exit}' /var/run/passwall-ssh-udpcustom/udp-custom.conf 2>/dev/null)"
    UDPGW_PORT=""
    DNS_PROTO="TCP"
    DNS_SERVER="8.8.8.8"
else
    SECTION="passwall-ssh.$SELECTED"
    HOST="$(uci -q get "$SECTION.host" 2>/dev/null)"
    PROXY_TYPE="$(uci -q get "$SECTION.proxy_type" 2>/dev/null)"
    PROXY_RAW="$(uci -q get "$SECTION.proxy" 2>/dev/null)"
    UDPGW_PORT="$(uci -q get "$SECTION.udpgw_port" 2>/dev/null)"
    [ -n "$UDPGW_PORT" ] || UDPGW_PORT="7300"

    if [ "$PROXY_TYPE" = "HTTP" ] && [ -n "$PROXY_RAW" ] && [ "$PROXY_RAW" != "none" ] && [ "$PROXY_RAW" != "None" ]; then
        DIAL_HOST="${PROXY_RAW%%:*}"
    else
        DIAL_HOST="$HOST"
    fi

    DNS_PROTO="$(uci -q get passwall-ssh.main.dns_proto 2>/dev/null)"
    [ -n "$DNS_PROTO" ] || DNS_PROTO="UDP"
    case "$DNS_PROTO" in
        DoH|DoH3)
            DNS_SERVER="$(uci -q get passwall-ssh.main.dns_url 2>/dev/null)"
            ;;
        *)
            DNS_SERVER="$(uci -q get passwall-ssh.main.dns_ip 2>/dev/null)"
            ;;
    esac
    if [ "$DNS_SERVER" = "manual" ]; then
        DNS_SERVER="$(uci -q get passwall-ssh.main.dns_manual 2>/dev/null)"
    fi
    [ -n "$DNS_SERVER" ] || DNS_SERVER="1.1.1.1"
fi

log() {
    echo "<span color=\"#3C86AB\">[$(date '+%Y-%m-%d %H:%M:%S')] $*</span>" >> "$LOG"
}

fatal() {
    log "FATAL: $1"
    if [ ! -f /tmp/etc/passwall-ssh.need_restart ]; then
        printf '%s\n' "$1" > /tmp/etc/passwall-ssh.need_restart
    fi
    log "Failure handed to watchdog for recovery."
    return 1
}

ipv4_ok() {
    printf '%s\n' "$1" | grep -qE '^[0-9]{1,3}(\.[0-9]{1,3}){3}$'
}

port_listening() {
    { netstat -ln 2>/dev/null; ss -ln 2>/dev/null; } |
        grep -qE '[:.]5335([[:space:]]|$)'
}

pid_is_running() {
    local PID="$1"
    local PID_STATE
    case "$PID" in
        ""|*[!0-9]*) return 1 ;;
    esac
    [ -r "/proc/$PID/stat" ] || return 1
    PID_STATE="$(awk '{print $3}' "/proc/$PID/stat" 2>/dev/null)"
    [ -n "$PID_STATE" ] && [ "$PID_STATE" != "Z" ] && [ "$PID_STATE" != "X" ]
}

relax_rp_filter() {
    if [ ! -f "$RP_FILTER_BACKUP" ] && [ -r /proc/sys/net/ipv4/conf/all/rp_filter ]; then
        cat /proc/sys/net/ipv4/conf/all/rp_filter > "$RP_FILTER_BACKUP" 2>/dev/null
    fi
    sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null 2>&1
    sysctl -w net.ipv4.conf.default.rp_filter=0 >/dev/null 2>&1
    sysctl -w net.ipv4.conf.all.src_valid_mark=1 >/dev/null 2>&1
    sysctl -w "net.ipv4.conf.$TUN_DEV.rp_filter=0" >/dev/null 2>&1
    sysctl -w "net.ipv4.conf.$UDP_TUN_DEV.rp_filter=0" >/dev/null 2>&1
    [ -n "$LAN_IF" ] && sysctl -w "net.ipv4.conf.$LAN_IF.rp_filter=0" >/dev/null 2>&1
    sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1
}

restore_rp_filter() {
    if [ -f "$RP_FILTER_BACKUP" ]; then
        _old=$(cat "$RP_FILTER_BACKUP" 2>/dev/null)
        case "$_old" in
            0|1|2) sysctl -w net.ipv4.conf.all.rp_filter="$_old" >/dev/null 2>&1 ;;
        esac
        rm -f "$RP_FILTER_BACKUP"
    fi
}

resolve_server() {
    if [ -z "$DIAL_HOST" ]; then
        if [ "$MODE" = "udpcustom" ]; then
            fatal "UDP Custom server is unavailable."
        else
            fatal "SSH host / HTTP proxy is unavailable."
        fi
        return 1
    fi

    if ipv4_ok "$DIAL_HOST"; then
        DNS_IPS="$DIAL_HOST"
    elif [ "$MODE" = "udpcustom" ] && [ -s "$UDPCUSTOM_IPS_FILE" ]; then
        DNS_IPS=$(grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' "$UDPCUSTOM_IPS_FILE" | awk '!seen[$0]++')
    else
        DNS_IPS=$(resolveip -4 -t 5 "$DIAL_HOST" 2>/dev/null |
            grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' | awk '!seen[$0]++')
        if [ -z "$DNS_IPS" ] && command -v nslookup >/dev/null 2>&1; then
            DNS_IPS=$(nslookup "$DIAL_HOST" 2>/dev/null |
                awk '
                    $1 == "Name:" { found=1; next }
                    found && $1 == "Address:" { print $2 }
                    found && $1 == "Address" && $2 ~ /^[0-9]+:/ { print $3 }
                ' |
                grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' | awk '!seen[$0]++')
        fi
    fi

    if [ "$MODE" = "udpcustom" ]; then
        ACTIVE_IPS=$({ ss -un 2>/dev/null; netstat -un 2>/dev/null; } |
            awk '{print $5}' | grep -Eo '[0-9]{1,3}(\.[0-9]{1,3}){3}' | sort -u |
            grep -vE '^(0\.|127\.|192\.168\.|10\.|172\.(1[6-9]|2[0-9]|3[0-1])\.)' || true)
    else
        ACTIVE_IPS=$(netstat -tn 2>/dev/null | grep -i 'estab' |
            awk '{print $5}' | grep -Eo '[0-9]{1,3}(\.[0-9]{1,3}){3}' | sort -u |
            grep -vE '^(127\.|192\.168\.|10\.|172\.(1[6-9]|2[0-9]|3[0-1])\.)' || true)
    fi

    ALL_BYPASS_IPS=$(
        {
            echo "$DNS_IPS"
            echo "$ACTIVE_IPS"
        } | grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' | sort -u
    )

    if [ -z "$ALL_BYPASS_IPS" ]; then
        fatal "No bypass IPs were detected for endpoint $DIAL_HOST."
        return 1
    fi

    if [ "$MODE" != "udpcustom" ] && ! ipv4_ok "$DIAL_HOST"; then
        TMP_HOSTS=$(mktemp)
        cp /etc/hosts "$TMP_HOSTS" 2>/dev/null || : > "$TMP_HOSTS"
        sed -i '/#PASSWALLSSH/d' "$TMP_HOSTS" 2>/dev/null
        for ip in $ALL_BYPASS_IPS; do
            echo "$ip $DIAL_HOST #PASSWALLSSH" >> "$TMP_HOSTS"
        done
        cat "$TMP_HOSTS" > /etc/hosts
        rm -f "$TMP_HOSTS"
    fi

    NFT_IP_LIST=$(echo "$ALL_BYPASS_IPS" | tr '\n' ',' | sed 's/,$//')
}

create_tun() {
    ip link show "$TUN_DEV" >/dev/null 2>&1 && ip link del "$TUN_DEV"
    ip tuntap add mode tun dev "$TUN_DEV" || { fatal "Failed to create TUN interface $TUN_DEV"; return 1; }
    ip addr add "$TUN_IP" dev "$TUN_DEV" || { fatal "Failed to assign an IP address to $TUN_DEV"; return 1; }
    ip link set "$TUN_DEV" up || { fatal "Failed to bring interface $TUN_DEV up"; return 1; }
    relax_rp_filter
}

write_hev_config() {
    local TMP_CONF="${HEV_CONF}.tmp.$$"

    mkdir -p /var/run || {
        fatal "Failed to create the HEV runtime directory."
        return 1
    }

    {
        printf '%s\n' \
            'tunnel:' \
            '  name: tun0' \
            '  mtu: 1500' \
            '  multi-queue: false' \
            '  ipv4: 172.25.0.1' \
            "  icmp: 'off'" \
            'socks5:' \
            '  address: 127.0.0.1' \
            '  port: 1080' \
            "  udp: 'udp'" \
            'misc:' \
            '  log-file: stderr' \
            '  log-level: warn' \
            '  limit-nofile: 65535'
    } > "$TMP_CONF" || {
        rm -f "$TMP_CONF"
        fatal "Failed to write HEV configuration."
        return 1
    }

    chmod 600 "$TMP_CONF"
    mv -f "$TMP_CONF" "$HEV_CONF" || {
        rm -f "$TMP_CONF"
        fatal "Failed to install HEV configuration."
        return 1
    }
    return 0
}

start_hev() {
    local _wait=0
    local _pid=""

    rm -f "$TUN2SOCKS_PID"

    [ -x "$HEV_BIN" ] || {
        fatal "HEV runtime not found at $HEV_BIN. Install the official hev-socks5-tunnel package."
        return 1
    }

    write_hev_config || return 1

    # Match the previous BadVPN lifecycle: discard only a stale tun0 left by
    # an earlier Passwall-SSH start. HEV creates and configures tun0 itself.
    if ip link show "$TUN_DEV" >/dev/null 2>&1; then
        ip link del "$TUN_DEV" >/dev/null 2>&1 || {
            fatal "Failed to remove stale $TUN_DEV before starting HEV."
            return 1
        }
    fi

    : > "$HEV_LOG"
    "$HEV_BIN" "$HEV_CONF" >> "$HEV_LOG" 2>&1 </dev/null &
    _pid=$!
    printf '%s\n' "$_pid" > "$TUN2SOCKS_PID"

    while [ "$_wait" -lt 10 ]; do
        _pid=$(cat "$TUN2SOCKS_PID" 2>/dev/null)
        if [ -z "$_pid" ] || ! pid_is_running "$_pid"; then
            [ -s "$HEV_LOG" ] && tail -n 12 "$HEV_LOG" >> "$LOG"
            fatal "HEV exited or failed to create its TUN interface."
            return 1
        fi

        if ip link show "$TUN_DEV" 2>/dev/null | grep -q "UP"; then
            relax_rp_filter
            log "HEV is ready on $TUN_DEV for TCP (SOCKS5 127.0.0.1:1080)."
            return 0
        fi

        sleep 1
        _wait=$((_wait + 1))
    done

    [ -s "$HEV_LOG" ] && tail -n 12 "$HEV_LOG" >> "$LOG"
    fatal "HEV did not bring $TUN_DEV UP within 10 seconds."
    return 1
}

start_badvpn_udpcustom() {
    local _wait=0
    local _pid=""

    rm -f "$TUN2SOCKS_PID"

    if [ ! -x "$BADVPN_BIN" ]; then
        fatal "badvpn-tun2socks not found at $BADVPN_BIN."
        return 1
    fi

    # UDP Custom specifically requires the UDP-associate support in BadVPN.
    if ! "$BADVPN_BIN" --socks5-udp --help 2>&1 | grep -Fq -- "[--socks5-udp]"; then
        fatal "Installed badvpn-tun2socks does not support --socks5-udp. Replace the binary with the updated CORE build."
        return 1
    fi

    mkdir -p /var/run/passwall-ssh-udpcustom
    : > "$BADVPN_LOG"

    "$BADVPN_BIN" \
        --tundev "$TUN_DEV" \
        --netif-ipaddr 172.25.0.2 \
        --netif-netmask 255.255.255.252 \
        --socks-server-addr 127.0.0.1:1080 \
        --socks5-udp \
        --logger stdout \
        --loglevel warning \
        >> "$BADVPN_LOG" 2>&1 &

    _pid=$!
    printf '%s\n' "$_pid" > "$TUN2SOCKS_PID"

    while [ "$_wait" -lt 5 ]; do
        _pid=$(cat "$TUN2SOCKS_PID" 2>/dev/null)
        if [ -z "$_pid" ] || ! pid_is_running "$_pid"; then
            [ -s "$BADVPN_LOG" ] && tail -n 8 "$BADVPN_LOG" >> "$LOG"
            fatal "BadVPN UDP Custom tunnel crashed or failed to start."
            return 1
        fi

        if ip link show "$TUN_DEV" 2>/dev/null | grep -q "UP"; then
            return 0
        fi

        sleep 1
        _wait=$((_wait + 1))
    done

    [ -s "$BADVPN_LOG" ] && tail -n 8 "$BADVPN_LOG" >> "$LOG"
    fatal "BadVPN did not keep $TUN_DEV UP during UDP Custom startup."
    return 1
}

start_udpgw_forward() {
    local _wait=0
    local _pid=""

    [ -x "$UDPGW_FORWARD_BIN" ] || {
        fatal "UDPGW TCP bridge not found at $UDPGW_FORWARD_BIN."
        return 1
    }

    rm -f "$UDPGW_FORWARD_PID"
    : > "$UDPGW_FORWARD_LOG"
    "$UDPGW_FORWARD_BIN" "$UDPGW_FORWARD_PORT" 1080 "$UDPGW_PORT" >> "$UDPGW_FORWARD_LOG" 2>&1 &
    _pid=$!
    printf '%s\n' "$_pid" > "$UDPGW_FORWARD_PID"

    while [ "$_wait" -lt 5 ]; do
        _pid=$(cat "$UDPGW_FORWARD_PID" 2>/dev/null)
        if [ -z "$_pid" ] || ! pid_is_running "$_pid"; then
            [ -s "$UDPGW_FORWARD_LOG" ] && tail -n 8 "$UDPGW_FORWARD_LOG" >> "$LOG"
            fatal "UDPGW TCP bridge failed to start."
            return 1
        fi
        if { netstat -lnt 2>/dev/null; ss -lnt 2>/dev/null; } |
            grep -qE "[:.]$UDPGW_FORWARD_PORT([[:space:]]|$)"; then
            log "UDPGW bridge ready on 127.0.0.1:$UDPGW_FORWARD_PORT -> server 127.0.0.1:$UDPGW_PORT."
            return 0
        fi
        sleep 1
        _wait=$((_wait + 1))
    done

    [ -s "$UDPGW_FORWARD_LOG" ] && tail -n 8 "$UDPGW_FORWARD_LOG" >> "$LOG"
    fatal "UDPGW TCP bridge did not listen on 127.0.0.1:$UDPGW_FORWARD_PORT."
    return 1
}

start_badvpn_udpgw() {
    local _wait=0
    local _pid=""

    [ -x "$BADVPN_BIN" ] || {
        fatal "badvpn-tun2socks not found at $BADVPN_BIN."
        return 1
    }

    if ! "$BADVPN_BIN" --udpgw-remote-server-addr 127.0.0.1:$UDPGW_FORWARD_PORT --help 2>&1 |
        grep -Fq -- "[--udpgw-remote-server-addr"; then
        fatal "Installed BadVPN does not support UDPGW mode. Replace it with the updated CORE build."
        return 1
    fi

    ip link show "$UDP_TUN_DEV" >/dev/null 2>&1 && ip link del "$UDP_TUN_DEV" >/dev/null 2>&1
    : > "$UDP_TUN2SOCKS_LOG"
    "$BADVPN_BIN" \
        --tundev "$UDP_TUN_DEV" \
        --netif-ipaddr 172.26.0.2 \
        --netif-netmask 255.255.255.252 \
        --udpgw-remote-server-addr "127.0.0.1:$UDPGW_FORWARD_PORT" \
        --udpgw-max-connections 128 \
        --udpgw-connection-buffer-size 8 \
        --logger stdout \
        --loglevel warning \
        >> "$UDP_TUN2SOCKS_LOG" 2>&1 &

    _pid=$!
    printf '%s\n' "$_pid" > "$UDP_TUN2SOCKS_PID"

    while [ "$_wait" -lt 5 ]; do
        _pid=$(cat "$UDP_TUN2SOCKS_PID" 2>/dev/null)
        if [ -z "$_pid" ] || ! pid_is_running "$_pid"; then
            [ -s "$UDP_TUN2SOCKS_LOG" ] && tail -n 8 "$UDP_TUN2SOCKS_LOG" >> "$LOG"
            fatal "BadVPN UDPGW TUN process exited during startup."
            return 1
        fi
        if ip link show "$UDP_TUN_DEV" 2>/dev/null | grep -q "UP"; then
            relax_rp_filter
            log "BadVPN UDPGW is ready on $UDP_TUN_DEV."
            return 0
        fi
        sleep 1
        _wait=$((_wait + 1))
    done

    [ -s "$UDP_TUN2SOCKS_LOG" ] && tail -n 8 "$UDP_TUN2SOCKS_LOG" >> "$LOG"
    fatal "BadVPN did not bring $UDP_TUN_DEV UP."
    return 1
}

start_tun_engine() {
    if [ "$MODE" = "udpcustom" ]; then
        # UDP Custom keeps its direct SOCKS5 UDP ASSOCIATE path.
        create_tun || return 1
        start_badvpn_udpcustom
    else
        # TCP goes through HEV; UDP goes through BadVPN's UDPGW protocol.
        start_hev || return 1
        start_udpgw_forward || return 1
        start_badvpn_udpgw
    fi
}

setup_nft() {
    nft delete table inet "$NFT_TABLE" 2>/dev/null

    local RULES="add table inet $NFT_TABLE
    add chain inet $NFT_TABLE prerouting { type filter hook prerouting priority mangle; policy accept; }
    add chain inet $NFT_TABLE output { type route hook output priority mangle; policy accept; }"

    if [ "$MODE" = "udpcustom" ]; then
        # Accept LAN port 53 BEFORE marking so nat_pre (-101) redirects it to router dnsmasq cleanly.
        RULES="$RULES
        add rule inet $NFT_TABLE prerouting iifname \"$LAN_IF\" meta nfproto ipv4 udp dport 53 accept
        add rule inet $NFT_TABLE prerouting iifname \"$LAN_IF\" meta nfproto ipv4 tcp dport 53 accept
        add rule inet $NFT_TABLE prerouting iifname \"$LAN_IF\" meta nfproto ipv4 udp dport { 443, 853 } drop
        add rule inet $NFT_TABLE prerouting iifname \"$LAN_IF\" meta nfproto ipv4 meta l4proto { tcp, udp } meta mark set 1
        add rule inet $NFT_TABLE output meta nfproto ipv4 meta l4proto { tcp, udp } meta mark set 1"
    fi

    RULES="$RULES
    add rule inet $NFT_TABLE prerouting ip daddr 127.0.0.0/8 accept
    add rule inet $NFT_TABLE prerouting ip daddr $TUN_NET accept
    add rule inet $NFT_TABLE prerouting ip daddr $UDP_TUN_NET accept
    add rule inet $NFT_TABLE prerouting ip daddr 169.254.0.0/16 accept
    add rule inet $NFT_TABLE prerouting ip daddr 224.0.0.0/4 accept
    add rule inet $NFT_TABLE prerouting ip daddr 255.255.255.255 accept
    add rule inet $NFT_TABLE output ip daddr 127.0.0.0/8 accept
    add rule inet $NFT_TABLE output ip daddr $TUN_NET accept
    add rule inet $NFT_TABLE output ip daddr $UDP_TUN_NET accept
    add rule inet $NFT_TABLE output ip daddr 169.254.0.0/16 accept
    add rule inet $NFT_TABLE output ip daddr 224.0.0.0/4 accept
    add rule inet $NFT_TABLE output ip daddr 255.255.255.255 accept"

    if [ -n "$LAN_SUBNET" ]; then
        RULES="$RULES
        add rule inet $NFT_TABLE prerouting iifname \"$LAN_IF\" ip daddr $LAN_SUBNET accept
        add rule inet $NFT_TABLE output ip daddr $LAN_SUBNET accept"
    fi

    if [ -n "$WAN_SUBNET" ]; then
        RULES="$RULES
        add rule inet $NFT_TABLE prerouting iifname \"$LAN_IF\" ip daddr $WAN_SUBNET accept
        add rule inet $NFT_TABLE output ip daddr $WAN_SUBNET accept"
    fi

    if [ -n "$WAN_GW" ] && ipv4_ok "$WAN_GW"; then
        RULES="$RULES
        add rule inet $NFT_TABLE prerouting iifname \"$LAN_IF\" ip daddr $WAN_GW accept
        add rule inet $NFT_TABLE output ip daddr $WAN_GW accept"
    fi

    if [ "$MODE" != "udpcustom" ]; then
        # IPv4 UDP is routed through the separate BadVPN UDPGW TUN.
        # IPv6 remains blocked until an IPv6 tunnel path is implemented.
        RULES="$RULES
        add rule inet $NFT_TABLE prerouting iifname \"$LAN_IF\" meta nfproto ipv6 drop
        add rule inet $NFT_TABLE output meta nfproto ipv6 drop"
    fi

    if [ -n "$NFT_IP_LIST" ]; then
        RULES="$RULES
        add rule inet $NFT_TABLE prerouting iifname \"$LAN_IF\" ip daddr { $NFT_IP_LIST } accept
        add rule inet $NFT_TABLE output ip daddr { $NFT_IP_LIST } accept"
    fi

    if [ "$MODE" = "udpcustom" ]; then
        # Accept LAN port 53 BEFORE marking so nat_pre (-101) redirects it to router dnsmasq cleanly.
        RULES="$RULES
        add rule inet $NFT_TABLE prerouting iifname \"$LAN_IF\" meta nfproto ipv4 udp dport 53 accept
        add rule inet $NFT_TABLE prerouting iifname \"$LAN_IF\" meta nfproto ipv4 tcp dport 53 accept
        add rule inet $NFT_TABLE prerouting iifname \"$LAN_IF\" meta nfproto ipv4 meta l4proto { tcp, udp } meta mark set 1
        add rule inet $NFT_TABLE output meta nfproto ipv4 meta l4proto { tcp, udp } meta mark set 1"
    else
        RULES="$RULES
        add rule inet $NFT_TABLE prerouting iifname \"$LAN_IF\" meta nfproto ipv4 meta l4proto tcp meta mark set 1
        add rule inet $NFT_TABLE output meta nfproto ipv4 meta l4proto tcp meta mark set 1
        add rule inet $NFT_TABLE prerouting iifname \"$LAN_IF\" meta nfproto ipv4 meta l4proto udp meta mark set 2
        add rule inet $NFT_TABLE output meta nfproto ipv4 meta l4proto udp meta mark set 2"
    fi

    echo "$RULES" | nft -f - || { fatal "Failed to apply nftables rules"; return 1; }

    nft add chain inet fw4 passwall_fwd 2>/dev/null
    nft flush chain inet fw4 passwall_fwd 2>/dev/null

    nft add rule inet fw4 passwall_fwd oifname "$TUN_DEV" tcp flags syn tcp option maxseg size set rt mtu 2>/dev/null
    nft add rule inet fw4 passwall_fwd iifname "$LAN_IF" oifname "$TUN_DEV" accept 2>/dev/null
    nft add rule inet fw4 passwall_fwd iifname "$TUN_DEV" oifname "$LAN_IF" accept 2>/dev/null
    nft add rule inet fw4 passwall_fwd iifname "$TUN_DEV" ct state established,related accept 2>/dev/null
    if [ "$MODE" != "udpcustom" ]; then
        nft add rule inet fw4 passwall_fwd iifname "$LAN_IF" oifname "$UDP_TUN_DEV" accept 2>/dev/null
        nft add rule inet fw4 passwall_fwd iifname "$UDP_TUN_DEV" oifname "$LAN_IF" accept 2>/dev/null
        nft add rule inet fw4 passwall_fwd iifname "$UDP_TUN_DEV" ct state established,related accept 2>/dev/null
    fi

    if ! nft -a list chain inet fw4 forward 2>/dev/null | grep -q "jump passwall_fwd"; then
        nft insert rule inet fw4 forward jump passwall_fwd 2>/dev/null
    fi

    if ! nft -a list chain inet fw4 srcnat 2>/dev/null | grep -q "oifname \"$TUN_DEV\" masquerade"; then
        nft add rule inet fw4 srcnat oifname "$TUN_DEV" masquerade 2>/dev/null
    fi
    if [ "$MODE" != "udpcustom" ] &&
       ! nft -a list chain inet fw4 srcnat 2>/dev/null | grep -q "oifname \"$UDP_TUN_DEV\" masquerade"; then
        nft add rule inet fw4 srcnat oifname "$UDP_TUN_DEV" masquerade 2>/dev/null
    fi
}

setup_route() {
    if ! ip link show "$TUN_DEV" 2>/dev/null | grep -q "UP"; then
        fatal "Interface $TUN_DEV is not UP before installing routes!"
        return 1
    fi
    if [ "$MODE" != "udpcustom" ] &&
       ! ip link show "$UDP_TUN_DEV" 2>/dev/null | grep -q "UP"; then
        fatal "Interface $UDP_TUN_DEV is not UP before installing UDP routes!"
        return 1
    fi

    while ip rule del pref "$BYPASS_PREF" 2>/dev/null; do :; done
    while ip rule del pref "$ROUTE_PREF" 2>/dev/null; do :; done
    while ip rule del pref "$UDP_ROUTE_PREF" 2>/dev/null; do :; done
    while ip rule del fwmark 1 table "$ROUTE_TABLE" 2>/dev/null; do :; done
    while ip rule del fwmark 2 table "$UDP_ROUTE_TABLE" 2>/dev/null; do :; done

    if [ -n "$LAN_SUBNET" ]; then
        ip route replace "$LAN_SUBNET" dev "$LAN_IF" table "$ROUTE_TABLE" 2>/dev/null
        [ "$MODE" = "udpcustom" ] || ip route replace "$LAN_SUBNET" dev "$LAN_IF" table "$UDP_ROUTE_TABLE" 2>/dev/null
    fi

    if [ -n "$WAN_IF" ]; then
        for ip in $ALL_BYPASS_IPS; do
            ip rule add pref "$BYPASS_PREF" to "$ip/32" table main 2>/dev/null || true
            if [ -n "$WAN_GW" ] && ipv4_ok "$WAN_GW"; then
                ip route replace "$ip/32" via "$WAN_GW" dev "$WAN_IF" table "$ROUTE_TABLE" 2>/dev/null
                [ "$MODE" = "udpcustom" ] || ip route replace "$ip/32" via "$WAN_GW" dev "$WAN_IF" table "$UDP_ROUTE_TABLE" 2>/dev/null
            else
                ip route replace "$ip/32" dev "$WAN_IF" table "$ROUTE_TABLE" 2>/dev/null
                [ "$MODE" = "udpcustom" ] || ip route replace "$ip/32" dev "$WAN_IF" table "$UDP_ROUTE_TABLE" 2>/dev/null
            fi
        done
    fi

    ip route replace default dev "$TUN_DEV" table "$ROUTE_TABLE" || {
        fatal "Failed to install default route in table $ROUTE_TABLE!"
        return 1
    }
    ip rule add pref "$ROUTE_PREF" fwmark 1 table "$ROUTE_TABLE" || {
        fatal "Failed to install fwmark rule for table $ROUTE_TABLE!"
        return 1
    }

    if [ "$MODE" != "udpcustom" ]; then
        ip route replace default dev "$UDP_TUN_DEV" table "$UDP_ROUTE_TABLE" || {
            fatal "Failed to install default UDP route in table $UDP_ROUTE_TABLE!"
            return 1
        }
        ip rule add pref "$UDP_ROUTE_PREF" fwmark 2 table "$UDP_ROUTE_TABLE" || {
            fatal "Failed to install UDP fwmark rule for table $UDP_ROUTE_TABLE!"
            return 1
        }
    fi
    ip route flush cache 2>/dev/null
}

backup_and_set_dnsmasq() {
    [ -x "$DNSMASQ_HELPER" ] || {
        fatal "Persistent dnsmasq helper is missing: $DNSMASQ_HELPER"
        return 1
    }
    "$DNSMASQ_HELPER" apply 5335 "$MODE" || {
        fatal "Failed to configure dnsmasq to use SmartDNS."
        return 1
    }
    sleep 1
}

restore_dnsmasq() {
    if [ -x "$DNSMASQ_HELPER" ]; then
        if ! "$DNSMASQ_HELPER" restore >/dev/null 2>&1; then
            log "WARNING: dnsmasq settings could not be restored; persistent backup was retained."
        fi
    fi
}

find_smartdns_binary() {
    for _candidate in /usr/sbin/smartdns /usr/bin/smartdns /usr/local/sbin/smartdns /tmp/smartdns; do
        if [ -x "$_candidate" ]; then
            SMARTDNS_BIN="$_candidate"
            return 0
        fi
    done
    return 1
}

write_smartdns_config() {
    local PROTO="$1"
    local SERVER="$2"
    local UPSTREAM_LINE=""
    local UPSTREAM_URL=""
    local NEED_BOOTSTRAP=0
    local TMP_CONF="${SMARTDNS_CONF}.tmp.$$"

    [ -n "$SERVER" ] || {
        fatal "DNS upstream server is empty."
        return 1
    }

    # Keep the generated config limited to a hostname/IP and URL characters.
    if ! printf '%s\n' "$SERVER" | grep -qE '^[A-Za-z0-9._:/?=&%+-]+$'; then
        fatal "DNS upstream contains unsupported characters."
        return 1
    fi

    case "$PROTO" in
        UDP) UPSTREAM_LINE="server $SERVER" ;;
        TCP) UPSTREAM_LINE="server-tcp $SERVER" ;;
        DoT) UPSTREAM_LINE="server-tls $SERVER" ;;
        DoH)
            case "$SERVER" in
                https://*) UPSTREAM_URL="$SERVER" ;;
                http://*)
                    fatal "DoH upstream must use HTTPS."
                    return 1
                    ;;
                *) UPSTREAM_URL="https://$SERVER" ;;
            esac
            UPSTREAM_LINE="server-https $UPSTREAM_URL"
            ;;
        DoQ) UPSTREAM_LINE="server-quic $SERVER" ;;
        DoH3)
            case "$SERVER" in
                h3://*) UPSTREAM_URL="$SERVER" ;;
                https://*) UPSTREAM_URL="h3://${SERVER#https://}" ;;
                http://*)
                    fatal "DoH3 upstream must use HTTPS/HTTP3."
                    return 1
                    ;;
                *) UPSTREAM_URL="h3://$SERVER" ;;
            esac
            UPSTREAM_LINE="server-h3 $UPSTREAM_URL"
            ;;
        *)
            fatal "Unsupported DNS protocol: $PROTO"
            return 1
            ;;
    esac

    # A hostname-based upstream needs IP-based bootstrap resolvers.
    case "$SERVER" in
        *[!0-9.:/]*)
            NEED_BOOTSTRAP=1
            ;;
    esac

    mkdir -p /var/run
    {
        printf '%s\n' \
            'bind 127.0.0.1:5335' \
            'bind-tcp 127.0.0.1:5335' \
            'cache-size 1024' \
            'cache-persist yes' \
            'dualstack-ip-selection no' \
            'speed-check-mode none' \
            'log-level off' \
            'log-file /dev/null' \
            'log-console no'
        if [ "$NEED_BOOTSTRAP" = "1" ]; then
            printf '%s\n' \
                'server 1.1.1.1 -bootstrap-dns' \
                'server 8.8.8.8 -bootstrap-dns'
        fi
        printf '%s\n' "$UPSTREAM_LINE"
    } > "$TMP_CONF" || {
        rm -f "$TMP_CONF"
        fatal "Failed to write SmartDNS configuration."
        return 1
    }

    chmod 600 "$TMP_CONF"
    mv -f "$TMP_CONF" "$SMARTDNS_CONF" || {
        rm -f "$TMP_CONF"
        fatal "Failed to install SmartDNS configuration."
        return 1
    }
    return 0
}

launch_smartdns_instance() {
    local PROTO="$1"
    local SERVER="$2"
    local OLD_PID=""
    local DNS_WAIT=0
    local DNS_PID=""

    find_smartdns_binary || {
        fatal "SmartDNS binary not found. Install it at /usr/sbin/smartdns or /usr/bin/smartdns (or temporarily /tmp/smartdns)."
        return 1
    }

    write_smartdns_config "$PROTO" "$SERVER" || return 1

    if [ -f "$SMARTDNS_PID" ]; then
        OLD_PID=$(cat "$SMARTDNS_PID" 2>/dev/null)
        case "$OLD_PID" in
            ""|*[!0-9]*) ;;
            *)
                kill "$OLD_PID" 2>/dev/null || true
                sleep 1
                ;;
        esac
        rm -f "$SMARTDNS_PID"
    fi

    : > "$SMARTDNS_LOG"
    "$SMARTDNS_BIN" -f -c "$SMARTDNS_CONF" -p - >> "$SMARTDNS_LOG" 2>&1 &
    echo $! > "$SMARTDNS_PID"

    while [ "$DNS_WAIT" -lt 8 ]; do
        DNS_PID=$(cat "$SMARTDNS_PID" 2>/dev/null)
        if [ -n "$DNS_PID" ] && pid_is_running "$DNS_PID" && port_listening; then
            return 0
        fi
        if [ -n "$DNS_PID" ] && ! pid_is_running "$DNS_PID"; then
            break
        fi
        sleep 1
        DNS_WAIT=$((DNS_WAIT + 1))
    done

    [ -s "$SMARTDNS_LOG" ] && tail -n 12 "$SMARTDNS_LOG" >> "$LOG"
    return 1
}

start_smartdns() {
    if [ "$MODE" != "udpcustom" ]; then
        log "Starting SmartDNS Resolver ($DNS_PROTO -> $DNS_SERVER)"
    fi

    if ! launch_smartdns_instance "$DNS_PROTO" "$DNS_SERVER"; then
        fatal "SmartDNS failed to listen on 127.0.0.1:5335!"
        return 1
    fi

    if ! backup_and_set_dnsmasq; then
        if [ "$MODE" != "udpcustom" ]; then
            stop
        fi
        return 1
    fi

    if [ "$MODE" = "udpcustom" ]; then
        if command -v curl >/dev/null 2>&1; then
            if curl -4 -sI -m 5 https://www.google.com >/dev/null 2>&1; then
                echo "<font color=\"#00FFFF\">[$(date '+%Y-%m-%d %H:%M:%S')] NICE! HTTPS &amp; TCP Tunnel OK</font>" >> "$LOG"
            else
                log "WARNING: HTTPS test failed; check DNS or tun0."
                [ -s "$BADVPN_LOG" ] && tail -n 8 "$BADVPN_LOG" >> "$LOG" || true
            fi
        fi
        return 0
    else
        log "HEV TCP + BadVPN UDPGW mode active; IPv6 remains blocked."
    fi
}

start() {

    LAN_IF=$(uci -q get network.lan.device)
    [ -z "$LAN_IF" ] && LAN_IF=$(uci -q get network.lan.ifname)
    [ -z "$LAN_IF" ] && LAN_IF="br-lan"
    LAN_SUBNET=$(ip -4 route show dev "$LAN_IF" proto kernel scope link 2>/dev/null |
        awk '$1 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\/[0-9]+$/ { print $1; exit }')
    [ -n "$LAN_SUBNET" ] || LAN_SUBNET=$(ip -4 route show dev "$LAN_IF" 2>/dev/null |
        awk '$1 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\/[0-9]+$/ { print $1; exit }')

    _def=$(ip -4 route show default 2>/dev/null | awk '$0 !~ /dev tun0/ && $0 !~ /dev tun1/ { print; exit }')
    WAN_GW=$(printf '%s\n' "$_def" | awk '{
        for (i = 1; i <= NF; i++) if ($i == "via") { print $(i + 1); exit }
    }')
    WAN_IF=$(printf '%s\n' "$_def" | awk '{
        for (i = 1; i <= NF; i++) if ($i == "dev") { print $(i + 1); exit }
    }')
    WAN_SUBNET=""
    if [ -n "$WAN_IF" ]; then
        WAN_SUBNET=$(ip -4 route show dev "$WAN_IF" proto kernel scope link 2>/dev/null |
            awk '$1 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\/[0-9]+$/ { print $1; exit }')
    fi

    resolve_server || return 1
    log "Preparing VPN routes"
    start_tun_engine || return 1
    setup_nft || return 1
    setup_route || return 1
    start_smartdns || return 1
    echo "<font color=\"#00FF00\">[$(date '+%Y-%m-%d %H:%M:%S')] Service Started</font>" >> "$LOG"
    echo "CONNECTED" > /tmp/etc/passwall-ssh.state
}

stop() {
    log "Stopping service and cleaning rules..."

    for PID_FILE in "$TUN2SOCKS_PID" "$UDP_TUN2SOCKS_PID" "$UDPGW_FORWARD_PID"; do
        if [ -f "$PID_FILE" ]; then
            PID=$(cat "$PID_FILE" 2>/dev/null)
            if [ -n "$PID" ]; then
                kill "$PID" 2>/dev/null
                sleep 1
                kill -0 "$PID" 2>/dev/null && kill -9 "$PID" 2>/dev/null
            fi
            rm -f "$PID_FILE"
        fi
    done
    rm -f "$BADVPN_LOG" "$HEV_CONF" "$HEV_LOG" "$UDP_TUN2SOCKS_LOG" "$UDPGW_FORWARD_LOG"

    ip link del "$TUN_DEV" 2>/dev/null
    ip link del "$UDP_TUN_DEV" 2>/dev/null
    ip route flush table "$ROUTE_TABLE" 2>/dev/null
    ip route flush table "$UDP_ROUTE_TABLE" 2>/dev/null

    while ip rule del pref "$BYPASS_PREF" 2>/dev/null; do :; done
    while ip rule del pref "$ROUTE_PREF" 2>/dev/null; do :; done
    while ip rule del pref "$UDP_ROUTE_PREF" 2>/dev/null; do :; done
    while ip rule del fwmark 1 table "$ROUTE_TABLE" 2>/dev/null; do :; done
    while ip rule del fwmark 2 table "$UDP_ROUTE_TABLE" 2>/dev/null; do :; done

    nft delete table inet "$NFT_TABLE" 2>/dev/null

    while true; do
        handle=$(nft -a list chain inet fw4 forward 2>/dev/null | grep "jump passwall_fwd" | awk '{print $NF; exit}')
        [ -n "$handle" ] || break
        nft delete rule inet fw4 forward handle "$handle" 2>/dev/null || break
    done
    nft flush chain inet fw4 passwall_fwd 2>/dev/null
    nft delete chain inet fw4 passwall_fwd 2>/dev/null

    while true; do
        handle_nat=$(nft -a list chain inet fw4 srcnat 2>/dev/null | grep "oifname \"$TUN_DEV\" masquerade" | awk '{print $NF; exit}')
        [ -n "$handle_nat" ] || break
        nft delete rule inet fw4 srcnat handle "$handle_nat" 2>/dev/null || break
    done
    while true; do
        handle_nat=$(nft -a list chain inet fw4 srcnat 2>/dev/null | grep "oifname \"$UDP_TUN_DEV\" masquerade" | awk '{print $NF; exit}')
        [ -n "$handle_nat" ] || break
        nft delete rule inet fw4 srcnat handle "$handle_nat" 2>/dev/null || break
    done

    restore_rp_filter

    TMP_HOSTS=$(mktemp)
    cp /etc/hosts "$TMP_HOSTS" 2>/dev/null || : > "$TMP_HOSTS"
    sed -i '/#PASSWALLSSH/d' "$TMP_HOSTS" 2>/dev/null
    cat "$TMP_HOSTS" > /etc/hosts
    rm -f "$TMP_HOSTS"

    if [ -f "$SMARTDNS_PID" ]; then
        PID=$(cat "$SMARTDNS_PID" 2>/dev/null)
        if [ -n "$PID" ]; then
            kill "$PID" 2>/dev/null
            sleep 1
            kill -0 "$PID" 2>/dev/null && kill -9 "$PID" 2>/dev/null
        fi
        rm -f "$SMARTDNS_PID"
    fi

    restore_dnsmasq
    rm -f "$SMARTDNS_CONF"
    log "SmartDNS Stopped - DNS Restored"
    echo "<font color=\"#FF0000\">[$(date '+%Y-%m-%d %H:%M:%S')] Service Stopped</font>" >> "$LOG"
}

case "$1" in
start)
    echo "$$" > "$ROUTE_START_PID"
    trap 'rm -f "$ROUTE_START_PID"' 0
    trap 'exit 143' TERM INT HUP
    start
;;
stop)
    stop
;;
*)
    echo "Usage: $0 {start|stop}"
;;
esac
