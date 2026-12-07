#!/bin/sh

TUN_DEV="tun0"
TUN_IP="172.25.0.1/30"
TUN_NET="172.25.0.0/30"
LOG="/tmp/etc/passwall-ssh.log"
NFT_TABLE="tunfw"
ROUTE_TABLE="100"
BYPASS_PREF="11520"
ROUTE_PREF="11530"
BADVPN_BIN="/usr/bin/badvpn-tun2socks"
BADVPN_LOG="/var/run/passwall-ssh-udpcustom/badvpn.log"
UDPCUSTOM_IPS_FILE="/var/run/passwall-ssh-udpcustom/server.ips"
UDPCUSTOM_CORE_LOG="/var/run/passwall-ssh-udpcustom/udp-custom.log"
TUN2SOCKS_PID="/var/run/passwall-ssh-tun2socks.pid"
DNSPROXY_PID="/var/run/pw_dnsproxy.pid"
ROUTE_START_PID="/var/run/passwall-ssh-route-start.pid"
RP_FILTER_BACKUP="/var/run/passwall-ssh-rp_filter.all"
DNSMASQ_SERVERS_BAK="/var/run/pw_dnsmasq_servers.bak"
DNSMASQ_NORESOLV_BAK="/var/run/pw_dnsmasq_noresolv.bak"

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

start_tun2socks() {
    rm -f "$TUN2SOCKS_PID"

    if [ ! -x "$BADVPN_BIN" ]; then
        fatal "badvpn-tun2socks not found at $BADVPN_BIN."
        return 1
    fi

    if [ "$MODE" = "udpcustom" ]; then
        # Check the actual installed binary, not only the package version.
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
    else
        "$BADVPN_BIN" \
            --tundev "$TUN_DEV" \
            --netif-ipaddr 172.25.0.2 \
            --netif-netmask 255.255.255.252 \
            --socks-server-addr 127.0.0.1:1080 \
            --udpgw-remote-server-addr "127.0.0.1:$UDPGW_PORT" \
            >/dev/null 2>&1 &
    fi

    echo $! > "$TUN2SOCKS_PID"

    local _wait=0
    while [ "$_wait" -lt 5 ]; do
        PID=$(cat "$TUN2SOCKS_PID" 2>/dev/null)
        if [ -z "$PID" ] || ! pid_is_running "$PID"; then
            if [ "$MODE" = "udpcustom" ] && [ -s "$BADVPN_LOG" ]; then
                tail -n 8 "$BADVPN_LOG" >> "$LOG"
            fi
            fatal "badvpn-tun2socks crashed or failed to start!"
            return 1
        fi

        if ip link show "$TUN_DEV" 2>/dev/null | grep -q "UP"; then
            return 0
        fi
        sleep 1
        _wait=$((_wait + 1))
    done

    if [ "$MODE" = "udpcustom" ] && [ -s "$BADVPN_LOG" ]; then
        tail -n 8 "$BADVPN_LOG" >> "$LOG"
    fi
    fatal "badvpn-tun2socks did not keep $TUN_DEV UP during startup!"
    return 1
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
    add rule inet $NFT_TABLE prerouting ip daddr 169.254.0.0/16 accept
    add rule inet $NFT_TABLE prerouting ip daddr 224.0.0.0/4 accept
    add rule inet $NFT_TABLE prerouting ip daddr 255.255.255.255 accept
    add rule inet $NFT_TABLE output ip daddr 127.0.0.0/8 accept
    add rule inet $NFT_TABLE output ip daddr $TUN_NET accept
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
        add rule inet $NFT_TABLE prerouting iifname \"$LAN_IF\" meta mark set 1
        add rule inet $NFT_TABLE output meta l4proto { tcp, udp } meta mark set 1"
    fi

    echo "$RULES" | nft -f - || { fatal "Failed to apply nftables rules"; return 1; }

    nft add chain inet fw4 passwall_fwd 2>/dev/null
    nft flush chain inet fw4 passwall_fwd 2>/dev/null

    nft add rule inet fw4 passwall_fwd oifname "$TUN_DEV" tcp flags syn tcp option maxseg size set rt mtu 2>/dev/null
    nft add rule inet fw4 passwall_fwd iifname "$LAN_IF" oifname "$TUN_DEV" accept 2>/dev/null
    nft add rule inet fw4 passwall_fwd iifname "$TUN_DEV" oifname "$LAN_IF" accept 2>/dev/null
    nft add rule inet fw4 passwall_fwd iifname "$TUN_DEV" ct state established,related accept 2>/dev/null

    if ! nft -a list chain inet fw4 forward 2>/dev/null | grep -q "jump passwall_fwd"; then
        nft insert rule inet fw4 forward jump passwall_fwd 2>/dev/null
    fi

    if ! nft -a list chain inet fw4 srcnat 2>/dev/null | grep -q "oifname \"$TUN_DEV\" masquerade"; then
        nft add rule inet fw4 srcnat oifname "$TUN_DEV" masquerade 2>/dev/null
    fi
}

setup_route() {
    if ! ip link show "$TUN_DEV" 2>/dev/null | grep -q "UP"; then
        fatal "Interface $TUN_DEV is not UP before installing routes!"
        return 1
    fi

    while ip rule del pref "$BYPASS_PREF" 2>/dev/null; do :; done
    while ip rule del pref "$ROUTE_PREF" 2>/dev/null; do :; done
    while ip rule del fwmark 1 table "$ROUTE_TABLE" 2>/dev/null; do :; done

    if [ -n "$LAN_SUBNET" ]; then
        ip route replace "$LAN_SUBNET" dev "$LAN_IF" table "$ROUTE_TABLE" 2>/dev/null
    fi

    if [ -n "$WAN_IF" ]; then
        for ip in $ALL_BYPASS_IPS; do
            ip rule add pref "$BYPASS_PREF" to "$ip/32" table main 2>/dev/null || true
            if [ -n "$WAN_GW" ] && ipv4_ok "$WAN_GW"; then
                ip route replace "$ip/32" via "$WAN_GW" dev "$WAN_IF" table "$ROUTE_TABLE" 2>/dev/null
            else
                ip route replace "$ip/32" dev "$WAN_IF" table "$ROUTE_TABLE" 2>/dev/null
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
    ip route flush cache 2>/dev/null
}

backup_and_set_dnsmasq() {
    if [ ! -f "$DNSMASQ_SERVERS_BAK" ]; then
        : > "$DNSMASQ_SERVERS_BAK"
        for _srv in $(uci -q get dhcp.@dnsmasq[0].server 2>/dev/null); do
            [ "$_srv" = "127.0.0.1#5335" ] && continue
            printf '%s\n' "$_srv" >> "$DNSMASQ_SERVERS_BAK"
        done
    fi
    if [ ! -f "$DNSMASQ_NORESOLV_BAK" ]; then
        uci -q get dhcp.@dnsmasq[0].noresolv 2>/dev/null > "$DNSMASQ_NORESOLV_BAK" || : > "$DNSMASQ_NORESOLV_BAK"
    fi

    uci -q delete dhcp.@dnsmasq[0].server
    uci add_list dhcp.@dnsmasq[0].server='127.0.0.1#5335'
    uci set dhcp.@dnsmasq[0].noresolv='1'
    uci commit dhcp

    /etc/init.d/dnsmasq restart >/dev/null 2>&1
    sleep 1
}

restore_dnsmasq() {
    if [ -f "$DNSMASQ_SERVERS_BAK" ] || [ -f "$DNSMASQ_NORESOLV_BAK" ] ||
       uci -q get dhcp.@dnsmasq[0].server 2>/dev/null | grep -q '127\.0\.0\.1#5335'; then
        uci -q delete dhcp.@dnsmasq[0].server
        if [ -s "$DNSMASQ_SERVERS_BAK" ]; then
            while IFS= read -r _srv || [ -n "$_srv" ]; do
                [ -n "$_srv" ] && uci add_list dhcp.@dnsmasq[0].server="$_srv"
            done < "$DNSMASQ_SERVERS_BAK"
        fi
        rm -f "$DNSMASQ_SERVERS_BAK"

        if [ -s "$DNSMASQ_NORESOLV_BAK" ]; then
            _old_nr=$(cat "$DNSMASQ_NORESOLV_BAK" 2>/dev/null)
            uci set dhcp.@dnsmasq[0].noresolv="$_old_nr"
        else
            uci -q delete dhcp.@dnsmasq[0].noresolv
        fi
        rm -f "$DNSMASQ_NORESOLV_BAK"

        uci commit dhcp
        /etc/init.d/dnsmasq restart >/dev/null 2>&1
    fi
}

launch_dnsproxy_instance() {
    local PROTO="$1"
    local SERVER="$2"
    local UPSTREAM=""

    case "$PROTO" in
        "UDP") UPSTREAM="$SERVER" ;;
        "TCP") UPSTREAM="tcp://$SERVER" ;;
        "DoT") UPSTREAM="tls://$SERVER" ;;
        "DoH") UPSTREAM="https://$SERVER" ;;
        "DoQ") UPSTREAM="quic://$SERVER" ;;
        "DoH3") UPSTREAM="h3://$SERVER" ;;
    esac

    local DNS_OPTS="--listen=127.0.0.1 --port=5335 --cache --cache-optimistic --ipv6-disabled"
    DNS_OPTS="$DNS_OPTS --upstream=$UPSTREAM"

    if echo "$SERVER" | grep -q "[a-zA-Z]"; then
        DNS_OPTS="$DNS_OPTS --bootstrap=8.8.8.8 --bootstrap=1.1.1.1"
    fi

    if [ -f "$DNSPROXY_PID" ]; then
        local OLD_DPID=$(cat "$DNSPROXY_PID" 2>/dev/null)
        [ -n "$OLD_DPID" ] && kill "$OLD_DPID" 2>/dev/null || true
        rm -f "$DNSPROXY_PID"
        sleep 1
    fi

    dnsproxy $DNS_OPTS >/dev/null 2>&1 &
    echo $! > "$DNSPROXY_PID"

    local DNS_WAIT=0
    local DNS_PID
    while [ "$DNS_WAIT" -lt 5 ]; do
        DNS_PID=$(cat "$DNSPROXY_PID" 2>/dev/null)
        if [ -n "$DNS_PID" ] && pid_is_running "$DNS_PID" && port_listening; then
            return 0
        fi
        if [ -n "$DNS_PID" ] && ! pid_is_running "$DNS_PID"; then
            break
        fi
        sleep 1
        DNS_WAIT=$((DNS_WAIT + 1))
    done
    return 1
}

start_dnsproxy() {
    if [ "$MODE" != "udpcustom" ]; then
        log "Starting DNSProxy Resolver ($DNS_PROTO -> $DNS_SERVER)"
    fi

    if ! launch_dnsproxy_instance "$DNS_PROTO" "$DNS_SERVER"; then
        fatal "DNSProxy failed to listen on port 5335!"
        return 1
    fi

    backup_and_set_dnsmasq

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
        log "Checking UDP Support | Port : $UDPGW_PORT"
        if nslookup github.com 1.1.1.1 >/dev/null 2>&1; then
            echo "<font color=\"#00FFFF\">[$(date '+%Y-%m-%d %H:%M:%S')] NICE! Server supports UDP</font>" >> "$LOG"
        else
            log "WARNING: Server does not support UDP, or check the UDPGW port (default: 7300)."
        fi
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

    _def=$(ip -4 route show default 2>/dev/null | awk '$0 !~ /dev tun0/ { print; exit }')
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
    create_tun || return 1
    log "Preparing VPN routes"
    start_tun2socks || return 1
    setup_nft || return 1
    setup_route || return 1
    start_dnsproxy || return 1
    echo "<font color=\"#00FF00\">[$(date '+%Y-%m-%d %H:%M:%S')] Service Started</font>" >> "$LOG"
    echo "CONNECTED" > /tmp/etc/passwall-ssh.state
}

stop() {
    log "Stopping service and cleaning rules..."

    if [ -f "$TUN2SOCKS_PID" ]; then
        PID=$(cat "$TUN2SOCKS_PID" 2>/dev/null)
        if [ -n "$PID" ]; then
            kill "$PID" 2>/dev/null
            sleep 1
            kill -0 "$PID" 2>/dev/null && kill -9 "$PID" 2>/dev/null
        fi
        rm -f "$TUN2SOCKS_PID"
    fi
    rm -f "$BADVPN_LOG"

    ip link del "$TUN_DEV" 2>/dev/null
    ip route flush table "$ROUTE_TABLE" 2>/dev/null

    while ip rule del pref "$BYPASS_PREF" 2>/dev/null; do :; done
    while ip rule del pref "$ROUTE_PREF" 2>/dev/null; do :; done
    while ip rule del fwmark 1 table "$ROUTE_TABLE" 2>/dev/null; do :; done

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

    restore_rp_filter

    TMP_HOSTS=$(mktemp)
    cp /etc/hosts "$TMP_HOSTS" 2>/dev/null || : > "$TMP_HOSTS"
    sed -i '/#PASSWALLSSH/d' "$TMP_HOSTS" 2>/dev/null
    cat "$TMP_HOSTS" > /etc/hosts
    rm -f "$TMP_HOSTS"

    if [ -f "$DNSPROXY_PID" ]; then
        PID=$(cat "$DNSPROXY_PID" 2>/dev/null)
        if [ -n "$PID" ]; then
            kill "$PID" 2>/dev/null
            sleep 1
            kill -0 "$PID" 2>/dev/null && kill -9 "$PID" 2>/dev/null
        fi
        rm -f "$DNSPROXY_PID"
    fi

    restore_dnsmasq
    log "DNSProxy Stopped - DNS Restored"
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
