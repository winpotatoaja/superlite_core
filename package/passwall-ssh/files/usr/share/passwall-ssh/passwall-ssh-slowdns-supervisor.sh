#!/bin/sh
# Passwall-SSH SlowDNS backend.
# SlowDNS (DNSTT) client -> local SSH SOCKS -> badvpn-tun2socks.

UCI_PACKAGE="passwall-ssh"
UCI_SECTION="$(uci -q get passwall-ssh.main.selected_profile 2>/dev/null)"
RUN="/var/run/passwall-ssh-slowdns"
STATUS="/tmp/etc/passwall-ssh.state"
LOG="/tmp/etc/passwall-ssh.log"
SSH_LOG="$RUN/ssh-debug.log"
SSH_OUTPUT_LOG="$RUN/ssh-output.log"
DNSTT_LOG="$RUN/slowdns.log"

DNSTT_BIN="/usr/bin/slowdns"
DNSTT_C_BIN="/usr/bin/slowdns-c"
DNSTT_C_INIT="/etc/init.d/passwall-ssh-slowdns-c"
DNSTT_C_REQUEST="$RUN/c-managed"
C_STATUS_FILE="$RUN/connected"
DNSTT_LOCAL_PORT="2222"
DNSTT_LOCAL_ADDR="127.0.0.1:$DNSTT_LOCAL_PORT"
DNSTT_NOISE_TIMEOUT="60s"
DNSTT_START_TIMEOUT=65

TUN_DEV="tun0"
TUN_IP="172.25.0.1/30"
TUN_NET="172.25.0.0/30"
TUN_GATEWAY="172.25.0.2"
SOCKS_PORT="1080"
SOCKS_ADDR="127.0.0.1:$SOCKS_PORT"
TUN2SOCKS_BIN="/usr/bin/badvpn-tun2socks"
TUN2SOCKS_PID="$RUN/tun2socks.pid"
TUN_CREATED="$RUN/tun.created"
RP_FILTER_BACKUP="$RUN/rp_filter.all" # Legacy backup from older versions.
SYSCTL_BACKUP="$RUN/kernel-sysctl.bak"
ROUTE_STATE="$RUN/routing.resources"
NFT_OWNER_COMMENT="passwall-ssh-slowdns"

DNS_PROXY_PORT="5353"
DNS_PROXY_ADDR="127.0.0.1:$DNS_PROXY_PORT"
DNS_PROXY_UPSTREAM="8.8.8.8:53"
DNS_PROXY_PID="$RUN/dnsproxy.pid"
DNSMASQ_BACKUP="/etc/passwall-ssh-slowdns.dnsmasq.bak"

# SlowDNS-specific routing identifiers.
# The DNS resolver transport port is bypassed so SlowDNS never loops into tun0.
# Keep table 100 for compatibility, but use a dedicated fwmark/rule priority.
# Routes are added (never replaced) and individually tracked for safe cleanup.
ROUTE_TABLE="100"
ROUTE_MARK="0x50575344"
ROUTE_PREF="31530"
NFT_TABLE="passwall_slowdns"
FW_CHAIN="passwall_slowdns_fwd"

mkdir -p "$RUN" /tmp/etc
umask 077

# Remove temporary logs created by older versions.
rm -f /tmp/etc/passwall-ssh-slowdns-dnstt.log /tmp/etc/passwall-ssh-slowdns-routing.log

SSH_PID=""
DNSTT_PID=""
STOPPING=0
SSH_AUTH_TIMEOUT=20
SSH_TIMEOUT_LIMIT=10
SSH_TIMEOUT_COUNT=0
AUTO_STOP=0
LAN_IF=""
LAN_SUBNET=""
WAN_GW=""
WAN_IF=""
WAN_IP=""
DNS_TRANSPORT="UDP"
DNS_ENGINE="go"
DNS_RESOLVER=""
DNS_RESOLVER_HOST=""
DNS_RESOLVER_IPS=""
DNS_UDP_IP=""
DNS_UDP_PORT=""
DNS_QTYPE=""
DNSTT_DOMAIN=""
DNSTT_SERVER_PUBLIC_KEY=""
SSH_USERNAME=""
SSH_PASSWORD=""

write_status() {
    printf '%s\n' "$1" > "$STATUS.tmp"
    mv "$STATUS.tmp" "$STATUS"
}

record_resource() {
    printf '%s\n' "$1" >> "$ROUTE_STATE"
}

owns_resource() {
    [ -f "$ROUTE_STATE" ] && grep -Fxq "$1" "$ROUTE_STATE" 2>/dev/null
}

log() {
    printf '<span color="#3C86AB">[%s] %s</span>\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >> "$LOG"
}

log_success() {
    printf '<font color="#00FF00">[%s] %s</font>\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >> "$LOG"
}

log_warning() {
    printf '<font color="#FFA500">[%s] WARNING: %s</font>\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >> "$LOG"
}

log_error() {
    printf '<font color="#FF5555">[%s] ERROR: %s</font>\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >> "$LOG"
}

route_log() {
    log "$*"
}

resolve_ipv4_list() {
    _host="$1"
    if ipv4_ok "$_host"; then
        printf '%s\n' "$_host"
        return 0
    fi

    _resolved=""
    if command -v resolveip >/dev/null 2>&1; then
        _resolved=$(resolveip -4 -t 5 "$_host" 2>/dev/null |
            grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' |
            awk '!seen[$0]++')
    fi

    if [ -z "$_resolved" ] && command -v nslookup >/dev/null 2>&1; then
        _resolved=$(nslookup "$_host" 2>/dev/null |
            awk '
                $1 == "Name:" { found=1; next }
                found && $1 == "Address:" { print $2 }
                found && $1 == "Address" && $2 ~ /^[0-9]+:/ { print $3 }
            ' |
            grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' |
            awk '!seen[$0]++')
    fi

    [ -n "$_resolved" ] || return 1
    printf '%s\n' "$_resolved"
}

valid_port() {
    case "$1" in
        ""|*[!0-9]*) return 1 ;;
    esac
    [ "$1" -ge 1 ] 2>/dev/null && [ "$1" -le 65535 ] 2>/dev/null
}

read_config() {
    UCI_SECTION=$(uci -q get "$UCI_PACKAGE.main.selected_profile" 2>/dev/null)
    CONFIG_ERROR=""
    if [ -z "$UCI_SECTION" ] || ! uci -q show "$UCI_PACKAGE.$UCI_SECTION" >/dev/null 2>&1; then
        CONFIG_ERROR="No SlowDNS profile selected or profile not found"
        return 1
    fi
    _ptype=$(uci -q get "$UCI_PACKAGE.$UCI_SECTION.type" 2>/dev/null)
    if [ "$_ptype" != "slowdns" ]; then
        CONFIG_ERROR="Selected profile ($UCI_SECTION) is not a SlowDNS profile"
        return 1
    fi

    DNS_TRANSPORT=$(uci -q get "$UCI_PACKAGE.$UCI_SECTION.dns_transport" 2>/dev/null)
    DNS_ENGINE=$(uci -q get "$UCI_PACKAGE.$UCI_SECTION.slowdns_engine" 2>/dev/null)
    DNS_RESOLVER=$(uci -q get "$UCI_PACKAGE.$UCI_SECTION.dns_resolver" 2>/dev/null)
    _legacy_dns_ip=$(uci -q get "$UCI_PACKAGE.$UCI_SECTION.DNS_UDP_IP" 2>/dev/null)
    DNS_QTYPE=$(uci -q get "$UCI_PACKAGE.$UCI_SECTION.type_dns" 2>/dev/null)
    DNSTT_DOMAIN=$(uci -q get "$UCI_PACKAGE.$UCI_SECTION.dnstt_domain" 2>/dev/null)
    DNSTT_SERVER_PUBLIC_KEY=$(uci -q get "$UCI_PACKAGE.$UCI_SECTION.dnstt_server_public_key" 2>/dev/null)
    SSH_USERNAME=$(uci -q get "$UCI_PACKAGE.$UCI_SECTION.username" 2>/dev/null)
    SSH_PASSWORD=$(uci -q get "$UCI_PACKAGE.$UCI_SECTION.password" 2>/dev/null)

    [ -n "$DNS_TRANSPORT" ] || DNS_TRANSPORT="UDP"
    DNS_TRANSPORT=$(printf '%s' "$DNS_TRANSPORT" | tr 'abcdefghijklmnopqrstuvwxyz' 'ABCDEFGHIJKLMNOPQRSTUVWXYZ')
    [ -n "$DNS_ENGINE" ] || DNS_ENGINE="go"
    DNS_ENGINE=$(printf '%s' "$DNS_ENGINE" | tr 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' 'abcdefghijklmnopqrstuvwxyz')
    case "$DNS_ENGINE" in
        go|c) ;;
        *)
            CONFIG_ERROR="Unsupported SlowDNS Core: $DNS_ENGINE"
            return 1
            ;;
    esac
    [ -n "$DNS_RESOLVER" ] || DNS_RESOLVER="$_legacy_dns_ip"
    [ -n "$DNS_RESOLVER" ] || DNS_RESOLVER="1.1.1.1"
    [ -n "$DNS_QTYPE" ] || DNS_QTYPE="AUTO"

    case "$DNS_TRANSPORT" in
        UDP)
            case "$DNS_RESOLVER" in
                *:*)
                    DNS_RESOLVER_HOST=${DNS_RESOLVER%:*}
                    DNS_UDP_PORT=${DNS_RESOLVER##*:}
                    ;;
                *)
                    DNS_RESOLVER_HOST="$DNS_RESOLVER"
                    DNS_UDP_PORT="53"
                    ;;
            esac
            valid_port "$DNS_UDP_PORT" || {
                CONFIG_ERROR="UDP port must be between 1 and 65535"
                return 1
            }
            DNS_RESOLVER="$DNS_RESOLVER_HOST:$DNS_UDP_PORT"
            case "$DNS_QTYPE" in
                AUTO|auto) DNS_QTYPE="auto" ;;
                NS|ns) DNS_QTYPE="ns" ;;
                TXT|txt) DNS_QTYPE="txt" ;;
                MX|mx) DNS_QTYPE="mx" ;;
                CNAME|cname) DNS_QTYPE="cname" ;;
                NULL|null) DNS_QTYPE="null" ;;
                SRV|srv) DNS_QTYPE="srv" ;;
                *)
                    CONFIG_ERROR="Unsupported QTYPE: $DNS_QTYPE"
                    return 1
                    ;;
            esac
            ;;
        *)
            CONFIG_ERROR="The current SlowDNS core supports UDP DNS transport only"
            return 1
            ;;
    esac

    DNS_RESOLVER_IPS=$(resolve_ipv4_list "$DNS_RESOLVER_HOST") || {
        CONFIG_ERROR="Failed to resolve DNS endpoint '$DNS_RESOLVER_HOST' to an IPv4 address"
        return 1
    }
    DNS_UDP_IP=$(printf '%s\n' "$DNS_RESOLVER_IPS" | head -n 1)
    ipv4_ok "$DNS_UDP_IP" || {
        CONFIG_ERROR="DNS endpoint has no valid IPv4 address"
        return 1
    }

    if [ "$DNS_ENGINE" = "c" ] && [ "$DNS_QTYPE" != "ns" ]; then
        CONFIG_ERROR="The experimental C core currently supports NS QTYPE only; select NS or switch to Go"
        return 1
    fi

    [ -n "$DNSTT_DOMAIN" ] || {
        CONFIG_ERROR="Name Server (SlowDNS domain) is required"
        return 1
    }
    printf '%s\n' "$DNSTT_DOMAIN" | grep -qE '^[A-Za-z0-9.-]+$' || {
        CONFIG_ERROR="Name Server (SlowDNS domain) contains invalid characters"
        return 1
    }

    [ -n "$DNSTT_SERVER_PUBLIC_KEY" ] || {
        CONFIG_ERROR="SlowDNS server Public Key is required"
        return 1
    }
    case "$DNSTT_SERVER_PUBLIC_KEY" in
        /*)
            [ -r "$DNSTT_SERVER_PUBLIC_KEY" ] || {
                CONFIG_ERROR="Public Key file was not found or is not readable"
                return 1
            }
            ;;
        *)
            printf '%s' "$DNSTT_SERVER_PUBLIC_KEY" | grep -qE '^[[:xdigit:]]{64}$' || {
                CONFIG_ERROR="Public Key must be an absolute file path or a 64-character hex string"
                return 1
            }
            ;;
    esac

    [ -n "$SSH_USERNAME" ] || {
        CONFIG_ERROR="SSH Username is required"
        return 1
    }
    printf '%s\n' "$SSH_USERNAME" | grep -qE '^[A-Za-z0-9._-]+$' || {
        CONFIG_ERROR="SSH Username contains invalid characters"
        return 1
    }
    [ -n "$SSH_PASSWORD" ] || {
        CONFIG_ERROR="SSH Password is required"
        return 1
    }

    return 0
}

terminate_pid() {
    target="$1"
    [ -n "$target" ] || return 0
    if kill -0 "$target" 2>/dev/null; then
        kill "$target" 2>/dev/null
        _n=0
        while kill -0 "$target" 2>/dev/null && [ "$_n" -lt 5 ]; do
            sleep 1
            _n=$((_n + 1))
        done
        if kill -0 "$target" 2>/dev/null; then
            kill -9 "$target" 2>/dev/null
        fi
    fi
    wait "$target" 2>/dev/null
    return 0
}

ipv4_ok() {
    printf '%s\n' "$1" | grep -qE '^[0-9]{1,3}(\.[0-9]{1,3}){3}$'
}

port_listening() {
    _port="$1"
    { netstat -lnt 2>/dev/null; ss -lnt 2>/dev/null; } |
        grep -E "[:.]$_port([^0-9]|$)" >/dev/null 2>&1
}

udp_port_listening() {
    _port="$1"
    { netstat -lnu 2>/dev/null; ss -lnu 2>/dev/null; } |
        grep -E "[:.]$_port([^0-9]|$)" >/dev/null 2>&1
}

pid_alive() {
    _file="$1"
    [ -f "$_file" ] || return 1
    _pid=$(cat "$_file" 2>/dev/null) || return 1
    [ -n "$_pid" ] || return 1
    kill -0 "$_pid" 2>/dev/null
}

dnstt_process_alive() {
    if [ "$DNS_ENGINE" = "c" ]; then
        _c_pid=$(awk 'NR == 1 { print $1; exit }' "$C_STATUS_FILE" 2>/dev/null)
        case "$_c_pid" in
            ""|*[!0-9]*) return 1 ;;
        esac
        kill -0 "$_c_pid" 2>/dev/null
    else
        [ -n "$DNSTT_PID" ] && kill -0 "$DNSTT_PID" 2>/dev/null
    fi
}

stop_c_client() {
    if [ -x "$DNSTT_C_INIT" ]; then
        "$DNSTT_C_INIT" stop >/dev/null 2>&1 || true
    fi
    rm -f "$DNSTT_C_REQUEST" "$C_STATUS_FILE"
}

routing_fail() {
    log_error "$1"
    stop_routing
    return 1
}

detect_network() {
    LAN_IF=$(uci -q get network.lan.device)
    [ -n "$LAN_IF" ] || LAN_IF=$(uci -q get network.lan.ifname)
    [ -n "$LAN_IF" ] || LAN_IF="br-lan"

    LAN_SUBNET=$(ip -4 route show dev "$LAN_IF" proto kernel scope link 2>/dev/null |
        awk '$1 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\/[0-9]+$/ { print $1; exit }')
    [ -n "$LAN_SUBNET" ] || LAN_SUBNET=$(ip -4 route show dev "$LAN_IF" 2>/dev/null |
        awk '$1 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\/[0-9]+$/ { print $1; exit }')

    _def=$(ip -4 route show default 2>/dev/null | awk 'NR == 1 { print; exit }')
    WAN_GW=$(printf '%s\n' "$_def" | awk '{
        for (i = 1; i <= NF; i++) if ($i == "via") { print $(i + 1); exit }
    }')
    WAN_IF=$(printf '%s\n' "$_def" | awk '{
        for (i = 1; i <= NF; i++) if ($i == "dev") { print $(i + 1); exit }
    }')
    WAN_IP=""
    if [ -n "$WAN_IF" ]; then
        WAN_IP=$(ip -4 -o addr show dev "$WAN_IF" 2>/dev/null |
            awk 'NR == 1 { sub(/\/.*/, "", $4); print $4 }')
    fi
}

backup_dnsmasq() {
    [ -f "$DNSMASQ_BACKUP" ] && return 0
    command -v uci >/dev/null 2>&1 || return 0
    uci -q show dhcp.@dnsmasq[0] >/dev/null 2>&1 || return 0

    _noresolv_present=0
    _noresolv_value=$(uci -q get dhcp.@dnsmasq[0].noresolv 2>/dev/null)
    if uci -q show dhcp.@dnsmasq[0] 2>/dev/null | grep -q '\.noresolv='; then
        _noresolv_present=1
    fi
    _cur_servers=$(uci -q get dhcp.@dnsmasq[0].server 2>/dev/null)

    {
        printf 'NORESOLV_PRESENT=%s\n' "$_noresolv_present"
        printf 'NORESOLV_VALUE=%s\n' "$_noresolv_value"
        for _s in $_cur_servers; do
            printf 'SERVER=%s\n' "$_s"
        done
    } > "$DNSMASQ_BACKUP.tmp" || {
        rm -f "$DNSMASQ_BACKUP.tmp"
        return 1
    }

    mv "$DNSMASQ_BACKUP.tmp" "$DNSMASQ_BACKUP" || {
        rm -f "$DNSMASQ_BACKUP.tmp"
        return 1
    }
    return 0
}

configure_dnsmasq() {
    command -v uci >/dev/null 2>&1 || return 0
    uci -q show dhcp.@dnsmasq[0] >/dev/null 2>&1 || return 0

    if ! backup_dnsmasq; then
        log_error "Failed to back up the original dnsmasq configuration; DNS settings were not changed."
        return 1
    fi

    uci set dhcp.@dnsmasq[0].noresolv='1' || return 1
    uci -q delete dhcp.@dnsmasq[0].server >/dev/null 2>&1
    uci add_list dhcp.@dnsmasq[0].server="127.0.0.1#$DNS_PROXY_PORT" || return 1
    uci commit dhcp || return 1
    /etc/init.d/dnsmasq restart >/dev/null 2>&1
    return 0
}

restore_dnsmasq() {
    command -v uci >/dev/null 2>&1 || return 0
    uci -q show dhcp.@dnsmasq[0] >/dev/null 2>&1 || return 0

    # No backup means this supervisor did not capture the original state.
    # Do not guess and delete a possibly user-configured 127.0.0.1#5353 entry.
    [ -f "$DNSMASQ_BACKUP" ] || return 0

    _orig_noresolv_present=""
    _orig_noresolv_value=""
    _legacy_noresolv=""
    _orig_servers=""

    while IFS= read -r _line || [ -n "$_line" ]; do
        case "$_line" in
            NORESOLV_PRESENT=*) _orig_noresolv_present=${_line#NORESOLV_PRESENT=} ;;
            NORESOLV_VALUE=*) _orig_noresolv_value=${_line#NORESOLV_VALUE=} ;;
            NORESOLV=*) _legacy_noresolv=${_line#NORESOLV=} ;;
            SERVER=*) _orig_servers="$_orig_servers ${_line#SERVER=}" ;;
        esac
    done < "$DNSMASQ_BACKUP"

    # Support backups made by the previous supervisor version.
    if [ -z "$_orig_noresolv_present" ]; then
        if [ -n "$_legacy_noresolv" ]; then
            _orig_noresolv_present=1
            _orig_noresolv_value="$_legacy_noresolv"
        else
            _orig_noresolv_present=0
            _orig_noresolv_value=""
        fi
    fi

    if [ "$_orig_noresolv_present" = "1" ]; then
        uci set dhcp.@dnsmasq[0].noresolv="$_orig_noresolv_value"
    else
        uci -q delete dhcp.@dnsmasq[0].noresolv >/dev/null 2>&1
    fi

    uci -q delete dhcp.@dnsmasq[0].server >/dev/null 2>&1
    for _s in $_orig_servers; do
        uci add_list dhcp.@dnsmasq[0].server="$_s"
    done

    rm -f "$DNSMASQ_BACKUP"
    uci commit dhcp
    /etc/init.d/dnsmasq restart >/dev/null 2>&1
    log "DNSProxy Stopped - DNS Restored"
}

start_dns_proxy() {
    if ! command -v dnsproxy >/dev/null 2>&1; then
        log_error "Binary 'dnsproxy' not found."
        return 1
    fi

    dnsproxy -l 127.0.0.1 -p "$DNS_PROXY_PORT" -u "tcp://$DNS_PROXY_UPSTREAM" >/dev/null 2>&1 &
    _dpid=$!
    printf '%s\n' "$_dpid" > "$DNS_PROXY_PID"

    _w=0
    while [ "$_w" -lt 5 ]; do
        if ! kill -0 "$_dpid" 2>/dev/null; then
            log_error "DNSProxy exited during startup."
            rm -f "$DNS_PROXY_PID"
            return 1
        fi
        if udp_port_listening "$DNS_PROXY_PORT" || port_listening "$DNS_PROXY_PORT"; then
            if ! configure_dnsmasq; then
                log_error "Failed to configure dnsmasq for DNSProxy."
                return 1
            fi
            log "DNSProxy Started"
            return 0
        fi
        sleep 1
        _w=$((_w + 1))
    done

    log_error "DNSProxy failed to listen on $DNS_PROXY_ADDR."
    terminate_pid "$_dpid"
    rm -f "$DNS_PROXY_PID"
    return 1
}

stop_dns_proxy() {
    if [ -f "$DNS_PROXY_PID" ]; then
        terminate_pid "$(cat "$DNS_PROXY_PID" 2>/dev/null)"
        rm -f "$DNS_PROXY_PID"
    fi
    rm -f "$RUN/pdnsd.conf" "$RUN/stubby.yml"
    restore_dnsmasq
}

cleanup_fw4() {
    _handle=""

    if owns_resource "FW4_JUMP"; then
        while true; do
            _handle=$(nft -a list chain inet fw4 forward 2>/dev/null |
                awk -v chain="$FW_CHAIN" -v owner="$NFT_OWNER_COMMENT" '
                    index($0, "jump " chain) &&
                    index($0, "comment \"" owner "\"") { print $NF; exit }')
            [ -n "$_handle" ] || break
            nft delete rule inet fw4 forward handle "$_handle" 2>/dev/null || break
        done
    fi

    if owns_resource "FW4_MASQ"; then
        while true; do
            _handle=$(nft -a list chain inet fw4 srcnat 2>/dev/null |
                awk -v tun="$TUN_DEV" -v owner="$NFT_OWNER_COMMENT" '
                    index($0, "oifname \"" tun "\" masquerade") &&
                    index($0, "comment \"" owner "\"") { print $NF; exit }')
            [ -n "$_handle" ] || break
            nft delete rule inet fw4 srcnat handle "$_handle" 2>/dev/null || break
        done
    fi

    if owns_resource "FW4_CHAIN"; then
        nft delete chain inet fw4 "$FW_CHAIN" 2>/dev/null
    fi
}

setup_fw4() {
    if nft list chain inet fw4 "$FW_CHAIN" >/dev/null 2>&1; then
        if ! owns_resource "FW4_CHAIN"; then
            log_error "fw4 chain $FW_CHAIN already exists and is not owned by this SlowDNS supervisor."
            return 1
        fi
        if ! nft flush chain inet fw4 "$FW_CHAIN"; then
            log_error "Failed to refresh owned fw4 chain $FW_CHAIN."
            return 1
        fi
    else
        if ! nft add chain inet fw4 "$FW_CHAIN"; then
            log_error "Failed to create fw4 chain $FW_CHAIN."
            return 1
        fi
        if ! record_resource "FW4_CHAIN"; then
            nft delete chain inet fw4 "$FW_CHAIN" 2>/dev/null
            return 1
        fi
    fi

    # MSS clamping must come before accept rules so matching SYN packets reach it.
    if ! nft add rule inet fw4 "$FW_CHAIN" oifname "$TUN_DEV" tcp flags syn tcp option maxseg size set rt mtu; then
        log_warning "MSS clamping is not supported by fw4."
    fi

    if ! nft add rule inet fw4 "$FW_CHAIN" iifname "$LAN_IF" oifname "$TUN_DEV" accept ||
       ! nft add rule inet fw4 "$FW_CHAIN" iifname "$TUN_DEV" oifname "$LAN_IF" accept; then
        log_error "Failed to add firewall forwarding rules."
        return 1
    fi

    if nft -a list chain inet fw4 forward 2>/dev/null |
        grep -Fq "jump $FW_CHAIN comment \"$NFT_OWNER_COMMENT\""; then
        if ! owns_resource "FW4_JUMP"; then
            log_error "Found an unowned SlowDNS fw4 jump rule; refusing to claim it."
            return 1
        fi
    else
        if ! nft insert rule inet fw4 forward jump "$FW_CHAIN" comment "$NFT_OWNER_COMMENT"; then
            log_error "Failed to link $FW_CHAIN to fw4 forward chain."
            return 1
        fi
        if ! record_resource "FW4_JUMP"; then
            _handle=$(nft -a list chain inet fw4 forward 2>/dev/null |
                awk -v chain="$FW_CHAIN" -v owner="$NFT_OWNER_COMMENT" '
                    index($0, "jump " chain) &&
                    index($0, "comment \"" owner "\"") { print $NF; exit }')
            [ -n "$_handle" ] && nft delete rule inet fw4 forward handle "$_handle" 2>/dev/null
            return 1
        fi
    fi

    if nft -a list chain inet fw4 srcnat 2>/dev/null |
        grep -Fq "oifname \"$TUN_DEV\" masquerade comment \"$NFT_OWNER_COMMENT\""; then
        if ! owns_resource "FW4_MASQ"; then
            log_error "Found an unowned SlowDNS masquerade rule; refusing to claim it."
            return 1
        fi
    else
        if ! nft add rule inet fw4 srcnat oifname "$TUN_DEV" masquerade comment "$NFT_OWNER_COMMENT"; then
            log_error "Failed to add masquerade rule for $TUN_DEV."
            return 1
        fi
        if ! record_resource "FW4_MASQ"; then
            _handle=$(nft -a list chain inet fw4 srcnat 2>/dev/null |
                awk -v tun="$TUN_DEV" -v owner="$NFT_OWNER_COMMENT" '
                    index($0, "oifname \"" tun "\" masquerade") &&
                    index($0, "comment \"" owner "\"") { print $NF; exit }')
            [ -n "$_handle" ] && nft delete rule inet fw4 srcnat handle "$_handle" 2>/dev/null
            return 1
        fi
    fi

    return 0
}

restore_rp_filter() {
    if [ -f "$SYSCTL_BACKUP" ]; then
        _rp_filter=""
        _src_valid_mark=""
        _ip_forward=""

        while IFS='=' read -r _key _value; do
            case "$_key" in
                rp_filter_all) _rp_filter="$_value" ;;
                src_valid_mark) _src_valid_mark="$_value" ;;
                ip_forward) _ip_forward="$_value" ;;
            esac
        done < "$SYSCTL_BACKUP"

        case "$_rp_filter" in
            0|1|2) sysctl -w net.ipv4.conf.all.rp_filter="$_rp_filter" >/dev/null 2>&1 ;;
        esac
        case "$_src_valid_mark" in
            0|1) sysctl -w net.ipv4.conf.all.src_valid_mark="$_src_valid_mark" >/dev/null 2>&1 ;;
        esac
        case "$_ip_forward" in
            0|1) sysctl -w net.ipv4.ip_forward="$_ip_forward" >/dev/null 2>&1 ;;
        esac
        rm -f "$SYSCTL_BACKUP"
    elif [ -f "$RP_FILTER_BACKUP" ]; then
        # Compatibility with the old one-value rp_filter backup.
        _old=$(cat "$RP_FILTER_BACKUP" 2>/dev/null)
        case "$_old" in
            0|1|2) sysctl -w net.ipv4.conf.all.rp_filter="$_old" >/dev/null 2>&1 ;;
        esac
    fi

    rm -f "$RP_FILTER_BACKUP"
}

relax_rp_filter() {
    if [ ! -f "$SYSCTL_BACKUP" ]; then
        _rp_filter=$(cat /proc/sys/net/ipv4/conf/all/rp_filter 2>/dev/null)
        _src_valid_mark=$(cat /proc/sys/net/ipv4/conf/all/src_valid_mark 2>/dev/null)
        _ip_forward=$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)

        case "$_rp_filter" in 0|1|2) ;; *) log_error "Cannot read original rp_filter value."; return 1 ;; esac
        case "$_src_valid_mark" in 0|1) ;; *) log_error "Cannot read original src_valid_mark value."; return 1 ;; esac
        case "$_ip_forward" in 0|1) ;; *) log_error "Cannot read original ip_forward value."; return 1 ;; esac

        {
            printf 'rp_filter_all=%s\n' "$_rp_filter"
            printf 'src_valid_mark=%s\n' "$_src_valid_mark"
            printf 'ip_forward=%s\n' "$_ip_forward"
        } > "$SYSCTL_BACKUP.tmp" || return 1

        mv "$SYSCTL_BACKUP.tmp" "$SYSCTL_BACKUP" || {
            rm -f "$SYSCTL_BACKUP.tmp"
            return 1
        }
    fi

    sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null 2>&1 || return 1
    sysctl -w net.ipv4.conf.all.src_valid_mark=1 >/dev/null 2>&1 || return 1
    sysctl -w "net.ipv4.conf.$TUN_DEV.rp_filter=0" >/dev/null 2>&1 || return 1
    sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || return 1
    return 0
}

stop_routing() {
    stop_dns_proxy

    if [ -f "$TUN2SOCKS_PID" ]; then
        terminate_pid "$(cat "$TUN2SOCKS_PID" 2>/dev/null)"
        rm -f "$TUN2SOCKS_PID"
    fi

    # Remove only routes and policy rules that this supervisor recorded as created.
    if [ -f "$ROUTE_STATE" ]; then
        while IFS='|' read -r _kind _a _b _c; do
            case "$_kind" in
                LAN_ROUTE)
                    ip route del "$_a" dev "$_b" table "$_c" 2>/dev/null
                    ;;
                DEFAULT_ROUTE)
                    ip route del default dev "$_a" table "$_b" 2>/dev/null
                    ;;
                RULE)
                    ip rule del pref "$_a" fwmark "$_b" table "$_c" 2>/dev/null
                    ;;
            esac
        done < "$ROUTE_STATE"
    fi

    cleanup_fw4

    if owns_resource "NFT_TABLE|$NFT_TABLE"; then
        nft delete table inet "$NFT_TABLE" 2>/dev/null
    fi
    rm -f "$RUN/nft.rules" "$ROUTE_STATE"

    if [ -f "$TUN_CREATED" ]; then
        ip link del "$TUN_DEV" 2>/dev/null
        rm -f "$TUN_CREATED"
    fi

    restore_rp_filter
}

apply_nft() {
    _rules="$RUN/nft.rules"
    {
        cat <<EOF
add table inet $NFT_TABLE
add chain inet $NFT_TABLE dstnat { type nat hook prerouting priority dstnat; policy accept; }
add chain inet $NFT_TABLE prerouting { type filter hook prerouting priority mangle; policy accept; }
add chain inet $NFT_TABLE output { type route hook output priority mangle; policy accept; }
add chain inet $NFT_TABLE forward { type filter hook forward priority -1; policy accept; }

# Block all IPv6 forwarding and router WAN IPv6 output to prevent IPv6/DNS leaks.
add rule inet $NFT_TABLE forward meta nfproto ipv6 drop
add rule inet $NFT_TABLE output meta nfproto ipv6 oifname != "lo" drop

# Force all LAN IPv4 DNS queries (UDP/TCP 53) to local dnsmasq -> DNSProxy.
add rule inet $NFT_TABLE dstnat iifname "$LAN_IF" meta nfproto ipv4 udp dport 53 redirect to :53
add rule inet $NFT_TABLE dstnat iifname "$LAN_IF" meta nfproto ipv4 tcp dport 53 redirect to :53

# Block LAN -> WAN UDP (WebRTC STUN, QUIC, external UDP DNS) since SSH/tun2socks is TCP-only.
add rule inet $NFT_TABLE forward iifname "$LAN_IF" oifname != "$LAN_IF" meta nfproto ipv4 meta l4proto udp drop

# Loopback, local tunnel, multicast, broadcast, and LAN stay direct.
add rule inet $NFT_TABLE prerouting ip daddr 127.0.0.0/8 accept
add rule inet $NFT_TABLE prerouting ip daddr $TUN_NET accept
add rule inet $NFT_TABLE prerouting ip daddr 224.0.0.0/4 accept
add rule inet $NFT_TABLE prerouting ip daddr 255.255.255.255 accept
add rule inet $NFT_TABLE output ip daddr 127.0.0.0/8 accept
add rule inet $NFT_TABLE output ip daddr $TUN_NET accept
add rule inet $NFT_TABLE output ip daddr 224.0.0.0/4 accept
add rule inet $NFT_TABLE output ip daddr 255.255.255.255 accept
EOF
        # Bypass ONLY the exact SlowDNS transport protocol/port on output so tunneled DNS to 8.8.8.8 does not leak.
        for _resolver_ip in $DNS_RESOLVER_IPS; do
            if [ "$DNS_TRANSPORT" = "UDP" ]; then
                cat <<EOF
add rule inet $NFT_TABLE output ip daddr $_resolver_ip udp dport $DNS_UDP_PORT accept
EOF
            else
                cat <<EOF
add rule inet $NFT_TABLE output ip daddr $_resolver_ip tcp dport $DNS_UDP_PORT accept
EOF
            fi
        done

        if [ -n "$LAN_SUBNET" ]; then
            cat <<EOF
add rule inet $NFT_TABLE prerouting iifname "$LAN_IF" ip daddr $LAN_SUBNET accept
add rule inet $NFT_TABLE output ip daddr $LAN_SUBNET accept
EOF
        fi

        # Drop any direct router UDP DNS/QUIC/DoQ on WAN not belonging to SlowDNS transport.
        cat <<EOF
add rule inet $NFT_TABLE output meta nfproto ipv4 oifname != "lo" udp dport { 53, 443, 853 } drop
EOF

        if [ -n "$WAN_GW" ] && ipv4_ok "$WAN_GW"; then
            cat <<EOF
add rule inet $NFT_TABLE prerouting iifname "$LAN_IF" ip daddr $WAN_GW accept
add rule inet $NFT_TABLE output ip daddr $WAN_GW accept
EOF
        fi

        # Do not mark LAN TCP/53 because dstnat redirects it locally to dnsmasq.
        cat <<EOF
add rule inet $NFT_TABLE prerouting iifname "$LAN_IF" meta nfproto ipv4 tcp dport 53 accept
add rule inet $NFT_TABLE prerouting iifname "$LAN_IF" meta nfproto ipv4 meta l4proto tcp meta mark set $ROUTE_MARK
add rule inet $NFT_TABLE output meta nfproto ipv4 meta l4proto tcp meta mark set $ROUTE_MARK
EOF
    } > "$_rules" || return 1

    if nft list table inet "$NFT_TABLE" >/dev/null 2>&1; then
        log_error "nftables table inet $NFT_TABLE already exists; refusing to overwrite an unverified table."
        return 1
    fi

    if ! nft -f "$_rules"; then
        return 1
    fi
    record_resource "NFT_TABLE|$NFT_TABLE" || {
        nft delete table inet "$NFT_TABLE" 2>/dev/null
        return 1
    }
    return 0
}

start_routing() {
    if [ ! -x "$TUN2SOCKS_BIN" ]; then
        log_error "$TUN2SOCKS_BIN was not found or is not executable."
        return 1
    fi
    if ! command -v nft >/dev/null 2>&1 || ! command -v ip >/dev/null 2>&1; then
        log_error "'nft' or 'ip' command was not found."
        return 1
    fi
    if [ -z "$DNS_RESOLVER_IPS" ]; then
        log_error "DNS resolver IPv4 address is unavailable. Routing aborted to prevent a loop."
        return 1
    fi
    if ip link show "$TUN_DEV" >/dev/null 2>&1; then
        log_error "Interface $TUN_DEV is already in use by another service. Please stop it first."
        return 1
    fi

    _n=0
    while [ "$STOPPING" = "0" ] && [ "$_n" -lt 10 ]; do
        port_listening "$SOCKS_PORT" && break
        _n=$((_n + 1))
        sleep 1
    done
    if [ "$STOPPING" != "0" ]; then
        return 1
    fi
    if ! port_listening "$SOCKS_PORT"; then
        log_error "SOCKS5 proxy on $SOCKS_ADDR is not listening."
        return 1
    fi

    detect_network
    if [ -z "$WAN_IF" ]; then
        log_error "Upstream default route (internet) was not found."
        return 1
    fi
    if [ -z "$LAN_SUBNET" ]; then
        log_warning "LAN subnet not detected; some local traffic may route through the tunnel."
    fi

    _fo=$(uci -q get firewall.@defaults[0].flow_offloading 2>/dev/null)
    _foh=$(uci -q get firewall.@defaults[0].flow_offloading_hw 2>/dev/null)
    if [ "$_fo" = "1" ] || [ "$_foh" = "1" ]; then
        log_warning "Firewall flow offloading is enabled and may bypass nftables marking. Consider disabling flow offloading."
    fi

    if ! ip tuntap add mode tun dev "$TUN_DEV"; then
        log_error "Failed to create TUN interface $TUN_DEV."
        return 1
    fi
    : > "$TUN_CREATED"

    if ! ip addr add "$TUN_IP" dev "$TUN_DEV" || ! ip link set "$TUN_DEV" up; then
        routing_fail "Failed to configure or bring up interface $TUN_DEV."
        return 1
    fi
    : > "$ROUTE_STATE" || {
        routing_fail "Failed to create routing ownership state."
        return 1
    }

    if ! relax_rp_filter; then
        routing_fail "Failed to save or apply the required kernel routing sysctls."
        return 1
    fi

    "$TUN2SOCKS_BIN" \
        --tundev "$TUN_DEV" \
        --netif-ipaddr "$TUN_GATEWAY" \
        --netif-netmask 255.255.255.252 \
        --socks-server-addr "$SOCKS_ADDR" \
        --udpgw-remote-server-addr 127.0.0.1:7100 \
        --udpgw-max-connections 128 \
        --udpgw-connection-buffer-size 8 \
        >/dev/null 2>&1 &
    _pid=$!
    printf '%s\n' "$_pid" > "$TUN2SOCKS_PID"
    sleep 1
    if ! kill -0 "$_pid" 2>/dev/null; then
        routing_fail "BadVPN tun2socks failed to start."
        return 1
    fi

    # Never flush or replace shared routes. Refuse to take over an existing
    # default route or policy-rule priority, then add and track only our entries.
    if ip -4 route show table "$ROUTE_TABLE" 2>/dev/null | grep -q '^default'; then
        routing_fail "Routing table $ROUTE_TABLE already has a default route; refusing to overwrite another service's route."
        return 1
    fi

    if [ -n "$LAN_SUBNET" ]; then
        if ! ip route add "$LAN_SUBNET" dev "$LAN_IF" table "$ROUTE_TABLE"; then
            routing_fail "Could not add LAN route $LAN_SUBNET to table $ROUTE_TABLE without replacing an existing route."
            return 1
        fi
        if ! record_resource "LAN_ROUTE|$LAN_SUBNET|$LAN_IF|$ROUTE_TABLE"; then
            ip route del "$LAN_SUBNET" dev "$LAN_IF" table "$ROUTE_TABLE" 2>/dev/null
            routing_fail "Failed to record ownership of the LAN route."
            return 1
        fi
    fi

    if ! ip route add default dev "$TUN_DEV" table "$ROUTE_TABLE"; then
        routing_fail "Failed to add the default route to table $ROUTE_TABLE without replacing an existing route."
        return 1
    fi
    if ! record_resource "DEFAULT_ROUTE|$TUN_DEV|$ROUTE_TABLE"; then
        ip route del default dev "$TUN_DEV" table "$ROUTE_TABLE" 2>/dev/null
        routing_fail "Failed to record ownership of the TUN default route."
        return 1
    fi

    if ip -4 rule show 2>/dev/null | grep -Eq "^[[:space:]]*$ROUTE_PREF:"; then
        routing_fail "Policy rule priority $ROUTE_PREF is already used; refusing to delete or replace another service's rule."
        return 1
    fi

    if ! ip rule add pref "$ROUTE_PREF" fwmark "$ROUTE_MARK" table "$ROUTE_TABLE"; then
        routing_fail "Failed to add fwmark policy rule."
        return 1
    fi
    if ! record_resource "RULE|$ROUTE_PREF|$ROUTE_MARK|$ROUTE_TABLE"; then
        ip rule del pref "$ROUTE_PREF" fwmark "$ROUTE_MARK" table "$ROUTE_TABLE" 2>/dev/null
        routing_fail "Failed to record ownership of the fwmark policy rule."
        return 1
    fi

    if ! apply_nft; then
        routing_fail "Failed to apply nftables table $NFT_TABLE."
        return 1
    fi

    if ! setup_fw4; then
        routing_fail "Failed to allow forwarding between LAN and $TUN_DEV in fw4."
        return 1
    fi

    ip route flush cache 2>/dev/null

    if ! start_dns_proxy; then
        routing_fail "Failed to start DNS proxy; aborting to prevent DNS leak."
        return 1
    fi

    return 0
}

routing_watchdog() {
    if ! nft list table inet "$NFT_TABLE" >/dev/null 2>&1; then
        route_log "nftables table $NFT_TABLE disappeared."
        return 1
    fi
    if ! nft -a list chain inet fw4 forward 2>/dev/null | grep -q "jump $FW_CHAIN" ||
       ! nft -a list chain inet fw4 srcnat 2>/dev/null | grep -q "oifname \"$TUN_DEV\" masquerade"; then
        route_log "fw4 forwarding or masquerade rules disappeared; restoring..."
        setup_fw4 || return 1
    fi
    if ! pid_alive "$DNS_PROXY_PID"; then
        route_log "DNSProxy process stopped unexpectedly."
        return 1
    fi

    if [ -f "$DNSTT_LOG" ]; then
        _dnstt_log_size=$(wc -c < "$DNSTT_LOG" 2>/dev/null | tr -d '[:space:]')
        case "$_dnstt_log_size" in
            ""|*[!0-9]*) _dnstt_log_size=0 ;;
        esac
        if [ "$_dnstt_log_size" -gt 65536 ]; then
            : > "$DNSTT_LOG"
        fi
    fi

    return 0
}

start_dnstt_client() {
    if [ "$DNS_ENGINE" = "c" ]; then
        if [ ! -x "$DNSTT_C_BIN" ] || [ ! -x "$DNSTT_C_INIT" ]; then
            log_error "C SlowDNS core is not installed. Expected $DNSTT_C_BIN and $DNSTT_C_INIT."
            return 1
        fi
        if [ "$DNS_QTYPE" != "ns" ]; then
            log_error "The experimental C core supports NS QTYPE only."
            return 1
        fi
        : > "$DNSTT_LOG"
        if ! pidof slowdns-c >/dev/null 2>&1; then
            : > "$DNSTT_C_REQUEST"
            if ! "$DNSTT_C_INIT" start >/dev/null 2>&1; then
                rm -f "$DNSTT_C_REQUEST"
                log_error "Failed to start the C SlowDNS procd service."
                return 1
            fi
        fi
        _c_wait=0
        while [ "$_c_wait" -lt 5 ]; do
            if pidof slowdns-c >/dev/null 2>&1; then
                DNSTT_PID=""
                log "C SlowDNS core is managed by procd; waiting for Noise NK session."
                return 0
            fi
            sleep 1
            _c_wait=$((_c_wait + 1))
        done
        log_error "C SlowDNS procd service did not start its client process."
        return 1
    fi

    if [ ! -x "$DNSTT_BIN" ] && [ -x /tmp/slowdns ]; then
        DNSTT_BIN="/tmp/slowdns"
    fi
    if [ ! -x "$DNSTT_BIN" ]; then
        log_error "SlowDNS binary $DNSTT_BIN was not found or is not executable. Copy the built slowdns binary to /usr/bin/slowdns or /tmp/slowdns."
        return 1
    fi
    if [ -f "$DNSTT_SERVER_PUBLIC_KEY" ]; then
        [ -r "$DNSTT_SERVER_PUBLIC_KEY" ] || {
            log_error "Public Key file is not readable."
            return 1
        }
        _key_option="-pubkey-file"
    else
        _key_option="-pubkey"
    fi

    : > "$DNSTT_LOG"

    "$DNSTT_BIN" \
        -noise-timeout "$DNSTT_NOISE_TIMEOUT" \
        -qtype "$DNS_QTYPE" \
        -kcp-window 512 \
        -udp "$DNS_UDP_IP:$DNS_UDP_PORT" \
        "$_key_option" "$DNSTT_SERVER_PUBLIC_KEY" \
        "$DNSTT_DOMAIN" "$DNSTT_LOCAL_ADDR" \
        >> "$DNSTT_LOG" 2>&1 &

    DNSTT_PID=$!
    sleep 1
    if ! kill -0 "$DNSTT_PID" 2>/dev/null; then
        wait "$DNSTT_PID" 2>/dev/null
        _dnstt_rc=$?
        log_error "SlowDNS client exited during startup (exit code $_dnstt_rc)."
        DNSTT_PID=""
        return 1
    fi
    return 0
}

dnstt_ready() {
    if [ "$DNS_ENGINE" = "c" ]; then
        [ -s "$C_STATUS_FILE" ] || return 1
        dnstt_process_alive || return 1
        port_listening "$DNSTT_LOCAL_PORT" || return 1
        return 0
    fi
    port_listening "$DNSTT_LOCAL_PORT" || return 1
    if grep -q 'Noise NK handshake started' "$DNSTT_LOG" 2>/dev/null; then
        grep -q 'Noise NK handshake completed' "$DNSTT_LOG" 2>/dev/null || return 1
        sleep 1
    fi
    return 0
}

wait_ssh_banner_output() {
    _last_size="-1"
    _stable=0
    _ticks=0

    while [ "$_ticks" -lt 8 ] && [ "$STOPPING" = "0" ]; do
        _current_size=$(wc -c < "$SSH_OUTPUT_LOG" 2>/dev/null | tr -d '[:space:]')
        case "$_current_size" in
            ""|*[!0-9]*) _current_size=0 ;;
        esac

        _tag_state=$(awk '
        BEGIN { in_tag = 0 }
        {
            for (i = 1; i <= length($0); i++) {
                ch = substr($0, i, 1)
                if (!in_tag && ch == "<") {
                    in_tag = 1
                } else if (in_tag && ch == ">") {
                    in_tag = 0
                }
            }
        }
        END {
            if (in_tag) print "OPEN"
            else print "CLOSED"
        }' "$SSH_OUTPUT_LOG" 2>/dev/null)

        if [ "$_current_size" -gt 0 ] &&
           [ "$_current_size" = "$_last_size" ] &&
           [ "$_tag_state" = "CLOSED" ]; then
            _stable=$((_stable + 1))
        else
            _stable=0
        fi

        [ "$_stable" -ge 3 ] && break

        if [ "$_current_size" -eq 0 ] && [ "$_ticks" -ge 2 ]; then
            break
        fi

        _last_size="$_current_size"
        sleep 1
        _ticks=$((_ticks + 1))
    done

    return 0
}

log_server_banner() {
    [ -s "$SSH_OUTPUT_LOG" ] || return 0

    _banner_clean="$RUN/ssh-banner-clean.txt"

    awk '
    BEGIN {
        in_tag = 0
        tagbuf = ""
    }
    {
        src = $0
        out = ""

        for (i = 1; i <= length(src); i++) {
            ch = substr(src, i, 1)

            if (in_tag) {
                tagbuf = tagbuf ch
                if (ch == ">") {
                    tag = tolower(tagbuf)
                    if (tag ~ /^<br[[:space:]]*\/?[[:space:]]*>$/ ||
                        tag ~ /^<\/(p|div|li|pre|h[1-6])[[:space:]]*>$/) {
                        out = out "\n"
                    }
                    in_tag = 0
                    tagbuf = ""
                }
                continue
            }

            if (ch == "<") {
                in_tag = 1
                tagbuf = "<"
                continue
            }

            out = out ch
        }

        gsub(/&#x20;/, " ", out)
        gsub(/&#X20;/, " ", out)
        gsub(/&#160;/, " ", out)
        gsub(/&nbsp;/, " ", out)
        gsub(/&amp;/, "\\&", out)
        gsub(/&lt;/, "<", out)
        gsub(/&gt;/, ">", out)
        gsub(/&quot;/, "\"", out)
        gsub(/&#39;/, "\047", out)

        sub(/^[ \t]*/, "", out)
        sub(/[ \t]*$/, "", out)
        gsub(/\n+/, "\n", out)
        sub(/^\n+/, "", out)
        sub(/\n+$/, "", out)

        if (out != "") {
            print out
        }
    }' "$SSH_OUTPUT_LOG" > "$_banner_clean" 2>/dev/null || return 0

    [ -s "$_banner_clean" ] || return 0

    printf '<span color="#3C86AB">[%s] Server Message:</span>\n' \
        "$(date '+%Y-%m-%d %H:%M:%S')" >> "$LOG"

    while IFS= read -r _line || [ -n "$_line" ]; do
        [ -n "$_line" ] || continue

        _safe_line=$(printf '%s' "$_line" | sed \
            -e 's/&/\&amp;/g' \
            -e 's/</\&lt;/g' \
            -e 's/>/\&gt;/g')
        printf '%s\n' "$_safe_line" >> "$LOG"
    done < "$_banner_clean"

    return 0
}

ssh_connection_timed_out() {
    grep -Eiq 'Connection timed out|Operation timed out|Timeout, server .* not responding' "$SSH_LOG" "$SSH_OUTPUT_LOG" 2>/dev/null
}

log_ssh_failure_details() {
    if grep -Eiq 'Host key verification failed|REMOTE HOST IDENTIFICATION HAS CHANGED|Offending .* key' "$SSH_LOG" "$SSH_OUTPUT_LOG" 2>/dev/null; then
        log_error "SSH host key verification failed."
    elif grep -Eiq 'Permission denied|Authentication failed' "$SSH_LOG" "$SSH_OUTPUT_LOG" 2>/dev/null; then
        log_error "SSH authentication failed. Please check your Username and Password."
    elif grep -Eiq 'Too many authentication failures' "$SSH_LOG" "$SSH_OUTPUT_LOG" 2>/dev/null; then
        log_error "Too many failed SSH authentication attempts."
    elif grep -Eiq 'Connection timed out|Operation timed out|Timeout, server .* not responding' "$SSH_LOG" "$SSH_OUTPUT_LOG" 2>/dev/null; then
        log_error "SSH connection timed out over SlowDNS tunnel."
    elif grep -Eiq 'Connection refused' "$SSH_LOG" "$SSH_OUTPUT_LOG" 2>/dev/null; then
        log_error "Connection refused by target SSH service."
    elif grep -Eiq 'kex_exchange_identification|banner exchange|Connection reset by peer|closed by remote host' "$SSH_LOG" "$SSH_OUTPUT_LOG" 2>/dev/null; then
        log_error "Connection dropped during SSH handshake."
    elif grep -Eiq 'No route to host|Network is unreachable' "$SSH_LOG" "$SSH_OUTPUT_LOG" 2>/dev/null; then
        log_error "Target SSH server is unreachable via SlowDNS."
    elif grep -Eiq 'Address already in use|forwarding failed' "$SSH_LOG" "$SSH_OUTPUT_LOG" 2>/dev/null; then
        log_error "Failed to open local SOCKS5 port $SOCKS_PORT."
    else
        log_error "SSH handshake failed; diagnostic details saved to $SSH_LOG."
    fi
    [ -s "$SSH_OUTPUT_LOG" ] && tail -n 10 "$SSH_OUTPUT_LOG" >> "$LOG" 2>/dev/null
}

ssh_auth_failed() {
    grep -Eiq 'Permission denied|Authentication failed|Too many authentication failures' "$SSH_LOG" "$SSH_OUTPUT_LOG" 2>/dev/null
}

trigger_stop() {
    log "Service stopped because SSH authentication failed."
    STOPPING=1
    stop_children
    write_status "STOPPING"
    /etc/init.d/passwall-ssh stop >/dev/null 2>&1 &
    exit 0
}

stop_children() {
    stop_routing
    terminate_pid "$SSH_PID"
    if [ "$DNS_ENGINE" != "c" ]; then
        terminate_pid "$DNSTT_PID"
    fi
    SSH_PID=""
    DNSTT_PID=""
}

on_signal() {
    STOPPING=1
    write_status "STOPPING"
    log "Stopping service and cleaning rules..."
    stop_children
    stop_c_client
}

trap on_signal TERM INT

detect_network
_prof_name=$(uci -q get "$UCI_PACKAGE.$UCI_SECTION.alias" 2>/dev/null)
echo "<font color=\"#00FF00\">[$(date '+%Y-%m-%d %H:%M:%S')] ── Starting Service ──</font>" >> "$LOG"
log "Using Mode : SlowDNS"
log "Using Profile : ${_prof_name:-$UCI_SECTION}"
if [ -n "$WAN_IF" ]; then
    if [ -n "$WAN_IP" ]; then
        log "Upstream Interface: $WAN_IF ($WAN_IP)"
    else
        log "Upstream Interface: $WAN_IF"
    fi
fi

stop_routing

DNS_RESOLVER_LOGGED=0
END_STATUS="DISCONNECTED"
if ! command -v sshpass >/dev/null 2>&1 || ! command -v ssh >/dev/null 2>&1; then
    log_error "'sshpass' or OpenSSH 'ssh' command was not found."
    END_STATUS="ERROR"
elif ssh -V 2>&1 | grep -qi dropbear; then
    log_error "OpenSSH client is required; Dropbear ssh client does not support -D/-E."
    END_STATUS="ERROR"
elif [ "$(uci -q get "$UCI_PACKAGE.main.enabled" 2>/dev/null)" != "1" ] ||
     [ -z "$UCI_SECTION" ] ||
     ! uci -q show "$UCI_PACKAGE.$UCI_SECTION" >/dev/null 2>&1; then
    log_error "SlowDNS profile configuration was not found in /etc/config/$UCI_PACKAGE (section ${UCI_SECTION:-none})."
    END_STATUS="ERROR"
else
    while [ "$STOPPING" = "0" ]; do
        write_status "STARTING"
        if ! read_config; then
            log_error "Invalid SlowDNS configuration: ${CONFIG_ERROR:-check UCI $UCI_PACKAGE.$UCI_SECTION}."
            write_status "ERROR"
            END_STATUS="ERROR"
            break
        else
            if [ "$DNS_RESOLVER_LOGGED" != "1" ]; then
                log "NameServer: $DNSTT_DOMAIN"
                log "DNS Resolver: $DNS_TRANSPORT ($DNS_RESOLVER)"
                DNS_RESOLVER_LOGGED=1
            fi
            log "Connecting to server"
            READY=0
            DNSTT_EARLY_EXIT=0
            if start_dnstt_client; then
                count=0
                while [ "$STOPPING" = "0" ] && {
                    [ "$DNS_ENGINE" = "c" ] || [ "$count" -lt "$DNSTT_START_TIMEOUT" ];
                }; do
                    if [ "$DNS_ENGINE" != "c" ] && ! dnstt_process_alive; then
                        wait "$DNSTT_PID" 2>/dev/null
                        log_error "SlowDNS Timeout."
                        DNSTT_PID=""
                        DNSTT_EARLY_EXIT=1
                        break
                    fi
                    if dnstt_ready; then
                        READY=1
                        break
                    fi
                    sleep 1
                    count=$((count + 1))
                done
            else
                DNSTT_EARLY_EXIT=1
            fi

            if [ "$READY" = "1" ] && [ "$STOPPING" = "0" ]; then
                if port_listening "$SOCKS_PORT"; then
                    log_warning "Local SOCKS5 port $SOCKS_ADDR is already in use before starting SSH."
                fi
                log "SlowDNS listener ready on $DNSTT_LOCAL_ADDR"
                : > "$SSH_LOG"
                : > "$SSH_OUTPUT_LOG"
                export SSHPASS="$SSH_PASSWORD"

                sshpass -e ssh -l "$SSH_USERNAME" \
                    -p "$DNSTT_LOCAL_PORT" \
                    -v -E "$SSH_LOG" -N -D "$SOCKS_ADDR" \
                    -o ConnectTimeout=15 \
                    -o ExitOnForwardFailure=yes \
                    -o ServerAliveInterval=15 \
                    -o ServerAliveCountMax=3 \
                    -o Compression=no \
                    -o NumberOfPasswordPrompts=1 \
                    -o PubkeyAuthentication=no \
                    -o KexAlgorithms=curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group14-sha256 \
                    -o HostKeyAlgorithms=ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512,rsa-sha2-256,ssh-rsa \
                    -o Ciphers=aes128-ctr,aes256-ctr,chacha20-poly1305@openssh.com,aes128-gcm@openssh.com \
                    -o MACs=hmac-sha2-256,hmac-sha2-512,hmac-sha2-256-etm@openssh.com,hmac-sha1 \
                    -o UserKnownHostsFile=/dev/null \
                    -o StrictHostKeyChecking=no \
                    127.0.0.1 \
                    </dev/null >> "$SSH_OUTPUT_LOG" 2>&1 &

                SSH_PID=$!
                unset SSHPASS SSH_PASSWORD
                log "Starting SSH handshake and authentication..."

                count=0
                AUTH_OK=0
                SOCKS_OK=0
                SSH_WAIT_TIMEOUT=0
                while [ "$count" -lt "$SSH_AUTH_TIMEOUT" ] && [ "$STOPPING" = "0" ]; do
                    if grep -q "Authenticated to" "$SSH_LOG"; then
                        AUTH_OK=1
                        break
                    fi
                    if ! kill -0 "$SSH_PID" 2>/dev/null; then
                        break
                    fi
                    if ! dnstt_process_alive; then
                        break
                    fi
                    sleep 1
                    count=$((count + 1))
                done

                if [ "$AUTH_OK" != "1" ] &&
                   [ "$count" -ge "$SSH_AUTH_TIMEOUT" ] &&
                   kill -0 "$SSH_PID" 2>/dev/null &&
                   [ "$STOPPING" = "0" ]; then
                    SSH_WAIT_TIMEOUT=1
                fi

                if [ "$AUTH_OK" = "1" ]; then
                    SSH_TIMEOUT_COUNT=0
                    wait_ssh_banner_output
                    if [ "$STOPPING" = "0" ]; then
                        log_server_banner
                    fi

                    _socks_wait=0
                    while [ "$_socks_wait" -lt 5 ] &&
                          [ "$STOPPING" = "0" ] &&
                          kill -0 "$SSH_PID" 2>/dev/null; do
                        if port_listening "$SOCKS_PORT"; then
                            SOCKS_OK=1
                            break
                        fi
                        sleep 1
                        _socks_wait=$((_socks_wait + 1))
                    done

                    if [ "$SOCKS_OK" != "1" ] && [ "$STOPPING" = "0" ]; then
                        log_error "SSH authenticated, but SOCKS5 port did not open on $SOCKS_ADDR."
                    fi
                fi

                if [ "$AUTH_OK" = "1" ] &&
                   [ "$SOCKS_OK" = "1" ] &&
                   kill -0 "$SSH_PID" 2>/dev/null &&
                   dnstt_process_alive &&
                   [ "$STOPPING" = "0" ]; then
                    log "SSH authentication succeeded. Preparing VPN routes..."
                    if start_routing; then
                        log_success "Service Started"
                        write_status "CONNECTED"
                        _tick=0
                        while [ "$STOPPING" = "0" ] &&
                              kill -0 "$SSH_PID" 2>/dev/null &&
                              dnstt_process_alive &&
                              pid_alive "$TUN2SOCKS_PID"
                        do
                            _tick=$((_tick + 1))
                            if [ "$_tick" -ge 30 ]; then
                                _tick=0
                                routing_watchdog || break
                            fi
                            sleep 1
                        done
                        if [ "$STOPPING" = "0" ]; then
                            pid_alive "$TUN2SOCKS_PID" || route_log "BadVPN tun2socks process stopped."
                            log "SlowDNS disconnected. Reconnecting..."
                        fi
                    else
                        log_warning "SlowDNS routing setup failed. Retrying connection..."
                    fi
                else
                    if [ "$STOPPING" = "0" ]; then
                        if [ "$AUTH_OK" != "1" ]; then
                            if [ "$SSH_WAIT_TIMEOUT" = "1" ] || ssh_connection_timed_out; then
                                SSH_TIMEOUT_COUNT=$((SSH_TIMEOUT_COUNT + 1))
                                log_error "SSH connection/login timed out ($SSH_TIMEOUT_COUNT/$SSH_TIMEOUT_LIMIT)."

                                if [ "$DNS_ENGINE" = "c" ]; then
                                    log_warning "SSH connection timed out while the C tunnel is reconnecting; keeping the C core alive."
                                    SSH_TIMEOUT_COUNT=0
                                elif [ "$SSH_TIMEOUT_COUNT" -ge "$SSH_TIMEOUT_LIMIT" ]; then
                                    log_warning "SSH login timed out $SSH_TIMEOUT_LIMIT consecutive times. Please check your network or SSH credentials. SlowDNS service stopped."
                                    AUTO_STOP=1
                                    STOPPING=1
                                    END_STATUS="STOPPED"
                                    write_status "STOPPING"
                                fi
                            else
                                SSH_TIMEOUT_COUNT=0
                                log_ssh_failure_details
                                if ssh_auth_failed; then
                                    log_error "FAILED: Check Username/Password"
                                    trigger_stop
                                fi
                            fi
                        elif [ "$SOCKS_OK" != "1" ]; then
                            :
                        else
                            log_error "SSH or SlowDNS process exited before VPN routing could start."
                        fi
                    fi
                fi
            else
                if [ "$STOPPING" = "0" ] && [ "$DNSTT_EARLY_EXIT" != "1" ]; then
                    log_error "SlowDNS Timeout."
                fi
            fi

            if [ "$STOPPING" = "0" ]; then
                write_status "STARTING"
            fi
            stop_children
            if [ "$STOPPING" = "0" ]; then
                log "Reconnecting SlowDNS in 5 seconds..."
                sleep 5
            fi
        fi
    done
fi

if [ "$STOPPING" = "1" ] && [ "$AUTO_STOP" != "1" ]; then
    END_STATUS="DISCONNECTED"
elif [ "$AUTO_STOP" = "1" ]; then
    END_STATUS="STOPPED"
fi

stop_children
stop_c_client
write_status "$END_STATUS"
if [ "$END_STATUS" = "ERROR" ]; then
    log_error "Service stopped due to invalid SlowDNS configuration or startup failure."
else
    printf '<font color="#FF0000">[%s] Service Stopped</font>\n' "$(date '+%Y-%m-%d %H:%M:%S')" >> "$LOG"
fi
