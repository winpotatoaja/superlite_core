#!/bin/sh
#update
set -eu

APP_DIR="/usr/share/passwall-ssh"
LOG_FILE="/tmp/etc/passwall-ssh.log"
ENV_FILE="$APP_DIR/passwall-ssh.env"
PAYLOAD_FILE="$APP_DIR/passwall-ssh.payload"

get_uci() {
    uci -q get "$1" 2>/dev/null || true
}

log_error() {
    mkdir -p /tmp/etc
    printf '<font color="#FF0000">[%s] %s</font>\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >> "$LOG_FILE"
}

SELECTED="$(get_uci passwall-ssh.main.selected_profile)"
if [ -z "$SELECTED" ]; then
    log_error "FAILED: no SSH profile is selected."
    exit 1
fi

SECTION="passwall-ssh.$SELECTED"
HOST="$(get_uci "$SECTION.host")"
HOST_PORT="$(get_uci "$SECTION.host_port")"
USERNAME="$(get_uci "$SECTION.username")"
PASSWORD="$(get_uci "$SECTION.password")"
PROXY_TYPE="$(get_uci "$SECTION.proxy_type")"
PROXY_RAW="$(get_uci "$SECTION.proxy")"
PROXY_PORT="$(get_uci "$SECTION.proxy_port")"
TLS_TYPE="$(get_uci "$SECTION.tls_type")"
SNI="$(get_uci "$SECTION.sni")"
PAYLOAD_RAW="$(get_uci "$SECTION.payload")"
UDPGW_PORT="$(get_uci "$SECTION.udpgw_port")"
HOSTKEY_PIN_ENABLED="$(get_uci passwall-ssh.main.hostkey_pin)"
[ "$HOSTKEY_PIN_ENABLED" = "1" ] || HOSTKEY_PIN_ENABLED="0"
HOSTKEY_PIN_FILE="/tmp/etc/passwall-ssh.hostkey"

TLS_DIAG="$(get_uci passwall-ssh.main.tls_diag)"
TCP_DIAG="$(get_uci passwall-ssh.main.tcp_diag)"
SSH_DIAG="$(get_uci passwall-ssh.main.ssh_diag)"
[ "$TLS_DIAG" = "1" ] || TLS_DIAG="0"
[ "$TCP_DIAG" = "1" ] || TCP_DIAG="0"
[ "$SSH_DIAG" = "1" ] || SSH_DIAG="0"

ALLOW_INSECURE="$(uci -q get passwall-ssh.main.allow_insecure 2>/dev/null)"
if [ "$ALLOW_INSECURE" = "1" ]; then
    VERIFY_TLS="0"
else
    VERIFY_TLS="1"
fi

[ -n "$HOST" ] || { log_error "FAILED: SSH host is required."; exit 1; }
[ -n "$USERNAME" ] || { log_error "FAILED: SSH username is required."; exit 1; }
[ -n "$HOST_PORT" ] || HOST_PORT="443"
[ -n "$PROXY_PORT" ] || PROXY_PORT="80"
[ -n "$SNI" ] || SNI="$HOST"
[ -n "$UDPGW_PORT" ] || UDPGW_PORT="7300"

PROXY=""
if [ "$PROXY_TYPE" = "HTTP" ] && [ -n "$PROXY_RAW" ] && [ "$PROXY_RAW" != "none" ] && [ "$PROXY_RAW" != "None" ]; then
    case "$PROXY_RAW" in
        *:*)
            PROXY="${PROXY_RAW%%:*}"
            PROXY_PORT="${PROXY_RAW#*:}"
            ;;
        *)
            PROXY="$PROXY_RAW"
            ;;
    esac
fi

TRANSPORT="TCP"
if [ "$TLS_TYPE" = "TLS" ]; then
    if [ -z "$PROXY" ] || [ "$PROXY_PORT" = "443" ]; then
        TRANSPORT="TLS"
    fi
fi

DNS_PROTO="$(get_uci passwall-ssh.main.dns_proto)"
[ -n "$DNS_PROTO" ] || DNS_PROTO="UDP"
case "$DNS_PROTO" in
    DoH|DoH3)
        DNS_SERVER="$(get_uci passwall-ssh.main.dns_url)"
        ;;
    *)
        DNS_SERVER="$(get_uci passwall-ssh.main.dns_ip)"
        ;;
esac
if [ "$DNS_SERVER" = "manual" ]; then
    DNS_SERVER="$(get_uci passwall-ssh.main.dns_manual)"
fi
[ -n "$DNS_SERVER" ] || DNS_SERVER="1.1.1.1"

NL='
'
CR="$(printf '\r')"
check_line_value() {
    case "$2" in
        *"$NL"*|*"$CR"*)
            log_error "FAILED: $1 contains a newline character."
            exit 1
            ;;
    esac
}

TMP_ENV="$ENV_FILE.tmp"
TMP_PAYLOAD="$PAYLOAD_FILE.tmp"
umask 077
: > "$TMP_ENV"

write_env() {
    check_line_value "$1" "$2"
    printf '%s=%s\n' "$1" "$2" >> "$TMP_ENV"
}

write_env TRANSPORT "$TRANSPORT"
write_env HOST "$HOST"
write_env HOST_PORT "$HOST_PORT"
write_env USERNAME "$USERNAME"
write_env PASSWORD "$PASSWORD"
write_env PROXY "$PROXY"
write_env PROXY_PORT "$PROXY_PORT"
write_env SNI "$SNI"
write_env HOSTKEY_AUTO_PIN "$HOSTKEY_PIN_ENABLED"
if [ "$HOSTKEY_PIN_ENABLED" = "1" ]; then
    write_env HOSTKEY_FILE "$HOSTKEY_PIN_FILE"
else
    rm -f "$HOSTKEY_PIN_FILE"
fi
write_env SOCKS_ADDR "127.0.0.1:1080"
write_env UDPGW_PORT "$UDPGW_PORT"
write_env DNS_PROTO "$DNS_PROTO"
write_env DNS_SERVER "$DNS_SERVER"
write_env VERIFY_TLS "$VERIFY_TLS"
write_env TLS_DIAG "$TLS_DIAG"
write_env TCP_DIAG "$TCP_DIAG"
write_env SSH_DIAG "$SSH_DIAG"
write_env KEEPALIVE "15"
write_env FIX_CRLF "1"
write_env ALLOW_REMOTE_SOCKS "0"
write_env HTTP_200_TUNNEL "1"
write_env LOG_BACKPRESSURE "0"
write_env LOG_PERF "0"
write_env CHACHA_WORKERS "auto"
write_env CHACHA_THRESHOLD_KIB "16"

check_line_value "PAYLOAD" "$PAYLOAD_RAW"
printf '%s' "$PAYLOAD_RAW" > "$TMP_PAYLOAD"
chmod 600 "$TMP_ENV" "$TMP_PAYLOAD"
mv -f "$TMP_ENV" "$ENV_FILE"
mv -f "$TMP_PAYLOAD" "$PAYLOAD_FILE"

mkdir -p /tmp/etc
