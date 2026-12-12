#!/bin/sh
#update
set -eu

UCI_PACKAGE="passwall-ssh"
UCI_SECTION="$(uci -q get passwall-ssh.main.selected_profile 2>/dev/null || true)"
UDP_BIN="/usr/bin/udp-custom"
ROUTING_SCRIPT="/usr/share/passwall-ssh/passwall-ssh.sh"
RUN_DIR="/var/run/passwall-ssh-udpcustom"
CONFIG_FILE="$RUN_DIR/udp-custom.conf"
PID_FILE="$RUN_DIR/udp-custom.pid"
CORE_LOG="$RUN_DIR/udp-custom.log"
SERVER_IPS_FILE="$RUN_DIR/server.ips"
# HEV now owns tun0; keep the historical PID-file path for init compatibility.
TUN_ENGINE_PID="/var/run/passwall-ssh-tun2socks.pid"
SMARTDNS_PID="/var/run/passwall-ssh-smartdns.pid"
STATUS_FILE="/tmp/etc/passwall-ssh.state"
LOG_FILE="/tmp/etc/passwall-ssh.log"
NEED_RESTART_FILE="/tmp/etc/passwall-ssh.need_restart"
SOCKS_ADDR="127.0.0.1:1080"
START_TIMEOUT=30
RETRY_LIMIT=30

STOPPING=0
SERVER=""
PORTS=""
SNI=""
ALLOW_INSECURE=$(uci -q get "$UCI_PACKAGE.main.udp_allow_insecure" 2>/dev/null || true)
USERNAME=""
PASSWORD=""
SEND_BPS=""
RECV_BPS=""
# QUIC receive flow-control windows: per-stream and connection-wide.
RECEIVE_WINDOW_MIB=""
CONNECTION_RECEIVE_WINDOW_MIB=""
DEBUG_LOG="0"

mkdir -p "$RUN_DIR" /tmp/etc
umask 077

log() {
    printf '<span color="#3C86AB">[%s] UDP Custom: %s</span>\n' \
        "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >> "$LOG_FILE"
}

log_error() {
    printf '<font color="#FFA500">[%s] UDP Custom ERROR: %s</font>\n' \
        "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >> "$LOG_FILE"
}

log_hint() {
    printf '<font color="#FFA500">[%s] UDP Custom HINT: %s</font>\n' \
        "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >> "$LOG_FILE"
}

write_status() {
    printf '%s\n' "$1" > "$STATUS_FILE.tmp"
    mv "$STATUS_FILE.tmp" "$STATUS_FILE"
}

uci_value() {
    uci -q get "$UCI_PACKAGE.$UCI_SECTION.$1" 2>/dev/null || true
}

has_line_break() {
    _nl='
'
    _cr=$(printf '\r')
    case "$1" in
        *"$_nl"*|*"$_cr"*) return 0 ;;
    esac
    return 1
}

valid_port_spec() {
    printf '%s\n' "$1" |
        grep -Eq '^([0-9]{1,5}(-[0-9]{1,5})?)(,([0-9]{1,5}(-[0-9]{1,5})?))*$'
}

valid_rate() {
    case "$1" in
        ""|*[!0-9]*) return 1 ;;
    esac
    [ "${#1}" -le 12 ]
}

valid_uint_range() {
    _number="$1"
    _min="$2"
    _max="$3"
    case "$_number" in
        ""|*[!0-9]*) return 1 ;;
    esac
    [ "${#_number}" -le 3 ] || return 1
    [ "$_number" -ge "$_min" ] && [ "$_number" -le "$_max" ]
}

ipv4_ok() {
    printf '%s\n' "$1" | grep -Eq '^[0-9]{1,3}(\.[0-9]{1,3}){3}$'
}

pid_running() {
    _pid="$1"
    case "$_pid" in
        ""|*[!0-9]*) return 1 ;;
    esac
    [ -r "/proc/$_pid/stat" ] || return 1
    _state=$(awk '{print $3}' "/proc/$_pid/stat" 2>/dev/null || true)
    [ -n "$_state" ] && [ "$_state" != "Z" ] && [ "$_state" != "X" ]
}

smartdns_ready() {
    _dns_pid=$(cat "$SMARTDNS_PID" 2>/dev/null || true)
    pid_running "$_dns_pid" || return 1

    { netstat -ln 2>/dev/null; ss -ln 2>/dev/null; } |
        grep -qE '127\.0\.0\.1:5335([[:space:]]|$)'
}

socks_listening() {
    { ss -lnt 2>/dev/null; netstat -lnt 2>/dev/null; } |
        grep -Eq '127\.0\.0\.1:1080([[:space:]]|$)'
}

get_upstream_def() {
    ip -4 route show default 2>/dev/null | awk '$0 !~ /dev tun0/ { print; exit }' || true
}

get_upstream_if() {
    get_upstream_def | awk '{ for (i = 1; i <= NF; i++) if ($i == "dev") { print $(i + 1); exit } }' || true
}

wait_for_upstream() {
    _u_if=$(get_upstream_if)
    if [ -n "$_u_if" ]; then
        return 0
    fi
    log "Waiting for Upstream interface to be ready..."
    _w=0
    while [ "$STOPPING" = "0" ] && [ "$_w" -lt 30 ]; do
        _u_if=$(get_upstream_if)
        if [ -n "$_u_if" ]; then
            log "Upstream ready on interface ($_u_if)."
            sleep 2
            return 0
        fi
        sleep 2
        _w=$((_w + 2))
    done
    log_error "Timed out waiting for Upstream interface."
    return 1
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
            awk '!seen[$0]++' || true)
    fi
    if [ -z "$_resolved" ] && command -v nslookup >/dev/null 2>&1; then
        _resolved=$(nslookup "$_host" 2>/dev/null |
            awk '
                $1 == "Name:" { found=1; next }
                found && $1 == "Address:" { print $2 }
                found && $1 == "Address" && $2 ~ /^[0-9]+:/ { print $3 }
            ' |
            grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' |
            awk '!seen[$0]++' || true)
    fi

    [ -n "$_resolved" ] || return 1
    printf '%s\n' "$_resolved"
}

pin_server_hosts() {
    if ipv4_ok "$SERVER"; then
        printf '%s\n' "$SERVER" > "$SERVER_IPS_FILE"
        return 0
    fi
    _ips=$(resolve_ipv4_list "$SERVER" || true)
    if [ -z "$_ips" ]; then
        log_error "Failed to resolve server '$SERVER' to an IPv4 address."
        return 1
    fi
    printf '%s\n' "$_ips" > "$SERVER_IPS_FILE"
    _tmp=$(mktemp)
    cp /etc/hosts "$_tmp" 2>/dev/null || : > "$_tmp"
    sed -i '/#PASSWALLSSH/d' "$_tmp" 2>/dev/null || true
    for _ip in $_ips; do
        printf '%s %s #PASSWALLSSH\n' "$_ip" "$SERVER" >> "$_tmp"
    done
    cat "$_tmp" > /etc/hosts
    rm -f "$_tmp"
    return 0
}

append_core_log_tail() {
    [ -s "$CORE_LOG" ] || return 0
    log "Core log (last 10 lines):"
    tail -n 10 "$CORE_LOG" | while IFS= read -r _line || [ -n "$_line" ]; do
        [ -n "$_line" ] || continue
        _safe=$(printf '%s' "$_line" | sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g')
        printf '%s\n' "$_safe" >> "$LOG_FILE"
    done || true
}

diagnose_core_failure() {
    [ -s "$CORE_LOG" ] || return 0

    if grep -Eiq 'ERR_CRYPTO|certificate|x509|verify failed|unknown ca|self[- ]signed|handshake_failure|bad_certificate|tls:' "$CORE_LOG" 2>/dev/null; then
        if [ "$ALLOW_INSECURE" != "true" ]; then
            log_hint "TLS/QUIC certificate verification failed while UDP Custom Allow Insecure is OFF. Enable its checkbox in the Main tab or verify your SNI configuration."
        else
            log_hint "TLS/QUIC handshake failed although UDP Custom Allow Insecure is ON. Verify the Server, Port, SNI, and server TLS/QUIC configuration."
        fi
        return 0
    fi

    if grep -Eiq 'authentication failed|auth failed|unauthorized|invalid username|wrong password|invalid password' "$CORE_LOG" 2>/dev/null; then
        log_hint "Server authentication failed. Please verify the Username and Password in your UDP Custom profile."
        return 0
    fi

    return 0
}

stop_core() {
    if [ ! -f "$PID_FILE" ]; then
        rm -f "$CONFIG_FILE" "$SERVER_IPS_FILE"
        return 0
    fi

    _pid=$(cat "$PID_FILE" 2>/dev/null || true)
    case "$_pid" in
        ""|*[!0-9]*) ;;
        *)
            if pid_running "$_pid"; then
                kill -TERM "$_pid" 2>/dev/null || true
                _tries=0
                while pid_running "$_pid" && [ "$_tries" -lt 10 ]; do
                    sleep 1
                    _tries=$((_tries + 1))
                done
                if pid_running "$_pid"; then
                    kill -KILL "$_pid" 2>/dev/null || true
                fi
            fi
            ;;
    esac

    rm -f "$PID_FILE" "$CONFIG_FILE" "$SERVER_IPS_FILE"
}

stop_all() {
    if [ -f "$TUN_ENGINE_PID" ] || [ -f "$SMARTDNS_PID" ] || ip link show tun0 >/dev/null 2>&1; then
        sh "$ROUTING_SCRIPT" stop >/dev/null 2>&1 || true
    fi
    stop_core
}

write_runtime_config() {
    [ -x "$UDP_BIN" ] || {
        log_error "$UDP_BIN is missing. Install the UDP Custom runtime first."
        return 1
    }

    UCI_SECTION=$(uci -q get "$UCI_PACKAGE.main.selected_profile" 2>/dev/null || true)
    if [ -z "$UCI_SECTION" ] || ! uci -q show "$UCI_PACKAGE.$UCI_SECTION" >/dev/null 2>&1; then
        log_error "No valid UDP Custom profile is selected."
        return 1
    fi

    _ptype=$(uci_value type)
    if [ "$_ptype" != "udpcustom" ]; then
        log_error "Selected profile '$UCI_SECTION' is not a UDP Custom profile."
        return 1
    fi

    SERVER=$(uci_value server)
    PORTS=$(uci_value ports)
    SNI=$(uci_value uc_sni)
    [ -n "$SNI" ] || SNI=$(uci_value sni)
    ALLOW_INSECURE=$(uci -q get "$UCI_PACKAGE.main.udp_allow_insecure" 2>/dev/null || true)
    USERNAME=$(uci_value username)
    PASSWORD=$(uci_value password)
    SEND_BPS=$(uci_value send_bps)
    RECV_BPS=$(uci_value recv_bps)
    DEBUG_LOG=$(uci -q get "$UCI_PACKAGE.main.debug_log" 2>/dev/null || true)
    RECEIVE_WINDOW_MIB=$(uci_value receive_window_mib)
    CONNECTION_RECEIVE_WINDOW_MIB=$(uci_value connection_receive_window_mib)
    UDP_IDLE_TIMEOUT_SEC=$(uci_value udp_idle_timeout_sec)
    DISABLE_PMTUD=$(uci_value disable_pmtud)

    [ -n "$PORTS" ] || PORTS="1-65535"
    [ -n "$ALLOW_INSECURE" ] || ALLOW_INSECURE="0"
    [ -n "$SEND_BPS" ] || SEND_BPS="2500000"
    [ -n "$RECV_BPS" ] || RECV_BPS="1875000"
    [ -n "$DEBUG_LOG" ] || DEBUG_LOG="0"
    [ -n "$RECEIVE_WINDOW_MIB" ] || RECEIVE_WINDOW_MIB="16"
    [ -n "$CONNECTION_RECEIVE_WINDOW_MIB" ] || CONNECTION_RECEIVE_WINDOW_MIB="40"
    [ -n "$UDP_IDLE_TIMEOUT_SEC" ] || UDP_IDLE_TIMEOUT_SEC="30"
    [ -n "$DISABLE_PMTUD" ] || DISABLE_PMTUD="0"

    [ -n "$SERVER" ] || {
        log_error "Server is required."
        return 1
    }
    printf '%s\n' "$SERVER" |
        grep -Eq '^[A-Za-z0-9][A-Za-z0-9.-]*$' || {
            log_error "Server contains unsupported characters."
            return 1
        }
    valid_port_spec "$PORTS" || {
        log_error "Port must be a single port, comma-separated list, or range such as 1-65535."
        return 1
    }
    if [ -n "$SNI" ]; then
        printf '%s\n' "$SNI" |
            grep -Eq '^[A-Za-z0-9][A-Za-z0-9.-]*$' || {
                log_error "SNI contains unsupported characters."
                return 1
            }
    fi
    [ -n "$USERNAME" ] || {
        log_error "Username is required."
        return 1
    }
    [ -n "$PASSWORD" ] || {
        log_error "Password is required."
        return 1
    }

    for _value in "$SERVER" "$PORTS" "$SNI" "$USERNAME" "$PASSWORD"; do
        if has_line_break "$_value"; then
            log_error "Configuration values must not contain line breaks."
            return 1
        fi
    done

    case "$ALLOW_INSECURE" in
        1|true|TRUE|yes|YES) ALLOW_INSECURE="true" ;;
        0|false|FALSE|no|NO|"") ALLOW_INSECURE="false" ;;
        *)
            log_error "Allow Insecure must be enabled or disabled."
            return 1
            ;;
    esac

    valid_rate "$SEND_BPS" || {
        log_error "Send limit must be a non-negative integer."
        return 1
    }
    valid_rate "$RECV_BPS" || {
        log_error "Receive limit must be a non-negative integer."
        return 1
    }
    valid_uint_range "$RECEIVE_WINDOW_MIB" 1 16 || {
        log_error "Stream receive window must be between 1 and 16 MiB."
        return 1
    }
    valid_uint_range "$CONNECTION_RECEIVE_WINDOW_MIB" 1 64 || {
        log_error "Connection receive window must be between 1 and 64 MiB."
        return 1
    }
    [ "$CONNECTION_RECEIVE_WINDOW_MIB" -ge "$RECEIVE_WINDOW_MIB" ] || {
        log_error "Connection receive window must be at least the per-stream window."
        return 1
    }
    valid_uint_range "$UDP_IDLE_TIMEOUT_SEC" 30 300 || {
        log_error "UDP idle timeout must be between 30 and 300 seconds."
        return 1
    }

    case "$DISABLE_PMTUD" in
        1|true|TRUE|yes|YES) DISABLE_PMTUD="true" ;;
        0|false|FALSE|no|NO|"") DISABLE_PMTUD="false" ;;
        *)
            log_error "Disable PMTU Discovery must be enabled or disabled."
            return 1
            ;;
    esac

    case "$DEBUG_LOG" in
        1|true|TRUE|yes|YES) DEBUG_LOG="1" ;;
        0|false|FALSE|no|NO|"") DEBUG_LOG="0" ;;
        *)
            log_error "Debug Logging must be enabled or disabled."
            return 1
            ;;
    esac

    {
        printf 'server=%s\n' "$SERVER"
        printf 'ports=%s\n' "$PORTS"
        printf 'sni=%s\n' "$SNI"
        printf 'allow_insecure=%s\n' "$ALLOW_INSECURE"
        printf 'username=%s\n' "$USERNAME"
        printf 'password=%s\n' "$PASSWORD"
        printf 'socks5_listen=127.0.0.1:1080\n'
        printf 'send_bps=%s\n' "$SEND_BPS"
        printf 'recv_bps=%s\n' "$RECV_BPS"
        printf 'receive_window_mib=%s\n' "$RECEIVE_WINDOW_MIB"
        printf 'connection_receive_window_mib=%s\n' "$CONNECTION_RECEIVE_WINDOW_MIB"
        printf 'udp_idle_timeout_sec=%s\n' "$UDP_IDLE_TIMEOUT_SEC"
        printf 'disable_pmtud=%s\n' "$DISABLE_PMTUD"
    } > "$CONFIG_FILE.tmp"

    chmod 600 "$CONFIG_FILE.tmp"
    mv "$CONFIG_FILE.tmp" "$CONFIG_FILE"
}

start_core_and_routing() {
    write_runtime_config || return 1

    if [ "$ALLOW_INSECURE" = "true" ]; then
        log "TLS/QUIC certificate verification: DISABLED (UDP Custom Allow Insecure=on)."
    else
        log "TLS/QUIC certificate verification: ENABLED."
    fi

    if [ -f "$PID_FILE" ]; then
        _old_pid=$(cat "$PID_FILE" 2>/dev/null || true)
        if pid_running "$_old_pid" && socks_listening; then
            stop_all
        else
            stop_core
        fi
    fi

    if socks_listening; then
        log_error "Local SOCKS5 endpoint $SOCKS_ADDR is already occupied."
        return 1
    fi

    pin_server_hosts || return 1

    : > "$CORE_LOG"
    log "Starting UDP Custom core ($SERVER:$PORTS)..."
    if [ "$DEBUG_LOG" = "1" ]; then
        UDPC_DEBUG=1 "$UDP_BIN" -c "$CONFIG_FILE" >> "$CORE_LOG" 2>&1 </dev/null &
    else
        unset UDPC_DEBUG
        "$UDP_BIN" -c "$CONFIG_FILE" >> "$CORE_LOG" 2>&1 </dev/null &
    fi
    _pid=$!
    printf '%s\n' "$_pid" > "$PID_FILE"
    chmod 600 "$PID_FILE"

    _wait=0
    _socks_ready=0
    while [ "$STOPPING" = "0" ] && [ "$_wait" -lt "$START_TIMEOUT" ]; do
        if ! pid_running "$_pid"; then
            log_error "Core exited during startup."
            append_core_log_tail
            diagnose_core_failure
            rm -f "$PID_FILE"
            return 1
        fi
        if socks_listening; then
            _socks_ready=1
            break
        fi
        sleep 1
        _wait=$((_wait + 1))
    done

    if [ "$STOPPING" != "0" ]; then
        stop_core
        return 1
    fi

    if [ "$_socks_ready" != "1" ]; then
        log_error "Timed out waiting for local SOCKS5 listener $SOCKS_ADDR."
        append_core_log_tail
        diagnose_core_failure
        stop_core
        return 1
    fi

    log "SOCKS5 is listening on $SOCKS_ADDR. Enabling TUN routing..."
    rm -f "$NEED_RESTART_FILE"
    if ! sh "$ROUTING_SCRIPT" start; then
        log_error "TUN routing failed to start."
        rm -f "$NEED_RESTART_FILE"
        stop_all
        return 1
    fi

    return 0
}

on_signal() {
    STOPPING=1
    write_status "STOPPING"
    stop_all
    exit 0
}

supervise_loop() {
    trap on_signal TERM INT HUP

    _retries=0
    while [ "$STOPPING" = "0" ]; do
        _en=$(uci -q get "$UCI_PACKAGE.main.enabled" 2>/dev/null || true)
        _sel=$(uci -q get "$UCI_PACKAGE.main.selected_profile" 2>/dev/null || true)
        _mode=""
        if [ -n "$_sel" ]; then
            _mode=$(uci -q get "$UCI_PACKAGE.$_sel.type" 2>/dev/null || true)
        fi
        if [ "$_en" != "1" ] || [ "$_mode" != "udpcustom" ]; then
            stop_all
            write_status "STOPPED"
            exit 0
        fi
        UCI_SECTION="$_sel"

        write_status "STARTING"

        if ! wait_for_upstream; then
            _retries=$((_retries + 1))
            if [ "$_retries" -ge "$RETRY_LIMIT" ]; then
                log_error "Upstream unavailable after $RETRY_LIMIT attempts. Stopping service."
                write_status "ERROR"
                exit 1
            fi
            sleep 5
            continue
        fi

        _init_if=$(get_upstream_if)

        if start_core_and_routing; then
            _retries=0
            _tick=0
            while [ "$STOPPING" = "0" ]; do
                sleep 2
                _tick=$((_tick + 1))

                _cur_if=$(get_upstream_if)
                if [ -z "$_cur_if" ] || [ "$_cur_if" != "$_init_if" ]; then
                    log "Upstream interface changed or disconnected ($_init_if -> $_cur_if). Reconnecting..."
                    break
                fi

                _core_pid=$(cat "$PID_FILE" 2>/dev/null || true)
                if ! pid_running "$_core_pid"; then
                    log_error "udp-custom process stopped unexpectedly!"
                    append_core_log_tail
                    diagnose_core_failure
                    break
                fi

                _tun_pid=$(cat "$TUN_ENGINE_PID" 2>/dev/null || true)
                if ! pid_running "$_tun_pid" || ! ip link show tun0 >/dev/null 2>&1; then
                    log_error "HEV TUN engine or tun0 stopped unexpectedly!"
                    break
                fi

                if ! smartdns_ready; then
                    log_error "SmartDNS process or listener 127.0.0.1:5335 stopped unexpectedly!"
                    break
                fi

                if [ -f "$CORE_LOG" ]; then
                    _sz=$(wc -c < "$CORE_LOG" 2>/dev/null | tr -d '[:space:]' || true)
                    case "$_sz" in ""|*[!0-9]*) _sz=0 ;; esac
                    if [ "$_sz" -gt 65536 ]; then
                        : > "$CORE_LOG"
                    fi
                fi

                if [ "$_tick" -ge 150 ]; then
                    if [ -f "$LOG_FILE" ]; then
                        _tmplog=$(mktemp)
                        tail -n 100 "$LOG_FILE" > "$_tmplog" 2>/dev/null || true
                        cat "$_tmplog" > "$LOG_FILE"
                        rm -f "$_tmplog"
                    fi
                    _tick=0
                fi
            done
        else
            _retries=$((_retries + 1))
            if [ "$_retries" -ge "$RETRY_LIMIT" ]; then
                log_error "UDP Custom failed $RETRY_LIMIT consecutive attempts. Stopping service."
                stop_all
                write_status "ERROR"
                exit 1
            fi
        fi

        if [ "$STOPPING" = "0" ]; then
            stop_all
            log "Reconnecting UDP Custom in 5 seconds... (Attempt $_retries/$RETRY_LIMIT)"
            sleep 5
        fi
    done
}

COMMAND=""
if [ "$#" -gt 0 ]; then
    COMMAND="$1"
fi

case "$COMMAND" in
    validate)
        write_runtime_config
        ;;
    supervise)
        supervise_loop
        ;;
    start)
        if ! start_core_and_routing; then
            write_status "ERROR"
            exit 1
        fi
        ;;
    stop)
        stop_all
        log "Core stopped."
        ;;
    status)
        if [ -f "$PID_FILE" ] &&
            pid_running "$(cat "$PID_FILE" 2>/dev/null || true)" &&
            socks_listening &&
            ip link show tun0 >/dev/null 2>&1; then
            printf '%s\n' "CONNECTED"
        else
            printf '%s\n' "STOPPED"
        fi
        ;;
    *)
        printf '%s\n' "Usage: $0 {validate|supervise|start|stop|status}"
        false
        ;;
esac
