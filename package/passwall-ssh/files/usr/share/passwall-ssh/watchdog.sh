#!/bin/sh

LOG="/tmp/etc/passwall-ssh.log"
ENV_FILE="/usr/share/passwall-ssh/passwall-ssh.env"
PAYLOAD_FILE="/usr/share/passwall-ssh/passwall-ssh.payload"
CORE_BIN="/usr/bin/passwall-ssh-core"
CORE_PID_FILE="/var/run/passwall-ssh-core.pid"
TUN2SOCKS_PID="/var/run/passwall-ssh-tun2socks.pid"
RETRY_FILE="/tmp/etc/passwall-ssh.retry"
STATE_FILE="/tmp/etc/passwall-ssh.state"
AUTH_FAILED_FILE="/tmp/etc/passwall-ssh.auth_failed"
KEX_FAILED_FILE="/tmp/etc/passwall-ssh.kex_failed"
NEED_RESTART_FILE="/tmp/etc/passwall-ssh.need_restart"

write_state() {
    printf '%s\n' "$1" > "$STATE_FILE.tmp"
    mv "$STATE_FILE.tmp" "$STATE_FILE"
}

get_upstream_if() {
    ip route | awk '/default/ {print $5; exit}'
}

get_gateway_ip() {
    ip route | awk '/default/ {print $3; exit}'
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

log() {
    echo "<span color=\"#3C86AB\">[$(date '+%Y-%m-%d %H:%M:%S')] $*</span>" >> "$LOG"
}

trigger_stop() {
    log "Service stopped by Watchdog."
    rm -f "$RETRY_FILE"
    /etc/init.d/passwall-ssh stop &
    exit 0
}

wait_for_upstream() {
    local UPSTREAM_IF
    local GW_IP
    UPSTREAM_IF="$(get_upstream_if)"
    GW_IP="$(get_gateway_ip)"

    if [ -z "$UPSTREAM_IF" ] || [ -z "$GW_IP" ]; then
        log "Waiting for Upstream interface & Gateway to be ready..."
        local i=0
        while true; do
            UPSTREAM_IF="$(get_upstream_if)"
            GW_IP="$(get_gateway_ip)"
            if [ -n "$UPSTREAM_IF" ] && [ -n "$GW_IP" ]; then
                log "Upstream recovered on interface ($UPSTREAM_IF) with Gateway ($GW_IP)."
                sleep 2
                return 0
            fi
            sleep 2
            i=$((i + 2))
            if [ "$i" -ge 30 ]; then
                log "Timeout waiting for Upstream interface to reconnect (30s)!"
                return 1
            fi
        done
    fi
    return 0
}

trigger_restart() {
    local REASON="$1"
    local ENABLE
    ENABLE="$(uci -q get passwall-ssh.main.enabled 2>/dev/null)"

    if [ "$ENABLE" = "1" ]; then
        local RETRY_COUNT=0
        [ -f "$RETRY_FILE" ] && RETRY_COUNT="$(cat "$RETRY_FILE")"
        case "$RETRY_COUNT" in
            ""|*[!0-9]*) RETRY_COUNT=0 ;;
        esac

        if [ "$RETRY_COUNT" -ge 30 ]; then
            log "$REASON"
            echo "<font color=\"#FF0000\">[$(date '+%Y-%m-%d %H:%M:%S')] WARNING: Service has been forcefully stopped to prevent excessive CPU and RAM usage.</font>" >> "$LOG"
            echo "<font color=\"#FF0000\">[$(date '+%Y-%m-%d %H:%M:%S')] Please check your network connection, upstream connectivity, server availability, and VPN/SSH configuration before restarting the service.</font>" >> "$LOG"
            rm -f "$RETRY_FILE"
            trigger_stop
        fi

        RETRY_COUNT=$((RETRY_COUNT + 1))
        echo "$RETRY_COUNT" > "$RETRY_FILE"
        log "$REASON"
        log "Preparing Restart (Attempt $RETRY_COUNT/30)"
        write_state "STARTING"
        touch /tmp/etc/passwall-ssh.is_retry

        # Preserve the original watchdog contract: rc.common's standard
        # restart action owns the complete stop/start transition.
        # init preserves the TOFU pin only for an automatic is_retry restart.
        /etc/init.d/passwall-ssh restart &
    else
        log "$REASON"
        log "Service Disabled | Stopping Service"
        write_state "STOPPING"
        rm -f "$RETRY_FILE"
        /etc/init.d/passwall-ssh stop &
    fi
    exit 0
}

handle_startup_events() {
    # Keep the original marker order: generic failure, authentication,
    # then SSH KEX/host-key failure.
    if [ -f "$NEED_RESTART_FILE" ]; then
        local DETAIL
        DETAIL="$(head -n 1 "$NEED_RESTART_FILE" 2>/dev/null)"
        [ -n "$DETAIL" ] && echo "<font color=\"#FFFF00\">[$(date '+%Y-%m-%d %H:%M:%S')] [FAILURE] $DETAIL</font>" >> "$LOG"
        rm -f "$NEED_RESTART_FILE"
        trigger_restart "Restarting Service..."
    fi

    if [ -f "$AUTH_FAILED_FILE" ]; then
        echo "<font color=\"#FF0000\">[$(date '+%Y-%m-%d %H:%M:%S')] FAILED: Check Username/Password</font>" >> "$LOG"
        rm -f "$AUTH_FAILED_FILE"
        trigger_stop
    fi

    if [ -f "$KEX_FAILED_FILE" ]; then
        local SRV_LOG
        SRV_LOG="$(head -n 1 "$KEX_FAILED_FILE" 2>/dev/null)"
        [ -n "$SRV_LOG" ] && log "[SERVER LOG] $SRV_LOG"
        rm -f "$KEX_FAILED_FILE"
        trigger_restart "Connection closed by server (KEX Failed) during initialization!"
    fi
}

check_ipv6() {
    local UPSTREAM_IF=$(get_upstream_if)
    [ -z "$UPSTREAM_IF" ] && return

    HAS_IPV6_IP=$(ip -6 addr show dev "$UPSTREAM_IF" scope global 2>/dev/null | grep -oE 'inet6 [23][0-9a-f:]+')
    HAS_IPV6_ROUTE=$(ip -6 route show default dev "$UPSTREAM_IF" 2>/dev/null)

    if [ -n "$HAS_IPV6_IP" ] || [ -n "$HAS_IPV6_ROUTE" ]; then
        echo "<font color=\"#FF0000\">[$(date '+%Y-%m-%d %H:%M:%S')] FATAL: Public IPv6 detected on ($UPSTREAM_IF)!</font>" >> "$LOG"
        echo "<font color=\"#FF0000\">[$(date '+%Y-%m-%d %H:%M:%S')] Service stopped. Please Disable IPv6!</font>" >> "$LOG"
        trigger_stop
    fi
}

wait_port() {
    local PORT="$1"
    local TIMEOUT="$2"
    local i=0

    while true; do
        handle_startup_events

        if netstat -tln 2>/dev/null | grep -q ":$PORT "; then
            return 0
        fi

        CORE_PID="$(cat "$CORE_PID_FILE" 2>/dev/null)"
        if ! pid_is_running "$CORE_PID"; then
            trigger_restart "passwall-ssh-core stopped before SOCKS5 became ready."
        fi

        sleep 1
        i=$((i + 1))
        if [ "$i" -ge "$TIMEOUT" ]; then
            trigger_restart "Port $PORT Timeout / Failed to Open!"
        fi
    done
}

log "Checking Upstream interface & Gateway..."
write_state "STARTING"
wait_for_upstream || trigger_restart "Upstream/Gateway not ready at startup!"
INITIAL_UPSTREAM_IF="$(get_upstream_if)"

check_ipv6

if [ ! -x "$CORE_BIN" ]; then
    trigger_restart "passwall-ssh-core binary was not found."
fi
if [ ! -r "$ENV_FILE" ] || [ ! -r "$PAYLOAD_FILE" ]; then
    trigger_restart "passwall-ssh-core runtime configuration files are unavailable."
fi

rm -f "$AUTH_FAILED_FILE" "$KEX_FAILED_FILE" "$NEED_RESTART_FILE"
"$CORE_BIN" -env "$ENV_FILE" -payload-file "$PAYLOAD_FILE" -log "$LOG" >/dev/null 2>>"$LOG" &
CORE_PID=$!
echo "$CORE_PID" > "$CORE_PID_FILE"

sleep 1
wait_port 1080 60

# Start routing only after the SSH core has authenticated and opened SOCKS5.
# Routing errors publish need_restart; they never start a parallel rollback.
/usr/share/passwall-ssh/passwall-ssh.sh start &

LOOP_COUNTER=0
STABLE_RESET_DONE=0
while true; do
    sleep 2
    LOOP_COUNTER=$((LOOP_COUNTER + 1))

    # Do not reset retry count merely because SOCKS is ready. Routing and
    # SmartDNS must also finish; passwall-ssh.sh writes CONNECTED only then.
    if [ "$STABLE_RESET_DONE" = "0" ] &&
       [ "$(cat "$STATE_FILE" 2>/dev/null)" = "CONNECTED" ]; then
        rm -f "$RETRY_FILE"
        STABLE_RESET_DONE=1
    fi

    handle_startup_events

    CURRENT_UPSTREAM_IF="$(get_upstream_if)"
    CURRENT_GW_IP="$(get_gateway_ip)"

    if [ -z "$CURRENT_UPSTREAM_IF" ] || [ -z "$CURRENT_GW_IP" ]; then
        trigger_restart "Upstream Interface/Gateway Disconnected!"
    fi
    if [ "$CURRENT_UPSTREAM_IF" != "$INITIAL_UPSTREAM_IF" ]; then
        trigger_restart "Upstream Interface Changed ($INITIAL_UPSTREAM_IF -> $CURRENT_UPSTREAM_IF)!"
    fi

    if [ -f "$CORE_PID_FILE" ]; then
        CORE_PID="$(cat "$CORE_PID_FILE" 2>/dev/null)"
        if ! pid_is_running "$CORE_PID"; then
            trigger_restart "FATAL: passwall-ssh-core crashed or died!"
        fi
    else
        trigger_restart "FATAL: passwall-ssh-core PID file disappeared!"
    fi

    if [ -f "$TUN2SOCKS_PID" ]; then
        TUN_PID="$(cat "$TUN2SOCKS_PID" 2>/dev/null)"
        if ! pid_is_running "$TUN_PID"; then
            trigger_restart "FATAL: badvpn-tun2socks crashed or died!"
        fi
    fi

    if [ "$LOOP_COUNTER" -ge 150 ]; then
        TEMP_LOG="$(mktemp)"
        if [ -f "$LOG" ]; then
            tail -n 100 "$LOG" > "$TEMP_LOG"
            cat "$TEMP_LOG" > "$LOG"
        fi
        rm -f "$TEMP_LOG"
        LOOP_COUNTER=0
    fi
done
