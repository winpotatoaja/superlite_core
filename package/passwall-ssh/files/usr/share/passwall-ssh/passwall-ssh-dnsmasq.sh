#!/bin/sh

DNSMASQ_SECTION="dhcp.@dnsmasq[0]"
STATE_DIR="/etc/passwall-ssh"
BACKUP_FILE="$STATE_DIR/dnsmasq.backup"
LEGACY_SLOWDNS_BACKUP="/etc/passwall-ssh-slowdns.dnsmasq.bak"
LEGACY_SERVERS_BACKUP="/var/run/pw_dnsmasq_servers.bak"
LEGACY_NORESOLV_BACKUP="/var/run/pw_dnsmasq_noresolv.bak"

log() {
    logger -t passwall-ssh-dnsmasq -- "$*" 2>/dev/null || true
}

dnsmasq_configured() {
    uci -q show "$DNSMASQ_SECTION" >/dev/null 2>&1
}

restart_dnsmasq() {
    /etc/init.d/dnsmasq restart >/dev/null 2>&1
}

backup_current_config() {
    if [ -f "$BACKUP_FILE" ]; then
        if grep -q '^FORMAT=PASSWALL_SSH_DNSMASQ_V1
        log "Cannot back up dnsmasq: UCI section is unavailable."
        return 1
    }

    mkdir -p "$STATE_DIR" || return 1

    _noresolv_present=0
    _noresolv_value="$(uci -q get "$DNSMASQ_SECTION.noresolv" 2>/dev/null || true)"
    if uci -q show "$DNSMASQ_SECTION" 2>/dev/null | grep -q '\.noresolv='; then
        _noresolv_present=1
    fi
    _servers="$(uci -q get "$DNSMASQ_SECTION.server" 2>/dev/null || true)"
    _tmp="$BACKUP_FILE.tmp.$$"

    {
        printf 'FORMAT=PASSWALL_SSH_DNSMASQ_V1\n'
        printf 'NORESOLV_PRESENT=%s\n' "$_noresolv_present"
        printf 'NORESOLV_VALUE=%s\n' "$_noresolv_value"
        for _server in $_servers; do
            [ -n "$_server" ] && printf 'SERVER=%s\n' "$_server"
        done
    } > "$_tmp" || {
        rm -f "$_tmp"
        return 1
    }

    chmod 600 "$_tmp"
    mv -f "$_tmp" "$BACKUP_FILE" || {
        rm -f "$_tmp"
        return 1
    }

    log "Saved original dnsmasq settings to $BACKUP_FILE."
    return 0
}

restore_backup_file() {
    _file="$1"
    [ -f "$_file" ] || return 1
    dnsmasq_configured || return 1

    _format=""
    _noresolv_present=""
    _noresolv_value=""
    _legacy_noresolv=""
    _servers=""

    while IFS= read -r _line || [ -n "$_line" ]; do
        case "$_line" in
            FORMAT=*) _format=${_line#FORMAT=} ;;
            NORESOLV_PRESENT=*) _noresolv_present=${_line#NORESOLV_PRESENT=} ;;
            NORESOLV_VALUE=*) _noresolv_value=${_line#NORESOLV_VALUE=} ;;
            NORESOLV=*) _legacy_noresolv=${_line#NORESOLV=} ;;
            SERVER=*)
                _server=${_line#SERVER=}
                [ -n "$_server" ] && _servers="${_servers}${_servers:+
}$_server"
                ;;
        esac
    done < "$_file"

    case "$_format" in
        ""|PASSWALL_SSH_DNSMASQ_V1) ;;
        *)
            log "Backup file $_file has an unsupported format; refusing to restore."
            return 1
            ;;
    esac

    case "$_noresolv_present" in
        0|1) ;;
        *)
            if [ -n "$_legacy_noresolv" ]; then
                _noresolv_present=1
                _noresolv_value="$_legacy_noresolv"
            else
                log "Backup file $_file has no valid noresolv state; refusing to guess."
                return 1
            fi
            ;;
    esac

    if [ "$_noresolv_present" = "1" ]; then
        uci set "$DNSMASQ_SECTION.noresolv=$_noresolv_value" || return 1
    else
        uci -q delete "$DNSMASQ_SECTION.noresolv" >/dev/null 2>&1 || true
    fi

    uci -q delete "$DNSMASQ_SECTION.server" >/dev/null 2>&1 || true
    if [ -n "$_servers" ]; then
        while IFS= read -r _server || [ -n "$_server" ]; do
            [ -n "$_server" ] && uci add_list "$DNSMASQ_SECTION.server=$_server" || return 1
        done <<EOF
$_servers
EOF
    fi

    uci commit dhcp || return 1
    restart_dnsmasq || {
        log "Could not restart dnsmasq after restoring $_file; backup retained."
        return 1
    }

    rm -f "$_file"
    log "Restored original dnsmasq settings from $_file."
    return 0
}

restore_legacy_runtime_backup() {
    [ -f "$LEGACY_SERVERS_BACKUP" ] || [ -f "$LEGACY_NORESOLV_BACKUP" ] || return 1

    _tmp="$STATE_DIR/dnsmasq.legacy.$$"
    mkdir -p "$STATE_DIR" || return 1
    : > "$_tmp" || return 1

    if [ -s "$LEGACY_NORESOLV_BACKUP" ]; then
        printf 'NORESOLV_PRESENT=1\n' >> "$_tmp"
        printf 'NORESOLV_VALUE=%s\n' "$(cat "$LEGACY_NORESOLV_BACKUP" 2>/dev/null)" >> "$_tmp"
    else
        printf 'NORESOLV_PRESENT=0\n' >> "$_tmp"
    fi

    if [ -s "$LEGACY_SERVERS_BACKUP" ]; then
        while IFS= read -r _server || [ -n "$_server" ]; do
            [ -n "$_server" ] && printf 'SERVER=%s\n' "$_server" >> "$_tmp"
        done < "$LEGACY_SERVERS_BACKUP"
    fi

    if restore_backup_file "$_tmp"; then
        rm -f "$LEGACY_SERVERS_BACKUP" "$LEGACY_NORESOLV_BACKUP"
        return 0
    fi

    rm -f "$_tmp"
    return 1
}

recover_orphaned_dnsmasq() {
    dnsmasq_configured || return 1

    _servers="$(uci -q get "$DNSMASQ_SECTION.server" 2>/dev/null || true)"
    _noresolv="$(uci -q get "$DNSMASQ_SECTION.noresolv" 2>/dev/null || true)"
    _kept=""
    _removed=0

    for _server in $_servers; do
        case "$_server" in
            127.0.0.1#5335|127.0.0.1#5353)
                _removed=1
                ;;
            *)
                _kept="${_kept}${_kept:+ }$_server"
                ;;
        esac
    done

    # A noresolv=1 configuration with no upstream is unusable. This is the
    # recovery path for older releases whose /var/run backup vanished at reboot.
    if [ "$_removed" = "1" ] || { [ "$_noresolv" = "1" ] && [ -z "$_servers" ]; }; then
        uci -q delete "$DNSMASQ_SECTION.server" >/dev/null 2>&1 || true
        for _server in $_kept; do
            uci add_list "$DNSMASQ_SECTION.server=$_server" || return 1
        done

        if [ -z "$_kept" ] && [ "$_noresolv" = "1" ]; then
            uci set "$DNSMASQ_SECTION.noresolv=0" || return 1
        fi

        uci commit dhcp || return 1
        restart_dnsmasq || return 1
        log "Recovered stale local DNS upstream/noresolv settings left by an older Passwall-SSH version."
    fi
    return 0
}

restore_all() {
    dnsmasq_configured || return 0

    if [ -f "$BACKUP_FILE" ]; then
        restore_backup_file "$BACKUP_FILE"
        return $?
    fi

    if [ -f "$LEGACY_SLOWDNS_BACKUP" ]; then
        restore_backup_file "$LEGACY_SLOWDNS_BACKUP"
        return $?
    fi

    if [ -f "$LEGACY_SERVERS_BACKUP" ] || [ -f "$LEGACY_NORESOLV_BACKUP" ]; then
        restore_legacy_runtime_backup
        return $?
    fi

    recover_orphaned_dnsmasq
}

apply_smartdns() {
    _port="$1"
    _owner="$2"
    case "$_port" in
        ""|*[!0-9]*) log "Invalid SmartDNS port: $_port"; return 1 ;;
    esac
    [ "$_port" -ge 1 ] 2>/dev/null && [ "$_port" -le 65535 ] 2>/dev/null || return 1

    dnsmasq_configured || {
        log "Cannot configure dnsmasq: UCI section is unavailable."
        return 1
    }

    if [ ! -f "$BACKUP_FILE" ]; then
        if [ -f "$LEGACY_SLOWDNS_BACKUP" ] ||
           [ -f "$LEGACY_SERVERS_BACKUP" ] ||
           [ -f "$LEGACY_NORESOLV_BACKUP" ]; then
            restore_all || return 1
        else
            recover_orphaned_dnsmasq || return 1
        fi
    fi

    backup_current_config || return 1

    uci set "$DNSMASQ_SECTION.noresolv=1" || return 1
    uci -q delete "$DNSMASQ_SECTION.server" >/dev/null 2>&1 || true
    uci add_list "$DNSMASQ_SECTION.server=127.0.0.1#$_port" || return 1
    uci commit dhcp || return 1
    restart_dnsmasq || {
        log "Failed to restart dnsmasq after applying SmartDNS for ${_owner:-Passwall-SSH}."
        return 1
    }

    log "${_owner:-Passwall-SSH} dnsmasq upstream is now 127.0.0.1#$_port (SmartDNS)."
    return 0
}

case "$1" in
    apply)
        apply_smartdns "$2" "$3"
        ;;
    restore|recover)
        restore_all
        ;;
    status)
        printf 'backup=%s\n' "$BACKUP_FILE"
        [ -f "$BACKUP_FILE" ] && echo "state=backed-up" || echo "state=not-backed-up"
        uci -q show "$DNSMASQ_SECTION" 2>/dev/null | grep -E '\.(noresolv|server)=' || true
        ;;
    *)
        echo "Usage: $0 {apply <port> <owner>|restore|recover|status}"
        exit 2
        ;;
esac
 "$BACKUP_FILE" &&
           grep -q '^NORESOLV_PRESENT=[01]
        log "Cannot back up dnsmasq: UCI section is unavailable."
        return 1
    }

    mkdir -p "$STATE_DIR" || return 1

    _noresolv_present=0
    _noresolv_value="$(uci -q get "$DNSMASQ_SECTION.noresolv" 2>/dev/null || true)"
    if uci -q show "$DNSMASQ_SECTION" 2>/dev/null | grep -q '\.noresolv='; then
        _noresolv_present=1
    fi
    _servers="$(uci -q get "$DNSMASQ_SECTION.server" 2>/dev/null || true)"
    _tmp="$BACKUP_FILE.tmp.$$"

    {
        printf 'FORMAT=PASSWALL_SSH_DNSMASQ_V1\n'
        printf 'NORESOLV_PRESENT=%s\n' "$_noresolv_present"
        printf 'NORESOLV_VALUE=%s\n' "$_noresolv_value"
        for _server in $_servers; do
            [ -n "$_server" ] && printf 'SERVER=%s\n' "$_server"
        done
    } > "$_tmp" || {
        rm -f "$_tmp"
        return 1
    }

    chmod 600 "$_tmp"
    mv -f "$_tmp" "$BACKUP_FILE" || {
        rm -f "$_tmp"
        return 1
    }

    log "Saved original dnsmasq settings to $BACKUP_FILE."
    return 0
}

restore_backup_file() {
    _file="$1"
    [ -f "$_file" ] || return 1
    dnsmasq_configured || return 1

    _format=""
    _noresolv_present=""
    _noresolv_value=""
    _legacy_noresolv=""
    _servers=""

    while IFS= read -r _line || [ -n "$_line" ]; do
        case "$_line" in
            FORMAT=*) _format=${_line#FORMAT=} ;;
            NORESOLV_PRESENT=*) _noresolv_present=${_line#NORESOLV_PRESENT=} ;;
            NORESOLV_VALUE=*) _noresolv_value=${_line#NORESOLV_VALUE=} ;;
            NORESOLV=*) _legacy_noresolv=${_line#NORESOLV=} ;;
            SERVER=*)
                _server=${_line#SERVER=}
                [ -n "$_server" ] && _servers="${_servers}${_servers:+
}$_server"
                ;;
        esac
    done < "$_file"

    case "$_noresolv_present" in
        0|1) ;;
        *)
            if [ -n "$_legacy_noresolv" ]; then
                _noresolv_present=1
                _noresolv_value="$_legacy_noresolv"
            else
                log "Backup file $_file has no valid noresolv state; refusing to guess."
                return 1
            fi
            ;;
    esac

    if [ "$_noresolv_present" = "1" ]; then
        uci set "$DNSMASQ_SECTION.noresolv=$_noresolv_value" || return 1
    else
        uci -q delete "$DNSMASQ_SECTION.noresolv" >/dev/null 2>&1 || true
    fi

    uci -q delete "$DNSMASQ_SECTION.server" >/dev/null 2>&1 || true
    if [ -n "$_servers" ]; then
        while IFS= read -r _server || [ -n "$_server" ]; do
            [ -n "$_server" ] && uci add_list "$DNSMASQ_SECTION.server=$_server" || return 1
        done <<EOF
$_servers
EOF
    fi

    uci commit dhcp || return 1
    restart_dnsmasq || {
        log "Could not restart dnsmasq after restoring $_file; backup retained."
        return 1
    }

    rm -f "$_file"
    log "Restored original dnsmasq settings from $_file."
    return 0
}

restore_legacy_runtime_backup() {
    [ -f "$LEGACY_SERVERS_BACKUP" ] || [ -f "$LEGACY_NORESOLV_BACKUP" ] || return 1

    _tmp="$STATE_DIR/dnsmasq.legacy.$$"
    mkdir -p "$STATE_DIR" || return 1
    : > "$_tmp" || return 1

    if [ -s "$LEGACY_NORESOLV_BACKUP" ]; then
        printf 'NORESOLV_PRESENT=1\n' >> "$_tmp"
        printf 'NORESOLV_VALUE=%s\n' "$(cat "$LEGACY_NORESOLV_BACKUP" 2>/dev/null)" >> "$_tmp"
    else
        printf 'NORESOLV_PRESENT=0\n' >> "$_tmp"
    fi

    if [ -s "$LEGACY_SERVERS_BACKUP" ]; then
        while IFS= read -r _server || [ -n "$_server" ]; do
            [ -n "$_server" ] && printf 'SERVER=%s\n' "$_server" >> "$_tmp"
        done < "$LEGACY_SERVERS_BACKUP"
    fi

    if restore_backup_file "$_tmp"; then
        rm -f "$LEGACY_SERVERS_BACKUP" "$LEGACY_NORESOLV_BACKUP"
        return 0
    fi

    rm -f "$_tmp"
    return 1
}

recover_orphaned_dnsmasq() {
    dnsmasq_configured || return 1

    _servers="$(uci -q get "$DNSMASQ_SECTION.server" 2>/dev/null || true)"
    _noresolv="$(uci -q get "$DNSMASQ_SECTION.noresolv" 2>/dev/null || true)"
    _kept=""
    _removed=0

    for _server in $_servers; do
        case "$_server" in
            127.0.0.1#5335|127.0.0.1#5353)
                _removed=1
                ;;
            *)
                _kept="${_kept}${_kept:+ }$_server"
                ;;
        esac
    done

    # A noresolv=1 configuration with no upstream is unusable. This is the
    # recovery path for older releases whose /var/run backup vanished at reboot.
    if [ "$_removed" = "1" ] || { [ "$_noresolv" = "1" ] && [ -z "$_servers" ]; }; then
        uci -q delete "$DNSMASQ_SECTION.server" >/dev/null 2>&1 || true
        for _server in $_kept; do
            uci add_list "$DNSMASQ_SECTION.server=$_server" || return 1
        done

        if [ -z "$_kept" ] && [ "$_noresolv" = "1" ]; then
            uci set "$DNSMASQ_SECTION.noresolv=0" || return 1
        fi

        uci commit dhcp || return 1
        restart_dnsmasq || return 1
        log "Recovered stale local DNS upstream/noresolv settings left by an older Passwall-SSH version."
    fi
    return 0
}

restore_all() {
    dnsmasq_configured || return 0

    if [ -f "$BACKUP_FILE" ]; then
        restore_backup_file "$BACKUP_FILE"
        return $?
    fi

    if [ -f "$LEGACY_SLOWDNS_BACKUP" ]; then
        restore_backup_file "$LEGACY_SLOWDNS_BACKUP"
        return $?
    fi

    if [ -f "$LEGACY_SERVERS_BACKUP" ] || [ -f "$LEGACY_NORESOLV_BACKUP" ]; then
        restore_legacy_runtime_backup
        return $?
    fi

    recover_orphaned_dnsmasq
}

apply_smartdns() {
    _port="$1"
    _owner="$2"
    case "$_port" in
        ""|*[!0-9]*) log "Invalid SmartDNS port: $_port"; return 1 ;;
    esac
    [ "$_port" -ge 1 ] 2>/dev/null && [ "$_port" -le 65535 ] 2>/dev/null || return 1

    dnsmasq_configured || {
        log "Cannot configure dnsmasq: UCI section is unavailable."
        return 1
    }

    if [ ! -f "$BACKUP_FILE" ]; then
        if [ -f "$LEGACY_SLOWDNS_BACKUP" ] ||
           [ -f "$LEGACY_SERVERS_BACKUP" ] ||
           [ -f "$LEGACY_NORESOLV_BACKUP" ]; then
            restore_all || return 1
        else
            recover_orphaned_dnsmasq || return 1
        fi
    fi

    backup_current_config || return 1

    uci set "$DNSMASQ_SECTION.noresolv=1" || return 1
    uci -q delete "$DNSMASQ_SECTION.server" >/dev/null 2>&1 || true
    uci add_list "$DNSMASQ_SECTION.server=127.0.0.1#$_port" || return 1
    uci commit dhcp || return 1
    restart_dnsmasq || {
        log "Failed to restart dnsmasq after applying SmartDNS for ${_owner:-Passwall-SSH}."
        return 1
    }

    log "${_owner:-Passwall-SSH} dnsmasq upstream is now 127.0.0.1#$_port (SmartDNS)."
    return 0
}

case "$1" in
    apply)
        apply_smartdns "$2" "$3"
        ;;
    restore|recover)
        restore_all
        ;;
    status)
        printf 'backup=%s\n' "$BACKUP_FILE"
        [ -f "$BACKUP_FILE" ] && echo "state=backed-up" || echo "state=not-backed-up"
        uci -q show "$DNSMASQ_SECTION" 2>/dev/null | grep -E '\.(noresolv|server)=' || true
        ;;
    *)
        echo "Usage: $0 {apply <port> <owner>|restore|recover|status}"
        exit 2
        ;;
esac
 "$BACKUP_FILE"; then
            return 0
        fi
        log "Persistent dnsmasq backup exists but is invalid; refusing to overwrite it."
        return 1
    fi

    dnsmasq_configured || {
        log "Cannot back up dnsmasq: UCI section is unavailable."
        return 1
    }

    mkdir -p "$STATE_DIR" || return 1

    _noresolv_present=0
    _noresolv_value="$(uci -q get "$DNSMASQ_SECTION.noresolv" 2>/dev/null || true)"
    if uci -q show "$DNSMASQ_SECTION" 2>/dev/null | grep -q '\.noresolv='; then
        _noresolv_present=1
    fi
    _servers="$(uci -q get "$DNSMASQ_SECTION.server" 2>/dev/null || true)"
    _tmp="$BACKUP_FILE.tmp.$$"

    {
        printf 'FORMAT=PASSWALL_SSH_DNSMASQ_V1\n'
        printf 'NORESOLV_PRESENT=%s\n' "$_noresolv_present"
        printf 'NORESOLV_VALUE=%s\n' "$_noresolv_value"
        for _server in $_servers; do
            [ -n "$_server" ] && printf 'SERVER=%s\n' "$_server"
        done
    } > "$_tmp" || {
        rm -f "$_tmp"
        return 1
    }

    chmod 600 "$_tmp"
    mv -f "$_tmp" "$BACKUP_FILE" || {
        rm -f "$_tmp"
        return 1
    }

    log "Saved original dnsmasq settings to $BACKUP_FILE."
    return 0
}

restore_backup_file() {
    _file="$1"
    [ -f "$_file" ] || return 1
    dnsmasq_configured || return 1

    _format=""
    _noresolv_present=""
    _noresolv_value=""
    _legacy_noresolv=""
    _servers=""

    while IFS= read -r _line || [ -n "$_line" ]; do
        case "$_line" in
            FORMAT=*) _format=${_line#FORMAT=} ;;
            NORESOLV_PRESENT=*) _noresolv_present=${_line#NORESOLV_PRESENT=} ;;
            NORESOLV_VALUE=*) _noresolv_value=${_line#NORESOLV_VALUE=} ;;
            NORESOLV=*) _legacy_noresolv=${_line#NORESOLV=} ;;
            SERVER=*)
                _server=${_line#SERVER=}
                [ -n "$_server" ] && _servers="${_servers}${_servers:+
}$_server"
                ;;
        esac
    done < "$_file"

    case "$_noresolv_present" in
        0|1) ;;
        *)
            if [ -n "$_legacy_noresolv" ]; then
                _noresolv_present=1
                _noresolv_value="$_legacy_noresolv"
            else
                log "Backup file $_file has no valid noresolv state; refusing to guess."
                return 1
            fi
            ;;
    esac

    if [ "$_noresolv_present" = "1" ]; then
        uci set "$DNSMASQ_SECTION.noresolv=$_noresolv_value" || return 1
    else
        uci -q delete "$DNSMASQ_SECTION.noresolv" >/dev/null 2>&1 || true
    fi

    uci -q delete "$DNSMASQ_SECTION.server" >/dev/null 2>&1 || true
    if [ -n "$_servers" ]; then
        while IFS= read -r _server || [ -n "$_server" ]; do
            [ -n "$_server" ] && uci add_list "$DNSMASQ_SECTION.server=$_server" || return 1
        done <<EOF
$_servers
EOF
    fi

    uci commit dhcp || return 1
    restart_dnsmasq || {
        log "Could not restart dnsmasq after restoring $_file; backup retained."
        return 1
    }

    rm -f "$_file"
    log "Restored original dnsmasq settings from $_file."
    return 0
}

restore_legacy_runtime_backup() {
    [ -f "$LEGACY_SERVERS_BACKUP" ] || [ -f "$LEGACY_NORESOLV_BACKUP" ] || return 1

    _tmp="$STATE_DIR/dnsmasq.legacy.$$"
    mkdir -p "$STATE_DIR" || return 1
    : > "$_tmp" || return 1

    if [ -s "$LEGACY_NORESOLV_BACKUP" ]; then
        printf 'NORESOLV_PRESENT=1\n' >> "$_tmp"
        printf 'NORESOLV_VALUE=%s\n' "$(cat "$LEGACY_NORESOLV_BACKUP" 2>/dev/null)" >> "$_tmp"
    else
        printf 'NORESOLV_PRESENT=0\n' >> "$_tmp"
    fi

    if [ -s "$LEGACY_SERVERS_BACKUP" ]; then
        while IFS= read -r _server || [ -n "$_server" ]; do
            [ -n "$_server" ] && printf 'SERVER=%s\n' "$_server" >> "$_tmp"
        done < "$LEGACY_SERVERS_BACKUP"
    fi

    if restore_backup_file "$_tmp"; then
        rm -f "$LEGACY_SERVERS_BACKUP" "$LEGACY_NORESOLV_BACKUP"
        return 0
    fi

    rm -f "$_tmp"
    return 1
}

recover_orphaned_dnsmasq() {
    dnsmasq_configured || return 1

    _servers="$(uci -q get "$DNSMASQ_SECTION.server" 2>/dev/null || true)"
    _noresolv="$(uci -q get "$DNSMASQ_SECTION.noresolv" 2>/dev/null || true)"
    _kept=""
    _removed=0

    for _server in $_servers; do
        case "$_server" in
            127.0.0.1#5335|127.0.0.1#5353)
                _removed=1
                ;;
            *)
                _kept="${_kept}${_kept:+ }$_server"
                ;;
        esac
    done

    # A noresolv=1 configuration with no upstream is unusable. This is the
    # recovery path for older releases whose /var/run backup vanished at reboot.
    if [ "$_removed" = "1" ] || { [ "$_noresolv" = "1" ] && [ -z "$_servers" ]; }; then
        uci -q delete "$DNSMASQ_SECTION.server" >/dev/null 2>&1 || true
        for _server in $_kept; do
            uci add_list "$DNSMASQ_SECTION.server=$_server" || return 1
        done

        if [ -z "$_kept" ] && [ "$_noresolv" = "1" ]; then
            uci set "$DNSMASQ_SECTION.noresolv=0" || return 1
        fi

        uci commit dhcp || return 1
        restart_dnsmasq || return 1
        log "Recovered stale local DNS upstream/noresolv settings left by an older Passwall-SSH version."
    fi
    return 0
}

restore_all() {
    dnsmasq_configured || return 0

    if [ -f "$BACKUP_FILE" ]; then
        restore_backup_file "$BACKUP_FILE"
        return $?
    fi

    if [ -f "$LEGACY_SLOWDNS_BACKUP" ]; then
        restore_backup_file "$LEGACY_SLOWDNS_BACKUP"
        return $?
    fi

    if [ -f "$LEGACY_SERVERS_BACKUP" ] || [ -f "$LEGACY_NORESOLV_BACKUP" ]; then
        restore_legacy_runtime_backup
        return $?
    fi

    recover_orphaned_dnsmasq
}

apply_smartdns() {
    _port="$1"
    _owner="$2"
    case "$_port" in
        ""|*[!0-9]*) log "Invalid SmartDNS port: $_port"; return 1 ;;
    esac
    [ "$_port" -ge 1 ] 2>/dev/null && [ "$_port" -le 65535 ] 2>/dev/null || return 1

    dnsmasq_configured || {
        log "Cannot configure dnsmasq: UCI section is unavailable."
        return 1
    }

    if [ ! -f "$BACKUP_FILE" ]; then
        if [ -f "$LEGACY_SLOWDNS_BACKUP" ] ||
           [ -f "$LEGACY_SERVERS_BACKUP" ] ||
           [ -f "$LEGACY_NORESOLV_BACKUP" ]; then
            restore_all || return 1
        else
            recover_orphaned_dnsmasq || return 1
        fi
    fi

    backup_current_config || return 1

    uci set "$DNSMASQ_SECTION.noresolv=1" || return 1
    uci -q delete "$DNSMASQ_SECTION.server" >/dev/null 2>&1 || true
    uci add_list "$DNSMASQ_SECTION.server=127.0.0.1#$_port" || return 1
    uci commit dhcp || return 1
    restart_dnsmasq || {
        log "Failed to restart dnsmasq after applying SmartDNS for ${_owner:-Passwall-SSH}."
        return 1
    }

    log "${_owner:-Passwall-SSH} dnsmasq upstream is now 127.0.0.1#$_port (SmartDNS)."
    return 0
}

case "$1" in
    apply)
        apply_smartdns "$2" "$3"
        ;;
    restore|recover)
        restore_all
        ;;
    status)
        printf 'backup=%s\n' "$BACKUP_FILE"
        [ -f "$BACKUP_FILE" ] && echo "state=backed-up" || echo "state=not-backed-up"
        uci -q show "$DNSMASQ_SECTION" 2>/dev/null | grep -E '\.(noresolv|server)=' || true
        ;;
    *)
        echo "Usage: $0 {apply <port> <owner>|restore|recover|status}"
        exit 2
        ;;
esac
