#!/bin/sh
# Validate SlowDNS settings from the selected unified profile in passwall-ssh.

UCI_PACKAGE="passwall-ssh"
UCI_SECTION=""
LOG="/tmp/etc/passwall-ssh.log"

log_error() {
    mkdir -p /tmp/etc
    printf '<font color="#EF4444">[%s] SlowDNS config ERROR: %s</font>\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >> "$LOG"
}

uci_value() {
    uci -q get "$UCI_PACKAGE.$UCI_SECTION.$1" 2>/dev/null
}

host_ok() {
    printf '%s\n' "$1" | grep -qE '^[A-Za-z0-9.-]+$'
}

ipv4_ok() {
    printf '%s\n' "$1" | grep -qE '^[0-9]{1,3}(\.[0-9]{1,3}){3}$'
}

valid_port() {
    case "$1" in
        ""|*[!0-9]*) return 1 ;;
    esac
    [ "$1" -ge 1 ] 2>/dev/null && [ "$1" -le 65535 ] 2>/dev/null
}

main() {
    command -v uci >/dev/null 2>&1 || {
        log_error "The uci command was not found."
        return 1
    }

    SLOWDNS_ENABLED=$(uci -q get "$UCI_PACKAGE.main.enabled" 2>/dev/null)
    [ "$SLOWDNS_ENABLED" = "1" ] || {
        log_error "Passwall-SSH is disabled in the main settings."
        return 1
    }

    UCI_SECTION=$(uci -q get "$UCI_PACKAGE.main.selected_profile" 2>/dev/null)
    if [ -z "$UCI_SECTION" ] || ! uci -q show "$UCI_PACKAGE.$UCI_SECTION" >/dev/null 2>&1; then
        log_error "No valid SlowDNS profile is selected."
        return 1
    fi

    PROFILE_TYPE=$(uci_value type)
    [ "$PROFILE_TYPE" = "slowdns" ] || {
        log_error "Selected profile '$UCI_SECTION' is not a SlowDNS profile."
        return 1
    }

    DNS_TRANSPORT=$(uci_value dns_transport)
    DNS_RESOLVER=$(uci_value dns_resolver)
    DNS_ENGINE=$(uci_value slowdns_engine)
    DNS_QTYPE=$(uci_value type_dns)
    DNSTT_DOMAIN=$(uci_value dnstt_domain)
    DNSTT_SERVER_PUBLIC_KEY=$(uci_value dnstt_server_public_key)
    SSH_USERNAME=$(uci_value username)
    SSH_PASSWORD=$(uci_value password)

    [ -n "$DNS_TRANSPORT" ] || DNS_TRANSPORT="UDP"
    DNS_TRANSPORT=$(printf '%s' "$DNS_TRANSPORT" | tr 'abcdefghijklmnopqrstuvwxyz' 'ABCDEFGHIJKLMNOPQRSTUVWXYZ')
    [ -n "$DNS_ENGINE" ] || DNS_ENGINE="go"
    DNS_ENGINE=$(printf '%s' "$DNS_ENGINE" | tr 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' 'abcdefghijklmnopqrstuvwxyz')
    case "$DNS_ENGINE" in
        go|c) ;;
        *)
            log_error "Unsupported SlowDNS Core: $DNS_ENGINE. Choose go or c."
            return 1
            ;;
    esac
    [ -n "$DNS_RESOLVER" ] || DNS_RESOLVER="1.1.1.1"

    case "$DNS_TRANSPORT" in
        UDP)
            case "$DNS_RESOLVER" in
                *:*)
                    DNS_HOST=${DNS_RESOLVER%:*}
                    DNS_PORT=${DNS_RESOLVER##*:}
                    ;;
                *)
                    DNS_HOST="$DNS_RESOLVER"
                    DNS_PORT="53"
                    ;;
            esac
            host_ok "$DNS_HOST" || {
                log_error "The UDP DNS resolver must be a valid IPv4 address or hostname (optionally followed by :port)."
                return 1
            }
            valid_port "$DNS_PORT" || {
                log_error "The UDP DNS port must be between 1 and 65535."
                return 1
            }
            [ -n "$DNS_QTYPE" ] || DNS_QTYPE="AUTO"
            case "$DNS_QTYPE" in
                AUTO|Auto|auto) DNS_QTYPE="auto" ;;
                NS|ns) DNS_QTYPE="ns" ;;
                TXT|txt) DNS_QTYPE="txt" ;;
                MX|mx) DNS_QTYPE="mx" ;;
                CNAME|cname) DNS_QTYPE="cname" ;;
                NULL|null) DNS_QTYPE="null" ;;
                SRV|srv) DNS_QTYPE="srv" ;;
                *)
                    log_error "Unsupported QTYPE: $DNS_QTYPE. Choose AUTO, NS, TXT, MX, CNAME, NULL, or SRV."
                    return 1
                    ;;
            esac
            ;;
        *)
            log_error "The current SlowDNS core supports UDP DNS transport only."
            return 1
            ;;
    esac

    if [ "$DNS_ENGINE" = "c" ] && [ "$DNS_QTYPE" != "ns" ]; then
        log_error "The experimental C core currently supports NS QTYPE only. Select NS or switch to Go."
        return 1
    fi

    [ -n "$DNSTT_DOMAIN" ] || {
        log_error "Name Server (SlowDNS domain) is required."
        return 1
    }
    printf '%s\n' "$DNSTT_DOMAIN" | grep -qE '^[A-Za-z0-9.-]+$' || {
        log_error "The Name Server (SlowDNS domain) contains invalid characters."
        return 1
    }

    [ -n "$DNSTT_SERVER_PUBLIC_KEY" ] || {
        log_error "The public key is required."
        return 1
    }

    case "$DNSTT_SERVER_PUBLIC_KEY" in
        /*)
            [ -r "$DNSTT_SERVER_PUBLIC_KEY" ] || {
                log_error "The public key file was not found or is not readable."
                return 1
            }
            ;;
        *)
            printf '%s' "$DNSTT_SERVER_PUBLIC_KEY" | grep -qE '^[[:xdigit:]]{64}$' || {
                log_error "The public key must be an absolute file path or a 64-character hexadecimal string."
                return 1
            }
            ;;
    esac

    [ -n "$SSH_USERNAME" ] || {
        log_error "SSH username is required."
        return 1
    }
    printf '%s\n' "$SSH_USERNAME" | grep -qE '^[A-Za-z0-9._-]+$' || {
        log_error "SSH username contains invalid characters."
        return 1
    }

    [ -n "$SSH_PASSWORD" ] || {
        log_error "SSH password is required."
        return 1
    }

    mkdir -p /tmp/etc || {
        log_error "Failed to create the log directory."
        return 1
    }

    return 0
}

main "$@"
