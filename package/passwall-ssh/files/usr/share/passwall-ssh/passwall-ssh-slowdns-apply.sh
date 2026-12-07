#!/bin/sh
# Validate SlowDNS settings directly from the dedicated UCI package.

UCI_PACKAGE="passwall-ssh-slowdns"
UCI_SECTION="SlowDNS"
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

    SLOWDNS_ENABLED=$(uci_value enabled)
    DNS_RESOLVER=$(uci_value DNS_RESOLVER)
    DNS_UDP_IP=$(uci_value DNS_UDP_IP)
    DNS_QTYPE=$(uci_value Type_DNS)
    DNSTT_DOMAIN=$(uci_value DNSTT_DOMAIN)
    DNSTT_SERVER_PUBLIC_KEY=$(uci_value DNSTT_SERVER_PUBLIC_KEY)
    SSH_USERNAME=$(uci_value SSH_USERNAME)
    SSH_PASSWORD=$(uci_value SSH_PASSWORD)

    [ "$SLOWDNS_ENABLED" = "1" ] || {
        log_error "SlowDNS is disabled in the main settings."
        return 1
    }

    [ -n "$DNS_RESOLVER" ] || DNS_RESOLVER="$DNS_UDP_IP"
    [ -n "$DNS_RESOLVER" ] || DNS_RESOLVER="1.1.1.1"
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
        log_error "The UDP DNS resolver must be an IPv4 address or hostname (optionally followed by :port)."
        return 1
    }
    valid_port "$DNS_PORT" || {
        log_error "The UDP DNS port must be between 1 and 65535."
        return 1
    }

    [ -n "$DNS_QTYPE" ] || DNS_QTYPE="AUTO"
    case "$DNS_QTYPE" in
        AUTO|Auto|auto) DNS_QTYPE="AUTO" ;;
        NS|ns) DNS_QTYPE="NS" ;;
        TXT|txt) DNS_QTYPE="TXT" ;;
        MX|mx) DNS_QTYPE="MX" ;;
        CNAME|cname) DNS_QTYPE="CNAME" ;;
        NULL|null) DNS_QTYPE="NULL" ;;
        SRV|srv) DNS_QTYPE="SRV" ;;
        *)
            log_error "Unsupported QTYPE: $DNS_QTYPE. Choose AUTO, NS, TXT, MX, CNAME, NULL, or SRV."
            return 1
            ;;
    esac

    [ -n "$DNSTT_DOMAIN" ] || {
        log_error "Name Server (DNSTT domain) is required."
        return 1
    }
    printf '%s\n' "$DNSTT_DOMAIN" | grep -qE '^[A-Za-z0-9.-]+$' || {
        log_error "The Name Server (DNSTT domain) contains invalid characters."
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
