#!/bin/sh
# Idempotent migration from legacy passwall-ssh + passwall-ssh-slowdns
# into unified /etc/config/passwall-ssh profiles.

MIGRATED=0

is_filled() {
    [ -n "$1" ] && [ "$1" != "xxx" ]
}

if [ ! -f /etc/config/passwall-ssh ]; then
    mkdir -p /etc/config
    touch /etc/config/passwall-ssh
fi

# 1. Pastikan section main & option debug_log tersedia
if ! uci -q get passwall-ssh.main >/dev/null 2>&1; then
    uci -q set passwall-ssh.main='sshtls'
    uci -q set passwall-ssh.main.enabled='0'
    MIGRATED=1
fi

if [ -z "$(uci -q get passwall-ssh.main.debug_log 2>/dev/null)" ]; then
    uci -q set passwall-ssh.main.debug_log='0'
    MIGRATED=1
fi

if [ -z "$(uci -q get passwall-ssh.main.udp_allow_insecure 2>/dev/null)" ]; then
    uci -q set passwall-ssh.main.udp_allow_insecure='0'
    MIGRATED=1
fi

# 2. Tambahkan type='ssh' pada profil SSH lama yang belum memiliki option type
for sec in $(uci -q show passwall-ssh 2>/dev/null | sed -n 's/^passwall-ssh\.\([^.=]*\)=profile$/\1/p'); do
    if [ -z "$(uci -q get "passwall-ssh.$sec.type" 2>/dev/null)" ]; then
        uci -q set "passwall-ssh.$sec.type=ssh"
        MIGRATED=1
    fi
done

# 3. Konversi config lama passwall-ssh-slowdns (jika ada)
if [ -f /etc/config/passwall-ssh-slowdns ]; then
    OLD_MODE="$(uci -q get passwall-ssh.main.transport_mode 2>/dev/null)"
    OLD_SSH_EN="$(uci -q get passwall-ssh.main.enabled 2>/dev/null)"
    OLD_SD_EN="$(uci -q get passwall-ssh-slowdns.SlowDNS.enabled 2>/dev/null)"

    SD_TRANS="$(uci -q get passwall-ssh-slowdns.SlowDNS.DNS_TRANSPORT 2>/dev/null)"
    SD_UDP_RES="$(uci -q get passwall-ssh-slowdns.SlowDNS.DNS_UDP_IP 2>/dev/null)"
    SD_RES="$(uci -q get passwall-ssh-slowdns.SlowDNS.DNS_RESOLVER 2>/dev/null)"
    case "$SD_TRANS" in
        ""|UDP|udp)
            case "$SD_RES" in
                https://*|http://*) SD_RES="$SD_UDP_RES" ;;
            esac
            ;;
        *)
            SD_RES="$SD_UDP_RES"
            ;;
    esac
    [ -n "$SD_RES" ] || SD_RES='1.1.1.1'
    SD_QTYPE="$(uci -q get passwall-ssh-slowdns.SlowDNS.Type_DNS 2>/dev/null)"
    [ -n "$SD_QTYPE" ] || SD_QTYPE='AUTO'
    SD_DOM="$(uci -q get passwall-ssh-slowdns.SlowDNS.DNSTT_DOMAIN 2>/dev/null)"
    SD_PUB="$(uci -q get passwall-ssh-slowdns.SlowDNS.DNSTT_SERVER_PUBLIC_KEY 2>/dev/null)"
    SD_USER="$(uci -q get passwall-ssh-slowdns.SlowDNS.SSH_USERNAME 2>/dev/null)"
    SD_PASS="$(uci -q get passwall-ssh-slowdns.SlowDNS.SSH_PASSWORD 2>/dev/null)"

    # Migrasi tetap dijalankan walau enabled='0' asalkan minimal salah satu field
    # SlowDNS (domain / pubkey / username / password) sudah pernah diisi (bukan 'xxx')
    HAS_VALID_SD=0
    if is_filled "$SD_DOM" || is_filled "$SD_PUB" || is_filled "$SD_USER" || is_filled "$SD_PASS" || [ "$OLD_SD_EN" = "1" ]; then
        HAS_VALID_SD=1
    fi

    if [ "$HAS_VALID_SD" = "1" ]; then
        SD_PROF_ID="p_slowdns"
        if uci -q show "passwall-ssh.$SD_PROF_ID" >/dev/null 2>&1 &&
           [ "$(uci -q get "passwall-ssh.$SD_PROF_ID.type" 2>/dev/null)" != "slowdns" ]; then
            SD_PROF_ID="p_sd_$(date +%s 2>/dev/null || echo 1)"
        fi

        if ! uci -q show "passwall-ssh.$SD_PROF_ID" >/dev/null 2>&1; then
            uci -q set "passwall-ssh.$SD_PROF_ID=profile"
            uci -q set "passwall-ssh.$SD_PROF_ID.type=slowdns"
            uci -q set "passwall-ssh.$SD_PROF_ID.alias=SlowDNS"
            uci -q set "passwall-ssh.$SD_PROF_ID.dns_resolver=$SD_RES"
            uci -q set "passwall-ssh.$SD_PROF_ID.type_dns=$SD_QTYPE"
            is_filled "$SD_DOM" && uci -q set "passwall-ssh.$SD_PROF_ID.dnstt_domain=$SD_DOM"
            is_filled "$SD_PUB" && uci -q set "passwall-ssh.$SD_PROF_ID.dnstt_server_public_key=$SD_PUB"
            is_filled "$SD_USER" && uci -q set "passwall-ssh.$SD_PROF_ID.username=$SD_USER"
            is_filled "$SD_PASS" && uci -q set "passwall-ssh.$SD_PROF_ID.password=$SD_PASS"
        fi

        # Hanya alihkan profil aktif ke SlowDNS jika sebelumnya mode aktif memang SlowDNS
        if [ "$OLD_MODE" = "slowdns" ] || { [ "$OLD_SD_EN" = "1" ] && [ "$OLD_SSH_EN" != "1" ]; }; then
            uci -q set "passwall-ssh.main.selected_profile=$SD_PROF_ID"
            uci -q set "passwall-ssh.main.transport_mode=slowdns"
            if [ "$OLD_SD_EN" = "1" ]; then
                uci -q set "passwall-ssh.main.enabled=1"
            else
                uci -q set "passwall-ssh.main.enabled=0"
            fi
        else
            # Sedang memakai SSH: biarkan selected_profile & enabled milik SSH tetap utuh
            uci -q set "passwall-ssh.main.transport_mode=ssh"
        fi
    else
        # SlowDNS benar-benar masih default kosong ('xxx') & tidak aktif -> tidak buat profil sampah
        CUR_SEL="$(uci -q get passwall-ssh.main.selected_profile 2>/dev/null)"
        CUR_TYPE="$(uci -q get "passwall-ssh.$CUR_SEL.type" 2>/dev/null)"
        uci -q set "passwall-ssh.main.transport_mode=${CUR_TYPE:-ssh}"
    fi

    rm -f /etc/config/passwall-ssh-slowdns /etc/config/passwall-ssh-slowdns-opkg /etc/config/passwall-ssh-slowdns.apk-new
    MIGRATED=1
fi

# 4. Normalize existing unified SlowDNS profiles to UDP-only settings.
for sec in $(uci -q show passwall-ssh 2>/dev/null | sed -n 's/^passwall-ssh\.\([^.=]*\)=profile$/\1/p'); do
    [ "$(uci -q get "passwall-ssh.$sec.type" 2>/dev/null)" = "slowdns" ] || continue

    OLD_TRANSPORT="$(uci -q get "passwall-ssh.$sec.dns_transport" 2>/dev/null)"
    RESOLVER="$(uci -q get "passwall-ssh.$sec.dns_resolver" 2>/dev/null)"
    UDP_RESOLVER="$(uci -q get "passwall-ssh.$sec.DNS_UDP_IP" 2>/dev/null)"

    case "$OLD_TRANSPORT" in
        ""|UDP|udp)
            case "$RESOLVER" in
                https://*|http://*) RESOLVER="$UDP_RESOLVER" ;;
            esac
            ;;
        *)
            RESOLVER="$UDP_RESOLVER"
            ;;
    esac
    [ -n "$RESOLVER" ] || RESOLVER="1.1.1.1"

    if [ "$RESOLVER" != "$(uci -q get "passwall-ssh.$sec.dns_resolver" 2>/dev/null)" ]; then
        uci -q set "passwall-ssh.$sec.dns_resolver=$RESOLVER"
        MIGRATED=1
    fi
    if [ -n "$OLD_TRANSPORT" ]; then
        uci -q delete "passwall-ssh.$sec.dns_transport"
        MIGRATED=1
    fi
done

if [ "$MIGRATED" = "1" ]; then
    uci -q commit passwall-ssh
fi

exit 0
