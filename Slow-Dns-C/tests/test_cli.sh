#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

help="$(./build/slowdns -help 2>&1)"
printf '%s\n' "$help" | grep -q -- '-udp'
printf '%s\n' "$help" | grep -q -- '-pubkey-file'
printf '%s\n' "$help" | grep -q -- '-status-file'
printf '%s\n' "$help" | grep -q 'QTYPE NS only'

key="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
set +e
./build/slowdns -udp 127.0.0.1:53 -pubkey "$key" -qtype auto \
    ns-ten.duduls.my.id 127.0.0.1:7000 >build/slowdns-invalid-qtype.log 2>&1
rc=$?
set -e
[ "$rc" -eq 2 ]
grep -q 'supports NS only' build/slowdns-invalid-qtype.log

set +e
./build/slowdns -udp 127.0.0.1:53 -pubkey not-a-key \
    ns-ten.duduls.my.id 127.0.0.1:7000 >build/slowdns-invalid-key.log 2>&1
rc=$?
set -e
[ "$rc" -eq 2 ]
grep -q 'expected exactly 64 hexadecimal digits' build/slowdns-invalid-key.log

set +e
./build/slowdns -udp 127.0.0.1:53 -pubkey "$key" \
    invalid..domain 127.0.0.1:7000 >build/slowdns-invalid-domain.log 2>&1
rc=$?
set -e
[ "$rc" -eq 2 ]
grep -q 'leaves only' build/slowdns-invalid-domain.log

echo "SlowDNS C CLI parsing and validation: PASS"
