#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

help="$(./build/slowdns -help 2>&1)"
printf '%s\n' "$help" | grep -q -- '-udp'
printf '%s\n' "$help" | grep -q -- '-pubkey-file'
printf '%s\n' "$help" | grep -q -- '-status-file'
printf '%s\n' "$help" | grep -q 'auto|ns|cname|null|mx|txt|srv'

key="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
for type in auto ns cname null mx txt srv; do
    set +e
    ./build/slowdns -noise-timeout 60s -qtype "$type" -kcp-window 512 \
        -udp 127.0.0.1:53 -pubkey not-a-key ns.test.example.com 127.0.0.1:7000 >"build/slowdns-qtype-$type.log" 2>&1
    rc=$?
    set -e
    [ "$rc" -eq 2 ]
    grep -q 'expected exactly 64 hexadecimal digits' "build/slowdns-qtype-$type.log"
done

set +e
./build/slowdns -noise-timeout 60s -qtype unsupported -kcp-window 512 \
    -udp 127.0.0.1:53 -pubkey "$key" \
    ns.test.example.com 127.0.0.1:7000 >build/slowdns-invalid-qtype.log 2>&1
rc=$?
set -e
[ "$rc" -eq 2 ]
grep -q 'unsupported -qtype' build/slowdns-invalid-qtype.log

set +e
./build/slowdns -udp 127.0.0.1:53 -pubkey "$key" -qtype auto \
    invalid..domain 127.0.0.1:7000 >build/slowdns-invalid-domain.log 2>&1
rc=$?
set -e
[ "$rc" -eq 2 ]
grep -q 'leaves only' build/slowdns-invalid-domain.log


set +e
./build/slowdns -udp 127.0.0.1:53 -pubkey "$key" -qtype auto \
    -kcp-window 0 ns.test.example.com 127.0.0.1:7000 \
    >build/slowdns-invalid-window.log 2>&1
rc=$?
set -e
[ "$rc" -eq 2 ]
grep -q 'invalid -kcp-window' build/slowdns-invalid-window.log

set +e
./build/slowdns -udp 127.0.0.1:53 -pubkey "$key" -qtype auto \
    -noise-timeout invalid ns.test.example.com 127.0.0.1:7000 \
    >build/slowdns-invalid-timeout.log 2>&1
rc=$?
set -e
[ "$rc" -eq 2 ]
grep -q 'invalid -noise-timeout' build/slowdns-invalid-timeout.log

echo "SlowDNS C CLI parsing and validation: PASS"
