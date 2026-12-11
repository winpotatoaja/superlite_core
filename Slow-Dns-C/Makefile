CC ?= cc
CFLAGS ?= -O2 -std=c11 -Wall -Wextra -Wpedantic
CPPFLAGS += -Ivendor/kcp
.PHONY: test clean
all: build/test_blake2s build/slowdns build/test_httpcustom build/test_httpcustom_udp build/test_kcp build/test_kcp_interop build/test_kcp_tunnel build/test_noise_kcp build/test_noise build/test_smux build/test_smux_session

test: all
	./build/test_blake2s
	sh ./tests/test_cli.sh
	./build/test_httpcustom
	./tests/run_httpcustom_udp.sh
	./build/test_kcp
	./tests/run_kcp_interop.sh
	./tests/run_kcp_tunnel_loopback.sh
	./tests/run_noise_kcp_interop.sh
	./tests/run_noise_interop.sh
	./tests/run_smux_interop.sh
	sh ./tests/run_smux_session_interop.sh
	sh ./tests/run_slowdns_cli_interop.sh
	sh ./tests/run_supervisor_retry_test.sh
	sh ./tests/test_openwrt_integration.sh

build:
	mkdir -p build

build/test_blake2s: src/blake2s.c tests/test_blake2s.c include/blake2s.h | build
	$(CC) -Iinclude $(CFLAGS) -Werror src/blake2s.c tests/test_blake2s.c -o $@

build/slowdns: src/main.c src/httpcustom.c src/httpcustom_udp.c src/kcp_tunnel.c src/blake2s.c src/noise.c src/noise_kcp.c src/smux_session.c src/smux_v2.c vendor/kcp/ikcp.c include/httpcustom.h include/httpcustom_udp.h include/kcp_tunnel.h include/blake2s.h include/noise.h include/noise_kcp.h include/smux_session.h include/smux_v2.h vendor/kcp/ikcp.h | build
	$(CC) -Iinclude -Ivendor/kcp $(CFLAGS) -Wno-unused-parameter -Werror src/main.c src/httpcustom.c src/httpcustom_udp.c src/kcp_tunnel.c src/blake2s.c src/noise.c src/noise_kcp.c src/smux_session.c src/smux_v2.c vendor/kcp/ikcp.c -lcrypto -lpthread -o $@

build/test_httpcustom: src/httpcustom.c tests/test_httpcustom.c include/httpcustom.h | build
	$(CC) -Iinclude $(CFLAGS) -Werror src/httpcustom.c tests/test_httpcustom.c -o $@

build/test_kcp_interop: vendor/kcp/ikcp.c vendor/kcp/ikcp.h tests/test_kcp_interop.c | build
	$(CC) $(CPPFLAGS) $(CFLAGS) vendor/kcp/ikcp.c tests/test_kcp_interop.c -o $@

build/test_httpcustom_udp: src/httpcustom.c src/httpcustom_udp.c tests/test_httpcustom_udp.c include/httpcustom.h include/httpcustom_udp.h | build
	$(CC) -Iinclude $(CFLAGS) -Werror src/httpcustom.c src/httpcustom_udp.c tests/test_httpcustom_udp.c -lpthread -o $@

build/test_kcp_tunnel: src/httpcustom.c src/httpcustom_udp.c src/kcp_tunnel.c vendor/kcp/ikcp.c tests/test_kcp_tunnel.c include/httpcustom.h include/httpcustom_udp.h include/kcp_tunnel.h vendor/kcp/ikcp.h | build
	$(CC) -Iinclude -Ivendor/kcp $(CFLAGS) -Wno-unused-parameter -Werror src/httpcustom.c src/httpcustom_udp.c src/kcp_tunnel.c vendor/kcp/ikcp.c tests/test_kcp_tunnel.c -lpthread -o $@

build/test_noise_kcp: src/blake2s.c src/httpcustom.c src/httpcustom_udp.c src/kcp_tunnel.c src/noise.c src/noise_kcp.c vendor/kcp/ikcp.c tests/test_noise_kcp.c include/blake2s.h include/httpcustom.h include/httpcustom_udp.h include/kcp_tunnel.h include/noise.h include/noise_kcp.h vendor/kcp/ikcp.h | build
	$(CC) -Iinclude -Ivendor/kcp $(CFLAGS) -Wno-unused-parameter -Werror src/httpcustom.c src/httpcustom_udp.c src/kcp_tunnel.c src/blake2s.c src/noise.c src/noise_kcp.c vendor/kcp/ikcp.c tests/test_noise_kcp.c -lcrypto -lpthread -o $@

build/test_noise: src/blake2s.c src/noise.c tests/test_noise.c include/blake2s.h include/noise.h | build
	$(CC) -Iinclude $(CFLAGS) -Werror src/blake2s.c src/noise.c tests/test_noise.c -lcrypto -lpthread -o $@

build/test_smux: src/smux_v2.c tests/test_smux_v2.c include/smux_v2.h | build
	$(CC) -Iinclude $(CFLAGS) src/smux_v2.c tests/test_smux_v2.c -lpthread -o $@

build/test_smux_session: src/blake2s.c src/httpcustom.c src/httpcustom_udp.c src/kcp_tunnel.c src/noise.c src/noise_kcp.c src/smux_session.c src/smux_v2.c vendor/kcp/ikcp.c tests/test_smux_session.c include/blake2s.h include/httpcustom.h include/httpcustom_udp.h include/kcp_tunnel.h include/noise.h include/noise_kcp.h include/smux_session.h include/smux_v2.h vendor/kcp/ikcp.h | build
	$(CC) -Iinclude -Ivendor/kcp $(CFLAGS) -Wno-unused-parameter -Werror src/httpcustom.c src/httpcustom_udp.c src/kcp_tunnel.c src/blake2s.c src/noise.c src/noise_kcp.c src/smux_session.c src/smux_v2.c vendor/kcp/ikcp.c tests/test_smux_session.c -lcrypto -lpthread -o $@

build/test_kcp: vendor/kcp/ikcp.c vendor/kcp/ikcp.h tests/test_kcp.c | build
	$(CC) $(CPPFLAGS) $(CFLAGS) vendor/kcp/ikcp.c tests/test_kcp.c -o $@

clean:
	rm -rf build
