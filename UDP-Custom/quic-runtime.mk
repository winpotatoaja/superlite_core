CC ?= cc
PKG_CONFIG ?= pkg-config
CFLAGS ?= -O2 -std=c11 -Wall -Wextra -Wpedantic -Werror
QUIC_PREFIX ?= .build/quic-deps/install
QUIC_PKG_CONFIG_PATH := $(QUIC_PREFIX)/lib/pkgconfig
QUIC_CFLAGS := $(shell PKG_CONFIG_PATH=$(QUIC_PKG_CONFIG_PATH) $(PKG_CONFIG) --cflags gnutls libngtcp2 libngtcp2_crypto_gnutls)
QUIC_LIBS := $(shell PKG_CONFIG_PATH=$(QUIC_PKG_CONFIG_PATH) $(PKG_CONFIG) --libs libngtcp2_crypto_gnutls libngtcp2 gnutls)
QUIC_RPATH := -Wl,-rpath,'$$ORIGIN/quic-deps/install/lib'
PROTOCOL_SOURCES := src/wire.c src/udp_frag.c src/xplus_ports.c
QUIC_SOURCES := src/quic_gnutls_tls.c src/quic_transport.c src/socks5.c

.PHONY: test-quic-transport build-hysteria-udp-echo build-raw-udp-echo-server build-hysteria-socks5 test-hysteria-client test-hysteria-datagram test-socks5

test-quic-transport:
	mkdir -p .build
	$(CC) -Iinclude $(QUIC_CFLAGS) $(CFLAGS) $(PROTOCOL_SOURCES) $(QUIC_SOURCES) tests/test_quic_transport.c -lcrypto $(QUIC_LIBS) $(QUIC_RPATH) -o .build/test_quic_transport
	.build/test_quic_transport

test-hysteria-client:
	mkdir -p .build
	$(CC) -Iinclude $(QUIC_CFLAGS) $(CFLAGS) $(PROTOCOL_SOURCES) $(QUIC_SOURCES) tests/test_hysteria_client.c -lcrypto $(QUIC_LIBS) $(QUIC_RPATH) -o .build/test_hysteria_client
	.build/test_hysteria_client

test-hysteria-datagram:
	mkdir -p .build
	$(CC) -Iinclude $(QUIC_CFLAGS) $(CFLAGS) $(PROTOCOL_SOURCES) $(QUIC_SOURCES) tests/test_hysteria_datagram.c -lcrypto $(QUIC_LIBS) $(QUIC_RPATH) -o .build/test_hysteria_datagram
	.build/test_hysteria_datagram

test-socks5:
	mkdir -p .build
	$(CC) -Iinclude $(QUIC_CFLAGS) $(CFLAGS) $(PROTOCOL_SOURCES) $(QUIC_SOURCES) tests/test_socks5.c -lcrypto $(QUIC_LIBS) $(QUIC_RPATH) -o .build/test_socks5
	.build/test_socks5

build-hysteria-socks5:
	mkdir -p .build
	$(CC) -Iinclude $(QUIC_CFLAGS) $(CFLAGS) $(PROTOCOL_SOURCES) $(QUIC_SOURCES) cmd/udpc-hysteria-socks5/main.c -lcrypto $(QUIC_LIBS) $(QUIC_RPATH) -o .build/udpc-hysteria-socks5

build-hysteria-udp-echo:
	mkdir -p .build
	$(CC) -Iinclude $(QUIC_CFLAGS) $(CFLAGS) $(PROTOCOL_SOURCES) $(QUIC_SOURCES) cmd/udpc-hysteria-udp-echo/main.c -lcrypto $(QUIC_LIBS) $(QUIC_RPATH) -o .build/udpc-hysteria-udp-echo

build-raw-udp-echo-server:
	mkdir -p .build
	$(CC) $(CFLAGS) cmd/udpc-raw-udp-echo-server/main.c -o .build/udpc-raw-udp-echo-server
