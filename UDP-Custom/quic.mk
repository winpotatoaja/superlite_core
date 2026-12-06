CC ?= cc
PKG_CONFIG ?= pkg-config
CFLAGS ?= -O2 -std=c11 -Wall -Wextra -Wpedantic -Werror
QUIC_PREFIX ?= .build/quic-deps/install
QUIC_PKG_CONFIG_PATH := $(QUIC_PREFIX)/lib/pkgconfig
QUIC_CFLAGS := $(shell PKG_CONFIG_PATH=$(QUIC_PKG_CONFIG_PATH) $(PKG_CONFIG) --cflags gnutls libngtcp2 libngtcp2_crypto_gnutls)
QUIC_LIBS := $(shell PKG_CONFIG_PATH=$(QUIC_PKG_CONFIG_PATH) $(PKG_CONFIG) --libs libngtcp2_crypto_gnutls libngtcp2 gnutls)

.PHONY: test-quic
test-quic:
	mkdir -p .build
	@test -f "$(QUIC_PREFIX)/lib/libngtcp2_crypto_gnutls.so"
	$(CC) -Iinclude $(QUIC_CFLAGS) $(CFLAGS) src/quic_gnutls_tls.c tests/test_quic_gnutls_tls.c $(QUIC_LIBS) -o .build/test_quic_gnutls_tls
	LD_LIBRARY_PATH="$(QUIC_PREFIX)/lib" .build/test_quic_gnutls_tls
