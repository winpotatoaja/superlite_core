CC ?= cc
CFLAGS ?= -O2 -std=c11 -Wall -Wextra -Wpedantic
CPPFLAGS += -Ivendor/kcp
.PHONY: test clean
all: build/test_httpcustom build/test_kcp

test: all
	./build/test_httpcustom
	./build/test_kcp

build/test_httpcustom: src/httpcustom.c tests/test_httpcustom.c include/httpcustom.h | build
	$(CC) -Iinclude $(CFLAGS) -Werror src/httpcustom.c tests/test_httpcustom.c -o $@
build:
	mkdir -p build
build/test_kcp: vendor/kcp/ikcp.c vendor/kcp/ikcp.h tests/test_kcp.c | build
	$(CC) $(CPPFLAGS) $(CFLAGS) vendor/kcp/ikcp.c tests/test_kcp.c -o $@
clean:
	rm -rf build
