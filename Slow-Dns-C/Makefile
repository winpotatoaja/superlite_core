CC ?= cc
CFLAGS ?= -O2 -std=c11 -Wall -Wextra -Wpedantic
CPPFLAGS += -Ivendor/kcp
.PHONY: test clean
test: build/test_kcp
	./build/test_kcp
build:
	mkdir -p build
build/test_kcp: vendor/kcp/ikcp.c vendor/kcp/ikcp.h tests/test_kcp.c | build
	$(CC) $(CPPFLAGS) $(CFLAGS) vendor/kcp/ikcp.c tests/test_kcp.c -o $@
clean:
	rm -rf build
