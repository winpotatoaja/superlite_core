CC ?= cc
AR ?= ar
CPPFLAGS ?= -Iinclude
CFLAGS ?= -O2 -std=c11 -Wall -Wextra -Wpedantic -Werror
LDLIBS ?= -lcrypto

BUILD_DIR := build
LIB := $(BUILD_DIR)/libudpcprotocol.a
TEST := $(BUILD_DIR)/test_protocol
OBJS := $(BUILD_DIR)/wire.o $(BUILD_DIR)/udp_frag.o $(BUILD_DIR)/xplus_ports.o

.PHONY: all test clean
all: $(LIB) $(TEST)

$(BUILD_DIR):
	mkdir -p $@

$(BUILD_DIR)/%.o: src/%.c include/udpc_protocol.h | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

$(LIB): $(OBJS)
	$(AR) rcs $@ $^

$(TEST): tests/test_protocol.c $(LIB)
	$(CC) $(CPPFLAGS) $(CFLAGS) $< $(LIB) $(LDLIBS) -o $@

test: $(TEST)
	./$(TEST)

clean:
	rm -rf $(BUILD_DIR)
