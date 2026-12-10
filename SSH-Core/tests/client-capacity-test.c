#include "../client_capacity.h"

#include <stdio.h>
#include <stdint.h>

#define MIB (1024ULL * 1024ULL)
#define GIB (1024ULL * MIB)
#define TEST_NOFILE 65536ULL

static int check_capacity(const char *label, uint64_t ram, uint64_t nofile,
                          uint32_t expected) {
    uint32_t actual = ssh_core_client_capacity_from_resources(ram, nofile);
    if (actual != expected) {
        fprintf(stderr, "FAIL: %s expected=%u actual=%u\n",
                label, expected, actual);
        return 1;
    }
    printf("PASS: %s -> %u clients\n", label, actual);
    return 0;
}

static int check_nofile(const char *label, uint64_t nofile,
                        uint32_t expected) {
    uint32_t actual = ssh_core_client_capacity_by_nofile(nofile);
    if (actual != expected) {
        fprintf(stderr, "FAIL: %s expected=%u actual=%u\n",
                label, expected, actual);
        return 1;
    }
    printf("PASS: %s -> %u clients\n", label, actual);
    return 0;
}

static int check_fallback(const char *label, uint64_t nofile,
                          uint32_t expected) {
    uint32_t actual = ssh_core_client_capacity_fallback(nofile);
    if (actual != expected) {
        fprintf(stderr, "FAIL: %s expected=%u actual=%u\n",
                label, expected, actual);
        return 1;
    }
    printf("PASS: %s -> %u clients\n", label, actual);
    return 0;
}

int main(void) {
    int failed = 0;

    /* 30% RAM budget / 288 KiB of relay buffers per client. */
    failed |= check_capacity("128 MB-class device (120 MiB MemTotal)",
                             120ULL * MIB, TEST_NOFILE, 128U);
    failed |= check_capacity("128 MiB RAM", 128ULL * MIB, TEST_NOFILE, 136U);
    failed |= check_capacity("242.5 MiB RAM", 242ULL * MIB + MIB / 2U,
                             TEST_NOFILE, 258U);
    failed |= check_capacity("512 MiB RAM", 512ULL * MIB, TEST_NOFILE, 546U);
    failed |= check_capacity("1 GiB RAM hard ceiling", GIB, TEST_NOFILE, 1024U);
    failed |= check_capacity("2 GiB RAM hard ceiling", 2ULL * GIB,
                             TEST_NOFILE, 1024U);

    /* Leave 32 descriptors for SSH, epoll, logs, and other process FDs. */
    failed |= check_capacity("NOFILE=1024 clamp", 2ULL * GIB, 1024ULL, 992U);
    failed |= check_capacity("NOFILE=128 clamp", 2ULL * GIB, 128ULL, 96U);
    failed |= check_nofile("unlimited NOFILE hard ceiling", UINT64_MAX, 1024U);

    /* RAM detection failure must fall back to 256, subject to the FD ceiling. */
    failed |= check_fallback("RAM detection failure default", TEST_NOFILE, 256U);
    failed |= check_fallback("fallback respects NOFILE=200", 200ULL, 168U);
    failed |= check_fallback("fallback respects very low NOFILE", 32ULL, 1U);

    /* A tiny/invalid memory budget must still produce a safe nonzero limit. */
    failed |= check_capacity("minimum nonzero capacity", MIB, TEST_NOFILE, 1U);

    if (failed) return 1;
    puts("PASS: all RAM and file-descriptor capacity calculations");
    return 0;
}
