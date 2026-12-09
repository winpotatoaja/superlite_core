#include "noise_kcp.h"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int read_exact(sd_noise_kcp *conn, uint8_t *buf, size_t need) {
    size_t off = 0;
    while (off < need) {
        size_t n = 0;
        if (sd_noise_kcp_read(conn, buf + off, need - off, &n) != 0 || n == 0) return -1;
        off += n;
    }
    return 0;
}
static int unhex(const char *s, uint8_t out[32]) {
    size_t i;
    if (strlen(s) != 64) return -1;
    for (i = 0; i < 32; ++i) { unsigned v; if (sscanf(s + 2 * i, "%2x", &v) != 1) return -1; out[i] = (uint8_t)v; }
    return 0;
}
int main(int argc, char **argv) {
    uint8_t pubkey[32], buf[64];
    sd_noise_kcp *conn;
    assert(argc == 3);
    assert(unhex(argv[2], pubkey) == 0);
    conn = sd_noise_kcp_open(argv[1], "ns-ten.duduls.my.id", pubkey, 0x12345678u);
    assert(conn != NULL);
    assert(sd_noise_kcp_conv(conn) == 0x12345678u);
    assert(read_exact(conn, buf, sizeof("server-ready") - 1) == 0);
    assert(memcmp(buf, "server-ready", sizeof("server-ready") - 1) == 0);
    assert(sd_noise_kcp_write(conn, "client-hello", sizeof("client-hello") - 1) == 0);
    assert(read_exact(conn, buf, sizeof("server-done") - 1) == 0);
    assert(memcmp(buf, "server-done", sizeof("server-done") - 1) == 0);
    assert(sd_noise_kcp_write(conn, "client-ack", sizeof("client-ack") - 1) == 0);
    assert(read_exact(conn, buf, sizeof("server-final") - 1) == 0);
    assert(memcmp(buf, "server-final", sizeof("server-final") - 1) == 0);
    assert(sd_noise_kcp_write(conn, "client-final-ack",
                              sizeof("client-final-ack") - 1) == 0);
    sd_noise_kcp_close(conn);
    puts("Noise NK over KCP over HTTP Custom NS C/Go interoperability: PASS");
    return 0;
}
