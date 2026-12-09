#include "kcp_tunnel.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
int main(int argc, char **argv) {
    const char message[] = "kcp-over-httpcustom-ns";
    char received[128] = {0};
    char chunk[3];
    size_t offset = 0;
    sd_kcp_tunnel *t;
    ssize_t n;
    assert(argc == 2);
    t = sd_kcp_tunnel_open(argv[1], "ns-ten.duduls.my.id", 0x12345678u);
    assert(t != NULL);
    assert(sd_kcp_tunnel_mtu(t) == 130);
    assert(sd_kcp_tunnel_conv(t) == 0x12345678u);
    n = sd_kcp_tunnel_write(t, message, sizeof(message) - 1, 5000);
    assert(n == (ssize_t)(sizeof(message) - 1));
    while (offset < sizeof(message) - 1) {
        size_t want = sizeof(chunk);
        if (want > sizeof(message) - 1 - offset)
            want = sizeof(message) - 1 - offset;
        n = sd_kcp_tunnel_read(t, chunk, want, 5000);
        assert(n > 0);
        memcpy(received + offset, chunk, (size_t)n);
        offset += (size_t)n;
    }
    assert(memcmp(received, message, sizeof(message) - 1) == 0);
    sd_kcp_tunnel_close(t);
    puts("KCP over HTTP Custom NS C transport loopback: PASS");
    return 0;
}
