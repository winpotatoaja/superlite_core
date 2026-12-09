#include "smux_session.h"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int unhex(const char *s, uint8_t out[32]) {
    size_t i;
    if (strlen(s) != 64) return -1;
    for (i = 0; i < 32; ++i) {
        unsigned value;
        if (sscanf(s + 2 * i, "%2x", &value) != 1) return -1;
        out[i] = (uint8_t)value;
    }
    return 0;
}

int main(int argc, char **argv) {
    uint8_t pubkey[32], buffer[128];
    sd_smux_session *session;
    ssize_t n;
    assert(argc == 3);
    assert(unhex(argv[2], pubkey) == 0);
    session = sd_smux_session_open(argv[1], "ns-ten.duduls.my.id",
                                   pubkey, 0x12345678u);
    assert(session != NULL);
    assert(sd_smux_session_conv(session) == 0x12345678u);
    assert(sd_smux_session_open_stream(session) == 0);

    n = sd_smux_session_write(session, "client-hello", 12, 5000);
    assert(n == 12);
    n = sd_smux_session_read(session, buffer, sizeof(buffer), 5000);
    assert(n == 5 && memcmp(buffer, "reply", 5) == 0);
    n = sd_smux_session_write(session, "client-ack", 10, 5000);
    assert(n == 10);
    n = sd_smux_session_read(session, buffer, sizeof(buffer), 5000);
    assert(n == 12 && memcmp(buffer, "server-final", 12) == 0);
    n = sd_smux_session_read(session, buffer, sizeof(buffer), 5000);
    assert(n == 0);
    assert(sd_smux_session_close_write(session) == 0);
    sd_smux_session_close(session);
    puts("smux v2 single-stream session over Noise/KCP/HTTP Custom NS C/Go: PASS");
    return 0;
}
