#include "udpc_quic_transport.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_required_configuration(void)
{
    struct udpc_quic_handshake_config config;
    struct udpc_quic_handshake_result result;
    char error[256];

    memset(&config, 0, sizeof(config));
    assert(udpc_quic_handshake_run(&config, &result, error, sizeof(error)) == -1);
    assert(strstr(error, "server host") != NULL);
}

int main(void)
{
    test_required_configuration();
    puts("PASS: QUIC transport rejects missing server configuration");
    return 0;
}
