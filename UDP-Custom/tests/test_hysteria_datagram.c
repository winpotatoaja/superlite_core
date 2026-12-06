#include "udpc_quic_transport.h"

#include <assert.h>
#include <stdio.h>

static void test_datagram_api_rejects_null_client(void)
{
    size_t frames = 99;
    struct udpc_udp_datagram received;
    char error[128];

    assert(udpc_hysteria_send_udp(NULL, "1.1.1.1", 53,
        (const uint8_t *)"x", 1, &frames, error, sizeof(error)) == -1);
    assert(frames == 0);
    assert(error[0] != '\0');

    assert(udpc_hysteria_receive_udp(NULL, 10, &received,
        error, sizeof(error)) == -1);
    assert(error[0] != '\0');
    assert(udpc_hysteria_session_id(NULL) == 0);
}

static void test_receive_requires_output(void)
{
    char error[128];
    assert(udpc_hysteria_receive_udp(NULL, 10, NULL,
        error, sizeof(error)) == -1);
}

int main(void)
{
    test_datagram_api_rejects_null_client();
    test_receive_requires_output();
    puts("PASS: Hysteria UDP DATAGRAM API argument guards");
    return 0;
}
