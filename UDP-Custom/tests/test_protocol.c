#include "udpc_protocol.h"

#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void test_client_hello(void)
{
    static const uint8_t user[] = "alice";
    static const uint8_t auth[] = "secret";
    uint8_t out[64];
    size_t n = 0;
    struct udpc_client_hello h = {1000, 2000, user, 5, auth, 6};
    assert(udpc_encode_client_hello(&h, out, sizeof(out), &n) == 0);
    assert(n == 32 && out[0] == 3);
    assert(out[1] == 0 && out[8] == 0xe8);
    assert(out[17] == 0 && out[18] == 5);
    assert(out[19] == 0 && out[20] == 6);
    assert(memcmp(out + 21, user, 5) == 0);
    assert(memcmp(out + 26, auth, 6) == 0);
    assert(udpc_encode_client_hello(&h, out, 10, &n) == -1 && errno == ENOSPC);
}

static void test_server_hello(void)
{
    uint8_t in[22] = {1};
    struct udpc_server_hello h;
    in[17] = 0; in[18] = 3;
    memcpy(in + 19, "ok!", 3);
    assert(udpc_decode_server_hello(in, sizeof(in), &h) == 0);
    assert(h.accepted == 1 && h.message_len == 3 && memcmp(h.message, "ok!", 3) == 0);
    assert(udpc_decode_server_hello(in, sizeof(in) - 1, &h) == -1);
}

static void test_udp_association(void)
{
    uint8_t request[5];
    uint8_t response[10] = {1, 0x12, 0x34, 0x56, 0x78, 0, 3, 'y', 'e', 's'};
    struct udpc_udp_association_response r;
    assert(udpc_encode_udp_association_request(request) == 5);
    assert(request[0] == 1 && request[1] == 0 && request[4] == 0);
    assert(udpc_decode_udp_association_response(response, sizeof(response), &r) == 0);
    assert(r.accepted == 1 && r.session_id == 0x12345678 && r.message_len == 3);
}

static void test_udp_datagram_and_fragments(void)
{
    static const uint8_t host[] = "dns.example";
    uint8_t payload[1000], encoded[1200];
    struct udpc_udp_datagram in = {7, host, sizeof(host)-1, 53, 0, 0, 1, payload, sizeof(payload)};
    struct udpc_udp_datagram decoded, fragments[8], complete;
    struct udpc_defragger *d;
    size_t encoded_len, count, i;
    int ready = 0;
    for (i = 0; i < sizeof(payload); i++) payload[i] = (uint8_t)(i & 0xff);
    assert(udpc_encode_udp_datagram(&in, encoded, sizeof(encoded), &encoded_len) == 0);
    assert(udpc_decode_udp_datagram(encoded, encoded_len, &decoded) == 0);
    assert(decoded.session_id == in.session_id && decoded.port == 53 && decoded.data_len == sizeof(payload));
    assert(memcmp(decoded.data, payload, sizeof(payload)) == 0);

    assert(udpc_fragment_udp_datagram(&in, 300, fragments, 8, &count) == 0);
    assert(count > 1 && count <= 8);
    d = udpc_defragger_new();
    assert(d != NULL);
    for (i = count; i > 0; i--) {
        assert(udpc_defragger_feed(d, &fragments[i-1], 1000 + i, &complete, &ready) == 0);
    }
    assert(ready == 1 && complete.data_len == sizeof(payload));
    assert(memcmp(complete.data, payload, sizeof(payload)) == 0);
    assert(complete.fragments == 1 && complete.fragment == 0);
    udpc_udp_datagram_free(&complete);
    udpc_defragger_free(d);
}

static void test_xplus(void)
{
    static const uint8_t input[] = {0x40, 0x01, 0x02, 0x03, 0xde, 0xad, 0xbe, 0xef};
    static const uint8_t golden[] = {0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
        0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,0xdf,0xfd,0x1e,0x4d,0x25,0xc2,0xb9,0x6c};
    uint8_t *wrapped = NULL, *plain = NULL;
    size_t wrapped_len = 0, plain_len = 0;
    assert(udpc_xplus_open(golden, sizeof(golden), &plain, &plain_len) == 0);
    assert(plain_len == sizeof(input) && memcmp(plain, input, sizeof(input)) == 0);
    free(plain); plain = NULL;
    assert(udpc_xplus_seal(input, sizeof(input), &wrapped, &wrapped_len) == 0);
    assert(wrapped_len == UDPC_XPLUS_SALT_SIZE + sizeof(input));
    assert(udpc_xplus_open(wrapped, wrapped_len, &plain, &plain_len) == 0);
    assert(plain_len == sizeof(input) && memcmp(plain, input, sizeof(input)) == 0);
    free(wrapped); free(plain);
}

static void test_ports(void)
{
    uint16_t *ports = NULL, port;
    size_t count = 0;
    struct udpc_port_hopper h;
    assert(udpc_parse_port_spec("53, 80, 443-445", &ports, &count) == 0);
    assert(count == 5 && ports[0] == 53 && ports[4] == 445);
    udpc_port_hopper_init(&h, ports, count, 3);
    assert(udpc_port_hopper_next(&h, &port) == 0 && port == 444);
    assert(udpc_port_hopper_next(&h, &port) == 0 && port == 445);
    assert(udpc_port_hopper_next(&h, &port) == 0 && port == 53);
    udpc_port_hopper_destroy(&h);
    assert(udpc_parse_port_spec("0-10", &ports, &count) == -1);
    assert(udpc_parse_port_spec("1,,2", &ports, &count) == -1);
    assert(udpc_parse_port_spec("1,   ", &ports, &count) == -1);
}

static void test_tcp_request(void)
{
    uint8_t out[64];
    size_t n = 0;
    struct udpc_tcp_response response;
    uint8_t response_wire[9] = {1, 0, 0, 0, 0, 0, 2, 'o', 'k'};
    assert(udpc_encode_tcp_request((const uint8_t *)"example.com", 11, 443, out, sizeof(out), &n) == 0);
    assert(n == 16 && out[0] == 0 && out[1] == 0 && out[2] == 11);
    assert(memcmp(out + 3, "example.com", 11) == 0);
    assert(out[14] == 1 && out[15] == 0xbb);
    assert(udpc_decode_tcp_response(response_wire, sizeof(response_wire), &response) == 0);
    assert(response.accepted == 1 && response.message_len == 2 && memcmp(response.message, "ok", 2) == 0);
}

int main(void)
{
    test_client_hello();
    test_server_hello();
    test_udp_association();
    test_udp_datagram_and_fragments();
    test_xplus();
    test_ports();
    test_tcp_request();
    puts("PASS: C protocol codec, fragmentation, XPlus, and port-hopping tests");
    return 0;
}
