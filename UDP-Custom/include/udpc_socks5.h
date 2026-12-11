#ifndef UDPC_SOCKS5_H
#define UDPC_SOCKS5_H
#include <stddef.h>
#include <stdint.h>
#include <signal.h>
#include "udpc_quic_transport.h"
#ifdef __cplusplus
extern "C" {
#endif
struct udpc_socks5_udp_packet { char host[256]; uint16_t port; const uint8_t *payload; size_t payload_len; };
int udpc_socks5_parse_udp(const uint8_t *packet, size_t packet_len, struct udpc_socks5_udp_packet *result);
int udpc_socks5_encode_udp(const char *host, uint16_t port, const uint8_t *payload, size_t payload_len, uint8_t *out, size_t out_cap, size_t *out_len);
int udpc_socks5_serve(struct udpc_hysteria_client *client, const char *listen_address, volatile sig_atomic_t *stop_flag, char *error, size_t error_cap);
#ifdef __cplusplus
}
#endif
#endif
