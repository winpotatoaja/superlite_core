#ifndef SLOWDNS_HTTP_CUSTOM_UDP_H
#define SLOWDNS_HTTP_CUSTOM_UDP_H
#include <stddef.h>
#include <stdint.h>

typedef struct sd_hc_dns sd_hc_dns;

/* Resolver is IPv4 host[:port]; port defaults to 53. QTYPE NS is used. */
sd_hc_dns *sd_hc_dns_open(const char *resolver, const char *domain);
/* Send one KCP datagram, or an empty HTTP Custom E8 polling query. */
int sd_hc_dns_send(sd_hc_dns *dns, const uint8_t *packet, size_t packet_len);
/* Return 1 for a KCP datagram, 0 on timeout, and -1 on error. */
int sd_hc_dns_recv(sd_hc_dns *dns, uint8_t *packet, size_t packet_cap,
                   size_t *packet_len, int timeout_ms);
/* Return the ClientID chosen for this DNS transport. */
int sd_hc_dns_client_id(const sd_hc_dns *dns, uint8_t out[8]);
void sd_hc_dns_close(sd_hc_dns *dns);
#endif
