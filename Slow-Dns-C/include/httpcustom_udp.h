#ifndef SLOWDNS_HTTP_CUSTOM_UDP_H
#define SLOWDNS_HTTP_CUSTOM_UDP_H

#include <stddef.h>
#include <stdint.h>

typedef struct sd_hc_dns sd_hc_dns;

/* Open UDP HTTP Custom transport. qtype=0 enables AUTO selection. */
sd_hc_dns *sd_hc_dns_open_qtype(const char *resolver, const char *domain,
                                uint16_t qtype, uint32_t kcp_conv);
/* Compatibility wrapper: opens a fixed NS transport. */
sd_hc_dns *sd_hc_dns_open(const char *resolver, const char *domain);
int sd_hc_dns_send(sd_hc_dns *dns, const uint8_t *packet, size_t packet_len);
/* Return 1 for a KCP datagram, 0 on timeout, and -1 on error. */
int sd_hc_dns_recv(sd_hc_dns *dns, uint8_t *packet, size_t packet_cap,
                   size_t *packet_len, int timeout_ms);
int sd_hc_dns_client_id(const sd_hc_dns *dns, uint8_t out[8]);
/* Returns the active carrier; AUTO changes to the detected carrier on lock. */
uint16_t sd_hc_dns_selected_qtype(sd_hc_dns *dns);
void sd_hc_dns_close(sd_hc_dns *dns);

#endif
