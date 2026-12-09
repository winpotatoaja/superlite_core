#ifndef SLOWDNS_KCP_TUNNEL_H
#define SLOWDNS_KCP_TUNNEL_H
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

typedef struct sd_kcp_tunnel sd_kcp_tunnel;

/*
 * Open an HTTP Custom DNS transport and configure native KCP:
 * MTU from domain, 512/512 windows, nodelay=1/20ms/fastresend=2/nocwnd,
 * stream mode and immediate ACK flush. conv must be nonzero.
 */
sd_kcp_tunnel *sd_kcp_tunnel_open_qtype(const char *resolver,
                                        const char *domain, uint32_t conv,
                                        uint16_t qtype, int kcp_window);
/* Compatibility wrapper: opens the fixed NS transport. */
sd_kcp_tunnel *sd_kcp_tunnel_open(const char *resolver, const char *domain,
                                  uint32_t conv);
/* Return bytes written, or -1 on error. timeout_ms < 0 means no deadline. */
ssize_t sd_kcp_tunnel_write(sd_kcp_tunnel *tunnel, const void *data,
                            size_t len, int timeout_ms);
/* Return bytes read, 0 on timeout, or -1 on error/closed. */
ssize_t sd_kcp_tunnel_read(sd_kcp_tunnel *tunnel, void *data,
                           size_t capacity, int timeout_ms);
uint32_t sd_kcp_tunnel_conv(const sd_kcp_tunnel *tunnel);
int sd_kcp_tunnel_mtu(const sd_kcp_tunnel *tunnel);
void sd_kcp_tunnel_shutdown(sd_kcp_tunnel *tunnel);
void sd_kcp_tunnel_close(sd_kcp_tunnel *tunnel);
#endif
