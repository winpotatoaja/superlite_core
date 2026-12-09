#ifndef SLOWDNS_SMUX_SESSION_H
#define SLOWDNS_SMUX_SESSION_H
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
typedef struct sd_smux_session sd_smux_session;

/* Version-2 single-stream client session over Noise/KCP/HTTP Custom NS. */
sd_smux_session *sd_smux_session_open(const char *resolver, const char *domain,
                                      const uint8_t server_pubkey[32],
                                      uint32_t kcp_conv);
int sd_smux_session_open_stream(sd_smux_session *session);
ssize_t sd_smux_session_read(sd_smux_session *session, void *buffer,
                             size_t capacity, int timeout_ms);
ssize_t sd_smux_session_write(sd_smux_session *session, const void *buffer,
                              size_t length, int timeout_ms);
int sd_smux_session_close_write(sd_smux_session *session);
uint32_t sd_smux_session_conv(const sd_smux_session *session);
void sd_smux_session_close(sd_smux_session *session);
#endif
