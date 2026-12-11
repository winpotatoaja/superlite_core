#ifndef SLOWDNS_SMUX_SESSION_H
#define SLOWDNS_SMUX_SESSION_H
#include <stddef.h>
#include <stdint.h>
#include <signal.h>
#include <sys/types.h>

typedef struct sd_smux_session sd_smux_session;
typedef struct sd_smux_stream sd_smux_stream;

/* Version-2 multiplexed client session over Noise/KCP/HTTP Custom NS. */
sd_smux_session *sd_smux_session_open(const char *resolver, const char *domain,
                                      const uint8_t server_pubkey[32],
                                      uint32_t kcp_conv);
sd_smux_session *sd_smux_session_open_cancellable_qtype(
    const char *resolver, const char *domain, const uint8_t server_pubkey[32],
    uint32_t kcp_conv, uint16_t qtype, int kcp_window,
    uint64_t handshake_timeout_ms,
    const volatile sig_atomic_t *stop_flag);
sd_smux_session *sd_smux_session_open_cancellable(
    const char *resolver, const char *domain, const uint8_t server_pubkey[32],
    uint32_t kcp_conv, const volatile sig_atomic_t *stop_flag);

/* Client-created streams use odd IDs: 1, 3, 5, ... */
sd_smux_stream *sd_smux_session_open_stream_ex(sd_smux_session *session);

/* Accepts server-created streams, which use even IDs: 2, 4, 6, ...
 * timeout_ms: -1 waits forever, 0 polls, positive values are milliseconds.
 */
sd_smux_stream *sd_smux_session_accept_stream(sd_smux_session *session,
                                             int timeout_ms);

uint32_t sd_smux_stream_id(const sd_smux_stream *stream);
ssize_t sd_smux_stream_read(sd_smux_stream *stream, void *buffer,
                            size_t capacity, int timeout_ms);
ssize_t sd_smux_stream_write(sd_smux_stream *stream, const void *buffer,
                             size_t length, int timeout_ms);
int sd_smux_stream_close_write(sd_smux_stream *stream);
/* Wakes pending stream I/O; call abort after all I/O workers have stopped. */
int sd_smux_stream_cancel(sd_smux_stream *stream);
/* Releases a stream after local FIN, peer FIN, and all received data are drained. */
int sd_smux_stream_close(sd_smux_stream *stream);
/* Force-closes and releases a stream after its local I/O workers have stopped. */
int sd_smux_stream_abort(sd_smux_stream *stream);

/* Compatibility wrappers for the original single-stream API. */
int sd_smux_session_open_stream(sd_smux_session *session);
ssize_t sd_smux_session_read(sd_smux_session *session, void *buffer,
                             size_t capacity, int timeout_ms);
ssize_t sd_smux_session_write(sd_smux_session *session, const void *buffer,
                              size_t length, int timeout_ms);
int sd_smux_session_close_write(sd_smux_session *session);

int sd_smux_session_is_closed(sd_smux_session *session);
/* Stops transport I/O and wakes stream operations without freeing session state. */
void sd_smux_session_shutdown(sd_smux_session *session);
uint32_t sd_smux_session_conv(const sd_smux_session *session);
void sd_smux_session_close(sd_smux_session *session);
#endif
