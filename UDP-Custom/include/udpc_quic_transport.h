#ifndef UDPC_QUIC_TRANSPORT_H
#define UDPC_QUIC_TRANSPORT_H
#include <stddef.h>
#include <stdint.h>
#include <signal.h>
#include "udpc_protocol.h"
#ifdef __cplusplus
extern "C" {
#endif
struct udpc_quic_handshake_config {
    const char *server_host;
    const char *port_spec;
    const char *server_name;
    int allow_insecure;
    unsigned int timeout_ms;
    /* Optional process shutdown flag checked by blocking startup waits. */
    const volatile sig_atomic_t *stop_flag;
};
struct udpc_quic_handshake_result {
    uint64_t tx_packets;
    uint64_t rx_packets;
    uint64_t rx_quic_packets;
    unsigned int elapsed_ms;
};
int udpc_quic_handshake_run(const struct udpc_quic_handshake_config *config,
                            struct udpc_quic_handshake_result *result,
                            char *error, size_t error_cap);

struct udpc_hysteria_transport_stats {
    uint64_t tx_packets;
    uint64_t rx_packets;
    uint64_t quic_rx_packets;
    uint64_t datagrams_received;
    uint64_t datagrams_accepted;
    uint64_t datagrams_tx_congestion_dropped;
    uint64_t datagram_callbacks;
    uint64_t datagrams_oversize_dropped;
    uint64_t datagrams_queue_dropped;
    uint64_t datagrams_decode_failed;
    uint64_t datagrams_session_mismatch;
    uint64_t datagram_fragments_fed;
    uint64_t datagram_messages_reassembled;
    size_t last_callback_datagram_len;
    size_t max_callback_datagram_len;
    uint64_t rx_discard_packets;
    uint64_t rx_error_packets;
    uint64_t rx_xplus_error_packets;
    uint64_t rx_truncated_packets;
    size_t last_rx_wrapped_len;
    size_t max_rx_wrapped_len;
    size_t last_rx_quic_payload_len;
    size_t max_rx_quic_payload_len;
    uint64_t local_max_datagram_frame_size;
    uint64_t peer_max_datagram_frame_size;
    size_t last_datagram_wire_len;
    size_t last_quic_packet_len;
    size_t last_xplus_packet_len;
    /* ngtcp2 v1 connection recovery statistics; time values are nanoseconds. */
    uint64_t latest_rtt_ns;
    uint64_t min_rtt_ns;
    uint64_t smoothed_rtt_ns;
    uint64_t rttvar_ns;
    uint64_t cwnd_bytes;
    uint64_t ssthresh_bytes;
    uint64_t bytes_in_flight;
    uint64_t pto_ns;
    /* Cumulative packets with STREAM frames declared lost on active streams;
     * may include spurious loss reports and is not an exact retransmission count. */
    uint64_t stream_loss_packets;
    uint64_t active_tcp_streams;
    /* Download stream byte counters: QUIC callback vs. application read. */
    uint64_t tcp_stream_rx_bytes;
    uint64_t tcp_stream_rx_callbacks;
    uint64_t tcp_stream_app_read_bytes;
    uint64_t tcp_stream_abandoned_rx_bytes;
    uint64_t tcp_stream_buffered_bytes;
    uint64_t tcp_stream_buffered_peak_bytes;
};

struct udpc_hysteria_client;
struct udpc_hysteria_udp_session;
struct udpc_hysteria_tcp_stream;
struct udpc_hysteria_config {
    struct udpc_quic_handshake_config transport;
    const char *username;
    const char *password;
    uint64_t send_bps;
    uint64_t recv_bps;
    /* Optional Hysteria UDP wire-size cap; 0 uses the conservative default. */
    size_t max_udp_datagram_wire_size;
    /* TCP receive flow-control window per stream, MiB; 0 selects 16 MiB. */
    unsigned int receive_window_mib;
    /* TCP connection-level receive window in MiB; 0 selects 40 MiB. */
    unsigned int connection_receive_window_mib;
    /* Local QUIC idle timeout in seconds; 0 selects 30 seconds. */
    unsigned int udp_idle_timeout_sec;
    /* Disable QUIC path MTU discovery and use a conservative 1200-byte TX cap. */
    int disable_pmtud;
};
struct udpc_hysteria_result {
    uint32_t session_id;
    uint64_t client_send_bps;
    uint64_t client_recv_bps;
    uint64_t server_send_bps;
    uint64_t server_recv_bps;
    uint64_t tx_packets;
    uint64_t rx_packets;
    unsigned int elapsed_ms;
};
int udpc_hysteria_connect(const struct udpc_hysteria_config *config,
                          struct udpc_hysteria_client **client_out,
                          struct udpc_hysteria_result *result,
                          char *error, size_t error_cap);
void udpc_hysteria_close(struct udpc_hysteria_client *client);
uint32_t udpc_hysteria_session_id(const struct udpc_hysteria_client *client);
/* Start an additional UDP association without waiting for peer I/O. */
int udpc_hysteria_udp_session_open_start(
    struct udpc_hysteria_client *client,
    struct udpc_hysteria_udp_session **session_out,
    char *error, size_t error_cap);
/* Advance open: 1=ready, 0=pending, -1=failed. */
int udpc_hysteria_udp_session_open_progress(
    struct udpc_hysteria_udp_session *session,
    char *error, size_t error_cap);
/* Blocking compatibility wrapper for tests and standalone callers. */
int udpc_hysteria_udp_session_open(
    struct udpc_hysteria_client *client,
    struct udpc_hysteria_udp_session **session_out,
    char *error, size_t error_cap);
/* Close one UDP session without affecting other sessions on the QUIC connection. */
void udpc_hysteria_udp_session_close(struct udpc_hysteria_udp_session *session);
uint32_t udpc_hysteria_udp_session_id(
    const struct udpc_hysteria_udp_session *session);
void udpc_hysteria_get_transport_stats(
    const struct udpc_hysteria_client *client,
    struct udpc_hysteria_transport_stats *stats);

/* File descriptor used by the QUIC UDP transport; owned by the client. */
int udpc_hysteria_get_poll_fd(const struct udpc_hysteria_client *client);
/* Return the next bounded SOCKS poll timeout (0-10 ms) from QUIC expiry. */
int udpc_hysteria_next_timeout_ms(
    const struct udpc_hysteria_client *client);
/* True when the QUIC UDP socket should be polled for POLLOUT. */
int udpc_hysteria_wants_write(
    const struct udpc_hysteria_client *client);
/* True while a QUIC packet is waiting in the outbound socket queue. */
int udpc_hysteria_output_pending(
    const struct udpc_hysteria_client *client);
/* Advance QUIC timers and receive events; timeout_ms=0 is nonblocking. */
int udpc_hysteria_poll(struct udpc_hysteria_client *client,
                       unsigned int timeout_ms,
                       char *error, size_t error_cap);
/* Flush buffered QUIC output without receiving or advancing timers. */
int udpc_hysteria_flush(struct udpc_hysteria_client *client,
                        char *error, size_t error_cap);
/* Query whether an association has queued inbound datagrams. */
int udpc_hysteria_udp_session_has_pending(
    const struct udpc_hysteria_udp_session *session);
/* Send a UDP payload through the default authenticated association.
 * Congestion-blocked DATAGRAM frames are dropped rather than blocking the caller. */
int udpc_hysteria_send_udp(struct udpc_hysteria_client *client,
                           const char *host, uint16_t port,
                           const uint8_t *payload, size_t payload_len,
                           size_t *frames_queued,
                           char *error, size_t error_cap);
/* Submit a UDP payload through a selected local SOCKS5 association without
 * waiting for congestion control; frames_queued reports accepted QUIC frames. */
int udpc_hysteria_udp_session_send(
    struct udpc_hysteria_udp_session *session,
    const char *host, uint16_t port,
    const uint8_t *payload, size_t payload_len,
    size_t *frames_queued, char *error, size_t error_cap);
/* Caller owns returned host/data and releases them with udpc_udp_datagram_free. */
int udpc_hysteria_receive_udp(struct udpc_hysteria_client *client,
                              unsigned int timeout_ms,
                              struct udpc_udp_datagram *result,
                              char *error, size_t error_cap);
/* Nonblocking: 1=complete datagram, 0=none queued, -1=error. */
int udpc_hysteria_receive_udp_available(
    struct udpc_hysteria_client *client,
    struct udpc_udp_datagram *result,
    char *error, size_t error_cap);
/* Nonblocking receive for one association; leaves other session packets queued. */
int udpc_hysteria_udp_session_receive_available(
    struct udpc_hysteria_udp_session *session,
    struct udpc_udp_datagram *result,
    char *error, size_t error_cap);

/* Start a native TCP forwarding stream without waiting for the peer response. */
int udpc_hysteria_tcp_open_start(struct udpc_hysteria_client *client,
                                 const char *host, uint16_t port,
                                 struct udpc_hysteria_tcp_stream **stream_out,
                                 char *error, size_t error_cap);
/* Advance an asynchronous open: 1=ready, 0=pending, -1=failed. */
int udpc_hysteria_tcp_open_progress(
    struct udpc_hysteria_tcp_stream *stream,
    char *error, size_t error_cap);
/* Open one native Hysteria bidirectional TCP forwarding stream (blocking). */
int udpc_hysteria_tcp_open(struct udpc_hysteria_client *client,
                           const char *host, uint16_t port,
                           struct udpc_hysteria_tcp_stream **stream_out,
                           char *error, size_t error_cap);
/* Available bounded application send-queue capacity; zero means backpressure. */
size_t udpc_hysteria_tcp_write_capacity(
    const struct udpc_hysteria_tcp_stream *stream);
/* True when this stream's QUIC write direction is permanently closed. */
int udpc_hysteria_tcp_write_stopped(
    const struct udpc_hysteria_tcp_stream *stream);
/* Queue application bytes without pumping QUIC or waiting for flow control. */
int udpc_hysteria_tcp_write_queue(
    struct udpc_hysteria_tcp_stream *stream,
    const uint8_t *data, size_t data_len,
    char *error, size_t error_cap);
/* Advance at most one QUIC STREAM packet: 1=progress, 0=blocked/idle, -1=error. */
int udpc_hysteria_tcp_write_progress(
    struct udpc_hysteria_tcp_stream *stream,
    char *error, size_t error_cap);
/* Request asynchronous FIN; write_progress transmits it after queued data. */
int udpc_hysteria_tcp_close_write_start(
    struct udpc_hysteria_tcp_stream *stream,
    char *error, size_t error_cap);
/* Blocking compatibility write; send buffers remain alive until QUIC ACKs them. */
int udpc_hysteria_tcp_write(struct udpc_hysteria_tcp_stream *stream,
                            const uint8_t *data, size_t data_len,
                            char *error, size_t error_cap);
/* Send FIN on the write side while leaving the receive side open. */
int udpc_hysteria_tcp_close_write(struct udpc_hysteria_tcp_stream *stream,
                                  char *error, size_t error_cap);
/* Read available bytes. eof is set when the peer has closed its write side. */
int udpc_hysteria_tcp_read(struct udpc_hysteria_tcp_stream *stream,
                           unsigned int timeout_ms,
                           uint8_t *buffer, size_t buffer_cap,
                           size_t *received, int *eof,
                           char *error, size_t error_cap);
/* Nonblocking receive from data already delivered by QUIC. */
int udpc_hysteria_tcp_read_available(
    struct udpc_hysteria_tcp_stream *stream,
    uint8_t *buffer, size_t buffer_cap,
    size_t *received, int *eof,
    char *error, size_t error_cap);
/* True while queued TX data or an uncompleted local FIN remains. */
int udpc_hysteria_tcp_tx_pending(
    const struct udpc_hysteria_tcp_stream *stream);
/* True when QUIC-delivered RX bytes are waiting in the application buffer. */
int udpc_hysteria_tcp_has_rx_data(
    const struct udpc_hysteria_tcp_stream *stream);
/* Reset both directions and release the application stream handle. */
void udpc_hysteria_tcp_close(struct udpc_hysteria_tcp_stream *stream);
#ifdef __cplusplus
}
#endif
#endif
