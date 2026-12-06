#define _POSIX_C_SOURCE 200809L
#include "udpc_quic_transport.h"
#include "udpc_protocol.h"
#include "udpc_quic_gnutls_tls.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <gnutls/crypto.h>
#include <netdb.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>

#define UDPC_QUIC_MAX_PACKET NGTCP2_MAX_UDP_PAYLOAD_SIZE
#define UDPC_QUIC_RX_BATCH_LIMIT 128u
#define UDPC_QUIC_MAX_RECV_PACKET NGTCP2_DEFAULT_MAX_RECV_UDP_PAYLOAD_SIZE
#define UDPC_QUIC_DEFAULT_TIMEOUT_MS 10000u
#define UDPC_QUIC_DATAGRAM_LIMIT 1200u
/* Receive limit is separate: keep inbound queue bounded but do not cap it at TX MTU. */
#define UDPC_QUIC_RX_DATAGRAM_LIMIT (64u * 1024u)
#define UDPC_QUIC_CONNECTION_ID_LEN 18u
#define UDPC_QUIC_OUTBOUND_QUEUE_CAP 32u
#define UDPC_QUIC_OUTBOUND_RETRY_MS 5u

struct udpc_pending_datagram {
    struct udpc_pending_datagram *next;
    uint8_t *data;
    size_t len;
    uint32_t session_id;
};

struct udpc_quic_outbound_packet {
    struct sockaddr_in destination;
    size_t len;
    int64_t fin_stream_id; /* -1 unless this packet carries a stream FIN. */
    uint8_t data[UDPC_QUIC_MAX_PACKET + UDPC_XPLUS_SALT_SIZE];
};

#define UDPC_MAX_TCP_STREAMS 64u
#define UDPC_MAX_TCP_STREAM_NODES 256u
#define UDPC_DEFAULT_TCP_STREAM_RX_WINDOW_MIB 16u
#define UDPC_MIN_TCP_STREAM_RX_WINDOW_MIB 1u
#define UDPC_MAX_TCP_STREAM_RX_WINDOW_MIB 16u
#define UDPC_DEFAULT_TCP_CONNECTION_RX_WINDOW_MIB 40u
#define UDPC_MIN_TCP_CONNECTION_RX_WINDOW_MIB 1u
#define UDPC_MAX_TCP_CONNECTION_RX_WINDOW_MIB 64u
#define UDPC_TCP_STREAM_TX_QUEUE_MAX_BYTES (4u * 1024u * 1024u)
#define UDPC_TCP_CONNECTION_TX_QUEUE_MAX_BYTES (16u * 1024u * 1024u)
#define UDPC_DEFAULT_IDLE_TIMEOUT_SEC 30u
#define UDPC_MIN_IDLE_TIMEOUT_SEC 30u
#define UDPC_MAX_IDLE_TIMEOUT_SEC 300u
#define UDPC_KEEP_ALIVE_MAX (12u * NGTCP2_SECONDS)
#define UDPC_KEEP_ALIVE_MIN (100u * NGTCP2_MILLISECONDS)
#define UDPC_TCP_OPERATION_TIMEOUT_MS 10000u
#define UDPC_TCP_STREAM_APP_ERROR 0u

struct quic_runtime;
struct udpc_tcp_tx_chunk {
    struct udpc_tcp_tx_chunk *next;
    uint8_t *data;
    size_t len;
    size_t sent;
    size_t acked;
    uint64_t offset;
};

struct udpc_hysteria_tcp_stream {
    struct udpc_hysteria_tcp_stream *next;
    struct quic_runtime *rt;
    int64_t stream_id;
    uint64_t rx_next_offset;
    uint64_t tx_next_offset;
    uint8_t *rx_data;
    size_t rx_off;
    size_t rx_len;
    size_t rx_cap;
    struct udpc_tcp_tx_chunk *tx_head;
    struct udpc_tcp_tx_chunk *tx_tail;
    uint64_t tx_enqueued_offset;
    size_t tx_queued_bytes;
    int tx_fin_requested;
    int tx_fin_packet_pending;
    uint64_t reset_error;
    int rx_fin;
    int rx_reset;
    int tx_fin; /* A normal QUIC FIN was sent by the local endpoint. */
    int tx_write_shutdown; /* Peer stopped accepting more stream data. */
    int opening;
    uint8_t *open_request;
    size_t open_request_len;
    size_t open_request_off;
    uint64_t open_deadline_ns;
    int quic_closed;
    int user_closed;
};

#define UDPC_MAX_QUEUED_DATAGRAMS 512u
#define UDPC_MAX_QUEUED_DATAGRAM_BYTES (2u * 1024u * 1024u)
/* One bootstrap/default association plus 64 local SOCKS5 associations. */
#define UDPC_MAX_UDP_SESSIONS 65u
#define UDPC_UDP_SESSION_RESPONSE_MAX (7u + UINT16_MAX)
#define UDPC_UDP_SESSION_CLOSE_ERROR 0x55445043u
/* Match the Go client: QUIC packet overhead reserve plus DATAGRAM type/length. */
#define UDPC_QUIC_DATAGRAM_FRAME_HEADER 3u
#define UDPC_DATAGRAM_FRAME_OVERHEAD 64u
#define UDPC_HYSTERIA_DATAGRAM_PAYLOAD_BUDGET 1000u

struct udpc_hysteria_udp_session {
    struct udpc_hysteria_udp_session *next;
    struct quic_runtime *rt;
    int64_t stream_id;
    uint32_t session_id;
    size_t request_offset;
    uint64_t open_deadline_ns;
    int opening;
    uint8_t *response_data;
    size_t response_len;
    size_t response_cap;
    uint64_t response_next_offset;
    struct udpc_defragger *defragger;
    int response_received;
    int stream_closed;
    int stream_reset;
    int user_closed;
};

static struct udpc_hysteria_udp_session *find_udp_session_id(
    struct quic_runtime *rt, uint32_t session_id,
    const struct udpc_hysteria_udp_session *exclude);
static void discard_pending_datagrams_for_session(
    struct quic_runtime *rt, uint32_t session_id);

struct quic_runtime {
    int fd;
    struct sockaddr_in server_addr;
    struct sockaddr_in local_addr;
    struct sockaddr_in logical_remote;
    ngtcp2_path path;
    ngtcp2_conn *conn;
    struct udpc_quic_tls tls;
    struct udpc_port_hopper hopper;
    struct udpc_quic_outbound_packet outbound_queue[UDPC_QUIC_OUTBOUND_QUEUE_CAP];
    size_t outbound_head;
    size_t outbound_count;
    int outbound_retry_timer;
    const volatile sig_atomic_t *stop_flag;
    int handshake_complete;
    const char *phase;
    int64_t control_stream_id;
    uint8_t control_rx[19u + UINT16_MAX];
    size_t control_rx_len;
    size_t control_tx_accepted;
    size_t udp_tx_accepted;
    struct udpc_hysteria_udp_session *udp_sessions;
    size_t udp_session_count;
    uint8_t *control_tx;
    size_t control_tx_len;
    uint32_t session_id;
    uint64_t server_send_bps;
    uint64_t server_recv_bps;
    char callback_error[256];
    uint64_t tx_packets;
    uint64_t rx_packets;
    uint64_t rx_quic_packets;
    struct udpc_pending_datagram *datagram_head;
    struct udpc_pending_datagram *datagram_tail;
    size_t datagram_queue_count;
    size_t datagram_queue_bytes;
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
    size_t last_datagram_wire_len;
    size_t last_quic_packet_len;
    size_t last_xplus_packet_len;
    uint64_t next_datagram_id;
    size_t max_udp_datagram_wire_size;
    size_t max_tcp_stream_rx_bytes;
    size_t max_tcp_total_rx_bytes;
    uint64_t idle_timeout;
    int disable_pmtud;
    struct udpc_hysteria_tcp_stream *tcp_streams;
    size_t tcp_stream_count;
    size_t tcp_active_stream_count;
    size_t tcp_stream_buffered_bytes;
    size_t tcp_stream_tx_queued_bytes;
    uint64_t tcp_stream_rx_bytes;
    uint64_t tcp_stream_rx_callbacks;
    uint64_t tcp_stream_app_read_bytes;
    uint64_t tcp_stream_abandoned_rx_bytes;
    size_t tcp_stream_buffered_peak_bytes;
};

static void set_error(char *dst, size_t cap, const char *message)
{
    if (dst != NULL && cap > 0)
        (void)snprintf(dst, cap, "%s", message ? message : "unknown error");
}

static uint64_t monotonic_ns(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * NGTCP2_SECONDS + (uint64_t)ts.tv_nsec;
}

static int runtime_stopped(const struct quic_runtime *rt)
{
    return rt != NULL && rt->stop_flag != NULL && *rt->stop_flag != 0;
}

static unsigned int elapsed_ms(uint64_t start_ns)
{
    uint64_t now = monotonic_ns();
    if (now < start_ns) return 0;
    return (unsigned int)((now - start_ns) / NGTCP2_MILLISECONDS);
}

static int resolve_server_ipv4(const char *host, struct sockaddr_in *out,
                               char *error, size_t error_cap)
{
    struct addrinfo hints, *result = NULL, *it;
    int rv;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_protocol = IPPROTO_UDP;
    rv = getaddrinfo(host, NULL, &hints, &result);
    if (rv != 0) {
        if (error && error_cap)
            (void)snprintf(error, error_cap, "resolve server %s: %s", host, gai_strerror(rv));
        return -1;
    }
    for (it = result; it != NULL; it = it->ai_next) {
        if (it->ai_family == AF_INET && it->ai_addrlen >= sizeof(struct sockaddr_in)) {
            memset(out, 0, sizeof(*out));
            memcpy(out, it->ai_addr, sizeof(*out));
            freeaddrinfo(result);
            return 0;
        }
    }
    freeaddrinfo(result);
    set_error(error, error_cap, "server did not resolve to an IPv4 address");
    return -1;
}

static int create_udp_socket(struct quic_runtime *rt, char *error, size_t error_cap)
{
    socklen_t local_len = sizeof(rt->local_addr);
    rt->fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (rt->fd < 0) {
        if (error && error_cap)
            (void)snprintf(error, error_cap, "create UDP socket: %s", strerror(errno));
        return -1;
    }
    {
        int flags = fcntl(rt->fd, F_GETFL, 0);
        if (flags < 0 || fcntl(rt->fd, F_SETFL, flags | O_NONBLOCK) != 0) {
            int saved_errno = errno;
            if (error && error_cap)
                (void)snprintf(error, error_cap, "set UDP socket nonblocking: %s",
                               strerror(saved_errno));
            close(rt->fd);
            rt->fd = -1;
            errno = saved_errno;
            return -1;
        }
    }
    memset(&rt->local_addr, 0, sizeof(rt->local_addr));
    rt->local_addr.sin_family = AF_INET;
    rt->local_addr.sin_addr.s_addr = htonl(INADDR_ANY);
    rt->local_addr.sin_port = 0;
    if (bind(rt->fd, (struct sockaddr *)&rt->local_addr, sizeof(rt->local_addr)) != 0) {
        if (error && error_cap)
            (void)snprintf(error, error_cap, "bind UDP socket: %s", strerror(errno));
        return -1;
    }
    if (getsockname(rt->fd, (struct sockaddr *)&rt->local_addr, &local_len) != 0) {
        if (error && error_cap)
            (void)snprintf(error, error_cap, "getsockname UDP socket: %s", strerror(errno));
        return -1;
    }
    return 0;
}

static void quic_rand_cb(uint8_t *dest, size_t destlen,
                         const ngtcp2_rand_ctx *rand_ctx)
{
    (void)rand_ctx;
    if (dest == NULL || destlen == 0) return;
    if (gnutls_rnd(GNUTLS_RND_NONCE, dest, destlen) < 0)
        memset(dest, 0, destlen);
}

static int quic_new_connection_id_cb(ngtcp2_conn *conn, ngtcp2_cid *cid,
                                     uint8_t *token, size_t cidlen,
                                     void *user_data)
{
    (void)conn;
    (void)user_data;
    if (cid == NULL || token == NULL || cidlen == 0 ||
        cidlen > NGTCP2_MAX_CIDLEN) return NGTCP2_ERR_CALLBACK_FAILURE;
    if (gnutls_rnd(GNUTLS_RND_RANDOM, cid->data, cidlen) < 0 ||
        gnutls_rnd(GNUTLS_RND_RANDOM, token, NGTCP2_STATELESS_RESET_TOKENLEN) < 0)
        return NGTCP2_ERR_CALLBACK_FAILURE;
    cid->datalen = cidlen;
    return 0;
}

static int quic_recv_datagram_cb(ngtcp2_conn *conn, uint32_t flags,
                                 const uint8_t *data, size_t datalen,
                                 void *user_data)
{
    struct quic_runtime *rt = (struct quic_runtime *)user_data;
    struct udpc_pending_datagram *entry;

    struct udpc_udp_datagram decoded;

    (void)conn;
    (void)flags;
    if (rt == NULL) return 0;
    rt->datagram_callbacks++;
    rt->last_callback_datagram_len = datalen;
    if (datalen > rt->max_callback_datagram_len)
        rt->max_callback_datagram_len = datalen;
    if (data == NULL || datalen == 0)
        return 0;
    if (datalen > UDPC_QUIC_RX_DATAGRAM_LIMIT) {
        rt->datagrams_oversize_dropped++;
        return 0;
    }
    if (udpc_decode_udp_datagram(data, datalen, &decoded) != 0) {
        rt->datagrams_decode_failed++;
        return 0;
    }
    if (find_udp_session_id(rt, decoded.session_id, NULL) == NULL) {
        rt->datagrams_session_mismatch++;
        return 0;
    }

    if (rt->datagram_queue_count >= UDPC_MAX_QUEUED_DATAGRAMS ||
        datalen > UDPC_MAX_QUEUED_DATAGRAM_BYTES ||
        rt->datagram_queue_bytes > UDPC_MAX_QUEUED_DATAGRAM_BYTES - datalen) {
        rt->datagrams_queue_dropped++;
        return 0;
    }

    entry = (struct udpc_pending_datagram *)calloc(1, sizeof(*entry));
    if (entry == NULL) return NGTCP2_ERR_CALLBACK_FAILURE;
    entry->data = (uint8_t *)malloc(datalen);
    if (entry->data == NULL) {
        free(entry);
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    memcpy(entry->data, data, datalen);
    entry->len = datalen;
    entry->session_id = decoded.session_id;
    if (rt->datagram_tail != NULL)
        rt->datagram_tail->next = entry;
    else
        rt->datagram_head = entry;
    rt->datagram_tail = entry;
    rt->datagram_queue_count++;
    rt->datagram_queue_bytes += datalen;
    rt->datagrams_received++;
    return 0;
}

static struct udpc_hysteria_tcp_stream *find_tcp_stream(
    struct quic_runtime *rt, int64_t stream_id)
{
    struct udpc_hysteria_tcp_stream *stream;
    for (stream = rt ? rt->tcp_streams : NULL; stream != NULL; stream = stream->next)
        if (stream->stream_id == stream_id) return stream;
    return NULL;
}

static struct udpc_hysteria_udp_session *find_udp_session(
    struct quic_runtime *rt, int64_t stream_id)
{
    struct udpc_hysteria_udp_session *session;
    for (session = rt ? rt->udp_sessions : NULL;
         session != NULL; session = session->next)
        if (session->stream_id >= 0 && session->stream_id == stream_id)
            return session;
    return NULL;
}

static struct udpc_hysteria_udp_session *find_udp_session_id(
    struct quic_runtime *rt, uint32_t session_id,
    const struct udpc_hysteria_udp_session *exclude)
{
    struct udpc_hysteria_udp_session *session;
    for (session = rt ? rt->udp_sessions : NULL;
         session != NULL; session = session->next)
        if (session != exclude && !session->user_closed &&
            !session->opening && session->session_id == session_id)
            return session;
    return NULL;
}

static void free_udp_session(struct udpc_hysteria_udp_session *session)
{
    if (session == NULL) return;
    free(session->response_data);
    udpc_defragger_free(session->defragger);
    free(session);
}

static void unlink_udp_session(struct quic_runtime *rt,
                               struct udpc_hysteria_udp_session *session)
{
    struct udpc_hysteria_udp_session **link;
    if (rt == NULL || session == NULL) return;
    for (link = &rt->udp_sessions; *link != NULL; link = &(*link)->next) {
        if (*link == session) {
            *link = session->next;
            session->next = NULL;
            if (rt->udp_session_count > 0) rt->udp_session_count--;
            free_udp_session(session);
            return;
        }
    }
}

static void free_tcp_tx_chunks(struct udpc_hysteria_tcp_stream *stream)
{
    struct udpc_tcp_tx_chunk *chunk;
    if (stream == NULL) return;
    if (stream->rt != NULL) {
        if (stream->rt->tcp_stream_tx_queued_bytes >= stream->tx_queued_bytes)
            stream->rt->tcp_stream_tx_queued_bytes -= stream->tx_queued_bytes;
        else
            stream->rt->tcp_stream_tx_queued_bytes = 0;
    }
    stream->tx_queued_bytes = 0;
    while ((chunk = stream->tx_head) != NULL) {
        stream->tx_head = chunk->next;
        free(chunk->data);
        free(chunk);
    }
    stream->tx_tail = NULL;
}

static void free_tcp_stream(struct udpc_hysteria_tcp_stream *stream)
{
    if (stream == NULL) return;
    free_tcp_tx_chunks(stream);
    free(stream->rx_data);
    free(stream);
}

static void unlink_tcp_stream(struct quic_runtime *rt,
                              struct udpc_hysteria_tcp_stream *stream)
{
    struct udpc_hysteria_tcp_stream **link;
    if (rt == NULL || stream == NULL) return;
    for (link = &rt->tcp_streams; *link != NULL; link = &(*link)->next) {
        if (*link == stream) {
            *link = stream->next;
            stream->next = NULL;
            if (rt->tcp_stream_count > 0) rt->tcp_stream_count--;
            if (rt->tcp_stream_buffered_bytes >= stream->rx_len)
                rt->tcp_stream_buffered_bytes -= stream->rx_len;
            else
                rt->tcp_stream_buffered_bytes = 0;
            free_tcp_stream(stream);
            return;
        }
    }
}

static int quic_acked_stream_data_offset_cb(
    ngtcp2_conn *conn, int64_t stream_id, uint64_t offset, uint64_t datalen,
    void *user_data, void *stream_user_data)
{
    struct quic_runtime *rt = (struct quic_runtime *)user_data;
    struct udpc_hysteria_tcp_stream *stream;
    (void)conn;
    (void)stream_user_data;

    stream = find_tcp_stream(rt, stream_id);
    if (stream == NULL || datalen == 0) return 0;

    while (datalen > 0) {
        struct udpc_tcp_tx_chunk *chunk = stream->tx_head;
        size_t sent_unacked, acknowledged;
        uint64_t expected;
        if (chunk == NULL) return NGTCP2_ERR_CALLBACK_FAILURE;
        expected = chunk->offset + (uint64_t)chunk->acked;
        if (offset != expected || chunk->sent < chunk->acked)
            return NGTCP2_ERR_CALLBACK_FAILURE;
        sent_unacked = chunk->sent - chunk->acked;
        if (sent_unacked == 0) return NGTCP2_ERR_CALLBACK_FAILURE;
        acknowledged = datalen < (uint64_t)sent_unacked
            ? (size_t)datalen : sent_unacked;
        if (acknowledged == 0 ||
            acknowledged > stream->tx_queued_bytes ||
            acknowledged > rt->tcp_stream_tx_queued_bytes)
            return NGTCP2_ERR_CALLBACK_FAILURE;
        chunk->acked += acknowledged;
        stream->tx_queued_bytes -= acknowledged;
        rt->tcp_stream_tx_queued_bytes -= acknowledged;
        offset += acknowledged;
        datalen -= acknowledged;
        if (chunk->acked == chunk->len) {
            stream->tx_head = chunk->next;
            if (stream->tx_head == NULL) stream->tx_tail = NULL;
            free(chunk->data);
            free(chunk);
        }
    }
    return 0;
}

static int quic_stream_close_cb(ngtcp2_conn *conn, uint32_t flags,
                                int64_t stream_id, uint64_t app_error_code,
                                void *user_data, void *stream_user_data)
{
    struct quic_runtime *rt = (struct quic_runtime *)user_data;
    struct udpc_hysteria_tcp_stream *stream;
    (void)conn;
    (void)flags;
    (void)app_error_code;
    (void)stream_user_data;

    {
        struct udpc_hysteria_udp_session *udp_session =
            find_udp_session(rt, stream_id);
        if (udp_session != NULL) {
            udp_session->stream_closed = 1;
            return 0;
        }
    }
    stream = find_tcp_stream(rt, stream_id);
    if (stream != NULL) {
        stream->quic_closed = 1;
        stream->rx_fin = 1;
        stream->tx_write_shutdown = 1;
        stream->tx_fin_requested = 0;
        stream->tx_fin_packet_pending = 0;
        free_tcp_tx_chunks(stream);
        if (stream->user_closed) unlink_tcp_stream(rt, stream);
    }
    return 0;
}

static int quic_stream_reset_cb(ngtcp2_conn *conn, int64_t stream_id,
                                uint64_t final_size, uint64_t app_error_code,
                                void *user_data, void *stream_user_data)
{
    struct quic_runtime *rt = (struct quic_runtime *)user_data;
    struct udpc_hysteria_tcp_stream *stream;
    (void)conn;
    (void)final_size;
    (void)stream_user_data;

    {
        struct udpc_hysteria_udp_session *udp_session =
            find_udp_session(rt, stream_id);
        if (udp_session != NULL) {
            udp_session->stream_closed = 1;
            udp_session->stream_reset = 1;
            return 0;
        }
    }
    stream = find_tcp_stream(rt, stream_id);
    if (stream != NULL) {
        stream->rx_reset = 1;
        stream->rx_fin = 1;
        stream->reset_error = app_error_code;
    }
    return 0;
}

static int quic_recv_stream_data_cb(ngtcp2_conn *conn, uint32_t flags,
                                    int64_t stream_id, uint64_t offset,
                                    const uint8_t *data, size_t datalen,
                                    void *user_data, void *stream_user_data)
{
    struct quic_runtime *rt = (struct quic_runtime *)user_data;
    uint8_t *buffer = NULL;
    size_t *buffer_len = NULL;
    size_t capacity = 0;
    size_t start, end, overlap;
    struct udpc_hysteria_tcp_stream *tcp_stream;
    struct udpc_hysteria_udp_session *udp_session;

    (void)conn;
    (void)stream_user_data;

    if (stream_id == rt->control_stream_id) {
        buffer = rt->control_rx;
        buffer_len = &rt->control_rx_len;
        capacity = sizeof(rt->control_rx);
    } else if ((udp_session = find_udp_session(rt, stream_id)) != NULL) {
        size_t needed, next_cap;
        uint8_t *next_data;
#if SIZE_MAX < UINT64_MAX
        if (offset > SIZE_MAX) {
            set_error(rt->callback_error, sizeof(rt->callback_error),
                      "Hysteria UDP response stream offset overflow");
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
#endif
        if (offset != udp_session->response_next_offset ||
            (uint64_t)datalen > UINT64_MAX - offset ||
            datalen > UDPC_UDP_SESSION_RESPONSE_MAX - udp_session->response_len) {
            set_error(rt->callback_error, sizeof(rt->callback_error),
                      "Hysteria UDP association response offset or size is invalid");
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
        needed = udp_session->response_len + datalen;
        if (needed > udp_session->response_cap) {
            next_cap = udp_session->response_cap
                ? udp_session->response_cap : 64u;
            while (next_cap < needed) {
                if (next_cap > UDPC_UDP_SESSION_RESPONSE_MAX / 2u) {
                    next_cap = UDPC_UDP_SESSION_RESPONSE_MAX;
                    break;
                }
                next_cap *= 2u;
            }
            if (next_cap < needed) {
                set_error(rt->callback_error, sizeof(rt->callback_error),
                          "Hysteria UDP association response exceeds limit");
                return NGTCP2_ERR_CALLBACK_FAILURE;
            }
            next_data = (uint8_t *)realloc(udp_session->response_data, next_cap);
            if (next_data == NULL) {
                set_error(rt->callback_error, sizeof(rt->callback_error),
                          "allocate Hysteria UDP association response");
                return NGTCP2_ERR_CALLBACK_FAILURE;
            }
            udp_session->response_data = next_data;
            udp_session->response_cap = next_cap;
        }
        if (datalen > 0)
            memcpy(udp_session->response_data + udp_session->response_len,
                   data, datalen);
        udp_session->response_len += datalen;
        udp_session->response_next_offset += datalen;
        if (flags & NGTCP2_STREAM_DATA_FLAG_FIN)
            udp_session->stream_closed = 1;
        return 0;
    } else {
        size_t needed, next_cap;
        uint8_t *next_data;
        tcp_stream = find_tcp_stream(rt, stream_id);
        if (tcp_stream == NULL) return 0;
        if (tcp_stream->user_closed) {
            if (datalen > 0) {
                ngtcp2_conn_extend_max_offset(conn, (uint64_t)datalen);
                rt->tcp_stream_abandoned_rx_bytes += (uint64_t)datalen;
            }
            if (flags & NGTCP2_STREAM_DATA_FLAG_FIN)
                tcp_stream->rx_fin = 1;
            return 0;
        }
#if SIZE_MAX < UINT64_MAX
        if (offset > SIZE_MAX) {
            set_error(rt->callback_error, sizeof(rt->callback_error),
                      "Hysteria TCP stream offset overflow");
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
#endif
        if ((uint64_t)datalen > UINT64_MAX - offset ||
            offset != tcp_stream->rx_next_offset ||
            tcp_stream->rx_len > rt->max_tcp_stream_rx_bytes ||
            rt->tcp_stream_buffered_bytes > rt->max_tcp_total_rx_bytes ||
            datalen > rt->max_tcp_stream_rx_bytes - tcp_stream->rx_len ||
            datalen > rt->max_tcp_total_rx_bytes - rt->tcp_stream_buffered_bytes ||
            tcp_stream->rx_off > tcp_stream->rx_cap ||
            tcp_stream->rx_len > tcp_stream->rx_cap - tcp_stream->rx_off) {
            set_error(rt->callback_error, sizeof(rt->callback_error),
                      "Hysteria TCP stream receive offset or buffer limit exceeded");
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }

        /*
         * Keep consumed bytes as a read offset. Compact only when the
         * remaining tail space cannot hold this callback's data, avoiding
         * a memmove on every 16 KiB SOCKS read.
         */
        if (datalen > tcp_stream->rx_cap -
                          (tcp_stream->rx_off + tcp_stream->rx_len) &&
            tcp_stream->rx_off > 0) {
            if (tcp_stream->rx_len > 0)
                memmove(tcp_stream->rx_data,
                        tcp_stream->rx_data + tcp_stream->rx_off,
                        tcp_stream->rx_len);
            tcp_stream->rx_off = 0;
        }

        if (tcp_stream->rx_off > SIZE_MAX - tcp_stream->rx_len ||
            datalen > SIZE_MAX - (tcp_stream->rx_off + tcp_stream->rx_len)) {
            set_error(rt->callback_error, sizeof(rt->callback_error),
                      "Hysteria TCP stream receive buffer size overflow");
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
        needed = tcp_stream->rx_off + tcp_stream->rx_len + datalen;
        if (needed > tcp_stream->rx_cap) {
            next_cap = tcp_stream->rx_cap ? tcp_stream->rx_cap : 4096u;
            while (next_cap < needed) {
                if (next_cap > rt->max_tcp_stream_rx_bytes / 2u) {
                    next_cap = rt->max_tcp_stream_rx_bytes;
                    break;
                }
                next_cap *= 2u;
            }
            if (next_cap < needed) {
                set_error(rt->callback_error, sizeof(rt->callback_error),
                          "Hysteria TCP stream receive window exceeded");
                return NGTCP2_ERR_CALLBACK_FAILURE;
            }
            next_data = (uint8_t *)realloc(tcp_stream->rx_data, next_cap);
            if (next_data == NULL) {
                set_error(rt->callback_error, sizeof(rt->callback_error),
                          "allocate Hysteria TCP stream receive buffer");
                return NGTCP2_ERR_CALLBACK_FAILURE;
            }
            tcp_stream->rx_data = next_data;
            tcp_stream->rx_cap = next_cap;
        }
        rt->tcp_stream_rx_callbacks++;
        if (datalen > 0) {
            memcpy(tcp_stream->rx_data + tcp_stream->rx_off + tcp_stream->rx_len,
                   data, datalen);
            rt->tcp_stream_rx_bytes += (uint64_t)datalen;
        }
        tcp_stream->rx_len += datalen;
        tcp_stream->rx_next_offset += datalen;
        rt->tcp_stream_buffered_bytes += datalen;
        if (rt->tcp_stream_buffered_bytes > rt->tcp_stream_buffered_peak_bytes)
            rt->tcp_stream_buffered_peak_bytes = rt->tcp_stream_buffered_bytes;
        if (flags & NGTCP2_STREAM_DATA_FLAG_FIN) tcp_stream->rx_fin = 1;
        return 0;
    }

#if SIZE_MAX < UINT64_MAX
    if (offset > SIZE_MAX) {
        set_error(rt->callback_error, sizeof(rt->callback_error), "QUIC stream offset overflow");
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }
#endif
    start = (size_t)offset;
    if (datalen > SIZE_MAX - start) {
        set_error(rt->callback_error, sizeof(rt->callback_error), "QUIC stream data length overflow");
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    end = start + datalen;
    if (end > capacity || start > *buffer_len) {
        set_error(rt->callback_error, sizeof(rt->callback_error), "QUIC stream response exceeds buffer or has a gap");
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }

    overlap = (*buffer_len > start) ? *buffer_len - start : 0;
    if (overlap > datalen) overlap = datalen;
    if (overlap > 0 && memcmp(buffer + start, data, overlap) != 0) {
        set_error(rt->callback_error, sizeof(rt->callback_error), "QUIC stream overlap mismatch");
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    if (datalen > overlap)
        memcpy(buffer + start + overlap, data + overlap, datalen - overlap);
    if (end > *buffer_len) *buffer_len = end;
    return 0;
}

static int quic_handshake_completed_cb(ngtcp2_conn *conn, void *user_data)
{
    struct quic_runtime *rt = (struct quic_runtime *)user_data;
    const ngtcp2_transport_params *remote_params;
    uint64_t effective_idle_timeout;
    uint64_t keep_alive_timeout;
    char error[256];

    if (udpc_quic_tls_check_negotiated(&rt->tls, error, sizeof(error)) != 0) {
        set_error(rt->callback_error, sizeof(rt->callback_error), error);
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }

    /*
     * QUIC idle timeout is negotiated by both endpoints. Keep the local
     * connection alive at one third of the smaller non-zero timeout, capped
     * at 12 seconds, so the keep-alive cadence tracks the configured value
     * without exceeding a shorter timeout advertised by the server.
     */
    effective_idle_timeout = rt->idle_timeout;
    remote_params = ngtcp2_conn_get_remote_transport_params(conn);
    if (remote_params != NULL && remote_params->max_idle_timeout != 0 &&
        remote_params->max_idle_timeout < effective_idle_timeout)
        effective_idle_timeout = remote_params->max_idle_timeout;

    if (effective_idle_timeout != 0) {
        keep_alive_timeout = effective_idle_timeout / 3u;
        if (keep_alive_timeout > UDPC_KEEP_ALIVE_MAX)
            keep_alive_timeout = UDPC_KEEP_ALIVE_MAX;
        if (keep_alive_timeout < UDPC_KEEP_ALIVE_MIN)
            keep_alive_timeout = UDPC_KEEP_ALIVE_MIN;
        ngtcp2_conn_set_keep_alive_timeout(conn, keep_alive_timeout);
    } else {
        ngtcp2_conn_set_keep_alive_timeout(conn, UINT64_MAX);
    }

    rt->handshake_complete = 1;
    return 0;
}

static int initialize_ngtcp2(struct quic_runtime *rt, const char *server_name,
                             int allow_insecure, char *error, size_t error_cap)
{
    ngtcp2_callbacks callbacks;
    ngtcp2_settings settings;
    ngtcp2_transport_params params;
    ngtcp2_cid dcid, scid;
    int rv;

    memset(&callbacks, 0, sizeof(callbacks));
    callbacks.client_initial = ngtcp2_crypto_client_initial_cb;
    callbacks.recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb;
    callbacks.recv_stream_data = quic_recv_stream_data_cb;
    callbacks.acked_stream_data_offset = quic_acked_stream_data_offset_cb;
    callbacks.stream_close = quic_stream_close_cb;
    callbacks.stream_reset = quic_stream_reset_cb;
    callbacks.handshake_completed = quic_handshake_completed_cb;
    callbacks.encrypt = ngtcp2_crypto_encrypt_cb;
    callbacks.decrypt = ngtcp2_crypto_decrypt_cb;
    callbacks.hp_mask = ngtcp2_crypto_hp_mask_cb;
    callbacks.recv_retry = ngtcp2_crypto_recv_retry_cb;
    callbacks.rand = quic_rand_cb;
    callbacks.get_new_connection_id = quic_new_connection_id_cb;
    callbacks.update_key = ngtcp2_crypto_update_key_cb;
    callbacks.delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
    callbacks.delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
    callbacks.recv_datagram = quic_recv_datagram_cb;
    callbacks.get_path_challenge_data = ngtcp2_crypto_get_path_challenge_data_cb;
    callbacks.version_negotiation = ngtcp2_crypto_version_negotiation_cb;

    memset(&dcid, 0, sizeof(dcid));
    memset(&scid, 0, sizeof(scid));
    dcid.datalen = UDPC_QUIC_CONNECTION_ID_LEN;
    scid.datalen = UDPC_QUIC_CONNECTION_ID_LEN;
    if (gnutls_rnd(GNUTLS_RND_RANDOM, dcid.data, dcid.datalen) < 0 ||
        gnutls_rnd(GNUTLS_RND_RANDOM, scid.data, scid.datalen) < 0) {
        set_error(error, error_cap, "generate QUIC connection IDs");
        return -1;
    }

    memset(&rt->path, 0, sizeof(rt->path));
    rt->path.local.addr = (struct sockaddr *)&rt->local_addr;
    rt->path.local.addrlen = sizeof(rt->local_addr);
    rt->path.remote.addr = (struct sockaddr *)&rt->logical_remote;
    rt->path.remote.addrlen = sizeof(rt->logical_remote);
    rt->path.user_data = rt;

    ngtcp2_settings_default(&settings);
    settings.initial_ts = monotonic_ns();
    /*
     * PMTUD normally permits the path to grow beyond the 1200-byte QUIC
     * baseline. When explicitly disabled, keep every transmitted UDP packet
     * at the conservative 1200-byte ceiling rather than retaining 1452 bytes.
     */
    settings.max_tx_udp_payload_size = rt->disable_pmtud
        ? NGTCP2_MAX_UDP_PAYLOAD_SIZE : NGTCP2_MAX_PMTUD_UDP_PAYLOAD_SIZE;
    settings.handshake_timeout = 10 * NGTCP2_SECONDS;
    settings.no_pmtud = rt->disable_pmtud ? 1 : 0;
    /* Fixed windows make this experiment comparable; ngtcp2 auto-tuning stays off. */
    settings.max_stream_window = 0;
    settings.max_window = 0;

    ngtcp2_transport_params_default(&params);
    params.initial_max_stream_data_bidi_local = rt->max_tcp_stream_rx_bytes;
    params.initial_max_stream_data_bidi_remote = 256u * 1024u;
    params.initial_max_stream_data_uni = 64u * 1024u;
    params.initial_max_data = rt->max_tcp_total_rx_bytes;
    params.initial_max_streams_bidi = 16;
    params.initial_max_streams_uni = 16;
    params.max_idle_timeout = rt->idle_timeout;
    params.active_connection_id_limit = 7;
    /*
     * quic-go's 1200-byte MaxDatagramFrameSize is treated as the DATAGRAM
     * data budget by the proven reference. ngtcp2 validates the complete
     * RFC 9221 frame size (type + length + data), so advertise 1203 here to
     * accept the same 1200-byte DATAGRAM data payload. TX UDP packet size
     * remains capped separately at 1200 bytes.
     */
    params.max_datagram_frame_size =
        UDPC_QUIC_DATAGRAM_LIMIT + UDPC_QUIC_DATAGRAM_FRAME_HEADER;
    rt->local_max_datagram_frame_size = params.max_datagram_frame_size;

    rv = ngtcp2_conn_client_new(&rt->conn, &dcid, &scid, &rt->path,
                                NGTCP2_PROTO_VER_V1, &callbacks, &settings,
                                &params, NULL, rt);
    if (rv != 0) {
        if (error && error_cap)
            (void)snprintf(error, error_cap, "ngtcp2_conn_client_new: %s", ngtcp2_strerror(rv));
        return -1;
    }

    if (udpc_quic_tls_init(&rt->tls, server_name, allow_insecure,
                           error, error_cap) != 0) return -1;
    if (udpc_quic_tls_bind(&rt->tls, rt->conn, error, error_cap) != 0) return -1;
    return 0;
}

static int source_port_is_configured(const struct udpc_port_hopper *hopper, int port)
{
    size_t i;
    if (hopper == NULL || hopper->ports == NULL) return 0;
    for (i = 0; i < hopper->count; i++) {
        if ((int)hopper->ports[i] == port) return 1;
    }
    return 0;
}

static int queue_quic_packet(struct quic_runtime *rt,
                             const struct sockaddr_in *destination,
                             const uint8_t *wrapped, size_t wrapped_len,
                             char *error, size_t error_cap)
{
    size_t index;
    struct udpc_quic_outbound_packet *entry;

    if (rt->outbound_count >= UDPC_QUIC_OUTBOUND_QUEUE_CAP ||
        wrapped_len > sizeof(rt->outbound_queue[0].data)) {
        set_error(error, error_cap, "QUIC outbound packet queue is full");
        return -1;
    }
    index = (rt->outbound_head + rt->outbound_count) %
            UDPC_QUIC_OUTBOUND_QUEUE_CAP;
    entry = &rt->outbound_queue[index];
    entry->destination = *destination;
    entry->len = wrapped_len;
    entry->fin_stream_id = -1;
    memcpy(entry->data, wrapped, wrapped_len);
    rt->outbound_count++;
    if (error != NULL && error_cap > 0) error[0] = '\0';
    return 1;
}

/* Retry exact, already-sealed datagrams; never re-enter ngtcp2 or XPlus. */
static int flush_outbound_queue(struct quic_runtime *rt,
                                char *error, size_t error_cap)
{
    while (rt->outbound_count > 0) {
        struct udpc_quic_outbound_packet *entry =
            &rt->outbound_queue[rt->outbound_head];
        ssize_t sent;

        do {
            sent = sendto(rt->fd, entry->data, entry->len, MSG_DONTWAIT,
                          (struct sockaddr *)&entry->destination,
                          sizeof(entry->destination));
        } while (sent < 0 && errno == EINTR);

        if (sent < 0) {
            int saved_errno = errno;
            if (saved_errno == EAGAIN || saved_errno == EWOULDBLOCK) {
                rt->outbound_retry_timer = 0;
                return 0;
            }
            if (saved_errno == ENOBUFS) {
                rt->outbound_retry_timer = 1;
                return 0;
            }
            if (error && error_cap)
                (void)snprintf(error, error_cap,
                    "send queued QUIC UDP packet: %s", strerror(saved_errno));
            errno = saved_errno;
            return -1;
        }
        if ((size_t)sent != entry->len) {
            set_error(error, error_cap, "short QUIC UDP datagram write");
            return -1;
        }

        rt->tx_packets++;
        if (rt->conn != NULL)
            ngtcp2_conn_update_pkt_tx_time(rt->conn, monotonic_ns());
        if (entry->fin_stream_id >= 0) {
            struct udpc_hysteria_tcp_stream *stream =
                find_tcp_stream(rt, entry->fin_stream_id);
            if (stream != NULL)
                stream->tx_fin_packet_pending = 0;
        }
        memset(entry, 0, sizeof(*entry));
        rt->outbound_head =
            (rt->outbound_head + 1u) % UDPC_QUIC_OUTBOUND_QUEUE_CAP;
        rt->outbound_count--;
        rt->outbound_retry_timer = 0;
    }
    return 0;
}

/* 0=sent now, 1=queued, -1=fatal. Hop and XPlus wrapping occur once. */
static int send_quic_packet(struct quic_runtime *rt, const uint8_t *packet,
                            size_t packet_len, char *error, size_t error_cap)
{
    uint8_t *wrapped = NULL;
    size_t wrapped_len = 0;
    uint16_t port;
    struct sockaddr_in destination;
    ssize_t sent;

    if (udpc_port_hopper_next(&rt->hopper, &port) != 0) {
        set_error(error, error_cap, "get next UDP hop port");
        return -1;
    }
    if (udpc_xplus_seal(packet, packet_len, &wrapped, &wrapped_len) != 0) {
        set_error(error, error_cap, "XPlus wrap QUIC packet");
        return -1;
    }
    destination = rt->server_addr;
    destination.sin_port = htons(port);

    if (rt->outbound_count > 0) {
        int queued = queue_quic_packet(rt, &destination, wrapped, wrapped_len,
                                       error, error_cap);
        free(wrapped);
        return queued;
    }

    do {
        sent = sendto(rt->fd, wrapped, wrapped_len, MSG_DONTWAIT,
                      (struct sockaddr *)&destination, sizeof(destination));
    } while (sent < 0 && errno == EINTR);
    if (sent < 0) {
        int saved_errno = errno;
        if (saved_errno == EAGAIN || saved_errno == EWOULDBLOCK ||
            saved_errno == ENOBUFS) {
            int queued = queue_quic_packet(rt, &destination, wrapped,
                                           wrapped_len, error, error_cap);
            if (queued > 0)
                rt->outbound_retry_timer = (saved_errno == ENOBUFS);
            free(wrapped);
            errno = saved_errno;
            return queued;
        }
        if (error && error_cap)
            (void)snprintf(error, error_cap, "send QUIC UDP packet: %s",
                           strerror(saved_errno));
        free(wrapped);
        errno = saved_errno;
        return -1;
    }
    if ((size_t)sent != wrapped_len) {
        free(wrapped);
        set_error(error, error_cap, "short QUIC UDP datagram write");
        return -1;
    }
    free(wrapped);
    rt->tx_packets++;
    return 0;
}

static void mark_last_outbound_packet_fin(struct quic_runtime *rt,
                                          int64_t stream_id)
{
    size_t index;
    if (rt == NULL || rt->outbound_count == 0 || stream_id < 0) return;
    index = (rt->outbound_head + rt->outbound_count - 1u) %
            UDPC_QUIC_OUTBOUND_QUEUE_CAP;
    rt->outbound_queue[index].fin_stream_id = stream_id;
}

static int flush_quic_packets(struct quic_runtime *rt, char *error, size_t error_cap)
{
    unsigned int i;
    uint8_t packet[UDPC_QUIC_MAX_PACKET];

    if (flush_outbound_queue(rt, error, error_cap) != 0) return -1;
    if (rt->outbound_count > 0) return 0;

    for (i = 0; i < 32; i++) {
        ngtcp2_pkt_info pi;
        ngtcp2_ssize nwrite;
        uint64_t now = monotonic_ns();
        int send_rv;

        memset(&pi, 0, sizeof(pi));
        nwrite = ngtcp2_conn_write_pkt(rt->conn, &rt->path, &pi,
                                      packet, sizeof(packet), now);
        if (nwrite == 0) return 0;
        if (nwrite < 0) {
            if (error && error_cap)
                (void)snprintf(error, error_cap, "ngtcp2_conn_write_pkt: %s",
                               ngtcp2_strerror((int)nwrite));
            return -1;
        }
        send_rv = send_quic_packet(rt, packet, (size_t)nwrite,
                                   error, error_cap);
        if (send_rv < 0) return -1;
        if (send_rv > 0) return 0;
        ngtcp2_conn_update_pkt_tx_time(rt->conn, now);
    }
    return 0;
}

static int receive_quic_packet(struct quic_runtime *rt, char *error, size_t error_cap)
{
    size_t wrapped_cap = UDPC_QUIC_MAX_RECV_PACKET + UDPC_XPLUS_SALT_SIZE;
    uint8_t *wrapped = (uint8_t *)malloc(wrapped_cap);
    uint8_t *plain = NULL;
    size_t plain_len = 0;
    struct sockaddr_in source;
    struct iovec iov;
    struct msghdr msg;
    ssize_t nread;
    ngtcp2_pkt_info pi;
    int rv;

    if (wrapped == NULL) {
        set_error(error, error_cap, "allocate inbound QUIC packet buffer");
        return -1;
    }
    memset(&msg, 0, sizeof(msg));
    iov.iov_base = wrapped;
    iov.iov_len = wrapped_cap;
    msg.msg_name = &source;
    msg.msg_namelen = sizeof(source);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    /*
     * The receive loop drains a bounded batch. MSG_DONTWAIT is essential:
     * after the last queued datagram, the next recvmsg must return EAGAIN
     * instead of blocking the SOCKS5 event loop.
     */
    do {
        nread = recvmsg(rt->fd, &msg, MSG_TRUNC | MSG_DONTWAIT);
    } while (nread < 0 && errno == EINTR);
    if (nread < 0) {
        int saved_errno = errno;
        free(wrapped);
        if (saved_errno == EAGAIN || saved_errno == EWOULDBLOCK)
            return 0;
        if (error && error_cap)
            (void)snprintf(error, error_cap, "receive QUIC UDP packet: %s", strerror(saved_errno));
        return -1;
    }

    /* Return 1 for every consumed UDP datagram, including a filtered packet. */
    if (msg.msg_namelen < sizeof(source) || source.sin_family != AF_INET ||
        source.sin_addr.s_addr != rt->server_addr.sin_addr.s_addr ||
        !source_port_is_configured(&rt->hopper, ntohs(source.sin_port))) {
        free(wrapped);
        return 1;
    }

    rt->rx_packets++;
    rt->last_rx_wrapped_len = (size_t)nread;
    if ((size_t)nread > rt->max_rx_wrapped_len)
        rt->max_rx_wrapped_len = (size_t)nread;
    if ((msg.msg_flags & MSG_TRUNC) != 0 || (size_t)nread > wrapped_cap) {
        rt->rx_truncated_packets++;
        free(wrapped);
        return 1;
    }
    if (udpc_xplus_open(wrapped, (size_t)nread, &plain, &plain_len) != 0) {
        rt->rx_xplus_error_packets++;
        free(wrapped);
        return 1;
    }
    free(wrapped);
    if (plain_len == 0) {
        free(plain);
        return 1;
    }
    rt->last_rx_quic_payload_len = plain_len;
    if (plain_len > rt->max_rx_quic_payload_len)
        rt->max_rx_quic_payload_len = plain_len;

    memset(&pi, 0, sizeof(pi));
    pi.ecn = NGTCP2_ECN_NOT_ECT;
    rv = ngtcp2_conn_read_pkt(rt->conn, &rt->path, &pi,
                              plain, plain_len, monotonic_ns());
    free(plain);
    if (rv == NGTCP2_ERR_DISCARD_PKT) {
        rt->rx_discard_packets++;
        return 1;
    }
    if (rv != 0) {
        rt->rx_error_packets++;
        if (rv == NGTCP2_ERR_DRAINING || rv == NGTCP2_ERR_CLOSING) {
            const ngtcp2_ccerr *ccerr = ngtcp2_conn_get_ccerr(rt->conn);
            if (ccerr != NULL && error != NULL && error_cap > 0) {
                int reason_len = (int)ccerr->reasonlen;
                if (reason_len > 180) reason_len = 180;
                (void)snprintf(error, error_cap,
                    "remote QUIC close during %s: type=%d code=%llu frame=0x%llx reason=%.*s control_rx=%zu udp_sessions=%zu control_tx_accepted=%zu udp_tx_accepted=%zu tx_packets=%llu rx_packets=%llu",
                    rt->phase != NULL ? rt->phase : "unknown phase",
                    (int)ccerr->type,
                    (unsigned long long)ccerr->error_code,
                    (unsigned long long)ccerr->frame_type,
                    reason_len,
                    ccerr->reason != NULL ? (const char *)ccerr->reason : "",
                    rt->control_rx_len, rt->udp_session_count,
                    rt->control_tx_accepted, rt->udp_tx_accepted,
                    (unsigned long long)rt->tx_packets,
                    (unsigned long long)rt->rx_packets);
            } else if (error != NULL && error_cap > 0) {
                (void)snprintf(error, error_cap, "remote QUIC close during %s: %s",
                    rt->phase != NULL ? rt->phase : "unknown phase",
                    ngtcp2_strerror(rv));
            }
        } else if (error && error_cap) {
            (void)snprintf(error, error_cap, "ngtcp2_conn_read_pkt during %s: %s",
                           rt->phase != NULL ? rt->phase : "unknown phase",
                           ngtcp2_strerror(rv));
        }
        if (rt->callback_error[0] != '\0')
            set_error(error, error_cap, rt->callback_error);
        return -1;
    }
    rt->rx_quic_packets++;
    return 1;
}

static int drain_quic_packets(struct quic_runtime *rt,
                              char *error, size_t error_cap)
{
    unsigned int i;

    for (i = 0; i < UDPC_QUIC_RX_BATCH_LIMIT; i++) {
        int rv = receive_quic_packet(rt, error, error_cap);
        if (rv < 0) return -1;
        if (rv == 0) break;
    }
    return 0;
}

static int wait_for_quic_event(struct quic_runtime *rt, uint64_t deadline_ns)
{
    struct pollfd pfd;
    uint64_t now = monotonic_ns();
    int timeout_ms = 1000;
    int rv;

    if (runtime_stopped(rt)) {
        errno = ECANCELED;
        return -1;
    }
    if (deadline_ns != UINT64_MAX) {
        if (deadline_ns <= now) timeout_ms = 0;
        else {
            uint64_t delta_ms = (deadline_ns - now + NGTCP2_MILLISECONDS - 1) /
                                NGTCP2_MILLISECONDS;
            if (delta_ms < (uint64_t)timeout_ms) timeout_ms = (int)delta_ms;
        }
    }
    if (rt->outbound_count > 0 && rt->outbound_retry_timer &&
        timeout_ms > (int)UDPC_QUIC_OUTBOUND_RETRY_MS)
        timeout_ms = (int)UDPC_QUIC_OUTBOUND_RETRY_MS;

    pfd.fd = rt->fd;
    pfd.events = POLLIN;
    if (rt->outbound_count > 0 && !rt->outbound_retry_timer)
        pfd.events |= POLLOUT;
    pfd.revents = 0;
    for (;;) {
        rv = poll(&pfd, 1, timeout_ms);
        if (rv >= 0) break;
        if (errno != EINTR) return -1;
        if (runtime_stopped(rt)) {
            errno = ECANCELED;
            return -1;
        }
    }
    if (runtime_stopped(rt)) {
        errno = ECANCELED;
        return -1;
    }
    if (rv > 0 && (pfd.revents & POLLNVAL)) {
        errno = EBADF;
        return -1;
    }
    return rv > 0 ? (int)pfd.revents : 0;
}

static void cleanup_runtime(struct quic_runtime *rt)
{
    struct udpc_pending_datagram *entry;
    struct udpc_hysteria_udp_session *udp_session;
    if (rt->conn != NULL) {
        ngtcp2_conn_del(rt->conn);
        rt->conn = NULL;
    }
    if (rt->control_tx != NULL) {
        memset(rt->control_tx, 0, rt->control_tx_len);
        free(rt->control_tx);
        rt->control_tx = NULL;
    }
    while ((entry = rt->datagram_head) != NULL) {
        rt->datagram_head = entry->next;
        free(entry->data);
        free(entry);
    }
    rt->datagram_tail = NULL;
    while ((udp_session = rt->udp_sessions) != NULL) {
        rt->udp_sessions = udp_session->next;
        udp_session->next = NULL;
        free_udp_session(udp_session);
    }
    rt->udp_session_count = 0;
    while (rt->tcp_streams != NULL) {
        struct udpc_hysteria_tcp_stream *stream = rt->tcp_streams;
        rt->tcp_streams = stream->next;
        stream->next = NULL;
        free_tcp_stream(stream);
    }
    rt->tcp_stream_count = 0;
    rt->tcp_active_stream_count = 0;
    rt->tcp_stream_buffered_bytes = 0;
    memset(rt->outbound_queue, 0, sizeof(rt->outbound_queue));
    rt->outbound_head = 0;
    rt->outbound_count = 0;
    rt->outbound_retry_timer = 0;
    rt->datagram_queue_count = 0;
    rt->datagram_queue_bytes = 0;
    udpc_quic_tls_destroy(&rt->tls);
    if (rt->fd >= 0) close(rt->fd);
    rt->fd = -1;
    udpc_port_hopper_destroy(&rt->hopper);
}

struct udpc_hysteria_client {
    struct quic_runtime rt;
    uint32_t session_id;
    struct udpc_hysteria_udp_session *default_udp_session;
};

int udpc_hysteria_get_poll_fd(const struct udpc_hysteria_client *client)
{
    if (client == NULL || client->rt.conn == NULL)
        return -1;
    return client->rt.fd;
}

static const uint8_t udpc_udp_association_request_bytes[5] = {1, 0, 0, 0, 0};

static int prepare_runtime(struct quic_runtime *rt,
                           const struct udpc_quic_handshake_config *config,
                           unsigned int receive_window_mib,
                           unsigned int connection_receive_window_mib,
                           unsigned int idle_timeout_sec,
                           int disable_pmtud,
                           char *error, size_t error_cap)
{
    uint16_t *ports = NULL;
    size_t port_count = 0;
    uint8_t random_start[4];
    size_t start_index;
    const char *server_name;

    if (rt == NULL || config == NULL || config->server_host == NULL ||
        config->server_host[0] == '\0' || config->port_spec == NULL ||
        config->port_spec[0] == '\0') {
        set_error(error, error_cap, "server host and UDP port specification are required");
        return -1;
    }
    if (config->stop_flag != NULL && *config->stop_flag != 0) {
        set_error(error, error_cap, "QUIC startup cancelled by signal");
        return -1;
    }
    if (receive_window_mib < UDPC_MIN_TCP_STREAM_RX_WINDOW_MIB ||
        receive_window_mib > UDPC_MAX_TCP_STREAM_RX_WINDOW_MIB) {
        set_error(error, error_cap, "Receive Window must be between 1 and 16 MiB");
        return -1;
    }
    if (connection_receive_window_mib < UDPC_MIN_TCP_CONNECTION_RX_WINDOW_MIB ||
        connection_receive_window_mib > UDPC_MAX_TCP_CONNECTION_RX_WINDOW_MIB ||
        connection_receive_window_mib < receive_window_mib) {
        set_error(error, error_cap,
                  "TCP connection receive window must be 1-64 MiB and at least the per-stream window");
        return -1;
    }
    if (idle_timeout_sec < UDPC_MIN_IDLE_TIMEOUT_SEC ||
        idle_timeout_sec > UDPC_MAX_IDLE_TIMEOUT_SEC) {
        set_error(error, error_cap, "UDP idle timeout must be between 30 and 300 seconds");
        return -1;
    }
    if (disable_pmtud != 0 && disable_pmtud != 1) {
        set_error(error, error_cap, "Disable Path MTU Discovery must be 0 or 1");
        return -1;
    }

    memset(rt, 0, sizeof(*rt));
    rt->fd = -1;
    rt->stop_flag = config->stop_flag;
    if (runtime_stopped(rt)) {
        set_error(error, error_cap, "QUIC startup cancelled by signal");
        return -1;
    }
    rt->max_tcp_stream_rx_bytes =
        (size_t)receive_window_mib * 1024u * 1024u;
    rt->max_tcp_total_rx_bytes =
        (size_t)connection_receive_window_mib * 1024u * 1024u;
    rt->idle_timeout = (uint64_t)idle_timeout_sec * NGTCP2_SECONDS;
    rt->disable_pmtud = disable_pmtud;
    rt->phase = "QUIC handshake";
    rt->control_stream_id = -1;

    server_name = (config->server_name != NULL && config->server_name[0] != '\0')
                    ? config->server_name : config->server_host;
    if (udpc_parse_port_spec(config->port_spec, &ports, &port_count) != 0) {
        set_error(error, error_cap, "invalid UDP port specification");
        return -1;
    }
    if (resolve_server_ipv4(config->server_host, &rt->server_addr, error, error_cap) != 0) {
        free(ports);
        return -1;
    }
    /*
     * getaddrinfo is synchronous and cannot be interrupted through stop_flag;
     * observe SIGTERM as soon as DNS resolution returns.
     */
    if (runtime_stopped(rt)) {
        free(ports);
        set_error(error, error_cap, "QUIC startup cancelled by signal");
        return -1;
    }
    if (gnutls_rnd(GNUTLS_RND_NONCE, random_start, sizeof(random_start)) < 0) {
        free(ports);
        set_error(error, error_cap, "generate initial port hop index");
        return -1;
    }
    start_index = ((size_t)random_start[0] << 24) |
                  ((size_t)random_start[1] << 16) |
                  ((size_t)random_start[2] << 8) | random_start[3];
    start_index %= port_count;
    udpc_port_hopper_init(&rt->hopper, ports, port_count, start_index);

    if (create_udp_socket(rt, error, error_cap) != 0) return -1;
    rt->logical_remote = rt->server_addr;
    rt->logical_remote.sin_port = htons(rt->hopper.ports[0]);

    if (initialize_ngtcp2(rt, server_name, config->allow_insecure,
                          error, error_cap) != 0) return -1;
    if (flush_quic_packets(rt, error, error_cap) != 0) return -1;
    return 0;
}

static int pump_quic_event(struct quic_runtime *rt, uint64_t deadline_ns,
                           char *error, size_t error_cap)
{
    uint64_t expiry;
    uint64_t wait_until = deadline_ns;
    int ready;

    if (runtime_stopped(rt)) {
        set_error(error, error_cap, "QUIC startup cancelled by signal");
        errno = ECANCELED;
        return -1;
    }
    expiry = ngtcp2_conn_get_expiry(rt->conn);
    if (expiry < wait_until) wait_until = expiry;
    if (rt->outbound_count > 0 && rt->outbound_retry_timer) {
        uint64_t retry_deadline = monotonic_ns() +
            (uint64_t)UDPC_QUIC_OUTBOUND_RETRY_MS * NGTCP2_MILLISECONDS;
        if (retry_deadline < wait_until) wait_until = retry_deadline;
    }
    if (wait_until <= monotonic_ns())
        ready = 0;
    else
        ready = wait_for_quic_event(rt, wait_until);
    if (ready < 0) {
        if (runtime_stopped(rt))
            set_error(error, error_cap, "QUIC startup cancelled by signal");
        else if (error && error_cap)
            (void)snprintf(error, error_cap, "poll UDP socket: %s", strerror(errno));
        return -1;
    }
    /* Always drain nonblocking, including timer and POLLOUT wakeups. */
    if (drain_quic_packets(rt, error, error_cap) != 0)
        return -1;
    if (rt->outbound_count > 0 &&
        flush_outbound_queue(rt, error, error_cap) != 0)
        return -1;
    if (runtime_stopped(rt)) {
        set_error(error, error_cap, "QUIC startup cancelled by signal");
        errno = ECANCELED;
        return -1;
    }

    /* Packet processing can arm or update QUIC timers. Use the latest expiry. */
    expiry = ngtcp2_conn_get_expiry(rt->conn);
    if (expiry != UINT64_MAX && monotonic_ns() >= expiry) {
        int rv = ngtcp2_conn_handle_expiry(rt->conn, monotonic_ns());
        if (rv != 0) {
            if (error && error_cap)
                (void)snprintf(error, error_cap, "QUIC timer expiry: %s", ngtcp2_strerror(rv));
            return -1;
        }
    }
    if (rt->callback_error[0] != '\0') {
        set_error(error, error_cap, rt->callback_error);
        return -1;
    }
    return flush_quic_packets(rt, error, error_cap);
}

int udpc_hysteria_next_timeout_ms(
    const struct udpc_hysteria_client *client)
{
    uint64_t expiry, now, delta_ms;
    if (client == NULL || client->rt.conn == NULL ||
        !client->rt.handshake_complete)
        return 0;
    expiry = ngtcp2_conn_get_expiry(client->rt.conn);
    if (expiry == UINT64_MAX)
        delta_ms = 10u;
    else {
        now = monotonic_ns();
        if (expiry <= now)
            delta_ms = 0;
        else
            delta_ms = (expiry - now + NGTCP2_MILLISECONDS - 1u) /
                       NGTCP2_MILLISECONDS;
        if (delta_ms > 10u) delta_ms = 10u;
    }
    if (client->rt.outbound_count > 0 &&
        client->rt.outbound_retry_timer &&
        delta_ms > UDPC_QUIC_OUTBOUND_RETRY_MS)
        delta_ms = UDPC_QUIC_OUTBOUND_RETRY_MS;
    return (int)delta_ms;
}

int udpc_hysteria_poll(struct udpc_hysteria_client *client,
                       unsigned int timeout_ms,
                       char *error, size_t error_cap)
{
    uint64_t deadline_ns;
    if (client == NULL || client->rt.conn == NULL || !client->rt.handshake_complete) {
        set_error(error, error_cap, "Hysteria QUIC connection is not ready");
        return -1;
    }
    deadline_ns = monotonic_ns() + (uint64_t)timeout_ms * NGTCP2_MILLISECONDS;
    if (pump_quic_event(&client->rt, deadline_ns, error, error_cap) != 0) return -1;
    if (error != NULL && error_cap > 0) error[0] = '\0';
    return 0;
}

int udpc_hysteria_wants_write(
    const struct udpc_hysteria_client *client)
{
    return client != NULL && client->rt.outbound_count > 0 &&
           !client->rt.outbound_retry_timer;
}

int udpc_hysteria_output_pending(
    const struct udpc_hysteria_client *client)
{
    return client != NULL && client->rt.outbound_count > 0;
}

int udpc_hysteria_flush(struct udpc_hysteria_client *client,
                        char *error, size_t error_cap)
{
    if (client == NULL || client->rt.conn == NULL ||
        !client->rt.handshake_complete) {
        set_error(error, error_cap, "Hysteria QUIC connection is not ready");
        return -1;
    }
    if (flush_quic_packets(&client->rt, error, error_cap) != 0) return -1;
    if (error != NULL && error_cap > 0) error[0] = '\0';
    return 0;
}

static int wait_for_quic_handshake(struct quic_runtime *rt, uint64_t start_ns,
                                   unsigned int timeout_ms,
                                   char *error, size_t error_cap)
{
    while (!rt->handshake_complete && elapsed_ms(start_ns) < timeout_ms &&
           !runtime_stopped(rt)) {
        uint64_t deadline_ns = start_ns + (uint64_t)timeout_ms * NGTCP2_MILLISECONDS;
        if (pump_quic_event(rt, deadline_ns, error, error_cap) != 0)
            return -1;
    }
    if (runtime_stopped(rt)) {
        set_error(error, error_cap, "QUIC startup cancelled by signal");
        return -1;
    }
    if (!rt->handshake_complete) {
        set_error(error, error_cap, "QUIC TLS handshake timed out");
        return -1;
    }
    return 0;
}

static int write_stream_request(struct quic_runtime *rt, int64_t stream_id,
                                const uint8_t *data, size_t datalen,
                                uint64_t deadline_ns,
                                char *error, size_t error_cap)
{
    size_t offset = 0;
    size_t *accepted_total = (stream_id == rt->control_stream_id)
                                ? &rt->control_tx_accepted : &rt->udp_tx_accepted;
    unsigned int attempts = 0;
    uint8_t packet[UDPC_QUIC_MAX_PACKET];
    int result = -1;

    while (offset < datalen) {
        ngtcp2_pkt_info pi;
        ngtcp2_ssize accepted = -1;
        ngtcp2_ssize nwrite;
        uint64_t now = monotonic_ns();
        int send_rv;

        if (runtime_stopped(rt)) {
            set_error(error, error_cap, "QUIC startup cancelled by signal");
            goto done;
        }
        if (rt->outbound_count > 0) {
            if (pump_quic_event(rt, deadline_ns, error, error_cap) != 0)
                goto done;
            continue;
        }
        if (now >= deadline_ns) {
            set_error(error, error_cap, "timeout writing Hysteria control stream");
            goto done;
        }
        if (++attempts > 512) {
            set_error(error, error_cap, "too many attempts writing Hysteria control stream");
            goto done;
        }

        memset(&pi, 0, sizeof(pi));
        nwrite = ngtcp2_conn_write_stream(rt->conn, &rt->path, &pi,
                                          packet, UDPC_QUIC_MAX_PACKET, &accepted,
                                          0, stream_id, data + offset,
                                          datalen - offset, now);
        if (nwrite == NGTCP2_ERR_STREAM_DATA_BLOCKED ||
            nwrite == NGTCP2_ERR_STREAM_ID_BLOCKED) {
            if (pump_quic_event(rt, deadline_ns, error, error_cap) != 0)
                goto done;
            continue;
        }
        if (nwrite < 0) {
            if (error && error_cap)
                (void)snprintf(error, error_cap, "ngtcp2_conn_write_stream: %s",
                               ngtcp2_strerror((int)nwrite));
            goto done;
        }
        if (accepted > 0) {
            if ((uint64_t)accepted > datalen - offset) {
                set_error(error, error_cap, "ngtcp2 accepted too many stream bytes");
                goto done;
            }
            offset += (size_t)accepted;
            *accepted_total += (size_t)accepted;
        }
        if (nwrite > 0) {
            send_rv = send_quic_packet(rt, packet, (size_t)nwrite,
                                       error, error_cap);
            if (send_rv < 0) goto done;
            if (send_rv == 0)
                ngtcp2_conn_update_pkt_tx_time(rt->conn, now);
        }
        if (nwrite == 0) {
            if (flush_quic_packets(rt, error, error_cap) != 0)
                goto done;
            if (accepted <= 0 && pump_quic_event(rt, deadline_ns, error, error_cap) != 0)
                goto done;
        }
    }
    result = flush_quic_packets(rt, error, error_cap);

done:

    return result;
}

static uint16_t read_be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static int wait_for_response(struct quic_runtime *rt,
                             uint8_t *buffer, size_t *received,
                             size_t header_len, size_t msg_len_offset,
                             uint64_t deadline_ns,
                             size_t *response_len,
                             char *error, size_t error_cap)
{
    size_t needed;
    while (*received < header_len) {
        if (monotonic_ns() >= deadline_ns) {
            set_error(error, error_cap, "timeout waiting for Hysteria stream response header");
            return -1;
        }
        if (pump_quic_event(rt, deadline_ns, error, error_cap) != 0) return -1;
    }
    needed = header_len + (size_t)read_be16(buffer + msg_len_offset);
    if (needed > (header_len == 19 ? sizeof(rt->control_rx)
                                    : UDPC_UDP_SESSION_RESPONSE_MAX)) {
        set_error(error, error_cap, "Hysteria stream response length exceeds buffer");
        return -1;
    }
    while (*received < needed) {
        if (monotonic_ns() >= deadline_ns) {
            set_error(error, error_cap, "timeout waiting for Hysteria stream response payload");
            return -1;
        }
        if (pump_quic_event(rt, deadline_ns, error, error_cap) != 0) return -1;
    }
    *response_len = needed;
    return 0;
}

static int udp_session_write_request_progress(
    struct udpc_hysteria_udp_session *session,
    char *error, size_t error_cap)
{
    struct quic_runtime *rt = session->rt;
    uint8_t packet[UDPC_QUIC_MAX_PACKET];
    ngtcp2_pkt_info pi;
    ngtcp2_ssize accepted = -1;
    ngtcp2_ssize nwrite;
    uint64_t now;
    size_t remaining = sizeof(udpc_udp_association_request_bytes) -
                       session->request_offset;

    if (remaining == 0) return 1;
    if (rt->outbound_count > 0) return 0;

    now = monotonic_ns();
    memset(&pi, 0, sizeof(pi));
    nwrite = ngtcp2_conn_write_stream(
        rt->conn, &rt->path, &pi, packet, UDPC_QUIC_MAX_PACKET, &accepted,
        0, session->stream_id,
        udpc_udp_association_request_bytes + session->request_offset,
        remaining, now);

    if (nwrite == NGTCP2_ERR_STREAM_DATA_BLOCKED ||
        nwrite == NGTCP2_ERR_STREAM_ID_BLOCKED) {

        if (flush_quic_packets(rt, error, error_cap) != 0) return -1;
        return 0;
    }
    if (nwrite < 0) {
        if (error != NULL && error_cap > 0)
            (void)snprintf(error, error_cap,
                "write Hysteria UDP association request: %s",
                ngtcp2_strerror((int)nwrite));

        return -1;
    }

    if (accepted > 0) {
        if ((uint64_t)accepted > remaining) {
            set_error(error, error_cap,
                      "ngtcp2 accepted too many UDP association request bytes");

            return -1;
        }
        session->request_offset += (size_t)accepted;
        rt->udp_tx_accepted += (uint64_t)accepted;
    }
    if (nwrite > 0) {
        int send_rv = send_quic_packet(rt, packet, (size_t)nwrite,
                                       error, error_cap);
        if (send_rv < 0) {

            return -1;
        }
        if (send_rv == 0)
            ngtcp2_conn_update_pkt_tx_time(rt->conn, now);
    }

    if (flush_quic_packets(rt, error, error_cap) != 0) return -1;
    return session->request_offset ==
        sizeof(udpc_udp_association_request_bytes) ? 1 : 0;
}

int udpc_hysteria_udp_session_open_start(
    struct udpc_hysteria_client *client,
    struct udpc_hysteria_udp_session **session_out,
    char *error, size_t error_cap)
{
    struct quic_runtime *rt;
    struct udpc_hysteria_udp_session *session;

    if (session_out != NULL) *session_out = NULL;
    if (client == NULL || session_out == NULL) {
        set_error(error, error_cap, "invalid Hysteria UDP session open arguments");
        return -1;
    }
    rt = &client->rt;
    if (rt->conn == NULL || !rt->handshake_complete) {
        set_error(error, error_cap, "Hysteria QUIC connection is not ready");
        return -1;
    }
    if (rt->udp_session_count >= UDPC_MAX_UDP_SESSIONS) {
        set_error(error, error_cap, "Hysteria UDP association limit reached");
        return -1;
    }

    session = (struct udpc_hysteria_udp_session *)calloc(1, sizeof(*session));
    if (session == NULL) {
        set_error(error, error_cap, "allocate Hysteria UDP association state");
        return -1;
    }
    session->rt = rt;
    session->stream_id = -1;
    session->opening = 1;
    session->open_deadline_ns = monotonic_ns() +
        (uint64_t)UDPC_QUIC_DEFAULT_TIMEOUT_MS * NGTCP2_MILLISECONDS;
    session->next = rt->udp_sessions;
    rt->udp_sessions = session;
    rt->udp_session_count++;
    rt->phase = "Hysteria UDP association open";
    *session_out = session;
    if (error != NULL && error_cap > 0) error[0] = '\0';
    return 0;
}

int udpc_hysteria_udp_session_open_progress(
    struct udpc_hysteria_udp_session *session,
    char *error, size_t error_cap)
{
    struct quic_runtime *rt;
    struct udpc_udp_association_response association;
    uint64_t now;
    size_t needed;
    int64_t stream_id = -1;
    int rv;

    if (session == NULL || session->rt == NULL || session->user_closed) {
        set_error(error, error_cap, "invalid or closed Hysteria UDP session open");
        return -1;
    }
    if (!session->opening) return session->response_received ? 1 : -1;
    rt = session->rt;
    if (rt->conn == NULL || !rt->handshake_complete) {
        set_error(error, error_cap, "Hysteria QUIC connection is not ready");
        return -1;
    }
    if (error != NULL && error_cap > 0) error[0] = '\0';
    now = monotonic_ns();
    if (now >= session->open_deadline_ns) {
        set_error(error, error_cap,
                  "timeout waiting for Hysteria UDP association response");
        return -1;
    }

    rt->phase = "Hysteria UDP association open";
    if (session->stream_id < 0) {
        rv = ngtcp2_conn_open_bidi_stream(rt->conn, &stream_id, NULL);
        if (rv == NGTCP2_ERR_STREAM_ID_BLOCKED) {
            if (flush_quic_packets(rt, error, error_cap) != 0) return -1;
            return 0;
        }
        if (rv != 0) {
            if (error != NULL && error_cap > 0)
                (void)snprintf(error, error_cap,
                    "open Hysteria UDP association stream: %s",
                    ngtcp2_strerror(rv));
            return -1;
        }
        session->stream_id = stream_id;
    }

    if (session->request_offset <
        sizeof(udpc_udp_association_request_bytes)) {
        rv = udp_session_write_request_progress(session, error, error_cap);
        if (rv <= 0) return rv;
    }

    if (session->stream_closed && session->response_len < 7u) {
        set_error(error, error_cap,
                  session->stream_reset
                    ? "UDP Custom reset the UDP association stream before its response"
                    : "UDP Custom closed the UDP association stream before its response");
        return -1;
    }
    if (session->response_len < 7u) return 0;

    needed = 7u + (size_t)read_be16(session->response_data + 5u);
    if (needed > UDPC_UDP_SESSION_RESPONSE_MAX) {
        set_error(error, error_cap,
                  "Hysteria UDP association response exceeds buffer");
        return -1;
    }
    if (session->response_len < needed) {
        if (session->stream_closed) {
            set_error(error, error_cap,
                      "UDP Custom closed the UDP association response early");
            return -1;
        }
        return 0;
    }

    if (udpc_decode_udp_association_response(session->response_data, needed,
                                             &association) != 0) {
        set_error(error, error_cap,
                  "decode Hysteria UDP association response");
        return -1;
    }
    if (!association.accepted) {
        if (error != NULL && error_cap > 0)
            (void)snprintf(error, error_cap,
                "UDP Custom rejected UDP association: %.*s",
                (int)association.message_len,
                association.message_len
                    ? (const char *)association.message : "");
        return -1;
    }
    if (find_udp_session_id(rt, association.session_id, session) != NULL) {
        set_error(error, error_cap,
                  "Hysteria server reused an active UDP Session ID");
        return -1;
    }

    session->session_id = association.session_id;
    session->defragger = udpc_defragger_new();
    if (session->defragger == NULL) {
        set_error(error, error_cap,
                  "allocate Hysteria UDP session reassembler");
        return -1;
    }
    session->response_received = 1;
    session->opening = 0;
    rt->phase = "Hysteria UDP association";
    if (error != NULL && error_cap > 0) error[0] = '\0';
    return 1;
}

int udpc_hysteria_udp_session_open(
    struct udpc_hysteria_client *client,
    struct udpc_hysteria_udp_session **session_out,
    char *error, size_t error_cap)
{
    struct udpc_hysteria_udp_session *session = NULL;
    int rv;

    if (session_out != NULL) *session_out = NULL;
    if (udpc_hysteria_udp_session_open_start(
            client, &session, error, error_cap) != 0)
        return -1;
    *session_out = session;

    for (;;) {
        rv = udpc_hysteria_udp_session_open_progress(
            session, error, error_cap);
        if (rv > 0) return 0;
        if (rv < 0) {
            udpc_hysteria_udp_session_close(session);
            *session_out = NULL;
            return -1;
        }
        if (pump_quic_event(session->rt, session->open_deadline_ns,
                            error, error_cap) != 0) {
            udpc_hysteria_udp_session_close(session);
            *session_out = NULL;
            return -1;
        }
    }
}

int udpc_hysteria_connect(const struct udpc_hysteria_config *config,
                          struct udpc_hysteria_client **client_out,
                          struct udpc_hysteria_result *result,
                          char *error, size_t error_cap)
{
    struct udpc_hysteria_client *client;
    struct quic_runtime *rt;
    struct udpc_client_hello hello;
    struct udpc_server_hello server_hello;
    size_t hello_capacity, response_len;
    size_t username_len, password_len;
    int64_t stream_id;
    uint64_t start_ns, deadline_ns;
    unsigned int timeout_ms;
    uint64_t send_bps, recv_bps;
    unsigned int receive_window_mib, connection_receive_window_mib;
    unsigned int idle_timeout_sec;
    int disable_pmtud;

    if (client_out != NULL) *client_out = NULL;
    if (result != NULL) memset(result, 0, sizeof(*result));
    if (config == NULL || client_out == NULL ||
        config->transport.server_host == NULL ||
        config->transport.port_spec == NULL ||
        config->username == NULL || config->password == NULL ||
        config->username[0] == '\0' || config->password[0] == '\0') {
        set_error(error, error_cap, "server, UDP ports, username, and password are required");
        return -1;
    }

    receive_window_mib = config->receive_window_mib
        ? config->receive_window_mib : UDPC_DEFAULT_TCP_STREAM_RX_WINDOW_MIB;
    connection_receive_window_mib = config->connection_receive_window_mib
        ? config->connection_receive_window_mib
        : UDPC_DEFAULT_TCP_CONNECTION_RX_WINDOW_MIB;
    idle_timeout_sec = config->udp_idle_timeout_sec
        ? config->udp_idle_timeout_sec : UDPC_DEFAULT_IDLE_TIMEOUT_SEC;
    disable_pmtud = config->disable_pmtud;
    if (receive_window_mib < UDPC_MIN_TCP_STREAM_RX_WINDOW_MIB ||
        receive_window_mib > UDPC_MAX_TCP_STREAM_RX_WINDOW_MIB) {
        set_error(error, error_cap, "Receive Window must be between 1 and 16 MiB");
        return -1;
    }
    if (connection_receive_window_mib < UDPC_MIN_TCP_CONNECTION_RX_WINDOW_MIB ||
        connection_receive_window_mib > UDPC_MAX_TCP_CONNECTION_RX_WINDOW_MIB ||
        connection_receive_window_mib < receive_window_mib) {
        set_error(error, error_cap,
                  "TCP connection receive window must be 1-64 MiB and at least the per-stream window");
        return -1;
    }
    if (idle_timeout_sec < UDPC_MIN_IDLE_TIMEOUT_SEC ||
        idle_timeout_sec > UDPC_MAX_IDLE_TIMEOUT_SEC) {
        set_error(error, error_cap, "UDP idle timeout must be between 30 and 300 seconds");
        return -1;
    }
    if (disable_pmtud != 0 && disable_pmtud != 1) {
        set_error(error, error_cap, "Disable Path MTU Discovery must be 0 or 1");
        return -1;
    }

    client = (struct udpc_hysteria_client *)calloc(1, sizeof(*client));
    if (client == NULL) {
        set_error(error, error_cap, "allocate Hysteria client");
        return -1;
    }
    rt = &client->rt;
    rt->fd = -1;
    timeout_ms = config->transport.timeout_ms ? config->transport.timeout_ms : 10000u;

    if (prepare_runtime(rt, &config->transport, receive_window_mib,
                        connection_receive_window_mib,
                        idle_timeout_sec, disable_pmtud,
                        error, error_cap) != 0)
        goto fail;
    rt->max_udp_datagram_wire_size = config->max_udp_datagram_wire_size;
    start_ns = monotonic_ns();
    if (wait_for_quic_handshake(rt, start_ns, timeout_ms, error, error_cap) != 0)
        goto fail;

    username_len = strlen(config->username);
    password_len = strlen(config->password);
    if (username_len > UINT16_MAX || password_len > UINT16_MAX ||
        username_len > SIZE_MAX - 21u || password_len > SIZE_MAX - 21u - username_len) {
        set_error(error, error_cap, "username or password is too long");
        goto fail;
    }
    hello_capacity = 21u + username_len + password_len;
    rt->control_tx = (uint8_t *)malloc(hello_capacity);
    if (rt->control_tx == NULL) {
        set_error(error, error_cap, "allocate Hysteria ClientHello");
        goto fail;
    }

    send_bps = config->send_bps ? config->send_bps : 6250000u;
    recv_bps = config->recv_bps ? config->recv_bps : 1250000u;
    hello.send_bps = send_bps;
    hello.recv_bps = recv_bps;
    hello.user = (const uint8_t *)config->username;
    hello.user_len = username_len;
    hello.auth = (const uint8_t *)config->password;
    hello.auth_len = password_len;
    if (udpc_encode_client_hello(&hello, rt->control_tx, hello_capacity,
                                 &rt->control_tx_len) != 0) {
        set_error(error, error_cap, "encode native Hysteria ClientHello");
        goto fail;
    }

    rt->phase = "Hysteria ClientHello";
    if (ngtcp2_conn_open_bidi_stream(rt->conn, &stream_id, NULL) != 0) {
        set_error(error, error_cap, "open Hysteria control stream");
        goto fail;
    }
    rt->control_stream_id = stream_id;
    rt->control_rx_len = 0;
    deadline_ns = monotonic_ns() + (uint64_t)timeout_ms * NGTCP2_MILLISECONDS;
    if (write_stream_request(rt, stream_id, rt->control_tx, rt->control_tx_len,
                             deadline_ns, error, error_cap) != 0)
        goto fail;
    if (wait_for_response(rt, rt->control_rx, &rt->control_rx_len,
                          19, 17, deadline_ns, &response_len,
                          error, error_cap) != 0)
        goto fail;

    if (udpc_decode_server_hello(rt->control_rx, response_len, &server_hello) != 0) {
        set_error(error, error_cap, "decode Hysteria ServerHello");
        goto fail;
    }
    rt->server_send_bps = server_hello.send_bps;
    rt->server_recv_bps = server_hello.recv_bps;
    if (!server_hello.accepted) {
        if (error && error_cap)
            (void)snprintf(error, error_cap, "UDP Custom rejected ClientHello: %.*s",
                           (int)server_hello.message_len,
                           server_hello.message_len ? (const char *)server_hello.message : "");
        goto fail;
    }

    rt->phase = "Hysteria UDP association";
    if (udpc_hysteria_udp_session_open(client,
            &client->default_udp_session, error, error_cap) != 0)
        goto fail;
    client->session_id = client->default_udp_session->session_id;
    rt->session_id = client->session_id;
    if (result != NULL) {
        result->session_id = client->session_id;
        result->client_send_bps = send_bps;
        result->client_recv_bps = recv_bps;
        result->server_send_bps = server_hello.send_bps;
        result->server_recv_bps = server_hello.recv_bps;
        result->tx_packets = rt->tx_packets;
        result->rx_packets = rt->rx_packets;
        result->elapsed_ms = elapsed_ms(start_ns);
    }
    if (error != NULL && error_cap > 0) error[0] = '\0';
    *client_out = client;
    return 0;

fail:
    cleanup_runtime(rt);
    free(client);
    return -1;
}

uint32_t udpc_hysteria_udp_session_id(
    const struct udpc_hysteria_udp_session *session)
{
    return session && !session->user_closed ? session->session_id : 0;
}

void udpc_hysteria_udp_session_close(
    struct udpc_hysteria_udp_session *session)
{
    struct quic_runtime *rt;
    int64_t stream_id;

    if (session == NULL || session->user_closed) return;
    rt = session->rt;
    session->user_closed = 1;
    stream_id = session->stream_id;

    if (rt != NULL && rt->conn != NULL &&
        stream_id >= 0 && !session->stream_closed) {
        (void)ngtcp2_conn_shutdown_stream(
            rt->conn, 0, stream_id, UDPC_UDP_SESSION_CLOSE_ERROR);
        (void)flush_quic_packets(rt, NULL, 0);
    }
    if (rt != NULL) {
        discard_pending_datagrams_for_session(rt, session->session_id);
        unlink_udp_session(rt, session);
    }
    else
        free_udp_session(session);
}

void udpc_hysteria_close(struct udpc_hysteria_client *client)
{
    if (client == NULL) return;
    cleanup_runtime(&client->rt);
    free(client);
}

uint32_t udpc_hysteria_session_id(const struct udpc_hysteria_client *client)
{
    return client ? client->session_id : 0;
}

void udpc_hysteria_get_transport_stats(
    const struct udpc_hysteria_client *client,
    struct udpc_hysteria_transport_stats *stats)
{
    const struct quic_runtime *rt;
    if (stats == NULL) return;
    memset(stats, 0, sizeof(*stats));
    if (client == NULL) return;
    rt = &client->rt;
    stats->tx_packets = rt->tx_packets;
    stats->rx_packets = rt->rx_packets;
    stats->quic_rx_packets = rt->rx_quic_packets;
    stats->datagrams_received = rt->datagrams_received;
    stats->datagrams_accepted = rt->datagrams_accepted;
    stats->datagrams_tx_congestion_dropped =
        rt->datagrams_tx_congestion_dropped;
    stats->datagram_callbacks = rt->datagram_callbacks;
    stats->datagrams_oversize_dropped = rt->datagrams_oversize_dropped;
    stats->datagrams_queue_dropped = rt->datagrams_queue_dropped;
    stats->datagrams_decode_failed = rt->datagrams_decode_failed;
    stats->datagrams_session_mismatch = rt->datagrams_session_mismatch;
    stats->datagram_fragments_fed = rt->datagram_fragments_fed;
    stats->datagram_messages_reassembled = rt->datagram_messages_reassembled;
    stats->last_callback_datagram_len = rt->last_callback_datagram_len;
    stats->max_callback_datagram_len = rt->max_callback_datagram_len;
    stats->rx_discard_packets = rt->rx_discard_packets;
    stats->rx_error_packets = rt->rx_error_packets;
    stats->rx_xplus_error_packets = rt->rx_xplus_error_packets;
    stats->rx_truncated_packets = rt->rx_truncated_packets;
    stats->last_rx_wrapped_len = rt->last_rx_wrapped_len;
    stats->max_rx_wrapped_len = rt->max_rx_wrapped_len;
    stats->last_rx_quic_payload_len = rt->last_rx_quic_payload_len;
    stats->max_rx_quic_payload_len = rt->max_rx_quic_payload_len;
    stats->local_max_datagram_frame_size = rt->local_max_datagram_frame_size;
    {
        const ngtcp2_transport_params *peer =
            ngtcp2_conn_get_remote_transport_params(rt->conn);
        stats->peer_max_datagram_frame_size =
            peer != NULL ? peer->max_datagram_frame_size : 0;
    }
    stats->last_datagram_wire_len = rt->last_datagram_wire_len;
    stats->last_quic_packet_len = rt->last_quic_packet_len;
    stats->last_xplus_packet_len = rt->last_xplus_packet_len;
    if (rt->conn != NULL) {
        ngtcp2_conn_info info;
        const struct udpc_hysteria_tcp_stream *stream;

        memset(&info, 0, sizeof(info));
        ngtcp2_conn_get_conn_info(rt->conn, &info);
        stats->latest_rtt_ns = info.latest_rtt;
        stats->min_rtt_ns = info.min_rtt;
        stats->smoothed_rtt_ns = info.smoothed_rtt;
        stats->rttvar_ns = info.rttvar;
        stats->cwnd_bytes = info.cwnd;
        stats->ssthresh_bytes = info.ssthresh;
        stats->bytes_in_flight = info.bytes_in_flight;
        stats->pto_ns = ngtcp2_conn_get_pto(rt->conn);

        for (stream = rt->tcp_streams; stream != NULL; stream = stream->next) {
            if (!stream->user_closed && !stream->quic_closed) {
                stats->active_tcp_streams++;
                stats->stream_loss_packets +=
                    (uint64_t)ngtcp2_conn_get_stream_loss_count(
                        rt->conn, stream->stream_id);
            }
        }
    }
    stats->tcp_stream_rx_bytes = rt->tcp_stream_rx_bytes;
    stats->tcp_stream_rx_callbacks = rt->tcp_stream_rx_callbacks;
    stats->tcp_stream_app_read_bytes = rt->tcp_stream_app_read_bytes;
    stats->tcp_stream_abandoned_rx_bytes = rt->tcp_stream_abandoned_rx_bytes;
    stats->tcp_stream_buffered_bytes = (uint64_t)rt->tcp_stream_buffered_bytes;
    stats->tcp_stream_buffered_peak_bytes =
        (uint64_t)rt->tcp_stream_buffered_peak_bytes;
}

static struct udpc_pending_datagram *pop_pending_datagram_for_session(
    struct quic_runtime *rt, uint32_t session_id)
{
    struct udpc_pending_datagram **cursor;
    struct udpc_pending_datagram *previous = NULL;

    if (rt == NULL) return NULL;
    cursor = &rt->datagram_head;
    while (*cursor != NULL) {
        struct udpc_pending_datagram *entry = *cursor;
        struct udpc_udp_datagram decoded;

        if (udpc_decode_udp_datagram(entry->data, entry->len, &decoded) != 0) {
            *cursor = entry->next;
            if (rt->datagram_tail == entry) rt->datagram_tail = previous;
            if (rt->datagram_queue_count > 0) rt->datagram_queue_count--;
            if (rt->datagram_queue_bytes >= entry->len)
                rt->datagram_queue_bytes -= entry->len;
            else
                rt->datagram_queue_bytes = 0;
            rt->datagrams_decode_failed++;
            free(entry->data);
            free(entry);
            continue;
        }

        if (decoded.session_id != session_id) {
            previous = entry;
            cursor = &entry->next;
            continue;
        }

        *cursor = entry->next;
        if (rt->datagram_tail == entry) rt->datagram_tail = previous;
        entry->next = NULL;
        if (rt->datagram_queue_count > 0) rt->datagram_queue_count--;
        if (rt->datagram_queue_bytes >= entry->len)
            rt->datagram_queue_bytes -= entry->len;
        else
            rt->datagram_queue_bytes = 0;
        return entry;
    }
    return NULL;
}

static void discard_pending_datagrams_for_session(
    struct quic_runtime *rt, uint32_t session_id)
{
    struct udpc_pending_datagram **cursor;
    struct udpc_pending_datagram *previous = NULL;

    if (rt == NULL) return;
    cursor = &rt->datagram_head;
    while (*cursor != NULL) {
        struct udpc_pending_datagram *entry = *cursor;
        struct udpc_udp_datagram decoded;
        int drop = udpc_decode_udp_datagram(
            entry->data, entry->len, &decoded) != 0 ||
            decoded.session_id == session_id;

        if (!drop) {
            previous = entry;
            cursor = &entry->next;
            continue;
        }

        *cursor = entry->next;
        if (rt->datagram_tail == entry) rt->datagram_tail = previous;
        if (rt->datagram_queue_count > 0) rt->datagram_queue_count--;
        if (rt->datagram_queue_bytes >= entry->len)
            rt->datagram_queue_bytes -= entry->len;
        else
            rt->datagram_queue_bytes = 0;
        free(entry->data);
        free(entry);
    }
}

/*
 * Submit one QUIC DATAGRAM without waiting for congestion control or peer I/O.
 * Return 0=accepted, 1=dropped because ngtcp2 could not accept it, -1=fatal.
 */
static int send_one_quic_datagram(struct quic_runtime *rt,
                                  const uint8_t *wire, size_t wire_len,
                                  uint64_t dgram_id,
                                  char *error, size_t error_cap)
{
    uint8_t packet[UDPC_QUIC_MAX_PACKET];
    ngtcp2_vec vec;
    ngtcp2_pkt_info pi;
    ngtcp2_ssize nwrite;
    uint64_t now;
    int accepted = 0;

    if (rt->outbound_count > 0) {
        rt->datagrams_tx_congestion_dropped++;
        return 1;
    }
    vec.base = (uint8_t *)wire;
    vec.len = wire_len;
    memset(&pi, 0, sizeof(pi));
    now = monotonic_ns();
    nwrite = ngtcp2_conn_writev_datagram(
        rt->conn, &rt->path, &pi, packet, sizeof(packet),
        &accepted, NGTCP2_WRITE_DATAGRAM_FLAG_NONE, dgram_id,
        &vec, 1, now);
    if (nwrite < 0) {
        if (error && error_cap)
            (void)snprintf(error, error_cap,
                "ngtcp2_conn_writev_datagram: %s", ngtcp2_strerror((int)nwrite));
        return -1;
    }
    if (nwrite > 0) {
        int send_rv;
        rt->last_quic_packet_len = (size_t)nwrite;
        send_rv = send_quic_packet(rt, packet, (size_t)nwrite,
                                   error, error_cap);
        if (send_rv < 0) return -1;
        rt->last_xplus_packet_len = (size_t)nwrite + UDPC_XPLUS_SALT_SIZE;
        if (send_rv == 0)
            ngtcp2_conn_update_pkt_tx_time(rt->conn, now);
    }
    if (accepted == 0) {
        rt->datagrams_tx_congestion_dropped++;
        return 1;
    }
    rt->datagrams_accepted++;
    rt->last_datagram_wire_len = wire_len;
    return 0;
}

int udpc_hysteria_udp_session_send(
    struct udpc_hysteria_udp_session *session,
    const char *host, uint16_t port,
    const uint8_t *payload, size_t payload_len,
    size_t *frames_queued, char *error, size_t error_cap)
{
    struct quic_runtime *rt;
    const ngtcp2_transport_params *remote_params;
    struct udpc_udp_datagram input;
    struct udpc_udp_datagram *fragments = NULL;
    size_t host_len, max_wire_size, fragment_count = 0, i, sent_count = 0;
    uint8_t random_id[2];
    int rv = -1;

    if (frames_queued != NULL) *frames_queued = 0;
    if (session == NULL || session->rt == NULL || session->user_closed ||
        session->stream_closed || session->stream_reset ||
        host == NULL || host[0] == '\0' || port == 0 ||
        (payload == NULL && payload_len != 0) ||
        payload_len > UDPC_MAX_UDP_PAYLOAD) {
        set_error(error, error_cap, "invalid or closed Hysteria UDP session send arguments");
        return -1;
    }
    rt = session->rt;
    if (rt->conn == NULL || !rt->handshake_complete) {
        set_error(error, error_cap, "Hysteria QUIC connection is not ready");
        return -1;
    }
    host_len = strlen(host);
    if (host_len == 0 || host_len > UINT16_MAX) {
        set_error(error, error_cap, "Hysteria UDP destination host is too long");
        return -1;
    }
    remote_params = ngtcp2_conn_get_remote_transport_params(rt->conn);
    if (remote_params == NULL || remote_params->max_datagram_frame_size == 0) {
        set_error(error, error_cap, "UDP Custom peer did not negotiate QUIC DATAGRAM support");
        return -1;
    }
    max_wire_size = (size_t)(remote_params->max_datagram_frame_size > UDPC_QUIC_DATAGRAM_LIMIT
        ? UDPC_QUIC_DATAGRAM_LIMIT : remote_params->max_datagram_frame_size);
    /*
     * RFC 9221 max_datagram_frame_size includes the DATAGRAM type and length.
     * The Go reference reports payload=1197 for a 1200-byte frame limit, then
     * reserves another 64 bytes for the enclosing QUIC packet overhead.
     */
    if (max_wire_size <= UDPC_QUIC_DATAGRAM_FRAME_HEADER +
                         UDPC_DATAGRAM_FRAME_OVERHEAD + 14u + host_len) {
        set_error(error, error_cap, "negotiated QUIC DATAGRAM size is too small");
        return -1;
    }
    max_wire_size -= UDPC_QUIC_DATAGRAM_FRAME_HEADER +
                     UDPC_DATAGRAM_FRAME_OVERHEAD;
    /* Keep the default conservative cap, with an optional lower diagnostic cap. */
    {
        size_t configured_cap = rt->max_udp_datagram_wire_size != 0
            ? rt->max_udp_datagram_wire_size
            : UDPC_HYSTERIA_DATAGRAM_PAYLOAD_BUDGET;
        if (max_wire_size > configured_cap)
            max_wire_size = configured_cap;
    }

    memset(&input, 0, sizeof(input));
    input.session_id = session->session_id;
    input.host = (const uint8_t *)host;
    input.host_len = host_len;
    input.port = port;
    input.fragment = 0;
    input.fragments = 1;
    input.data = payload;
    input.data_len = payload_len;
    if (gnutls_rnd(GNUTLS_RND_NONCE, random_id, sizeof(random_id)) < 0) {
        set_error(error, error_cap, "generate Hysteria UDP message ID");
        return -1;
    }
    input.message_id = (uint16_t)(((uint16_t)random_id[0] << 8) | random_id[1]);
    if (input.message_id == 0) input.message_id = 1;

    fragments = (struct udpc_udp_datagram *)calloc(
        UDPC_MAX_UDP_FRAGMENTS, sizeof(*fragments));
    if (fragments == NULL) {
        set_error(error, error_cap, "allocate Hysteria UDP fragments");
        return -1;
    }
    if (udpc_fragment_udp_datagram(&input, max_wire_size, fragments,
            UDPC_MAX_UDP_FRAGMENTS, &fragment_count) != 0) {
        if (error && error_cap)
            (void)snprintf(error, error_cap, "fragment Hysteria UDP payload: %s", strerror(errno));
        goto done;
    }

    rt->phase = "Hysteria UDP DATAGRAM send";
    for (i = 0; i < fragment_count; i++) {
        size_t wire_cap = 14u + host_len + fragments[i].data_len;
        size_t wire_len = 0;
        uint8_t *wire = (uint8_t *)malloc(wire_cap ? wire_cap : 1u);
        if (wire == NULL) {
            set_error(error, error_cap, "allocate Hysteria UDP wire frame");
            goto done;
        }
        if (udpc_encode_udp_datagram(&fragments[i], wire, wire_cap, &wire_len) != 0) {
            free(wire);
            set_error(error, error_cap, "encode Hysteria UDP DATAGRAM frame");
            goto done;
        }
        {
            int send_rv = send_one_quic_datagram(
                rt, wire, wire_len, ++rt->next_datagram_id, error, error_cap);
            free(wire);
            if (send_rv < 0)
                goto done;
            if (send_rv > 0) {
                /* A fragmented datagram cannot be reassembled if one fragment
                 * is rejected. Discard the remainder rather than blocking. */
                rt->datagrams_tx_congestion_dropped +=
                    (uint64_t)(fragment_count - i - 1u);
                rv = 0;
                if (frames_queued != NULL) *frames_queued = 0;
                if (error != NULL && error_cap > 0) error[0] = '\0';
                goto done;
            }
        }
        sent_count++;
        if (frames_queued != NULL) *frames_queued = sent_count;
    }
    rv = 0;
    if (error != NULL && error_cap > 0) error[0] = '\0';

done:
    free(fragments);
    return rv;
}

int udpc_hysteria_udp_session_has_pending(
    const struct udpc_hysteria_udp_session *session)
{
    const struct udpc_pending_datagram *entry;
    if (session == NULL || session->rt == NULL || session->user_closed)
        return 0;
    for (entry = session->rt->datagram_head; entry != NULL; entry = entry->next)
        if (entry->session_id == session->session_id) return 1;
    return 0;
}

int udpc_hysteria_send_udp(struct udpc_hysteria_client *client,
                           const char *host, uint16_t port,
                           const uint8_t *payload, size_t payload_len,
                           size_t *frames_queued,
                           char *error, size_t error_cap)
{
    if (client == NULL || client->default_udp_session == NULL) {
        if (frames_queued != NULL) *frames_queued = 0;
        set_error(error, error_cap, "default Hysteria UDP association is unavailable");
        return -1;
    }
    return udpc_hysteria_udp_session_send(client->default_udp_session,
        host, port, payload, payload_len, frames_queued, error, error_cap);
}

int udpc_hysteria_udp_session_receive_available(
    struct udpc_hysteria_udp_session *session,
    struct udpc_udp_datagram *result,
    char *error, size_t error_cap)
{
    struct quic_runtime *rt;

    if (result != NULL) memset(result, 0, sizeof(*result));
    if (session == NULL || session->rt == NULL || session->user_closed ||
        session->stream_closed || session->stream_reset || result == NULL) {
        set_error(error, error_cap, "invalid or closed Hysteria UDP session receive arguments");
        return -1;
    }
    rt = session->rt;
    if (rt->conn == NULL || !rt->handshake_complete || session->defragger == NULL) {
        set_error(error, error_cap, "Hysteria UDP session is not ready");
        return -1;
    }

    for (;;) {
        struct udpc_pending_datagram *entry =
            pop_pending_datagram_for_session(rt, session->session_id);
        struct udpc_udp_datagram fragment;
        int ready = 0;

        if (entry == NULL) {
            if (error != NULL && error_cap > 0) error[0] = '\0';
            return 0;
        }

        if (udpc_decode_udp_datagram(entry->data, entry->len, &fragment) != 0) {
            free(entry->data);
            free(entry);
            rt->datagrams_decode_failed++;
            continue;
        }
        rt->datagram_fragments_fed++;
        if (udpc_defragger_feed(session->defragger, &fragment,
                monotonic_ns() / NGTCP2_MILLISECONDS, result, &ready) != 0) {
            free(entry->data);
            free(entry);
            set_error(error, error_cap, "reassemble Hysteria UDP session DATAGRAM");
            return -1;
        }
        free(entry->data);
        free(entry);
        if (ready) {
            rt->datagram_messages_reassembled++;
            if (error != NULL && error_cap > 0) error[0] = '\0';
            return 1;
        }
    }
}

int udpc_hysteria_receive_udp_available(
    struct udpc_hysteria_client *client,
    struct udpc_udp_datagram *result,
    char *error, size_t error_cap)
{
    if (client == NULL || client->default_udp_session == NULL) {
        if (result != NULL) memset(result, 0, sizeof(*result));
        set_error(error, error_cap, "default Hysteria UDP association is unavailable");
        return -1;
    }
    return udpc_hysteria_udp_session_receive_available(
        client->default_udp_session, result, error, error_cap);
}

int udpc_hysteria_udp_session_receive(
    struct udpc_hysteria_udp_session *session,
    unsigned int timeout_ms,
    struct udpc_udp_datagram *result,
    char *error, size_t error_cap)
{
    uint64_t deadline_ns;

    if (result != NULL) memset(result, 0, sizeof(*result));
    if (session == NULL || session->rt == NULL || session->user_closed ||
        result == NULL) {
        set_error(error, error_cap, "invalid Hysteria UDP session receive arguments");
        return -1;
    }
    if (timeout_ms == 0) timeout_ms = 10000u;
    deadline_ns = monotonic_ns() + (uint64_t)timeout_ms * NGTCP2_MILLISECONDS;
    session->rt->phase = "Hysteria UDP DATAGRAM receive";

    for (;;) {
        int rv = udpc_hysteria_udp_session_receive_available(
            session, result, error, error_cap);
        if (rv > 0) return 0;
        if (rv < 0) return -1;
        if (monotonic_ns() >= deadline_ns) {
            set_error(error, error_cap, "timeout waiting for this Hysteria UDP session DATAGRAM");
            return -1;
        }
        if (pump_quic_event(session->rt, deadline_ns, error, error_cap) != 0)
            return -1;
    }
}

int udpc_hysteria_receive_udp(struct udpc_hysteria_client *client,
                              unsigned int timeout_ms,
                              struct udpc_udp_datagram *result,
                              char *error, size_t error_cap)
{
    if (client == NULL || client->default_udp_session == NULL) {
        if (result != NULL) memset(result, 0, sizeof(*result));
        set_error(error, error_cap, "default Hysteria UDP association is unavailable");
        return -1;
    }
    return udpc_hysteria_udp_session_receive(
        client->default_udp_session, timeout_ms, result, error, error_cap);
}

static int tcp_wait_for_rx(struct udpc_hysteria_tcp_stream *stream,
                            size_t needed, uint64_t deadline_ns,
                            char *error, size_t error_cap)
{
    struct quic_runtime *rt = stream->rt;
    while (stream->rx_len < needed) {
        if (stream->rx_fin) {
            set_error(error, error_cap, stream->rx_reset
                ? "UDP Custom reset the Hysteria TCP stream before the response completed"
                : "UDP Custom closed the Hysteria TCP stream before the response completed");
            return -1;
        }
        if (monotonic_ns() >= deadline_ns) {
            set_error(error, error_cap, "timeout waiting for Hysteria TCP stream data");
            return -1;
        }
        if (pump_quic_event(rt, deadline_ns, error, error_cap) != 0) return -1;
    }
    return 0;
}

static int tcp_consume_rx(struct udpc_hysteria_tcp_stream *stream, size_t len,
                          char *error, size_t error_cap)
{
    struct quic_runtime *rt = stream->rt;
    int rv;
    if (len > stream->rx_len) {
        set_error(error, error_cap, "Hysteria TCP receive consume exceeds buffered data");
        return -1;
    }
    if (len == 0) return 0;
    rt->tcp_stream_app_read_bytes += (uint64_t)len;
    stream->rx_off += len;
    stream->rx_len -= len;
    if (stream->rx_len == 0) stream->rx_off = 0;
    if (rt->tcp_stream_buffered_bytes >= len)
        rt->tcp_stream_buffered_bytes -= len;
    else
        rt->tcp_stream_buffered_bytes = 0;

    rv = ngtcp2_conn_extend_max_stream_offset(rt->conn, stream->stream_id, len);
    if (rv != 0) {
        if (error && error_cap)
            (void)snprintf(error, error_cap,
                           "extend Hysteria TCP stream receive window: %s",
                           ngtcp2_strerror(rv));
        return -1;
    }
    ngtcp2_conn_extend_max_offset(rt->conn, len);
    /* Batch receive-credit updates; the SOCKS loop performs one QUIC flush
     * after its bounded per-peer RX drain. */
    (void)error;
    (void)error_cap;
    return 0;
}

static int tcp_write_stream_data(struct udpc_hysteria_tcp_stream *stream,
                                 const uint8_t *data, size_t datalen,
                                 char *error, size_t error_cap)
{
    struct quic_runtime *rt = stream->rt;
    struct udpc_tcp_tx_chunk *chunk;
    uint8_t packet[UDPC_QUIC_MAX_PACKET];
    size_t offset = 0;
    unsigned int attempts = 0;
    uint64_t deadline_ns;

    if (datalen == 0) return 0;
    if (data == NULL || stream->tx_fin || stream->user_closed ||
        datalen > rt->max_tcp_stream_rx_bytes) {
        set_error(error, error_cap, "invalid Hysteria TCP stream write arguments");
        return -1;
    }
    if (datalen > UINT64_MAX - stream->tx_next_offset) {
        set_error(error, error_cap, "Hysteria TCP stream send offset overflow");
        return -1;
    }

    chunk = (struct udpc_tcp_tx_chunk *)calloc(1, sizeof(*chunk));
    if (chunk == NULL) {
        set_error(error, error_cap, "allocate Hysteria TCP stream send chunk");
        return -1;
    }
    chunk->data = (uint8_t *)malloc(datalen);
    if (chunk->data == NULL) {
        free(chunk);
        set_error(error, error_cap, "allocate Hysteria TCP stream send data");
        return -1;
    }
    memcpy(chunk->data, data, datalen);
    chunk->offset = stream->tx_enqueued_offset;
    chunk->len = datalen;
    stream->tx_enqueued_offset += (uint64_t)datalen;
    stream->tx_queued_bytes += datalen;
    rt->tcp_stream_tx_queued_bytes += datalen;
    if (stream->tx_tail != NULL)
        stream->tx_tail->next = chunk;
    else
        stream->tx_head = chunk;
    stream->tx_tail = chunk;

    deadline_ns = monotonic_ns() +
        (uint64_t)UDPC_TCP_OPERATION_TIMEOUT_MS * NGTCP2_MILLISECONDS;
    rt->phase = "Hysteria TCP stream send";

    while (offset < datalen) {
        ngtcp2_pkt_info pi;
        ngtcp2_ssize accepted = -1;
        ngtcp2_ssize nwrite;
        uint64_t now = monotonic_ns();
        int send_rv;

        if (runtime_stopped(rt)) {
            set_error(error, error_cap, "QUIC operation cancelled by signal");

            return -1;
        }
        if (rt->outbound_count > 0) {
            if (pump_quic_event(rt, deadline_ns, error, error_cap) != 0) {

                return -1;
            }
            continue;
        }
        if (now >= deadline_ns || ++attempts > 512u) {
            set_error(error, error_cap, "timeout sending Hysteria TCP stream data");

            return -1;
        }
        memset(&pi, 0, sizeof(pi));
        nwrite = ngtcp2_conn_write_stream(
            rt->conn, &rt->path, &pi, packet, UDPC_QUIC_MAX_PACKET, &accepted,
            NGTCP2_WRITE_STREAM_FLAG_NONE, stream->stream_id,
            chunk->data + offset, datalen - offset, now);
        if (nwrite == NGTCP2_ERR_STREAM_DATA_BLOCKED ||
            nwrite == NGTCP2_ERR_STREAM_ID_BLOCKED) {
            if (pump_quic_event(rt, deadline_ns, error, error_cap) != 0) {

                return -1;
            }
            continue;
        }
        if (nwrite < 0) {
            if (error && error_cap)
                (void)snprintf(error, error_cap,
                    "ngtcp2_conn_write_stream for TCP data: %s", ngtcp2_strerror((int)nwrite));

            return -1;
        }
        if (accepted > 0) {
            if ((uint64_t)accepted > datalen - offset) {
                set_error(error, error_cap, "ngtcp2 accepted too many TCP stream bytes");

                return -1;
            }
            offset += (size_t)accepted;
            chunk->sent += (size_t)accepted;
            stream->tx_next_offset += (uint64_t)accepted;
        }
        if (nwrite > 0) {
            send_rv = send_quic_packet(rt, packet, (size_t)nwrite,
                                       error, error_cap);
            if (send_rv < 0) {

                return -1;
            }
            if (send_rv == 0)
                ngtcp2_conn_update_pkt_tx_time(rt->conn, now);
        }
        if (accepted <= 0 && offset < datalen) {
            if (pump_quic_event(rt, deadline_ns, error, error_cap) != 0) {

                return -1;
            }
        } else if (nwrite == 0 && flush_quic_packets(rt, error, error_cap) != 0) {

            return -1;
        }
    }

    rt->phase = "Hysteria TCP stream";
    return flush_quic_packets(rt, error, error_cap);
}

static void trim_tcp_tx_queue_for_close(
    struct udpc_hysteria_tcp_stream *stream);

static size_t tcp_write_capacity_internal(
    const struct udpc_hysteria_tcp_stream *stream)
{
    size_t stream_remaining, connection_remaining;
    if (stream == NULL || stream->rt == NULL || stream->user_closed ||
        stream->quic_closed || stream->tx_fin || stream->tx_write_shutdown ||
        stream->tx_fin_requested)
        return 0;
    if (stream->tx_queued_bytes >= UDPC_TCP_STREAM_TX_QUEUE_MAX_BYTES ||
        stream->rt->tcp_stream_tx_queued_bytes >=
            UDPC_TCP_CONNECTION_TX_QUEUE_MAX_BYTES)
        return 0;
    stream_remaining = UDPC_TCP_STREAM_TX_QUEUE_MAX_BYTES -
                       stream->tx_queued_bytes;
    connection_remaining = UDPC_TCP_CONNECTION_TX_QUEUE_MAX_BYTES -
                           stream->rt->tcp_stream_tx_queued_bytes;
    return stream_remaining < connection_remaining
        ? stream_remaining : connection_remaining;
}

size_t udpc_hysteria_tcp_write_capacity(
    const struct udpc_hysteria_tcp_stream *stream)
{
    return tcp_write_capacity_internal(stream);
}

int udpc_hysteria_tcp_write_stopped(
    const struct udpc_hysteria_tcp_stream *stream)
{
    return stream == NULL || stream->quic_closed ||
           stream->tx_write_shutdown || stream->tx_fin;
}

int udpc_hysteria_tcp_write_queue(
    struct udpc_hysteria_tcp_stream *stream,
    const uint8_t *data, size_t data_len,
    char *error, size_t error_cap)
{
    struct udpc_tcp_tx_chunk *chunk;
    struct quic_runtime *rt;
    size_t capacity;
    if (data_len == 0) {
        if (error != NULL && error_cap > 0) error[0] = '\0';
        return 0;
    }
    if (stream != NULL && !stream->user_closed &&
        (stream->quic_closed || stream->tx_write_shutdown)) {
        /* The write direction is gone; preserve the independent RX direction. */
        if (error != NULL && error_cap > 0) error[0] = '\0';
        return 0;
    }
    if (stream == NULL || stream->rt == NULL || stream->user_closed ||
        stream->opening || stream->quic_closed || stream->tx_fin ||
        stream->tx_write_shutdown || stream->tx_fin_requested || data == NULL) {
        set_error(error, error_cap, "invalid or closed Hysteria TCP stream queue");
        return -1;
    }
    rt = stream->rt;
    capacity = tcp_write_capacity_internal(stream);
    if (data_len > capacity) {
        set_error(error, error_cap, "Hysteria TCP send queue is full");
        return -1;
    }
    if (data_len > UINT64_MAX - stream->tx_enqueued_offset) {
        set_error(error, error_cap, "Hysteria TCP stream queued offset overflow");
        return -1;
    }
    chunk = (struct udpc_tcp_tx_chunk *)calloc(1, sizeof(*chunk));
    if (chunk == NULL) {
        set_error(error, error_cap, "allocate Hysteria TCP queued chunk");
        return -1;
    }
    chunk->data = (uint8_t *)malloc(data_len);
    if (chunk->data == NULL) {
        free(chunk);
        set_error(error, error_cap, "allocate Hysteria TCP queued data");
        return -1;
    }
    memcpy(chunk->data, data, data_len);
    chunk->offset = stream->tx_enqueued_offset;
    chunk->len = data_len;
    if (stream->tx_tail != NULL)
        stream->tx_tail->next = chunk;
    else
        stream->tx_head = chunk;
    stream->tx_tail = chunk;
    stream->tx_enqueued_offset += (uint64_t)data_len;
    stream->tx_queued_bytes += data_len;
    rt->tcp_stream_tx_queued_bytes += data_len;
    if (error != NULL && error_cap > 0) error[0] = '\0';
    return 0;
}

int udpc_hysteria_tcp_write_progress(
    struct udpc_hysteria_tcp_stream *stream,
    char *error, size_t error_cap)
{
    struct quic_runtime *rt;
    struct udpc_tcp_tx_chunk *chunk;
    uint8_t packet[UDPC_QUIC_MAX_PACKET];
    ngtcp2_pkt_info pi;
    ngtcp2_ssize accepted = -1;
    ngtcp2_ssize nwrite;
    uint64_t now;
    uint32_t flags = NGTCP2_WRITE_STREAM_FLAG_NONE;
    int sending_fin = 0;
    int send_rv = 0;

    if (stream == NULL || stream->rt == NULL || stream->user_closed ||
        stream->opening) {
        set_error(error, error_cap, "invalid or unopened Hysteria TCP stream");
        return -1;
    }
    if (stream->quic_closed) {
        /*
         * A closed QUIC stream can still have RX bytes buffered for SOCKS5.
         * Stop scheduling TX without turning the pending RX drain into an error.
         */
        stream->tx_write_shutdown = 1;
        stream->tx_fin_requested = 0;
        if (error != NULL && error_cap > 0) error[0] = '\0';
        return 0;
    }
    if (stream->tx_write_shutdown || stream->tx_fin) {
        if (error != NULL && error_cap > 0) error[0] = '\0';
        return 0;
    }
    rt = stream->rt;
    if (rt->outbound_count > 0) {
        if (error != NULL && error_cap > 0) error[0] = '\0';
        return 0;
    }
    chunk = stream->tx_head;
    while (chunk != NULL && chunk->sent == chunk->len)
        chunk = chunk->next;

    if (chunk == NULL) {
        if (!stream->tx_fin_requested) {
            if (error != NULL && error_cap > 0) error[0] = '\0';
            return 0;
        }
        flags = NGTCP2_WRITE_STREAM_FLAG_FIN;
        sending_fin = 1;
    }

    memset(&pi, 0, sizeof(pi));
    now = monotonic_ns();
    nwrite = ngtcp2_conn_write_stream(
        rt->conn, &rt->path, &pi, packet, UDPC_QUIC_MAX_PACKET, &accepted,
        flags, stream->stream_id,
        chunk != NULL ? chunk->data + chunk->sent : NULL,
        chunk != NULL ? chunk->len - chunk->sent : 0, now);

    if (nwrite == NGTCP2_ERR_STREAM_DATA_BLOCKED ||
        nwrite == NGTCP2_ERR_STREAM_ID_BLOCKED) {
        if (error != NULL && error_cap > 0) error[0] = '\0';
        return 0;
    }
    if (nwrite == NGTCP2_ERR_STREAM_SHUT_WR) {
        /*
         * STOP_SENDING closes only this QUIC stream's write direction.
         * Keep the read direction alive so queued server response bytes drain.
         * Retain the accepted TX prefix until ngtcp2 ACK/close callbacks release it.
         */
        stream->tx_write_shutdown = 1;
        stream->tx_fin_requested = 0;
        trim_tcp_tx_queue_for_close(stream);
        if (error != NULL && error_cap > 0) error[0] = '\0';
        return 0;
    }
    if (nwrite < 0) {
        if (error && error_cap)
            (void)snprintf(error, error_cap,
                "ngtcp2 nonblocking TCP progress: %s", ngtcp2_strerror((int)nwrite));
        return -1;
    }
    if (accepted > 0) {
        size_t remaining = chunk != NULL ? chunk->len - chunk->sent : 0;
        if (sending_fin || chunk == NULL || (uint64_t)accepted > remaining ||
            (uint64_t)accepted > UINT64_MAX - stream->tx_next_offset) {
            set_error(error, error_cap, "ngtcp2 accepted an invalid TCP progress length");
            return -1;
        }
        chunk->sent += (size_t)accepted;
        stream->tx_next_offset += (uint64_t)accepted;
    }
    if (nwrite > 0) {
        send_rv = send_quic_packet(rt, packet, (size_t)nwrite,
                                   error, error_cap);
        if (send_rv < 0) return -1;
        if (send_rv == 0)
            ngtcp2_conn_update_pkt_tx_time(rt->conn, now);
    }

    if (sending_fin && nwrite > 0 && accepted == 0) {
        stream->tx_fin = 1;
        if (send_rv > 0) {
            stream->tx_fin_packet_pending = 1;
            mark_last_outbound_packet_fin(rt, stream->stream_id);
        }
    }
    if (nwrite > 0 || accepted > 0) {
        rt->phase = "Hysteria TCP stream";
        if (error != NULL && error_cap > 0) error[0] = '\0';
        return 1;
    }
    if (error != NULL && error_cap > 0) error[0] = '\0';
    return 0;
}

int udpc_hysteria_tcp_close_write_start(
    struct udpc_hysteria_tcp_stream *stream,
    char *error, size_t error_cap)
{
    if (stream == NULL || stream->rt == NULL || stream->user_closed) {
        set_error(error, error_cap, "invalid or closed Hysteria TCP stream");
        return -1;
    }
    if (stream->quic_closed || stream->tx_write_shutdown || stream->tx_fin) {
        if (stream->quic_closed)
            stream->tx_write_shutdown = 1;
        stream->tx_fin_requested = 0;
        if (error != NULL && error_cap > 0) error[0] = '\0';
        return 0;
    }
    stream->tx_fin_requested = 1;
    if (error != NULL && error_cap > 0) error[0] = '\0';
    return 0;
}

int udpc_hysteria_tcp_open_start(
    struct udpc_hysteria_client *client,
    const char *host, uint16_t port,
    struct udpc_hysteria_tcp_stream **stream_out,
    char *error, size_t error_cap)
{
    struct quic_runtime *rt;
    struct udpc_hysteria_tcp_stream *stream;
    struct udpc_tcp_tx_chunk *request_chunk;
    uint8_t *request;
    size_t host_len, request_len, request_cap;

    if (stream_out != NULL) *stream_out = NULL;
    if (client == NULL || host == NULL || host[0] == '\0' || port == 0 ||
        stream_out == NULL) {
        set_error(error, error_cap, "invalid Hysteria TCP open arguments");
        return -1;
    }

    rt = &client->rt;
    if (rt->conn == NULL || !rt->handshake_complete) {
        set_error(error, error_cap, "Hysteria QUIC connection is not ready");
        return -1;
    }
    if (rt->tcp_active_stream_count >= UDPC_MAX_TCP_STREAMS) {
        set_error(error, error_cap, "Hysteria active TCP stream limit reached");
        return -1;
    }
    if (rt->tcp_stream_count >= UDPC_MAX_TCP_STREAM_NODES) {
        set_error(error, error_cap,
                  "Hysteria TCP stream cleanup backlog limit reached");
        return -1;
    }

    host_len = strlen(host);
    if (host_len == 0 || host_len > UINT16_MAX || host_len > SIZE_MAX - 5u) {
        set_error(error, error_cap, "Hysteria TCP destination host is too long");
        return -1;
    }
    request_cap = host_len + 5u;
    request = (uint8_t *)malloc(request_cap);
    if (request == NULL) {
        set_error(error, error_cap, "allocate Hysteria TCP request");
        return -1;
    }
    if (udpc_encode_tcp_request((const uint8_t *)host, host_len, port,
                                request, request_cap, &request_len) != 0) {
        free(request);
        set_error(error, error_cap, "encode Hysteria TCP request");
        return -1;
    }

    stream = (struct udpc_hysteria_tcp_stream *)calloc(1, sizeof(*stream));
    if (stream == NULL) {
        free(request);
        set_error(error, error_cap, "allocate Hysteria TCP stream state");
        return -1;
    }
    request_chunk = (struct udpc_tcp_tx_chunk *)calloc(1, sizeof(*request_chunk));
    if (request_chunk == NULL) {
        free(request);
        free(stream);
        set_error(error, error_cap, "allocate Hysteria TCP CONNECT ACK state");
        return -1;
    }
    request_chunk->data = request;
    request_chunk->len = request_len;
    request_chunk->offset = 0;

    stream->rt = rt;
    stream->stream_id = -1;
    stream->opening = 1;
    stream->tx_head = request_chunk;
    stream->tx_tail = request_chunk;
    stream->tx_enqueued_offset = request_len;
    stream->tx_queued_bytes = request_len;
    rt->tcp_stream_tx_queued_bytes += request_len;
    stream->open_request = request;
    stream->open_request_len = request_len;
    stream->open_deadline_ns = monotonic_ns() +
        (uint64_t)UDPC_TCP_OPERATION_TIMEOUT_MS * NGTCP2_MILLISECONDS;
    stream->next = rt->tcp_streams;
    rt->tcp_streams = stream;
    rt->tcp_stream_count++;
    rt->tcp_active_stream_count++;
    *stream_out = stream;
    if (error != NULL && error_cap > 0) error[0] = '\0';
    return 0;
}

int udpc_hysteria_tcp_open_progress(
    struct udpc_hysteria_tcp_stream *stream,
    char *error, size_t error_cap)
{
    struct quic_runtime *rt;
    struct udpc_tcp_response response;
    uint64_t now;
    int rv;

    if (stream == NULL || stream->rt == NULL || stream->user_closed) {
        set_error(error, error_cap, "invalid or closed Hysteria TCP open");
        return -1;
    }
    if (!stream->opening) {
        if (error != NULL && error_cap > 0) error[0] = '\0';
        return 1;
    }

    rt = stream->rt;
    if (rt->conn == NULL || !rt->handshake_complete) {
        set_error(error, error_cap, "Hysteria QUIC connection is not ready");
        return -1;
    }

    now = monotonic_ns();
    if (now >= stream->open_deadline_ns) {
        if (stream->stream_id < 0) {
            set_error(error, error_cap,
                      "timeout waiting for QUIC bidirectional stream credit");
        } else if (stream->open_request != NULL) {
            set_error(error, error_cap,
                      "timeout queueing Hysteria TCP CONNECT request");
        } else {
            set_error(error, error_cap,
                      "timeout waiting for Hysteria TCP stream data");
        }
        return -1;
    }
    if (rt->outbound_count > 0) {
        if (error != NULL && error_cap > 0) error[0] = '\0';
        return 0;
    }

    /* Stream credit may arrive later; never wait or pump QUIC from here. */
    if (stream->stream_id < 0) {
        int64_t stream_id = -1;
        rv = ngtcp2_conn_open_bidi_stream(rt->conn, &stream_id, NULL);
        if (rv == NGTCP2_ERR_STREAM_ID_BLOCKED) {
            if (error != NULL && error_cap > 0) error[0] = '\0';
            return 0;
        }
        if (rv != 0) {
            if (error && error_cap)
                (void)snprintf(error, error_cap,
                    "open Hysteria TCP stream: %s", ngtcp2_strerror(rv));
            return -1;
        }
        stream->stream_id = stream_id;
    }

    /* Queue the small CONNECT request incrementally; do not wait for flow control. */
    if (stream->open_request != NULL && stream->quic_closed) {
        set_error(error, error_cap, "QUIC closed the Hysteria TCP stream while sending CONNECT");
        return -1;
    }
    if (stream->open_request != NULL) {
        uint8_t packet[UDPC_QUIC_MAX_PACKET];
        ngtcp2_pkt_info pi;
        ngtcp2_ssize accepted = -1;
        ngtcp2_ssize nwrite;

        memset(&pi, 0, sizeof(pi));
        now = monotonic_ns();
        nwrite = ngtcp2_conn_write_stream(
            rt->conn, &rt->path, &pi, packet, UDPC_QUIC_MAX_PACKET, &accepted,
            NGTCP2_WRITE_STREAM_FLAG_NONE, stream->stream_id,
            stream->open_request + stream->open_request_off,
            stream->open_request_len - stream->open_request_off, now);

        if (nwrite == NGTCP2_ERR_STREAM_DATA_BLOCKED ||
            nwrite == NGTCP2_ERR_STREAM_ID_BLOCKED) {

            if (error != NULL && error_cap > 0) error[0] = '\0';
            return 0;
        }
        if (nwrite < 0) {
            if (error && error_cap)
                (void)snprintf(error, error_cap,
                    "queue Hysteria TCP CONNECT request: %s",
                    ngtcp2_strerror((int)nwrite));

            return -1;
        }
        if (accepted > 0) {
            size_t remaining = stream->open_request_len - stream->open_request_off;
            if ((uint64_t)accepted > remaining) {
                set_error(error, error_cap,
                          "ngtcp2 accepted too many Hysteria TCP CONNECT bytes");

                return -1;
            }
            stream->open_request_off += (size_t)accepted;
            stream->tx_head->sent += (size_t)accepted;
            stream->tx_next_offset += (uint64_t)accepted;
        }
        if (nwrite > 0) {
            int send_rv = send_quic_packet(rt, packet, (size_t)nwrite,
                                           error, error_cap);
            if (send_rv < 0) {

                return -1;
            }
            if (send_rv == 0)
                ngtcp2_conn_update_pkt_tx_time(rt->conn, now);
        }

        if (stream->open_request_off == stream->open_request_len) {
            /* The ACK-tracked tx chunk owns this buffer until QUIC acknowledges it. */
            stream->open_request = NULL;
            stream->open_request_len = 0;
            stream->open_request_off = 0;
        } else {
            if (flush_quic_packets(rt, error, error_cap) != 0) return -1;
            if (error != NULL && error_cap > 0) error[0] = '\0';
            return 0;
        }
        if (flush_quic_packets(rt, error, error_cap) != 0) return -1;
    }

    if (stream->rx_fin && stream->rx_len < 7u) {
        set_error(error, error_cap, stream->rx_reset
            ? "UDP Custom reset the Hysteria TCP stream before the response completed"
            : "UDP Custom closed the Hysteria TCP stream before the response completed");
        return -1;
    }
    if (stream->rx_len < 7u) {
        if (error != NULL && error_cap > 0) error[0] = '\0';
        return 0;
    }

    {
        size_t message_len = read_be16(stream->rx_data + stream->rx_off + 5u);
        size_t response_len;
        if (message_len > SIZE_MAX - 7u) {
            set_error(error, error_cap,
                      "Hysteria TCP response message length overflow");
            return -1;
        }
        response_len = 7u + message_len;
        if (stream->rx_len < response_len) {
            if (stream->rx_fin) {
                set_error(error, error_cap, stream->rx_reset
                    ? "UDP Custom reset the Hysteria TCP stream before the response completed"
                    : "UDP Custom closed the Hysteria TCP stream before the response completed");
                return -1;
            }
            if (error != NULL && error_cap > 0) error[0] = '\0';
            return 0;
        }
        if (udpc_decode_tcp_response(
                stream->rx_data + stream->rx_off, stream->rx_len, &response) != 0) {
            set_error(error, error_cap, "decode Hysteria TCP connection response");
            return -1;
        }
        if (!response.accepted) {
            if (error && error_cap)
                (void)snprintf(error, error_cap,
                    "UDP Custom rejected TCP destination: %.*s",
                    (int)(response.message_len > 180u ? 180u : response.message_len),
                    response.message_len ? (const char *)response.message : "");
            return -1;
        }
        if (tcp_consume_rx(stream, response_len, error, error_cap) != 0)
            return -1;
    }

    stream->opening = 0;
    rt->phase = "Hysteria TCP stream";
    if (error != NULL && error_cap > 0) error[0] = '\0';
    return 1;
}

int udpc_hysteria_tcp_open(struct udpc_hysteria_client *client,
                           const char *host, uint16_t port,
                           struct udpc_hysteria_tcp_stream **stream_out,
                           char *error, size_t error_cap)
{
    struct quic_runtime *rt;
    struct udpc_hysteria_tcp_stream *stream;
    struct udpc_tcp_response response;
    uint8_t *request;
    size_t host_len, request_cap, request_len, response_len, message_len;
    int64_t stream_id = -1;
    uint64_t deadline_ns;
    unsigned int attempts = 0;
    int rv;

    if (stream_out != NULL) *stream_out = NULL;
    if (client == NULL || host == NULL || host[0] == '\0' || port == 0 ||
        stream_out == NULL) {
        set_error(error, error_cap, "invalid Hysteria TCP open arguments");
        return -1;
    }
    rt = &client->rt;
    if (rt->conn == NULL || !rt->handshake_complete) {
        set_error(error, error_cap, "Hysteria QUIC connection is not ready");
        return -1;
    }
    if (rt->tcp_active_stream_count >= UDPC_MAX_TCP_STREAMS) {
        set_error(error, error_cap, "Hysteria active TCP stream limit reached");
        return -1;
    }
    if (rt->tcp_stream_count >= UDPC_MAX_TCP_STREAM_NODES) {
        set_error(error, error_cap,
                  "Hysteria TCP stream cleanup backlog limit reached");
        return -1;
    }
    host_len = strlen(host);
    if (host_len == 0 || host_len > UINT16_MAX || host_len > SIZE_MAX - 5u) {
        set_error(error, error_cap, "Hysteria TCP destination host is too long");
        return -1;
    }
    request_cap = host_len + 5u;
    request = (uint8_t *)malloc(request_cap);
    if (request == NULL) {
        set_error(error, error_cap, "allocate Hysteria TCP request");
        return -1;
    }
    if (udpc_encode_tcp_request((const uint8_t *)host, host_len, port,
                                request, request_cap, &request_len) != 0) {
        free(request);
        set_error(error, error_cap, "encode Hysteria TCP request");
        return -1;
    }

    deadline_ns = monotonic_ns() +
        (uint64_t)UDPC_TCP_OPERATION_TIMEOUT_MS * NGTCP2_MILLISECONDS;
    rt->phase = "Hysteria TCP stream open";
    for (;;) {
        rv = ngtcp2_conn_open_bidi_stream(rt->conn, &stream_id, NULL);
        if (rv == 0) break;
        if (rv != NGTCP2_ERR_STREAM_ID_BLOCKED || ++attempts > 512u ||
            monotonic_ns() >= deadline_ns) {
            if (error && error_cap) {
                if (rv == NGTCP2_ERR_STREAM_ID_BLOCKED) {
                    (void)snprintf(error, error_cap,
                        "open Hysteria TCP stream: QUIC peer has not granted additional bidirectional stream credit");
                } else {
                    (void)snprintf(error, error_cap, "open Hysteria TCP stream: %s",
                                   ngtcp2_strerror(rv));
                }
            }
            free(request);
            return -1;
        }
        if (pump_quic_event(rt, deadline_ns, error, error_cap) != 0) {
            free(request);
            return -1;
        }
    }

    stream = (struct udpc_hysteria_tcp_stream *)calloc(1, sizeof(*stream));
    if (stream == NULL) {
        (void)ngtcp2_conn_shutdown_stream(rt->conn, 0, stream_id, UDPC_TCP_STREAM_APP_ERROR);
        free(request);
        set_error(error, error_cap, "allocate Hysteria TCP stream state");
        return -1;
    }
    stream->rt = rt;
    stream->stream_id = stream_id;
    stream->next = rt->tcp_streams;
    rt->tcp_streams = stream;
    rt->tcp_stream_count++;
    rt->tcp_active_stream_count++;

    rv = tcp_write_stream_data(stream, request, request_len, error, error_cap);
    free(request);
    if (rv != 0) {
        udpc_hysteria_tcp_close(stream);
        return -1;
    }

    if (tcp_wait_for_rx(stream, 7u, deadline_ns, error, error_cap) != 0) {
        udpc_hysteria_tcp_close(stream);
        return -1;
    }
    message_len = read_be16(stream->rx_data + stream->rx_off + 5);
    if (message_len > SIZE_MAX - 7u) {
        set_error(error, error_cap, "Hysteria TCP response message length overflow");
        udpc_hysteria_tcp_close(stream);
        return -1;
    }
    response_len = 7u + message_len;
    if (tcp_wait_for_rx(stream, response_len, deadline_ns, error, error_cap) != 0) {
        udpc_hysteria_tcp_close(stream);
        return -1;
    }
    if (udpc_decode_tcp_response(stream->rx_data + stream->rx_off,
                                 stream->rx_len, &response) != 0) {
        set_error(error, error_cap, "decode Hysteria TCP connection response");
        udpc_hysteria_tcp_close(stream);
        return -1;
    }
    if (!response.accepted) {
        if (error && error_cap)
            (void)snprintf(error, error_cap, "UDP Custom rejected TCP destination: %.*s",
                (int)(response.message_len > 180u ? 180u : response.message_len),
                response.message_len ? (const char *)response.message : "");
        udpc_hysteria_tcp_close(stream);
        return -1;
    }
    if (tcp_consume_rx(stream, response_len, error, error_cap) != 0) {
        udpc_hysteria_tcp_close(stream);
        return -1;
    }
    rt->phase = "Hysteria TCP stream";
    if (error != NULL && error_cap > 0) error[0] = '\0';
    *stream_out = stream;
    return 0;
}

int udpc_hysteria_tcp_write(struct udpc_hysteria_tcp_stream *stream,
                            const uint8_t *data, size_t data_len,
                            char *error, size_t error_cap)
{
    if (stream == NULL || stream->rt == NULL || stream->user_closed) {
        set_error(error, error_cap, "invalid or closed Hysteria TCP stream");
        return -1;
    }
    if (stream->quic_closed || stream->tx_fin || stream->tx_write_shutdown) {
        set_error(error, error_cap, "Hysteria TCP stream write side is closed");
        return -1;
    }
    return tcp_write_stream_data(stream, data, data_len, error, error_cap);
}

int udpc_hysteria_tcp_close_write(struct udpc_hysteria_tcp_stream *stream,
                                  char *error, size_t error_cap)
{
    struct quic_runtime *rt;
    uint8_t packet[UDPC_QUIC_MAX_PACKET];
    uint64_t deadline_ns;
    unsigned int attempts = 0;

    if (stream == NULL || stream->rt == NULL || stream->user_closed) {
        set_error(error, error_cap, "invalid or closed Hysteria TCP stream");
        return -1;
    }
    if (stream->quic_closed) {
        stream->tx_write_shutdown = 1;
        stream->tx_fin_requested = 0;
        return 0;
    }
    if (stream->tx_write_shutdown || stream->tx_fin) {
        stream->tx_fin_requested = 0;
        return 0;
    }
    rt = stream->rt;
    deadline_ns = monotonic_ns() +
        (uint64_t)UDPC_TCP_OPERATION_TIMEOUT_MS * NGTCP2_MILLISECONDS;
    rt->phase = "Hysteria TCP stream half-close";

    for (;;) {
        ngtcp2_pkt_info pi;
        ngtcp2_ssize accepted = -1;
        ngtcp2_ssize nwrite;
        uint64_t now = monotonic_ns();
        int send_rv;
        if (runtime_stopped(rt)) {
            set_error(error, error_cap, "QUIC operation cancelled by signal");

            return -1;
        }
        if (rt->outbound_count > 0) {
            if (pump_quic_event(rt, deadline_ns, error, error_cap) != 0) {

                return -1;
            }
            continue;
        }
        if (now >= deadline_ns || ++attempts > 512u) {
            set_error(error, error_cap, "timeout closing Hysteria TCP stream write side");

            return -1;
        }
        memset(&pi, 0, sizeof(pi));
        nwrite = ngtcp2_conn_write_stream(
            rt->conn, &rt->path, &pi, packet, UDPC_QUIC_MAX_PACKET, &accepted,
            NGTCP2_WRITE_STREAM_FLAG_FIN, stream->stream_id, NULL, 0, now);
        if (nwrite == NGTCP2_ERR_STREAM_DATA_BLOCKED ||
            nwrite == NGTCP2_ERR_STREAM_ID_BLOCKED) {
            if (pump_quic_event(rt, deadline_ns, error, error_cap) != 0) {

                return -1;
            }
            continue;
        }
        if (nwrite < 0) {
            if (error && error_cap)
                (void)snprintf(error, error_cap, "ngtcp2 TCP FIN: %s",
                               ngtcp2_strerror((int)nwrite));

            return -1;
        }
        if (nwrite > 0) {
            send_rv = send_quic_packet(rt, packet, (size_t)nwrite,
                                       error, error_cap);
            if (send_rv < 0) {

                return -1;
            }
            if (send_rv == 0)
                ngtcp2_conn_update_pkt_tx_time(rt->conn, now);
        }
        if (nwrite > 0 && accepted == 0) {
            stream->tx_fin = 1;
            if (send_rv > 0) {
                stream->tx_fin_packet_pending = 1;
                mark_last_outbound_packet_fin(rt, stream->stream_id);
            }
            break;
        }
        if (pump_quic_event(rt, deadline_ns, error, error_cap) != 0) {

            return -1;
        }
    }

    rt->phase = "Hysteria TCP stream";
    return flush_quic_packets(rt, error, error_cap);
}

int udpc_hysteria_tcp_read(struct udpc_hysteria_tcp_stream *stream,
                           unsigned int timeout_ms,
                           uint8_t *buffer, size_t buffer_cap,
                           size_t *received, int *eof,
                           char *error, size_t error_cap)
{
    struct quic_runtime *rt;
    uint64_t deadline_ns;
    size_t amount;

    if (received != NULL) *received = 0;
    if (eof != NULL) *eof = 0;
    if (stream == NULL || stream->rt == NULL || stream->user_closed ||
        buffer == NULL || buffer_cap == 0 || received == NULL || eof == NULL) {
        set_error(error, error_cap, "invalid Hysteria TCP read arguments");
        return -1;
    }
    rt = stream->rt;
    if (timeout_ms == 0) timeout_ms = UDPC_TCP_OPERATION_TIMEOUT_MS;
    deadline_ns = monotonic_ns() + (uint64_t)timeout_ms * NGTCP2_MILLISECONDS;
    rt->phase = "Hysteria TCP stream receive";

    while (stream->rx_len == 0 && !stream->rx_fin) {
        if (monotonic_ns() >= deadline_ns) {
            set_error(error, error_cap, "timeout waiting for Hysteria TCP stream data");
            return -1;
        }
        if (pump_quic_event(rt, deadline_ns, error, error_cap) != 0) return -1;
    }
    if (stream->rx_len == 0) {
        if (stream->rx_reset) {
            if (error && error_cap)
                (void)snprintf(error, error_cap,
                    "UDP Custom reset Hysteria TCP stream (error=%llu)",
                    (unsigned long long)stream->reset_error);
            return -1;
        }
        *eof = 1;
        if (error != NULL && error_cap > 0) error[0] = '\0';
        return 0;
    }

    amount = stream->rx_len < buffer_cap ? stream->rx_len : buffer_cap;
    memcpy(buffer, stream->rx_data + stream->rx_off, amount);
    if (tcp_consume_rx(stream, amount, error, error_cap) != 0) return -1;
    *received = amount;
    rt->phase = "Hysteria TCP stream";
    if (error != NULL && error_cap > 0) error[0] = '\0';
    return 0;
}

int udpc_hysteria_tcp_read_available(
    struct udpc_hysteria_tcp_stream *stream,
    uint8_t *buffer, size_t buffer_cap,
    size_t *received, int *eof,
    char *error, size_t error_cap)
{
    size_t amount;
    if (received != NULL) *received = 0;
    if (eof != NULL) *eof = 0;
    if (stream == NULL || stream->rt == NULL || stream->user_closed ||
        buffer == NULL || buffer_cap == 0 || received == NULL || eof == NULL) {
        set_error(error, error_cap, "invalid Hysteria TCP read arguments");
        return -1;
    }
    if (stream->rx_len == 0) {
        if (stream->rx_reset) {
            if (error && error_cap)
                (void)snprintf(error, error_cap,
                    "UDP Custom reset Hysteria TCP stream (error=%llu)",
                    (unsigned long long)stream->reset_error);
            return -1;
        }
        if (stream->rx_fin || stream->quic_closed) *eof = 1;
        if (error != NULL && error_cap > 0) error[0] = '\0';
        return 0;
    }
    amount = stream->rx_len < buffer_cap ? stream->rx_len : buffer_cap;
    memcpy(buffer, stream->rx_data + stream->rx_off, amount);
    if (tcp_consume_rx(stream, amount, error, error_cap) != 0) return -1;
    *received = amount;
    if (error != NULL && error_cap > 0) error[0] = '\0';
    return 0;
}

static void trim_tcp_tx_queue_for_close(
    struct udpc_hysteria_tcp_stream *stream)
{
    struct udpc_tcp_tx_chunk **link;
    struct udpc_tcp_tx_chunk *previous = NULL;

    if (stream == NULL || stream->rt == NULL) return;
    link = &stream->tx_head;
    while (*link != NULL) {
        struct udpc_tcp_tx_chunk *chunk = *link;

        /* ngtcp2 never owns bytes from a chunk it has not accepted. */
        if (chunk->sent == 0) {
            size_t discard = chunk->len - chunk->acked;
            if (discard > stream->tx_queued_bytes)
                discard = stream->tx_queued_bytes;
            if (discard > stream->rt->tcp_stream_tx_queued_bytes)
                discard = stream->rt->tcp_stream_tx_queued_bytes;
            stream->tx_queued_bytes -= discard;
            stream->rt->tcp_stream_tx_queued_bytes -= discard;
            *link = chunk->next;
            free(chunk->data);
            free(chunk);
            continue;
        }

        /* Keep only the prefix whose pointer may still be held by ngtcp2. */
        if (chunk->len > chunk->sent) {
            size_t discard = chunk->len - chunk->sent;
            if (discard > stream->tx_queued_bytes)
                discard = stream->tx_queued_bytes;
            if (discard > stream->rt->tcp_stream_tx_queued_bytes)
                discard = stream->rt->tcp_stream_tx_queued_bytes;
            stream->tx_queued_bytes -= discard;
            stream->rt->tcp_stream_tx_queued_bytes -= discard;
            chunk->len = chunk->sent;
        }

        /*
         * A partially-sent chunk can already be fully ACKed when close races
         * with its unsent tail. No ACK callback remains to release it.
         */
        if (chunk->acked == chunk->sent) {
            *link = chunk->next;
            free(chunk->data);
            free(chunk);
            continue;
        }

        previous = chunk;
        link = &chunk->next;
    }
    stream->tx_tail = previous;
    stream->open_request = NULL;
    stream->open_request_len = 0;
    stream->open_request_off = 0;
}

int udpc_hysteria_tcp_tx_pending(
    const struct udpc_hysteria_tcp_stream *stream)
{
    if (stream == NULL || stream->quic_closed) return 0;
    /* Sent chunks remain live until ACK; a requested FIN remains live until close. */
    return stream->tx_head != NULL ||
           (!stream->tx_write_shutdown &&
            stream->tx_fin_requested && !stream->tx_fin) ||
           stream->tx_fin_packet_pending;
}

int udpc_hysteria_tcp_has_rx_data(
    const struct udpc_hysteria_tcp_stream *stream)
{
    return stream != NULL && stream->rx_len > 0;
}

void udpc_hysteria_tcp_close(struct udpc_hysteria_tcp_stream *stream)
{
    struct quic_runtime *rt;
    int64_t stream_id;
    int already_quic_closed;
    int graceful_finished;
    size_t abandoned_rx_bytes;

    if (stream == NULL || stream->user_closed) return;
    rt = stream->rt;
    stream_id = stream->stream_id;
    already_quic_closed = stream->quic_closed;
    graceful_finished = stream->tx_fin && !stream->tx_write_shutdown &&
                        !stream->tx_fin_packet_pending &&
                        stream->rx_fin && !stream->rx_reset;
    abandoned_rx_bytes = stream->rx_len;
    stream->user_closed = 1;

    if (rt != NULL && rt->tcp_active_stream_count > 0)
        rt->tcp_active_stream_count--;

    /*
     * recv_stream_data already consumed these connection-level bytes. Return
     * credit and release the RX allocation immediately, not after peer close.
     */
    if (rt != NULL) {
        if (abandoned_rx_bytes > 0) {
            if (rt->conn != NULL)
                ngtcp2_conn_extend_max_offset(
                    rt->conn, (uint64_t)abandoned_rx_bytes);
            rt->tcp_stream_abandoned_rx_bytes +=
                (uint64_t)abandoned_rx_bytes;
        }
        if (rt->tcp_stream_buffered_bytes >= abandoned_rx_bytes)
            rt->tcp_stream_buffered_bytes -= abandoned_rx_bytes;
        else
            rt->tcp_stream_buffered_bytes = 0;
    }
    free(stream->rx_data);
    stream->rx_data = NULL;
    stream->rx_off = 0;
    stream->rx_len = 0;
    stream->rx_cap = 0;
    trim_tcp_tx_queue_for_close(stream);

    if (stream_id < 0 || rt == NULL || rt->conn == NULL) {
        if (rt != NULL) unlink_tcp_stream(rt, stream);
        return;
    }

    if (!already_quic_closed && !graceful_finished) {
        (void)ngtcp2_conn_shutdown_stream(rt->conn, 0, stream_id,
                                          UDPC_TCP_STREAM_APP_ERROR);
    }
    (void)flush_quic_packets(rt, NULL, 0);

    /*
     * shutdown_stream can invoke stream_close_cb synchronously. That callback
     * may already have unlinked this node, so only resolve it again by ID.
     */
    if (already_quic_closed) {
        struct udpc_hysteria_tcp_stream *remaining =
            find_tcp_stream(rt, stream_id);
        if (remaining != NULL)
            unlink_tcp_stream(rt, remaining);
    }
}

int udpc_quic_handshake_run(const struct udpc_quic_handshake_config *config,
                            struct udpc_quic_handshake_result *result,
                            char *error, size_t error_cap)
{
    struct quic_runtime rt;
    uint16_t *ports = NULL;
    size_t port_count = 0;
    uint8_t random_start[4];
    size_t start_index;
    const char *server_name;
    uint64_t start_ns;
    unsigned int timeout_ms;
    int rv = -1;

    memset(&rt, 0, sizeof(rt));
    rt.fd = -1;
    rt.stop_flag = config != NULL ? config->stop_flag : NULL;
    if (result != NULL) memset(result, 0, sizeof(*result));
    if (runtime_stopped(&rt)) {
        set_error(error, error_cap, "QUIC startup cancelled by signal");
        goto done;
    }
    if (config == NULL || config->server_host == NULL ||
        config->server_host[0] == '\0' || config->port_spec == NULL ||
        config->port_spec[0] == '\0') {
        set_error(error, error_cap, "server host and UDP port specification are required");
        return -1;
    }
    server_name = (config->server_name != NULL && config->server_name[0] != '\0')
                    ? config->server_name : config->server_host;
    timeout_ms = config->timeout_ms ? config->timeout_ms : UDPC_QUIC_DEFAULT_TIMEOUT_MS;
    start_ns = monotonic_ns();

    if (udpc_parse_port_spec(config->port_spec, &ports, &port_count) != 0) {
        set_error(error, error_cap, "invalid UDP port specification");
        goto done;
    }
    if (resolve_server_ipv4(config->server_host, &rt.server_addr, error, error_cap) != 0)
        goto done;
    if (runtime_stopped(&rt)) {
        set_error(error, error_cap, "QUIC startup cancelled by signal");
        goto done;
    }
    if (gnutls_rnd(GNUTLS_RND_NONCE, random_start, sizeof(random_start)) < 0) {
        set_error(error, error_cap, "generate initial port hop index");
        goto done;
    }
    start_index = ((size_t)random_start[0] << 24) |
                  ((size_t)random_start[1] << 16) |
                  ((size_t)random_start[2] << 8) | random_start[3];
    start_index %= port_count;
    udpc_port_hopper_init(&rt.hopper, ports, port_count, start_index);
    ports = NULL;

    if (create_udp_socket(&rt, error, error_cap) != 0) goto done;
    rt.logical_remote = rt.server_addr;
    rt.logical_remote.sin_port = htons(rt.hopper.ports[0]);

    if (initialize_ngtcp2(&rt, server_name, config->allow_insecure,
                          error, error_cap) != 0) goto done;
    if (flush_quic_packets(&rt, error, error_cap) != 0) goto done;

    while (!rt.handshake_complete && elapsed_ms(start_ns) < timeout_ms &&
           !runtime_stopped(&rt)) {
        uint64_t expiry = ngtcp2_conn_get_expiry(rt.conn);
        int ready = wait_for_quic_event(&rt, expiry);
        if (ready < 0) {
            if (runtime_stopped(&rt))
                set_error(error, error_cap, "QUIC startup cancelled by signal");
            else if (error && error_cap)
                (void)snprintf(error, error_cap, "poll UDP socket: %s", strerror(errno));
            goto done;
        }
        if (drain_quic_packets(&rt, error, error_cap) != 0)
            goto done;
        if (rt.outbound_count > 0 &&
            flush_outbound_queue(&rt, error, error_cap) != 0)
            goto done;

        expiry = ngtcp2_conn_get_expiry(rt.conn);
        if (expiry != UINT64_MAX && monotonic_ns() >= expiry) {
            int expiry_rv = ngtcp2_conn_handle_expiry(rt.conn, monotonic_ns());
            if (expiry_rv != 0) {
                if (error && error_cap)
                    (void)snprintf(error, error_cap, "QUIC timer expiry: %s",
                                   ngtcp2_strerror(expiry_rv));
                goto done;
            }
        }
        if (flush_quic_packets(&rt, error, error_cap) != 0) goto done;
    }

    if (runtime_stopped(&rt)) {
        set_error(error, error_cap, "QUIC startup cancelled by signal");
        goto done;
    }
    if (!rt.handshake_complete) {
        set_error(error, error_cap, "QUIC TLS handshake timed out");
        goto done;
    }

    if (result != NULL) {
        result->tx_packets = rt.tx_packets;
        result->rx_packets = rt.rx_packets;
        result->rx_quic_packets = rt.rx_quic_packets;
        result->elapsed_ms = elapsed_ms(start_ns);
    }
    if (error != NULL && error_cap > 0) error[0] = '\0';
    rv = 0;

done:
    free(ports);
    cleanup_runtime(&rt);
    return rv;
}
