#define _POSIX_C_SOURCE 200809L
#include "httpcustom_udp.h"
#include "httpcustom.h"

#include <errno.h>
#include <netdb.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define HC_DNS_WIRE_MAX 4096u
#define HC_DNS_QUEUE_LIMIT 512u
#define HC_DNS_HANDSHAKE_REPLAY_LIMIT 4u
#define HC_DNS_DEFAULT_PORT "53"
#define HC_AUTO_PROBE_INTERVAL_MS 2000u

struct sd_hc_dns {
    int fd;
    char *domain;
    uint8_t client_id[HC_CLIENT_ID_LEN];

    uint16_t requested_qtype;
    uint16_t current_qtype;
    uint32_t kcp_conv;
    int auto_mode;
    int auto_locked;

    uint8_t *handshake_packets[HC_DNS_HANDSHAKE_REPLAY_LIMIT];
    size_t handshake_lengths[HC_DNS_HANDSHAKE_REPLAY_LIMIT];
    size_t handshake_count;

    hc_packet_queue incoming;
    pthread_mutex_t send_lock;
    pthread_mutex_t recv_lock;
    pthread_mutex_t queue_lock;
    int send_lock_ready;
    int recv_lock_ready;
    int queue_lock_ready;

    pthread_t probe_thread;
    int probe_started;
    atomic_int stopping;
    uint64_t transient_send_errors;
    uint64_t transient_recv_errors;
    uint64_t queue_drops;
};

static uint64_t monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static int is_transient_udp_error(int error) {
    return error == EAGAIN || error == EWOULDBLOCK ||
           error == ENOBUFS || error == ENOMEM ||
           error == ECONNREFUSED || error == ECONNRESET ||
           error == EHOSTUNREACH || error == ENETUNREACH ||
           error == ETIMEDOUT;
}

static int random_bytes(uint8_t *out, size_t len) {
    size_t done = 0;
    FILE *file;
    if (!out && len) return -1;
    file = fopen("/dev/urandom", "rb");
    if (!file) return -1;
    while (done < len) {
        size_t n = fread(out + done, 1, len - done, file);
        if (!n) {
            if (ferror(file) && errno == EINTR) {
                clearerr(file);
                continue;
            }
            fclose(file);
            return -1;
        }
        done += n;
    }
    fclose(file);
    return 0;
}

static int split_resolver(const char *resolver, char *host, size_t host_cap,
                          char *port, size_t port_cap) {
    const char *colon;
    size_t host_len;

    if (!resolver || !*resolver || !host || !port) return -1;
    colon = strrchr(resolver, ':');
    if (!colon) {
        host_len = strlen(resolver);
        if (strlen(HC_DNS_DEFAULT_PORT) + 1u > port_cap) return -1;
        strcpy(port, HC_DNS_DEFAULT_PORT);
    } else {
        host_len = (size_t)(colon - resolver);
        if (!colon[1] || strlen(colon + 1) + 1u > port_cap) return -1;
        strcpy(port, colon + 1);
    }
    if (!host_len || host_len + 1u > host_cap) return -1;
    memcpy(host, resolver, host_len);
    host[host_len] = '\0';
    return 0;
}

static int send_query_locked(sd_hc_dns *dns, const uint8_t *packet,
                             size_t packet_len, uint16_t qtype) {
    uint8_t wire[HC_DNS_WIRE_MAX];
    size_t wire_len = 0;
    ssize_t sent;

    if (hc_build_query(dns->client_id, packet, packet_len, dns->domain,
                       qtype, wire, sizeof(wire), &wire_len))
        return -1;
    do {
        sent = send(dns->fd, wire, wire_len, 0);
    } while (sent < 0 && errno == EINTR);
    if (sent < 0 && is_transient_udp_error(errno)) {
        uint64_t count = ++dns->transient_send_errors;
        if (count <= 3 || count % 100u == 0)
            fprintf(stderr,
                    "HTTP Custom UDP transient send error: %s (dropped=%llu)\n",
                    strerror(errno), (unsigned long long)count);
        /* KCP will retransmit unacknowledged data; polling will be retried. */
        return 0;
    }
    return sent == (ssize_t)wire_len ? 0 : -1;
}

static void remember_handshake_packet_locked(sd_hc_dns *dns,
                                             const uint8_t *packet,
                                             size_t packet_len) {
    size_t i;
    uint8_t *copy;

    if (!dns->auto_mode || dns->auto_locked || !dns->kcp_conv ||
        !hc_has_matching_kcp_push(packet, packet_len, dns->kcp_conv))
        return;
    for (i = 0; i < dns->handshake_count; ++i) {
        if (hc_same_kcp_push_identity(
                dns->handshake_packets[i], dns->handshake_lengths[i],
                packet, packet_len, dns->kcp_conv))
            return;
    }
    if (dns->handshake_count >= HC_DNS_HANDSHAKE_REPLAY_LIMIT) return;
    copy = malloc(packet_len ? packet_len : 1u);
    if (!copy) return;
    if (packet_len) memcpy(copy, packet, packet_len);
    dns->handshake_packets[dns->handshake_count] = copy;
    dns->handshake_lengths[dns->handshake_count] = packet_len;
    dns->handshake_count++;
}

static void *auto_probe_worker(void *opaque) {
    sd_hc_dns *dns = (sd_hc_dns *)opaque;

    while (!atomic_load(&dns->stopping)) {
        struct timespec request, remaining;
        request.tv_sec = (time_t)(HC_AUTO_PROBE_INTERVAL_MS / 1000u);
        request.tv_nsec = (long)(HC_AUTO_PROBE_INTERVAL_MS % 1000u) * 1000000L;
        while (!atomic_load(&dns->stopping) &&
               nanosleep(&request, &remaining) != 0 && errno == EINTR)
            request = remaining;
        if (atomic_load(&dns->stopping)) break;

        pthread_mutex_lock(&dns->send_lock);
        if (!dns->auto_locked && !atomic_load(&dns->stopping)) {
            size_t i;
            dns->current_qtype = hc_next_auto_qtype(dns->current_qtype);
            if (dns->handshake_count) {
                for (i = 0; i < dns->handshake_count; ++i) {
                    if (send_query_locked(dns, dns->handshake_packets[i],
                                          dns->handshake_lengths[i],
                                          dns->current_qtype) != 0)
                        fprintf(stderr,
                                "HTTP Custom AUTO replay failed for QTYPE=%s\n",
                                hc_qtype_name(dns->current_qtype));
                }
            } else if (send_query_locked(dns, NULL, 0,
                                         dns->current_qtype) != 0) {
                fprintf(stderr,
                        "HTTP Custom AUTO probe failed for QTYPE=%s\n",
                        hc_qtype_name(dns->current_qtype));
            }
            fprintf(stderr, "HTTP Custom AUTO probing QTYPE=%s\n",
                    hc_qtype_name(dns->current_qtype));
        }
        pthread_mutex_unlock(&dns->send_lock);
    }
    return NULL;
}

sd_hc_dns *sd_hc_dns_open_qtype(const char *resolver, const char *domain,
                                uint16_t qtype, uint32_t kcp_conv) {
    struct addrinfo hints, *result = NULL;
    char host[256], port[16];
    sd_hc_dns *dns = NULL;
    int fd = -1;
    int rc;

    if (!domain || !*domain ||
        (qtype != HC_QTYPE_AUTO && !hc_is_supported_qtype(qtype)) ||
        split_resolver(resolver, host, sizeof(host), port, sizeof(port)))
        return NULL;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_protocol = IPPROTO_UDP;
    if (getaddrinfo(host, port, &hints, &result) != 0 || !result)
        return NULL;
    fd = socket(result->ai_family, result->ai_socktype, result->ai_protocol);
    if (fd < 0) goto fail;
    if (connect(fd, result->ai_addr, result->ai_addrlen) != 0) goto fail;

    dns = calloc(1, sizeof(*dns));
    if (!dns) goto fail;
    dns->fd = fd;
    dns->domain = strdup(domain);
    dns->requested_qtype = qtype;
    dns->auto_mode = qtype == HC_QTYPE_AUTO;
    dns->current_qtype = dns->auto_mode ? HC_QTYPE_TXT : qtype;
    dns->kcp_conv = kcp_conv;
    atomic_init(&dns->stopping, 0);
    if (!dns->domain ||
        random_bytes(dns->client_id, sizeof(dns->client_id)))
        goto fail_dns;

    hc_packet_queue_init(&dns->incoming, HC_DNS_QUEUE_LIMIT);
    rc = pthread_mutex_init(&dns->send_lock, NULL);
    if (rc != 0) goto fail_dns;
    dns->send_lock_ready = 1;
    rc = pthread_mutex_init(&dns->recv_lock, NULL);
    if (rc != 0) goto fail_dns;
    dns->recv_lock_ready = 1;
    rc = pthread_mutex_init(&dns->queue_lock, NULL);
    if (rc != 0) goto fail_dns;
    dns->queue_lock_ready = 1;

    freeaddrinfo(result);
    result = NULL;
    if (dns->auto_mode) {
        rc = pthread_create(&dns->probe_thread, NULL, auto_probe_worker, dns);
        if (rc != 0) goto fail_dns;
        dns->probe_started = 1;
        fprintf(stderr,
                "HTTP Custom AUTO enabled; probing TXT, NS, CNAME, SRV, MX, NULL every 2s\n");
    }
    return dns;

fail_dns:
    if (result) freeaddrinfo(result);
    if (dns) {
        atomic_store(&dns->stopping, 1);
        if (dns->probe_started) pthread_join(dns->probe_thread, NULL);
        if (dns->fd >= 0) close(dns->fd);
        hc_packet_queue_destroy(&dns->incoming);
        if (dns->queue_lock_ready) pthread_mutex_destroy(&dns->queue_lock);
        if (dns->recv_lock_ready) pthread_mutex_destroy(&dns->recv_lock);
        if (dns->send_lock_ready) pthread_mutex_destroy(&dns->send_lock);
        for (size_t i = 0; i < dns->handshake_count; ++i)
            free(dns->handshake_packets[i]);
        free(dns->domain);
        free(dns);
    } else if (fd >= 0) {
        close(fd);
        if (result) freeaddrinfo(result);
    }
    return NULL;

fail:
    if (result) freeaddrinfo(result);
    if (fd >= 0) close(fd);
    return NULL;
}

sd_hc_dns *sd_hc_dns_open(const char *resolver, const char *domain) {
    return sd_hc_dns_open_qtype(resolver, domain, HC_QTYPE_NS, 0);
}

int sd_hc_dns_send(sd_hc_dns *dns, const uint8_t *packet, size_t packet_len) {
    int rc;
    if (!dns || atomic_load(&dns->stopping) || (!packet && packet_len))
        return -1;
    pthread_mutex_lock(&dns->send_lock);
    if (packet_len)
        remember_handshake_packet_locked(dns, packet, packet_len);
    rc = send_query_locked(dns, packet, packet_len, dns->current_qtype);
    pthread_mutex_unlock(&dns->send_lock);
    return rc;
}

typedef struct hc_dispatch_context {
    sd_hc_dns *dns;
    uint16_t response_qtype;
} hc_dispatch_context;

static int queue_packet_cb(const uint8_t *packet, size_t packet_len,
                           void *opaque) {
    hc_dispatch_context *ctx = (hc_dispatch_context *)opaque;
    sd_hc_dns *dns = ctx->dns;
    int rc;

    if (dns->auto_mode && dns->kcp_conv &&
        hc_has_matching_kcp_push(packet, packet_len, dns->kcp_conv)) {
        pthread_mutex_lock(&dns->send_lock);
        if (!dns->auto_locked) {
            size_t i;
            dns->auto_locked = 1;
            dns->current_qtype = ctx->response_qtype;
            for (i = 0; i < dns->handshake_count; ++i) {
                free(dns->handshake_packets[i]);
                dns->handshake_packets[i] = NULL;
                dns->handshake_lengths[i] = 0;
            }
            dns->handshake_count = 0;
            fprintf(stderr,
                    "HTTP Custom AUTO selected QTYPE=%s after matching KCP PUSH\n",
                    hc_qtype_name(ctx->response_qtype));
        }
        pthread_mutex_unlock(&dns->send_lock);
    }

    pthread_mutex_lock(&dns->queue_lock);
    if (dns->incoming.count >= dns->incoming.limit) {
        uint64_t count = ++dns->queue_drops;
        pthread_mutex_unlock(&dns->queue_lock);
        if (count <= 3 || count % 100u == 0)
            fprintf(stderr,
                    "HTTP Custom UDP RX queue full: dropped KCP datagram "
                    "(dropped=%llu capacity=%zu); KCP will retransmit\n",
                    (unsigned long long)count, (size_t)HC_DNS_QUEUE_LIMIT);
        /* Match the Go QueuePacketConn: queue pressure is packet loss, not
         * a fatal transport error. KCP retransmission recovers the datagram. */
        return 0;
    }
    rc = hc_packet_queue_push(&dns->incoming, packet, packet_len);
    pthread_mutex_unlock(&dns->queue_lock);
    return rc;
}

static int pop_packet(sd_hc_dns *dns, uint8_t **packet, size_t *packet_len) {
    int rc;
    pthread_mutex_lock(&dns->queue_lock);
    rc = hc_packet_queue_pop(&dns->incoming, packet, packet_len);
    pthread_mutex_unlock(&dns->queue_lock);
    return rc;
}

int sd_hc_dns_recv(sd_hc_dns *dns, uint8_t *packet, size_t packet_cap,
                   size_t *packet_len, int timeout_ms) {
    uint64_t deadline = 0;
    int rc = -1;

    if (!dns || !packet || packet_cap == 0 || !packet_len || timeout_ms < -1)
        return -1;
    if (atomic_load(&dns->stopping)) return -1;

    pthread_mutex_lock(&dns->recv_lock);
    if (timeout_ms >= 0) deadline = monotonic_ms() + (uint64_t)timeout_ms;

    for (;;) {
        uint8_t *queued = NULL;
        size_t queued_len = 0;
        int popped = pop_packet(dns, &queued, &queued_len);

        if (popped > 0) {
            if (queued_len > packet_cap) {
                free(queued);
                rc = -1;
                break;
            }
            memcpy(packet, queued, queued_len);
            *packet_len = queued_len;
            free(queued);
            rc = 1;
            break;
        }
        if (popped < 0) {
            rc = -1;
            break;
        }
        if (atomic_load(&dns->stopping)) {
            rc = -1;
            break;
        }

        {
            struct pollfd pfd;
            int wait_ms = -1;
            int poll_rc;
            uint8_t wire[HC_DNS_WIRE_MAX];
            ssize_t wire_len;
            uint8_t *payload = NULL;
            size_t payload_len = 0;
            uint16_t fallback_qtype, response_qtype;
            hc_dispatch_context dispatch_ctx;

            if (timeout_ms >= 0) {
                uint64_t now = monotonic_ms();
                if (now >= deadline) {
                    rc = 0;
                    break;
                }
                wait_ms = (int)(deadline - now);
                if (wait_ms > 2147483647) wait_ms = 2147483647;
            }
            pfd.fd = dns->fd;
            pfd.events = POLLIN;
            pfd.revents = 0;
            do {
                poll_rc = poll(&pfd, 1, wait_ms);
            } while (poll_rc < 0 && errno == EINTR);
            if (poll_rc == 0) {
                rc = 0;
                break;
            }
            if (poll_rc < 0) {
                fprintf(stderr, "HTTP Custom UDP poll failed: %s\n",
                        strerror(errno));
                rc = -1;
                break;
            }
            if (!(pfd.revents & POLLIN)) {
                if (pfd.revents & POLLERR) {
                    int socket_error = 0;
                    socklen_t error_len = sizeof(socket_error);
                    if (getsockopt(dns->fd, SOL_SOCKET, SO_ERROR,
                                   &socket_error, &error_len) != 0)
                        socket_error = errno;
                    if (socket_error == 0 ||
                        is_transient_udp_error(socket_error)) {
                        uint64_t count = ++dns->transient_recv_errors;
                        if (count <= 3 || count % 100u == 0)
                            fprintf(stderr,
                                    "HTTP Custom UDP transient socket error: %s "
                                    "(count=%llu)\n",
                                    socket_error ? strerror(socket_error) :
                                                   "POLLERR without SO_ERROR",
                                    (unsigned long long)count);
                        /* Return control to KCP so it can issue another E8 poll. */
                        rc = 0;
                        break;
                    }
                    fprintf(stderr, "HTTP Custom UDP socket error: %s\n",
                            strerror(socket_error));
                } else {
                    fprintf(stderr,
                            "HTTP Custom UDP poll returned unexpected events: 0x%x\n",
                            (unsigned)pfd.revents);
                }
                rc = -1;
                break;
            }
            do {
                wire_len = recv(dns->fd, wire, sizeof(wire), 0);
            } while (wire_len < 0 && errno == EINTR);
            if (wire_len < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK) continue;
                if (is_transient_udp_error(errno)) {
                    uint64_t count = ++dns->transient_recv_errors;
                    if (count <= 3 || count % 100u == 0)
                        fprintf(stderr,
                                "HTTP Custom UDP transient receive error: %s "
                                "(count=%llu)\n",
                                strerror(errno), (unsigned long long)count);
                    rc = 0;
                    break;
                }
                fprintf(stderr, "HTTP Custom UDP receive failed: %s\n",
                        strerror(errno));
                rc = -1;
                break;
            }

            pthread_mutex_lock(&dns->send_lock);
            fallback_qtype = dns->current_qtype;
            pthread_mutex_unlock(&dns->send_lock);
            response_qtype = hc_response_qtype(
                wire, (size_t)wire_len, fallback_qtype);
            if (!response_qtype ||
                (!dns->auto_mode && response_qtype != dns->requested_qtype))
                continue;

            if (hc_decode_response(wire, (size_t)wire_len, dns->domain,
                                   response_qtype, &payload, &payload_len)) {
                fprintf(stderr,
                        "HTTP Custom DNS response decoder rejected %zd-byte response (QTYPE=%s)\n",
                        wire_len, hc_qtype_name(response_qtype));
                free(payload);
                continue;
            }
            if (payload_len > 0) {
                dispatch_ctx.dns = dns;
                dispatch_ctx.response_qtype = response_qtype;
                if (hc_dispatch_packets(payload, payload_len,
                                        queue_packet_cb, &dispatch_ctx)) {
                    fprintf(stderr,
                            "HTTP Custom DNS response contained invalid packet framing "
                            "or could not allocate RX queue storage (%zu bytes)\n",
                            payload_len);
                    free(payload);
                    rc = -1;
                    break;
                }
                free(payload);
                if (sd_hc_dns_send(dns, NULL, 0)) {
                    fprintf(stderr,
                            "HTTP Custom RX-driven E8 poll send failed\n");
                    rc = -1;
                    break;
                }
            } else {
                free(payload);
            }
        }
    }

    pthread_mutex_unlock(&dns->recv_lock);
    return rc;
}

int sd_hc_dns_client_id(const sd_hc_dns *dns, uint8_t out[HC_CLIENT_ID_LEN]) {
    if (!dns || !out) return -1;
    memcpy(out, dns->client_id, HC_CLIENT_ID_LEN);
    return 0;
}

uint16_t sd_hc_dns_selected_qtype(sd_hc_dns *dns) {
    uint16_t qtype;
    if (!dns) return HC_QTYPE_AUTO;
    pthread_mutex_lock(&dns->send_lock);
    qtype = dns->current_qtype;
    pthread_mutex_unlock(&dns->send_lock);
    return qtype;
}

void sd_hc_dns_close(sd_hc_dns *dns) {
    size_t i;
    if (!dns) return;
    atomic_store(&dns->stopping, 1);
    if (dns->probe_started) pthread_join(dns->probe_thread, NULL);
    if (dns->fd >= 0) close(dns->fd);
    hc_packet_queue_destroy(&dns->incoming);
    for (i = 0; i < dns->handshake_count; ++i)
        free(dns->handshake_packets[i]);
    if (dns->queue_lock_ready) pthread_mutex_destroy(&dns->queue_lock);
    if (dns->recv_lock_ready) pthread_mutex_destroy(&dns->recv_lock);
    if (dns->send_lock_ready) pthread_mutex_destroy(&dns->send_lock);
    free(dns->domain);
    free(dns);
}
