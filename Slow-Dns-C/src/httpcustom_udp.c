#define _POSIX_C_SOURCE 200809L
#include "httpcustom_udp.h"
#include "httpcustom.h"
#include <errno.h>
#include <netdb.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define HC_DNS_WIRE_MAX 4096u
#define HC_DNS_QUEUE_LIMIT 32u
#define HC_DNS_DEFAULT_PORT "53"

struct sd_hc_dns {
    int fd;
    char *domain;
    uint8_t client_id[8];
    hc_packet_queue incoming;
    pthread_mutex_t send_lock;
    pthread_mutex_t recv_lock;
    pthread_mutex_t queue_lock;
    int locks_ready;
    int closed;
};

static uint64_t monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static int random_bytes(uint8_t *out, size_t len) {
    size_t done = 0;
    FILE *f;
    if (!out && len) return -1;
    f = fopen("/dev/urandom", "rb");
    if (!f) return -1;
    while (done < len) {
        size_t n = fread(out + done, 1, len - done, f);
        if (n == 0) {
            if (ferror(f) && errno == EINTR) {
                clearerr(f);
                continue;
            }
            fclose(f);
            return -1;
        }
        done += n;
    }
    fclose(f);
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
        if (strlen(HC_DNS_DEFAULT_PORT) + 1 > port_cap) return -1;
        strcpy(port, HC_DNS_DEFAULT_PORT);
    } else {
        host_len = (size_t)(colon - resolver);
        if (!colon[1] || strlen(colon + 1) + 1 > port_cap) return -1;
        strcpy(port, colon + 1);
    }
    if (!host_len || host_len + 1 > host_cap) return -1;
    memcpy(host, resolver, host_len);
    host[host_len] = '\0';
    return 0;
}

static int queue_packet_cb(const uint8_t *packet, size_t packet_len, void *ctx) {
    sd_hc_dns *dns = (sd_hc_dns *)ctx;
    int rc;
    pthread_mutex_lock(&dns->queue_lock);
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

sd_hc_dns *sd_hc_dns_open(const char *resolver, const char *domain) {
    struct addrinfo hints, *result = NULL;
    char host[256], port[16];
    sd_hc_dns *dns = NULL;
    int fd = -1;
    if (!domain || !*domain || split_resolver(resolver, host, sizeof(host),
                                               port, sizeof(port))) return NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_protocol = IPPROTO_UDP;
    if (getaddrinfo(host, port, &hints, &result) != 0 || !result) return NULL;
    fd = socket(result->ai_family, result->ai_socktype, result->ai_protocol);
    if (fd < 0) goto fail;
    if (connect(fd, result->ai_addr, result->ai_addrlen) != 0) goto fail;

    dns = calloc(1, sizeof(*dns));
    if (!dns) goto fail;
    dns->fd = fd;
    dns->domain = strdup(domain);
    if (!dns->domain || random_bytes(dns->client_id, sizeof(dns->client_id)))
        goto fail;
    hc_packet_queue_init(&dns->incoming, HC_DNS_QUEUE_LIMIT);
    if (pthread_mutex_init(&dns->send_lock, NULL) != 0) goto fail;
    if (pthread_mutex_init(&dns->recv_lock, NULL) != 0) {
        pthread_mutex_destroy(&dns->send_lock);
        goto fail;
    }
    if (pthread_mutex_init(&dns->queue_lock, NULL) != 0) {
        pthread_mutex_destroy(&dns->recv_lock);
        pthread_mutex_destroy(&dns->send_lock);
        goto fail;
    }
    dns->locks_ready = 1;
    freeaddrinfo(result);
    return dns;

fail:
    if (result) freeaddrinfo(result);
    if (fd >= 0) close(fd);
    if (dns) {
        free(dns->domain);
        free(dns);
    }
    return NULL;
}

int sd_hc_dns_send(sd_hc_dns *dns, const uint8_t *packet, size_t packet_len) {
    uint8_t wire[HC_DNS_WIRE_MAX];
    size_t wire_len = 0;
    ssize_t sent;
    int rc = -1;
    if (!dns || dns->closed || (!packet && packet_len)) return -1;
    if (hc_build_query(dns->client_id, packet, packet_len, dns->domain,
                       HC_QTYPE_NS, wire, sizeof(wire), &wire_len)) return -1;
    pthread_mutex_lock(&dns->send_lock);
    do {
        sent = send(dns->fd, wire, wire_len, 0);
    } while (sent < 0 && errno == EINTR);
    if (sent == (ssize_t)wire_len) rc = 0;
    pthread_mutex_unlock(&dns->send_lock);
    return rc;
}

int sd_hc_dns_recv(sd_hc_dns *dns, uint8_t *packet, size_t packet_cap,
                   size_t *packet_len, int timeout_ms) {
    uint64_t deadline = 0;
    int rc = -1;
    if (!dns || !packet || packet_cap == 0 || !packet_len || timeout_ms < -1)
        return -1;
    if (dns->closed) return -1;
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

        {
            struct pollfd pfd;
            int wait_ms = -1;
            int poll_rc;
            uint8_t wire[HC_DNS_WIRE_MAX];
            ssize_t wire_len;
            uint8_t *payload = NULL;
            size_t payload_len = 0;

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
            if (poll_rc < 0 || !(pfd.revents & POLLIN)) {
                fprintf(stderr,
                        "HTTP Custom DNS poll failed: poll_rc=%d revents=0x%x errno=%d\\n",
                        poll_rc, (unsigned)pfd.revents, errno);
                rc = -1;
                break;
            }
            do {
                wire_len = recv(dns->fd, wire, sizeof(wire), 0);
            } while (wire_len < 0 && errno == EINTR);
            if (wire_len < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK) continue;
                fprintf(stderr, "HTTP Custom DNS recv failed: errno=%d\\n", errno);
                rc = -1;
                break;
            }
            if (hc_decode_response(wire, (size_t)wire_len, dns->domain,
                                   HC_QTYPE_NS, &payload, &payload_len)) {
                fprintf(stderr,"HTTP Custom DNS response decoder rejected %zd-byte response\\n",wire_len);
                free(payload);
                rc = -1;
                break;
            }
            if (payload_len > 0) {
                int dispatch_rc = hc_dispatch_packets(payload, payload_len,
                                                       queue_packet_cb, dns);
                free(payload);
                if (dispatch_rc) {
                    fprintf(stderr,"HTTP Custom DNS payload packet framing is invalid (payload=%zu bytes)\\n",payload_len);
                    rc = -1;
                    break;
                }
                /* Match the Go recvLoop: one extra RX-driven poll per answer. */
                if (sd_hc_dns_send(dns, NULL, 0)) {
                    fprintf(stderr,"HTTP Custom RX-driven E8 poll send failed\\n");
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

int sd_hc_dns_client_id(const sd_hc_dns *dns, uint8_t out[8]) {
    if (!dns || !out) return -1;
    memcpy(out, dns->client_id, 8);
    return 0;
}

void sd_hc_dns_close(sd_hc_dns *dns) {
    if (!dns) return;
    dns->closed = 1;
    if (dns->fd >= 0) close(dns->fd);
    hc_packet_queue_destroy(&dns->incoming);
    if (dns->locks_ready) {
        pthread_mutex_destroy(&dns->send_lock);
        pthread_mutex_destroy(&dns->recv_lock);
        pthread_mutex_destroy(&dns->queue_lock);
    }
    free(dns->domain);
    free(dns);
}
