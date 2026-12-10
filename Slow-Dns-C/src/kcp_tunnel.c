#define _POSIX_C_SOURCE 200809L
#include "kcp_tunnel.h"
#include "httpcustom.h"
#include "httpcustom_udp.h"
#include "ikcp.h"
#include <errno.h>
#include <stdio.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define SD_KCP_SEND_LOW_WATER 64
#define SD_KCP_WRITE_CHUNK_SEGMENTS 32
#define SD_KCP_TIMER_INTERVAL_MS 10
#define SD_KCP_POLL_INITIAL_MS 125
#define SD_KCP_POLL_MAX_MS 1000

struct sd_kcp_tunnel {
    sd_hc_dns *dns;
    ikcpcb *kcp;
    uint32_t conv;
    uint32_t start_ms;
    int mtu;
    int mss;
    pthread_mutex_t lock;
    pthread_cond_t changed;
    pthread_t rx_thread;
    pthread_t timer_thread;
    int lock_ready;
    int cond_ready;
    int rx_started;
    int timer_started;
    atomic_int stop;
    int failed;
    uint8_t *read_pending;
    size_t read_pending_capacity;
    size_t read_pending_length;
    size_t read_pending_offset;
};

static uint64_t monotonic_ms64(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static uint32_t monotonic_ms32(void) {
    return (uint32_t)monotonic_ms64();
}

static void realtime_deadline(struct timespec *ts, int timeout_ms) {
    clock_gettime(CLOCK_REALTIME, ts);
    ts->tv_sec += timeout_ms / 1000;
    ts->tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
    if (ts->tv_nsec >= 1000000000L) {
        ts->tv_sec++;
        ts->tv_nsec -= 1000000000L;
    }
}

static void sleep_ms(unsigned ms) {
    struct timespec req, rem;
    req.tv_sec = (time_t)(ms / 1000u);
    req.tv_nsec = (long)(ms % 1000u) * 1000000L;
    while (nanosleep(&req, &rem) != 0 && errno == EINTR) req = rem;
}

static int wait_changed(sd_kcp_tunnel *t, int timeout_ms,
                        const struct timespec *deadline) {
    int rc;
    if (timeout_ms < 0) {
        rc = pthread_cond_wait(&t->changed, &t->lock);
    } else {
        rc = pthread_cond_timedwait(&t->changed, &t->lock, deadline);
    }
    if (rc == ETIMEDOUT) return 0;
    return rc == 0 ? 1 : -1;
}

static void set_failure(sd_kcp_tunnel *t) {
    pthread_mutex_lock(&t->lock);
    t->failed = 1;
    pthread_cond_broadcast(&t->changed);
    pthread_mutex_unlock(&t->lock);
}

static int kcp_output(const char *buf, int len, ikcpcb *kcp, void *user) {
    sd_kcp_tunnel *t = (sd_kcp_tunnel *)user;
    (void)kcp;
    if (!t || len <= 0) return -1;
    if (sd_hc_dns_send(t->dns, (const uint8_t *)buf, (size_t)len) != 0) {
        fprintf(stderr,
                "KCP tunnel: failed to send DNS carrier packet "
                "(conv=%08x bytes=%d): %s\n",
                (unsigned)t->conv, len, strerror(errno));
        return -1;
    }
    return len;
}

static void *rx_worker(void *arg) {
    sd_kcp_tunnel *t = (sd_kcp_tunnel *)arg;
    uint8_t packet[HC_MAX_KCP_PACKET + 1u];
    int poll_delay = SD_KCP_POLL_INITIAL_MS;

    while (!atomic_load(&t->stop)) {
        size_t packet_len = 0;
        int rc = sd_hc_dns_recv(t->dns, packet, sizeof(packet),
                                &packet_len, poll_delay);
        if (atomic_load(&t->stop)) break;

        if (rc == 1) {
            int input_rc;
            pthread_mutex_lock(&t->lock);
            if (t->failed || atomic_load(&t->stop)) {
                pthread_mutex_unlock(&t->lock);
                break;
            }
            input_rc = ikcp_input(t->kcp, (const char *)packet,
                                  (long)packet_len);
            if (input_rc != 0) {
                t->failed = 1;
                fprintf(stderr,
                        "KCP tunnel: ikcp_input rejected DNS payload "
                        "(conv=%08x bytes=%zu rc=%d)\n",
                        (unsigned)t->conv, packet_len, input_rc);
            }
            pthread_cond_broadcast(&t->changed);
            pthread_mutex_unlock(&t->lock);
            if (input_rc != 0) break;
            poll_delay = SD_KCP_POLL_INITIAL_MS;
        } else if (rc == 0) {
            /* No DNS response arrived: issue the next empty E8 poll. */
            if (sd_hc_dns_send(t->dns, NULL, 0) != 0) {
                set_failure(t);
                break;
            }
            if (poll_delay < SD_KCP_POLL_MAX_MS) {
                poll_delay *= 2;
                if (poll_delay > SD_KCP_POLL_MAX_MS)
                    poll_delay = SD_KCP_POLL_MAX_MS;
            }
        } else {
            if (!atomic_load(&t->stop)) {
                fprintf(stderr,
                        "KCP tunnel: DNS receive loop stopped with a fatal "
                        "transport error (conv=%08x)\n",
                        (unsigned)t->conv);
                set_failure(t);
            }
            break;
        }
    }
    return NULL;
}

static void *timer_worker(void *arg) {
    sd_kcp_tunnel *t = (sd_kcp_tunnel *)arg;
    while (!atomic_load(&t->stop)) {
        sleep_ms(SD_KCP_TIMER_INTERVAL_MS);
        if (atomic_load(&t->stop)) break;
        int dead_link = 0;
        pthread_mutex_lock(&t->lock);
        if (!t->failed && !atomic_load(&t->stop)) {
            ikcp_update(t->kcp, monotonic_ms32() - t->start_ms);
            if (t->kcp->state == (IUINT32)-1) {
                t->failed = 1;
                dead_link = 1;
            }
            pthread_cond_broadcast(&t->changed);
        }
        pthread_mutex_unlock(&t->lock);
        if (dead_link)
            fprintf(stderr,
                    "KCP tunnel: peer did not acknowledge retransmissions; "
                    "marking session failed\n");
    }
    return NULL;
}

sd_kcp_tunnel *sd_kcp_tunnel_open_qtype(const char *resolver,
                                        const char *domain, uint32_t conv,
                                        uint16_t qtype, int kcp_window) {
    sd_kcp_tunnel *t = NULL;
    int mtu;
    int rc;

    if (!conv || kcp_window < 1 || kcp_window > 4096) return NULL;
    mtu = hc_transport_mtu(domain, qtype);
    if (mtu < 50 || mtu > (int)HC_MAX_KCP_PACKET) return NULL;

    t = calloc(1, sizeof(*t));
    if (!t) return NULL;
    t->mtu = mtu;
    t->mss = mtu - 24;
    t->conv = conv;
    atomic_init(&t->stop, 0);

    t->dns = sd_hc_dns_open_qtype(resolver, domain, qtype, conv);
    if (!t->dns) goto fail;

    if (pthread_mutex_init(&t->lock, NULL) != 0) goto fail;
    t->lock_ready = 1;
    if (pthread_cond_init(&t->changed, NULL) != 0) goto fail;
    t->cond_ready = 1;

    t->kcp = ikcp_create(conv, t);
    if (!t->kcp) goto fail;
    ikcp_setoutput(t->kcp, kcp_output);
    if (ikcp_setmtu(t->kcp, mtu) != 0 ||
        ikcp_wndsize(t->kcp, kcp_window, kcp_window) != 0 ||
        ikcp_nodelay(t->kcp, 1, 20, 2, 1) != 0 ||
        ikcp_setstream(t->kcp, 1) != 0 ||
        ikcp_set_ack_nodelay(t->kcp, 1) != 0) goto fail;

    t->start_ms = monotonic_ms32();
    ikcp_update(t->kcp, 0);

    rc = pthread_create(&t->rx_thread, NULL, rx_worker, t);
    if (rc != 0) goto fail;
    t->rx_started = 1;

    rc = pthread_create(&t->timer_thread, NULL, timer_worker, t);
    if (rc != 0) goto fail;
    t->timer_started = 1;
    return t;

fail:
    if (t) {
        atomic_store(&t->stop, 1);
        if (t->rx_started) pthread_join(t->rx_thread, NULL);
        if (t->timer_started) pthread_join(t->timer_thread, NULL);
        if (t->kcp) ikcp_release(t->kcp);
        if (t->cond_ready) pthread_cond_destroy(&t->changed);
        if (t->lock_ready) pthread_mutex_destroy(&t->lock);
        if (t->dns) sd_hc_dns_close(t->dns);
        free(t);
    }
    return NULL;
}

sd_kcp_tunnel *sd_kcp_tunnel_open(const char *resolver, const char *domain,
                                  uint32_t conv) {
    return sd_kcp_tunnel_open_qtype(resolver, domain, conv, HC_QTYPE_NS, 512);
}

ssize_t sd_kcp_tunnel_write(sd_kcp_tunnel *t, const void *data,
                            size_t len, int timeout_ms) {
    const uint8_t *bytes = (const uint8_t *)data;
    size_t sent = 0;
    struct timespec deadline;

    if (!t || (!data && len) || timeout_ms < -1) return -1;
    if (len == 0) return 0;
    if (timeout_ms >= 0) realtime_deadline(&deadline, timeout_ms);

    while (sent < len) {
        int waitsnd;
        int rc;
        size_t chunk;

        pthread_mutex_lock(&t->lock);
        for (;;) {
            if (t->failed || atomic_load(&t->stop)) {
                pthread_mutex_unlock(&t->lock);
                return sent ? (ssize_t)sent : -1;
            }
            waitsnd = ikcp_waitsnd(t->kcp);
            if (waitsnd < SD_KCP_SEND_LOW_WATER) break;
            rc = wait_changed(t, timeout_ms, &deadline);
            if (rc <= 0) {
                pthread_mutex_unlock(&t->lock);
                return sent ? (ssize_t)sent : (rc == 0 ? 0 : -1);
            }
        }

        chunk = len - sent;
        if (chunk > (size_t)t->mss * SD_KCP_WRITE_CHUNK_SEGMENTS)
            chunk = (size_t)t->mss * SD_KCP_WRITE_CHUNK_SEGMENTS;

        rc = ikcp_send(t->kcp, (const char *)bytes + sent, (int)chunk);
        if (rc < 0) {
            pthread_mutex_unlock(&t->lock);
            return sent ? (ssize_t)sent : -1;
        }
        ikcp_flush(t->kcp);
        sent += chunk;
        pthread_mutex_unlock(&t->lock);
    }
    return (ssize_t)sent;
}

ssize_t sd_kcp_tunnel_read(sd_kcp_tunnel *t, void *data,
                           size_t capacity, int timeout_ms) {
    struct timespec deadline;
    int rc;

    if (!t || !data || capacity == 0 || timeout_ms < -1) return -1;
    if (timeout_ms >= 0) realtime_deadline(&deadline, timeout_ms);

    pthread_mutex_lock(&t->lock);
    for (;;) {
        int available;
        int n;
        size_t take;

        if (t->failed || atomic_load(&t->stop)) {
            pthread_mutex_unlock(&t->lock);
            return -1;
        }

        /*
         * ikcp_recv consumes a complete peekable KCP message; it cannot
         * consume only a prefix when the caller's buffer is smaller. Keep
         * the unread tail so upper layers may request arbitrary byte counts.
         */
        if (t->read_pending_offset < t->read_pending_length) {
            take = t->read_pending_length - t->read_pending_offset;
            if (take > capacity) take = capacity;
            memcpy(data, t->read_pending + t->read_pending_offset, take);
            t->read_pending_offset += take;
            if (t->read_pending_offset == t->read_pending_length) {
                t->read_pending_offset = 0;
                t->read_pending_length = 0;
            }
            pthread_mutex_unlock(&t->lock);
            return (ssize_t)take;
        }

        available = ikcp_peeksize(t->kcp);
        if (available >= 0) {
            if ((size_t)available > capacity) {
                uint8_t *next;
                if ((size_t)available > t->read_pending_capacity) {
                    next = realloc(t->read_pending, (size_t)available);
                    if (!next) {
                        pthread_mutex_unlock(&t->lock);
                        return -1;
                    }
                    t->read_pending = next;
                    t->read_pending_capacity = (size_t)available;
                }
                n = ikcp_recv(t->kcp, (char *)t->read_pending, available);
                if (n >= 0) {
                    take = (size_t)n;
                    if (take > capacity) take = capacity;
                    if (take) memcpy(data, t->read_pending, take);
                    if (take < (size_t)n) {
                        t->read_pending_length = (size_t)n;
                        t->read_pending_offset = take;
                    }
                    pthread_cond_broadcast(&t->changed);
                    pthread_mutex_unlock(&t->lock);
                    return (ssize_t)take;
                }
            } else {
                n = ikcp_recv(t->kcp, (char *)data, available);
                if (n >= 0) {
                    pthread_cond_broadcast(&t->changed);
                    pthread_mutex_unlock(&t->lock);
                    return (ssize_t)n;
                }
            }
            fprintf(stderr,
                    "KCP tunnel ikcp_recv failed: peek=%d capacity=%zu rc=%d\\n",
                    available, capacity, n);
            pthread_mutex_unlock(&t->lock);
            return -1;
        }

        rc = wait_changed(t, timeout_ms, &deadline);
        if (rc == 0) {
            pthread_mutex_unlock(&t->lock);
            return 0;
        }
        if (rc < 0) {
            pthread_mutex_unlock(&t->lock);
            return -1;
        }
    }
}

uint32_t sd_kcp_tunnel_conv(const sd_kcp_tunnel *t) {
    return t ? t->conv : 0;
}

int sd_kcp_tunnel_mtu(const sd_kcp_tunnel *t) {
    return t ? t->mtu : 0;
}

void sd_kcp_tunnel_shutdown(sd_kcp_tunnel *t) {
    if (!t) return;
    atomic_store(&t->stop, 1);
    if (t->lock_ready) {
        pthread_mutex_lock(&t->lock);
        t->failed = 1;
        pthread_cond_broadcast(&t->changed);
        pthread_mutex_unlock(&t->lock);
    }
}

void sd_kcp_tunnel_close(sd_kcp_tunnel *t) {
    if (!t) return;
    sd_kcp_tunnel_shutdown(t);
    if (t->rx_started) pthread_join(t->rx_thread, NULL);
    if (t->timer_started) pthread_join(t->timer_thread, NULL);
    if (t->kcp) ikcp_release(t->kcp);
    free(t->read_pending);
    if (t->dns) sd_hc_dns_close(t->dns);
    if (t->cond_ready) pthread_cond_destroy(&t->changed);
    if (t->lock_ready) pthread_mutex_destroy(&t->lock);
    free(t);
}
