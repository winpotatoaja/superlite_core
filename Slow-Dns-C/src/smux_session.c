#define _POSIX_C_SOURCE 200809L
#include "smux_session.h"
#include "noise_kcp.h"
#include "smux_v2.h"
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define SMUX_FRAME_MAX 32768u
#define SMUX_BUFFER_MAX SD_SMUX_DEFAULT_STREAM_WINDOW

struct sd_smux_session {
    sd_noise_kcp *transport;
    pthread_mutex_t lock;
    pthread_mutex_t tx_lock;
    pthread_mutex_t stream_tx_lock;
    pthread_cond_t changed;
    pthread_t rx_thread;
    int lock_ready, tx_ready, stream_tx_ready, cond_ready, rx_started;
    atomic_int stop;
    int failed, opened, peer_fin, local_fin;
    uint32_t conv;
    uint32_t num_written, peer_consumed, peer_window;
    uint32_t num_read, consumed_since_update;
    uint8_t *buffer;
    size_t buffer_capacity, buffer_head, buffer_length;
};

static uint16_t le16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}
static uint32_t le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static void put_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
}
static void put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}
static void deadline_from_now(struct timespec *ts, int timeout_ms) {
    clock_gettime(CLOCK_REALTIME, ts);
    ts->tv_sec += timeout_ms / 1000;
    ts->tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
    if (ts->tv_nsec >= 1000000000L) {
        ts->tv_sec++;
        ts->tv_nsec -= 1000000000L;
    }
}
static int noise_read_exact(sd_smux_session *s, uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        size_t n = 0;
        if (sd_noise_kcp_read(s->transport, buf + off, len - off, &n) || n == 0)
            return -1;
        off += n;
    }
    return 0;
}
static void mark_failed(sd_smux_session *s) {
    pthread_mutex_lock(&s->lock);
    s->failed = 1;
    pthread_cond_broadcast(&s->changed);
    pthread_mutex_unlock(&s->lock);
}
static int send_frame(sd_smux_session *s, uint8_t command,
                      const uint8_t *payload, size_t len) {
    uint8_t wire[SD_SMUX_HEADER_SIZE + SMUX_FRAME_MAX];
    int rc;
    if (len > SMUX_FRAME_MAX || (!payload && len)) return -1;
    wire[0] = SD_SMUX_VERSION;
    wire[1] = command;
    put_le16(wire + 2, (uint16_t)len);
    put_le32(wire + 4, 1);
    if (len) memcpy(wire + SD_SMUX_HEADER_SIZE, payload, len);
    if (command == SD_SMUX_CMD_UPD && len == SD_SMUX_UPD_SIZE) {
        fprintf(stderr,
                "smux TX UPD wire bytes=%02x%02x%02x%02x%02x%02x%02x%02x\\n",
                wire[8], wire[9], wire[10], wire[11],
                wire[12], wire[13], wire[14], wire[15]);
    }
    pthread_mutex_lock(&s->tx_lock);
    rc = atomic_load(&s->stop) ? -1 :
         sd_noise_kcp_write(s->transport, wire, SD_SMUX_HEADER_SIZE + len);
    pthread_mutex_unlock(&s->tx_lock);
    if (rc) {
        fprintf(stderr, "smux tx: frame cmd=%u len=%zu failed\\n",
                (unsigned)command, len);
        mark_failed(s);
    }
    return rc;
}
static int reserve_buffer(sd_smux_session *s, size_t need) {
    size_t cap = s->buffer_capacity ? s->buffer_capacity : 65536u;
    uint8_t *next;
    size_t first;
    if (need > SMUX_BUFFER_MAX) return -1;
    while (cap < need) {
        if (cap >= SMUX_BUFFER_MAX / 2u) { cap = SMUX_BUFFER_MAX; break; }
        cap *= 2u;
    }
    if (cap < need) return -1;
    if (cap == s->buffer_capacity) return 0;
    next = malloc(cap);
    if (!next) return -1;
    if (s->buffer_length) {
        first = s->buffer_capacity - s->buffer_head;
        if (first > s->buffer_length) first = s->buffer_length;
        memcpy(next, s->buffer + s->buffer_head, first);
        if (s->buffer_length > first)
            memcpy(next + first, s->buffer, s->buffer_length - first);
    }
    free(s->buffer);
    s->buffer = next;
    s->buffer_capacity = cap;
    s->buffer_head = 0;
    return 0;
}
static int append_buffer(sd_smux_session *s, const uint8_t *data, size_t len) {
    size_t tail, first;
    if (len == 0) return 0;
    if (len > SMUX_BUFFER_MAX - s->buffer_length || reserve_buffer(s, s->buffer_length + len))
        return -1;
    tail = (s->buffer_head + s->buffer_length) % s->buffer_capacity;
    first = s->buffer_capacity - tail;
    if (first > len) first = len;
    memcpy(s->buffer + tail, data, first);
    if (len > first) memcpy(s->buffer, data + first, len - first);
    s->buffer_length += len;
    return 0;
}
static size_t take_buffer(sd_smux_session *s, uint8_t *out, size_t cap) {
    size_t n, first;
    if (!s->buffer_length) return 0;
    n = s->buffer_length < cap ? s->buffer_length : cap;
    first = s->buffer_capacity - s->buffer_head;
    if (first > n) first = n;
    memcpy(out, s->buffer + s->buffer_head, first);
    if (n > first) memcpy(out + first, s->buffer, n - first);
    s->buffer_head = (s->buffer_head + n) % s->buffer_capacity;
    s->buffer_length -= n;
    if (!s->buffer_length) s->buffer_head = 0;
    return n;
}
static int handle_frame(sd_smux_session *s, uint8_t cmd,
                        uint32_t sid, const uint8_t *payload, size_t len) {
    int rc = 0;
    pthread_mutex_lock(&s->lock);
    if (sid == 1 && cmd == SD_SMUX_CMD_PSH) {
        rc = append_buffer(s, payload, len);
    } else if (sid == 1 && cmd == SD_SMUX_CMD_FIN && len == 0) {
        s->peer_fin = 1;
    } else if (sid == 1 && cmd == SD_SMUX_CMD_UPD && len == SD_SMUX_UPD_SIZE) {
        sd_smux_window w;
        uint32_t update_consumed = le32(payload);
        uint32_t update_window = le32(payload + 4);
        w.num_written = s->num_written;
        w.peer_consumed = s->peer_consumed;
        w.peer_window = s->peer_window;
        w.num_read = s->num_read;
        w.local_window = SMUX_BUFFER_MAX;
        rc = sd_smux_window_apply_update(&w, update_consumed, update_window);
        if (!rc) {
            s->peer_consumed = w.peer_consumed;
            s->peer_window = w.peer_window;
            fprintf(stderr,
                    "smux peer UPD: consumed=%u window=%u num_written=%u\\n",
                    update_consumed, update_window, s->num_written);
        } else {
            fprintf(stderr,
                    "smux peer UPD rejected: consumed=%u window=%u num_written=%u\\n",
                    update_consumed, update_window, s->num_written);
        }
    } else if (sid == 0 && cmd == SD_SMUX_CMD_NOP && len == 0) {
        /* Keepalive frame. */
    } else if (sid == 1 && cmd == SD_SMUX_CMD_SYN && len == 0) {
        rc = -1; /* Peer may not open the client-owned stream ID. */
    } else if (cmd == SD_SMUX_CMD_PSH && sid != 1) {
        /* Ignore frames for unknown streams as smux does. */
    } else {
        rc = -1;
    }
    pthread_cond_broadcast(&s->changed);
    pthread_mutex_unlock(&s->lock);
    return rc;
}
static void *rx_worker(void *arg) {
    sd_smux_session *s = arg;
    while (!atomic_load(&s->stop)) {
        uint8_t h[SD_SMUX_HEADER_SIZE];
        uint8_t *payload = NULL;
        uint16_t len;
        uint8_t cmd;
        uint32_t sid;
        int rc;
        if (noise_read_exact(s, h, sizeof(h))) {
            if (!atomic_load(&s->stop)) {
                fprintf(stderr, "smux rx: transport read failed\\n");
                mark_failed(s);
            }
            break;
        }
        if (h[0] != SD_SMUX_VERSION) {
            fprintf(stderr, "smux rx: invalid version=%u\\n", (unsigned)h[0]);
            mark_failed(s);
            break;
        }
        cmd = h[1]; len = le16(h + 2); sid = le32(h + 4);
        if (cmd > SD_SMUX_CMD_UPD || len > SMUX_FRAME_MAX ||
            ((cmd == SD_SMUX_CMD_SYN || cmd == SD_SMUX_CMD_FIN || cmd == SD_SMUX_CMD_NOP) && len != 0) ||
            (cmd == SD_SMUX_CMD_UPD && len != SD_SMUX_UPD_SIZE)) {
            fprintf(stderr, "smux rx: invalid frame cmd=%u sid=%u len=%u\\n",
                    (unsigned)cmd, sid, (unsigned)len);
            mark_failed(s);
            break;
        }
        if (len) {
            payload = malloc(len);
            if (!payload || noise_read_exact(s, payload, len)) {
                free(payload);
                if (!atomic_load(&s->stop)) {
                    fprintf(stderr, "smux rx: payload read failed cmd=%u sid=%u len=%u\\n",
                            (unsigned)cmd, sid, (unsigned)len);
                    mark_failed(s);
                }
                break;
            }
        }
        rc = handle_frame(s, cmd, sid, payload, len);
        free(payload);
        if (rc) {
            fprintf(stderr, "smux rx: rejected frame cmd=%u sid=%u len=%u\\n",
                    (unsigned)cmd, sid, (unsigned)len);
            mark_failed(s);
            break;
        }
    }
    return NULL;
}
sd_smux_session *sd_smux_session_open(const char *resolver, const char *domain,
                                      const uint8_t pubkey[32], uint32_t conv) {
    sd_smux_session *s = calloc(1, sizeof(*s));
    int rc;
    if (!s) return NULL;
    atomic_init(&s->stop, 0);
    s->transport = sd_noise_kcp_open(resolver, domain, pubkey, conv);
    if (!s->transport) goto fail;
    s->conv = sd_noise_kcp_conv(s->transport);
    s->peer_window = SD_SMUX_INITIAL_PEER_WINDOW;
    if (pthread_mutex_init(&s->lock, NULL)) goto fail;
    s->lock_ready = 1;
    if (pthread_mutex_init(&s->tx_lock, NULL)) goto fail;
    s->tx_ready = 1;
    if (pthread_mutex_init(&s->stream_tx_lock, NULL)) goto fail;
    s->stream_tx_ready = 1;
    if (pthread_cond_init(&s->changed, NULL)) goto fail;
    s->cond_ready = 1;
    rc = pthread_create(&s->rx_thread, NULL, rx_worker, s);
    if (rc) goto fail;
    s->rx_started = 1;
    return s;
fail:
    atomic_store(&s->stop, 1);
    if (s->transport) sd_noise_kcp_shutdown(s->transport);
    if (s->rx_started) pthread_join(s->rx_thread, NULL);
    if (s->transport) sd_noise_kcp_close(s->transport);
    if (s->cond_ready) pthread_cond_destroy(&s->changed);
    if (s->stream_tx_ready) pthread_mutex_destroy(&s->stream_tx_lock);
    if (s->tx_ready) pthread_mutex_destroy(&s->tx_lock);
    if (s->lock_ready) pthread_mutex_destroy(&s->lock);
    free(s);
    return NULL;
}
int sd_smux_session_open_stream(sd_smux_session *s) {
    int rc;
    if (!s) { errno = EINVAL; return -1; }
    pthread_mutex_lock(&s->stream_tx_lock);
    pthread_mutex_lock(&s->lock);
    if (s->opened || s->failed || atomic_load(&s->stop)) {
        pthread_mutex_unlock(&s->lock);
        pthread_mutex_unlock(&s->stream_tx_lock);
        errno = EPIPE;
        return -1;
    }
    s->opened = 1;
    pthread_mutex_unlock(&s->lock);

    /* Serialize SYN before any application PSH or FIN frame. */
    rc = send_frame(s, SD_SMUX_CMD_SYN, NULL, 0);
    pthread_mutex_unlock(&s->stream_tx_lock);
    return rc;
}
ssize_t sd_smux_session_write(sd_smux_session *s, const void *buffer,
                              size_t len, int timeout_ms) {
    const uint8_t *p = buffer;
    struct timespec deadline;
    size_t sent = 0;
    ssize_t result;
    int rc, saved_errno = 0;
    if (!s || (!buffer && len) || timeout_ms < -1) { errno = EINVAL; return -1; }
    if (!len) return 0;
    if (timeout_ms >= 0) deadline_from_now(&deadline, timeout_ms);

    /*
     * Hold this lock for the entire write call, not just each frame. This
     * preserves byte-stream order across concurrent writers and prevents a
     * concurrent CloseWrite from placing FIN ahead of reserved PSH data.
     */
    pthread_mutex_lock(&s->stream_tx_lock);
    pthread_mutex_lock(&s->lock);
    if (!s->opened) {
        pthread_mutex_unlock(&s->lock);
        pthread_mutex_unlock(&s->stream_tx_lock);
        errno = ENOTCONN;
        return -1;
    }
    pthread_mutex_unlock(&s->lock);

    while (sent < len) {
        size_t chunk;
        pthread_mutex_lock(&s->lock);
        for (;;) {
            int32_t inflight, available;
            if (s->failed || atomic_load(&s->stop) || s->local_fin) {
                pthread_mutex_unlock(&s->lock);
                saved_errno = EPIPE;
                result = sent ? (ssize_t)sent : -1;
                goto done;
            }
            inflight = (int32_t)(s->num_written - s->peer_consumed);
            if (inflight < 0) {
                pthread_mutex_unlock(&s->lock);
                saved_errno = EPROTO;
                result = sent ? (ssize_t)sent : -1;
                goto done;
            }
            available = (int32_t)(s->peer_window - (uint32_t)inflight);
            if (available > 0) {
                chunk = len - sent;
                if (chunk > (size_t)available) chunk = (size_t)available;
                if (chunk > SMUX_FRAME_MAX) chunk = SMUX_FRAME_MAX;
                s->num_written += (uint32_t)chunk;
                break;
            }
            if (timeout_ms < 0) rc = pthread_cond_wait(&s->changed, &s->lock);
            else rc = pthread_cond_timedwait(&s->changed, &s->lock, &deadline);
            if (rc == ETIMEDOUT) {
                pthread_mutex_unlock(&s->lock);
                saved_errno = ETIMEDOUT;
                result = sent ? (ssize_t)sent : -1;
                goto done;
            }
            if (rc) {
                pthread_mutex_unlock(&s->lock);
                saved_errno = rc;
                result = sent ? (ssize_t)sent : -1;
                goto done;
            }
        }
        pthread_mutex_unlock(&s->lock);
        if (send_frame(s, SD_SMUX_CMD_PSH, p + sent, chunk)) {
            saved_errno = EPIPE;
            result = sent ? (ssize_t)sent : -1;
            goto done;
        }
        sent += chunk;
    }
    result = (ssize_t)sent;

done:
    pthread_mutex_unlock(&s->stream_tx_lock);
    if (saved_errno) errno = saved_errno;
    return result;
}
ssize_t sd_smux_session_read(sd_smux_session *s, void *buffer,
                             size_t capacity, int timeout_ms) {
    struct timespec deadline;
    size_t n;
    uint32_t consumed, update_threshold;
    int send_update, rc;
    if (!s || !buffer || capacity == 0 || timeout_ms < -1) { errno = EINVAL; return -1; }
    if (timeout_ms >= 0) deadline_from_now(&deadline, timeout_ms);
    pthread_mutex_lock(&s->lock);
    for (;;) {
        if (s->buffer_length) break;
        if (s->peer_fin) { pthread_mutex_unlock(&s->lock); return 0; }
        if (s->failed || atomic_load(&s->stop)) { pthread_mutex_unlock(&s->lock); errno = EPIPE; return -1; }
        if (timeout_ms < 0) rc = pthread_cond_wait(&s->changed, &s->lock);
        else rc = pthread_cond_timedwait(&s->changed, &s->lock, &deadline);
        if (rc == ETIMEDOUT) {
            fprintf(stderr,
                    "smux read timeout: buffered=%zu peer_fin=%d failed=%d num_read=%u consumed_pending=%u\\n",
                    s->buffer_length, s->peer_fin, s->failed, s->num_read,
                    s->consumed_since_update);
            pthread_mutex_unlock(&s->lock);
            errno = ETIMEDOUT;
            return -1;
        }
        if (rc) { pthread_mutex_unlock(&s->lock); errno = rc; return -1; }
    }
    {
        uint32_t before = s->num_read;
        n = take_buffer(s, buffer, capacity);
        s->num_read += (uint32_t)n;
        s->consumed_since_update += (uint32_t)n;
        update_threshold = SMUX_BUFFER_MAX / 2u;
        send_update = before == 0 || s->consumed_since_update >= update_threshold;
        if (send_update) s->consumed_since_update = 0;
        consumed = s->num_read;
    }
    pthread_cond_broadcast(&s->changed);
    pthread_mutex_unlock(&s->lock);
    if (send_update) {
        uint8_t payload[SD_SMUX_UPD_SIZE];
        put_le32(payload, consumed);
        put_le32(payload + 4, SMUX_BUFFER_MAX);
        fprintf(stderr, "smux local UPD: consumed=%u window=%u\\n",
                consumed, SMUX_BUFFER_MAX);
        if (send_frame(s, SD_SMUX_CMD_UPD, payload, sizeof(payload))) {
            errno = EPIPE; return -1;
        }
    }
    return (ssize_t)n;
}
int sd_smux_session_close_write(sd_smux_session *s) {
    int should_send = 0, rc = 0;
    if (!s) { errno = EINVAL; return -1; }
    pthread_mutex_lock(&s->stream_tx_lock);
    pthread_mutex_lock(&s->lock);
    if (s->local_fin) {
        pthread_mutex_unlock(&s->lock);
        pthread_mutex_unlock(&s->stream_tx_lock);
        return 0;
    }
    if (!s->opened) {
        pthread_mutex_unlock(&s->lock);
        pthread_mutex_unlock(&s->stream_tx_lock);
        errno = ENOTCONN;
        return -1;
    }
    if (s->failed || atomic_load(&s->stop)) {
        pthread_mutex_unlock(&s->lock);
        pthread_mutex_unlock(&s->stream_tx_lock);
        errno = EPIPE;
        return -1;
    }
    s->local_fin = 1;
    should_send = 1;
    pthread_mutex_unlock(&s->lock);

    /* The stream TX lock guarantees every earlier PSH is on the wire first. */
    if (should_send) rc = send_frame(s, SD_SMUX_CMD_FIN, NULL, 0);
    pthread_mutex_unlock(&s->stream_tx_lock);
    if (rc) { errno = EPIPE; return -1; }
    return 0;
}
uint32_t sd_smux_session_conv(const sd_smux_session *s) { return s ? s->conv : 0; }
void sd_smux_session_close(sd_smux_session *s) {
    if (!s) return;
    atomic_store(&s->stop, 1);
    if (s->lock_ready) {
        pthread_mutex_lock(&s->lock);
        pthread_cond_broadcast(&s->changed);
        pthread_mutex_unlock(&s->lock);
    }
    if (s->transport) sd_noise_kcp_shutdown(s->transport);
    if (s->rx_started) pthread_join(s->rx_thread, NULL);
    if (s->transport) sd_noise_kcp_close(s->transport);
    free(s->buffer);
    if (s->cond_ready) pthread_cond_destroy(&s->changed);
    if (s->stream_tx_ready) pthread_mutex_destroy(&s->stream_tx_lock);
    if (s->tx_ready) pthread_mutex_destroy(&s->tx_lock);
    if (s->lock_ready) pthread_mutex_destroy(&s->lock);
    free(s);
}
