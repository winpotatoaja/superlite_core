#define _POSIX_C_SOURCE 200809L
#include "smux_session.h"
#include "noise_kcp.h"
#include "httpcustom.h"
#include "smux_v2.h"
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define SMUX_FRAME_MAX SD_SMUX_DEFAULT_FRAME_SIZE
#define SMUX_STREAM_BUFFER_MAX SD_SMUX_DEFAULT_STREAM_WINDOW
#define SMUX_SESSION_BUFFER_MAX (4u * 1024u * 1024u)
#define SMUX_MAX_STREAMS 128u
#define SMUX_KEEPALIVE_INTERVAL_MS 10000

struct sd_smux_stream {
    struct sd_smux_stream *next;
    struct sd_smux_session *session;
    pthread_mutex_t write_lock;
    int write_lock_ready;
    uint32_t id;
    uint64_t accept_order;
    int local_initiated;
    int accepted;
    int peer_fin;
    int local_fin;
    int aborted;
    uint32_t num_written;
    uint32_t peer_consumed;
    uint32_t peer_window;
    uint32_t num_received;
    uint32_t num_read;
    uint32_t consumed_since_update;
    uint8_t *buffer;
    size_t buffer_capacity;
    size_t buffer_head;
    size_t buffer_length;
};

struct sd_smux_session {
    sd_noise_kcp *transport;
    pthread_mutex_t lock;
    pthread_mutex_t tx_lock;
    pthread_cond_t tx_changed;
    pthread_cond_t changed;
    pthread_t rx_thread;
    pthread_t keepalive_thread;
    int lock_ready;
    int tx_ready;
    int tx_cond_ready;
    int cond_ready;
    int rx_started;
    int keepalive_started;
    atomic_int stop;
    int failed;
    uint32_t conv;
    uint32_t next_client_stream_id;
    uint64_t next_accept_order;
    size_t stream_count;
    size_t buffered_bytes;
    size_t buffer_capacity_total;
    struct sd_smux_stream *streams;
    struct sd_smux_stream *default_stream;
    int tx_active;
    unsigned int tx_control_waiters;
    uint64_t tx_next_ticket;
    uint64_t tx_serving_ticket;
    uint64_t tx_control_next_ticket;
    uint64_t tx_control_serving_ticket;
};

static uint16_t le16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}
static uint32_t le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static void put_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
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
    pthread_mutex_lock(&s->tx_lock);
    pthread_cond_broadcast(&s->tx_changed);
    pthread_mutex_unlock(&s->tx_lock);
}

/*
 * The transport lock is held for one frame only. Control frames get priority
 * over queued PSH frames, so a large write on one stream cannot hold up UPD,
 * FIN, SYN, or NOP frames for every other stream.
 */
static int send_frame(sd_smux_session *s, uint8_t command, uint32_t sid,
                      const uint8_t *payload, size_t len) {
    uint8_t wire[SD_SMUX_HEADER_SIZE + SMUX_FRAME_MAX];
    int is_data = command == SD_SMUX_CMD_PSH;
    int rc;
    uint64_t ticket = 0;
    uint64_t control_ticket = 0;
    if (len > SMUX_FRAME_MAX || (!payload && len)) return -1;
    wire[0] = SD_SMUX_VERSION;
    wire[1] = command;
    put_le16(wire + 2, (uint16_t)len);
    put_le32(wire + 4, sid);
    if (len) memcpy(wire + SD_SMUX_HEADER_SIZE, payload, len);

    pthread_mutex_lock(&s->tx_lock);
    if (is_data) {
        ticket = s->tx_next_ticket++;
    } else {
        control_ticket = s->tx_control_next_ticket++;
        s->tx_control_waiters++;
    }

    for (;;) {
        if (atomic_load(&s->stop)) {
            if (is_data) {
                /* Retire canceled data tickets in order during session shutdown. */
                while (ticket != s->tx_serving_ticket)
                    pthread_cond_wait(&s->tx_changed, &s->tx_lock);
                s->tx_serving_ticket++;
            } else {
                /* Retire control tickets in order, preserving control FIFO. */
                while (control_ticket != s->tx_control_serving_ticket)
                    pthread_cond_wait(&s->tx_changed, &s->tx_lock);
                s->tx_control_serving_ticket++;
                s->tx_control_waiters--;
            }
            pthread_cond_broadcast(&s->tx_changed);
            pthread_mutex_unlock(&s->tx_lock);
            return -1;
        }
        if (!s->tx_active &&
            (is_data
                ? (s->tx_control_waiters == 0 &&
                   ticket == s->tx_serving_ticket)
                : (control_ticket == s->tx_control_serving_ticket)))
            break;
        pthread_cond_wait(&s->tx_changed, &s->tx_lock);
    }
    s->tx_active = 1;
    pthread_mutex_unlock(&s->tx_lock);

    rc = sd_noise_kcp_write(s->transport, wire, SD_SMUX_HEADER_SIZE + len);

    pthread_mutex_lock(&s->tx_lock);
    if (is_data) {
        s->tx_serving_ticket++;
    } else {
        s->tx_control_serving_ticket++;
        s->tx_control_waiters--;
    }
    s->tx_active = 0;
    pthread_cond_broadcast(&s->tx_changed);
    pthread_mutex_unlock(&s->tx_lock);
    if (rc) {
        fprintf(stderr, "smux tx: frame cmd=%u sid=%u len=%zu failed\\n",
                (unsigned)command, (unsigned)sid, len);
        mark_failed(s);
    }
    return rc;
}

static struct sd_smux_stream *find_stream_locked(sd_smux_session *s,
                                                  uint32_t sid) {
    struct sd_smux_stream *st;
    for (st = s->streams; st; st = st->next)
        if (st->id == sid) return st;
    return NULL;
}
static struct sd_smux_stream *new_stream_locked(sd_smux_session *s,
                                                 uint32_t sid,
                                                 int local_initiated) {
    struct sd_smux_stream *st;
    if (s->stream_count >= SMUX_MAX_STREAMS) return NULL;
    st = calloc(1, sizeof(*st));
    if (!st) return NULL;
    if (pthread_mutex_init(&st->write_lock, NULL)) {
        free(st);
        return NULL;
    }
    st->write_lock_ready = 1;
    st->session = s;
    st->id = sid;
    st->local_initiated = local_initiated;
    st->accepted = local_initiated;
    st->peer_window = SD_SMUX_INITIAL_PEER_WINDOW;
    st->next = s->streams;
    s->streams = st;
    s->stream_count++;
    return st;
}

static int reserve_buffer(sd_smux_session *s, sd_smux_stream *st, size_t need) {
    size_t cap = st->buffer_capacity ? st->buffer_capacity : 65536u;
    uint8_t *next;
    size_t first;
    if (need > SMUX_STREAM_BUFFER_MAX) return -1;
    while (cap < need) {
        if (cap >= SMUX_STREAM_BUFFER_MAX / 2u) {
            cap = SMUX_STREAM_BUFFER_MAX;
            break;
        }
        cap *= 2u;
    }
    if (cap < need) return -1;
    if (cap == st->buffer_capacity) return 0;
    while (cap - st->buffer_capacity >
               SMUX_SESSION_BUFFER_MAX - s->buffer_capacity_total &&
           !s->failed && !atomic_load(&s->stop))
        pthread_cond_wait(&s->changed, &s->lock);
    if (s->failed || atomic_load(&s->stop)) return -1;
    next = malloc(cap);
    if (!next) return -1;
    if (st->buffer_length) {
        first = st->buffer_capacity - st->buffer_head;
        if (first > st->buffer_length) first = st->buffer_length;
        memcpy(next, st->buffer + st->buffer_head, first);
        if (st->buffer_length > first)
            memcpy(next + first, st->buffer, st->buffer_length - first);
    }
    free(st->buffer);
    s->buffer_capacity_total += cap - st->buffer_capacity;
    st->buffer = next;
    st->buffer_capacity = cap;
    st->buffer_head = 0;
    return 0;
}
static int append_buffer(sd_smux_session *s, sd_smux_stream *st,
                         const uint8_t *data, size_t len) {
    size_t tail, first;
    if (len == 0) return 0;
    if (len > SMUX_STREAM_BUFFER_MAX - st->buffer_length ||
        reserve_buffer(s, st, st->buffer_length + len))
        return -1;
    tail = (st->buffer_head + st->buffer_length) % st->buffer_capacity;
    first = st->buffer_capacity - tail;
    if (first > len) first = len;
    memcpy(st->buffer + tail, data, first);
    if (len > first) memcpy(st->buffer, data + first, len - first);
    st->buffer_length += len;
    return 0;
}
static size_t take_buffer(sd_smux_session *s, sd_smux_stream *st,
                          uint8_t *out, size_t cap) {
    size_t n, first;
    if (!st->buffer_length) return 0;
    n = st->buffer_length < cap ? st->buffer_length : cap;
    first = st->buffer_capacity - st->buffer_head;
    if (first > n) first = n;
    memcpy(out, st->buffer + st->buffer_head, first);
    if (n > first) memcpy(out + first, st->buffer, n - first);
    st->buffer_head = (st->buffer_head + n) % st->buffer_capacity;
    st->buffer_length -= n;
    if (!st->buffer_length) {
        st->buffer_head = 0;
        if (st->buffer_capacity <= s->buffer_capacity_total)
            s->buffer_capacity_total -= st->buffer_capacity;
        else
            s->buffer_capacity_total = 0;
        free(st->buffer);
        st->buffer = NULL;
        st->buffer_capacity = 0;
        pthread_cond_broadcast(&s->changed);
    }
    return n;
}

static int handle_frame(sd_smux_session *s, uint8_t cmd,
                        uint32_t sid, const uint8_t *payload, size_t len) {
    struct sd_smux_stream *st;
    int rc = 0;
    pthread_mutex_lock(&s->lock);
    if (cmd == SD_SMUX_CMD_NOP && sid == 0 && len == 0) {
        /* Keepalive frame. */
    } else if (cmd == SD_SMUX_CMD_SYN && sid != 0 && (sid & 1u) == 0 && len == 0) {
        if (find_stream_locked(s, sid)) {
            rc = -1;
        } else {
            st = new_stream_locked(s, sid, 0);
            if (!st) rc = -1;
            else st->accept_order = s->next_accept_order++;
        }
    } else {
        st = find_stream_locked(s, sid);
        if (!st) {
            /* Frames for an already-closed or unknown stream are discarded. */
        } else if (st->aborted) {
            /* Discard late frames after a local TCP bridge has been canceled. */
        } else if (cmd == SD_SMUX_CMD_PSH) {
            int32_t outstanding =
                (int32_t)(st->num_received - st->num_read);
            if (outstanding < 0 ||
                len > SMUX_STREAM_BUFFER_MAX - (uint32_t)outstanding) {
                rc = -1;
            } else {
                while (len > SMUX_SESSION_BUFFER_MAX - s->buffered_bytes &&
                       !s->failed && !atomic_load(&s->stop))
                    pthread_cond_wait(&s->changed, &s->lock);
                if (s->failed || atomic_load(&s->stop)) {
                    rc = -1;
                } else if (append_buffer(s, st, payload, len)) {
                    rc = -1;
                } else {
                    st->num_received += (uint32_t)len;
                    s->buffered_bytes += len;
                }
            }
        } else if (cmd == SD_SMUX_CMD_FIN && len == 0) {
            st->peer_fin = 1;
        } else if (cmd == SD_SMUX_CMD_UPD && len == SD_SMUX_UPD_SIZE) {
            uint32_t update_consumed = le32(payload);
            uint32_t update_window = le32(payload + 4);
            int32_t outstanding =
                (int32_t)(st->num_written - st->peer_consumed);
            int32_t after_update =
                (int32_t)(st->num_written - update_consumed);
            if (update_window == 0 ||
                update_window > SMUX_STREAM_BUFFER_MAX ||
                outstanding < 0 || after_update < 0 ||
                after_update > outstanding) {
                rc = -1;
            } else {
                st->peer_consumed = update_consumed;
                st->peer_window = update_window;
            }
        } else {
            rc = -1;
        }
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
                fprintf(stderr, "smux rx: transport read failed\n");
                mark_failed(s);
            }
            break;
        }
        if (h[0] != SD_SMUX_VERSION) {
            fprintf(stderr, "smux rx: invalid version=%u\n", (unsigned)h[0]);
            mark_failed(s);
            break;
        }
        cmd = h[1];
        len = le16(h + 2);
        sid = le32(h + 4);
        if (cmd > SD_SMUX_CMD_UPD || len > SMUX_FRAME_MAX ||
            ((cmd == SD_SMUX_CMD_SYN || cmd == SD_SMUX_CMD_FIN ||
              cmd == SD_SMUX_CMD_NOP) && len != 0) ||
            (cmd == SD_SMUX_CMD_UPD && len != SD_SMUX_UPD_SIZE) ||
            (cmd == SD_SMUX_CMD_NOP && sid != 0) ||
            (cmd == SD_SMUX_CMD_SYN && (sid == 0 || (sid & 1u) != 0))) {
            fprintf(stderr, "smux rx: invalid frame cmd=%u sid=%u len=%u\n",
                    (unsigned)cmd, (unsigned)sid, (unsigned)len);
            mark_failed(s);
            break;
        }
        if (len) {
            payload = malloc(len);
            if (!payload || noise_read_exact(s, payload, len)) {
                free(payload);
                if (!atomic_load(&s->stop)) {
                    fprintf(stderr, "smux rx: payload read failed cmd=%u sid=%u len=%u\n",
                            (unsigned)cmd, (unsigned)sid, (unsigned)len);
                    mark_failed(s);
                }
                break;
            }
        }
        rc = handle_frame(s, cmd, sid, payload, len);
        free(payload);
        if (rc) {
            fprintf(stderr, "smux rx: rejected frame cmd=%u sid=%u len=%u\n",
                    (unsigned)cmd, (unsigned)sid, (unsigned)len);
            mark_failed(s);
            break;
        }
    }
    return NULL;
}


static void *keepalive_worker(void *arg) {
    sd_smux_session *s = arg;
    while (!atomic_load(&s->stop)) {
        struct timespec deadline;
        int rc = 0;
        int send_nop = 0;
        deadline_from_now(&deadline, SMUX_KEEPALIVE_INTERVAL_MS);
        pthread_mutex_lock(&s->lock);
        while (!s->failed && !atomic_load(&s->stop)) {
            rc = pthread_cond_timedwait(&s->changed, &s->lock, &deadline);
            if (rc == ETIMEDOUT) {
                send_nop = 1;
                break;
            }
            if (rc != 0) break;
        }
        if (s->failed || atomic_load(&s->stop)) {
            pthread_mutex_unlock(&s->lock);
            break;
        }
        pthread_mutex_unlock(&s->lock);
        if (send_nop && send_frame(s, SD_SMUX_CMD_NOP, 0, NULL, 0))
            break;
        if (rc != 0 && rc != ETIMEDOUT) {
            mark_failed(s);
            break;
        }
    }
    return NULL;
}

sd_smux_session *sd_smux_session_open_cancellable_qtype(
    const char *resolver, const char *domain, const uint8_t pubkey[32],
    uint32_t conv, uint16_t qtype, int kcp_window,
    uint64_t handshake_timeout_ms,
    const volatile sig_atomic_t *stop_flag) {
    sd_smux_session *s = calloc(1, sizeof(*s));
    int rc;
    if (!s) return NULL;
    atomic_init(&s->stop, 0);
    s->next_client_stream_id = 1;
    s->transport = sd_noise_kcp_open_cancellable_qtype(
        resolver, domain, pubkey, conv, qtype, kcp_window,
        handshake_timeout_ms, stop_flag);
    if (!s->transport) goto fail;
    s->conv = sd_noise_kcp_conv(s->transport);
    if (pthread_mutex_init(&s->lock, NULL)) goto fail;
    s->lock_ready = 1;
    if (pthread_mutex_init(&s->tx_lock, NULL)) goto fail;
    s->tx_ready = 1;
    if (pthread_cond_init(&s->tx_changed, NULL)) goto fail;
    s->tx_cond_ready = 1;
    if (pthread_cond_init(&s->changed, NULL)) goto fail;
    s->cond_ready = 1;
    rc = pthread_create(&s->rx_thread, NULL, rx_worker, s);
    if (rc) goto fail;
    s->rx_started = 1;
    rc = pthread_create(&s->keepalive_thread, NULL, keepalive_worker, s);
    if (rc) goto fail;
    s->keepalive_started = 1;
    return s;
fail:
    atomic_store(&s->stop, 1);
    if (s->lock_ready) {
        pthread_mutex_lock(&s->lock);
        if (s->cond_ready) pthread_cond_broadcast(&s->changed);
        pthread_mutex_unlock(&s->lock);
    }
    if (s->transport) sd_noise_kcp_shutdown(s->transport);
    if (s->rx_started) pthread_join(s->rx_thread, NULL);
    if (s->keepalive_started) pthread_join(s->keepalive_thread, NULL);
    if (s->transport) sd_noise_kcp_close(s->transport);
    if (s->cond_ready) pthread_cond_destroy(&s->changed);
    if (s->tx_cond_ready) pthread_cond_destroy(&s->tx_changed);
    if (s->tx_ready) pthread_mutex_destroy(&s->tx_lock);
    if (s->lock_ready) pthread_mutex_destroy(&s->lock);
    free(s);
    return NULL;
}

sd_smux_session *sd_smux_session_open_cancellable(
    const char *resolver, const char *domain, const uint8_t pubkey[32],
    uint32_t conv, const volatile sig_atomic_t *stop_flag) {
    return sd_smux_session_open_cancellable_qtype(
        resolver, domain, pubkey, conv, HC_QTYPE_NS, 512, 60000u,
        stop_flag);
}

sd_smux_session *sd_smux_session_open(const char *resolver, const char *domain,
                                      const uint8_t pubkey[32], uint32_t conv) {
    return sd_smux_session_open_cancellable(resolver, domain, pubkey, conv,
                                            NULL);
}

sd_smux_stream *sd_smux_session_open_stream_ex(sd_smux_session *s) {
    struct sd_smux_stream *st;
    uint32_t sid;
    if (!s) { errno = EINVAL; return NULL; }
    pthread_mutex_lock(&s->lock);
    if (s->failed || atomic_load(&s->stop) ||
        s->next_client_stream_id == 0 ||
        s->next_client_stream_id > UINT32_MAX - 2u ||
        s->stream_count >= SMUX_MAX_STREAMS) {
        pthread_mutex_unlock(&s->lock);
        errno = EPIPE;
        return NULL;
    }
    sid = s->next_client_stream_id;
    st = new_stream_locked(s, sid, 1);
    if (!st) {
        pthread_mutex_unlock(&s->lock);
        errno = ENOMEM;
        return NULL;
    }
    s->next_client_stream_id += 2u;
    pthread_mutex_unlock(&s->lock);
    if (send_frame(s, SD_SMUX_CMD_SYN, sid, NULL, 0)) {
        errno = EPIPE;
        return NULL;
    }
    return st;
}

sd_smux_stream *sd_smux_session_accept_stream(sd_smux_session *s,
                                             int timeout_ms) {
    struct timespec deadline;
    struct sd_smux_stream *st;
    struct sd_smux_stream *it;
    int rc;
    if (!s || timeout_ms < -1) { errno = EINVAL; return NULL; }
    if (timeout_ms >= 0) deadline_from_now(&deadline, timeout_ms);
    pthread_mutex_lock(&s->lock);
    for (;;) {
        st = NULL;
        for (it = s->streams; it; it = it->next) {
            if (!it->local_initiated && !it->accepted &&
                (!st || it->accept_order < st->accept_order))
                st = it;
        }
        if (st) {
            st->accepted = 1;
            pthread_mutex_unlock(&s->lock);
            return st;
        }
        if (s->failed || atomic_load(&s->stop)) {
            pthread_mutex_unlock(&s->lock);
            errno = EPIPE;
            return NULL;
        }
        if (timeout_ms == 0) {
            pthread_mutex_unlock(&s->lock);
            errno = EAGAIN;
            return NULL;
        }
        if (timeout_ms < 0) rc = pthread_cond_wait(&s->changed, &s->lock);
        else rc = pthread_cond_timedwait(&s->changed, &s->lock, &deadline);
        if (rc == ETIMEDOUT) {
            pthread_mutex_unlock(&s->lock);
            errno = ETIMEDOUT;
            return NULL;
        }
        if (rc) {
            pthread_mutex_unlock(&s->lock);
            errno = rc;
            return NULL;
        }
    }
}

uint32_t sd_smux_stream_id(const sd_smux_stream *st) {
    return st ? st->id : 0;
}

ssize_t sd_smux_stream_write(sd_smux_stream *st, const void *buffer,
                             size_t len, int timeout_ms) {
    sd_smux_session *s;
    const uint8_t *p = buffer;
    struct timespec deadline;
    size_t sent = 0;
    ssize_t result;
    int rc, saved_errno = 0;
    if (!st || (!buffer && len) || timeout_ms < -1) {
        errno = EINVAL;
        return -1;
    }
    if (!len) return 0;
    s = st->session;
    if (timeout_ms >= 0) deadline_from_now(&deadline, timeout_ms);
    pthread_mutex_lock(&st->write_lock);
    pthread_mutex_lock(&s->lock);
    if (!st->local_initiated && !st->accepted) {
        pthread_mutex_unlock(&s->lock);
        pthread_mutex_unlock(&st->write_lock);
        errno = ENOTCONN;
        return -1;
    }
    pthread_mutex_unlock(&s->lock);

    while (sent < len) {
        size_t chunk;
        pthread_mutex_lock(&s->lock);
        for (;;) {
            int32_t inflight, available;
            if (s->failed || atomic_load(&s->stop) || st->local_fin ||
                st->aborted) {
                pthread_mutex_unlock(&s->lock);
                saved_errno = EPIPE;
                result = sent ? (ssize_t)sent : -1;
                goto done;
            }
            inflight = (int32_t)(st->num_written - st->peer_consumed);
            if (inflight < 0) {
                pthread_mutex_unlock(&s->lock);
                saved_errno = EPROTO;
                result = sent ? (ssize_t)sent : -1;
                goto done;
            }
            available = (int32_t)(st->peer_window - (uint32_t)inflight);
            if (available > 0) {
                chunk = len - sent;
                if (chunk > (size_t)available) chunk = (size_t)available;
                if (chunk > SMUX_FRAME_MAX) chunk = SMUX_FRAME_MAX;
                st->num_written += (uint32_t)chunk;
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
        if (send_frame(s, SD_SMUX_CMD_PSH, st->id, p + sent, chunk)) {
            saved_errno = EPIPE;
            result = sent ? (ssize_t)sent : -1;
            goto done;
        }
        sent += chunk;
    }
    result = (ssize_t)sent;
done:
    pthread_mutex_unlock(&st->write_lock);
    if (saved_errno) errno = saved_errno;
    return result;
}

ssize_t sd_smux_stream_read(sd_smux_stream *st, void *buffer,
                            size_t capacity, int timeout_ms) {
    sd_smux_session *s;
    struct timespec deadline;
    size_t n;
    uint32_t consumed, update_threshold;
    int send_update, rc;
    if (!st || !buffer || capacity == 0 || timeout_ms < -1) {
        errno = EINVAL;
        return -1;
    }
    s = st->session;
    if (timeout_ms >= 0) deadline_from_now(&deadline, timeout_ms);
    pthread_mutex_lock(&s->lock);
    for (;;) {
        if (st->aborted) {
            pthread_mutex_unlock(&s->lock);
            errno = ECANCELED;
            return -1;
        }
        if (st->buffer_length) break;
        if (st->peer_fin) {
            pthread_mutex_unlock(&s->lock);
            return 0;
        }
        if (s->failed || atomic_load(&s->stop)) {
            pthread_mutex_unlock(&s->lock);
            errno = EPIPE;
            return -1;
        }
        if (timeout_ms < 0) rc = pthread_cond_wait(&s->changed, &s->lock);
        else rc = pthread_cond_timedwait(&s->changed, &s->lock, &deadline);
        if (rc == ETIMEDOUT) {
            pthread_mutex_unlock(&s->lock);
            errno = ETIMEDOUT;
            return -1;
        }
        if (rc) {
            pthread_mutex_unlock(&s->lock);
            errno = rc;
            return -1;
        }
    }
    {
        uint32_t before = st->num_read;
        n = take_buffer(s, st, buffer, capacity);
        st->num_read += (uint32_t)n;
        st->consumed_since_update += (uint32_t)n;
        s->buffered_bytes -= n;
        update_threshold = SMUX_STREAM_BUFFER_MAX / 2u;
        send_update = before == 0 ||
                      st->consumed_since_update >= update_threshold;
        if (send_update) st->consumed_since_update = 0;
        consumed = st->num_read;
    }
    pthread_cond_broadcast(&s->changed);
    pthread_mutex_unlock(&s->lock);
    if (send_update) {
        uint8_t payload[SD_SMUX_UPD_SIZE];
        put_le32(payload, consumed);
        put_le32(payload + 4, SMUX_STREAM_BUFFER_MAX);
        if (send_frame(s, SD_SMUX_CMD_UPD, st->id, payload, sizeof(payload))) {
            errno = EPIPE;
            return -1;
        }
    }
    return (ssize_t)n;
}

int sd_smux_stream_close_write(sd_smux_stream *st) {
    sd_smux_session *s;
    int rc = 0;
    if (!st) { errno = EINVAL; return -1; }
    s = st->session;
    pthread_mutex_lock(&st->write_lock);
    pthread_mutex_lock(&s->lock);
    if (st->local_fin) {
        pthread_mutex_unlock(&s->lock);
        pthread_mutex_unlock(&st->write_lock);
        return 0;
    }
    if ((!st->local_initiated && !st->accepted) ||
        s->failed || atomic_load(&s->stop) || st->aborted) {
        pthread_mutex_unlock(&s->lock);
        pthread_mutex_unlock(&st->write_lock);
        errno = EPIPE;
        return -1;
    }
    st->local_fin = 1;
    pthread_mutex_unlock(&s->lock);
    rc = send_frame(s, SD_SMUX_CMD_FIN, st->id, NULL, 0);
    pthread_mutex_unlock(&st->write_lock);
    if (rc) { errno = EPIPE; return -1; }
    return 0;
}

int sd_smux_stream_cancel(sd_smux_stream *st) {
    sd_smux_session *s;
    struct sd_smux_stream *it;
    int found = 0;
    if (!st) { errno = EINVAL; return -1; }
    s = st->session;
    pthread_mutex_lock(&s->lock);
    for (it = s->streams; it; it = it->next) {
        if (it == st) {
            st->aborted = 1;
            found = 1;
            break;
        }
    }
    pthread_cond_broadcast(&s->changed);
    pthread_mutex_unlock(&s->lock);
    if (!found) { errno = ENOENT; return -1; }
    return 0;
}

int sd_smux_stream_close(sd_smux_stream *st) {
    sd_smux_session *s;
    struct sd_smux_stream **link;
    if (!st) { errno = EINVAL; return -1; }
    s = st->session;
    pthread_mutex_lock(&st->write_lock);
    pthread_mutex_lock(&s->lock);
    if (!st->local_fin || !st->peer_fin || st->buffer_length != 0) {
        pthread_mutex_unlock(&s->lock);
        pthread_mutex_unlock(&st->write_lock);
        errno = EBUSY;
        return -1;
    }
    for (link = &s->streams; *link && *link != st; link = &(*link)->next) { }
    if (*link != st) {
        pthread_mutex_unlock(&s->lock);
        pthread_mutex_unlock(&st->write_lock);
        errno = ENOENT;
        return -1;
    }
    *link = st->next;
    if (s->stream_count) s->stream_count--;
    if (s->default_stream == st) s->default_stream = NULL;
    pthread_cond_broadcast(&s->changed);
    pthread_mutex_unlock(&s->lock);
    pthread_mutex_unlock(&st->write_lock);
    free(st->buffer);
    if (st->write_lock_ready) pthread_mutex_destroy(&st->write_lock);
    free(st);
    return 0;
}

int sd_smux_stream_abort(sd_smux_stream *st) {
    sd_smux_session *s;
    struct sd_smux_stream **link;
    int send_fin;
    int rc = 0;
    if (!st) { errno = EINVAL; return -1; }
    s = st->session;

    /* The caller must stop all stream readers/writers before aborting it. */
    pthread_mutex_lock(&st->write_lock);
    pthread_mutex_lock(&s->lock);
    for (link = &s->streams; *link && *link != st; link = &(*link)->next) { }
    if (*link != st) {
        pthread_mutex_unlock(&s->lock);
        pthread_mutex_unlock(&st->write_lock);
        errno = ENOENT;
        return -1;
    }
    send_fin = !st->local_fin && !s->failed && !atomic_load(&s->stop);
    st->local_fin = 1;
    pthread_mutex_unlock(&s->lock);

    /* Match smux Stream.Close(): send FIN, then discard local stream state. */
    if (send_fin && send_frame(s, SD_SMUX_CMD_FIN, st->id, NULL, 0))
        rc = -1;

    pthread_mutex_lock(&s->lock);
    for (link = &s->streams; *link && *link != st; link = &(*link)->next) { }
    if (*link == st) {
        *link = st->next;
        if (s->stream_count) s->stream_count--;
        if (s->default_stream == st) s->default_stream = NULL;
        if (st->buffer_length <= s->buffered_bytes)
            s->buffered_bytes -= st->buffer_length;
        else
            s->buffered_bytes = 0;
        if (st->buffer_capacity <= s->buffer_capacity_total)
            s->buffer_capacity_total -= st->buffer_capacity;
        else
            s->buffer_capacity_total = 0;
    }
    pthread_cond_broadcast(&s->changed);
    pthread_mutex_unlock(&s->lock);
    pthread_mutex_unlock(&st->write_lock);

    free(st->buffer);
    if (st->write_lock_ready) pthread_mutex_destroy(&st->write_lock);
    free(st);
    if (rc) errno = EPIPE;
    return rc;
}

/* Compatibility wrappers keep the previous one-stream call sites working. */
int sd_smux_session_open_stream(sd_smux_session *s) {
    sd_smux_stream *st = sd_smux_session_open_stream_ex(s);
    if (!st) return -1;
    pthread_mutex_lock(&s->lock);
    if (!s->default_stream) s->default_stream = st;
    pthread_mutex_unlock(&s->lock);
    return 0;
}
ssize_t sd_smux_session_read(sd_smux_session *s, void *buffer,
                             size_t capacity, int timeout_ms) {
    sd_smux_stream *st;
    if (!s) { errno = EINVAL; return -1; }
    pthread_mutex_lock(&s->lock);
    st = s->default_stream;
    pthread_mutex_unlock(&s->lock);
    if (!st) { errno = ENOTCONN; return -1; }
    return sd_smux_stream_read(st, buffer, capacity, timeout_ms);
}
ssize_t sd_smux_session_write(sd_smux_session *s, const void *buffer,
                              size_t len, int timeout_ms) {
    sd_smux_stream *st;
    if (!s) { errno = EINVAL; return -1; }
    pthread_mutex_lock(&s->lock);
    st = s->default_stream;
    pthread_mutex_unlock(&s->lock);
    if (!st) { errno = ENOTCONN; return -1; }
    return sd_smux_stream_write(st, buffer, len, timeout_ms);
}
int sd_smux_session_close_write(sd_smux_session *s) {
    sd_smux_stream *st;
    if (!s) { errno = EINVAL; return -1; }
    pthread_mutex_lock(&s->lock);
    st = s->default_stream;
    pthread_mutex_unlock(&s->lock);
    if (!st) { errno = ENOTCONN; return -1; }
    return sd_smux_stream_close_write(st);
}
int sd_smux_session_is_closed(sd_smux_session *s) {
    int closed;
    if (!s) return 1;
    pthread_mutex_lock(&s->lock);
    closed = s->failed || atomic_load(&s->stop);
    pthread_mutex_unlock(&s->lock);
    return closed;
}
uint32_t sd_smux_session_conv(const sd_smux_session *s) {
    return s ? s->conv : 0;
}
void sd_smux_session_shutdown(sd_smux_session *s) {
    if (!s) return;
    atomic_store(&s->stop, 1);
    if (s->lock_ready) {
        pthread_mutex_lock(&s->lock);
        s->failed = 1;
        pthread_cond_broadcast(&s->changed);
        pthread_mutex_unlock(&s->lock);
    }
    if (s->tx_ready && s->tx_cond_ready) {
        pthread_mutex_lock(&s->tx_lock);
        pthread_cond_broadcast(&s->tx_changed);
        pthread_mutex_unlock(&s->tx_lock);
    }
    if (s->transport) sd_noise_kcp_shutdown(s->transport);
}

void sd_smux_session_close(sd_smux_session *s) {
    struct sd_smux_stream *st, *next;
    if (!s) return;
    sd_smux_session_shutdown(s);
    if (s->rx_started) pthread_join(s->rx_thread, NULL);
    if (s->keepalive_started) pthread_join(s->keepalive_thread, NULL);
    if (s->transport) sd_noise_kcp_close(s->transport);
    for (st = s->streams; st; st = next) {
        next = st->next;
        free(st->buffer);
        if (st->write_lock_ready) pthread_mutex_destroy(&st->write_lock);
        free(st);
    }
    if (s->cond_ready) pthread_cond_destroy(&s->changed);
    if (s->tx_cond_ready) pthread_cond_destroy(&s->tx_changed);
    if (s->tx_ready) pthread_mutex_destroy(&s->tx_lock);
    if (s->lock_ready) pthread_mutex_destroy(&s->lock);
    free(s);
}
