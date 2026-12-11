#define _POSIX_C_SOURCE 200809L
#include "noise_kcp.h"
#include "noise.h"
#include "kcp_tunnel.h"
#include "httpcustom.h"
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <time.h>

#define SD_NOISE_HANDSHAKE_DEFAULT_TIMEOUT_MS 60000u
#define SD_NOISE_HANDSHAKE_POLL_MS 250

struct sd_noise_kcp {
    sd_kcp_tunnel *tunnel;
    sd_noise noise;
    uint64_t handshake_deadline_ms;
    const volatile sig_atomic_t *stop_flag;
    int noise_ready;
};

static uint64_t monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static ssize_t tunnel_read(void *ctx, void *buf, size_t len) {
    sd_noise_kcp *conn = (sd_noise_kcp *)ctx;
    if (conn->stop_flag || conn->handshake_deadline_ms) {
        for (;;) {
            uint64_t now;
            uint64_t remaining;
            int timeout_ms;
            ssize_t n;
            if (conn->stop_flag && *conn->stop_flag) {
                errno = ECANCELED;
                return -1;
            }
            now = monotonic_ms();
            if (conn->handshake_deadline_ms) {
                if (now >= conn->handshake_deadline_ms) {
                    errno = ETIMEDOUT;
                    return -1;
                }
                remaining = conn->handshake_deadline_ms - now;
                timeout_ms = remaining > SD_NOISE_HANDSHAKE_POLL_MS
                    ? SD_NOISE_HANDSHAKE_POLL_MS : (int)remaining;
            } else {
                timeout_ms = SD_NOISE_HANDSHAKE_POLL_MS;
            }
            n = sd_kcp_tunnel_read(conn->tunnel, buf, len, timeout_ms);
            if (n != 0) return n;
            /* Recheck cancellation while waiting for the peer's handshake reply. */
        }
    }
    return sd_kcp_tunnel_read(conn->tunnel, buf, len, -1);
}
static ssize_t tunnel_write(void *ctx, const void *buf, size_t len) {
    sd_noise_kcp *conn = (sd_noise_kcp *)ctx;
    return sd_kcp_tunnel_write(conn->tunnel, buf, len, -1);
}

sd_noise_kcp *sd_noise_kcp_open_cancellable_qtype(
    const char *resolver, const char *domain, const uint8_t server_pubkey[32],
    uint32_t kcp_conv, uint16_t qtype, int kcp_window,
    uint64_t handshake_timeout_ms,
    const volatile sig_atomic_t *stop_flag) {
    sd_noise_kcp *conn;
    sd_io io;
    if (!resolver || !domain || !server_pubkey || kcp_conv == 0) return NULL;
    conn = calloc(1, sizeof(*conn));
    if (!conn) return NULL;
    conn->tunnel = sd_kcp_tunnel_open_qtype(resolver, domain, kcp_conv,
                                             qtype, kcp_window);
    if (!conn->tunnel) { free(conn); return NULL; }
    conn->stop_flag = stop_flag;
    if (handshake_timeout_ms) {
        uint64_t now = monotonic_ms();
        if (handshake_timeout_ms > UINT64_MAX - now) {
            sd_kcp_tunnel_close(conn->tunnel);
            free(conn);
            errno = EOVERFLOW;
            return NULL;
        }
        conn->handshake_deadline_ms = now + handshake_timeout_ms;
    }
    io.ctx = conn;
    io.read = tunnel_read;
    io.write = tunnel_write;
    if (sd_noise_client_handshake(&conn->noise, &io, server_pubkey) != 0) {
        sd_kcp_tunnel_close(conn->tunnel);
        free(conn);
        return NULL;
    }
    conn->handshake_deadline_ms = 0;
    conn->stop_flag = NULL;
    conn->noise_ready = 1;
    return conn;
}

sd_noise_kcp *sd_noise_kcp_open_cancellable(
    const char *resolver, const char *domain, const uint8_t server_pubkey[32],
    uint32_t kcp_conv, const volatile sig_atomic_t *stop_flag) {
    return sd_noise_kcp_open_cancellable_qtype(
        resolver, domain, server_pubkey, kcp_conv, HC_QTYPE_NS, 512,
        SD_NOISE_HANDSHAKE_DEFAULT_TIMEOUT_MS, stop_flag);
}

sd_noise_kcp *sd_noise_kcp_open(const char *resolver, const char *domain,
                                const uint8_t server_pubkey[32],
                                uint32_t kcp_conv) {
    return sd_noise_kcp_open_cancellable(resolver, domain, server_pubkey,
                                         kcp_conv, NULL);
}

int sd_noise_kcp_read(sd_noise_kcp *conn, void *buf, size_t capacity, size_t *read_len) {
    if (!conn || !conn->noise_ready) return -1;
    return sd_noise_read(&conn->noise, buf, capacity, read_len);
}
int sd_noise_kcp_write(sd_noise_kcp *conn, const void *buf, size_t len) {
    if (!conn || !conn->noise_ready) return -1;
    return sd_noise_write(&conn->noise, buf, len);
}
uint32_t sd_noise_kcp_conv(const sd_noise_kcp *conn) {
    return conn && conn->tunnel ? sd_kcp_tunnel_conv(conn->tunnel) : 0;
}
void sd_noise_kcp_shutdown(sd_noise_kcp *conn) {
    if (conn && conn->tunnel) sd_kcp_tunnel_shutdown(conn->tunnel);
}

void sd_noise_kcp_close(sd_noise_kcp *conn) {
    if (!conn) return;
    sd_noise_kcp_shutdown(conn);
    if (conn->noise_ready) sd_noise_clear(&conn->noise);
    if (conn->tunnel) sd_kcp_tunnel_close(conn->tunnel);
    memset(conn, 0, sizeof(*conn));
    free(conn);
}
