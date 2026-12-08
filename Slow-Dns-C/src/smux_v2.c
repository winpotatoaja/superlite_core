#include "smux_v2.h"
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static uint16_t get_le16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}
static uint32_t get_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static void put_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
}
static void put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
}
static int read_all(int fd, uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = read(fd, buf + off, len - off);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        off += (size_t)n;
    }
    return 0;
}
static int write_all(int fd, const uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

int sd_smux_read_frame(int fd, sd_smux_frame *f, size_t max_frame_size) {
    uint8_t hdr[SD_SMUX_HEADER_SIZE];
    uint16_t len;
    if (!f || max_frame_size > UINT16_MAX) return -1;
    memset(f, 0, sizeof(*f));
    if (read_all(fd, hdr, sizeof(hdr))) return -1;
    f->version = hdr[0];
    f->command = hdr[1];
    len = get_le16(hdr + 2);
    f->length = len;
    f->stream_id = get_le32(hdr + 4);
    if (f->version != SD_SMUX_VERSION || len > max_frame_size) return -1;
    if (f->command > SD_SMUX_CMD_UPD) return -1;
    if ((f->command == SD_SMUX_CMD_SYN || f->command == SD_SMUX_CMD_FIN ||
         f->command == SD_SMUX_CMD_NOP) && len != 0) return -1;
    if (f->command == SD_SMUX_CMD_UPD && len != SD_SMUX_UPD_SIZE) return -1;
    if (len) {
        f->payload = malloc(len);
        if (!f->payload) return -1;
        if (read_all(fd, f->payload, len)) {
            sd_smux_frame_destroy(f);
            return -1;
        }
    }
    return 0;
}

int sd_smux_write_frame(int fd, uint8_t cmd, uint32_t sid,
                        const uint8_t *payload, size_t len) {
    uint8_t hdr[SD_SMUX_HEADER_SIZE];
    if (cmd > SD_SMUX_CMD_UPD || len > UINT16_MAX || (!payload && len)) return -1;
    if ((cmd == SD_SMUX_CMD_SYN || cmd == SD_SMUX_CMD_FIN ||
         cmd == SD_SMUX_CMD_NOP) && len != 0) return -1;
    if (cmd == SD_SMUX_CMD_UPD && len != SD_SMUX_UPD_SIZE) return -1;
    hdr[0] = SD_SMUX_VERSION;
    hdr[1] = cmd;
    put_le16(hdr + 2, (uint16_t)len);
    put_le32(hdr + 4, sid);
    if (write_all(fd, hdr, sizeof(hdr))) return -1;
    if (len && write_all(fd, payload, len)) return -1;
    return 0;
}
void sd_smux_frame_destroy(sd_smux_frame *f) {
    if (!f) return;
    free(f->payload);
    memset(f, 0, sizeof(*f));
}
int sd_smux_open_client_stream(int fd, uint32_t sid) {
    if (sid == 0 || (sid & 1u) == 0) return -1;
    return sd_smux_write_frame(fd, SD_SMUX_CMD_SYN, sid, NULL, 0);
}
int sd_smux_send_fin(int fd, uint32_t sid) {
    return sd_smux_write_frame(fd, SD_SMUX_CMD_FIN, sid, NULL, 0);
}
int sd_smux_send_nop(int fd) {
    return sd_smux_write_frame(fd, SD_SMUX_CMD_NOP, 0, NULL, 0);
}
int sd_smux_send_window_update(int fd, uint32_t sid,
                               uint32_t consumed, uint32_t window) {
    uint8_t data[SD_SMUX_UPD_SIZE];
    put_le32(data, consumed);
    put_le32(data + 4, window);
    return sd_smux_write_frame(fd, SD_SMUX_CMD_UPD, sid, data, sizeof(data));
}
void sd_smux_window_init(sd_smux_window *w, uint32_t local_window) {
    if (!w) return;
    memset(w, 0, sizeof(*w));
    w->peer_window = SD_SMUX_INITIAL_PEER_WINDOW;
    w->local_window = local_window ? local_window : SD_SMUX_DEFAULT_STREAM_WINDOW;
}
int sd_smux_window_apply_update(sd_smux_window *w,
                                uint32_t peer_consumed, uint32_t peer_window) {
    int32_t inflight;
    if (!w || peer_window == 0) return -1;
    inflight = (int32_t)(w->num_written - peer_consumed);
    if (inflight < 0) return -1;
    w->peer_consumed = peer_consumed;
    w->peer_window = peer_window;
    return 0;
}
int sd_smux_window_available(const sd_smux_window *w, uint32_t *available) {
    int32_t inflight, window;
    if (!w || !available) return -1;
    inflight = (int32_t)(w->num_written - w->peer_consumed);
    if (inflight < 0) return -1;
    window = (int32_t)(w->peer_window - (uint32_t)inflight);
    *available = window > 0 ? (uint32_t)window : 0;
    return 0;
}
int sd_smux_send_data(int fd, uint32_t sid, sd_smux_window *w,
                      const uint8_t *data, size_t len, size_t frame_size) {
    size_t sent = 0;
    uint32_t available;
    if (!w || (!data && len) || frame_size == 0 || frame_size > UINT16_MAX) return -1;
    if (sd_smux_window_available(w, &available)) return -1;
    if (len > available) len = available;
    while (sent < len) {
        size_t n = len - sent;
        if (n > frame_size) n = frame_size;
        if (sd_smux_write_frame(fd, SD_SMUX_CMD_PSH, sid, data + sent, n)) return -1;
        w->num_written += (uint32_t)n;
        sent += n;
    }
    return (int)sent;
}
int sd_smux_consume_data(int fd, uint32_t sid, sd_smux_window *w, size_t len) {
    if (!w || len > UINT32_MAX || w->num_read + (uint32_t)len < w->num_read) return -1;
    w->num_read += (uint32_t)len;
    return sd_smux_send_window_update(fd, sid, w->num_read, w->local_window);
}
