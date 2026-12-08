#ifndef SLOWDNS_SMUX_V2_H
#define SLOWDNS_SMUX_V2_H
#include <stddef.h>
#include <stdint.h>

#define SD_SMUX_VERSION 2u
#define SD_SMUX_CMD_SYN 0u
#define SD_SMUX_CMD_FIN 1u
#define SD_SMUX_CMD_PSH 2u
#define SD_SMUX_CMD_NOP 3u
#define SD_SMUX_CMD_UPD 4u
#define SD_SMUX_HEADER_SIZE 8u
#define SD_SMUX_UPD_SIZE 8u
#define SD_SMUX_INITIAL_PEER_WINDOW 262144u
#define SD_SMUX_DEFAULT_FRAME_SIZE 32768u
#define SD_SMUX_DEFAULT_STREAM_WINDOW 1048576u

typedef struct sd_smux_frame {
    uint8_t version;
    uint8_t command;
    uint16_t length;
    uint32_t stream_id;
    uint8_t *payload;
} sd_smux_frame;

typedef struct sd_smux_window {
    uint32_t num_written;
    uint32_t peer_consumed;
    uint32_t peer_window;
    uint32_t num_read;
    uint32_t local_window;
} sd_smux_window;

int sd_smux_read_frame(int fd, sd_smux_frame *frame, size_t max_frame_size);
int sd_smux_write_frame(int fd, uint8_t command, uint32_t stream_id,
                        const uint8_t *payload, size_t payload_len);
void sd_smux_frame_destroy(sd_smux_frame *frame);
int sd_smux_open_client_stream(int fd, uint32_t stream_id);
int sd_smux_send_fin(int fd, uint32_t stream_id);
int sd_smux_send_nop(int fd);
int sd_smux_send_window_update(int fd, uint32_t stream_id,
                               uint32_t consumed, uint32_t window);
void sd_smux_window_init(sd_smux_window *window, uint32_t local_window);
int sd_smux_window_apply_update(sd_smux_window *window,
                                uint32_t peer_consumed, uint32_t peer_window);
int sd_smux_window_available(const sd_smux_window *window, uint32_t *available);
int sd_smux_send_data(int fd, uint32_t stream_id, sd_smux_window *window,
                      const uint8_t *data, size_t len, size_t frame_size);
int sd_smux_consume_data(int fd, uint32_t stream_id, sd_smux_window *window,
                         size_t len);
#endif
