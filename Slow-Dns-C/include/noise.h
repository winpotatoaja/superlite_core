#ifndef SLOWDNS_NOISE_H
#define SLOWDNS_NOISE_H
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <pthread.h>
typedef ssize_t (*sd_io_read_fn)(void *ctx,void *buf,size_t len);
typedef ssize_t (*sd_io_write_fn)(void *ctx,const void *buf,size_t len);
typedef struct sd_io { void *ctx; sd_io_read_fn read; sd_io_write_fn write; } sd_io;
#define SD_NOISE_MAX_PLAINTEXT 4096u
#define SD_NOISE_TAG_LEN 16u
#define SD_NOISE_MAX_CIPHERTEXT (SD_NOISE_MAX_PLAINTEXT+SD_NOISE_TAG_LEN)
typedef struct sd_noise {
    sd_io io;
    uint8_t send_key[32],recv_key[32];
    uint64_t send_nonce,recv_nonce;
    uint8_t recv_plain[SD_NOISE_MAX_PLAINTEXT];
    size_t recv_off,recv_len;
    pthread_mutex_t send_lock,recv_lock;
    int mutex_ready;
} sd_noise;
int sd_noise_client_handshake(sd_noise *noise,const sd_io *io,const uint8_t server_pubkey[32]);
int sd_noise_read(sd_noise *noise,void *buf,size_t cap,size_t *read_len);
int sd_noise_write(sd_noise *noise,const void *buf,size_t len);
void sd_noise_clear(sd_noise *noise);
#endif
