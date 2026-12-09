#ifndef SLOWDNS_BLAKE2S_H
#define SLOWDNS_BLAKE2S_H

#include <stddef.h>
#include <stdint.h>

#define SD_BLAKE2S_OUTBYTES 32u
#define SD_BLAKE2S_BLOCKBYTES 64u

typedef struct sd_blake2s_ctx {
    uint32_t h[8];
    uint32_t t[2];
    uint32_t f[2];
    uint8_t buffer[SD_BLAKE2S_BLOCKBYTES];
    size_t buffer_length;
} sd_blake2s_ctx;

/* Unkeyed BLAKE2s-256, compatible with RFC 7693. */
int sd_blake2s_init(sd_blake2s_ctx *ctx);
int sd_blake2s_update(sd_blake2s_ctx *ctx, const void *data, size_t length);
int sd_blake2s_final(sd_blake2s_ctx *ctx, uint8_t output[SD_BLAKE2S_OUTBYTES]);

#endif
