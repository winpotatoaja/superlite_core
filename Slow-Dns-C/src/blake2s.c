#include "blake2s.h"

#include <string.h>

static const uint32_t blake2s_iv[8] = {
    UINT32_C(0x6a09e667), UINT32_C(0xbb67ae85),
    UINT32_C(0x3c6ef372), UINT32_C(0xa54ff53a),
    UINT32_C(0x510e527f), UINT32_C(0x9b05688c),
    UINT32_C(0x1f83d9ab), UINT32_C(0x5be0cd19)
};

static const uint8_t blake2s_sigma[10][16] = {
    {  0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15 },
    { 14, 10,  4,  8,  9, 15, 13,  6,  1, 12,  0,  2, 11,  7,  5,  3 },
    { 11,  8, 12,  0,  5,  2, 15, 13, 10, 14,  3,  6,  7,  1,  9,  4 },
    {  7,  9,  3,  1, 13, 12, 11, 14,  2,  6,  5, 10,  4,  0, 15,  8 },
    {  9,  0,  5,  7,  2,  4, 10, 15, 14,  1, 11, 12,  6,  8,  3, 13 },
    {  2, 12,  6, 10,  0, 11,  8,  3,  4, 13,  7,  5, 15, 14,  1,  9 },
    { 12,  5,  1, 15, 14, 13,  4, 10,  0,  7,  6,  3,  9,  2,  8, 11 },
    { 13, 11,  7, 14, 12,  1,  3,  9,  5,  0, 15,  4,  8,  6,  2, 10 },
    {  6, 15, 14,  9, 11,  3,  0,  8, 12,  2, 13,  7,  1,  4, 10,  5 },
    { 10,  2,  8,  4,  7,  6,  1,  5, 15, 11,  9, 14,  3, 12, 13,  0 }
};

static uint32_t load32_le(const uint8_t *p)
{
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static void store32_le(uint8_t *p, uint32_t value)
{
    p[0] = (uint8_t)value;
    p[1] = (uint8_t)(value >> 8);
    p[2] = (uint8_t)(value >> 16);
    p[3] = (uint8_t)(value >> 24);
}

static uint32_t rotr32(uint32_t value, unsigned shift)
{
    return (value >> shift) | (value << (32u - shift));
}

#define BLAKE2S_G(a, b, c, d, x, y) do { \
    (a) = (a) + (b) + (x); \
    (d) = rotr32((d) ^ (a), 16); \
    (c) = (c) + (d); \
    (b) = rotr32((b) ^ (c), 12); \
    (a) = (a) + (b) + (y); \
    (d) = rotr32((d) ^ (a), 8); \
    (c) = (c) + (d); \
    (b) = rotr32((b) ^ (c), 7); \
} while (0)

static void increment_counter(sd_blake2s_ctx *ctx, uint32_t amount)
{
    uint32_t previous = ctx->t[0];
    ctx->t[0] += amount;
    if (ctx->t[0] < previous) {
        ctx->t[1]++;
    }
}

static void compress(sd_blake2s_ctx *ctx, const uint8_t block[64])
{
    uint32_t message[16];
    uint32_t state[16];
    unsigned i;
    unsigned round;

    for (i = 0; i < 16; ++i) {
        message[i] = load32_le(block + i * 4u);
    }
    for (i = 0; i < 8; ++i) {
        state[i] = ctx->h[i];
        state[i + 8] = blake2s_iv[i];
    }

    state[12] ^= ctx->t[0];
    state[13] ^= ctx->t[1];
    state[14] ^= ctx->f[0];
    state[15] ^= ctx->f[1];

    for (round = 0; round < 10; ++round) {
        const uint8_t *s = blake2s_sigma[round];

        BLAKE2S_G(state[0], state[4], state[8], state[12],
                  message[s[0]], message[s[1]]);
        BLAKE2S_G(state[1], state[5], state[9], state[13],
                  message[s[2]], message[s[3]]);
        BLAKE2S_G(state[2], state[6], state[10], state[14],
                  message[s[4]], message[s[5]]);
        BLAKE2S_G(state[3], state[7], state[11], state[15],
                  message[s[6]], message[s[7]]);
        BLAKE2S_G(state[0], state[5], state[10], state[15],
                  message[s[8]], message[s[9]]);
        BLAKE2S_G(state[1], state[6], state[11], state[12],
                  message[s[10]], message[s[11]]);
        BLAKE2S_G(state[2], state[7], state[8], state[13],
                  message[s[12]], message[s[13]]);
        BLAKE2S_G(state[3], state[4], state[9], state[14],
                  message[s[14]], message[s[15]]);
    }

    for (i = 0; i < 8; ++i) {
        ctx->h[i] ^= state[i] ^ state[i + 8];
    }
}

int sd_blake2s_init(sd_blake2s_ctx *ctx)
{
    unsigned i;

    if (!ctx) {
        return -1;
    }
    memset(ctx, 0, sizeof(*ctx));
    for (i = 0; i < 8; ++i) {
        ctx->h[i] = blake2s_iv[i];
    }

    /* digest length 32, key length 0, fanout 1, depth 1 */
    ctx->h[0] ^= UINT32_C(0x01010020);
    return 0;
}

int sd_blake2s_update(sd_blake2s_ctx *ctx, const void *data, size_t length)
{
    const uint8_t *input = (const uint8_t *)data;
    size_t fill;

    if (!ctx || (!data && length != 0)) {
        return -1;
    }
    if (length == 0) {
        return 0;
    }

    fill = SD_BLAKE2S_BLOCKBYTES - ctx->buffer_length;
    if (length > fill) {
        if (fill != 0) {
            memcpy(ctx->buffer + ctx->buffer_length, input, fill);
        }
        increment_counter(ctx, SD_BLAKE2S_BLOCKBYTES);
        compress(ctx, ctx->buffer);
        ctx->buffer_length = 0;
        input += fill;
        length -= fill;

        while (length > SD_BLAKE2S_BLOCKBYTES) {
            increment_counter(ctx, SD_BLAKE2S_BLOCKBYTES);
            compress(ctx, input);
            input += SD_BLAKE2S_BLOCKBYTES;
            length -= SD_BLAKE2S_BLOCKBYTES;
        }
    }

    memcpy(ctx->buffer + ctx->buffer_length, input, length);
    ctx->buffer_length += length;
    return 0;
}

int sd_blake2s_final(sd_blake2s_ctx *ctx, uint8_t output[SD_BLAKE2S_OUTBYTES])
{
    unsigned i;

    if (!ctx || !output || ctx->buffer_length > SD_BLAKE2S_BLOCKBYTES) {
        return -1;
    }

    increment_counter(ctx, (uint32_t)ctx->buffer_length);
    ctx->f[0] = UINT32_MAX;
    memset(ctx->buffer + ctx->buffer_length, 0,
           SD_BLAKE2S_BLOCKBYTES - ctx->buffer_length);
    compress(ctx, ctx->buffer);

    for (i = 0; i < 8; ++i) {
        store32_le(output + i * 4u, ctx->h[i]);
    }
    return 0;
}

#undef BLAKE2S_G
