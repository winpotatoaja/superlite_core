#include "blake2s.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static int decode_hex(const char *hex, uint8_t output[32])
{
    size_t i;

    if (strlen(hex) != 64) return -1;
    for (i = 0; i < 32; ++i) {
        unsigned value;
        if (sscanf(hex + i * 2u, "%2x", &value) != 1) return -1;
        output[i] = (uint8_t)value;
    }
    return 0;
}

static void check_vector(const void *input, size_t length,
                         const char *expected_hex, int split)
{
    static const size_t chunks[] = { 1u, 2u, 7u, 31u, 64u };
    sd_blake2s_ctx ctx;
    uint8_t expected[32];
    uint8_t actual[32];
    const uint8_t *bytes = (const uint8_t *)input;
    size_t offset = 0;
    size_t chunk_index = 0;

    assert(decode_hex(expected_hex, expected) == 0);
    assert(sd_blake2s_init(&ctx) == 0);
    if (!split) {
        assert(sd_blake2s_update(&ctx, input, length) == 0);
    } else {
        while (offset < length) {
            size_t chunk = chunks[chunk_index % (sizeof(chunks) / sizeof(chunks[0]))];
            if (chunk > length - offset) chunk = length - offset;
            assert(sd_blake2s_update(&ctx, bytes + offset, chunk) == 0);
            offset += chunk;
            chunk_index++;
        }
    }
    assert(sd_blake2s_final(&ctx, actual) == 0);
    assert(memcmp(actual, expected, sizeof(actual)) == 0);
}

int main(void)
{
    static const char empty_expected[] =
        "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9";
    static const char abc_expected[] =
        "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982";
    uint8_t long_input[1025];
    size_t i;

    check_vector(NULL, 0, empty_expected, 0);
    check_vector("abc", 3, abc_expected, 1);
    for (i = 0; i < sizeof(long_input); ++i) {
        long_input[i] = (uint8_t)(i * 29u + 7u);
    }
    {
        sd_blake2s_ctx one_shot;
        sd_blake2s_ctx chunked;
        uint8_t one_shot_digest[32];
        uint8_t chunked_digest[32];

        assert(sd_blake2s_init(&one_shot) == 0);
        assert(sd_blake2s_update(&one_shot, long_input, sizeof(long_input)) == 0);
        assert(sd_blake2s_final(&one_shot, one_shot_digest) == 0);

        assert(sd_blake2s_init(&chunked) == 0);
        for (i = 0; i < sizeof(long_input); i += 17u) {
            size_t n = sizeof(long_input) - i;
            if (n > 17u) n = 17u;
            assert(sd_blake2s_update(&chunked, long_input + i, n) == 0);
        }
        assert(sd_blake2s_final(&chunked, chunked_digest) == 0);
        assert(memcmp(one_shot_digest, chunked_digest,
                      sizeof(one_shot_digest)) == 0);
    }

    puts("BLAKE2s-256 RFC 7693 vectors and incremental updates: PASS");
    return 0;
}
