#include "udpc_protocol.h"

#include <errno.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int xplus_mask(const uint8_t salt[UDPC_XPLUS_SALT_SIZE], uint8_t mask[32])
{
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    unsigned int digest_len = 0;
    const char *secret = UDPC_XPLUS_SECRET;
    int ok = 0;
    if (!ctx) return -1;
    if (EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1 &&
        EVP_DigestUpdate(ctx, secret, strlen(secret)) == 1 &&
        EVP_DigestUpdate(ctx, salt, UDPC_XPLUS_SALT_SIZE) == 1 &&
        EVP_DigestFinal_ex(ctx, mask, &digest_len) == 1 && digest_len == 32)
        ok = 1;
    EVP_MD_CTX_free(ctx);
    if (!ok) { errno = EIO; return -1; }
    return 0;
}

int udpc_xplus_seal(const uint8_t *plain, size_t plain_len,
                    uint8_t **out, size_t *out_len)
{
    uint8_t mask[32];
    size_t i;
    uint8_t *packet;
    if ((!plain && plain_len) || !out || !out_len || plain_len > SIZE_MAX - UDPC_XPLUS_SALT_SIZE) {
        errno = EINVAL; return -1;
    }
    packet = (uint8_t *)malloc(UDPC_XPLUS_SALT_SIZE + plain_len);
    if (!packet) return -1;
    if (RAND_bytes(packet, UDPC_XPLUS_SALT_SIZE) != 1 || xplus_mask(packet, mask) != 0) {
        free(packet); return -1;
    }
    for (i = 0; i < plain_len; i++) packet[UDPC_XPLUS_SALT_SIZE + i] = plain[i] ^ mask[i % sizeof(mask)];
    *out = packet; *out_len = UDPC_XPLUS_SALT_SIZE + plain_len;
    return 0;
}

int udpc_xplus_open(const uint8_t *wrapped, size_t wrapped_len,
                    uint8_t **out, size_t *out_len)
{
    uint8_t mask[32];
    size_t i, plain_len;
    uint8_t *plain;
    if (!wrapped || !out || !out_len || wrapped_len < UDPC_XPLUS_SALT_SIZE) {
        errno = EINVAL; return -1;
    }
    if (xplus_mask(wrapped, mask) != 0) return -1;
    plain_len = wrapped_len - UDPC_XPLUS_SALT_SIZE;
    plain = (uint8_t *)malloc(plain_len ? plain_len : 1);
    if (!plain) return -1;
    for (i = 0; i < plain_len; i++) plain[i] = wrapped[UDPC_XPLUS_SALT_SIZE + i] ^ mask[i % sizeof(mask)];
    *out = plain; *out_len = plain_len;
    return 0;
}

int udpc_parse_port_spec(const char *spec, uint16_t **ports, size_t *count)
{
    size_t cap = 0, n = 0;
    uint16_t *result = NULL;
    const char *p;
    if (!spec || !ports || !count) { errno = EINVAL; return -1; }
    p = spec;
    while (*p) {
        char *endptr;
        unsigned long start, end;
        while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
        if (!*p) break;
        errno = 0; start = strtoul(p, &endptr, 10);
        if (errno || endptr == p || start < 1 || start > 65535) goto invalid;
        p = endptr;
        while (*p == ' ' || *p == '\t') p++;
        end = start;
        if (*p == '-') {
            p++;
            while (*p == ' ' || *p == '\t') p++;
            errno = 0; end = strtoul(p, &endptr, 10);
            if (errno || endptr == p || end < start || end > 65535) goto invalid;
            p = endptr;
        }
        if (end - start + 1 > 65535u - n) { errno = E2BIG; goto fail; }
        while (start <= end) {
            if (n == cap) {
                size_t new_cap = cap ? cap * 2 : 64;
                uint16_t *tmp;
                if (new_cap > 65535u) new_cap = 65535u;
                tmp = (uint16_t *)realloc(result, new_cap * sizeof(*result));
                if (!tmp) goto fail;
                result = tmp; cap = new_cap;
            }
            result[n++] = (uint16_t)start++;
        }
        while (*p == ' ' || *p == '\t') p++;
        if (*p == ',') {
            p++;
            { const char *q = p; while (*q == ' ' || *q == '\t' || *q == '\n' || *q == '\r') q++; if (*q == '\0') goto invalid; }
        } else if (*p != '\0') goto invalid;
    }
    if (n == 0) goto invalid;
    *ports = result; *count = n;
    return 0;
invalid:
    errno = EINVAL;
fail:
    free(result);
    return -1;
}

void udpc_port_hopper_init(struct udpc_port_hopper *h,
                           uint16_t *owned_ports, size_t count, size_t start_index)
{
    if (!h) return;
    h->ports = owned_ports;
    h->count = count;
    h->cursor = (count && start_index < count) ? start_index : 0;
}

int udpc_port_hopper_next(struct udpc_port_hopper *h, uint16_t *port)
{
    if (!h || !port || !h->ports || h->count == 0) { errno = EINVAL; return -1; }
    *port = h->ports[h->cursor];
    h->cursor = (h->cursor + 1u) % h->count;
    return 0;
}

void udpc_port_hopper_destroy(struct udpc_port_hopper *h)
{
    if (!h) return;
    free(h->ports);
    memset(h, 0, sizeof(*h));
}
