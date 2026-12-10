#include "httpcustom.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define DNS_HEADER_LEN 12u
#define DNS_CLASS_IN 1u
#define DNS_TYPE_OPT 41u
#define KCP_HEADER_LEN 24u

static uint16_t read_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t read_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void write_be16(uint8_t *p, uint16_t value) {
    p[0] = (uint8_t)(value >> 8);
    p[1] = (uint8_t)value;
}

static int random_bytes(uint8_t *out, size_t len) {
    size_t done = 0;
    int fd;

    if (!out && len) return -1;
    fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return -1;
    while (done < len) {
        ssize_t n = read(fd, out + done, len - done);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            close(fd);
            return -1;
        }
        done += (size_t)n;
    }
    close(fd);
    return 0;
}

static int domain_split(const char *domain, char labels[128][64],
                        size_t *count) {
    const char *start;
    const char *p;
    size_t n = 0;
    size_t wire_len = 1;

    if (!domain || !*domain || !count) return -1;
    start = domain;
    for (p = domain;; ++p) {
        if (*p == '.' || *p == '\0') {
            size_t len = (size_t)(p - start);
            if (!len || len > 63 || n >= 128) return -1;
            memcpy(labels[n], start, len);
            labels[n][len] = '\0';
            wire_len += len + 1;
            ++n;
            if (*p == '\0') break;
            start = p + 1;
        }
    }
    if (wire_len > 255) return -1;
    *count = n;
    return 0;
}

static int put_name(uint8_t *out, size_t cap, size_t *offset,
                    char labels[128][64], size_t count) {
    size_t i;
    for (i = 0; i < count; ++i) {
        size_t len = strlen(labels[i]);
        if (!len || len > 63 || *offset + len + 1 > cap) return -1;
        out[(*offset)++] = (uint8_t)len;
        memcpy(out + *offset, labels[i], len);
        *offset += len;
    }
    if (*offset >= cap) return -1;
    out[(*offset)++] = 0;
    return 0;
}

static int base32_encode(const uint8_t *src, size_t src_len,
                         char *dst, size_t dst_cap, size_t *dst_len) {
    static const char alphabet[] = "abcdefghijklmnopqrstuvwxyz234567";
    uint32_t accumulator = 0;
    unsigned bits = 0;
    size_t i, out = 0;

    if ((!src && src_len) || !dst || !dst_len) return -1;
    for (i = 0; i < src_len; ++i) {
        accumulator = (accumulator << 8) | src[i];
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            if (out >= dst_cap) return -1;
            dst[out++] = alphabet[(accumulator >> bits) & 31u];
        }
    }
    if (bits) {
        if (out >= dst_cap) return -1;
        dst[out++] = alphabet[(accumulator << (5u - bits)) & 31u];
    }
    *dst_len = out;
    return 0;
}

static int base32_decode(const uint8_t *src, size_t src_len,
                         uint8_t **out, size_t *out_len) {
    uint8_t *decoded;
    uint32_t accumulator = 0;
    unsigned bits = 0;
    size_t i, used = 0;
    size_t cap;

    if ((!src && src_len) || !out || !out_len) return -1;
    cap = src_len * 5u / 8u + 1u;
    decoded = malloc(cap ? cap : 1);
    if (!decoded) return -1;

    for (i = 0; i < src_len; ++i) {
        unsigned value;
        uint8_t ch = src[i];
        if (ch >= 'a' && ch <= 'z') ch = (uint8_t)(ch - 'a' + 'A');
        if (ch >= 'A' && ch <= 'Z') value = (unsigned)(ch - 'A');
        else if (ch >= '2' && ch <= '7') value = (unsigned)(ch - '2') + 26u;
        else {
            free(decoded);
            return -1;
        }
        accumulator = (accumulator << 5) | value;
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            if (used >= cap) {
                free(decoded);
                return -1;
            }
            decoded[used++] = (uint8_t)(accumulator >> bits);
        }
    }
    if (bits && (accumulator & ((1u << bits) - 1u))) {
        free(decoded);
        return -1;
    }
    *out = decoded;
    *out_len = used;
    return 0;
}

static int compact_base64_encode(const uint8_t *src, size_t src_len,
                                 char *dst, size_t dst_cap,
                                 size_t *dst_len) {
    static const char alphabet[] =
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-0123456789+";
    uint32_t accumulator = 0;
    unsigned bits = 0;
    size_t i, out = 0;

    if ((!src && src_len) || !dst || !dst_len) return -1;
    for (i = 0; i < src_len; ++i) {
        accumulator = (accumulator << 8) | src[i];
        bits += 8;
        while (bits >= 6) {
            bits -= 6;
            if (out >= dst_cap) return -1;
            dst[out++] = alphabet[(accumulator >> bits) & 63u];
        }
    }
    if (bits) {
        if (out >= dst_cap) return -1;
        dst[out++] = alphabet[(accumulator << (6u - bits)) & 63u];
    }
    *dst_len = out;
    return 0;
}

int hc_parse_qtype(const char *text, uint16_t *qtype) {
    char normalized[32];
    size_t i, len;

    if (!text || !qtype) return -1;
    len = strlen(text);
    if (!len || len >= sizeof(normalized)) return -1;
    for (i = 0; i < len; ++i)
        normalized[i] = (char)tolower((unsigned char)text[i]);
    normalized[len] = '\0';

    if (!strcmp(normalized, "auto") || !strcmp(normalized, "0"))
        *qtype = HC_QTYPE_AUTO;
    else if (!strcmp(normalized, "ns") || !strcmp(normalized, "2"))
        *qtype = HC_QTYPE_NS;
    else if (!strcmp(normalized, "cname") || !strcmp(normalized, "5"))
        *qtype = HC_QTYPE_CNAME;
    else if (!strcmp(normalized, "null") || !strcmp(normalized, "10"))
        *qtype = HC_QTYPE_NULL;
    else if (!strcmp(normalized, "mx") || !strcmp(normalized, "15"))
        *qtype = HC_QTYPE_MX;
    else if (!strcmp(normalized, "txt") || !strcmp(normalized, "16"))
        *qtype = HC_QTYPE_TXT;
    else if (!strcmp(normalized, "srv") || !strcmp(normalized, "33"))
        *qtype = HC_QTYPE_SRV;
    else
        return -1;
    return 0;
}

const char *hc_qtype_name(uint16_t qtype) {
    switch (qtype) {
    case HC_QTYPE_AUTO: return "AUTO";
    case HC_QTYPE_NS: return "NS";
    case HC_QTYPE_CNAME: return "CNAME";
    case HC_QTYPE_NULL: return "NULL";
    case HC_QTYPE_MX: return "MX";
    case HC_QTYPE_TXT: return "TXT";
    case HC_QTYPE_SRV: return "SRV";
    default: return "UNKNOWN";
    }
}

int hc_is_supported_qtype(uint16_t qtype) {
    return qtype == HC_QTYPE_NS || qtype == HC_QTYPE_CNAME ||
           qtype == HC_QTYPE_NULL || qtype == HC_QTYPE_MX ||
           qtype == HC_QTYPE_TXT || qtype == HC_QTYPE_SRV;
}

uint16_t hc_next_auto_qtype(uint16_t current) {
    static const uint16_t order[] = {
        HC_QTYPE_TXT, HC_QTYPE_NS, HC_QTYPE_CNAME,
        HC_QTYPE_SRV, HC_QTYPE_MX, HC_QTYPE_NULL
    };
    size_t i;
    for (i = 0; i < sizeof(order) / sizeof(order[0]); ++i) {
        if (order[i] == current)
            return order[(i + 1u) % (sizeof(order) / sizeof(order[0]))];
    }
    return order[0];
}

int hc_encode_frame(const uint8_t client_id[HC_CLIENT_ID_LEN],
                    const uint8_t *packet, size_t packet_len,
                    const uint8_t *padding, size_t padding_len,
                    uint8_t *out, size_t out_cap, size_t *out_len) {
    size_t expected_padding = packet_len ? 3u : 8u;
    size_t offset = 0;

    if (!client_id || !padding || !out || !out_len ||
        (!packet && packet_len) || packet_len > HC_MAX_KCP_PACKET ||
        padding_len != expected_padding ||
        out_cap < HC_CLIENT_ID_LEN + 1u + expected_padding +
                  (packet_len ? 1u + packet_len : 0u))
        return -1;

    memcpy(out + offset, client_id, HC_CLIENT_ID_LEN);
    offset += HC_CLIENT_ID_LEN;
    out[offset++] = packet_len ? HC_MARKER_DATA : HC_MARKER_POLL;
    memcpy(out + offset, padding, padding_len);
    offset += padding_len;
    if (packet_len) {
        out[offset++] = (uint8_t)packet_len;
        memcpy(out + offset, packet, packet_len);
        offset += packet_len;
    }
    *out_len = offset;
    return 0;
}

int hc_transport_mtu(const char *domain, uint16_t qtype) {
    char labels[128][64];
    size_t count = 0, i;
    int capacity = 254;
    int encoded_capacity, frame_capacity, mtu;

    if ((qtype != HC_QTYPE_AUTO && !hc_is_supported_qtype(qtype)) ||
        domain_split(domain, labels, &count))
        return 0;
    for (i = 0; i < count; ++i) {
        int len = (int)strlen(labels[i]);
        if (capacity < len + 1) return 0;
        capacity -= len + 1;
    }
    if (capacity <= 0) return 0;

    encoded_capacity = capacity * 63 / 64;
    if (qtype == HC_QTYPE_NULL)
        frame_capacity = encoded_capacity * 3 / 4;
    else
        frame_capacity = encoded_capacity * 5 / 8;

    mtu = frame_capacity - 13;
    if (mtu > (int)HC_MAX_KCP_PACKET) mtu = (int)HC_MAX_KCP_PACKET;
    return mtu > 0 ? mtu : 0;
}

int hc_build_query(const uint8_t client_id[HC_CLIENT_ID_LEN],
                   const uint8_t *packet, size_t packet_len,
                   const char *domain, uint16_t qtype,
                   uint8_t *out, size_t out_cap, size_t *out_len) {
    char domain_labels[128][64];
    char query_labels[128][64];
    char encoded[512];
    uint8_t frame[HC_CLIENT_ID_LEN + 1u + 8u + 1u + HC_MAX_KCP_PACKET];
    uint8_t padding[8];
    uint8_t dns_id[2];
    size_t domain_count = 0, encoded_len = 0, frame_len = 0;
    size_t query_count, pos = 0, i, offset = DNS_HEADER_LEN;

    if (!client_id || !domain || !out || !out_len ||
        (!packet && packet_len) ||
        (qtype != HC_QTYPE_AUTO && !hc_is_supported_qtype(qtype)) ||
        domain_split(domain, domain_labels, &domain_count) ||
        packet_len > (size_t)hc_transport_mtu(domain, qtype))
        return -1;
    if (qtype == HC_QTYPE_AUTO) qtype = HC_QTYPE_TXT;

    if (random_bytes(padding, packet_len ? 3u : 8u) ||
        hc_encode_frame(client_id, packet, packet_len, padding,
                        packet_len ? 3u : 8u, frame, sizeof(frame), &frame_len))
        return -1;

    if (qtype == HC_QTYPE_NULL) {
        if (compact_base64_encode(frame, frame_len, encoded,
                                  sizeof(encoded), &encoded_len))
            return -1;
    } else if (base32_encode(frame, frame_len, encoded,
                             sizeof(encoded), &encoded_len)) {
        return -1;
    }
    if (random_bytes(dns_id, sizeof(dns_id))) return -1;

    query_count = (encoded_len + 62u) / 63u;
    if (query_count + domain_count > 128u || out_cap < 27u) return -1;
    for (i = 0; i < query_count; ++i) {
        size_t len = encoded_len - pos;
        if (len > 63u) len = 63u;
        memcpy(query_labels[i], encoded + pos, len);
        query_labels[i][len] = '\0';
        pos += len;
    }
    for (i = 0; i < domain_count; ++i)
        strcpy(query_labels[query_count + i], domain_labels[i]);

    memset(out, 0, DNS_HEADER_LEN);
    memcpy(out, dns_id, sizeof(dns_id));
    out[2] = 0x01;
    write_be16(out + 4, 1);
    write_be16(out + 10, 1);
    if (put_name(out, out_cap, &offset, query_labels,
                 query_count + domain_count) || offset + 15u > out_cap)
        return -1;

    write_be16(out + offset, qtype);
    offset += 2;
    write_be16(out + offset, DNS_CLASS_IN);
    offset += 2;
    out[offset++] = 0;
    write_be16(out + offset, DNS_TYPE_OPT);
    offset += 2;
    write_be16(out + offset, 4096);
    offset += 2;
    memset(out + offset, 0, 6);
    offset += 6;
    *out_len = offset;
    return 0;
}

typedef struct hc_dns_name {
    uint8_t labels[128][64];
    size_t lengths[128];
    size_t count;
} hc_dns_name;

static int get_name(const uint8_t *wire, size_t wire_len, size_t offset,
                    size_t encoded_end, hc_dns_name *name,
                    size_t *consumed) {
    size_t pos = offset;
    size_t resume = SIZE_MAX;
    size_t steps = 0;
    uint8_t visited[4096] = {0};

    memset(name, 0, sizeof(*name));
    if (offset >= wire_len || encoded_end > wire_len || encoded_end < offset)
        return -1;

    for (;;) {
        size_t limit = resume == SIZE_MAX ? encoded_end : wire_len;
        uint8_t len;
        if (pos >= limit || ++steps > 128u) return -1;
        len = wire[pos];
        if (len == 0) {
            *consumed = resume == SIZE_MAX ? pos + 1u : resume;
            return 0;
        }
        if ((len & 0xC0u) == 0xC0u) {
            size_t pointer;
            if (pos + 2u > limit) return -1;
            pointer = ((size_t)(len & 0x3Fu) << 8) | wire[pos + 1u];
            if (pointer >= pos || pointer >= wire_len ||
                pointer >= sizeof(visited) || visited[pointer])
                return -1;
            visited[pointer] = 1;
            if (resume == SIZE_MAX) resume = pos + 2u;
            pos = pointer;
            continue;
        }
        if ((len & 0xC0u) || len > 63u || pos + 1u + len > limit ||
            name->count >= 128u)
            return -1;
        memcpy(name->labels[name->count], wire + pos + 1u, len);
        name->lengths[name->count] = len;
        name->count++;
        pos += 1u + len;
    }
}

static int label_equals(const uint8_t *label, size_t len, const char *text) {
    size_t i;
    if (len != strlen(text)) return 0;
    for (i = 0; i < len; ++i)
        if (tolower((unsigned char)label[i]) !=
            tolower((unsigned char)text[i]))
            return 0;
    return 1;
}

static int name_has_suffix(const hc_dns_name *name,
                           char labels[128][64], size_t count,
                           size_t *prefix_count) {
    size_t i, start;
    if (name->count < count) return 0;
    start = name->count - count;
    for (i = 0; i < count; ++i) {
        if (!label_equals(name->labels[start + i],
                          name->lengths[start + i], labels[i]))
            return 0;
    }
    *prefix_count = start;
    return 1;
}

static int name_has_placeholder(const hc_dns_name *name,
                                size_t *prefix_count) {
    size_t i;
    if (name->count < 2u) return 0;
    i = name->count - 2u;
    if (!label_equals(name->labels[i], name->lengths[i], "dnstt") ||
        !label_equals(name->labels[i + 1u], name->lengths[i + 1u], "invalid"))
        return 0;
    *prefix_count = i;
    return 1;
}

static int append_bytes(uint8_t **buffer, size_t *length,
                        const uint8_t *part, size_t part_len) {
    uint8_t *next;
    if (part_len > SIZE_MAX - *length) return -1;
    if (part_len == 0) return 0;
    next = realloc(*buffer, *length + part_len);
    if (!next) return -1;
    memcpy(next + *length, part, part_len);
    *buffer = next;
    *length += part_len;
    return 0;
}

static int decode_name_carrier(const uint8_t *wire, size_t wire_len,
                               size_t rdata, size_t rdlen, size_t skip,
                               char domain_labels[128][64],
                               size_t domain_count,
                               uint8_t **decoded, size_t *decoded_len) {
    hc_dns_name target;
    size_t consumed = 0, rdata_end, prefix = 0, encoded_len = 0, i;
    uint8_t *encoded;
    int suffix_ok;

    if (rdata > wire_len || rdlen > wire_len - rdata ||
        skip > rdlen || rdlen - skip < 2u)
        return -1;
    rdata_end = rdata + rdlen;
    if (get_name(wire, wire_len, rdata + skip, rdata_end,
                 &target, &consumed) || consumed > rdata_end)
        return -1;

    suffix_ok = name_has_suffix(&target, domain_labels, domain_count, &prefix);
    if (!suffix_ok && !name_has_placeholder(&target, &prefix)) return -1;
    if (prefix == 0) return -1;
    for (i = 0; i < prefix; ++i)
        encoded_len += target.lengths[i];
    if (!encoded_len || encoded_len > 4096u) return -1;

    encoded = malloc(encoded_len);
    if (!encoded) return -1;
    encoded_len = 0;
    for (i = 0; i < prefix; ++i) {
        size_t j;
        for (j = 0; j < target.lengths[i]; ++j)
            encoded[encoded_len++] =
                (uint8_t)toupper((unsigned char)target.labels[i][j]);
    }
    if (base32_decode(encoded, encoded_len, decoded, decoded_len)) {
        free(encoded);
        return -1;
    }
    free(encoded);
    return 0;
}

static int decode_txt_rdata(const uint8_t *wire, size_t rd, size_t rdlen,
                            uint8_t **decoded, size_t *decoded_len) {
    size_t pos = rd;
    size_t end = rd + rdlen;
    uint8_t *all = NULL;
    size_t total = 0;

    while (pos < end) {
        size_t len = wire[pos++];
        if (len > end - pos) {
            free(all);
            return -1;
        }
        if (append_bytes(&all, &total, wire + pos, len)) {
            free(all);
            return -1;
        }
        pos += len;
    }
    *decoded = all;
    *decoded_len = total;
    return 0;
}

uint16_t hc_response_qtype(const uint8_t *wire, size_t wire_len,
                           uint16_t fallback) {
    hc_dns_name question;
    size_t consumed = 0;
    uint16_t qd, qtype;

    if (!wire || wire_len < DNS_HEADER_LEN) return fallback;
    qd = read_be16(wire + 4);
    if (qd == 0) return fallback;
    if (get_name(wire, wire_len, DNS_HEADER_LEN, wire_len,
                 &question, &consumed) || consumed + 4u > wire_len)
        return 0;
    qtype = read_be16(wire + consumed);
    return hc_is_supported_qtype(qtype) ? qtype : 0;
}

int hc_decode_response(const uint8_t *wire, size_t wire_len,
                       const char *domain, uint16_t qtype,
                       uint8_t **payload, size_t *payload_len) {
    char domain_labels[128][64];
    size_t domain_count = 0, offset = DNS_HEADER_LEN;
    size_t i, total = 0;
    uint16_t flags, qd, answer_count, authority_count, additional_count;
    uint8_t *all = NULL;
    uint16_t question_qtype = 0;

    if (!wire || !payload || !payload_len || wire_len < DNS_HEADER_LEN ||
        domain_split(domain, domain_labels, &domain_count))
        return -1;
    *payload = NULL;
    *payload_len = 0;
    if (qtype == HC_QTYPE_AUTO)
        qtype = hc_response_qtype(wire, wire_len, 0);
    if (!hc_is_supported_qtype(qtype)) return -1;

    flags = read_be16(wire + 2);
    if (!(flags & 0x8000u) || (flags & 0x000Fu)) return 0;
    qd = read_be16(wire + 4);
    answer_count = read_be16(wire + 6);
    authority_count = read_be16(wire + 8);
    additional_count = read_be16(wire + 10);

    for (i = 0; i < qd; ++i) {
        hc_dns_name question;
        size_t consumed = 0;
        if (get_name(wire, wire_len, offset, wire_len,
                     &question, &consumed) || consumed + 4u > wire_len)
            goto malformed;
        if (i == 0) question_qtype = read_be16(wire + consumed);
        offset = consumed + 4u;
    }
    if (question_qtype && question_qtype != qtype) return 0;

    for (i = 0; i < (size_t)answer_count + authority_count +
                    additional_count; ++i) {
        hc_dns_name owner;
        size_t consumed = 0, rd, rdlen, rdend, prefix = 0;
        uint16_t type, class_code;
        uint8_t *part = NULL;
        size_t part_len = 0;
        int decode_rc = -1;

        if (get_name(wire, wire_len, offset, wire_len,
                     &owner, &consumed) || consumed + 10u > wire_len)
            goto malformed;
        type = read_be16(wire + consumed);
        class_code = read_be16(wire + consumed + 2u);
        rdlen = read_be16(wire + consumed + 8u);
        rd = consumed + 10u;
        if (rd > wire_len || rdlen > wire_len - rd) goto malformed;
        rdend = rd + rdlen;

        if (i < answer_count && type == qtype &&
            class_code == DNS_CLASS_IN &&
            name_has_suffix(&owner, domain_labels, domain_count, &prefix) &&
            prefix > 0) {
            switch (qtype) {
            case HC_QTYPE_NULL:
                part = malloc(rdlen ? rdlen : 1u);
                if (part) {
                    if (rdlen) memcpy(part, wire + rd, rdlen);
                    part_len = rdlen;
                    decode_rc = 0;
                }
                break;
            case HC_QTYPE_TXT:
                decode_rc = decode_txt_rdata(wire, rd, rdlen,
                                             &part, &part_len);
                break;
            case HC_QTYPE_NS:
            case HC_QTYPE_CNAME:
                decode_rc = decode_name_carrier(
                    wire, wire_len, rd, rdlen, 0, domain_labels,
                    domain_count, &part, &part_len);
                break;
            case HC_QTYPE_MX:
                decode_rc = decode_name_carrier(
                    wire, wire_len, rd, rdlen, 2, domain_labels,
                    domain_count, &part, &part_len);
                break;
            case HC_QTYPE_SRV:
                decode_rc = decode_name_carrier(
                    wire, wire_len, rd, rdlen, 6, domain_labels,
                    domain_count, &part, &part_len);
                break;
            default:
                break;
            }
            if (decode_rc == 0 &&
                append_bytes(&all, &total, part, part_len)) {
                free(part);
                goto malformed;
            }
            free(part);
        }
        offset = rdend;
    }
    if (offset != wire_len) goto malformed;
    *payload = all;
    *payload_len = total;
    return 0;

malformed:
    free(all);
    return -1;
}

int hc_dispatch_packets(const uint8_t *payload, size_t payload_len,
                        hc_packet_cb callback, void *ctx) {
    size_t offset = 0;
    if ((!payload && payload_len) || !callback) return -1;
    while (offset < payload_len) {
        uint16_t len;
        if (payload_len - offset < 2u) return -1;
        len = read_be16(payload + offset);
        offset += 2u;
        if (!len || len > payload_len - offset ||
            callback(payload + offset, len, ctx))
            return -1;
        offset += len;
    }
    return 0;
}

int hc_has_matching_kcp_push(const uint8_t *packet, size_t packet_len,
                             uint32_t expected_conv) {
    size_t offset = 0;
    int found = 0;

    if (!packet || !packet_len) return 0;
    while (offset < packet_len) {
        uint32_t conv, data_len;
        uint8_t command;
        if (packet_len - offset < KCP_HEADER_LEN) return 0;
        conv = read_le32(packet + offset);
        command = packet[offset + 4u];
        data_len = read_le32(packet + offset + 20u);
        if (data_len > packet_len - offset - KCP_HEADER_LEN) return 0;
        if (conv == expected_conv && command == 81u && data_len)
            found = 1;
        offset += KCP_HEADER_LEN + (size_t)data_len;
    }
    return found;
}

/* Return the next PUSH identity (conversation, sequence number and payload
 * length), skipping other KCP segments. KCP changes the timestamp on retry,
 * so timestamps and payload bytes are intentionally excluded. */
static int next_kcp_push_identity(const uint8_t *packet, size_t packet_len,
                                  size_t *offset, uint32_t expected_conv,
                                  uint32_t *sequence, uint32_t *data_len_out) {
    while (*offset < packet_len) {
        size_t remaining = packet_len - *offset;
        uint32_t conv, data_len;
        uint8_t command;
        if (remaining < KCP_HEADER_LEN) return -1;
        conv = read_le32(packet + *offset);
        command = packet[*offset + 4u];
        data_len = read_le32(packet + *offset + 20u);
        if (data_len > remaining - KCP_HEADER_LEN) return -1;
        *offset += KCP_HEADER_LEN + (size_t)data_len;
        if (conv == expected_conv && command == 81u && data_len > 0) {
            *sequence = read_le32(packet + *offset -
                                  KCP_HEADER_LEN - (size_t)data_len + 12u);
            *data_len_out = data_len;
            return 1;
        }
    }
    return 0;
}

int hc_same_kcp_push_identity(const uint8_t *a, size_t a_len,
                              const uint8_t *b, size_t b_len,
                              uint32_t expected_conv) {
    size_t a_offset = 0, b_offset = 0;
    int matched = 0;
    if (!a || !b || !a_len || !b_len || !expected_conv) return 0;
    for (;;) {
        uint32_t a_sequence = 0, b_sequence = 0;
        uint32_t a_data_len = 0, b_data_len = 0;
        int a_rc = next_kcp_push_identity(
            a, a_len, &a_offset, expected_conv, &a_sequence, &a_data_len);
        int b_rc = next_kcp_push_identity(
            b, b_len, &b_offset, expected_conv, &b_sequence, &b_data_len);
        if (a_rc < 0 || b_rc < 0 || a_rc != b_rc) return 0;
        if (a_rc == 0) return matched;
        if (a_sequence != b_sequence || a_data_len != b_data_len) return 0;
        matched = 1;
    }
}

void hc_packet_queue_init(hc_packet_queue *queue, size_t limit) {
    if (!queue) return;
    memset(queue, 0, sizeof(*queue));
    queue->limit = limit ? limit : 128u;
}

void hc_packet_queue_destroy(hc_packet_queue *queue) {
    hc_packet *packet, *next;
    if (!queue) return;
    for (packet = queue->head; packet; packet = next) {
        next = packet->next;
        free(packet->data);
        free(packet);
    }
    memset(queue, 0, sizeof(*queue));
}

int hc_packet_queue_push(hc_packet_queue *queue, const uint8_t *data,
                         size_t len) {
    hc_packet *packet;
    if (!queue || (!data && len) || queue->count >= queue->limit) return -1;
    packet = calloc(1, sizeof(*packet));
    if (!packet) return -1;
    packet->data = malloc(len ? len : 1u);
    if (!packet->data) {
        free(packet);
        return -1;
    }
    if (len) memcpy(packet->data, data, len);
    packet->len = len;
    if (queue->tail) queue->tail->next = packet;
    else queue->head = packet;
    queue->tail = packet;
    queue->count++;
    return 0;
}

int hc_packet_queue_pop(hc_packet_queue *queue, uint8_t **data, size_t *len) {
    hc_packet *packet;
    if (!queue || !data || !len || !(packet = queue->head)) return 0;
    queue->head = packet->next;
    if (!queue->head) queue->tail = NULL;
    queue->count--;
    *data = packet->data;
    *len = packet->len;
    free(packet);
    return 1;
}

int hc_take_selected_poll(hc_packet_queue *replay,
                          hc_packet_queue *outgoing,
                          uint8_t **packet, size_t *packet_len,
                          int *is_replay) {
    int rc;
    if (!packet || !packet_len || !is_replay) return -1;
    *packet = NULL;
    *packet_len = 0;
    *is_replay = 0;
    rc = hc_packet_queue_pop(replay, packet, packet_len);
    if (rc) {
        *is_replay = 1;
        return 1;
    }
    return hc_packet_queue_pop(outgoing, packet, packet_len);
}
