#include "httpcustom.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void p16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void p32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static size_t nameput(uint8_t *p, const char **labels, size_t count) {
    size_t offset = 0;
    size_t i;
    for (i = 0; i < count; ++i) {
        size_t len = strlen(labels[i]);
        assert(len > 0 && len <= 63);
        p[offset++] = (uint8_t)len;
        memcpy(p + offset, labels[i], len);
        offset += len;
    }
    p[offset++] = 0;
    return offset;
}

static void b32(const uint8_t *src, size_t src_len, char *dst) {
    static const char alphabet[] = "abcdefghijklmnopqrstuvwxyz234567";
    uint32_t accumulator = 0;
    unsigned bits = 0;
    size_t i, out = 0;

    for (i = 0; i < src_len; ++i) {
        accumulator = (accumulator << 8) | src[i];
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            dst[out++] = alphabet[(accumulator >> bits) & 31u];
        }
    }
    if (bits) dst[out++] = alphabet[(accumulator << (5u - bits)) & 31u];
    dst[out] = '\0';
}

static size_t nsresp(uint8_t *wire, size_t cap, const char *suffix) {
    const char *owner[] = {"abc", "example", "com"};
    const uint8_t data[] = "ns-payload";
    char encoded[128], suffix_copy[128];
    const char *suffix_labels[8];
    char *cursor;
    size_t suffix_count = 0;
    size_t offset = 12, n, rdlen_pos, rdata_start;

    assert(cap >= 512);
    b32(data, sizeof(data) - 1, encoded);
    memset(wire, 0, cap);
    p16(wire, 0x1234);
    p16(wire + 2, 0x8180);
    p16(wire + 4, 1);
    p16(wire + 6, 1);

    n = nameput(wire + offset, owner, 3);
    offset += n;
    p16(wire + offset, HC_QTYPE_NS);
    offset += 2;
    p16(wire + offset, 1);
    offset += 2;

    n = nameput(wire + offset, owner, 3);
    offset += n;
    p16(wire + offset, HC_QTYPE_NS);
    offset += 2;
    p16(wire + offset, 1);
    offset += 2;
    p32(wire + offset, 60);
    offset += 4;
    rdlen_pos = offset;
    offset += 2;
    rdata_start = offset;

    {
        size_t encoded_len = strlen(encoded);
        assert(encoded_len > 0 && encoded_len <= 63);
        wire[offset++] = (uint8_t)encoded_len;
        memcpy(wire + offset, encoded, encoded_len);
        offset += encoded_len;
    }

    snprintf(suffix_copy, sizeof(suffix_copy), "%s", suffix);
    cursor = suffix_copy;
    while (*cursor) {
        char *dot;
        suffix_labels[suffix_count++] = cursor;
        dot = strchr(cursor, '.');
        if (!dot) break;
        *dot = '\0';
        cursor = dot + 1;
    }
    offset += nameput(wire + offset, suffix_labels, suffix_count);
    p16(wire + rdlen_pos, (uint16_t)(offset - rdata_start));
    return offset;
}

static size_t carrier_response(uint8_t *wire, size_t cap, uint16_t qtype,
                               const uint8_t *payload, size_t payload_len) {
    const char *owner[] = {"x", "example", "com"};
    char encoded[256];
    const char *target[] = {encoded, "dnstt", "invalid"};
    size_t offset = 12, n, rdlen_pos, rdata_start;

    assert(cap >= 512);
    b32(payload, payload_len, encoded);
    memset(wire, 0, cap);
    p16(wire, 0x4567);
    p16(wire + 2, 0x8180);
    p16(wire + 4, 1);
    p16(wire + 6, 1);

    n = nameput(wire + offset, owner, 3);
    offset += n;
    p16(wire + offset, qtype);
    offset += 2;
    p16(wire + offset, 1);
    offset += 2;

    wire[offset++] = 0xC0;
    wire[offset++] = 0x0C;
    p16(wire + offset, qtype);
    offset += 2;
    p16(wire + offset, 1);
    offset += 2;
    p32(wire + offset, 60);
    offset += 4;
    rdlen_pos = offset;
    offset += 2;
    rdata_start = offset;

    switch (qtype) {
    case HC_QTYPE_TXT: {
        size_t pos = 0;
        while (pos < payload_len) {
            size_t chunk = payload_len - pos;
            if (chunk > 7) chunk = 7;
            wire[offset++] = (uint8_t)chunk;
            memcpy(wire + offset, payload + pos, chunk);
            offset += chunk;
            pos += chunk;
        }
        break;
    }
    case HC_QTYPE_NULL:
        memcpy(wire + offset, payload, payload_len);
        offset += payload_len;
        break;
    case HC_QTYPE_MX:
        wire[offset++] = 0;
        wire[offset++] = 10;
        offset += nameput(wire + offset, target, 3);
        break;
    case HC_QTYPE_SRV:
        wire[offset++] = 0;
        wire[offset++] = 1;
        wire[offset++] = 0;
        wire[offset++] = 2;
        wire[offset++] = 0;
        wire[offset++] = 3;
        offset += nameput(wire + offset, target, 3);
        break;
    case HC_QTYPE_NS:
    case HC_QTYPE_CNAME:
        offset += nameput(wire + offset, target, 3);
        break;
    default:
        assert(0 && "unexpected test QTYPE");
    }

    p16(wire + rdlen_pos, (uint16_t)(offset - rdata_start));
    return offset;
}

static int capcb(const uint8_t *packet, size_t packet_len, void *ctx) {
    (void)packet;
    *(size_t *)ctx += packet_len;
    return 0;
}

int main(void) {
    const uint8_t id[8] = {0, 1, 2, 3, 4, 5, 6, 7};
    const uint8_t packet[] = {0xaa, 0xbb, 0xcc};
    const uint8_t pad[] = {9, 8, 7};
    const uint8_t carrier_payload[] = "auto-carrier-payload";
    const uint16_t carrier_types[] = {
        HC_QTYPE_TXT, HC_QTYPE_NS, HC_QTYPE_CNAME,
        HC_QTYPE_SRV, HC_QTYPE_MX, HC_QTYPE_NULL
    };
    uint8_t frame[256], query[1500], dns[512], *decoded = NULL;
    size_t frame_len, query_len, dns_len, decoded_len = 0;
    size_t bytes = 0, i;
    uint8_t joined[] = {
        0, 3, 0xaa, 0xbb, 0xcc,
        0, 2, 0xdd, 0xee
    };
    uint8_t kcp[26] = {0};
    hc_packet_queue replay, outgoing;
    uint8_t *selected = NULL;
    size_t selected_len = 0;
    int is_replay = 0;
    uint16_t parsed_qtype;

    assert(hc_encode_frame(id, packet, sizeof(packet), pad, sizeof(pad),
                           frame, sizeof(frame), &frame_len) == 0);
    assert(frame_len == 16 && frame[8] == HC_MARKER_DATA && frame[12] == 3);
    assert(hc_encode_frame(id, NULL, 0, pad, sizeof(pad),
                           frame, sizeof(frame), &frame_len) != 0);

    assert(hc_parse_qtype("auto", &parsed_qtype) == 0 &&
           parsed_qtype == HC_QTYPE_AUTO);
    assert(hc_parse_qtype("TXT", &parsed_qtype) == 0 &&
           parsed_qtype == HC_QTYPE_TXT);
    assert(hc_parse_qtype("null", &parsed_qtype) == 0 &&
           parsed_qtype == HC_QTYPE_NULL);
    assert(hc_parse_qtype("unsupported", &parsed_qtype) != 0);

    assert(hc_next_auto_qtype(HC_QTYPE_TXT) == HC_QTYPE_NS);
    assert(hc_next_auto_qtype(HC_QTYPE_NS) == HC_QTYPE_CNAME);
    assert(hc_next_auto_qtype(HC_QTYPE_CNAME) == HC_QTYPE_SRV);
    assert(hc_next_auto_qtype(HC_QTYPE_SRV) == HC_QTYPE_MX);
    assert(hc_next_auto_qtype(HC_QTYPE_MX) == HC_QTYPE_NULL);
    assert(hc_next_auto_qtype(HC_QTYPE_NULL) == HC_QTYPE_TXT);

    assert(hc_transport_mtu("ns.test.example.com", HC_QTYPE_NS) == 130);
    assert(hc_transport_mtu("ns.test.example.com", HC_QTYPE_AUTO) == 130);
    assert(hc_transport_mtu("ns.test.example.com", HC_QTYPE_TXT) == 130);
    assert(hc_transport_mtu("ns.test.example.com", HC_QTYPE_NULL) > 130);
    assert(hc_transport_mtu("example.com", HC_QTYPE_NS) > 130);

    assert(hc_build_query(id, packet, sizeof(packet), "ns.test.example.com",
                          HC_QTYPE_NS, query, sizeof(query), &query_len) == 0);
    assert(query_len > 40 && query[5] == 1 && query[11] == 1);
    for (i = 0; i < sizeof(carrier_types) / sizeof(carrier_types[0]); ++i) {
        assert(hc_build_query(id, packet, sizeof(packet), "ns.test.example.com",
                              carrier_types[i], query, sizeof(query),
                              &query_len) == 0);
    }
    assert(hc_build_query(id, packet, sizeof(packet), "ns.test.example.com",
                          HC_QTYPE_AUTO, query, sizeof(query), &query_len) == 0);
    assert(hc_build_query(id, packet, 131, "ns.test.example.com", HC_QTYPE_NS,
                          query, sizeof(query), &query_len) != 0);
    assert(hc_build_query(id, packet, 131, "ns.test.example.com", HC_QTYPE_AUTO,
                          query, sizeof(query), &query_len) != 0);

    dns_len = nsresp(dns, sizeof(dns), "dnstt.invalid");
    assert(hc_decode_response(dns, dns_len, "example.com", HC_QTYPE_NS,
                              &decoded, &decoded_len) == 0);
    assert(decoded_len == 10 && !memcmp(decoded, "ns-payload", 10));
    free(decoded);
    decoded = NULL;

    dns_len = nsresp(dns, sizeof(dns), "example.com");
    assert(hc_decode_response(dns, dns_len, "example.com", HC_QTYPE_NS,
                              &decoded, &decoded_len) == 0);
    assert(decoded_len == 10 && !memcmp(decoded, "ns-payload", 10));
    free(decoded);
    decoded = NULL;

    dns_len = nsresp(dns, sizeof(dns), "bad.invalid");
    assert(hc_decode_response(dns, dns_len, "example.com", HC_QTYPE_NS,
                              &decoded, &decoded_len) == 0);
    assert(decoded_len == 0 && decoded == NULL);

    for (i = 0; i < sizeof(carrier_types) / sizeof(carrier_types[0]); ++i) {
        uint16_t type = carrier_types[i];
        dns_len = carrier_response(dns, sizeof(dns), type, carrier_payload,
                                   sizeof(carrier_payload) - 1);
        assert(hc_response_qtype(dns, dns_len, HC_QTYPE_NS) == type);
        assert(hc_decode_response(dns, dns_len, "example.com", type,
                                  &decoded, &decoded_len) == 0);
        assert(decoded_len == sizeof(carrier_payload) - 1);
        assert(memcmp(decoded, carrier_payload, decoded_len) == 0);
        free(decoded);
        decoded = NULL;
        decoded_len = 0;
    }

    assert(hc_dispatch_packets(joined, sizeof(joined), capcb, &bytes) == 0);
    assert(bytes == 5);
    assert(hc_dispatch_packets(joined, sizeof(joined) - 1, capcb, &bytes) != 0);

    kcp[0] = 0x78;
    kcp[1] = 0x56;
    kcp[2] = 0x34;
    kcp[3] = 0x12;
    kcp[4] = 81;
    kcp[20] = 2;
    assert(hc_has_matching_kcp_push(kcp, sizeof(kcp), 0x12345678) == 1);
    assert(!hc_has_matching_kcp_push(kcp, sizeof(kcp), 0x12345679));
    assert(!hc_has_matching_kcp_push(kcp, sizeof(kcp) - 1, 0x12345678));
    {
        uint8_t retry[sizeof(kcp)];
        uint8_t next_sequence[sizeof(kcp)];
        memcpy(retry, kcp, sizeof(kcp));
        memcpy(next_sequence, kcp, sizeof(kcp));
        retry[8] = 0xA5; /* KCP retransmission timestamp changes. */
        next_sequence[12] = 1; /* A new KCP sequence is a different packet. */
        assert(hc_same_kcp_push_identity(
            kcp, sizeof(kcp), retry, sizeof(retry), 0x12345678));
        assert(!hc_same_kcp_push_identity(
            kcp, sizeof(kcp), next_sequence, sizeof(next_sequence),
            0x12345678));
    }

    hc_packet_queue_init(&replay, 4);
    hc_packet_queue_init(&outgoing, 4);
    assert(hc_packet_queue_push(&outgoing, packet, sizeof(packet)) == 0);
    assert(hc_take_selected_poll(&replay, &outgoing, &selected,
                                 &selected_len, &is_replay) == 1);
    assert(!is_replay && selected_len == sizeof(packet));
    free(selected);

    assert(hc_packet_queue_push(&outgoing, packet, sizeof(packet)) == 0);
    assert(hc_packet_queue_push(&replay, pad, sizeof(pad)) == 0);
    assert(hc_take_selected_poll(&replay, &outgoing, &selected,
                                 &selected_len, &is_replay) == 1);
    assert(is_replay && selected_len == sizeof(pad));
    free(selected);

    assert(hc_take_selected_poll(&replay, &outgoing, &selected,
                                 &selected_len, &is_replay) == 1);
    assert(!is_replay && selected_len == sizeof(packet));
    free(selected);
    assert(hc_take_selected_poll(&replay, &outgoing, &selected,
                                 &selected_len, &is_replay) == 0);

    hc_packet_queue_destroy(&replay);
    hc_packet_queue_destroy(&outgoing);
    puts("HTTP Custom C tests: PASS");
    return 0;
}
