#include "udpc_protocol.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SERVER_HELLO_HEADER_SIZE 19u
#define UDP_ASSOC_RESPONSE_HEADER_SIZE 7u
#define UDP_DATAGRAM_FIXED_HEADER_SIZE 14u
#define TCP_RESPONSE_HEADER_SIZE 7u

static uint16_t read_u16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t read_u32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint64_t read_u64(const uint8_t *p)
{
    return ((uint64_t)read_u32(p) << 32) | read_u32(p + 4);
}

static void write_u16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void write_u32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static void write_u64(uint8_t *p, uint64_t v)
{
    write_u32(p, (uint32_t)(v >> 32));
    write_u32(p + 4, (uint32_t)v);
}

int udpc_encode_client_hello(const struct udpc_client_hello *h,
                             uint8_t *out, size_t cap, size_t *out_len)
{
    size_t need;
    if (!h || !out || !out_len || (!h->user && h->user_len) ||
        (!h->auth && h->auth_len) || h->user_len > UINT16_MAX ||
        h->auth_len > UINT16_MAX) {
        errno = EINVAL;
        return -1;
    }
    if (h->user_len > SIZE_MAX - 21u || h->auth_len > SIZE_MAX - 21u - h->user_len) {
        errno = EOVERFLOW;
        return -1;
    }
    need = 21u + h->user_len + h->auth_len;
    if (cap < need) {
        errno = ENOSPC;
        return -1;
    }
    out[0] = UDPC_PROTOCOL_VERSION;
    write_u64(out + 1, h->send_bps);
    write_u64(out + 9, h->recv_bps);
    write_u16(out + 17, (uint16_t)h->user_len);
    write_u16(out + 19, (uint16_t)h->auth_len);
    if (h->user_len) memcpy(out + 21, h->user, h->user_len);
    if (h->auth_len) memcpy(out + 21 + h->user_len, h->auth, h->auth_len);
    *out_len = need;
    return 0;
}

int udpc_decode_server_hello(const uint8_t *buf, size_t len,
                             struct udpc_server_hello *out)
{
    size_t msg_len;
    if (!buf || !out || len < SERVER_HELLO_HEADER_SIZE) {
        errno = EINVAL;
        return -1;
    }
    msg_len = read_u16(buf + 17);
    if (len != SERVER_HELLO_HEADER_SIZE + msg_len) {
        errno = EMSGSIZE;
        return -1;
    }
    out->accepted = buf[0];
    out->send_bps = read_u64(buf + 1);
    out->recv_bps = read_u64(buf + 9);
    out->message = buf + SERVER_HELLO_HEADER_SIZE;
    out->message_len = msg_len;
    return 0;
}

size_t udpc_encode_udp_association_request(uint8_t out[5])
{
    if (!out) return 0;
    out[0] = 1;
    memset(out + 1, 0, 4);
    return 5;
}

int udpc_decode_udp_association_response(const uint8_t *buf, size_t len,
                                         struct udpc_udp_association_response *out)
{
    size_t msg_len;
    if (!buf || !out || len < UDP_ASSOC_RESPONSE_HEADER_SIZE) {
        errno = EINVAL;
        return -1;
    }
    msg_len = read_u16(buf + 5);
    if (len != UDP_ASSOC_RESPONSE_HEADER_SIZE + msg_len) {
        errno = EMSGSIZE;
        return -1;
    }
    out->accepted = buf[0];
    out->session_id = read_u32(buf + 1);
    out->message = buf + UDP_ASSOC_RESPONSE_HEADER_SIZE;
    out->message_len = msg_len;
    return 0;
}

int udpc_encode_udp_datagram(const struct udpc_udp_datagram *p,
                             uint8_t *out, size_t cap, size_t *out_len)
{
    size_t need, pos;
    if (!p || !out || !out_len || (!p->host && p->host_len) ||
        (!p->data && p->data_len) || p->host_len > UINT16_MAX ||
        p->data_len > UINT16_MAX || p->fragments == 0 ||
        p->fragment >= p->fragments || (p->fragments > 1 && p->message_id == 0)) {
        errno = EINVAL;
        return -1;
    }
    if (p->host_len > SIZE_MAX - UDP_DATAGRAM_FIXED_HEADER_SIZE ||
        p->data_len > SIZE_MAX - UDP_DATAGRAM_FIXED_HEADER_SIZE - p->host_len) {
        errno = EOVERFLOW;
        return -1;
    }
    need = UDP_DATAGRAM_FIXED_HEADER_SIZE + p->host_len + p->data_len;
    if (cap < need) {
        errno = ENOSPC;
        return -1;
    }
    write_u32(out, p->session_id);
    write_u16(out + 4, (uint16_t)p->host_len);
    pos = 6;
    if (p->host_len) memcpy(out + pos, p->host, p->host_len);
    pos += p->host_len;
    write_u16(out + pos, p->port); pos += 2;
    write_u16(out + pos, p->message_id); pos += 2;
    out[pos++] = p->fragment;
    out[pos++] = p->fragments;
    write_u16(out + pos, (uint16_t)p->data_len); pos += 2;
    if (p->data_len) memcpy(out + pos, p->data, p->data_len);
    *out_len = need;
    return 0;
}

int udpc_decode_udp_datagram(const uint8_t *buf, size_t len,
                             struct udpc_udp_datagram *out)
{
    size_t host_len, pos, data_len;
    if (!buf || !out || len < UDP_DATAGRAM_FIXED_HEADER_SIZE) {
        errno = EINVAL;
        return -1;
    }
    host_len = read_u16(buf + 4);
    pos = 6;
    if (host_len > len - pos || len - pos - host_len < 8u) {
        errno = EMSGSIZE;
        return -1;
    }
    out->session_id = read_u32(buf);
    out->host = buf + pos;
    out->host_len = host_len;
    pos += host_len;
    out->port = read_u16(buf + pos); pos += 2;
    out->message_id = read_u16(buf + pos); pos += 2;
    out->fragment = buf[pos++];
    out->fragments = buf[pos++];
    data_len = read_u16(buf + pos); pos += 2;
    if (out->fragments == 0 || out->fragment >= out->fragments ||
        (out->fragments > 1 && out->message_id == 0) || data_len != len - pos) {
        errno = EPROTO;
        return -1;
    }
    out->data = buf + pos;
    out->data_len = data_len;
    return 0;
}

int udpc_encode_tcp_request(const uint8_t *host, size_t host_len, uint16_t port,
                            uint8_t *out, size_t cap, size_t *out_len)
{
    size_t need;
    if (!host || host_len == 0 || host_len > UINT16_MAX || !port || !out || !out_len) {
        errno = EINVAL;
        return -1;
    }
    need = 5u + host_len;
    if (cap < need) {
        errno = ENOSPC;
        return -1;
    }
    out[0] = 0;
    write_u16(out + 1, (uint16_t)host_len);
    memcpy(out + 3, host, host_len);
    write_u16(out + 3 + host_len, port);
    *out_len = need;
    return 0;
}

int udpc_decode_tcp_response(const uint8_t *buf, size_t len,
                             struct udpc_tcp_response *out)
{
    size_t msg_len;
    if (!buf || !out || len < TCP_RESPONSE_HEADER_SIZE || buf[0] > 1) {
        errno = EINVAL;
        return -1;
    }
    msg_len = read_u16(buf + 5);
    if (len < TCP_RESPONSE_HEADER_SIZE + msg_len) {
        errno = EMSGSIZE;
        return -1;
    }
    out->accepted = buf[0];
    out->message = buf + TCP_RESPONSE_HEADER_SIZE;
    out->message_len = msg_len;
    return 0;
}
