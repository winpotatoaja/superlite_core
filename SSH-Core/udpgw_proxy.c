#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define SV 5
#define NOAUTH 0
#define CONNECT 1
#define UDP_ASSOC 3
#define GW_KEEPALIVE 1
#define GW_IPV6 8
#define MAX_FRAME 65535
#define MAX_FLOWS 1024
#define HANDSHAKE_TIMEOUT 15
#define KEEPALIVE_INTERVAL 10

struct settings {
    char listen_host[256], listen_port[16];
    char upstream_host[256], upstream_port[16];
    uint16_t udpgw_port;
};

struct flow {
    int family;
    unsigned char address[16];
    uint16_t port, id;
    bool used;
};

static struct settings cfg = {
    "127.0.0.1", "1081", "127.0.0.1", "1080", 7300
};
static volatile sig_atomic_t stopping;

static void log_msg(const char *level, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    fprintf(stderr, "[passwall-ssh-udpgw-proxy] %s: ", level);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
}

static void signal_stop(int sig)
{
    (void)sig;
    stopping = 1;
}

static int read_full(int fd, void *buffer, size_t length)
{
    unsigned char *p = buffer;
    size_t done = 0;
    while (done < length) {
        ssize_t n = recv(fd, p + done, length - done, 0);
        if (n == 0) return 0;
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        done += (size_t)n;
    }
    return 1;
}

static int write_full(int fd, const void *buffer, size_t length)
{
    const unsigned char *p = buffer;
    size_t done = 0;
    while (done < length) {
        ssize_t n = send(fd, p + done, length - done, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        done += (size_t)n;
    }
    return 0;
}

static void set_timeout(int fd, int seconds)
{
    struct timeval tv = { .tv_sec = seconds, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

static int parse_endpoint(const char *input, char *host, size_t hlen,
                          char *port, size_t plen)
{
    const char *start = input, *end, *p;
    size_t n;
    if (!input || !*input) return -1;
    if (*input == '[') {
        start++;
        end = strchr(start, ']');
        if (!end || end[1] != ':') return -1;
        p = end + 2;
    } else {
        end = strrchr(input, ':');
        if (!end) return -1;
        p = end + 1;
    }
    n = (size_t)(end - start);
    if (!n || n >= hlen || !*p || strlen(p) >= plen) return -1;
    memcpy(host, start, n);
    host[n] = '\0';
    snprintf(port, plen, "%s", p);
    for (const char *q = port; *q; q++)
        if (*q < '0' || *q > '9') return -1;
    return 0;
}

static int connect_tcp(const char *host, const char *port, int timeout)
{
    struct addrinfo hints, *list = NULL, *ai;
    int fd = -1;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &list) != 0) return -1;
    for (ai = list; ai; ai = ai->ai_next) {
        int flags, rc, err = 0;
        socklen_t elen = sizeof(err);
        fd = socket(ai->ai_family, SOCK_STREAM, 0);
        if (fd < 0) continue;
        flags = fcntl(fd, F_GETFL, 0);
        if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
            close(fd); fd = -1; continue;
        }
        rc = connect(fd, ai->ai_addr, ai->ai_addrlen);
        if (rc < 0 && errno != EINPROGRESS) {
            close(fd); fd = -1; continue;
        }
        if (rc < 0) {
            struct pollfd pfd = { .fd = fd, .events = POLLOUT };
            if (poll(&pfd, 1, timeout * 1000) <= 0 ||
                getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &elen) < 0 || err) {
                close(fd); fd = -1; continue;
            }
        }
        if (fcntl(fd, F_SETFL, flags) < 0) {
            close(fd); fd = -1; continue;
        }
        break;
    }
    freeaddrinfo(list);
    if (fd >= 0) set_timeout(fd, timeout);
    return fd;
}

static int create_listener(void)
{
    struct addrinfo hints, *list = NULL, *ai;
    int fd = -1, yes = 1;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;
    if (getaddrinfo(cfg.listen_host, cfg.listen_port, &hints, &list) != 0)
        return -1;
    for (ai = list; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, SOCK_STREAM, 0);
        if (fd < 0) continue;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
        if (!bind(fd, ai->ai_addr, ai->ai_addrlen) && !listen(fd, 64)) break;
        close(fd); fd = -1;
    }
    freeaddrinfo(list);
    return fd;
}

static int read_socks_addr(int fd, unsigned char atyp,
                           unsigned char *address, size_t *length)
{
    unsigned char n;
    size_t size;
    if (atyp == 1) size = 4;
    else if (atyp == 4) size = 16;
    else if (atyp == 3) {
        if (read_full(fd, &n, 1) != 1 || !n) return -1;
        address[0] = n;
        if (read_full(fd, address + 1, n) != 1) return -1;
        *length = (size_t)n + 1;
        return 0;
    } else return -1;
    if (read_full(fd, address, size) != 1) return -1;
    *length = size;
    return 0;
}

static int socks_reply(int fd, unsigned char code,
                       const struct sockaddr *bound)
{
    unsigned char out[22];
    size_t n = 0;
    out[n++] = SV; out[n++] = code; out[n++] = 0;
    if (bound && bound->sa_family == AF_INET) {
        const struct sockaddr_in *a = (const struct sockaddr_in *)bound;
        out[n++] = 1;
        memcpy(out + n, &a->sin_addr, 4); n += 4;
        memcpy(out + n, &a->sin_port, 2); n += 2;
    } else if (bound && bound->sa_family == AF_INET6) {
        const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)bound;
        out[n++] = 4;
        memcpy(out + n, &a->sin6_addr, 16); n += 16;
        memcpy(out + n, &a->sin6_port, 2); n += 2;
    } else {
        out[n++] = 1;
        memset(out + n, 0, 6); n += 6;
    }
    return write_full(fd, out, n);
}

static int upstream_noauth(int fd)
{
    const unsigned char hello[3] = { SV, 1, NOAUTH };
    unsigned char reply[2];
    if (write_full(fd, hello, sizeof(hello)) < 0 ||
        read_full(fd, reply, sizeof(reply)) != 1 ||
        reply[0] != SV || reply[1] != NOAUTH)
        return -1;
    return 0;
}

static int upstream_connect_request(int fd, unsigned char atyp,
                                    const unsigned char *address,
                                    size_t address_len, uint16_t port)
{
    unsigned char req[262], reply[4], discard[260], p[2];
    size_t n = 0, discard_len;
    req[n++] = SV; req[n++] = CONNECT; req[n++] = 0; req[n++] = atyp;
    if ((atyp == 1 && address_len != 4) ||
        (atyp == 4 && address_len != 16) ||
        (atyp == 3 && (address_len < 2 || address_len > 256)) ||
        (atyp != 1 && atyp != 3 && atyp != 4))
        return -1;
    memcpy(req + n, address, address_len); n += address_len;
    p[0] = (unsigned char)(port >> 8);
    p[1] = (unsigned char)port;
    memcpy(req + n, p, 2); n += 2;
    if (write_full(fd, req, n) < 0 ||
        read_full(fd, reply, sizeof(reply)) != 1 ||
        reply[0] != SV || reply[1] != 0 || reply[2] != 0)
        return -1;
    if (read_socks_addr(fd, reply[3], discard, &discard_len) < 0 ||
        read_full(fd, p, 2) != 1)
        return -1;
    set_timeout(fd, 0);
    return 0;
}

static int open_udpgw_channel(void)
{
    static const unsigned char loopback[4] = { 127, 0, 0, 1 };
    unsigned char hello_reply[2], req[10], reply[4], discard[260], p[2];
    size_t discard_len;
    char port[8];
    int fd;
    snprintf(port, sizeof(port), "%u", cfg.udpgw_port);
    fd = connect_tcp(cfg.upstream_host, cfg.upstream_port, HANDSHAKE_TIMEOUT);
    if (fd < 0 || upstream_noauth(fd) < 0) goto fail;
    (void)hello_reply;
    req[0] = SV; req[1] = CONNECT; req[2] = 0; req[3] = 1;
    memcpy(req + 4, loopback, 4);
    {
        unsigned long value = strtoul(port, NULL, 10);
        req[8] = (unsigned char)(value >> 8);
        req[9] = (unsigned char)value;
    }
    if (write_full(fd, req, sizeof(req)) < 0 ||
        read_full(fd, reply, sizeof(reply)) != 1 ||
        reply[0] != SV || reply[1] != 0 || reply[2] != 0 ||
        read_socks_addr(fd, reply[3], discard, &discard_len) < 0 ||
        read_full(fd, p, 2) != 1)
        goto fail;
    set_timeout(fd, 0);
    return fd;
fail:
    if (fd >= 0) close(fd);
    return -1;
}

static int relay_tcp(int client, int upstream)
{
    struct pollfd fds[2];
    bool client_open = true, upstream_open = true;
    unsigned char buf[32768];
    while (client_open || upstream_open) {
        fds[0].fd = client_open ? client : -1;
        fds[0].events = POLLIN;
        fds[1].fd = upstream_open ? upstream : -1;
        fds[1].events = POLLIN;
        if (poll(fds, 2, -1) < 0) {
            if (errno == EINTR) continue;
            break;
        }
        for (int i = 0; i < 2; i++) {
            int src = fds[i].fd;
            int dst = i ? client : upstream;
            bool *is_open = i ? &upstream_open : &client_open;
            ssize_t n;
            if (src < 0 || !(fds[i].revents & (POLLIN | POLLHUP | POLLERR)))
                continue;
            n = recv(src, buf, sizeof(buf), 0);
            if (n > 0) {
                if (write_full(dst, buf, (size_t)n) < 0) {
                    client_open = upstream_open = false;
                    break;
                }
            } else {
                *is_open = false;
                shutdown(dst, SHUT_WR);
            }
        }
    }
    return 0;
}

static int create_udp_socket(void)
{
    struct sockaddr_in bind_addr;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    memset(&bind_addr, 0, sizeof(bind_addr));
    bind_addr.sin_family = AF_INET;
    bind_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(fd, (struct sockaddr *)&bind_addr, sizeof(bind_addr)) < 0) {
        close(fd); return -1;
    }
    return fd;
}

static int resolve_udp(const unsigned char *address, size_t address_len,
                       unsigned char atyp, uint16_t port,
                       struct sockaddr_storage *out, socklen_t *out_len)
{
    struct addrinfo hints, *list = NULL;
    char host[256], service[8];
    if (atyp == 1) {
        struct sockaddr_in *a = (struct sockaddr_in *)out;
        memset(out, 0, sizeof(*out));
        a->sin_family = AF_INET;
        memcpy(&a->sin_addr, address, 4);
        a->sin_port = htons(port);
        *out_len = sizeof(*a);
        return 0;
    }
    if (atyp == 4) {
        struct sockaddr_in6 *a = (struct sockaddr_in6 *)out;
        memset(out, 0, sizeof(*out));
        a->sin6_family = AF_INET6;
        memcpy(&a->sin6_addr, address, 16);
        a->sin6_port = htons(port);
        *out_len = sizeof(*a);
        return 0;
    }
    if (atyp != 3 || address_len < 2 || !address[0]) return -1;
    memcpy(host, address + 1, address[0]);
    host[address[0]] = '\0';
    snprintf(service, sizeof(service), "%u", port);
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    if (getaddrinfo(host, service, &hints, &list) || !list) return -1;
    if (list->ai_addrlen > sizeof(*out)) {
        freeaddrinfo(list); return -1;
    }
    memset(out, 0, sizeof(*out));
    memcpy(out, list->ai_addr, list->ai_addrlen);
    *out_len = (socklen_t)list->ai_addrlen;
    freeaddrinfo(list);
    return 0;
}

static int parse_socks_udp(const unsigned char *packet, size_t length,
                           unsigned char *atyp, unsigned char *address,
                           size_t *address_len, uint16_t *port,
                           const unsigned char **payload, size_t *payload_len)
{
    size_t offset = 4, n;
    if (length < 4 || packet[0] || packet[1] || packet[2]) return -1;
    *atyp = packet[3];
    if (*atyp == 1) n = 4;
    else if (*atyp == 4) n = 16;
    else if (*atyp == 3) {
        if (length < 5 || !packet[4]) return -1;
        n = (size_t)packet[4] + 1;
    } else return -1;
    if (length < offset + n + 2) return -1;
    memcpy(address, packet + offset, n);
    offset += n;
    *port = (uint16_t)((packet[offset] << 8) | packet[offset + 1]);
    offset += 2;
    *address_len = n;
    *payload = packet + offset;
    *payload_len = length - offset;
    return 0;
}

static uint16_t get_flow_id(struct flow *flows, const struct sockaddr_storage *dst,
                            uint16_t *next_id)
{
    unsigned char addr[16];
    size_t n;
    uint16_t port;
    int family = dst->ss_family;
    if (family == AF_INET) {
        const struct sockaddr_in *a = (const struct sockaddr_in *)dst;
        memcpy(addr, &a->sin_addr, 4); n = 4; port = a->sin_port;
    } else {
        const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)dst;
        memcpy(addr, &a->sin6_addr, 16); n = 16; port = a->sin6_port;
    }
    for (size_t i = 0; i < MAX_FLOWS; i++)
        if (flows[i].used && flows[i].family == family && flows[i].port == port &&
            !memcmp(flows[i].address, addr, n))
            return flows[i].id;
    size_t slot = 0;
    while (slot < MAX_FLOWS && flows[slot].used) slot++;
    if (slot == MAX_FLOWS) slot = (size_t)(*next_id % MAX_FLOWS);
    (*next_id)++;
    if (!*next_id) (*next_id)++;
    flows[slot].used = true;
    flows[slot].family = family;
    flows[slot].port = port;
    flows[slot].id = *next_id;
    memcpy(flows[slot].address, addr, n);
    return flows[slot].id;
}

static int send_frame(int fd, const unsigned char *packet, size_t length)
{
    unsigned char prefix[2];
    if (length > MAX_FRAME) return -1;
    prefix[0] = (unsigned char)(length & 0xff);
    prefix[1] = (unsigned char)(length >> 8);
    return write_full(fd, prefix, 2) || write_full(fd, packet, length) ? -1 : 0;
}

static int read_frame(int fd, unsigned char **packet, size_t *length)
{
    unsigned char prefix[2], *data;
    size_t n;
    int rc = read_full(fd, prefix, 2);
    if (rc != 1) return rc;
    n = (size_t)prefix[0] | ((size_t)prefix[1] << 8);
    if (n < 3) return -1;
    data = malloc(n);
    if (!data) return -1;
    rc = read_full(fd, data, n);
    if (rc != 1) {
        free(data); return rc;
    }
    *packet = data; *length = n;
    return 1;
}

static int return_udp(int udp, const struct sockaddr_storage *client,
                      socklen_t client_len, const unsigned char *packet, size_t length)
{
    unsigned char out[65535];
    size_t offset = 3, iplen;
    if (length < 3 || (packet[0] & GW_KEEPALIVE)) return 0;
    if (packet[0] & GW_IPV6) {
        iplen = 16; out[3] = 4;
    } else {
        iplen = 4; out[3] = 1;
    }
    if (length < offset + iplen + 2) return -1;
    out[0] = out[1] = out[2] = 0;
    memcpy(out + 4, packet + offset, iplen);
    offset += iplen;
    memcpy(out + 4 + iplen, packet + offset, 2);
    offset += 2;
    if (length - offset > sizeof(out) - (6 + iplen)) return -1;
    memcpy(out + 6 + iplen, packet + offset, length - offset);
    return (int)sendto(udp, out, 6 + iplen + length - offset, 0,
                       (const struct sockaddr *)client, client_len);
}

static void udp_associate(int control)
{
    int udp = -1, gateway = -1;
    struct sockaddr_in bound;
    socklen_t bound_len = sizeof(bound);
    struct sockaddr_storage client;
    socklen_t client_len = 0;
    bool have_client = false;
    struct flow flows[MAX_FLOWS];
    uint16_t next_id = 0;
    time_t keepalive_at = time(NULL) + KEEPALIVE_INTERVAL;
    unsigned char input[65535];

    if (!cfg.udpgw_port) {
        socks_reply(control, 1, NULL);
        return;
    }
    udp = create_udp_socket();
    if (udp < 0 || getsockname(udp, (struct sockaddr *)&bound, &bound_len) < 0) {
        socks_reply(control, 1, NULL);
        if (udp >= 0) close(udp);
        return;
    }
    if (socks_reply(control, 0, (struct sockaddr *)&bound) < 0) {
        close(udp); return;
    }
    memset(flows, 0, sizeof(flows));

    while (!stopping) {
        struct pollfd fds[3];
        nfds_t count = 0;
        int ci = (int)count++, ui, gi = -1;
        int rc;
        fds[ci].fd = control; fds[ci].events = POLLIN;
        ui = (int)count++;
        fds[ui].fd = udp; fds[ui].events = POLLIN;
        if (gateway >= 0) {
            gi = (int)count++;
            fds[gi].fd = gateway; fds[gi].events = POLLIN;
        }
        rc = poll(fds, count, 1000);
        if (rc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (fds[ci].revents & (POLLHUP | POLLERR | POLLNVAL)) break;
        if (fds[ci].revents & POLLIN) {
            unsigned char peek;
            if (recv(control, &peek, 1, MSG_PEEK | MSG_DONTWAIT) <= 0) break;
        }
        if (fds[ui].revents & POLLIN) {
            struct sockaddr_storage from, dst;
            socklen_t from_len = sizeof(from), dst_len;
            ssize_t got = recvfrom(udp, input, sizeof(input), 0,
                                   (struct sockaddr *)&from, &from_len);
            if (got > 0) {
                unsigned char atyp, address[257], flags, gw_address[16];
                size_t address_len, gw_len, payload_len, frame_len = 0;
                uint16_t dst_port, flow_id, gw_port;
                const unsigned char *payload;
                unsigned char frame[MAX_FRAME];
                client = from; client_len = from_len; have_client = true;
                if (parse_socks_udp(input, (size_t)got, &atyp, address, &address_len,
                                   &dst_port, &payload, &payload_len) < 0 ||
                    resolve_udp(address, address_len, atyp, dst_port, &dst, &dst_len) < 0)
                    continue;
                if (gateway < 0) {
                    gateway = open_udpgw_channel();
                    if (gateway < 0) {
                        log_msg("WARN", "unable to open UDPGW TCP channel through SSH SOCKS5");
                        continue;
                    }
                    memset(flows, 0, sizeof(flows));
                    keepalive_at = time(NULL) + KEEPALIVE_INTERVAL;
                }
                if (dst.ss_family == AF_INET) {
                    const struct sockaddr_in *a = (const struct sockaddr_in *)&dst;
                    flags = 0; gw_len = 4;
                    memcpy(gw_address, &a->sin_addr, 4);
                    memcpy(&gw_port, &a->sin_port, 2);
                } else {
                    const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)&dst;
                    flags = GW_IPV6; gw_len = 16;
                    memcpy(gw_address, &a->sin6_addr, 16);
                    memcpy(&gw_port, &a->sin6_port, 2);
                }
                flow_id = get_flow_id(flows, &dst, &next_id);
                frame[frame_len++] = flags;
                frame[frame_len++] = (unsigned char)(flow_id & 0xff);
                frame[frame_len++] = (unsigned char)(flow_id >> 8);
                memcpy(frame + frame_len, gw_address, gw_len); frame_len += gw_len;
                memcpy(frame + frame_len, &gw_port, 2); frame_len += 2;
                if (payload_len > sizeof(frame) - frame_len) continue;
                memcpy(frame + frame_len, payload, payload_len); frame_len += payload_len;
                if (send_frame(gateway, frame, frame_len) < 0) {
                    close(gateway); gateway = -1;
                    memset(flows, 0, sizeof(flows));
                }
            }
        }
        if (gateway >= 0 && gi >= 0 &&
            (fds[gi].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL))) {
            unsigned char *packet = NULL;
            size_t length = 0;
            int rr = read_frame(gateway, &packet, &length);
            if (rr == 1) {
                if (have_client) return_udp(udp, &client, client_len, packet, length);
                free(packet);
            } else {
                close(gateway); gateway = -1;
                memset(flows, 0, sizeof(flows));
            }
        }
        if (gateway >= 0 && time(NULL) >= keepalive_at) {
            const unsigned char keepalive[3] = { GW_KEEPALIVE, 0, 0 };
            if (send_frame(gateway, keepalive, sizeof(keepalive)) < 0) {
                close(gateway); gateway = -1;
                memset(flows, 0, sizeof(flows));
            }
            keepalive_at = time(NULL) + KEEPALIVE_INTERVAL;
        }
    }
    if (gateway >= 0) close(gateway);
    close(udp);
}

static void *client_worker(void *arg)
{
    int client = *(int *)arg;
    unsigned char greeting[2], *methods = NULL, req[4], atyp, address[257];
    size_t address_len = 0;
    uint16_t port;
    bool noauth = false;
    free(arg);
    set_timeout(client, HANDSHAKE_TIMEOUT);
    if (read_full(client, greeting, 2) != 1 || greeting[0] != SV || !greeting[1])
        goto done;
    methods = malloc(greeting[1]);
    if (!methods || read_full(client, methods, greeting[1]) != 1)
        goto done;
    for (unsigned int i = 0; i < greeting[1]; i++)
        if (methods[i] == NOAUTH) noauth = true;
    free(methods); methods = NULL;
    if (!noauth) {
        const unsigned char reject[2] = { SV, 0xff };
        write_full(client, reject, 2);
        goto done;
    }
    {
        const unsigned char accept[2] = { SV, NOAUTH };
        if (write_full(client, accept, 2) < 0) goto done;
    }
    if (read_full(client, req, 4) != 1 || req[0] != SV || req[2] != 0)
        goto done;
    atyp = req[3];
    if (read_socks_addr(client, atyp, address, &address_len) < 0)
        goto done;
    {
        unsigned char p[2];
        if (read_full(client, p, 2) != 1) goto done;
        port = (uint16_t)((p[0] << 8) | p[1]);
    }
    if (req[1] == CONNECT) {
        int upstream = connect_tcp(cfg.upstream_host, cfg.upstream_port, HANDSHAKE_TIMEOUT);
        if (upstream < 0 || upstream_noauth(upstream) < 0 ||
            upstream_connect_request(upstream, atyp, address, address_len, port) < 0) {
            if (upstream >= 0) close(upstream);
            socks_reply(client, 5, NULL);
            goto done;
        }
        if (socks_reply(client, 0, NULL) == 0) {
            set_timeout(client, 0);
            relay_tcp(client, upstream);
        }
        close(upstream);
    } else if (req[1] == UDP_ASSOC) {
        set_timeout(client, 0);
        udp_associate(client);
    } else {
        socks_reply(client, 7, NULL);
    }
done:
    free(methods);
    close(client);
    return NULL;
}

static void usage(const char *name)
{
    fprintf(stderr,
        "Usage: %s [-listen HOST:PORT] [-upstream HOST:PORT] [-udpgw-port PORT]\n"
        "Defaults: listen=127.0.0.1:1081 upstream=127.0.0.1:1080 udpgw-port=7300\n",
        name);
}

int main(int argc, char **argv)
{
    int listener;
    for (int i = 1; i < argc; i++) {
        const char *name = argv[i], *value = NULL;
        if (!strcmp(name, "-h") || !strcmp(name, "--help")) {
            usage(argv[0]); return 0;
        }
        if (!strcmp(name, "-listen") || !strcmp(name, "--listen") ||
            !strncmp(name, "-listen=", 8) || !strncmp(name, "--listen=", 9)) {
            value = strchr(name, '=') ? strchr(name, '=') + 1 : (++i < argc ? argv[i] : NULL);
            if (!value || parse_endpoint(value, cfg.listen_host, sizeof(cfg.listen_host),
                                         cfg.listen_port, sizeof(cfg.listen_port)) < 0) {
                usage(argv[0]); return 2;
            }
            continue;
        }
        if (!strcmp(name, "-upstream") || !strcmp(name, "--upstream") ||
            !strncmp(name, "-upstream=", 10) || !strncmp(name, "--upstream=", 11)) {
            value = strchr(name, '=') ? strchr(name, '=') + 1 : (++i < argc ? argv[i] : NULL);
            if (!value || parse_endpoint(value, cfg.upstream_host, sizeof(cfg.upstream_host),
                                         cfg.upstream_port, sizeof(cfg.upstream_port)) < 0) {
                usage(argv[0]); return 2;
            }
            continue;
        }
        if (!strcmp(name, "-udpgw-port") || !strcmp(name, "--udpgw-port") ||
            !strncmp(name, "-udpgw-port=", 12) || !strncmp(name, "--udpgw-port=", 13)) {
            char *end = NULL;
            unsigned long p;
            value = strchr(name, '=') ? strchr(name, '=') + 1 : (++i < argc ? argv[i] : NULL);
            if (!value) { usage(argv[0]); return 2; }
            p = strtoul(value, &end, 10);
            if (end == value || !end || *end || p > 65535) { usage(argv[0]); return 2; }
            cfg.udpgw_port = (uint16_t)p;
            continue;
        }
        usage(argv[0]); return 2;
    }
    signal(SIGPIPE, SIG_IGN);
    signal(SIGINT, signal_stop);
    signal(SIGTERM, signal_stop);
    listener = create_listener();
    if (listener < 0) {
        log_msg("ERROR", "listen %s:%s failed: %s",
                cfg.listen_host, cfg.listen_port, strerror(errno));
        return 1;
    }
    log_msg("INFO", "listen=%s:%s upstream=%s:%s UDPGW=%u",
            cfg.listen_host, cfg.listen_port, cfg.upstream_host,
            cfg.upstream_port, cfg.udpgw_port);
    while (!stopping) {
        struct pollfd pfd = { .fd = listener, .events = POLLIN };
        if (poll(&pfd, 1, 1000) < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (!(pfd.revents & POLLIN)) continue;
        {
            int *fdp = malloc(sizeof(*fdp));
            pthread_t thread;
            if (!fdp) continue;
            *fdp = accept(listener, NULL, NULL);
            if (*fdp < 0) { free(fdp); continue; }
            if (pthread_create(&thread, NULL, client_worker, fdp) != 0) {
                close(*fdp); free(fdp); continue;
            }
            pthread_detach(thread);
        }
    }
    close(listener);
    return 0;
}
