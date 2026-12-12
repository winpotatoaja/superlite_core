#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define GW_KEEPALIVE 0x01
#define GW_REBIND    0x02
#define GW_DNS       0x04
#define GW_IPV6      0x08
#define GW_MAX_FRAME 65535U
#define GW_MAX_FLOWS 4096U
#define GW_MAX_ASSOC 1024U
#define GW_CONNECT_TIMEOUT_MS 10000
#define GW_CONTROL_TIMEOUT_MS 3000
#define GW_KEEPALIVE_MS 10000U

typedef struct bridge_assoc bridge_assoc_t;
struct bridge_assoc {
    int control_fd;
    int udp_fd;
    bridge_assoc_t *next;
};

typedef struct {
    int used;
    uint16_t conid;
    int family;
    unsigned char address[16];
    uint16_t port;
    bridge_assoc_t *assoc;
    struct sockaddr_storage client_addr;
    socklen_t client_addr_len;
    uint64_t last_used_ms;
} bridge_flow_t;

typedef struct {
    int fd;
    uint64_t generation;
} reader_args_t;

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_write_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_cond = PTHREAD_COND_INITIALIZER;
static char g_socks_host[INET6_ADDRSTRLEN + 1] = "127.0.0.1";
static uint16_t g_socks_port = 1080;
static uint16_t g_udpgw_port = 7300;
static int g_initialized;
static int g_stopping;
static int g_gateway_fd = -1;
static uint64_t g_gateway_generation;
static uint64_t g_next_conid = 1;
static uint64_t g_last_keepalive_ms;
static unsigned int g_reader_count;
static unsigned int g_assoc_count;
static bridge_assoc_t *g_associations;
static bridge_flow_t g_flows[GW_MAX_FLOWS];

static int send_frame(const unsigned char *frame, size_t length);
static int start_gateway_locked(void);

static int start_detached_worker(pthread_t *thread,
                                 void *(*entry)(void *), void *argument)
{
    pthread_attr_t attr;
    int rc = pthread_attr_init(&attr);
    if (rc != 0) return rc;

    rc = pthread_attr_setstacksize(&attr, 128U * 1024U);
    if (rc == 0)
        rc = pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    if (rc == 0)
        rc = pthread_create(thread, &attr, entry, argument);

    (void)pthread_attr_destroy(&attr);
    return rc;
}

static uint64_t now_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000U + (uint64_t)ts.tv_nsec / 1000000U;
}

static int read_full(int fd, void *buffer, size_t length)
{
    unsigned char *p = (unsigned char *)buffer;
    size_t done = 0;
    while (done < length) {
        ssize_t n = recv(fd, p + done, length - done, 0);
        if (n > 0) { done += (size_t)n; continue; }
        if (n == 0) return 0;
        if (errno == EINTR) continue;
        return -1;
    }
    return 1;
}

static int write_full(int fd, const void *buffer, size_t length)
{
    const unsigned char *p = (const unsigned char *)buffer;
    size_t done = 0;
    while (done < length) {
        ssize_t n = send(fd, p + done, length - done, MSG_NOSIGNAL);
        if (n > 0) { done += (size_t)n; continue; }
        if (n < 0 && errno == EINTR) continue;
        return -1;
    }
    return 0;
}

static int write_control_reply(int fd, const unsigned char *data, size_t length)
{
    size_t done = 0;
    uint64_t deadline = now_ms() + GW_CONTROL_TIMEOUT_MS;
    while (done < length) {
        ssize_t n = send(fd, data + done, length - done,
                         MSG_DONTWAIT | MSG_NOSIGNAL);
        if (n > 0) { done += (size_t)n; continue; }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            uint64_t now = now_ms();
            int remain = now >= deadline ? 0 : (int)(deadline - now);
            struct pollfd pfd = { .fd = fd, .events = POLLOUT };
            int rc = poll(&pfd, 1, remain);
            if (rc > 0 && !(pfd.revents & (POLLERR | POLLHUP | POLLNVAL)))
                continue;
        }
        return -1;
    }
    return 0;
}

static void set_tcp_nodelay(int fd)
{
    int one = 1;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
}

static int connect_tcp(const char *host, uint16_t port)
{
    struct addrinfo hints, *list = NULL, *ai;
    char service[8];
    int fd = -1;
    snprintf(service, sizeof(service), "%u", (unsigned int)port);
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, service, &hints, &list) != 0) return -1;

    for (ai = list; ai; ai = ai->ai_next) {
        int flags, rc, err = 0;
        socklen_t err_len = sizeof(err);
        struct pollfd pfd;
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
            pfd.fd = fd; pfd.events = POLLOUT; pfd.revents = 0;
            rc = poll(&pfd, 1, GW_CONNECT_TIMEOUT_MS);
            if (rc <= 0 ||
                getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &err_len) < 0 ||
                err != 0) {
                close(fd); fd = -1; continue;
            }
        }
        if (fcntl(fd, F_SETFL, flags) < 0) {
            close(fd); fd = -1; continue;
        }
        break;
    }
    freeaddrinfo(list);
    if (fd >= 0) {
        struct timeval rcv = {10, 0}, snd = {10, 0};
        set_tcp_nodelay(fd);
        (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &rcv, sizeof(rcv));
        (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &snd, sizeof(snd));
    }
    return fd;
}

static int read_socks_reply(int fd)
{
    unsigned char reply[4], tail[258];
    size_t n;
    if (read_full(fd, reply, 4) != 1 ||
        reply[0] != 5 || reply[1] != 0 || reply[2] != 0)
        return -1;
    if (reply[3] == 1) n = 6;
    else if (reply[3] == 4) n = 18;
    else if (reply[3] == 3) {
        unsigned char len;
        if (read_full(fd, &len, 1) != 1 || len == 0) return -1;
        n = (size_t)len + 2U;
    } else return -1;
    return read_full(fd, tail, n) == 1 ? 0 : -1;
}

static int open_gateway_socket(void)
{
    static const unsigned char hello[3] = {5, 1, 0};
    unsigned char hello_reply[2];
    unsigned char request[10] = {5, 1, 0, 1, 127, 0, 0, 1, 0, 0};
    int fd;

    fd = connect_tcp(g_socks_host, g_socks_port);
    if (fd < 0) return -1;
    request[8] = (unsigned char)(g_udpgw_port >> 8);
    request[9] = (unsigned char)g_udpgw_port;

    if (write_full(fd, hello, sizeof(hello)) < 0 ||
        read_full(fd, hello_reply, sizeof(hello_reply)) != 1 ||
        hello_reply[0] != 5 || hello_reply[1] != 0 ||
        write_full(fd, request, sizeof(request)) < 0 ||
        read_socks_reply(fd) < 0) {
        close(fd);
        return -1;
    }
    {
        struct timeval no_timeout = {0, 0};
        struct timeval send_timeout = {5, 0};
        (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO,
                         &no_timeout, sizeof(no_timeout));
        (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO,
                         &send_timeout, sizeof(send_timeout));
    }
    set_tcp_nodelay(fd);
    return fd;
}

static int send_gateway_frame_locked(const unsigned char *frame, size_t length)
{
    unsigned char prefix[2];
    int fd;
    if (length > GW_MAX_FRAME) return -1;
    pthread_mutex_lock(&g_lock);
    fd = g_gateway_fd;
    pthread_mutex_unlock(&g_lock);
    if (fd < 0) return -1;

    prefix[0] = (unsigned char)(length & 0xffU);
    prefix[1] = (unsigned char)((length >> 8) & 0xffU);
    if (write_full(fd, prefix, sizeof(prefix)) < 0 ||
        write_full(fd, frame, length) < 0) {
        pthread_mutex_lock(&g_lock);
        if (g_gateway_fd == fd) {
            g_gateway_fd = -1;
            (void)shutdown(fd, SHUT_RDWR);
        }
        pthread_mutex_unlock(&g_lock);
        return -1;
    }
    return 0;
}

static int parse_socks_udp(const unsigned char *packet, size_t length,
                           struct sockaddr_storage *dst, socklen_t *dst_len,
                           const unsigned char **payload, size_t *payload_len)
{
    size_t offset = 4;
    if (!packet || length < 4 || packet[0] || packet[1] || packet[2])
        return -1;
    memset(dst, 0, sizeof(*dst));

    if (packet[3] == 1) {
        struct sockaddr_in *a = (struct sockaddr_in *)dst;
        if (length < offset + 6U) return -1;
        a->sin_family = AF_INET;
        memcpy(&a->sin_addr, packet + offset, 4);
        offset += 4;
        memcpy(&a->sin_port, packet + offset, 2);
        offset += 2;
        *dst_len = sizeof(*a);
    } else if (packet[3] == 4) {
        struct sockaddr_in6 *a = (struct sockaddr_in6 *)dst;
        if (length < offset + 18U) return -1;
        a->sin6_family = AF_INET6;
        memcpy(&a->sin6_addr, packet + offset, 16);
        offset += 16;
        memcpy(&a->sin6_port, packet + offset, 2);
        offset += 2;
        *dst_len = sizeof(*a);
    } else {
        /* HEV TUN traffic has numeric IP destinations. Avoid local DNS lookup
         * here so UDP domain requests cannot recurse through the tunnel. */
        return -1;
    }
    *payload = packet + offset;
    *payload_len = length - offset;
    return 0;
}

static int flow_matches(const bridge_flow_t *f, bridge_assoc_t *assoc,
                        const struct sockaddr_storage *dst)
{
    if (!f->used || f->assoc != assoc || f->family != dst->ss_family)
        return 0;
    if (dst->ss_family == AF_INET) {
        const struct sockaddr_in *a = (const struct sockaddr_in *)dst;
        return f->port == a->sin_port && memcmp(f->address, &a->sin_addr, 4) == 0;
    }
    if (dst->ss_family == AF_INET6) {
        const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)dst;
        return f->port == a->sin6_port && memcmp(f->address, &a->sin6_addr, 16) == 0;
    }
    return 0;
}

static int id_in_use_locked(uint16_t id)
{
    size_t i;
    for (i = 0; i < GW_MAX_FLOWS; i++)
        if (g_flows[i].used && g_flows[i].conid == id) return 1;
    return 0;
}

static uint16_t allocate_id_locked(void)
{
    unsigned int tries;
    for (tries = 0; tries < 65535U; tries++) {
        uint16_t id;
        g_next_conid++;
        if (g_next_conid > 65535U) g_next_conid = 1;
        id = (uint16_t)g_next_conid;
        if (!id_in_use_locked(id)) return id;
    }
    return 0;
}

static int get_flow_id(bridge_assoc_t *assoc,
                       const struct sockaddr_storage *dst,
                       const struct sockaddr_storage *client,
                       socklen_t client_len, uint16_t *id, int *rebind)
{
    size_t i, existing = GW_MAX_FLOWS, free_slot = GW_MAX_FLOWS;
    size_t lru_slot = 0;
    uint64_t oldest = UINT64_MAX;

    pthread_mutex_lock(&g_lock);
    if (g_stopping) {
        pthread_mutex_unlock(&g_lock);
        return -1;
    }
    for (i = 0; i < GW_MAX_FLOWS; i++) {
        if (flow_matches(&g_flows[i], assoc, dst)) {
            existing = i;
            break;
        }
        if (!g_flows[i].used && free_slot == GW_MAX_FLOWS)
            free_slot = i;
        if (g_flows[i].used && g_flows[i].last_used_ms < oldest) {
            oldest = g_flows[i].last_used_ms;
            lru_slot = i;
        }
    }
    if (existing != GW_MAX_FLOWS) {
        i = existing;
        *rebind = 0;
    } else {
        i = free_slot != GW_MAX_FLOWS ? free_slot : lru_slot;
        *rebind = g_flows[i].used;
        if (!g_flows[i].used) {
            g_flows[i].conid = allocate_id_locked();
            if (!g_flows[i].conid) {
                pthread_mutex_unlock(&g_lock);
                return -1;
            }
        }
    }

    g_flows[i].used = 1;
    g_flows[i].assoc = assoc;
    g_flows[i].family = dst->ss_family;
    if (dst->ss_family == AF_INET) {
        const struct sockaddr_in *a = (const struct sockaddr_in *)dst;
        memcpy(g_flows[i].address, &a->sin_addr, 4);
        g_flows[i].port = a->sin_port;
    } else {
        const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)dst;
        memcpy(g_flows[i].address, &a->sin6_addr, 16);
        g_flows[i].port = a->sin6_port;
    }
    memset(&g_flows[i].client_addr, 0, sizeof(g_flows[i].client_addr));
    memcpy(&g_flows[i].client_addr, client, client_len);
    g_flows[i].client_addr_len = client_len;
    g_flows[i].last_used_ms = now_ms();
    *id = g_flows[i].conid;
    pthread_mutex_unlock(&g_lock);
    return 0;
}

static int dispatch_datagram(bridge_assoc_t *assoc,
                             const struct sockaddr_storage *client,
                             socklen_t client_len,
                             const unsigned char *packet, size_t packet_len)
{
    struct sockaddr_storage dst;
    socklen_t dst_len = 0;
    const unsigned char *payload = NULL;
    size_t payload_len = 0, ip_len, frame_len;
    unsigned char flags = 0, *frame;
    uint16_t id;
    int rebind;

    if (parse_socks_udp(packet, packet_len, &dst, &dst_len,
                        &payload, &payload_len) < 0)
        return -1;
    (void)dst_len;
    /*
     * Serialize flow-ID assignment with its frame write. Otherwise a full
     * table could LRU-rebind this conid from another association between
     * get_flow_id() and send(), sending the older datagram after the REBIND.
     */
    pthread_mutex_lock(&g_write_lock);
    if (start_gateway_locked() < 0) {
        pthread_mutex_unlock(&g_write_lock);
        return -1;
    }
    if (get_flow_id(assoc, &dst, client, client_len, &id, &rebind) < 0) {
        pthread_mutex_unlock(&g_write_lock);
        return -1;
    }

    if (dst.ss_family == AF_INET) {
        const struct sockaddr_in *a = (const struct sockaddr_in *)&dst;
        ip_len = 4;
        if (ntohs(a->sin_port) == 53) flags |= GW_DNS;
    } else {
        const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)&dst;
        ip_len = 16;
        flags |= GW_IPV6;
        if (ntohs(a->sin6_port) == 53) flags |= GW_DNS;
    }
    if (rebind) flags |= GW_REBIND;
    frame_len = 3U + ip_len + 2U + payload_len;
    if (frame_len > GW_MAX_FRAME) return -1;
    frame = (unsigned char *)malloc(frame_len);
    if (!frame) return -1;

    frame[0] = flags;
    frame[1] = (unsigned char)(id & 0xffU);
    frame[2] = (unsigned char)(id >> 8);
    if (dst.ss_family == AF_INET) {
        const struct sockaddr_in *a = (const struct sockaddr_in *)&dst;
        memcpy(frame + 3, &a->sin_addr, 4);
        memcpy(frame + 7, &a->sin_port, 2);
    } else {
        const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)&dst;
        memcpy(frame + 3, &a->sin6_addr, 16);
        memcpy(frame + 19, &a->sin6_port, 2);
    }
    if (payload_len)
        memcpy(frame + 3U + ip_len + 2U, payload, payload_len);

    {
        int rc = send_gateway_frame_locked(frame, frame_len);
        pthread_mutex_unlock(&g_write_lock);
        free(frame);
        return rc;
    }
}

static int read_gateway_frame(int fd, unsigned char **frame, size_t *length)
{
    unsigned char prefix[2], *data;
    size_t n;
    if (read_full(fd, prefix, sizeof(prefix)) != 1) return -1;
    n = (size_t)prefix[0] | ((size_t)prefix[1] << 8);
    if (n < 3U || n > GW_MAX_FRAME) return -1;
    data = (unsigned char *)malloc(n);
    if (!data) return -1;
    if (read_full(fd, data, n) != 1) {
        free(data);
        return -1;
    }
    *frame = data;
    *length = n;
    return 0;
}

static void dispatch_gateway_frame(const unsigned char *frame, size_t length)
{
    uint16_t id;
    size_t ip_len, payload_len, packet_len, i;
    unsigned char *packet;
    bridge_flow_t *flow = NULL;

    if (!frame || length < 3U || (frame[0] & GW_KEEPALIVE)) return;
    id = (uint16_t)((unsigned int)frame[1] |
                    ((unsigned int)frame[2] << 8));
    ip_len = (frame[0] & GW_IPV6) ? 16U : 4U;
    if (length < 3U + ip_len + 2U) return;
    payload_len = length - (3U + ip_len + 2U);
    packet_len = 3U + 1U + ip_len + 2U + payload_len;
    if (packet_len > GW_MAX_FRAME) return;

    packet = (unsigned char *)malloc(packet_len);
    if (!packet) return;
    packet[0] = packet[1] = packet[2] = 0;
    packet[3] = ip_len == 16U ? 4 : 1;
    memcpy(packet + 4, frame + 3, ip_len + 2U);
    if (payload_len)
        memcpy(packet + 4U + ip_len + 2U,
               frame + 3U + ip_len + 2U, payload_len);

    pthread_mutex_lock(&g_lock);
    for (i = 0; i < GW_MAX_FLOWS; i++) {
        if (g_flows[i].used && g_flows[i].conid == id) {
            flow = &g_flows[i];
            break;
        }
    }
    if (flow && flow->assoc && flow->assoc->udp_fd >= 0 &&
        flow->client_addr_len > 0) {
        int expected_family = ip_len == 16U ? AF_INET6 : AF_INET;
        const unsigned char *source_ip = frame + 3U;
        const unsigned char *source_port = frame + 3U + ip_len;
        if (flow->family == expected_family &&
            memcmp(flow->address, source_ip, ip_len) == 0 &&
            memcmp(&flow->port, source_port, sizeof(flow->port)) == 0) {
            (void)sendto(flow->assoc->udp_fd, packet, packet_len, MSG_DONTWAIT,
                         (const struct sockaddr *)&flow->client_addr,
                         flow->client_addr_len);
            flow->last_used_ms = now_ms();
        }
    }
    pthread_mutex_unlock(&g_lock);
    free(packet);
}

static void *gateway_reader_main(void *opaque)
{
    reader_args_t *args = (reader_args_t *)opaque;
    int fd = args->fd;
    uint64_t generation = args->generation;
    free(args);

    for (;;) {
        unsigned char *frame = NULL;
        size_t length = 0;
        if (read_gateway_frame(fd, &frame, &length) < 0) break;
        dispatch_gateway_frame(frame, length);
        free(frame);
    }

    pthread_mutex_lock(&g_write_lock);
    pthread_mutex_lock(&g_lock);
    if (g_gateway_fd == fd && g_gateway_generation == generation)
        g_gateway_fd = -1;
    pthread_mutex_unlock(&g_lock);
    (void)shutdown(fd, SHUT_RDWR);
    close(fd);
    pthread_mutex_lock(&g_lock);
    if (g_reader_count > 0) g_reader_count--;
    pthread_cond_broadcast(&g_cond);
    pthread_mutex_unlock(&g_lock);
    pthread_mutex_unlock(&g_write_lock);
    return NULL;
}

/* Caller holds g_write_lock. */
static int start_gateway_locked(void)
{
    reader_args_t *args;
    pthread_t thread;
    int fd;

    pthread_mutex_lock(&g_lock);
    if (g_stopping || !g_initialized || g_udpgw_port == 0) {
        pthread_mutex_unlock(&g_lock);
        return -1;
    }
    if (g_gateway_fd >= 0) {
        pthread_mutex_unlock(&g_lock);
        return 0;
    }
    pthread_mutex_unlock(&g_lock);

    fd = open_gateway_socket();
    if (fd < 0) return -1;
    args = (reader_args_t *)malloc(sizeof(*args));
    if (!args) { close(fd); return -1; }

    pthread_mutex_lock(&g_lock);
    if (g_stopping || g_gateway_fd >= 0) {
        int opened = g_gateway_fd >= 0;
        pthread_mutex_unlock(&g_lock);
        free(args);
        close(fd);
        return opened ? 0 : -1;
    }
    g_gateway_fd = fd;
    g_gateway_generation++;
    if (g_gateway_generation == 0) g_gateway_generation++;
    args->fd = fd;
    args->generation = g_gateway_generation;
    g_reader_count++;
    g_last_keepalive_ms = now_ms();
    pthread_mutex_unlock(&g_lock);

    if (start_detached_worker(&thread, gateway_reader_main, args) != 0) {
        pthread_mutex_lock(&g_lock);
        if (g_gateway_fd == fd) g_gateway_fd = -1;
        if (g_reader_count > 0) g_reader_count--;
        pthread_cond_broadcast(&g_cond);
        pthread_mutex_unlock(&g_lock);
        close(fd);
        free(args);
        return -1;
    }
    return 0;
}

static int send_frame(const unsigned char *frame, size_t length)
{
    int rc;
    pthread_mutex_lock(&g_write_lock);
    if (start_gateway_locked() < 0) {
        pthread_mutex_unlock(&g_write_lock);
        return -1;
    }
    rc = send_gateway_frame_locked(frame, length);
    pthread_mutex_unlock(&g_write_lock);
    return rc;
}

static void maybe_send_keepalive(void)
{
    static const unsigned char keepalive[3] = {GW_KEEPALIVE, 0, 0};
    uint64_t now = now_ms();
    int due = 0;

    pthread_mutex_lock(&g_lock);
    if (!g_stopping && g_gateway_fd >= 0 && g_assoc_count > 0 &&
        now >= g_last_keepalive_ms &&
        now - g_last_keepalive_ms >= GW_KEEPALIVE_MS) {
        g_last_keepalive_ms = now;
        due = 1;
    }
    pthread_mutex_unlock(&g_lock);
    if (due) (void)send_frame(keepalive, sizeof(keepalive));
}

static int create_udp_socket(struct sockaddr_in *bound)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    memset(bound, 0, sizeof(*bound));
    bound->sin_family = AF_INET;
    bound->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(fd, (struct sockaddr *)bound, sizeof(*bound)) < 0) {
        close(fd);
        return -1;
    }
    {
        socklen_t len = sizeof(*bound);
        if (getsockname(fd, (struct sockaddr *)bound, &len) < 0) {
            close(fd);
            return -1;
        }
    }
    {
        int flags = fcntl(fd, F_GETFL, 0);
        if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
            close(fd);
            return -1;
        }
    }
    return fd;
}

static void remove_association(bridge_assoc_t *assoc)
{
    bridge_assoc_t **link;
    size_t i;
    pthread_mutex_lock(&g_lock);
    link = &g_associations;
    while (*link && *link != assoc) link = &(*link)->next;
    if (*link == assoc) {
        *link = assoc->next;
        if (g_assoc_count > 0) g_assoc_count--;
    }
    for (i = 0; i < GW_MAX_FLOWS; i++) {
        if (g_flows[i].used && g_flows[i].assoc == assoc) {
            /*
             * Keep the conid reserved until LRU reuse sends REBIND. The
             * association pointer is cleared so late replies are discarded
             * and cannot dereference a freed association object.
             */
            g_flows[i].assoc = NULL;
            g_flows[i].client_addr_len = 0;
            g_flows[i].last_used_ms = now_ms();
        }
    }
    pthread_cond_broadcast(&g_cond);
    pthread_mutex_unlock(&g_lock);
}

static void *association_worker_main(void *opaque)
{
    bridge_assoc_t *assoc = (bridge_assoc_t *)opaque;
    struct sockaddr_in bound;
    unsigned char reply[10] = {5, 0, 0, 1, 127, 0, 0, 1, 0, 0};
    unsigned char *buffer = NULL;
    int udp = -1;

    udp = create_udp_socket(&bound);
    if (udp < 0) {
        reply[1] = 1;
        (void)write_control_reply(assoc->control_fd, reply, sizeof(reply));
        goto done;
    }
    pthread_mutex_lock(&g_lock);
    assoc->udp_fd = udp;
    pthread_mutex_unlock(&g_lock);
    memcpy(reply + 8, &bound.sin_port, 2);
    if (write_control_reply(assoc->control_fd, reply, sizeof(reply)) < 0)
        goto done;

    buffer = (unsigned char *)malloc(65535U);
    if (!buffer) goto done;

    while (1) {
        struct pollfd fds[2];
        int rc, stopping;
        pthread_mutex_lock(&g_lock);
        stopping = g_stopping;
        pthread_mutex_unlock(&g_lock);
        if (stopping) break;

        fds[0].fd = assoc->control_fd;
        fds[0].events = POLLIN;
        fds[0].revents = 0;
        fds[1].fd = udp;
        fds[1].events = POLLIN;
        fds[1].revents = 0;
        rc = poll(fds, 2, 1000);
        if (rc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (fds[0].revents & (POLLHUP | POLLERR | POLLNVAL)) break;
        if (fds[0].revents & POLLIN) {
            unsigned char byte;
            ssize_t n = recv(assoc->control_fd, &byte, 1, MSG_DONTWAIT);
            if (n == 0 || n > 0) break;
            if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK)
                break;
        }
        if (fds[1].revents & (POLLERR | POLLHUP | POLLNVAL)) break;
        if (fds[1].revents & POLLIN) {
            unsigned int batch;
            for (batch = 0; batch < 32U; batch++) {
                struct sockaddr_storage client;
                socklen_t client_len = sizeof(client);
                ssize_t n = recvfrom(udp, buffer, 65535U, MSG_DONTWAIT,
                                     (struct sockaddr *)&client, &client_len);
                if (n > 0) {
                    (void)dispatch_datagram(assoc, &client, client_len,
                                            buffer, (size_t)n);
                    continue;
                }
                if (n < 0 && errno == EINTR) continue;
                if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
                    break;
                break;
            }
        }
        maybe_send_keepalive();
    }

done:
    free(buffer);
    remove_association(assoc);
    if (udp >= 0) close(udp);
    close(assoc->control_fd);
    free(assoc);
    return NULL;
}

int udpgw_bridge_init(const char *listen_host, unsigned int listen_port,
                      unsigned int udpgw_port)
{
    if (!listen_host || !*listen_host || listen_port == 0 ||
        listen_port > 65535U || udpgw_port > 65535U) {
        errno = EINVAL;
        return -1;
    }

    pthread_mutex_lock(&g_lock);
    snprintf(g_socks_host, sizeof(g_socks_host), "%s", listen_host);
    if (strcmp(g_socks_host, "0.0.0.0") == 0)
        snprintf(g_socks_host, sizeof(g_socks_host), "%s", "127.0.0.1");
    else if (strcmp(g_socks_host, "::") == 0)
        snprintf(g_socks_host, sizeof(g_socks_host), "%s", "::1");
    g_socks_port = (uint16_t)listen_port;
    g_udpgw_port = (uint16_t)udpgw_port;
    g_stopping = 0;
    g_initialized = 1;
    g_gateway_fd = -1;
    g_gateway_generation = 0;
    g_next_conid = 1;
    g_last_keepalive_ms = 0;
    g_reader_count = 0;
    g_assoc_count = 0;
    g_associations = NULL;
    memset(g_flows, 0, sizeof(g_flows));
    pthread_mutex_unlock(&g_lock);
    return 0;
}

/* Duplicate the accepted control socket; the SSH Owner then removes its copy
 * from epoll while this worker owns the UDP ASSOCIATE lifetime. */
int udpgw_bridge_start_association(int control_fd)
{
    bridge_assoc_t *assoc;
    pthread_t thread;
    int duplicate_fd;

    if (control_fd < 0) return -1;
    duplicate_fd = dup(control_fd);
    if (duplicate_fd < 0) return -1;
    set_tcp_nodelay(duplicate_fd);

    assoc = (bridge_assoc_t *)calloc(1, sizeof(*assoc));
    if (!assoc) {
        close(duplicate_fd);
        return -1;
    }
    assoc->control_fd = duplicate_fd;
    assoc->udp_fd = -1;

    pthread_mutex_lock(&g_lock);
    if (!g_initialized || g_stopping || g_udpgw_port == 0 ||
        g_assoc_count >= GW_MAX_ASSOC) {
        pthread_mutex_unlock(&g_lock);
        close(duplicate_fd);
        free(assoc);
        errno = EBUSY;
        return -1;
    }
    assoc->next = g_associations;
    g_associations = assoc;
    g_assoc_count++;
    pthread_mutex_unlock(&g_lock);

    if (start_detached_worker(&thread, association_worker_main, assoc) != 0) {
        remove_association(assoc);
        close(duplicate_fd);
        free(assoc);
        return -1;
    }
    return 0;
}

void udpgw_bridge_stop(void)
{
    bridge_assoc_t *assoc;
    int gateway_fd;

    pthread_mutex_lock(&g_lock);
    if (!g_initialized) {
        pthread_mutex_unlock(&g_lock);
        return;
    }
    g_stopping = 1;
    for (assoc = g_associations; assoc; assoc = assoc->next)
        (void)shutdown(assoc->control_fd, SHUT_RDWR);
    gateway_fd = g_gateway_fd;
    g_gateway_fd = -1;
    pthread_mutex_unlock(&g_lock);

    if (gateway_fd >= 0) (void)shutdown(gateway_fd, SHUT_RDWR);

    pthread_mutex_lock(&g_lock);
    while (g_assoc_count > 0 || g_reader_count > 0)
        pthread_cond_wait(&g_cond, &g_lock);
    memset(g_flows, 0, sizeof(g_flows));
    g_associations = NULL;
    g_initialized = 0;
    pthread_mutex_unlock(&g_lock);
}
