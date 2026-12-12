#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define RELAY_SIZE 65536U

static volatile sig_atomic_t stopping;

static void handle_signal(int signo)
{
    (void)signo;
    stopping = 1;
}

static int parse_port(const char *text, unsigned short *port)
{
    char *end = NULL;
    long value;

    errno = 0;
    value = strtol(text, &end, 10);
    if (errno || !end || *end || value < 1 || value > 65535)
        return -1;
    *port = (unsigned short)value;
    return 0;
}

static int connect_loopback(unsigned short port)
{
    struct sockaddr_in address;
    int fd = socket(AF_INET, SOCK_STREAM, 0);

    if (fd < 0)
        return -1;

    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons(port);

    if (connect(fd, (struct sockaddr *)&address, sizeof(address)) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int read_full(int fd, void *buffer, size_t length)
{
    unsigned char *p = buffer;
    size_t done = 0;

    while (done < length) {
        ssize_t n = recv(fd, p + done, length - done, 0);
        if (n > 0) {
            done += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR)
            continue;
        return -1;
    }
    return 0;
}

static int write_full(int fd, const void *buffer, size_t length)
{
    const unsigned char *p = buffer;
    size_t done = 0;

    while (done < length) {
        ssize_t n = send(fd, p + done, length - done, 0);
        if (n > 0) {
            done += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR)
            continue;
        return -1;
    }
    return 0;
}

/* Open a SOCKS5 TCP CONNECT stream to the UDPGW listener on the SSH server. */
static int open_udpgw_stream(unsigned short socks_port,
                             unsigned short remote_port)
{
    unsigned char greeting[] = { 5, 1, 0 };
    unsigned char greeting_reply[2];
    unsigned char request[] = {
        5, 1, 0, 1, 127, 0, 0, 1,
        (unsigned char)(remote_port >> 8),
        (unsigned char)(remote_port & 0xff)
    };
    unsigned char reply[4];
    unsigned char address_tail[258];
    size_t tail_length = 0;
    int fd = connect_loopback(socks_port);

    if (fd < 0)
        return -1;

    if (write_full(fd, greeting, sizeof(greeting)) < 0 ||
        read_full(fd, greeting_reply, sizeof(greeting_reply)) < 0 ||
        greeting_reply[0] != 5 || greeting_reply[1] != 0 ||
        write_full(fd, request, sizeof(request)) < 0 ||
        read_full(fd, reply, sizeof(reply)) < 0 ||
        reply[0] != 5 || reply[1] != 0) {
        close(fd);
        errno = ECONNREFUSED;
        return -1;
    }

    switch (reply[3]) {
    case 1:
        tail_length = 6;
        break;
    case 4:
        tail_length = 18;
        break;
    case 3:
        if (read_full(fd, address_tail, 1) < 0) {
            close(fd);
            return -1;
        }
        tail_length = (size_t)address_tail[0] + 2U;
        break;
    default:
        close(fd);
        errno = EPROTO;
        return -1;
    }

    if (read_full(fd, address_tail, tail_length) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int set_nonblock(int fd)
{
    int flags = fcntl(fd, F_GETFL, 0);
    return flags < 0 ? -1 : fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

static int relay_streams(int client_fd, int socks_fd)
{
    unsigned char to_socks[RELAY_SIZE];
    unsigned char to_client[RELAY_SIZE];
    size_t to_socks_len = 0;
    size_t to_client_len = 0;
    int client_eof = 0;
    int socks_eof = 0;
    int client_write_closed = 0;
    int socks_write_closed = 0;

    if (set_nonblock(client_fd) < 0 || set_nonblock(socks_fd) < 0)
        return -1;

    while (!stopping) {
        struct pollfd fds[2];

        fds[0].fd = client_fd;
        fds[0].events = 0;
        if (!client_eof && to_client_len < sizeof(to_client))
            fds[0].events |= POLLIN;
        if (to_client_len > 0)
            fds[0].events |= POLLOUT;

        fds[1].fd = socks_fd;
        fds[1].events = 0;
        if (!socks_eof && to_socks_len < sizeof(to_socks))
            fds[1].events |= POLLIN;
        if (to_socks_len > 0)
            fds[1].events |= POLLOUT;

        if (poll(fds, 2, -1) < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }

        if (fds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
            if (!client_eof && to_socks_len < sizeof(to_socks)) {
                ssize_t n = recv(client_fd, to_socks + to_socks_len,
                                 sizeof(to_socks) - to_socks_len, 0);
                if (n > 0)
                    to_socks_len += (size_t)n;
                else if (n == 0)
                    client_eof = 1;
                else if (errno != EINTR && errno != EAGAIN &&
                         errno != EWOULDBLOCK)
                    return -1;
            }
        }

        if (fds[1].revents & (POLLIN | POLLHUP | POLLERR)) {
            if (!socks_eof && to_client_len < sizeof(to_client)) {
                ssize_t n = recv(socks_fd, to_client + to_client_len,
                                 sizeof(to_client) - to_client_len, 0);
                if (n > 0)
                    to_client_len += (size_t)n;
                else if (n == 0)
                    socks_eof = 1;
                else if (errno != EINTR && errno != EAGAIN &&
                         errno != EWOULDBLOCK)
                    return -1;
            }
        }

        if ((fds[1].revents & POLLOUT) && to_socks_len > 0) {
            ssize_t n = send(socks_fd, to_socks, to_socks_len, 0);
            if (n > 0) {
                to_socks_len -= (size_t)n;
                memmove(to_socks, to_socks + n, to_socks_len);
            } else if (n < 0 && errno != EINTR && errno != EAGAIN &&
                       errno != EWOULDBLOCK) {
                return -1;
            }
        }

        if ((fds[0].revents & POLLOUT) && to_client_len > 0) {
            ssize_t n = send(client_fd, to_client, to_client_len, 0);
            if (n > 0) {
                to_client_len -= (size_t)n;
                memmove(to_client, to_client + n, to_client_len);
            } else if (n < 0 && errno != EINTR && errno != EAGAIN &&
                       errno != EWOULDBLOCK) {
                return -1;
            }
        }

        if (client_eof && to_socks_len == 0 && !socks_write_closed) {
            shutdown(socks_fd, SHUT_WR);
            socks_write_closed = 1;
        }
        if (socks_eof && to_client_len == 0 && !client_write_closed) {
            shutdown(client_fd, SHUT_WR);
            client_write_closed = 1;
        }

        if (client_eof && socks_eof &&
            to_socks_len == 0 && to_client_len == 0)
            break;
    }
    return 0;
}

int main(int argc, char **argv)
{
    struct sockaddr_in address;
    unsigned short listen_port, socks_port, remote_port;
    int listener;

    if (argc != 4 ||
        parse_port(argv[1], &listen_port) < 0 ||
        parse_port(argv[2], &socks_port) < 0 ||
        parse_port(argv[3], &remote_port) < 0) {
        fprintf(stderr, "Usage: %s <listen-port> <socks5-port> <remote-udpgw-port>\n",
                argv[0]);
        return 2;
    }

    signal(SIGPIPE, SIG_IGN);
    signal(SIGINT, handle_signal);
    signal(SIGTERM, handle_signal);

    listener = socket(AF_INET, SOCK_STREAM, 0);
    if (listener < 0) {
        perror("socket");
        return 1;
    }

    {
        int one = 1;
        setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    }

    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons(listen_port);

    if (bind(listener, (struct sockaddr *)&address, sizeof(address)) < 0 ||
        listen(listener, 4) < 0) {
        perror("bind/listen");
        close(listener);
        return 1;
    }

    fprintf(stderr,
            "UDPGW bridge listening on 127.0.0.1:%u -> SOCKS5 127.0.0.1:%u -> 127.0.0.1:%u\n",
            (unsigned)listen_port, (unsigned)socks_port, (unsigned)remote_port);

    while (!stopping) {
        int client_fd = accept(listener, NULL, NULL);
        int socks_fd;

        if (client_fd < 0) {
            if (errno == EINTR)
                continue;
            if (stopping)
                break;
            perror("accept");
            continue;
        }

        socks_fd = open_udpgw_stream(socks_port, remote_port);
        if (socks_fd < 0) {
            fprintf(stderr, "Could not open SSH SOCKS5 stream to UDPGW: %s\n",
                    strerror(errno));
            close(client_fd);
            continue;
        }

        fprintf(stderr, "UDPGW TCP stream connected\n");
        if (relay_streams(client_fd, socks_fd) < 0 && !stopping)
            fprintf(stderr, "UDPGW stream closed: %s\n", strerror(errno));
        close(socks_fd);
        close(client_fd);
    }

    close(listener);
    return 0;
}
