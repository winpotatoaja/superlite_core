#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define UDPC_ECHO_BUFFER_SIZE 8192u

static int parse_port(const char *text, uint16_t *port)
{
    char *end = NULL;
    unsigned long value;

    if (text == NULL || text[0] == '\0' || port == NULL)
        return -1;
    errno = 0;
    value = strtoul(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0' ||
        value == 0 || value > UINT16_MAX)
        return -1;
    *port = (uint16_t)value;
    return 0;
}

int main(void)
{
    const char *bind_text = getenv("UDPC_ECHO_BIND_ADDR");
    const char *allowed_text = getenv("UDPC_ECHO_ALLOWED_SOURCE");
    const char *port_text = getenv("UDPC_ECHO_PORT");
    struct sockaddr_in bind_addr;
    struct sockaddr_in allowed_addr;
    struct sockaddr_in peer_addr;
    socklen_t peer_len;
    uint8_t buffer[UDPC_ECHO_BUFFER_SIZE];
    uint16_t port = 2444u;
    char peer_text[INET_ADDRSTRLEN];
    int fd;
    int reuse = 1;

    if (bind_text == NULL || bind_text[0] == '\0')
        bind_text = "0.0.0.0";
    if (allowed_text == NULL || allowed_text[0] == '\0') {
        fprintf(stderr,
                "FAIL: UDPC_ECHO_ALLOWED_SOURCE is required; do not expose an unrestricted UDP echo service\n");
        return 2;
    }
    if (port_text != NULL && port_text[0] != '\0' &&
        parse_port(port_text, &port) != 0) {
        fprintf(stderr, "FAIL: UDPC_ECHO_PORT must be between 1 and 65535\n");
        return 2;
    }

    memset(&bind_addr, 0, sizeof(bind_addr));
    memset(&allowed_addr, 0, sizeof(allowed_addr));
    bind_addr.sin_family = AF_INET;
    bind_addr.sin_port = htons(port);
    allowed_addr.sin_family = AF_INET;

    if (inet_pton(AF_INET, bind_text, &bind_addr.sin_addr) != 1) {
        fprintf(stderr, "FAIL: UDPC_ECHO_BIND_ADDR must be an IPv4 address\n");
        return 2;
    }
    if (inet_pton(AF_INET, allowed_text, &allowed_addr.sin_addr) != 1) {
        fprintf(stderr, "FAIL: UDPC_ECHO_ALLOWED_SOURCE must be an IPv4 address\n");
        return 2;
    }

    fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (fd < 0) {
        fprintf(stderr, "FAIL: create UDP socket: %s\n", strerror(errno));
        return 1;
    }
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) != 0) {
        fprintf(stderr, "FAIL: set SO_REUSEADDR: %s\n", strerror(errno));
        close(fd);
        return 1;
    }
    if (bind(fd, (struct sockaddr *)&bind_addr, sizeof(bind_addr)) != 0) {
        fprintf(stderr, "FAIL: bind UDP echo socket: %s\n", strerror(errno));
        close(fd);
        return 1;
    }

    if (inet_ntop(AF_INET, &allowed_addr.sin_addr, peer_text,
                  sizeof(peer_text)) == NULL)
        (void)snprintf(peer_text, sizeof(peer_text), "%s", allowed_text);
    printf("READY: raw UDP echo bound to %s:%u; allowed source=%s; max_buffer=%u\n",
           bind_text, (unsigned int)port, peer_text,
           (unsigned int)sizeof(buffer));
    fflush(stdout);

    for (;;) {
        ssize_t received;
        ssize_t sent;

        peer_len = sizeof(peer_addr);
        received = recvfrom(fd, buffer, sizeof(buffer), 0,
                            (struct sockaddr *)&peer_addr, &peer_len);
        if (received < 0) {
            if (errno == EINTR)
                continue;
            fprintf(stderr, "FAIL: receive UDP datagram: %s\n", strerror(errno));
            close(fd);
            return 1;
        }

        /* Echo only packets from the configured Hysteria server address. */
        if (peer_addr.sin_family != AF_INET ||
            peer_addr.sin_addr.s_addr != allowed_addr.sin_addr.s_addr)
            continue;

        sent = sendto(fd, buffer, (size_t)received, 0,
                      (struct sockaddr *)&peer_addr, peer_len);
        if (sent < 0 || sent != received) {
            fprintf(stderr, "FAIL: echo UDP datagram: %s\n",
                    sent < 0 ? strerror(errno) : "short send");
            close(fd);
            return 1;
        }

        if (inet_ntop(AF_INET, &peer_addr.sin_addr, peer_text,
                      sizeof(peer_text)) == NULL)
            (void)snprintf(peer_text, sizeof(peer_text), "unknown");
        printf("ECHO: payload_bytes=%lu peer=%s:%u\n",
               (unsigned long)received, peer_text,
               (unsigned int)ntohs(peer_addr.sin_port));
        fflush(stdout);
    }
}
