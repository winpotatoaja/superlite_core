#define _POSIX_C_SOURCE 200809L
#include <libssh2.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#define TEST_COUNT 16
#define BASE_PORT 41000

static int g_fragment_sends;
static unsigned int g_send_calls;
static unsigned int g_partial_calls;
static unsigned int g_forced_eagain;
static unsigned int g_ignore_packets;

static void ignore_callback(LIBSSH2_SESSION *session, const char *message,
                            int message_len, void **abstract)
{
    (void)session;
    (void)message;
    (void)message_len;
    (void)abstract;
    g_ignore_packets++;
}

static ssize_t terminal_send(libssh2_socket_t fd, const void *buffer,
                             size_t length, int flags, void **abstract)
{
    (void)fd; (void)buffer; (void)length; (void)flags; (void)abstract;
    errno = EPIPE;
    return -EPIPE;
}

static ssize_t terminal_recv(libssh2_socket_t fd, void *buffer,
                             size_t length, int flags, void **abstract)
{
    (void)fd; (void)buffer; (void)length; (void)flags; (void)abstract;
    errno = ECONNRESET;
    return -ECONNRESET;
}

static ssize_t fragmented_send(libssh2_socket_t fd, const void *buffer,
                               size_t length, int flags, void **abstract)
{
    (void)abstract;
    if(g_fragment_sends) {
        g_send_calls++;
        if((g_send_calls % 4U) == 0U) {
            g_forced_eagain++;
            return -EAGAIN;
        }
        if(length > 5U) {
            length = 5U;
            g_partial_calls++;
        }
    }
    return send((int)fd, buffer, length, flags);
}

static long long monotonic_ms(void)
{
    struct timespec ts;
    if(clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return -1;
    return (long long)ts.tv_sec * 1000LL + ts.tv_nsec / 1000000LL;
}

static void wait_socket(int fd, short events, int timeout_ms)
{
    struct pollfd pfd;
    int rc;
    pfd.fd = fd;
    pfd.events = events;
    pfd.revents = 0;
    do {
        rc = poll(&pfd, 1, timeout_ms);
    } while(rc < 0 && errno == EINTR);
    if(rc < 0) {
        perror("poll");
        exit(1);
    }
}

static int connect_local(unsigned int port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr;
    if(fd < 0) {
        perror("socket");
        exit(1);
    }
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if(connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        perror("connect");
        close(fd);
        exit(1);
    }
    return fd;
}

static void set_nonblocking(int fd)
{
    int flags = fcntl(fd, F_GETFL, 0);
    if(flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) {
        perror("fcntl(O_NONBLOCK)");
        exit(1);
    }
}

static LIBSSH2_SESSION *connect_ssh(unsigned int port, int *fd_out)
{
    int fd = connect_local(port);
    LIBSSH2_SESSION *session = libssh2_session_init();
    if(!session) {
        fprintf(stderr, "CLIENT FAIL: libssh2_session_init\n");
        exit(1);
    }
    if(libssh2_session_handshake(session, (libssh2_socket_t)fd) != 0) {
        char *msg = NULL;
        int len = 0;
        libssh2_session_last_error(session, &msg, &len, 0);
        fprintf(stderr, "CLIENT FAIL: handshake: %.*s\n", len, msg ? msg : "unknown");
        exit(1);
    }
    if(libssh2_userauth_password(session, "pipeline-test", "pipeline-test") != 0) {
        fprintf(stderr, "CLIENT FAIL: password authentication\n");
        exit(1);
    }
    *fd_out = fd;
    return session;
}

static void cleanup_client(LIBSSH2_SESSION *session, int fd)
{
    if(session) {
        int rc = libssh2_session_free(session);
        if(rc != 0)
            fprintf(stderr, "CLIENT: session_free returned %d\n", rc);
    }
    if(fd >= 0)
        close(fd);
}

static int run_reverse(unsigned int port)
{
    int fd = -1;
    LIBSSH2_SESSION *session = connect_ssh(port, &fd);
    LIBSSH2_DIRECT_TCPIP_OPEN *requests[TEST_COUNT] = {0};
    LIBSSH2_CHANNEL *channels[TEST_COUNT] = {0};
    unsigned int completed = 0;
    unsigned int i;
    long long deadline;
    int rc;

    set_nonblocking(fd);
    libssh2_session_set_blocking(session, 0);
    (void)libssh2_session_callback_set2(
        session, LIBSSH2_CALLBACK_SEND,
        (libssh2_cb_generic *)fragmented_send);
    g_fragment_sends = 1;

    for(i = 0; i < TEST_COUNT; i++) {
        rc = libssh2_channel_direct_tcpip_open_start(
            session, "127.0.0.1", (int)(BASE_PORT + i),
            "127.0.0.1", 50000 + (int)i, &requests[i]);
        if(requests[i] == NULL ||
           (rc != 0 && rc != LIBSSH2_ERROR_EAGAIN)) {
            fprintf(stderr, "CLIENT FAIL: OPEN start index=%u rc=%d token=%p\n",
                    i, rc, (void *)requests[i]);
            cleanup_client(session, fd);
            return 1;
        }
    }

    for(i = 0; i < TEST_COUNT; i++) {
        if(libssh2_channel_direct_tcpip_open_is_sent(requests[i])) {
            fprintf(stderr, "CLIENT FAIL: OPEN %u reported SENT before fragmented packet completed\n", i);
            cleanup_client(session, fd);
            return 1;
        }
    }
    fprintf(stderr, "PASS: partially sent and queued OPEN tokens report not-SENT\n");

    /* Hold the first OPEN in a real outbound EAGAIN, then poll a later
     * queued token while the session's OUTBOUND direction is still set. */
    deadline = monotonic_ms() + 3000LL;
    while(g_forced_eagain == 0U && monotonic_ms() < deadline) {
        LIBSSH2_CHANNEL *channel = NULL;
        rc = libssh2_channel_direct_tcpip_open_poll(&requests[0], &channel);
        if(rc != LIBSSH2_ERROR_EAGAIN || channel) {
            fprintf(stderr, "CLIENT FAIL: head OPEN did not remain pending during partial send rc=%d\n", rc);
            cleanup_client(session, fd);
            return 1;
        }
        wait_socket(fd, POLLOUT, 1);
    }
    if(g_forced_eagain == 0U ||
       !libssh2_channel_direct_tcpip_open_is_send_owner(requests[0]) ||
       !(libssh2_session_block_directions(session) & LIBSSH2_SESSION_BLOCK_OUTBOUND)) {
        fprintf(stderr, "CLIENT FAIL: failed to establish blocked head OPEN owner (eagain=%u dirs=%d)\n",
                g_forced_eagain, libssh2_session_block_directions(session));
        cleanup_client(session, fd);
        return 1;
    }

    {
        LIBSSH2_CHANNEL *channel = NULL;
        rc = libssh2_channel_direct_tcpip_open_poll(&requests[1], &channel);
        if(rc != LIBSSH2_ERROR_EAGAIN || channel ||
           !libssh2_channel_direct_tcpip_open_is_waiting_send_turn(requests[1]) ||
           libssh2_channel_direct_tcpip_open_is_send_owner(requests[1]) ||
           !(libssh2_session_block_directions(session) & LIBSSH2_SESSION_BLOCK_OUTBOUND)) {
            fprintf(stderr, "CLIENT FAIL: queued-behind OPEN inherited send ownership rc=%d dirs=%d waiting=%d owner=%d\n",
                    rc, libssh2_session_block_directions(session),
                    libssh2_channel_direct_tcpip_open_is_waiting_send_turn(requests[1]),
                    libssh2_channel_direct_tcpip_open_is_send_owner(requests[1]));
            cleanup_client(session, fd);
            return 1;
        }
    }
    if(libssh2_channel_direct_tcpip_open_cancel_queued(&requests[15]) != 0 ||
       requests[15] != NULL ||
       libssh2_session_pending_direct_tcpip_opens(session) != TEST_COUNT - 1U) {
        fprintf(stderr, "CLIENT FAIL: safe cancellation of unsent queued OPEN failed\n");
        cleanup_client(session, fd);
        return 1;
    }
    if(libssh2_channel_direct_tcpip_open_cancel_queued(&requests[0]) !=
           LIBSSH2_ERROR_EAGAIN || requests[0] == NULL) {
        fprintf(stderr, "CLIENT FAIL: active send owner was incorrectly cancelable\n");
        cleanup_client(session, fd);
        return 1;
    }
    rc = libssh2_channel_direct_tcpip_open_start(
        session, "127.0.0.1", BASE_PORT + 15,
        "127.0.0.1", 50015, &requests[15]);
    if(requests[15] == NULL || rc != 0 ||
       libssh2_session_pending_direct_tcpip_opens(session) != TEST_COUNT) {
        fprintf(stderr, "CLIENT FAIL: could not refill safely canceled OPEN slot rc=%d token=%p pending=%u\n",
                rc, (void *)requests[15],
                libssh2_session_pending_direct_tcpip_opens(session));
        cleanup_client(session, fd);
        return 1;
    }
    fprintf(stderr, "PASS: queued-behind EAGAIN does not own OUTBOUND; only unsent queued token can be canceled\n");

    {
        LIBSSH2_DIRECT_TCPIP_OPEN *ninth = NULL;
        rc = libssh2_channel_direct_tcpip_open_start(
            session, "127.0.0.1", BASE_PORT + TEST_COUNT,
            "127.0.0.1", 50000 + TEST_COUNT, &ninth);
        if(rc != LIBSSH2_ERROR_EAGAIN || ninth != NULL ||
           libssh2_session_pending_direct_tcpip_opens(session) != TEST_COUNT) {
            fprintf(stderr, "CLIENT FAIL: in-flight cap rc=%d token=%p pending=%u\n",
                    rc, (void *)ninth,
                    libssh2_session_pending_direct_tcpip_opens(session));
            cleanup_client(session, fd);
            return 1;
        }
    }
    fprintf(stderr, "PASS: sixteen requests accepted; seventeenth rejected at in-flight cap\n");

    deadline = monotonic_ms() + 15000LL;
    while(completed < TEST_COUNT) {
        int progress = 0;
        for(i = 0; i < TEST_COUNT; i++) {
            if(requests[i]) {
                LIBSSH2_CHANNEL *channel = NULL;
                rc = libssh2_channel_direct_tcpip_open_poll(&requests[i], &channel);
                if(rc == 0 && channel) {
                    channels[i] = channel;
                    completed++;
                    progress = 1;
                    fprintf(stderr, "CLIENT: OPEN completed token=%u (%u/%u)\n",
                            i, completed, TEST_COUNT);
                }
                else if(rc != LIBSSH2_ERROR_EAGAIN) {
                    char *msg = NULL;
                    int len = 0;
                    libssh2_session_last_error(session, &msg, &len, 0);
                    fprintf(stderr, "CLIENT FAIL: OPEN poll index=%u rc=%d %.*s\n",
                            i, rc, len, msg ? msg : "");
                    cleanup_client(session, fd);
                    return 1;
                }
            }
        }
        if(monotonic_ms() > deadline) {
            fprintf(stderr, "CLIENT FAIL: timed out opening all channels (pending=%u)\n",
                    libssh2_session_pending_direct_tcpip_opens(session));
            cleanup_client(session, fd);
            return 1;
        }
        if(!progress)
            wait_socket(fd, POLLIN | POLLOUT, 1);
    }

    g_fragment_sends = 0;
    if(g_partial_calls == 0U || g_forced_eagain == 0U) {
        fprintf(stderr, "CLIENT FAIL: partial-send injection did not run (partial=%u eagain=%u)\n",
                g_partial_calls, g_forced_eagain);
        cleanup_client(session, fd);
        return 1;
    }
    fprintf(stderr, "PASS: partial-send injection (short_writes=%u forced_eagain=%u)\n",
            g_partial_calls, g_forced_eagain);
    if(libssh2_session_pending_direct_tcpip_opens(session) != 0U) {
        fprintf(stderr, "CLIENT FAIL: pending OPEN count not zero after confirmations\n");
        cleanup_client(session, fd);
        return 1;
    }

    libssh2_session_set_blocking(session, 1);
    for(i = 0; i < TEST_COUNT; i++) {
        char token[8];
        int off = 0;
        (void)snprintf(token, sizeof(token), "TOKEN%02u", i);
        while(off < 7) {
            ssize_t n = libssh2_channel_write_ex(channels[i], 0,
                                                  token + off, (size_t)(7 - off));
            if(n <= 0) {
                fprintf(stderr, "CLIENT FAIL: writing token %u: %ld\n", i, (long)n);
                cleanup_client(session, fd);
                return 1;
            }
            off += (int)n;
        }
    }
    for(i = 0; i < TEST_COUNT; i++) {
        char expected[8], received[8] = {0};
        int off = 0;
        (void)snprintf(expected, sizeof(expected), "ACK%04u", i);
        while(off < 7) {
            ssize_t n = libssh2_channel_read_ex(channels[i], 0,
                                                 received + off, (size_t)(7 - off));
            if(n <= 0) {
                fprintf(stderr, "CLIENT FAIL: reading ack %u: %ld\n", i, (long)n);
                cleanup_client(session, fd);
                return 1;
            }
            off += (int)n;
        }
        if(memcmp(expected, received, 7U) != 0) {
            fprintf(stderr, "CLIENT FAIL: confirmation/channel mismatch token=%u expected=%.7s got=%.7s\n",
                    i, expected, received);
            cleanup_client(session, fd);
            return 1;
        }
    }
    fprintf(stderr, "PASS: reversed confirmations mapped to the correct channel IDs (16/16)\n");

    /*
     * Reproduce teardown with a live channel and a second direct-tcpip OPEN
     * whose SSH packet is partially sent. The request owns packet.odata until
     * session_free; freeing it without clearing the pending transport state
     * makes the next channel_free see a pointer mismatch and return EAGAIN
     * forever.
     */
    {
        LIBSSH2_DIRECT_TCPIP_OPEN *partial_open = NULL;
        LIBSSH2_CHANNEL *unused_channel = NULL;
        long long send_deadline = monotonic_ms() + 3000LL;

        libssh2_session_set_blocking(session, 0);
        g_send_calls = 0U;
        g_partial_calls = 0U;
        g_forced_eagain = 0U;
        g_fragment_sends = 1;
        rc = libssh2_channel_direct_tcpip_open_start(
            session, "127.0.0.1", BASE_PORT + TEST_COUNT + 20U,
            "127.0.0.1", 50100, &partial_open);
        if(!partial_open || (rc != 0 && rc != LIBSSH2_ERROR_EAGAIN)) {
            fprintf(stderr, "CLIENT FAIL: teardown partial OPEN start rc=%d token=%p\\n",
                    rc, (void *)partial_open);
            cleanup_client(session, fd);
            return 1;
        }

        while(g_forced_eagain == 0U && monotonic_ms() < send_deadline) {
            rc = libssh2_channel_direct_tcpip_open_poll(
                &partial_open, &unused_channel);
            if(rc != LIBSSH2_ERROR_EAGAIN || unused_channel) {
                fprintf(stderr, "CLIENT FAIL: teardown OPEN did not stay pending during partial send rc=%d\\n",
                        rc);
                cleanup_client(session, fd);
                return 1;
            }
            wait_socket(fd, POLLOUT, 1);
        }
        if(g_forced_eagain == 0U || g_partial_calls == 0U ||
           !libssh2_channel_direct_tcpip_open_is_send_owner(partial_open) ||
           libssh2_channel_direct_tcpip_open_is_sent(partial_open) ||
           libssh2_session_pending_direct_tcpip_opens(session) != 1U) {
            fprintf(stderr, "CLIENT FAIL: failed to establish partial OPEN teardown state (partial=%u eagain=%u)\\n",
                    g_partial_calls, g_forced_eagain);
            cleanup_client(session, fd);
            return 1;
        }
        g_fragment_sends = 0;
        fprintf(stderr, "PASS: established active channels plus a partially sent OPEN before teardown\\n");
    }

    /*
     * Simulate the SSH-Core terminal callbacks after an upstream/modem loss.
     * Leave sixteen confirmed channels active plus the partial OPEN above.
     * session_free must discard the incomplete OPEN packet and release all
     * local channel state without waiting for peer CHANNEL_CLOSE replies.
     */
    (void)shutdown(fd, SHUT_RDWR);
    close(fd);
    fd = -1;
    (void)libssh2_session_callback_set2(
        session, LIBSSH2_CALLBACK_SEND,
        (libssh2_cb_generic *)terminal_send);
    (void)libssh2_session_callback_set2(
        session, LIBSSH2_CALLBACK_RECV,
        (libssh2_cb_generic *)terminal_recv);
    rc = libssh2_session_free(session);
    session = NULL;
    if(rc != 0) {
        fprintf(stderr, "CLIENT FAIL: terminal session_free with active channels and partial OPEN returned %d\n", rc);
        return 1;
    }
    fprintf(stderr, "PASS: terminal transport freed active channels and partial OPEN state\n");
    return 0;
}

static int run_late_abort(unsigned int port)
{
    int fd = -1;
    LIBSSH2_SESSION *session = connect_ssh(port, &fd);
    LIBSSH2_DIRECT_TCPIP_OPEN *request = NULL;
    LIBSSH2_CHANNEL *channel = NULL;
    long long deadline;
    int rc;

    set_nonblocking(fd);
    libssh2_session_set_blocking(session, 0);
    rc = libssh2_channel_direct_tcpip_open_start(
        session, "127.0.0.1", BASE_PORT,
        "127.0.0.1", 50000, &request);
    if(!request || (rc != 0 && rc != LIBSSH2_ERROR_EAGAIN)) {
        fprintf(stderr, "CLIENT FAIL: late-abort OPEN start rc=%d token=%p\n",
                rc, (void *)request);
        cleanup_client(session, fd);
        return 1;
    }

    /* Simulate the SOCKS owner disappearing. The libssh2 request token remains
     * alive until its late confirmation can be consumed safely. */
    fprintf(stderr, "CLIENT: owner aborted; retaining request token for late reply\n");
    deadline = monotonic_ms() + 5000LL;
    while(!channel) {
        rc = libssh2_channel_direct_tcpip_open_poll(&request, &channel);
        if(rc == 0 && channel)
            break;
        if(rc != LIBSSH2_ERROR_EAGAIN) {
            fprintf(stderr, "CLIENT FAIL: late confirmation poll rc=%d\n", rc);
            cleanup_client(session, fd);
            return 1;
        }
        if(monotonic_ms() > deadline) {
            fprintf(stderr, "CLIENT FAIL: late confirmation never arrived\n");
            cleanup_client(session, fd);
            return 1;
        }
        wait_socket(fd, POLLIN | POLLOUT, 5);
    }
    libssh2_session_set_blocking(session, 1);
    (void)libssh2_channel_close(channel);
    (void)libssh2_channel_free(channel);
    if(libssh2_session_pending_direct_tcpip_opens(session) != 0U) {
        fprintf(stderr, "CLIENT FAIL: late-abort request not reaped\n");
        cleanup_client(session, fd);
        return 1;
    }
    fprintf(stderr, "PASS: late confirmation consumed and orphan channel closed\n");
    cleanup_client(session, fd);
    return 0;
}


static int run_packet_pump(unsigned int port)
{
    int fd = -1;
    LIBSSH2_SESSION *session = connect_ssh(port, &fd);
    long long deadline;
    int rc;

    set_nonblocking(fd);
    libssh2_session_set_blocking(session, 0);
    (void)libssh2_session_callback_set2(
        session, LIBSSH2_CALLBACK_IGNORE,
        (libssh2_cb_generic *)ignore_callback);

    /* The server sends a burst of eight SSH_MSG_IGNORE packets before this
     * read. The pump must count rc==0 from _transport_read() as a consumed
     * packet and continue draining the already-buffered control packets. */
    deadline = monotonic_ms() + 3000LL;
    while(monotonic_ms() < deadline) {
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        int poll_rc = poll(&pfd, 1, 20);
        if(poll_rc > 0 && (pfd.revents & POLLIN))
            break;
        if(poll_rc < 0 && errno != EINTR) {
            perror("poll");
            cleanup_client(session, fd);
            return 1;
        }
    }
    if(monotonic_ms() >= deadline) {
        fprintf(stderr, "CLIENT FAIL: no packet-pump test data arrived\n");
        cleanup_client(session, fd);
        return 1;
    }

    {
        const struct timespec settle = { .tv_sec = 0, .tv_nsec = 50000000L };
        (void)nanosleep(&settle, NULL);
    }
    rc = libssh2_session_pump(session);
    if(rc != 1 || g_ignore_packets != 8U) {
        fprintf(stderr, "CLIENT FAIL: packet pump consumed %u/8 IGNORE packets in one call (rc=%d)\n",
                g_ignore_packets, rc);
        cleanup_client(session, fd);
        return 1;
    }
    fprintf(stderr, "PASS: packet pump drained eight zero-return SSH packets in one bounded call\n");
    cleanup_client(session, fd);
    return 0;
}

static int run_active_timeout(unsigned int port)
{
    int fd = -1;
    LIBSSH2_SESSION *session = connect_ssh(port, &fd);
    LIBSSH2_DIRECT_TCPIP_OPEN *request = NULL;
    LIBSSH2_CHANNEL *channel = NULL;
    long long deadline;
    int rc;
    int saw_eagain = 0;

    set_nonblocking(fd);
    libssh2_session_set_blocking(session, 0);
    rc = libssh2_channel_direct_tcpip_open_start(
        session, "127.0.0.1", BASE_PORT,
        "127.0.0.1", 50000, &request);
    if(!request || (rc != 0 && rc != LIBSSH2_ERROR_EAGAIN)) {
        fprintf(stderr, "CLIENT FAIL: timeout OPEN start rc=%d token=%p\n",
                rc, (void *)request);
        cleanup_client(session, fd);
        return 1;
    }

    deadline = monotonic_ms() + 300LL;
    while(monotonic_ms() < deadline) {
        rc = libssh2_channel_direct_tcpip_open_poll(&request, &channel);
        if(rc == 0 || channel) {
            fprintf(stderr, "CLIENT FAIL: server unexpectedly confirmed held OPEN\n");
            cleanup_client(session, fd);
            return 1;
        }
        if(rc != LIBSSH2_ERROR_EAGAIN) {
            fprintf(stderr, "CLIENT FAIL: timeout poll rc=%d\n", rc);
            cleanup_client(session, fd);
            return 1;
        }
        saw_eagain = 1;
        wait_socket(fd, POLLIN | POLLOUT, 2);
    }
    if(!saw_eagain || libssh2_session_pending_direct_tcpip_opens(session) != 1U) {
        fprintf(stderr, "CLIENT FAIL: expected one pending OPEN at timeout boundary\n");
        cleanup_client(session, fd);
        return 1;
    }
    fprintf(stderr, "PASS: active OPEN remained pending until test deadline\n");

    /* Production tears down the SSH session after the active-open deadline.
     * Freeing the session must release the unconfirmed request and channel. */
    rc = libssh2_session_free(session);
    if(rc == LIBSSH2_ERROR_EAGAIN) {
        if(libssh2_session_pending_direct_tcpip_opens(session) != 0U) {
            fprintf(stderr, "CLIENT FAIL: pending OPEN survived first teardown pass\n");
            close(fd);
            return 1;
        }
        deadline = monotonic_ms() + 3000LL;
        while(rc == LIBSSH2_ERROR_EAGAIN && monotonic_ms() < deadline) {
            int directions = libssh2_session_block_directions(session);
            short events = 0;
            if(directions & LIBSSH2_SESSION_BLOCK_INBOUND) events |= POLLIN;
            if(directions & LIBSSH2_SESSION_BLOCK_OUTBOUND) events |= POLLOUT;
            if(events == 0) events = POLLIN | POLLOUT;
            wait_socket(fd, events, 5);
            rc = libssh2_session_free(session);
        }
    }
    session = NULL;
    close(fd);
    if(rc != 0) {
        fprintf(stderr, "CLIENT FAIL: session_free with pending OPEN returned %d\n", rc);
        return 1;
    }
    fprintf(stderr, "PASS: session teardown released unconfirmed OPEN state\n");
    return 0;
}

int main(int argc, char **argv)
{
    unsigned int port;
    int rc;
    if(argc != 3) {
        fprintf(stderr, "usage: %s reverse|late|timeout|pump PORT\n", argv[0]);
        return 2;
    }
    port = (unsigned int)strtoul(argv[2], NULL, 10);
    if(port == 0U || port > 65535U)
        return 2;
    if(libssh2_init(0) != 0) {
        fprintf(stderr, "CLIENT FAIL: libssh2_init\n");
        return 1;
    }
    if(strcmp(argv[1], "reverse") == 0)
        rc = run_reverse(port);
    else if(strcmp(argv[1], "late") == 0)
        rc = run_late_abort(port);
    else if(strcmp(argv[1], "timeout") == 0)
        rc = run_active_timeout(port);
    else if(strcmp(argv[1], "pump") == 0)
        rc = run_packet_pump(port);
    else
        rc = 2;
    libssh2_exit();
    return rc;
}
