#define _POSIX_C_SOURCE 200809L
#include <libssh/libssh.h>
#include <libssh/server.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define TEST_COUNT 16
#define ECHO_CHANNEL_MAX 64U
#define BASE_PORT 41000

static void fail(const char *what, ssh_session session)
{
    fprintf(stderr, "SERVER FAIL: %s%s%s\n", what,
            session ? ": " : "", session ? ssh_get_error(session) : "");
    exit(1);
}

static void sleep_ms(unsigned int ms)
{
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000U);
    ts.tv_nsec = (long)(ms % 1000U) * 1000000L;
    while(nanosleep(&ts, &ts) < 0 && errno == EINTR) {}
}

static void authenticate(ssh_session session)
{
    int authenticated = 0;
    ssh_set_auth_methods(session, SSH_AUTH_METHOD_PASSWORD);

    while(!authenticated) {
        ssh_message msg = ssh_message_get(session);
        int type, subtype;
        if(!msg)
            fail("waiting for authentication message", session);
        type = ssh_message_type(msg);
        subtype = ssh_message_subtype(msg);
        if(type == SSH_REQUEST_SERVICE) {
            if(ssh_message_service_reply_success(msg) != SSH_OK) {
                ssh_message_free(msg);
                fail("replying to service request", session);
            }
        }
        else if(type == SSH_REQUEST_AUTH && subtype == SSH_AUTH_METHOD_PASSWORD) {
            const char *user = ssh_message_auth_user(msg);
            const char *pass = ssh_message_auth_password(msg);
            if(user && pass && strcmp(user, "pipeline-test") == 0 &&
               strcmp(pass, "pipeline-test") == 0) {
                if(ssh_message_auth_reply_success(msg, 0) != SSH_OK) {
                    ssh_message_free(msg);
                    fail("accepting test authentication", session);
                }
                authenticated = 1;
            }
            else {
                (void)ssh_message_auth_set_methods(msg, SSH_AUTH_METHOD_PASSWORD);
                (void)ssh_message_reply_default(msg);
            }
        }
        else {
            (void)ssh_message_reply_default(msg);
        }
        ssh_message_free(msg);
    }
    fprintf(stderr, "SERVER: test client authenticated\n");
}

static int run_echo_server(ssh_session session, int hold_non_dns, int hold_all)
{
    ssh_message held[TEST_COUNT] = {0};
    ssh_channel channels[ECHO_CHANNEL_MAX] = {0};
    unsigned int held_count = 0U;
    unsigned int channel_count = 0U;

    ssh_set_blocking(session, 0);
    while(ssh_is_connected(session)) {
        ssh_message msg = ssh_message_get(session);
        while(msg) {
            int type = ssh_message_type(msg);
            int subtype = ssh_message_subtype(msg);
            if(type == SSH_REQUEST_CHANNEL_OPEN &&
               subtype == SSH_CHANNEL_DIRECT_TCPIP) {
                int destination_port =
                    ssh_message_channel_request_open_destination_port(msg);
                if((hold_all || (hold_non_dns && destination_port != 53)) &&
                   held_count < TEST_COUNT) {
                    held[held_count++] = msg;
                    msg = NULL;
                    if(hold_all) {
                        fprintf(stderr, "SERVER: holding OPEN #%u port=%d\n",
                                held_count, destination_port);
                    } else {
                        fprintf(stderr, "SERVER: holding non-DNS OPEN #%u port=%d\n",
                                held_count, destination_port);
                    }
                }
                else if(channel_count < ECHO_CHANNEL_MAX) {
                    channels[channel_count] =
                        ssh_message_channel_request_open_reply_accept(msg);
                    if(!channels[channel_count])
                        fail("accepting loopback direct-tcpip channel", session);
                    fprintf(stderr, "SERVER: accepted direct-tcpip port=%d\n",
                            destination_port);
                    channel_count++;
                }
                else {
                    (void)ssh_message_reply_default(msg);
                }
            }
            else {
                (void)ssh_message_reply_default(msg);
            }
            if(msg)
                ssh_message_free(msg);
            msg = ssh_message_get(session);
        }

        for(unsigned int i = 0U; i < channel_count; i++) {
            ssh_channel channel = channels[i];
            if(!channel)
                continue;
            for(;;) {
                char buffer[4096];
                int n = ssh_channel_read_nonblocking(
                    channel, buffer, sizeof(buffer), 0);
                if(n <= 0)
                    break;
                ssh_set_blocking(session, 1);
                int sent = 0;
                int failed = 0;
                while(sent < n) {
                    int w = ssh_channel_write(
                        channel, buffer + sent, (uint32_t)(n - sent));
                    if(w <= 0) {
                        failed = 1;
                        break;
                    }
                    sent += w;
                }
                ssh_set_blocking(session, 0);
                if(failed) {
                    fprintf(stderr, "SERVER: echo write failed for channel %u\n", i);
                    break;
                }
            }
            /* A nonblocking read with no payload is not EOF. Keep idle
             * accepted channels alive until the SSH session is torn down. */
        }
        sleep_ms(1U);
    }

    for(unsigned int i = 0U; i < held_count; i++)
        if(held[i])
            ssh_message_free(held[i]);
    for(unsigned int i = 0U; i < channel_count; i++)
        if(channels[i])
            ssh_channel_free(channels[i]);
    return 0;
}

int main(int argc, char **argv)
{
    ssh_bind bind = NULL;
    ssh_session session = NULL;
    ssh_message pending[TEST_COUNT] = {0};
    ssh_channel channels[TEST_COUNT] = {0};
    unsigned int port;
    const char *mode, *hostkey;
    unsigned int expected = 0;
    unsigned int received = 0;
    unsigned int i;
    int rc = 1;
    int verbosity = SSH_LOG_NOLOG;

    if(argc != 4) {
        fprintf(stderr, "usage: %s PORT reverse|late|hold|echo|dns-reserve|orphan-hold|pump HOSTKEY\n", argv[0]);
        return 2;
    }
    port = (unsigned int)strtoul(argv[1], NULL, 10);
    mode = argv[2];
    hostkey = argv[3];
    if(port == 0U || port > 65535U ||
       (strcmp(mode, "reverse") != 0 && strcmp(mode, "late") != 0 &&
        strcmp(mode, "hold") != 0 && strcmp(mode, "echo") != 0 &&
        strcmp(mode, "dns-reserve") != 0 &&
        strcmp(mode, "orphan-hold") != 0 &&
        strcmp(mode, "pump") != 0))
        return 2;

    if(ssh_init() != SSH_OK)
        fail("ssh_init", NULL);
    bind = ssh_bind_new();
    session = ssh_new();
    if(!bind || !session)
        fail("allocating server", session);
    if(ssh_bind_options_set(bind, SSH_BIND_OPTIONS_BINDADDR, "127.0.0.1") != SSH_OK ||
       ssh_bind_options_set(bind, SSH_BIND_OPTIONS_BINDPORT, &port) != SSH_OK ||
       ssh_bind_options_set(bind, SSH_BIND_OPTIONS_HOSTKEY, hostkey) != SSH_OK ||
       ssh_bind_options_set(bind, SSH_BIND_OPTIONS_LOG_VERBOSITY, &verbosity) != SSH_OK)
        fail("configuring server bind", NULL);
    if(ssh_bind_listen(bind) != SSH_OK)
        fail("listen", NULL);
    fprintf(stderr, "SERVER: listening on 127.0.0.1:%u (%s)\n", port, mode);
    if(ssh_bind_accept(bind, session) != SSH_OK)
        fail("accept", session);
    if(ssh_handle_key_exchange(session) != SSH_OK)
        fail("key exchange", session);
    authenticate(session);

    if(strcmp(mode, "pump") == 0) {
        for(unsigned int pump_index = 0U; pump_index < 8U; pump_index++) {
            if(ssh_send_ignore(session, "session-pump-test") != SSH_OK)
                fail("sending session packet-pump test packet", session);
        }
        sleep_ms(500U);
        rc = 0;
        goto cleanup;
    }

    if(strcmp(mode, "echo") == 0 || strcmp(mode, "dns-reserve") == 0 ||
       strcmp(mode, "orphan-hold") == 0) {
        rc = run_echo_server(session,
                             strcmp(mode, "dns-reserve") == 0,
                             strcmp(mode, "orphan-hold") == 0);
        goto cleanup;
    }

    expected = strcmp(mode, "reverse") == 0 ? TEST_COUNT : 1U;
    while(received < expected) {
        ssh_message msg = ssh_message_get(session);
        int type, subtype, destination_port, index;
        if(!msg)
            fail("waiting for channel-open request", session);
        type = ssh_message_type(msg);
        subtype = ssh_message_subtype(msg);
        if(type == SSH_REQUEST_CHANNEL_OPEN && subtype == SSH_CHANNEL_DIRECT_TCPIP) {
            destination_port = ssh_message_channel_request_open_destination_port(msg);
            index = destination_port - BASE_PORT;
            if(index < 0 || index >= (int)expected || pending[index] != NULL) {
                ssh_message_free(msg);
                fail("unexpected/duplicate direct-tcpip destination port", session);
            }
            pending[index] = msg;
            received++;
            fprintf(stderr, "SERVER: queued OPEN index=%d (%u/%u)\n",
                    index, received, expected);
        }
        else {
            (void)ssh_message_reply_default(msg);
            ssh_message_free(msg);
        }
    }

    if(strcmp(mode, "hold") == 0) {
        fprintf(stderr, "SERVER: withholding OPEN confirmation for teardown test\n");
        sleep_ms(1000U);
        ssh_message_free(pending[0]);
        pending[0] = NULL;
        rc = 0;
        goto cleanup;
    }

    if(strcmp(mode, "late") == 0) {
        fprintf(stderr, "SERVER: delaying confirmation to simulate late OPEN\n");
        sleep_ms(350U);
        channels[0] = ssh_message_channel_request_open_reply_accept(pending[0]);
        if(!channels[0])
            fail("late OPEN confirmation", session);
        ssh_message_free(pending[0]);
        pending[0] = NULL;
        fprintf(stderr, "SERVER: sent late confirmation index=0\n");
        sleep_ms(350U);
        rc = 0;
        goto cleanup;
    }

    /* Retain all requests and confirm them in reverse arrival order. */
    for(i = TEST_COUNT; i > 0U; i--) {
        unsigned int index = i - 1U;
        channels[index] = ssh_message_channel_request_open_reply_accept(pending[index]);
        if(!channels[index])
            fail("accepting delayed OPEN confirmation", session);
        ssh_message_free(pending[index]);
        pending[index] = NULL;
        fprintf(stderr, "SERVER: confirmation sent index=%u rank=%u\n",
                index, TEST_COUNT - index);
    }

    /* Verify the request-to-channel association using unique payloads. */
    ssh_set_blocking(session, 0);
    {
        char received_data[TEST_COUNT][8] = {{0}};
        size_t offsets[TEST_COUNT] = {0};
        unsigned int completed = 0;
        long long deadline_ms;
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        deadline_ms = (long long)now.tv_sec * 1000LL + now.tv_nsec / 1000000LL + 10000LL;

        while(completed < TEST_COUNT) {
            for(i = 0; i < TEST_COUNT; i++) {
                if(offsets[i] < 7U) {
                    int n = ssh_channel_read_nonblocking(
                        channels[i], received_data[i] + offsets[i],
                        (uint32_t)(7U - offsets[i]), 0);
                    if(n > 0) {
                        offsets[i] += (size_t)n;
                        if(offsets[i] == 7U)
                            completed++;
                    }
                    else if(n == SSH_ERROR && ssh_channel_is_closed(channels[i])) {
                        fail("channel closed before mapping payload", session);
                    }
                }
            }
            clock_gettime(CLOCK_MONOTONIC, &now);
            if((long long)now.tv_sec * 1000LL + now.tv_nsec / 1000000LL > deadline_ms)
                fail("timed out receiving mapping payloads", session);
            if(completed < TEST_COUNT)
                sleep_ms(1U);
        }

        ssh_set_blocking(session, 1);
        for(i = 0; i < TEST_COUNT; i++) {
            char expected_token[8];
            char ack[8];
            int off = 0;
            int n;
            (void)snprintf(expected_token, sizeof(expected_token), "TOKEN%02u", i);
            if(memcmp(received_data[i], expected_token, 7U) != 0) {
                fprintf(stderr, "SERVER FAIL: channel index=%u expected %.7s got %.7s\n",
                        i, expected_token, received_data[i]);
                fail("OPEN confirmation mapped to wrong channel", session);
            }
            (void)snprintf(ack, sizeof(ack), "ACK%04u", i);
            while(off < 7) {
                n = ssh_channel_write(channels[i], ack + off, (uint32_t)(7 - off));
                if(n <= 0)
                    fail("sending channel mapping acknowledgement", session);
                off += n;
            }
        }
    }

    fprintf(stderr, "PASS: server observed all sixteen tokens on their matching OPEN channels\n");
    /* Keep the peer alive for the client's partial-OPEN teardown scenario. */
    sleep_ms(1500U);
    rc = 0;

cleanup:
    for(i = 0; i < TEST_COUNT; i++) {
        if(pending[i])
            ssh_message_free(pending[i]);
        if(channels[i])
            ssh_channel_free(channels[i]);
    }
    if(session) {
        ssh_disconnect(session);
        ssh_free(session);
    }
    if(bind)
        ssh_bind_free(bind);
    ssh_finalize();
    return rc;
}
