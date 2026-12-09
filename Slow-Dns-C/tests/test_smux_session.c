#define _POSIX_C_SOURCE 200809L
#include "smux_session.h"
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define STREAM_COUNT 5u
#define REQUEST_SIZE ((size_t)(1u << 20) + 123u)
#define RESPONSE_SIZE ((size_t)(3u << 19) + 77u)
#define READ_CHUNK 4093u

typedef struct {
    sd_smux_stream *stream;
    const uint8_t *data;
    size_t length;
    size_t stream_index;
    ssize_t result;
    int error;
} writer_job;

typedef struct {
    sd_smux_stream *stream;
    size_t length;
    size_t stream_index;
    size_t already_received;
    int result;
} reader_job;

static int unhex(const char *s, uint8_t out[32]) {
    size_t i;
    if (strlen(s) != 64) return -1;
    for (i = 0; i < 32; ++i) {
        unsigned value;
        if (sscanf(s + 2 * i, "%2x", &value) != 1) return -1;
        out[i] = (uint8_t)value;
    }
    return 0;
}
static uint8_t pattern_byte(size_t i, size_t stream_index) {
    return (uint8_t)((i * 31u + i / 7u + 0x5au + stream_index * 17u) & 0xffu);
}
static void *writer_main(void *arg) {
    writer_job *job = arg;
    errno = 0;
    job->result = sd_smux_stream_write(job->stream, job->data,
                                       job->length, 120000);
    job->error = errno;
    return NULL;
}
static void *reader_main(void *arg) {
    reader_job *job = arg;
    uint8_t buffer[READ_CHUNK];
    size_t received = job->already_received;
    job->result = 0;
    while (received < job->length) {
        ssize_t n = sd_smux_stream_read(job->stream, buffer, sizeof(buffer), 60000);
        size_t j;
        if (n <= 0) {
            fprintf(stderr, "stream %zu response stopped at %zu/%zu: rc=%ld errno=%d\n",
                    job->stream_index, received, job->length, (long)n, errno);
            job->result = -1;
            return NULL;
        }
        for (j = 0; j < (size_t)n; ++j) {
            if (buffer[j] != pattern_byte(received + j, job->stream_index)) {
                fprintf(stderr, "stream %zu response mismatch at byte %zu\n",
                        job->stream_index, received + j);
                job->result = -1;
                return NULL;
            }
        }
        received += (size_t)n;
    }
    if (sd_smux_stream_read(job->stream, buffer, sizeof(buffer), 30000) != 0) {
        fprintf(stderr, "stream %zu did not deliver EOF\\n", job->stream_index);
        job->result = -1;
    } else if (sd_smux_stream_close(job->stream) != 0) {
        fprintf(stderr, "stream %zu close failed: errno=%d\\n",
                job->stream_index, errno);
        job->result = -1;
    }
    return NULL;
}
static void sleep_millis(long ms) {
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (ms % 1000) * 1000000L;
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) { }
}

int main(int argc, char **argv) {
    static const uint8_t server_message_2[] = "server-even-stream-2";
    static const uint8_t client_ack_2[] = "client-even-ack-2";
    static const uint8_t server_message_4[] = "server-even-stream-4";
    static const uint8_t client_ack_4[] = "client-even-ack-4";
    const uint8_t *server_messages[2] = {server_message_2, server_message_4};
    const size_t server_message_lengths[2] = {
        sizeof(server_message_2) - 1u, sizeof(server_message_4) - 1u
    };
    const uint8_t *client_acks[2] = {client_ack_2, client_ack_4};
    const size_t client_ack_lengths[2] = {
        sizeof(client_ack_2) - 1u, sizeof(client_ack_4) - 1u
    };
    uint8_t pubkey[32], buffer[128];
    uint8_t *requests[STREAM_COUNT];
    sd_smux_stream *streams[STREAM_COUNT];
    sd_smux_stream *server_stream;
    sd_smux_session *session;
    pthread_t writers[STREAM_COUNT], readers[STREAM_COUNT];
    writer_job write_jobs[STREAM_COUNT];
    reader_job read_jobs[STREAM_COUNT];
    size_t i, received = 0;
    ssize_t n;

    assert(argc == 3);
    assert(unhex(argv[2], pubkey) == 0);
    session = sd_smux_session_open(argv[1], "ns-ten.duduls.my.id",
                                   pubkey, 0x12345678u);
    assert(session != NULL);
    assert(sd_smux_session_conv(session) == 0x12345678u);
    errno = 0;
    assert(sd_smux_session_accept_stream(session, 0) == NULL);
    assert(errno == EAGAIN);

    /* Exercise the client's 10-second NOP keepalive while no streams exist. */
    sleep_millis(10500);

    for (i = 0; i < STREAM_COUNT; ++i) {
        size_t j;
        streams[i] = sd_smux_session_open_stream_ex(session);
        assert(streams[i] != NULL);
        assert(sd_smux_stream_id(streams[i]) == (uint32_t)(1u + 2u * i));
        requests[i] = malloc(REQUEST_SIZE);
        assert(requests[i] != NULL);
        for (j = 0; j < REQUEST_SIZE; ++j)
            requests[i][j] = pattern_byte(j, i);
    }

    /*
     * The server opens SID 2 and SID 4. Both SYNs may be queued before Accept,
     * so the C API must return them in increasing server stream-ID order.
     */
    sleep_millis(50);
    for (i = 0; i < 2; ++i) {
        server_stream = sd_smux_session_accept_stream(session, 30000);
        assert(server_stream != NULL);
        assert(sd_smux_stream_id(server_stream) == (uint32_t)(2u + 2u * i));
        received = 0;
        while (received < server_message_lengths[i]) {
            n = sd_smux_stream_read(server_stream, buffer, sizeof(buffer), 30000);
            assert(n > 0);
            assert(received + (size_t)n <= server_message_lengths[i]);
            assert(memcmp(buffer, server_messages[i] + received, (size_t)n) == 0);
            received += (size_t)n;
        }
        assert(sd_smux_stream_read(server_stream, buffer, sizeof(buffer), 30000) == 0);
        assert(sd_smux_stream_write(server_stream, client_acks[i],
                                    client_ack_lengths[i], 30000) ==
               (ssize_t)client_ack_lengths[i]);
        assert(sd_smux_stream_close_write(server_stream) == 0);
        assert(sd_smux_stream_close(server_stream) == 0);
    }

    /* Three independent writers fill their own windows concurrently. */
    for (i = 0; i < STREAM_COUNT; ++i) {
        write_jobs[i].stream = streams[i];
        write_jobs[i].data = requests[i];
        write_jobs[i].length = REQUEST_SIZE;
        write_jobs[i].stream_index = i;
        write_jobs[i].result = -1;
        write_jobs[i].error = 0;
        assert(pthread_create(&writers[i], NULL, writer_main, &write_jobs[i]) == 0);
    }

    /*
     * CloseWrite races with all five large writes. Each FIN must remain behind
     * every PSH on its own stream, while other streams continue making progress.
     */
    sleep_millis(50);
    for (i = 0; i < STREAM_COUNT; ++i) {
        int rc = sd_smux_stream_close_write(streams[i]);
        int saved = errno;
        assert(pthread_join(writers[i], NULL) == 0);
        if (rc != 0 || write_jobs[i].result != (ssize_t)REQUEST_SIZE) {
            fprintf(stderr,
                    "stream %zu TX failed: close=%d errno=%d write=%ld write_errno=%d\n",
                    i, rc, saved, (long)write_jobs[i].result, write_jobs[i].error);
            sd_smux_session_close(session);
            for (i = 0; i < STREAM_COUNT; ++i) free(requests[i]);
            return 1;
        }
    }

    /*
     * The peer sends 7.5 MiB in total. Prime every stream with one byte so the
     * sender learns the 1 MiB window, then pause consumers while five streams
     * compete for the shared 4 MiB receive budget.
     */
    for (i = 0; i < STREAM_COUNT; ++i) {
        uint8_t first_byte = 0;
        assert(sd_smux_stream_read(streams[i], &first_byte, 1, 30000) == 1);
        assert(first_byte == pattern_byte(0, i));
    }
    sleep_millis(1500);
    for (i = 0; i < STREAM_COUNT; ++i) {
        read_jobs[i].stream = streams[i];
        read_jobs[i].length = RESPONSE_SIZE;
        read_jobs[i].stream_index = i;
        read_jobs[i].already_received = 1;
        read_jobs[i].result = -1;
        assert(pthread_create(&readers[i], NULL, reader_main, &read_jobs[i]) == 0);
    }
    for (i = 0; i < STREAM_COUNT; ++i) {
        assert(pthread_join(readers[i], NULL) == 0);
        assert(read_jobs[i].result == 0);
    }

    sd_smux_session_close(session);
    for (i = 0; i < STREAM_COUNT; ++i) free(requests[i]);
    puts("smux v2 multi-stream IDs, shared receive budget, flow-control and C/Go interop: PASS");
    return 0;
}
