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

#define TRANSFER_SIZE ((size_t)(1u << 20) + 123u)
#define READ_CHUNK 4093u

typedef struct {
    sd_smux_session *session;
    const uint8_t *data;
    size_t length;
    atomic_int entered;
    ssize_t result;
    int error;
} writer_job;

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

static uint8_t pattern_byte(size_t i) {
    return (uint8_t)((i * 31u + i / 7u + 0x5au) & 0xffu);
}

static void *writer_main(void *arg) {
    writer_job *job = arg;
    atomic_store(&job->entered, 1);
    errno = 0;
    job->result = sd_smux_session_write(job->session, job->data,
                                        job->length, 120000);
    job->error = errno;
    return NULL;
}

static void sleep_millis(long ms) {
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (ms % 1000) * 1000000L;
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) { }
}

int main(int argc, char **argv) {
    uint8_t pubkey[32], buffer[READ_CHUNK];
    uint8_t *request;
    sd_smux_session *session;
    pthread_t writer;
    writer_job job;
    size_t i, received = 0;
    ssize_t n;

    assert(argc == 3);
    assert(unhex(argv[2], pubkey) == 0);
    request = malloc(TRANSFER_SIZE);
    assert(request != NULL);
    for (i = 0; i < TRANSFER_SIZE; ++i) request[i] = pattern_byte(i);

    session = sd_smux_session_open(argv[1], "ns-ten.duduls.my.id",
                                   pubkey, 0x12345678u);
    assert(session != NULL);
    assert(sd_smux_session_conv(session) == 0x12345678u);
    assert(sd_smux_session_open_stream(session) == 0);

    /*
     * The Go peer deliberately pauses its first read. The writer fills the
     * initial 256 KiB peer window and blocks; CloseWrite is called concurrently
     * and must wait until all queued PSH frames have been sent.
     */
    memset(&job, 0, sizeof(job));
    job.session = session;
    job.data = request;
    job.length = TRANSFER_SIZE;
    atomic_init(&job.entered, 0);
    assert(pthread_create(&writer, NULL, writer_main, &job) == 0);
    while (!atomic_load(&job.entered)) sleep_millis(1);
    sleep_millis(50);
    errno = 0;
    {
        int close_rc = sd_smux_session_close_write(session);
        int close_error = errno;
        assert(pthread_join(writer, NULL) == 0);
        if (close_rc != 0 || job.result != (ssize_t)TRANSFER_SIZE) {
            fprintf(stderr,
                    "smux stream TX failed: close_rc=%d close_errno=%d write_result=%ld write_errno=%d\n",
                    close_rc, close_error, (long)job.result, job.error);
            sd_smux_session_close(session);
            free(request);
            return 1;
        }
    }

    /*
     * The upstream Go smux v1.5.58 accounts numWritten after its transport
     * writer returns. On a zero-latency loopback, the first client read can
     * race that bookkeeping and deliver UPD before the server counter advances.
     * Let the server finish its initial 256 KiB write window before reading.
     */
    sleep_millis(100);

    /* Read in small pieces to exercise repeated v2 window updates. */
    while (received < TRANSFER_SIZE) {
        size_t j;
        errno = 0;
        n = sd_smux_session_read(session, buffer, sizeof(buffer), 30000);
        if (n <= 0) {
            fprintf(stderr,
                    "smux response read stopped: received=%zu expected=%zu rc=%ld errno=%d\\n",
                    received, TRANSFER_SIZE, (long)n, errno);
            sd_smux_session_close(session);
            free(request);
            return 1;
        }
        for (j = 0; j < (size_t)n; ++j)
            assert(buffer[j] == pattern_byte(received + j));
        received += (size_t)n;
    }
    n = sd_smux_session_read(session, buffer, sizeof(buffer), 30000);
    assert(n == 0);

    sd_smux_session_close(session);
    free(request);
    puts("smux v2 >1 MiB flow-control and concurrent PSH/FIN C/Go interop: PASS");
    return 0;
}
