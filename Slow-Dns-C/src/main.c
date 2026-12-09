#define _POSIX_C_SOURCE 200809L
#include "httpcustom.h"
#include "smux_session.h"

#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <netdb.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define BRIDGE_BUFFER_SIZE 16384u
#define LISTEN_BACKLOG 128
#define SESSION_CHECK_INTERVAL_MS 500
#define RECONNECT_INITIAL_DELAY_SEC 1u
#define RECONNECT_MAX_DELAY_SEC 30u
#define SESSION_STABLE_RESET_MS 30000u

typedef struct app_state app_state;
typedef struct client_worker client_worker;

struct client_worker {
    app_state *app;
    int fd;
    sd_smux_stream *stream;
    uint32_t stream_id;
    client_worker *next;
};

struct app_state {
    sd_smux_session *session;
    pthread_mutex_t workers_lock;
    pthread_cond_t workers_changed;
    client_worker *workers;
    size_t active_workers;
};

static volatile sig_atomic_t stop_requested = 0;

static void on_signal(int signo) {
    (void)signo;
    stop_requested = 1;
}

static uint64_t monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static int write_connected_status(const char *path, uint32_t conv) {
    char line[96];
    size_t length, offset = 0;
    int fd;
    int n;

    if (!path || !*path) return 0;
    n = snprintf(line, sizeof(line), "%ld %08x\n", (long)getpid(), conv);
    if (n <= 0 || (size_t)n >= sizeof(line)) {
        errno = EOVERFLOW;
        return -1;
    }
    length = (size_t)n;
    fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return -1;
    while (offset < length) {
        ssize_t written = write(fd, line + offset, length - offset);
        if (written < 0 && errno == EINTR) continue;
        if (written <= 0) {
            int saved = written < 0 ? errno : EIO;
            close(fd);
            unlink(path);
            errno = saved;
            return -1;
        }
        offset += (size_t)written;
    }
    if (close(fd) != 0) {
        int saved = errno;
        unlink(path);
        errno = saved;
        return -1;
    }
    return 0;
}

static void clear_connected_status(const char *path) {
    if (path && *path) (void)unlink(path);
}

static unsigned next_reconnect_delay(unsigned current) {
    if (current >= RECONNECT_MAX_DELAY_SEC / 2u)
        return RECONNECT_MAX_DELAY_SEC;
    current *= 2u;
    return current > RECONNECT_MAX_DELAY_SEC
        ? RECONNECT_MAX_DELAY_SEC : current;
}

static int wait_reconnect_delay(unsigned seconds) {
    struct timespec request, remaining;
    request.tv_sec = (time_t)seconds;
    request.tv_nsec = 0;
    while (!stop_requested && nanosleep(&request, &remaining) != 0) {
        if (errno != EINTR) return -1;
        request = remaining;
    }
    return stop_requested ? 0 : 1;
}

static void usage(FILE *out, const char *program) {
    fprintf(out,
        "Usage:\n"
        "  %s -udp IPv4[:PORT] (-pubkey HEX|-pubkey-file FILE) "
        "[-qtype auto|ns|cname|null|mx|txt|srv] "
        "[-kcp-window 1..4096] [-noise-timeout DURATION] "
        "[-status-file FILE] DOMAIN LOCALADDR\n\n"
        "Example:\n"
        "  %s -udp 1.1.1.1:53 -qtype auto -pubkey-file server.pub "
        "-status-file /var/run/slowdns.connected "
        "t.example.com 127.0.0.1:7000\n\n"
        "HTTP Custom AUTO probes TXT, NS, CNAME, SRV, MX and NULL, then "
        "locks to the carrier that returns a matching KCP PUSH.\n"
        "Service-compatible defaults: -kcp-window 512, -noise-timeout 60s.\n"
        "DOMAIN is the tunnel DNS zone. LOCALADDR is the local TCP listener.\n",
        program, program);
}

static int hex_value(char ch) {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    return -1;
}

static int decode_pubkey(const char *text, uint8_t out[32]) {
    char compact[65];
    size_t begin = 0, end, i, n;
    if (!text || !out) return -1;
    n = strlen(text);
    while (begin < n && (text[begin] == ' ' || text[begin] == '\t' ||
                         text[begin] == '\r' || text[begin] == '\n'))
        begin++;
    end = n;
    while (end > begin && (text[end - 1] == ' ' || text[end - 1] == '\t' ||
                           text[end - 1] == '\r' || text[end - 1] == '\n'))
        end--;
    if (end - begin != 64) return -1;
    memcpy(compact, text + begin, 64);
    compact[64] = '\0';
    for (i = 0; i < 32; ++i) {
        int hi = hex_value(compact[i * 2]);
        int lo = hex_value(compact[i * 2 + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    memset(compact, 0, sizeof(compact));
    return 0;
}

static int read_pubkey_file(const char *path, uint8_t out[32]) {
    char text[256];
    size_t n;
    FILE *file;
    int extra;
    if (!path || !out) return -1;
    file = fopen(path, "rb");
    if (!file) return -1;
    n = fread(text, 1, sizeof(text) - 1, file);
    extra = fgetc(file);
    if (ferror(file) || extra != EOF) {
        fclose(file);
        memset(text, 0, sizeof(text));
        errno = EINVAL;
        return -1;
    }
    fclose(file);
    text[n] = '\0';
    if (decode_pubkey(text, out)) {
        memset(text, 0, sizeof(text));
        errno = EINVAL;
        return -1;
    }
    memset(text, 0, sizeof(text));
    return 0;
}

static int random_conv(uint32_t *conv) {
    uint8_t *p;
    size_t done = 0;
    int fd;
    if (!conv) return -1;
    fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return -1;
    p = (uint8_t *)conv;
    while (done < sizeof(*conv)) {
        ssize_t n = read(fd, p + done, sizeof(*conv) - done);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            close(fd);
            return -1;
        }
        done += (size_t)n;
    }
    close(fd);
    if (*conv == 0) *conv = 1;
    return 0;
}

static int parse_kcp_window(const char *text, int *window) {
    char *end = NULL;
    long value;
    if (!text || !*text || !window) return -1;
    errno = 0;
    value = strtol(text, &end, 10);
    if (errno || end == text || *end != '\\0' ||
        value < 1 || value > 4096)
        return -1;
    *window = (int)value;
    return 0;
}

static int parse_noise_timeout_ms(const char *text, uint64_t *timeout_ms) {
    char *end = NULL;
    unsigned long long value;
    uint64_t multiplier;
    if (!text || !*text || !timeout_ms) return -1;
    if (!strcmp(text, "0")) {
        *timeout_ms = 0;
        return 0;
    }
    errno = 0;
    value = strtoull(text, &end, 10);
    if (errno || end == text) return -1;
    if (!strcmp(end, "ms")) multiplier = 1u;
    else if (!strcmp(end, "s")) multiplier = 1000u;
    else if (!strcmp(end, "m")) multiplier = 60000u;
    else if (!strcmp(end, "h")) multiplier = 3600000u;
    else return -1;
    if (value > UINT64_MAX / multiplier) return -1;
    *timeout_ms = (uint64_t)value * multiplier;
    return 0;
}

static int parse_options(int argc, char **argv, const char **resolver,
                         const char **pubkey_hex, const char **pubkey_file,
                         const char **qtype, const char **domain,
                         const char **local_addr, const char **status_file,
                         int *kcp_window, uint64_t *noise_timeout_ms) {
    int i;
    *resolver = NULL;
    *pubkey_hex = NULL;
    *pubkey_file = NULL;
    *qtype = "auto";
    *domain = NULL;
    *local_addr = NULL;
    *status_file = NULL;
    if (!kcp_window || !noise_timeout_ms) return -1;
    *kcp_window = 512;
    *noise_timeout_ms = 60000u;

    for (i = 1; i < argc; ++i) {
        const char *arg = argv[i];
        const char *value = NULL;
        if (!strcmp(arg, "-h") || !strcmp(arg, "--help") ||
            !strcmp(arg, "-help")) {
            return 1;
        }
        if (!strcmp(arg, "-udp") || !strcmp(arg, "--udp")) {
            if (++i >= argc) return -1;
            *resolver = argv[i];
        } else if (!strcmp(arg, "-pubkey") || !strcmp(arg, "--pubkey")) {
            if (++i >= argc) return -1;
            *pubkey_hex = argv[i];
        } else if (!strcmp(arg, "-pubkey-file") ||
                   !strcmp(arg, "--pubkey-file")) {
            if (++i >= argc) return -1;
            *pubkey_file = argv[i];
        } else if (!strcmp(arg, "-qtype") || !strcmp(arg, "--qtype")) {
            if (++i >= argc) return -1;
            *qtype = argv[i];
        } else if (!strcmp(arg, "-kcp-window") ||
                   !strcmp(arg, "--kcp-window")) {
            if (++i >= argc || parse_kcp_window(argv[i], kcp_window)) {
                fprintf(stderr, "invalid -kcp-window: expected 1..4096\\n");
                return -1;
            }
        } else if (!strcmp(arg, "-noise-timeout") ||
                   !strcmp(arg, "--noise-timeout")) {
            if (++i >= argc ||
                parse_noise_timeout_ms(argv[i], noise_timeout_ms)) {
                fprintf(stderr, "invalid -noise-timeout: use 0 or a duration such as 60s\\n");
                return -1;
            }
        } else if (!strcmp(arg, "-status-file") ||
                   !strcmp(arg, "--status-file")) {
            if (++i >= argc || !argv[i][0]) return -1;
            *status_file = argv[i];
        } else if (arg[0] == '-') {
            fprintf(stderr, "unknown option: %s\n", arg);
            return -1;
        } else if (!*domain) {
            *domain = arg;
        } else if (!*local_addr) {
            *local_addr = arg;
        } else {
            fprintf(stderr, "unexpected argument: %s\n", arg);
            return -1;
        }
        (void)value;
    }
    if (!*resolver || !*domain || !*local_addr) return -1;
    if (!!*pubkey_hex == !!*pubkey_file) return -1;
    {
        uint16_t parsed_qtype;
        if (hc_parse_qtype(*qtype, &parsed_qtype) != 0) {
            fprintf(stderr, "unsupported -qtype %s (choose auto, ns, cname, null, mx, txt, or srv)\n",
                    *qtype);
            return -1;
        }
    }
    return 0;
}

static int split_local_address(const char *address, char **host_out,
                               char **service_out) {
    const char *colon;
    const char *host_start = address;
    size_t host_len;
    char *host, *service;
    if (!address || !*address || !host_out || !service_out) return -1;
    if (address[0] == '[') {
        const char *close = strchr(address, ']');
        if (!close || close[1] != ':' || !close[2]) return -1;
        host_start = address + 1;
        host_len = (size_t)(close - host_start);
        service = strdup(close + 2);
    } else {
        colon = strrchr(address, ':');
        if (!colon || colon == address + strlen(address) - 1) return -1;
        host_len = (size_t)(colon - address);
        service = strdup(colon + 1);
    }
    if (!service) return -1;
    host = malloc(host_len + 1);
    if (!host) {
        free(service);
        return -1;
    }
    if (host_len) memcpy(host, host_start, host_len);
    host[host_len] = '\0';
    *host_out = host;
    *service_out = service;
    return 0;
}

static int open_tcp_listener(const char *address) {
    struct addrinfo hints, *list = NULL, *ai;
    char *host = NULL, *service = NULL;
    int fd = -1, one = 1;
    if (split_local_address(address, &host, &service)) {
        fprintf(stderr, "invalid LOCALADDR %s (expected HOST:PORT)\n", address);
        return -1;
    }
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    hints.ai_flags = AI_PASSIVE | AI_NUMERICSERV;
    if (getaddrinfo(*host ? host : NULL, service, &hints, &list) != 0) {
        fprintf(stderr, "cannot resolve local listener address %s\n", address);
        goto done;
    }
    for (ai = list; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        if (bind(fd, ai->ai_addr, ai->ai_addrlen) == 0 &&
            listen(fd, LISTEN_BACKLOG) == 0)
            break;
        close(fd);
        fd = -1;
    }
    if (fd < 0)
        fprintf(stderr, "cannot bind TCP listener at %s: %s\n",
                address, strerror(errno));
done:
    if (list) freeaddrinfo(list);
    free(host);
    free(service);
    return fd;
}

static void bridge_fail(client_worker *worker, const char *direction,
                        int error_code) {
    if (error_code && error_code != EPIPE && error_code != ECONNRESET &&
        error_code != EBADF) {
        fprintf(stderr, "stream %u %s failed: %s\n",
                worker->stream_id, direction, strerror(error_code));
    }
    (void)sd_smux_stream_cancel(worker->stream);
    shutdown(worker->fd, SHUT_RDWR);
}

static int smux_write_all(sd_smux_stream *stream, const uint8_t *data,
                          size_t length) {
    size_t offset = 0;
    while (offset < length) {
        ssize_t n = sd_smux_stream_write(stream, data + offset,
                                         length - offset, -1);
        if (n < 0) return -1;
        if (n == 0) {
            errno = EPIPE;
            return -1;
        }
        offset += (size_t)n;
    }
    return 0;
}

static int tcp_send_all(int fd, const uint8_t *data, size_t length) {
    size_t offset = 0;
    while (offset < length) {
#ifdef MSG_NOSIGNAL
        ssize_t n = send(fd, data + offset, length - offset, MSG_NOSIGNAL);
#else
        ssize_t n = send(fd, data + offset, length - offset, 0);
#endif
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        offset += (size_t)n;
    }
    return 0;
}

typedef struct bridge_direction {
    client_worker *worker;
    atomic_int *failed;
    int local_to_remote;
} bridge_direction;

static void *bridge_worker(void *opaque) {
    bridge_direction *direction = (bridge_direction *)opaque;
    client_worker *worker = direction->worker;
    uint8_t buffer[BRIDGE_BUFFER_SIZE];

    if (direction->local_to_remote) {
        for (;;) {
            ssize_t n = recv(worker->fd, buffer, sizeof(buffer), 0);
            if (n < 0 && errno == EINTR) continue;
            if (n == 0) {
                if (sd_smux_stream_close_write(worker->stream) != 0) {
                    atomic_store(direction->failed, 1);
                    bridge_fail(worker, "local EOF / FIN", errno);
                }
                break;
            }
            if (n < 0) {
                int saved = errno;
                atomic_store(direction->failed, 1);
                bridge_fail(worker, "TCP-to-smux", saved);
                break;
            }
            if (smux_write_all(worker->stream, buffer, (size_t)n) != 0) {
                int saved = errno;
                atomic_store(direction->failed, 1);
                bridge_fail(worker, "TCP-to-smux", saved);
                break;
            }
        }
    } else {
        for (;;) {
            ssize_t n = sd_smux_stream_read(worker->stream, buffer,
                                            sizeof(buffer), -1);
            if (n == 0) {
                (void)shutdown(worker->fd, SHUT_WR);
                break;
            }
            if (n < 0) {
                int saved = errno;
                atomic_store(direction->failed, 1);
                bridge_fail(worker, "smux-to-TCP read", saved);
                break;
            }
            if (tcp_send_all(worker->fd, buffer, (size_t)n) != 0) {
                int saved = errno;
                atomic_store(direction->failed, 1);
                bridge_fail(worker, "smux-to-TCP write", saved);
                break;
            }
        }
    }
    return NULL;
}

static void worker_finished(client_worker *worker) {
    app_state *app = worker->app;
    client_worker **link;
    pthread_mutex_lock(&app->workers_lock);
    for (link = &app->workers; *link && *link != worker;
         link = &(*link)->next) { }
    if (*link == worker) {
        *link = worker->next;
        if (app->active_workers) app->active_workers--;
    }
    close(worker->fd);
    pthread_cond_broadcast(&app->workers_changed);
    pthread_mutex_unlock(&app->workers_lock);
    free(worker);
}

static void *client_connection_worker(void *opaque) {
    client_worker *worker = (client_worker *)opaque;
    pthread_t upstream, downstream;
    bridge_direction up_job, down_job;
    atomic_int failed;
    int up_started = 0, down_started = 0;
    atomic_init(&failed, 0);

    fprintf(stderr, "begin stream %08x:%u\n",
            sd_smux_session_conv(worker->app->session), worker->stream_id);

    up_job.worker = worker;
    up_job.failed = &failed;
    up_job.local_to_remote = 1;
    down_job.worker = worker;
    down_job.failed = &failed;
    down_job.local_to_remote = 0;

    if (pthread_create(&upstream, NULL, bridge_worker, &up_job) == 0) {
        up_started = 1;
    } else {
        atomic_store(&failed, 1);
        shutdown(worker->fd, SHUT_RDWR);
    }
    if (up_started && pthread_create(&downstream, NULL, bridge_worker,
                                     &down_job) == 0) {
        down_started = 1;
    } else {
        atomic_store(&failed, 1);
        shutdown(worker->fd, SHUT_RDWR);
    }
    if (up_started) pthread_join(upstream, NULL);
    if (down_started) pthread_join(downstream, NULL);

    if (atomic_load(&failed)) {
        (void)sd_smux_stream_abort(worker->stream);
    } else if (sd_smux_stream_close(worker->stream) != 0) {
        int saved = errno;
        fprintf(stderr, "stream %u close deferred to abort: %s\n",
                worker->stream_id, strerror(saved));
        (void)sd_smux_stream_abort(worker->stream);
    }
    fprintf(stderr, "end stream %08x:%u\n",
            sd_smux_session_conv(worker->app->session), worker->stream_id);
    worker_finished(worker);
    return NULL;
}

static void stop_active_clients(app_state *app) {
    client_worker *worker;
    pthread_mutex_lock(&app->workers_lock);
    for (worker = app->workers; worker; worker = worker->next)
        (void)shutdown(worker->fd, SHUT_RDWR);
    pthread_mutex_unlock(&app->workers_lock);
}

static void wait_active_clients(app_state *app) {
    pthread_mutex_lock(&app->workers_lock);
    while (app->active_workers != 0)
        pthread_cond_wait(&app->workers_changed, &app->workers_lock);
    pthread_mutex_unlock(&app->workers_lock);
}

static int run_session(sd_smux_session *session, int listener) {
    app_state app;
    int rc = 1;

    memset(&app, 0, sizeof(app));
    app.session = session;
    if (pthread_mutex_init(&app.workers_lock, NULL) != 0) return -1;
    if (pthread_cond_init(&app.workers_changed, NULL) != 0) {
        pthread_mutex_destroy(&app.workers_lock);
        return -1;
    }

    while (!stop_requested && !sd_smux_session_is_closed(session)) {
        struct pollfd pfd;
        int poll_rc;
        pfd.fd = listener;
        pfd.events = POLLIN;
        pfd.revents = 0;
        poll_rc = poll(&pfd, 1, SESSION_CHECK_INTERVAL_MS);
        if (poll_rc < 0) {
            if (errno == EINTR) continue;
            fprintf(stderr, "TCP listener poll failed: %s\n", strerror(errno));
            rc = -1;
            break;
        }
        if (poll_rc == 0) continue;
        if (!(pfd.revents & POLLIN)) {
            if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) {
                fprintf(stderr, "TCP listener stopped unexpectedly\n");
                rc = -1;
                break;
            }
            continue;
        }

        {
            int fd = accept(listener, NULL, NULL);
            client_worker *worker;
            pthread_t thread;
            if (fd < 0) {
                if (errno == EINTR || errno == EAGAIN ||
                    errno == EWOULDBLOCK) continue;
                if (stop_requested) break;
                fprintf(stderr, "TCP accept failed: %s\n", strerror(errno));
                rc = -1;
                break;
            }
            if (sd_smux_session_is_closed(session)) {
                close(fd);
                rc = 1;
                break;
            }

            {
                sd_smux_stream *stream =
                    sd_smux_session_open_stream_ex(session);
                if (!stream) {
                    int saved = errno;
                    close(fd);
                    if (sd_smux_session_is_closed(session)) {
                        rc = 1;
                        break;
                    }
                    fprintf(stderr, "cannot open smux stream: %s\n",
                            strerror(saved));
                    continue;
                }
                worker = calloc(1, sizeof(*worker));
                if (!worker) {
                    (void)sd_smux_stream_abort(stream);
                    close(fd);
                    continue;
                }
                worker->app = &app;
                worker->fd = fd;
                worker->stream = stream;
                worker->stream_id = sd_smux_stream_id(stream);

                pthread_mutex_lock(&app.workers_lock);
                worker->next = app.workers;
                app.workers = worker;
                app.active_workers++;
                pthread_mutex_unlock(&app.workers_lock);

                if (pthread_create(&thread, NULL, client_connection_worker,
                                   worker) != 0) {
                    fprintf(stderr, "cannot start TCP bridge worker\n");
                    (void)sd_smux_stream_abort(stream);
                    worker_finished(worker);
                    continue;
                }
                pthread_detach(thread);
            }
        }
    }

    if (stop_requested) {
        fprintf(stderr, "shutdown requested\n");
        rc = 0;
    } else if (sd_smux_session_is_closed(session)) {
        fprintf(stderr, "smux session closed; reconnect supervisor taking over\n");
        if (rc >= 0) rc = 1;
    }

    stop_active_clients(&app);
    sd_smux_session_shutdown(session);
    wait_active_clients(&app);
    pthread_cond_destroy(&app.workers_changed);
    pthread_mutex_destroy(&app.workers_lock);
    return rc;
}

int main(int argc, char **argv) {
    const char *resolver, *pubkey_hex, *pubkey_file, *qtype, *domain, *local_addr;
    const char *status_file;
    uint8_t pubkey[32];
    uint32_t conv;
    unsigned reconnect_delay = RECONNECT_INITIAL_DELAY_SEC;
    int parse_rc, mtu, listener, exit_status = 0;
    int kcp_window;
    uint64_t noise_timeout_ms;
    uint16_t qtype_code;
    struct sigaction action;

    parse_rc = parse_options(argc, argv, &resolver, &pubkey_hex, &pubkey_file,
                             &qtype, &domain, &local_addr, &status_file,
                             &kcp_window, &noise_timeout_ms);
    if (parse_rc == 1) {
        usage(stdout, argv[0]);
        return 0;
    }
    if (parse_rc != 0) {
        usage(stderr, argv[0]);
        return 2;
    }

    if (hc_parse_qtype(qtype, &qtype_code) != 0) {
        fprintf(stderr, "invalid -qtype: %s\n", qtype);
        return 2;
    }

    if (pubkey_hex) {
        if (decode_pubkey(pubkey_hex, pubkey)) {
            fprintf(stderr, "invalid -pubkey: expected exactly 64 hexadecimal digits\n");
            return 2;
        }
    } else if (read_pubkey_file(pubkey_file, pubkey)) {
        fprintf(stderr, "cannot read -pubkey-file %s as a 64-digit hexadecimal key: %s\n",
                pubkey_file, strerror(errno));
        return 2;
    }

    mtu = hc_transport_mtu(domain, qtype_code);
    if (mtu < 80) {
        fprintf(stderr, "domain %s leaves only %d bytes for HTTP Custom %s payload\n",
                domain, mtu, hc_qtype_name(qtype_code));
        memset(pubkey, 0, sizeof(pubkey));
        return 2;
    }

    memset(&action, 0, sizeof(action));
    action.sa_handler = on_signal;
    sigemptyset(&action.sa_mask);
    (void)sigaction(SIGINT, &action, NULL);
    (void)sigaction(SIGTERM, &action, NULL);
    (void)signal(SIGPIPE, SIG_IGN);

    clear_connected_status(status_file);
    listener = open_tcp_listener(local_addr);
    if (listener < 0) {
        memset(pubkey, 0, sizeof(pubkey));
        return 1;
    }
    fprintf(stderr, "local TCP listener ready at %s\n", local_addr);
    fprintf(stderr,
            "starting SlowDNS supervisor: resolver=%s qtype=%s mtu=%d "
            "reconnect_backoff=1-30s\n",
            resolver, hc_qtype_name(qtype_code), mtu);

    while (!stop_requested) {
        sd_smux_session *session;
        uint64_t session_started = 0;
        int session_rc;

        if (random_conv(&conv)) {
            fprintf(stderr, "cannot generate random KCP conversation ID\n");
            session = NULL;
        } else {
            fprintf(stderr, "connecting: new KCP conv=%08x\n", conv);
            fprintf(stderr, "starting Noise NK handshake\n");
            session = sd_smux_session_open_cancellable_qtype(
                resolver, domain, pubkey, conv, qtype_code, kcp_window,
                noise_timeout_ms, &stop_requested);
        }

        if (stop_requested) {
            if (session) sd_smux_session_close(session);
            break;
        }

        if (!session) {
            fprintf(stderr,
                    "HTTP Custom %s / KCP / Noise NK connection attempt failed\n",
                    hc_qtype_name(qtype_code));
        } else {
            session_started = monotonic_ms();
            fprintf(stderr, "Noise NK and smux v2 session ready (conv=%08x)\n",
                    sd_smux_session_conv(session));
            if (write_connected_status(status_file,
                                       sd_smux_session_conv(session)) != 0) {
                fprintf(stderr, "cannot write tunnel status file %s: %s\n",
                        status_file ? status_file : "(unset)", strerror(errno));
                sd_smux_session_close(session);
                exit_status = 1;
                break;
            }

            session_rc = run_session(session, listener);
            clear_connected_status(status_file);
            sd_smux_session_close(session);

            if (session_rc == 0 || stop_requested) break;
            if (session_rc < 0) {
                exit_status = 1;
                break;
            }

            if (monotonic_ms() - session_started >= SESSION_STABLE_RESET_MS)
                reconnect_delay = RECONNECT_INITIAL_DELAY_SEC;
        }

        if (!stop_requested) {
            fprintf(stderr, "reconnect in %u second%s\n",
                    reconnect_delay, reconnect_delay == 1 ? "" : "s");
            if (wait_reconnect_delay(reconnect_delay) < 0) {
                fprintf(stderr, "reconnect delay failed: %s\n", strerror(errno));
                exit_status = 1;
                break;
            }
            reconnect_delay = next_reconnect_delay(reconnect_delay);
        }
    }

    if (stop_requested) fprintf(stderr, "SlowDNS C stopped\n");
    close(listener);
    clear_connected_status(status_file);
    memset(pubkey, 0, sizeof(pubkey));
    return exit_status;
}
