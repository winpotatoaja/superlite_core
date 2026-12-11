#define _POSIX_C_SOURCE 200809L
#include "udpc_socks5.h"
#include <ctype.h>
#include <errno.h>
#include <signal.h>
#include <sys/types.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#define DEFAULT_CONFIG_FILE "/etc/udp-custom.conf"

struct app_config {
    char server[256];
    char ports[64];
    char sni[256];
    char username[256];
    char password[512];
    char socks5_listen[128];
    int allow_insecure;
    uint64_t send_bps;
    uint64_t recv_bps;
    unsigned int receive_window_mib;
    unsigned int connection_receive_window_mib;
    unsigned int udp_idle_timeout_sec;
    int disable_pmtud;
};

static volatile sig_atomic_t stopped = 0;

static void on_signal(int signal_number)
{
    (void)signal_number;
    stopped = 1;
}

static char *trim(char *value)
{
    char *end;

    while (*value && isspace((unsigned char)*value))
        value++;

    end = value + strlen(value);
    while (end > value && isspace((unsigned char)end[-1]))
        *--end = '\0';

    return value;
}

static int copy_config_value(char *destination, size_t capacity,
                             const char *value, const char *key,
                             unsigned long line_number,
                             char *error, size_t error_cap)
{
    size_t length = strlen(value);

    if (length >= capacity) {
        if (error && error_cap)
            (void)snprintf(error, error_cap,
                           "config line %lu: value for %s is too long",
                           line_number, key);
        return -1;
    }

    memcpy(destination, value, length + 1);
    return 0;
}

static int parse_u64(const char *value, uint64_t *result)
{
    char *end = NULL;
    unsigned long long number;

    if (!value || !*value || *value == '-')
        return -1;

    errno = 0;
    number = strtoull(value, &end, 10);
    if (errno || end == value || !end || *end != '\0')
        return -1;

    *result = (uint64_t)number;
    return 0;
}

static int load_config(const char *path, struct app_config *config,
                       char *error, size_t error_cap)
{
    FILE *file;
    char *line = NULL;
    size_t line_capacity = 0;
    ssize_t line_length;
    unsigned long line_number = 0;
    int result = -1;

    memset(config, 0, sizeof(*config));
    (void)snprintf(config->ports, sizeof(config->ports), "%s", "1-65535");
    (void)snprintf(config->socks5_listen, sizeof(config->socks5_listen),
                   "%s", "127.0.0.1:1080");
    config->send_bps = 6250000;
    config->recv_bps = 1250000;
    config->receive_window_mib = 16;
    config->connection_receive_window_mib = 40;
    config->udp_idle_timeout_sec = 30;
    config->disable_pmtud = 0;

    file = fopen(path, "r");
    if (!file) {
        if (error && error_cap)
            (void)snprintf(error, error_cap, "cannot open config %s: %s",
                           path, strerror(errno));
        return -1;
    }

    while ((line_length = getline(&line, &line_capacity, file)) >= 0) {
        char *entry;
        char *separator;
        char *key;
        char *value;
        int copy_result = 0;

        (void)line_length;
        line_number++;
        entry = trim(line);

        if (!*entry || *entry == '#' || *entry == ';')
            continue;

        separator = strchr(entry, '=');
        if (!separator) {
            if (error && error_cap)
                (void)snprintf(error, error_cap,
                               "config line %lu: expected key=value",
                               line_number);
            goto done;
        }

        *separator = '\0';
        key = trim(entry);
        value = trim(separator + 1);

        if (!*key) {
            if (error && error_cap)
                (void)snprintf(error, error_cap,
                               "config line %lu: empty key", line_number);
            goto done;
        }

#define CONFIG_STRING(name, field) \
        if (strcmp(key, name) == 0) { \
            copy_result = copy_config_value(config->field, \
                sizeof(config->field), value, key, line_number, \
                error, error_cap); \
        } else

        CONFIG_STRING("server", server)
        CONFIG_STRING("ports", ports)
        CONFIG_STRING("sni", sni)
        CONFIG_STRING("username", username)
        CONFIG_STRING("password", password)
        CONFIG_STRING("socks5_listen", socks5_listen)
        if (strcmp(key, "allow_insecure") == 0) {
            if (strcmp(value, "true") == 0 || strcmp(value, "1") == 0)
                config->allow_insecure = 1;
            else if (strcmp(value, "false") == 0 || strcmp(value, "0") == 0)
                config->allow_insecure = 0;
            else {
                if (error && error_cap)
                    (void)snprintf(error, error_cap,
                                   "config line %lu: allow_insecure must be true or false",
                                   line_number);
                goto done;
            }
        } else if (strcmp(key, "send_bps") == 0) {
            if (parse_u64(value, &config->send_bps) != 0) {
                if (error && error_cap)
                    (void)snprintf(error, error_cap,
                                   "config line %lu: invalid send_bps value",
                                   line_number);
                goto done;
            }
        } else if (strcmp(key, "recv_bps") == 0) {
            if (parse_u64(value, &config->recv_bps) != 0) {
                if (error && error_cap)
                    (void)snprintf(error, error_cap,
                                   "config line %lu: invalid recv_bps value",
                                   line_number);
                goto done;
            }
        } else if (strcmp(key, "receive_window_mib") == 0) {
            uint64_t parsed;
            if (parse_u64(value, &parsed) != 0 || parsed < 1 || parsed > 16) {
                if (error && error_cap)
                    (void)snprintf(error, error_cap,
                                   "config line %lu: receive_window_mib must be 1-16",
                                   line_number);
                goto done;
            }
            config->receive_window_mib = (unsigned int)parsed;
        } else if (strcmp(key, "connection_receive_window_mib") == 0) {
            uint64_t parsed;
            if (parse_u64(value, &parsed) != 0 || parsed < 1 || parsed > 64) {
                if (error && error_cap)
                    (void)snprintf(error, error_cap,
                                   "config line %lu: connection_receive_window_mib must be 1-64",
                                   line_number);
                goto done;
            }
            config->connection_receive_window_mib = (unsigned int)parsed;
        } else if (strcmp(key, "udp_idle_timeout_sec") == 0) {
            uint64_t parsed;
            if (parse_u64(value, &parsed) != 0 || parsed < 30 || parsed > 300) {
                if (error && error_cap)
                    (void)snprintf(error, error_cap,
                                   "config line %lu: udp_idle_timeout_sec must be 30-300",
                                   line_number);
                goto done;
            }
            config->udp_idle_timeout_sec = (unsigned int)parsed;
        } else if (strcmp(key, "disable_pmtud") == 0) {
            if (strcmp(value, "true") == 0 || strcmp(value, "1") == 0)
                config->disable_pmtud = 1;
            else if (strcmp(value, "false") == 0 || strcmp(value, "0") == 0)
                config->disable_pmtud = 0;
            else {
                if (error && error_cap)
                    (void)snprintf(error, error_cap,
                                   "config line %lu: disable_pmtud must be true or false",
                                   line_number);
                goto done;
            }
        } else {
            if (error && error_cap)
                (void)snprintf(error, error_cap,
                               "config line %lu: unknown key '%s'",
                               line_number, key);
            goto done;
        }

#undef CONFIG_STRING

        if (copy_result != 0)
            goto done;
    }

    if (ferror(file)) {
        if (error && error_cap)
            (void)snprintf(error, error_cap, "error reading config %s", path);
        goto done;
    }

    if (config->connection_receive_window_mib < config->receive_window_mib) {
        if (error && error_cap)
            (void)snprintf(error, error_cap,
                "connection_receive_window_mib must be at least receive_window_mib");
        goto done;
    }

    if (!config->server[0] || !config->username[0] || !config->password[0]) {
        if (error && error_cap)
            (void)snprintf(error, error_cap,
                           "server, username and password must be set in %s",
                           path);
        goto done;
    }

    result = 0;

done:
    free(line);
    (void)fclose(file);
    return result;
}

static int publish_env(const char *key, const char *value,
                       char *error, size_t error_cap)
{
    if (setenv(key, value, 1) == 0)
        return 0;

    if (error && error_cap)
        (void)snprintf(error, error_cap, "cannot set %s: %s",
                       key, strerror(errno));
    return -1;
}

static const char *config_path_from_args(int argc, char **argv)
{
    const char *path = DEFAULT_CONFIG_FILE;
    int i;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            printf("Usage: udp-custom [-c CONFIG_FILE]\n");
            printf("Default config: %s\n", DEFAULT_CONFIG_FILE);
            exit(0);
        }
        if (strcmp(argv[i], "-c") == 0 || strcmp(argv[i], "--config") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "ERROR: %s requires a config file path\n", argv[i]);
                return NULL;
            }
            path = argv[++i];
            continue;
        }
        if (strncmp(argv[i], "--config=", 9) == 0) {
            path = argv[i] + 9;
            if (!*path) {
                fprintf(stderr, "ERROR: --config requires a config file path\n");
                return NULL;
            }
            continue;
        }
        fprintf(stderr, "ERROR: unknown argument: %s\n", argv[i]);
        fprintf(stderr, "Usage: udp-custom [-c CONFIG_FILE]\n");
        return NULL;
    }
    return path;
}

int main(int argc, char **argv)
{
    struct app_config config;
    struct udpc_hysteria_config client_config;
    struct udpc_hysteria_client *client = NULL;
    struct udpc_hysteria_result result;
    struct sigaction signal_action;
    char error[512];
    char send_bps[32];
    char recv_bps[32];
    const char *config_path = config_path_from_args(argc, argv);

    if (!config_path)
        return 2;

    if (load_config(config_path, &config, error, sizeof(error)) != 0) {
        fprintf(stderr, "ERROR: %s\n", error);
        return 2;
    }

    (void)snprintf(send_bps, sizeof(send_bps), "%llu",
                   (unsigned long long)config.send_bps);
    (void)snprintf(recv_bps, sizeof(recv_bps), "%llu",
                   (unsigned long long)config.recv_bps);

    /*
     * Convert the config file to the HC_UDP_* environment interface.
     * These variables exist only in this process; nothing is exported
     * back to the interactive shell.
     */
    if (publish_env("HC_UDP_SERVER", config.server, error, sizeof(error)) ||
        publish_env("HC_UDP_PORTS", config.ports, error, sizeof(error)) ||
        publish_env("HC_UDP_SNI", config.sni, error, sizeof(error)) ||
        publish_env("HC_UDP_ALLOW_INSECURE",
                    config.allow_insecure ? "true" : "false",
                    error, sizeof(error)) ||
        publish_env("HC_UDP_USERNAME", config.username, error, sizeof(error)) ||
        publish_env("HC_UDP_PASSWORD", config.password, error, sizeof(error)) ||
        publish_env("HC_UDP_SOCKS5_LISTEN", config.socks5_listen,
                    error, sizeof(error)) ||
        publish_env("HC_UDP_SEND_BPS", send_bps, error, sizeof(error)) ||
        publish_env("HC_UDP_RECV_BPS", recv_bps, error, sizeof(error))) {
        fprintf(stderr, "ERROR: %s\n", error);
        return 2;
    }

    memset(&client_config, 0, sizeof(client_config));
    client_config.transport.server_host = getenv("HC_UDP_SERVER");
    client_config.transport.port_spec = getenv("HC_UDP_PORTS");
    client_config.transport.server_name = getenv("HC_UDP_SNI");
    client_config.transport.allow_insecure =
        strcmp(getenv("HC_UDP_ALLOW_INSECURE"), "true") == 0;
    client_config.transport.timeout_ms = 10000;
    client_config.transport.stop_flag = &stopped;
    client_config.username = getenv("HC_UDP_USERNAME");
    client_config.password = getenv("HC_UDP_PASSWORD");
    client_config.send_bps = config.send_bps;
    client_config.recv_bps = config.recv_bps;
    client_config.receive_window_mib = config.receive_window_mib;
    client_config.connection_receive_window_mib =
        config.connection_receive_window_mib;
    client_config.udp_idle_timeout_sec = config.udp_idle_timeout_sec;
    client_config.disable_pmtud = config.disable_pmtud;

    memset(&signal_action, 0, sizeof(signal_action));
    signal_action.sa_handler = on_signal;
    sigemptyset(&signal_action.sa_mask);
    (void)sigaction(SIGINT, &signal_action, NULL);
    (void)sigaction(SIGTERM, &signal_action, NULL);

    if (udpc_hysteria_connect(&client_config, &client, &result,
                              error, sizeof(error)) != 0) {
        if (stopped) return 0;
        fprintf(stderr, "ERROR: UDP Custom connect: %s\n", error);
        return 1;
    }
    if (stopped) {
        udpc_hysteria_close(client);
        return 0;
    }

    printf("Connected to UDP Custom; session_id=%u\n",
           result.session_id);
    printf("Hysteria bandwidth (bytes/s): client TX=%llu, RX=%llu; server TX=%llu, RX=%llu\n",
           (unsigned long long)result.client_send_bps,
           (unsigned long long)result.client_recv_bps,
           (unsigned long long)result.server_send_bps,
           (unsigned long long)result.server_recv_bps);
    printf("Server TX allowance: %.2f Mbps; server RX allowance: %.2f Mbps\n",
           (double)result.server_send_bps * 8.0 / 1000000.0,
           (double)result.server_recv_bps * 8.0 / 1000000.0);

    if (udpc_socks5_serve(client, getenv("HC_UDP_SOCKS5_LISTEN"), &stopped,
                          error, sizeof(error)) != 0) {
        fprintf(stderr, "ERROR: SOCKS5: %s\n", error);
        udpc_hysteria_close(client);
        return 1;
    }

    udpc_hysteria_close(client);
    return 0;
}
