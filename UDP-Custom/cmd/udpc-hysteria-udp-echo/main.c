#define _POSIX_C_SOURCE 200809L
#include "udpc_quic_transport.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *env_or_default(const char *name, const char *fallback)
{
    const char *value = getenv(name);
    return (value != NULL && value[0] != '\0') ? value : fallback;
}

static int read_u64_env(const char *name, uint64_t fallback, uint64_t *out)
{
    const char *value = getenv(name);
    char *end = NULL;
    unsigned long long parsed;

    if (out == NULL) return -1;
    if (value == NULL || value[0] == '\0') {
        *out = fallback;
        return 0;
    }
    errno = 0;
    parsed = strtoull(value, &end, 10);
    if (errno != 0 || end == value || *end != '\0') return -1;
    *out = (uint64_t)parsed;
    return 0;
}

static void make_echo_payload(uint8_t *payload, size_t length)
{
    static const char prefix[] = "HC-UDP-ECHO:";
    size_t i;

    for (i = 0; i < length; i++)
        payload[i] = (uint8_t)('a' + ((i * 7u) % 26u));
    if (length >= sizeof(prefix) - 1u)
        memcpy(payload, prefix, sizeof(prefix) - 1u);
}

static int valid_raw_echo_response(const struct udpc_udp_datagram *response,
                                   const uint8_t *expected, size_t expected_len)
{
    return response != NULL && response->data != NULL &&
           response->data_len == expected_len &&
           memcmp(response->data, expected, expected_len) == 0;
}

static int valid_echo_response(const struct udpc_udp_datagram *response,
                               const uint8_t *expected, size_t expected_len)
{
    static const uint8_t starts_with[] = "Time: ";
    static const uint8_t separator[] = " Message: ";
    size_t i, separator_len = sizeof(separator) - 1u;

    if (response == NULL || response->data == NULL ||
        response->data_len < sizeof(starts_with) - 1u + separator_len + expected_len)
        return 0;
    if (memcmp(response->data, starts_with, sizeof(starts_with) - 1u) != 0)
        return 0;

    for (i = sizeof(starts_with) - 1u;
         i + separator_len + expected_len <= response->data_len; i++) {
        if (memcmp(response->data + i, separator, separator_len) == 0) {
            size_t offset = i + separator_len;
            return response->data_len - offset == expected_len &&
                   memcmp(response->data + offset, expected, expected_len) == 0;
        }
    }
    return 0;
}

int main(void)
{
    /*
     * Stay at or below the public echo service's 1,024-byte receive limit
     * while sweeping single-, two-, and three-fragment C UDP payloads.
     */
    static const size_t public_lengths[] = {
        64u, 128u, 256u, 384u, 512u, 700u, 900u, 950u, 1000u, 1024u
    };
    static const size_t raw_lengths[] = {
        64u, 512u, 900u, 1024u, 1343u, 1500u, 2048u
    };
    const char *configured_echo_host = getenv("HC_UDP_ECHO_HOST");
    const char *echo_host = env_or_default(
        "HC_UDP_ECHO_HOST", "udp-echo.nordicsemi.academy");
    const int raw_echo =
        strcmp(env_or_default("HC_UDP_ECHO_RAW", "false"), "true") == 0;
    uint64_t echo_port_value = 2444u;
    uint16_t echo_port;
    const size_t *lengths = raw_echo ? raw_lengths : public_lengths;
    const size_t length_count = raw_echo
        ? sizeof(raw_lengths) / sizeof(raw_lengths[0])
        : sizeof(public_lengths) / sizeof(public_lengths[0]);
    struct udpc_hysteria_config config;
    struct udpc_hysteria_client *client = NULL;
    struct udpc_hysteria_result connect_result;
    struct udpc_udp_datagram response;
    char error[512];
    uint8_t payload[2048];
    size_t i;
    int success = 0;

    memset(&config, 0, sizeof(config));
    memset(&response, 0, sizeof(response));
    config.transport.server_host = env_or_default("HC_UDP_SERVER", "");
    config.transport.port_spec = env_or_default("HC_UDP_PORTS", "1-65535");
    config.transport.server_name = env_or_default("HC_UDP_SNI", "");
    config.transport.allow_insecure =
        strcmp(env_or_default("HC_UDP_ALLOW_INSECURE", "false"), "true") == 0;
    config.transport.timeout_ms = 10000u;
    config.username = env_or_default("HC_UDP_USERNAME", "");
    config.password = env_or_default("HC_UDP_PASSWORD", "");
    config.max_udp_datagram_wire_size = 500u;
    if (raw_echo && (configured_echo_host == NULL ||
                     configured_echo_host[0] == '\0')) {
        fprintf(stderr, "FAIL: HC_UDP_ECHO_HOST is required when HC_UDP_ECHO_RAW=true\n");
        return 2;
    }
    if (read_u64_env("HC_UDP_ECHO_PORT", 2444u, &echo_port_value) != 0 ||
        echo_port_value == 0 || echo_port_value > UINT16_MAX) {
        fprintf(stderr, "FAIL: HC_UDP_ECHO_PORT must be between 1 and 65535\n");
        return 2;
    }
    echo_port = (uint16_t)echo_port_value;

    if (read_u64_env("HC_UDP_SEND_BPS", 10000000u, &config.send_bps) != 0 ||
        read_u64_env("HC_UDP_RECV_BPS", 10000000u, &config.recv_bps) != 0) {
        fprintf(stderr, "FAIL: HC_UDP_SEND_BPS and HC_UDP_RECV_BPS must be unsigned integers\n");
        return 2;
    }
    if (echo_host[0] == '\0') {
        fprintf(stderr, "FAIL: HC_UDP_ECHO_HOST is empty\n");
        return 2;
    }
    if (strlen(echo_host) + 14u >= 500u) {
        fprintf(stderr, "FAIL: HC_UDP_ECHO_HOST is too long for the 500-byte diagnostic fragment cap\n");
        return 2;
    }
    if (udpc_hysteria_connect(&config, &client, &connect_result,
                              error, sizeof(error)) != 0) {
        fprintf(stderr, "FAIL: Hysteria UDP echo client connect: %s\n", error);
        return 1;
    }

    for (i = 0; i < length_count; i++) {
        size_t frames = 0;
        const size_t wire_header_len = 14u + strlen(echo_host);
        const size_t fragment_payload_cap = 500u - wire_header_len;
        size_t expected_frames =
            (lengths[i] + fragment_payload_cap - 1u) / fragment_payload_cap;

        make_echo_payload(payload, lengths[i]);
        if (udpc_hysteria_send_udp(client, echo_host, echo_port,
                                   payload, lengths[i], &frames,
                                   error, sizeof(error)) != 0) {
            fprintf(stderr, "FAIL: send %zu-byte UDP echo probe: %s\n",
                    lengths[i], error);
            goto done;
        }
        if (frames != expected_frames) {
            fprintf(stderr,
                "FAIL: %zu-byte probe used %zu fragment(s), expected %zu\n",
                lengths[i], frames, expected_frames);
            goto done;
        }
        if (udpc_hysteria_receive_udp(client, 8000u, &response,
                                      error, sizeof(error)) != 0) {
            fprintf(stderr, "FAIL: receive %zu-byte UDP echo response: %s\n",
                    lengths[i], error);
            goto done;
        }
        if (response.port != echo_port ||
            !(raw_echo
                ? valid_raw_echo_response(&response, payload, lengths[i])
                : valid_echo_response(&response, payload, lengths[i]))) {
            fprintf(stderr,
                "FAIL: %zu-byte UDP echo response did not contain the exact payload "
                "(reply_bytes=%zu reply_port=%u)\n",
                lengths[i], response.data_len, response.port);
            goto done;
        }
        printf("PASS: C UDP echo; mode=%s payload_bytes=%zu fragments=%zu "
               "response_bytes=%zu endpoint=%.*s:%u session_id=%u\n",
               raw_echo ? "raw" : "formatted", lengths[i], frames,
               response.data_len,
               (int)response.host_len, response.host, response.port,
               connect_result.session_id);
        udpc_udp_datagram_free(&response);
    }

    success = 1;

done:
    udpc_udp_datagram_free(&response);
    udpc_hysteria_close(client);
    return success ? 0 : 1;
}