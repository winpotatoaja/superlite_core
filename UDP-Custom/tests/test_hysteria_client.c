#include "udpc_quic_transport.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_required_config(void)
{
    struct udpc_hysteria_client *client = NULL;
    struct udpc_hysteria_result result;
    char error[256];
    assert(udpc_hysteria_connect(NULL, &client, &result, error, sizeof(error)) == -1);
    assert(client == NULL);
    assert(strstr(error, "server") != NULL);
}

static void test_null_output_rejected(void)
{
    struct udpc_hysteria_config config;
    struct udpc_hysteria_result result;
    char error[256];
    memset(&config, 0, sizeof(config));
    assert(udpc_hysteria_connect(&config, NULL, &result, error, sizeof(error)) == -1);
}

static void test_receive_window_range(void)
{
    struct udpc_hysteria_config config;
    struct udpc_hysteria_client *client = NULL;
    struct udpc_hysteria_result result;
    char error[256];

    memset(&config, 0, sizeof(config));
    config.transport.server_host = "127.0.0.1";
    config.transport.port_spec = "443";
    config.username = "test";
    config.password = "test";
    config.receive_window_mib = 17;

    assert(udpc_hysteria_connect(&config, &client, &result,
                                 error, sizeof(error)) == -1);
    assert(client == NULL);
    assert(strstr(error, "Receive Window") != NULL);
}

static void test_connection_receive_window_range(void)
{
    struct udpc_hysteria_config config;
    struct udpc_hysteria_client *client = NULL;
    struct udpc_hysteria_result result;
    char error[256];

    memset(&config, 0, sizeof(config));
    config.transport.server_host = "127.0.0.1";
    config.transport.port_spec = "443";
    config.username = "test";
    config.password = "test";
    config.receive_window_mib = 16;
    config.connection_receive_window_mib = 15;

    assert(udpc_hysteria_connect(&config, &client, &result,
                                 error, sizeof(error)) == -1);
    assert(client == NULL);
    assert(strstr(error, "TCP connection receive window") != NULL);
}

static void test_idle_timeout_range(void)
{
    struct udpc_hysteria_config config;
    struct udpc_hysteria_client *client = NULL;
    struct udpc_hysteria_result result;
    char error[256];

    memset(&config, 0, sizeof(config));
    config.transport.server_host = "127.0.0.1";
    config.transport.port_spec = "443";
    config.username = "test";
    config.password = "test";
    config.udp_idle_timeout_sec = 29;

    assert(udpc_hysteria_connect(&config, &client, &result,
                                 error, sizeof(error)) == -1);
    assert(client == NULL);
    assert(strstr(error, "UDP idle timeout") != NULL);
}

static void test_pmtud_flag_range(void)
{
    struct udpc_hysteria_config config;
    struct udpc_hysteria_client *client = NULL;
    struct udpc_hysteria_result result;
    char error[256];

    memset(&config, 0, sizeof(config));
    config.transport.server_host = "127.0.0.1";
    config.transport.port_spec = "443";
    config.username = "test";
    config.password = "test";
    config.disable_pmtud = 2;

    assert(udpc_hysteria_connect(&config, &client, &result,
                                 error, sizeof(error)) == -1);
    assert(client == NULL);
    assert(strstr(error, "Disable Path MTU Discovery") != NULL);
}

int main(void)
{
    test_required_config();
    test_null_output_rejected();
    test_receive_window_range();
    test_connection_receive_window_range();
    test_idle_timeout_range();
    test_pmtud_flag_range();
    puts("PASS: Hysteria client validates receive window, idle timeout, and PMTUD settings");
    return 0;
}
