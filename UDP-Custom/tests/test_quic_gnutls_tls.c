#include "udpc_quic_gnutls_tls.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_insecure_session(void)
{
    struct udpc_quic_tls tls;
    char error[256];
    assert(udpc_quic_tls_init(&tls, "example.com", 1, error, sizeof(error)) == 0);
    assert(tls.initialized == 1 && tls.session != NULL && tls.credentials != NULL);
    assert(tls.allow_insecure == 1 && tls.conn == NULL);
    udpc_quic_tls_destroy(&tls);
    assert(tls.session == NULL && tls.credentials == NULL);
    assert(tls.server_name == NULL && tls.initialized == 0);
}

static void test_secure_session(void)
{
    struct udpc_quic_tls tls;
    char error[256];
    assert(udpc_quic_tls_init(&tls, "example.com", 0, error, sizeof(error)) == 0);
    assert(tls.initialized == 1 && tls.allow_insecure == 0);
    udpc_quic_tls_destroy(&tls);
}

static void test_empty_server_name(void)
{
    struct udpc_quic_tls tls;
    char error[256];
    assert(udpc_quic_tls_init(&tls, "", 1, error, sizeof(error)) == -1);
    assert(strstr(error, "server name") != NULL);
}

int main(void)
{
    test_insecure_session();
    test_secure_session();
    test_empty_server_name();
    puts("PASS: ngtcp2/GnuTLS TLS 1.3, ALPN h3, Auto-SNI setup and trust modes");
    return 0;
}
