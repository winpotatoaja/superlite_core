#define _POSIX_C_SOURCE 200809L
#include "udpc_quic_gnutls_tls.h"
#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void set_error(char *dst, size_t cap, const char *what, int code)
{
    if (dst == NULL || cap == 0) return;
    if (code == 0) (void)snprintf(dst, cap, "%s", what);
    else (void)snprintf(dst, cap, "%s: %s", what, gnutls_strerror(code));
}

static int is_ip_literal(const char *host)
{
    struct in_addr v4;
    struct in6_addr v6;
    return inet_pton(AF_INET, host, &v4) == 1 ||
           inet_pton(AF_INET6, host, &v6) == 1;
}

static ngtcp2_conn *get_ngtcp2_conn(ngtcp2_crypto_conn_ref *ref)
{
    struct udpc_quic_tls *tls;
    if (ref == NULL || ref->user_data == NULL) return NULL;
    tls = (struct udpc_quic_tls *)ref->user_data;
    return tls->conn;
}

int udpc_quic_tls_init(struct udpc_quic_tls *tls, const char *server_name,
                       int allow_insecure, char *error, size_t error_cap)
{
    int rv;
    gnutls_datum_t alpn;

    if (tls == NULL || server_name == NULL || server_name[0] == '\0') {
        errno = EINVAL;
        set_error(error, error_cap, "server name is required for Auto-SNI", 0);
        return -1;
    }
    memset(tls, 0, sizeof(*tls));
    tls->server_name = strdup(server_name);
    if (tls->server_name == NULL) {
        set_error(error, error_cap, "allocate server name", 0);
        return -1;
    }
    tls->allow_insecure = allow_insecure ? 1 : 0;

    rv = gnutls_global_init();
    if (rv < 0) {
        set_error(error, error_cap, "gnutls_global_init", rv);
        goto fail;
    }
    tls->global_initialized = 1;

    rv = gnutls_certificate_allocate_credentials(&tls->credentials);
    if (rv < 0) {
        set_error(error, error_cap, "allocate GnuTLS certificate credentials", rv);
        goto fail;
    }
    if (!tls->allow_insecure) {
        rv = gnutls_certificate_set_x509_system_trust(tls->credentials);
        if (rv <= 0) {
            set_error(error, error_cap, "load system CA trust store", rv);
            goto fail;
        }
    }

    rv = gnutls_init(&tls->session, GNUTLS_CLIENT);
    if (rv < 0) {
        set_error(error, error_cap, "gnutls_init", rv);
        goto fail;
    }
    rv = gnutls_set_default_priority(tls->session);
    if (rv < 0) {
        set_error(error, error_cap, "set default GnuTLS priority", rv);
        goto fail;
    }
    {
        const char *position = NULL;
        rv = gnutls_priority_set_direct(tls->session,
                                       "NORMAL:-VERS-ALL:+VERS-TLS1.3",
                                       &position);
        if (rv < 0) {
            set_error(error, error_cap, "require TLS 1.3", rv);
            goto fail;
        }
    }
    rv = gnutls_credentials_set(tls->session, GNUTLS_CRD_CERTIFICATE,
                                tls->credentials);
    if (rv < 0) {
        set_error(error, error_cap, "attach certificate credentials", rv);
        goto fail;
    }

    /* crypto/tls omits SNI for IP literals; mirror that behavior. */
    if (!is_ip_literal(server_name)) {
        rv = gnutls_server_name_set(tls->session, GNUTLS_NAME_DNS,
                                    server_name, strlen(server_name));
        if (rv < 0) {
            set_error(error, error_cap, "set automatic TLS SNI", rv);
            goto fail;
        }
    }
    alpn.data = (unsigned char *)"h3";
    alpn.size = 2;
    rv = gnutls_alpn_set_protocols(tls->session, &alpn, 1,
                                   GNUTLS_ALPN_MANDATORY);
    if (rv < 0) {
        set_error(error, error_cap, "configure ALPN h3", rv);
        goto fail;
    }
    if (!tls->allow_insecure)
        gnutls_session_set_verify_cert(tls->session, server_name, 0);

    tls->conn_ref.get_conn = get_ngtcp2_conn;
    tls->conn_ref.user_data = tls;
    gnutls_session_set_ptr(tls->session, &tls->conn_ref);
    if (ngtcp2_crypto_gnutls_configure_client_session(tls->session) != 0) {
        set_error(error, error_cap, "configure ngtcp2 GnuTLS QUIC hooks", 0);
        goto fail;
    }

    tls->initialized = 1;
    if (error != NULL && error_cap > 0) error[0] = '\0';
    return 0;

fail:
    udpc_quic_tls_destroy(tls);
    return -1;
}

int udpc_quic_tls_bind(struct udpc_quic_tls *tls, ngtcp2_conn *conn,
                       char *error, size_t error_cap)
{
    if (tls == NULL || !tls->initialized || tls->session == NULL || conn == NULL) {
        errno = EINVAL;
        set_error(error, error_cap, "invalid TLS/QUIC bind state", 0);
        return -1;
    }
    tls->conn = conn;
    ngtcp2_conn_set_tls_native_handle(conn, tls->session);
    if (error != NULL && error_cap > 0) error[0] = '\0';
    return 0;
}

int udpc_quic_tls_check_negotiated(struct udpc_quic_tls *tls,
                                   char *error, size_t error_cap)
{
    gnutls_datum_t selected;
    int rv;
    if (tls == NULL || !tls->initialized || tls->session == NULL || tls->conn == NULL) {
        errno = EINVAL;
        set_error(error, error_cap, "TLS handshake has not been bound to QUIC", 0);
        return -1;
    }
    rv = gnutls_alpn_get_selected_protocol(tls->session, &selected);
    if (rv < 0 || selected.size != 2 || memcmp(selected.data, "h3", 2) != 0) {
        errno = EPROTO;
        set_error(error, error_cap, "server did not negotiate ALPN h3", rv);
        return -1;
    }
    if (!tls->allow_insecure) {
        unsigned int status = 0;
        rv = gnutls_certificate_verify_peers3(tls->session, tls->server_name, &status);
        if (rv < 0 || status != 0) {
            errno = EACCES;
            if (error != NULL && error_cap > 0)
                (void)snprintf(error, error_cap,
                    "TLS certificate verification failed (gnutls=%s, status=0x%x)",
                    rv < 0 ? gnutls_strerror(rv) : "ok", status);
            return -1;
        }
    }
    if (error != NULL && error_cap > 0) error[0] = '\0';
    return 0;
}

void udpc_quic_tls_destroy(struct udpc_quic_tls *tls)
{
    if (tls == NULL) return;
    if (tls->session != NULL) {
        gnutls_deinit(tls->session);
        tls->session = NULL;
    }
    if (tls->credentials != NULL) {
        gnutls_certificate_free_credentials(tls->credentials);
        tls->credentials = NULL;
    }
    if (tls->global_initialized) {
        gnutls_global_deinit();
        tls->global_initialized = 0;
    }
    free(tls->server_name);
    tls->server_name = NULL;
    tls->conn = NULL;
    tls->initialized = 0;
}
