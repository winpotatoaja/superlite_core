#ifndef UDPC_QUIC_GNUTLS_TLS_H
#define UDPC_QUIC_GNUTLS_TLS_H
#include <stddef.h>
#include <gnutls/gnutls.h>
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_gnutls.h>
#ifdef __cplusplus
extern "C" {
#endif
struct udpc_quic_tls {
    gnutls_certificate_credentials_t credentials;
    gnutls_session_t session;
    ngtcp2_crypto_conn_ref conn_ref;
    ngtcp2_conn *conn;
    char *server_name;
    int allow_insecure;
    int global_initialized;
    int initialized;
};
int udpc_quic_tls_init(struct udpc_quic_tls *tls, const char *server_name,
                       int allow_insecure, char *error, size_t error_cap);
int udpc_quic_tls_bind(struct udpc_quic_tls *tls, ngtcp2_conn *conn,
                       char *error, size_t error_cap);
int udpc_quic_tls_check_negotiated(struct udpc_quic_tls *tls,
                                   char *error, size_t error_cap);
void udpc_quic_tls_destroy(struct udpc_quic_tls *tls);
#ifdef __cplusplus
}
#endif
#endif
