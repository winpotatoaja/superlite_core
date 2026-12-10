#!/usr/bin/env python3
"""Final transport and HMAC hardening for the production libssh2 source."""
from pathlib import Path
import sys

MARKER = ".passwall-crypto-error-hardening-patched"


def once(src: str, old: str, new: str, label: str) -> str:
    count = src.count(old)
    if count != 1:
        raise RuntimeError(f"{label}: expected one exact anchor, found {count}")
    return src.replace(old, new, 1)


def bounds(src: str, signature: str):
    start = src.find(signature)
    if start < 0 or src.find(signature, start + 1) >= 0:
        raise RuntimeError("expected exactly one function: " + signature)
    brace = src.find("{", start)
    depth = 0
    quote_char = None
    line_comment = block_comment = False
    i = brace
    while i < len(src):
        c = src[i]
        n = src[i + 1] if i + 1 < len(src) else ""
        if line_comment:
            if c == "\n": line_comment = False
        elif block_comment:
            if c == "*" and n == "/":
                block_comment = False
                i += 2
                continue
        elif quote_char:
            if c == "\\": i += 2; continue
            if c == quote_char: quote_char = None
        elif c == "/" and n == "/":
            line_comment = True; i += 2; continue
        elif c == "/" and n == "*":
            block_comment = True; i += 2; continue
        elif c in ("'", '"'):
            quote_char = c
        elif c == "{": depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0: return start, i + 1
        i += 1
    raise RuntimeError("unterminated function: " + signature)


def patch_fullpacket(root: Path) -> None:
    path = root / "src/transport.c"
    src = path.read_text()
    sig = "static int\nfullpacket(LIBSSH2_SESSION * session, int encrypted"
    start, end = bounds(src, sig)
    fn = src[start:end]

    old_mac_error = (
        "                if(mac_rc)\n"
        "                    return LIBSSH2_ERROR_MAC_FAILURE;\n"
    )
    cleanup_mac_error = (
        "                if(mac_rc) {\n"
        "                    if(p->payload) {\n"
        "                        LIBSSH2_FREE(session, p->payload);\n"
        "                        p->payload = NULL;\n"
        "                    }\n"
        "                    return LIBSSH2_ERROR_MAC_FAILURE;\n"
        "                }\n"
    )
    if fn.count(old_mac_error) != 2:
        raise RuntimeError(
            "fullpacket MAC cleanup: expected 2 mac_rc error blocks, found "
            + str(fn.count(old_mac_error))
        )
    fn = fn.replace(old_mac_error, cleanup_mac_error)

    # R64 already has an ETM upper-bound check after successful MAC verification
    # and decryption. Keep it; add the minimum check for both modes below.
    etm_upper_bound = "                if(p->padding_length > p->packet_length - 1U) {\n"
    if fn.count(etm_upper_bound) != 1:
        raise RuntimeError("R64 ETM padding upper-bound check not found exactly once")

    # Do not inspect the minimum padding value before authentication. A bad MAC
    # must remain a MAC failure regardless of the unauthenticated padding byte.
    padding_anchor = "        session->remote.seqno++;\n"
    padding_replacement = (
        "        if(session->fullpacket_macstate == LIBSSH2_MAC_CONFIRMED &&\n"
        "           (p->padding_length < 4U ||\n"
        "            p->padding_length > p->packet_length - 1U)) {\n"
        "            if(p->payload) {\n"
        "                LIBSSH2_FREE(session, p->payload);\n"
        "                p->payload = NULL;\n"
        "            }\n"
        "            return LIBSSH2_ERROR_PROTO;\n"
        "        }\n\n"
        "        session->remote.seqno++;\n"
    )
    fn = once(fn, padding_anchor, padding_replacement,
              "add authenticated minimum/maximum SSH padding validation")
    path.write_text(src[:start] + fn + src[end:])


def validate_transport_read(root: Path) -> None:
    """Keep only the existing pre-MAC upper-bound sanity check."""
    path = root / "src/transport.c"
    src = path.read_text()
    sig = "static int _libssh2_transport_read_impl(LIBSSH2_SESSION * session)"
    start, end = bounds(src, sig)
    fn = src[start:end]
    old_upper = (
        "                    if(p->padding_length > p->packet_length - 1) {\n"
        "                        return LIBSSH2_ERROR_DECRYPT;\n"
        "                    }\n"
    )
    if fn.count(old_upper) != 1:
        raise RuntimeError("legacy pre-MAC padding upper-bound check missing or duplicated")
    if "p->padding_length < 4U" in fn:
        raise RuntimeError("minimum padding must not be checked before MAC verification")


def patch_hmac_init_validation(root: Path) -> None:
    path = root / "src/mac.c"
    src = path.read_text()
    sig = "static int\nmac_method_hmac_sha2_256_init("
    start, end = bounds(src, sig)
    fn = src[start:end]
    old = (
        "    *abstract = NULL;\n"
        "    *free_key = 0;\n"
    )
    new = (
        "    if(!abstract || !free_key)\n"
        "        return 1;\n"
        "    *abstract = NULL;\n"
        "    *free_key = 0;\n"
        "    if(!session || !key)\n"
        "        return 1;\n"
    )
    fn = once(fn, old, new, "validate HMAC init callback arguments")
    path.write_text(src[:start] + fn + src[end:])


def patch_force_dup_test_path(root: Path) -> None:
    path = root / "src/mac.c"
    src = path.read_text()
    old = "#if OPENSSL_VERSION_NUMBER >= 0x30000030L\n"
    new = (
        "#if OPENSSL_VERSION_NUMBER >= 0x30000030L && \\\n"
        "    !defined(LIBSSH2_TEST_FORCE_EVP_MAC_CTX_DUP)\n"
    )
    src = once(src, old, new,
               "add test-only switch for the EVP_MAC_CTX_dup compatibility path")
    path.write_text(src)


def patch_mac_test_accessors(root: Path) -> None:
    path = root / "src/mac.c"
    src = path.read_text()
    anchor = "#endif /* OpenSSL 3 HMAC-SHA256 context reuse */\n"
    test_api = r'''#if defined(LIBSSH2_TEST_HMAC_CALLBACKS)
/* The hash callback is defined immediately below these test-only accessors. */
static int mac_method_hmac_sha2_256_hash(LIBSSH2_SESSION *session,
                                         unsigned char *out, uint32_t seqno,
                                         const unsigned char *packet,
                                         size_t packet_len,
                                         const unsigned char *addtl,
                                         size_t addtl_len, void **abstract);

/* Test-build-only access to the actual static R65-B callbacks. No failure
 * injection or test hook is present in production builds. */
int libssh2_test_hmac256_init(LIBSSH2_SESSION *session, unsigned char *key,
                              int *free_key, void **abstract)
{
    return mac_method_hmac_sha2_256_init(session, key, free_key, abstract);
}

int libssh2_test_hmac256_hash(LIBSSH2_SESSION *session, unsigned char *out,
                              uint32_t seqno, const unsigned char *packet,
                              size_t packet_len, const unsigned char *addtl,
                              size_t addtl_len, void **abstract)
{
    return mac_method_hmac_sha2_256_hash(session, out, seqno, packet,
                                         packet_len, addtl, addtl_len, abstract);
}

int libssh2_test_hmac256_dtor(LIBSSH2_SESSION *session, void **abstract)
{
    return mac_method_hmac_sha2_256_dtor(session, abstract);
}

int libssh2_test_hmac256_invalidate(void **abstract)
{
    LIBSSH2_HMAC_SHA256_STATE *state;
    if(!abstract || !*abstract)
        return 1;
    state = (LIBSSH2_HMAC_SHA256_STATE *)*abstract;
    EVP_MAC_CTX_free(state->ctx);
    state->ctx = NULL;
    return 0;
}
#endif
'''
    if src.count(anchor) != 1:
        raise RuntimeError("R65-B HMAC insertion point not unique")
    src = src.replace(anchor, test_api + anchor, 1)
    path.write_text(src)


def patch_keepalive_retry(root: Path) -> None:
    """Make the SSH keepalive send resumable after nonblocking EAGAIN.

    transport_send() requires the same data pointer and length on every retry.
    Keep the small global-request packet inside LIBSSH2_SESSION so a retry from
    the application uses stable storage even after the previous call returns.
    """
    priv_path = root / "src/libssh2_priv.h"
    priv_src = priv_path.read_text()
    old_fields = (
        "    int keepalive_interval;\n"
        "    int keepalive_want_reply;\n"
        "    time_t keepalive_last_sent;\n"
    )
    new_fields = (
        "    int keepalive_interval;\n"
        "    int keepalive_want_reply;\n"
        "    time_t keepalive_last_sent;\n"
        "    unsigned char keepalive_data[sizeof(\\\"\\\\x50\\\\x00\\\\x00\\\\x00\\\\x15keepalive@libssh2.orgW\\\") - 1U];\n"
    )
    priv_src = once(priv_src, old_fields, new_fields,
                    "add persistent libssh2 keepalive packet storage")
    priv_path.write_text(priv_src)

    keepalive_path = root / "src/keepalive.c"
    keepalive_src = keepalive_path.read_text()
    old_send = r'''        /* Format is
           "SSH_MSG_GLOBAL_REQUEST || 4-byte len || str || want-reply". */
        unsigned char keepalive_data[]
            = "\x50\x00\x00\x00\x15keepalive@libssh2.orgW";
        size_t len = sizeof(keepalive_data) - 1;
        int rc;

        keepalive_data[len - 1] =
            (unsigned char)session->keepalive_want_reply;

        rc = _libssh2_transport_send(session, keepalive_data, len, NULL, 0);
        /* Silently ignore PACKET_EAGAIN here: if the write buffer is
           already full, sending another keepalive is not useful. */
        if(rc && rc != LIBSSH2_ERROR_EAGAIN) {
            _libssh2_error(session, LIBSSH2_ERROR_SOCKET_SEND,
                           "Unable to send keepalive message");
            return rc;
        }

        session->keepalive_last_sent = now;
        if(seconds_to_next)
            *seconds_to_next = session->keepalive_interval;'''
    new_send = r'''        /* Format is
           "SSH_MSG_GLOBAL_REQUEST || 4-byte len || str || want-reply".
           Storage belongs to the session because transport_send() requires
           identical pointer/length arguments when resuming a partial write. */
        static const unsigned char keepalive_template[]
            = "\x50\x00\x00\x00\x15keepalive@libssh2.orgW";
        size_t len = sizeof(keepalive_template) - 1U;
        int rc;

        memcpy(session->keepalive_data, keepalive_template, len);
        session->keepalive_data[len - 1U] =
            (unsigned char)session->keepalive_want_reply;

        rc = _libssh2_transport_send(session, session->keepalive_data,
                                     len, NULL, 0);
        if(rc == LIBSSH2_ERROR_EAGAIN) {
            /* Keep keepalive_last_sent unchanged. The caller must retry this
             * same session-owned buffer after the reported socket direction
             * becomes ready. */
            return rc;
        }
        if(rc) {
            _libssh2_error(session, LIBSSH2_ERROR_SOCKET_SEND,
                           "Unable to send keepalive message");
            return rc;
        }

        session->keepalive_last_sent = now;
        if(seconds_to_next)
            *seconds_to_next = session->keepalive_interval;'''
    if keepalive_src.count(old_send) != 1:
        raise RuntimeError(
            "keepalive send block: expected exactly one original block, found "
            + str(keepalive_src.count(old_send))
        )
    keepalive_src = keepalive_src.replace(old_send, new_send, 1)
    keepalive_path.write_text(keepalive_src)


def patch(root: Path) -> None:
    if not (root / ".passwall-r64-portable-aes-ctr-patched").is_file():
        raise RuntimeError("Crypto error hardening requires the AES-CTR transport patch")
    if not (root / ".passwall-r65b-hmac-context-reuse-patched").is_file():
        raise RuntimeError("Crypto error hardening requires persistent HMAC contexts")
    if '#define LIBSSH2_VERSION "1.11.1"' not in (root / "include/libssh2.h").read_text():
        raise RuntimeError("Crypto error hardening is pinned to libssh2 1.11.1")
    if (root / MARKER).exists():
        raise RuntimeError("Crypto error hardening patch marker already exists")
    patch_fullpacket(root)
    validate_transport_read(root)
    patch_hmac_init_validation(root)
    patch_force_dup_test_path(root)
    patch_mac_test_accessors(root)
    patch_keepalive_retry(root)
    (root / MARKER).write_text(
        "Crypto error hardening: MAC RX cleanup and post-auth minimum SSH padding validation\n"
    )
    print("PASS: MAC cleanup, authenticated padding validation, HMAC initialization guards and test-only accessors applied")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: crypto-error-path-hardening.py LIBSSH2_SOURCE_DIR")
    try:
        patch(Path(sys.argv[1]))
    except Exception as exc:
        print("FAIL: " + str(exc), file=sys.stderr)
        raise SystemExit(2)
