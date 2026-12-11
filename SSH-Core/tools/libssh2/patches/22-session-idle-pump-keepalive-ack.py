#!/usr/bin/env python3
"""Add a bounded session-level packet pump and acknowledged keepalive support."""
from pathlib import Path
import sys

MARKER = ".passwall-session-pump-keepalive-ack-patched"


def once(src: str, old: str, new: str, label: str) -> str:
    count = src.count(old)
    if count != 1:
        raise RuntimeError(f"{label}: expected one exact anchor, found {count}")
    return src.replace(old, new, 1)


def patch_session_fields(root: Path) -> None:
    path = root / "src/libssh2_priv.h"
    src = path.read_text()
    old = (
        "    int keepalive_interval;\n"
        "    int keepalive_want_reply;\n"
        "    time_t keepalive_last_sent;\n"
        "    unsigned char keepalive_data[32];\n"
    )
    new = (
        old +
        "    int keepalive_send_pending;\n"
        "    int keepalive_reply_pending;\n"
        "    int keepalive_reply_received;\n"
        "    int keepalive_reply_success;\n"
    )
    path.write_text(once(src, old, new, "extend keepalive operation state"))


def patch_keepalive(root: Path) -> None:
    path = root / "src/keepalive.c"
    src = path.read_text()

    old = r'''    now = time(NULL);

    if(session->keepalive_last_sent + session->keepalive_interval <= now) {
        /* Format is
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
            *seconds_to_next = session->keepalive_interval;
    }
    else if(seconds_to_next) {
        *seconds_to_next = (int) (session->keepalive_last_sent - now)
            + session->keepalive_interval;
    }

    return 0;
}'''

    new = r'''    now = time(NULL);

    if(session->keepalive_send_pending ||
       (!session->keepalive_reply_pending &&
        session->keepalive_last_sent + session->keepalive_interval <= now)) {
        /* Format is
           "SSH_MSG_GLOBAL_REQUEST || 4-byte len || str || want-reply".
           The session owns the exact packet bytes across EAGAIN retries. */
        static const unsigned char keepalive_template[]
            = "\x50\x00\x00\x00\x15keepalive@libssh2.orgW";
        size_t len = sizeof(keepalive_template) - 1U;
        int rc;

        if(!session->keepalive_send_pending) {
            memcpy(session->keepalive_data, keepalive_template, len);
            session->keepalive_data[len - 1U] =
                (unsigned char)session->keepalive_want_reply;
        }

        rc = _libssh2_transport_send(session, session->keepalive_data,
                                     len, NULL, 0);
        if(rc == LIBSSH2_ERROR_EAGAIN) {
            session->keepalive_send_pending = 1;
            return rc;
        }
        if(rc) {
            session->keepalive_send_pending = 0;
            _libssh2_error(session, LIBSSH2_ERROR_SOCKET_SEND,
                           "Unable to send keepalive message");
            return rc;
        }

        session->keepalive_send_pending = 0;
        session->keepalive_last_sent = now;
        if(session->keepalive_want_reply)
            session->keepalive_reply_pending = 1;
        if(seconds_to_next)
            *seconds_to_next = session->keepalive_interval;
    }
    else if(seconds_to_next) {
        if(session->keepalive_reply_pending)
            *seconds_to_next = session->keepalive_interval;
        else
            *seconds_to_next = (int) (session->keepalive_last_sent - now)
                + session->keepalive_interval;
    }

    return 0;
}'''
    src = once(src, old, new,
               "make keepalive send retry independent of wall-clock changes")

    reply_api = r'''
/*
 * libssh2_keepalive_get_reply()
 *
 * Consume the response to the most recently completed keepalive request.
 * A reply of either SSH_MSG_REQUEST_SUCCESS or SSH_MSG_REQUEST_FAILURE proves
 * that the peer processed the request and is responsive.
 */
LIBSSH2_API int
libssh2_keepalive_get_reply(LIBSSH2_SESSION *session, int *success)
{
    if(!session || !success)
        return LIBSSH2_ERROR_BAD_USE;
    if(!session->keepalive_reply_received)
        return LIBSSH2_ERROR_EAGAIN;

    *success = session->keepalive_reply_success;
    session->keepalive_reply_received = 0;
    return 0;
}
'''
    anchor = "\n    return 0;\n}\n"
    # Insert after the single keepalive_send function at end of this file.
    if not src.endswith(anchor):
        raise RuntimeError("keepalive_send end anchor not found")
    send_now_api = r'''
/*
 * libssh2_keepalive_send_now()
 *
 * Send a keepalive probe immediately. The caller is responsible for
 * scheduling this call with a monotonic clock. Pending writes still resume
 * from the same session-owned packet buffer; an outstanding reply prevents
 * a second probe from being queued.
 */
LIBSSH2_API int
libssh2_keepalive_send_now(LIBSSH2_SESSION *session)
{
    if(!session)
        return LIBSSH2_ERROR_BAD_USE;
    if(!session->keepalive_interval)
        return 0;
    if(session->keepalive_reply_pending && !session->keepalive_send_pending)
        return LIBSSH2_ERROR_EAGAIN;

    if(!session->keepalive_send_pending)
        session->keepalive_last_sent = 0;
    return libssh2_keepalive_send(session, NULL);
}
'''
    src = src[:-len(anchor)] + anchor + reply_api + send_now_api
    path.write_text(src)


def patch_packet_parser(root: Path) -> None:
    path = root / "src/packet.c"
    src = path.read_text()

    reply_cases = r'''        case SSH_MSG_REQUEST_SUCCESS:
        case SSH_MSG_REQUEST_FAILURE:
            if(datalen == 1 && session->keepalive_reply_pending) {
                session->keepalive_reply_pending = 0;
                session->keepalive_reply_received = 1;
                session->keepalive_reply_success =
                    (msg == SSH_MSG_REQUEST_SUCCESS);
                LIBSSH2_FREE(session, data);
                session->packAdd_state = libssh2_NB_state_idle;
                return 0;
            }
            break;

'''
    src = once(src, "        case SSH_MSG_GLOBAL_REQUEST:\n",
               reply_cases + "        case SSH_MSG_GLOBAL_REQUEST:\n",
               "consume keepalive global-request replies")

    pump = r'''/*
 * libssh2_session_pump()
 *
 * Process up to 64 complete SSH packets without requiring a channel read.
 * Channel payload packets are still queued in session->packets and remain
 * available to the regular channel APIs. Returns 1 whenever one or more
 * packets were consumed (including a full budget), 0 when no packet was
 * consumed and input is drained or would block on inbound data, EAGAIN when
 * packet processing is pinned on outbound I/O, or another negative
 * libssh2 error for a terminal protocol/socket failure.
 */
LIBSSH2_API int
libssh2_session_pump(LIBSSH2_SESSION *session)
{
    unsigned int packets = 0U;

    if(!session)
        return LIBSSH2_ERROR_BAD_USE;

    while(packets < 64U) {
        int rc = _libssh2_transport_read(session);
        /* _libssh2_transport_read() returns zero for most successfully
         * processed packets (including packets queued for channel consumers).
         * Count those as progress too; positive values are packet-type results
         * from handlers that return a message number. */
        if(rc >= 0) {
            packets++;
            continue;
        }
        if(rc == LIBSSH2_ERROR_EAGAIN) {
            if(session->packAdd_state != libssh2_NB_state_idle ||
               (session->socket_block_directions &
                LIBSSH2_SESSION_BLOCK_OUTBOUND))
                return rc;
            return packets > 0U ? 1 : 0;
        }
        if(rc < 0)
            return _libssh2_error(session, rc, "session packet pump");
        return packets > 0U ? 1 : 0;
    }

    return 1;
}

'''
    anchor = "/*\n * _libssh2_packet_ask\n"
    src = once(src, anchor, pump + anchor,
               "add session-level bounded packet pump")
    path.write_text(src)


def patch_public_header(root: Path) -> None:
    path = root / "include/libssh2.h"
    src = path.read_text()
    anchor = (
        "LIBSSH2_API int libssh2_keepalive_send(LIBSSH2_SESSION *session,\n"
        "                                       int *seconds_to_next);\n"
    )
    new = (
        anchor +
        "\n"
        "/* Consume the response to the outstanding keepalive request. */\n"
        "LIBSSH2_API int libssh2_keepalive_get_reply(LIBSSH2_SESSION *session,\n"
        "                                            int *success);\n"
        "/* Send a keepalive immediately; schedule calls with a monotonic clock. */\n"
        "LIBSSH2_API int libssh2_keepalive_send_now(LIBSSH2_SESSION *session);\n"
        "\n"
        "/* Process session-level SSH packets while preserving queued channel data.\n"
        " * Returns 1 when its bounded packet budget is exhausted. */\n"
        "LIBSSH2_API int libssh2_session_pump(LIBSSH2_SESSION *session);\n"
    )
    path.write_text(once(src, anchor, new,
                         "declare session pump and keepalive reply APIs"))


def patch(root: Path) -> None:
    if not (root / ".passwall-crypto-error-hardening-patched").is_file():
        raise RuntimeError("Session pump requires the keepalive EAGAIN hardening patch")
    if '#define LIBSSH2_VERSION "1.11.1"' not in (root / "include/libssh2.h").read_text():
        raise RuntimeError("Session pump patch is pinned to libssh2 1.11.1")
    if (root / MARKER).exists():
        raise RuntimeError("Session pump and keepalive ACK patch marker already exists")

    patch_session_fields(root)
    patch_keepalive(root)
    patch_packet_parser(root)
    patch_public_header(root)
    (root / MARKER).write_text(
        "Session-level packet pump, keepalive ACK handling and monotonic-safe EAGAIN retry\n"
    )
    print("PASS: session packet pump and acknowledged keepalive support applied")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: session-idle-pump-keepalive-ack.py LIBSSH2_SOURCE_DIR")
    try:
        patch(Path(sys.argv[1]))
    except Exception as exc:
        print("FAIL: " + str(exc), file=sys.stderr)
        raise SystemExit(2)
