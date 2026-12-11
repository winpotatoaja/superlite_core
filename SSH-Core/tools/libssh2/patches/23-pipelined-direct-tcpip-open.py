#!/usr/bin/env python3
"""Add bounded pipelined direct-tcpip OPEN requests to libssh2 1.11.1.

SSH packet bytes remain serialized by libssh2's transport sender. Once an
OPEN packet is fully sent, its reply is matched independently by the local
channel ID, allowing several remote connection attempts to be outstanding.
"""
from pathlib import Path
import sys

MARKER = ".passwall-pipelined-direct-tcpip-open-patched"
MAX_INFLIGHT = 16


def once(src: str, old: str, new: str, label: str) -> str:
    count = src.count(old)
    if count != 1:
        raise RuntimeError(f"{label}: expected one exact anchor, found {count}")
    return src.replace(old, new, 1)


def patch_private_header(root: Path) -> None:
    path = root / "src/libssh2_priv.h"
    src = path.read_text()

    anchor = "struct _LIBSSH2_SESSION\n{\n"
    request_struct = r'''/*
 * One independent direct-tcpip OPEN operation. The send queue is serialized
 * because the SSH transport owns one partial-output packet at a time; sent
 * requests remain on the all-requests list until their matching reply arrives.
 */
struct _LIBSSH2_DIRECT_TCPIP_OPEN
{
    struct _LIBSSH2_DIRECT_TCPIP_OPEN *all_prev;
    struct _LIBSSH2_DIRECT_TCPIP_OPEN *all_next;
    struct _LIBSSH2_DIRECT_TCPIP_OPEN *send_prev;
    struct _LIBSSH2_DIRECT_TCPIP_OPEN *send_next;
    LIBSSH2_CHANNEL *channel;
    unsigned char *packet;
    size_t packet_len;
    unsigned char *message;
    size_t message_len;
    unsigned char local_id[4];
    packet_requirev_state_t reply_state;
    int state;
    int error;
    int send_queued;
};

'''
    src = once(src, anchor, request_struct + anchor,
               "add per-request direct-tcpip OPEN state")

    anchor = (
        "    size_t direct_shost_len;\n"
        "    size_t direct_message_len;\n"
    )
    fields = (
        anchor +
        "\n"
        "    /* Bounded asynchronous direct-tcpip OPEN queue. */\n"
        "    LIBSSH2_DIRECT_TCPIP_OPEN *direct_open_head;\n"
        "    LIBSSH2_DIRECT_TCPIP_OPEN *direct_open_tail;\n"
        "    LIBSSH2_DIRECT_TCPIP_OPEN *direct_open_send_head;\n"
        "    LIBSSH2_DIRECT_TCPIP_OPEN *direct_open_send_tail;\n"
        "    LIBSSH2_DIRECT_TCPIP_OPEN *direct_open_send_pending;\n"
        "    unsigned int direct_open_count;\n"
    )
    src = once(src, anchor, fields,
               "add session-level direct-tcpip OPEN lists")
    path.write_text(src)


def patch_channel(root: Path) -> None:
    path = root / "src/channel.c"
    src = path.read_text()
    if "PASSWALL_DIRECT_TCPIP_WINDOW_SIZE" not in src:
        raise RuntimeError("requires patch 15 direct-tcpip window control")

    anchor = r'''/*
 * libssh2_channel_direct_streamlocal_ex
 *
 * Tunnel TCP/IP connect through the SSH session to direct UNIX socket
 */
static LIBSSH2_CHANNEL *
channel_direct_streamlocal'''
    code = r'''#define LIBSSH2_DIRECT_TCPIP_OPEN_QUEUED 0
#define LIBSSH2_DIRECT_TCPIP_OPEN_SENT   1
#define LIBSSH2_DIRECT_TCPIP_OPEN_FAILED 2
#define LIBSSH2_DIRECT_TCPIP_OPEN_MAX    16U

static void direct_open_send_unlink(
    LIBSSH2_SESSION *session, LIBSSH2_DIRECT_TCPIP_OPEN *request)
{
    if(!request->send_queued)
        return;
    if(request->send_prev)
        request->send_prev->send_next = request->send_next;
    else
        session->direct_open_send_head = request->send_next;

    if(request->send_next)
        request->send_next->send_prev = request->send_prev;
    else
        session->direct_open_send_tail = request->send_prev;

    request->send_prev = NULL;
    request->send_next = NULL;
    request->send_queued = 0;
}

static void direct_open_all_unlink(
    LIBSSH2_SESSION *session, LIBSSH2_DIRECT_TCPIP_OPEN *request)
{
    if(request->all_prev)
        request->all_prev->all_next = request->all_next;
    else
        session->direct_open_head = request->all_next;

    if(request->all_next)
        request->all_next->all_prev = request->all_prev;
    else
        session->direct_open_tail = request->all_prev;

    request->all_prev = NULL;
    request->all_next = NULL;
    if(session->direct_open_count)
        session->direct_open_count--;
}

static void direct_open_release_channel(LIBSSH2_SESSION *session,
                                        LIBSSH2_CHANNEL *channel)
{
    unsigned char local_id[4];
    unsigned char *data = NULL;
    size_t data_len = 0U;

    if(!channel)
        return;

    /* An unconfirmed channel can still have peer-sent DATA queued against its
     * local ID. Drop those payload packets before removing the channel node. */
    channel->local.close = 1;
    channel->remote.close = 1;
    _libssh2_htonu32(local_id, channel->local.id);
    while(_libssh2_packet_ask(session, SSH_MSG_CHANNEL_DATA, &data,
                              &data_len, 1, local_id, 4) >= 0) {
        if(data)
            LIBSSH2_FREE(session, data);
        data = NULL;
    }
    while(_libssh2_packet_ask(session, SSH_MSG_CHANNEL_EXTENDED_DATA, &data,
                              &data_len, 1, local_id, 4) >= 0) {
        if(data)
            LIBSSH2_FREE(session, data);
        data = NULL;
    }

    if(channel->channel_type)
        LIBSSH2_FREE(session, channel->channel_type);
    _libssh2_list_remove(&channel->node);
    LIBSSH2_FREE(session, channel);
}

static void direct_open_release_request(LIBSSH2_SESSION *session,
                                        LIBSSH2_DIRECT_TCPIP_OPEN *request,
                                        int release_channel)
{
    if(!request)
        return;

    direct_open_send_unlink(session, request);
    direct_open_all_unlink(session, request);
    if(session->direct_open_send_pending == request)
        session->direct_open_send_pending = NULL;

    if(release_channel)
        direct_open_release_channel(session, request->channel);
    if(request->packet)
        LIBSSH2_FREE(session, request->packet);
    if(request->message)
        LIBSSH2_FREE(session, request->message);
    LIBSSH2_FREE(session, request);
}

/*
 * Resume queued OPEN packet transmission in FIFO order. A partially sent
 * packet stays at the queue head and must be retried with the same buffers.
 */
static int direct_open_flush_send_queue(
    LIBSSH2_SESSION *session, LIBSSH2_DIRECT_TCPIP_OPEN *request)
{
    int rc;
    if(!request || session->direct_open_send_head != request)
        return LIBSSH2_ERROR_EAGAIN;

    rc = _libssh2_transport_send(session, request->packet,
                                 request->packet_len,
                                 request->message,
                                 request->message_len);
    if(rc == LIBSSH2_ERROR_EAGAIN) {
        session->direct_open_send_pending = request;
        return rc;
    }

    session->direct_open_send_pending = NULL;
    direct_open_send_unlink(session, request);
    if(rc) {
        request->state = LIBSSH2_DIRECT_TCPIP_OPEN_FAILED;
        request->error = rc;
        return rc;
    }

    request->state = LIBSSH2_DIRECT_TCPIP_OPEN_SENT;
    LIBSSH2_FREE(session, request->packet);
    request->packet = NULL;
    request->packet_len = 0;
    LIBSSH2_FREE(session, request->message);
    request->message = NULL;
    request->message_len = 0;
    return 0;
}

/*
 * Begin a direct-tcpip OPEN without waiting for its remote confirmation.
 * Returns EAGAIN with *request_out == NULL only when the bounded in-flight
 * limit is full. If a request pointer is returned, the operation was accepted;
 * EAGAIN then means its packet is waiting for writable transport capacity.
 */
LIBSSH2_API int
libssh2_channel_direct_tcpip_open_start(
    LIBSSH2_SESSION *session, const char *host, int port,
    const char *shost, int sport,
    LIBSSH2_DIRECT_TCPIP_OPEN **request_out)
{
    LIBSSH2_DIRECT_TCPIP_OPEN *request = NULL;
    LIBSSH2_CHANNEL *channel = NULL;
    unsigned char *p;
    size_t host_len, shost_len, channel_type_len;
    int rc;

    if(request_out)
        *request_out = NULL;
    if(!session || !host || !*host || !shost || !*shost ||
       !request_out || port <= 0 || port > 65535 ||
       sport < 0 || sport > 65535)
        return LIBSSH2_ERROR_BAD_USE;

    if(session->direct_open_count >= LIBSSH2_DIRECT_TCPIP_OPEN_MAX)
        return LIBSSH2_ERROR_EAGAIN;

    host_len = strlen(host);
    shost_len = strlen(shost);
    channel_type_len = sizeof("direct-tcpip") - 1U;
    if(host_len > UINT32_MAX || shost_len > UINT32_MAX ||
       host_len > SIZE_MAX - 16U ||
       shost_len > SIZE_MAX - 16U - host_len)
        return LIBSSH2_ERROR_INVAL;

    request = LIBSSH2_CALLOC(session, sizeof(*request));
    if(!request)
        return _libssh2_error(session, LIBSSH2_ERROR_ALLOC,
                              "Unable to allocate direct-tcpip OPEN request");

    channel = LIBSSH2_CALLOC(session, sizeof(*channel));
    if(!channel) {
        LIBSSH2_FREE(session, request);
        return _libssh2_error(session, LIBSSH2_ERROR_ALLOC,
                              "Unable to allocate direct-tcpip channel");
    }

    channel->channel_type = LIBSSH2_ALLOC(session, channel_type_len);
    if(!channel->channel_type) {
        LIBSSH2_FREE(session, channel);
        LIBSSH2_FREE(session, request);
        return _libssh2_error(session, LIBSSH2_ERROR_ALLOC,
                              "Unable to allocate direct-tcpip channel type");
    }
    memcpy(channel->channel_type, "direct-tcpip", channel_type_len);
    channel->channel_type_len = channel_type_len;
    channel->local.id = _libssh2_channel_nextid(session);
    channel->remote.window_size = PASSWALL_DIRECT_TCPIP_WINDOW_SIZE;
    channel->remote.window_size_initial = PASSWALL_DIRECT_TCPIP_WINDOW_SIZE;
    channel->remote.packet_size = LIBSSH2_CHANNEL_PACKET_DEFAULT;
    channel->session = session;
    _libssh2_list_add(&session->channels, &channel->node);

    request->channel = channel;
    request->state = LIBSSH2_DIRECT_TCPIP_OPEN_QUEUED;
    request->packet_len = channel_type_len + 17U;
    request->packet = LIBSSH2_ALLOC(session, request->packet_len);
    request->message_len = host_len + shost_len + 16U;
    request->message = LIBSSH2_ALLOC(session, request->message_len);
    if(!request->packet || !request->message) {
        direct_open_release_channel(session, channel);
        if(request->packet)
            LIBSSH2_FREE(session, request->packet);
        if(request->message)
            LIBSSH2_FREE(session, request->message);
        LIBSSH2_FREE(session, request);
        return _libssh2_error(session, LIBSSH2_ERROR_ALLOC,
                              "Unable to allocate direct-tcpip OPEN packet");
    }

    p = request->packet;
    *(p++) = SSH_MSG_CHANNEL_OPEN;
    _libssh2_store_str(&p, "direct-tcpip", channel_type_len);
    _libssh2_store_u32(&p, channel->local.id);
    _libssh2_store_u32(&p, PASSWALL_DIRECT_TCPIP_WINDOW_SIZE);
    _libssh2_store_u32(&p, LIBSSH2_CHANNEL_PACKET_DEFAULT);
    _libssh2_htonu32(request->local_id, channel->local.id);

    p = request->message;
    _libssh2_store_str(&p, host, host_len);
    _libssh2_store_u32(&p, (uint32_t)port);
    _libssh2_store_str(&p, shost, shost_len);
    _libssh2_store_u32(&p, (uint32_t)sport);

    request->all_prev = session->direct_open_tail;
    if(session->direct_open_tail)
        session->direct_open_tail->all_next = request;
    else
        session->direct_open_head = request;
    session->direct_open_tail = request;
    session->direct_open_count++;

    request->send_prev = session->direct_open_send_tail;
    if(session->direct_open_send_tail)
        session->direct_open_send_tail->send_next = request;
    else
        session->direct_open_send_head = request;
    session->direct_open_send_tail = request;
    request->send_queued = 1;

    *request_out = request;

    /* Never resume another request's partial packet from this token. */
    if(session->direct_open_send_pending ||
       session->direct_open_send_head != request)
        return 0;

    rc = direct_open_flush_send_queue(session, request);
    if(rc == LIBSSH2_ERROR_EAGAIN)
        return rc;
    if(rc)
        return 0; /* the accepted request carries the error for open_poll() */
    return 0;
}

/*
 * Poll one accepted OPEN. Replies are matched by the recipient's local
 * channel ID, so confirmations can arrive in any order. A completed request
 * is consumed and *request_io is set to NULL.
 */
LIBSSH2_API int
libssh2_channel_direct_tcpip_open_poll(
    LIBSSH2_DIRECT_TCPIP_OPEN **request_io,
    LIBSSH2_CHANNEL **channel_out)
{
    static const unsigned char reply_codes[3] = {
        SSH_MSG_CHANNEL_OPEN_CONFIRMATION,
        SSH_MSG_CHANNEL_OPEN_FAILURE,
        0
    };
    LIBSSH2_DIRECT_TCPIP_OPEN *request;
    LIBSSH2_SESSION *session;
    unsigned char *data = NULL;
    size_t data_len = 0;
    int rc;

    if(channel_out)
        *channel_out = NULL;
    if(!request_io || !*request_io || !channel_out)
        return LIBSSH2_ERROR_BAD_USE;

    request = *request_io;
    session = request->channel->session;

    /* A failed send is terminal for this request; handle it before the
     * shared send queue so another request cannot block error delivery. */
    if(request->state == LIBSSH2_DIRECT_TCPIP_OPEN_FAILED) {
        rc = request->error ? request->error : LIBSSH2_ERROR_CHANNEL_FAILURE;
        direct_open_release_request(session, request, 1);
        *request_io = NULL;
        return rc;
    }

    if(request->state == LIBSSH2_DIRECT_TCPIP_OPEN_QUEUED) {
        if(session->direct_open_send_pending &&
           session->direct_open_send_pending != request)
            return LIBSSH2_ERROR_EAGAIN;
        if(session->direct_open_send_head != request)
            return LIBSSH2_ERROR_EAGAIN;
        rc = direct_open_flush_send_queue(session, request);
        if(rc == LIBSSH2_ERROR_EAGAIN)
            return rc;
        if(rc) {
            direct_open_release_request(session, request, 1);
            *request_io = NULL;
            return rc;
        }
    }

    if(request->state != LIBSSH2_DIRECT_TCPIP_OPEN_SENT)
        return LIBSSH2_ERROR_EAGAIN;

    /*
     * _libssh2_packet_requirev() treats an OPEN reply for another local
     * channel ID as a mismatch. Pipelined replies may arrive out of order, so
     * first scan the queue by both message type and recipient ID. If absent,
     * read at most one new packet and scan again. Unmatched replies stay in
     * the session packet queue for their owner request.
     */
    rc = _libssh2_packet_askv(session, reply_codes, &data, &data_len,
                              1, request->local_id, 4);
    if(rc != 0) {
        rc = _libssh2_transport_read(session);
        if(rc == LIBSSH2_ERROR_EAGAIN)
            return rc;
        if(rc < 0) {
            direct_open_release_request(session, request, 1);
            *request_io = NULL;
            return rc;
        }
        rc = _libssh2_packet_askv(session, reply_codes, &data, &data_len,
                                  1, request->local_id, 4);
        if(rc != 0)
            return LIBSSH2_ERROR_EAGAIN;
    }
    if(data_len < 1U) {
        if(data)
            LIBSSH2_FREE(session, data);
        direct_open_release_request(session, request, 1);
        *request_io = NULL;
        return LIBSSH2_ERROR_PROTO;
    }

    if(data[0] == SSH_MSG_CHANNEL_OPEN_CONFIRMATION) {
        if(data_len < 17U) {
            LIBSSH2_FREE(session, data);
            direct_open_release_request(session, request, 1);
            *request_io = NULL;
            return _libssh2_error(session, LIBSSH2_ERROR_PROTO,
                                  "Invalid channel-open confirmation");
        }

        unsigned int remote_packet_size = _libssh2_ntohu32(data + 13);
        if(remote_packet_size == 0U) {
            LIBSSH2_FREE(session, data);
            direct_open_release_request(session, request, 1);
            *request_io = NULL;
            return _libssh2_error(session, LIBSSH2_ERROR_PROTO,
                                  "Invalid zero channel packet size");
        }
        request->channel->remote.id = _libssh2_ntohu32(data + 5);
        request->channel->local.window_size = _libssh2_ntohu32(data + 9);
        request->channel->local.window_size_initial =
            _libssh2_ntohu32(data + 9);
        request->channel->local.packet_size = remote_packet_size;
        *channel_out = request->channel;
        request->channel = NULL;
        LIBSSH2_FREE(session, data);
        direct_open_release_request(session, request, 0);
        *request_io = NULL;
        return 0;
    }

    if(data[0] == SSH_MSG_CHANNEL_OPEN_FAILURE) {
        unsigned int reason_code = data_len >= 9U
            ? _libssh2_ntohu32(data + 5) : 0U;
        LIBSSH2_FREE(session, data);
        if(reason_code == SSH_OPEN_ADMINISTRATIVELY_PROHIBITED)
            rc = _libssh2_error(session, LIBSSH2_ERROR_CHANNEL_FAILURE,
                                "Channel open failure (administratively prohibited)");
        else if(reason_code == SSH_OPEN_RESOURCE_SHORTAGE)
            rc = _libssh2_error(session, LIBSSH2_ERROR_CHANNEL_FAILURE,
                                "Channel open failure (resource shortage)");
        else
            rc = _libssh2_error(session, LIBSSH2_ERROR_CHANNEL_FAILURE,
                                "Channel open failure");
        direct_open_release_request(session, request, 1);
        *request_io = NULL;
        return rc;
    }

    LIBSSH2_FREE(session, data);
    direct_open_release_request(session, request, 1);
    *request_io = NULL;
    return _libssh2_error(session, LIBSSH2_ERROR_PROTO,
                          "Unexpected direct-tcpip OPEN response");
}

/* Return 1 only after the complete OPEN packet has been accepted by
 * the transport sender. A queued/partially sent request is not yet waiting on
 * the remote destination and must not consume the remote-target timeout. */
LIBSSH2_API int
libssh2_channel_direct_tcpip_open_is_sent(
    LIBSSH2_DIRECT_TCPIP_OPEN *request)
{
    return request &&
           request->state == LIBSSH2_DIRECT_TCPIP_OPEN_SENT;
}

/* A QUEUED request behind another sender has not called the transport sender.
 * Its EAGAIN is a FIFO turn wait, not evidence that it owns outbound blocking. */
LIBSSH2_API int
libssh2_channel_direct_tcpip_open_is_waiting_send_turn(
    LIBSSH2_DIRECT_TCPIP_OPEN *request)
{
    LIBSSH2_SESSION *session;
    if(!request || request->state != LIBSSH2_DIRECT_TCPIP_OPEN_QUEUED ||
       !request->channel || !request->send_queued)
        return 0;
    session = request->channel->session;
    return session->direct_open_send_head != request &&
           session->direct_open_send_pending != request;
}

/* True only for a QUEUED request that owns the head of the serialized sender. */
LIBSSH2_API int
libssh2_channel_direct_tcpip_open_is_send_owner(
    LIBSSH2_DIRECT_TCPIP_OPEN *request)
{
    LIBSSH2_SESSION *session;
    if(!request || request->state != LIBSSH2_DIRECT_TCPIP_OPEN_QUEUED ||
       !request->channel || !request->send_queued)
        return 0;
    session = request->channel->session;
    return session->direct_open_send_head == request ||
           session->direct_open_send_pending == request;
}

/* A request behind the current sender has emitted no bytes and can be canceled.
 * Never cancel the send-queue head: its packet may be partially on the wire. */
LIBSSH2_API int
libssh2_channel_direct_tcpip_open_cancel_queued(
    LIBSSH2_DIRECT_TCPIP_OPEN **request_io)
{
    LIBSSH2_DIRECT_TCPIP_OPEN *request;
    LIBSSH2_SESSION *session;
    if(!request_io || !*request_io)
        return LIBSSH2_ERROR_BAD_USE;
    request = *request_io;
    if(request->state != LIBSSH2_DIRECT_TCPIP_OPEN_QUEUED ||
       !request->channel || !request->send_queued)
        return LIBSSH2_ERROR_EAGAIN;
    session = request->channel->session;
    if(session->direct_open_send_head == request ||
       session->direct_open_send_pending == request)
        return LIBSSH2_ERROR_EAGAIN;
    direct_open_release_request(session, request, 1);
    *request_io = NULL;
    return 0;
}

LIBSSH2_API unsigned int
libssh2_session_pending_direct_tcpip_opens(LIBSSH2_SESSION *session)
{
    return session ? session->direct_open_count : 0U;
}

/* Discard unconfirmed channels and request buffers during session teardown. */
void _libssh2_direct_tcpip_open_cleanup(LIBSSH2_SESSION *session)
{
    LIBSSH2_DIRECT_TCPIP_OPEN *request, *next;
    if(!session)
        return;
    for(request = session->direct_open_head; request; request = next) {
        next = request->all_next;
        direct_open_release_request(session, request, 1);
    }
    session->direct_open_head = NULL;
    session->direct_open_tail = NULL;
    session->direct_open_send_head = NULL;
    session->direct_open_send_tail = NULL;
    session->direct_open_send_pending = NULL;
    session->direct_open_count = 0U;
}

'''
    src = once(src, anchor, code + anchor,
               "add bounded pipelined direct-tcpip start/poll APIs")
    path.write_text(src)


def patch_channel_header(root: Path) -> None:
    path = root / "src/channel.h"
    src = path.read_text()
    anchor = "int _libssh2_channel_free(LIBSSH2_CHANNEL *channel);\n"
    new = anchor + "\nvoid _libssh2_direct_tcpip_open_cleanup(LIBSSH2_SESSION *session);\n"
    path.write_text(once(src, anchor, new,
                         "declare pending direct-tcpip OPEN cleanup"))


def patch_session_free(root: Path) -> None:
    path = root / "src/session.c"
    src = path.read_text()
    anchor = (
        "    if(session->free_state == libssh2_NB_state_created) {\n"
        "        /* !checksrc! disable EQUALSNULL 1 */\n"
        "        while((ch = _libssh2_list_first(&session->channels)) != NULL) {\n"
    )
    replacement = (
        "    if(session->free_state == libssh2_NB_state_created) {\n"
        "        /* Unconfirmed async OPENs are not established channels and must\n"
        "         * not enter _libssh2_channel_free(), which would send CLOSE. */\n"
        "        if(session->direct_open_send_pending) {\n"
        "            /* A partial OPEN packet in packet.outbuf borrows the\n"
        "             * request buffer. This session is being destroyed: drop\n"
        "             * that incomplete transport write before freeing tokens,\n"
        "             * then make all remaining channel frees local-only. */\n"
        "            session->packet.olen = 0;\n"
        "            session->packet.odata = NULL;\n"
        "            session->packet.osent = 0;\n"
        "            session->packet.ototal_num = 0;\n"
        "            session->socket_state = LIBSSH2_SOCKET_DISCONNECTED;\n"
        "        }\n"
        "        _libssh2_direct_tcpip_open_cleanup(session);\n"
        "        /* !checksrc! disable EQUALSNULL 1 */\n"
        "        while((ch = _libssh2_list_first(&session->channels)) != NULL) {\n"
    )
    path.write_text(once(src, anchor, replacement,
                         "clean pending OPEN requests before channel teardown"))


def patch_public_header(root: Path) -> None:
    path = root / "include/libssh2.h"
    src = path.read_text()
    src = once(
        src,
        "typedef struct _LIBSSH2_CHANNEL                     LIBSSH2_CHANNEL;\n",
        "typedef struct _LIBSSH2_CHANNEL                     LIBSSH2_CHANNEL;\n"
        "typedef struct _LIBSSH2_DIRECT_TCPIP_OPEN            LIBSSH2_DIRECT_TCPIP_OPEN;\n",
        "declare opaque direct-tcpip OPEN request type")
    anchor = (
        "LIBSSH2_API LIBSSH2_CHANNEL *\n"
        "libssh2_channel_direct_tcpip_ex(LIBSSH2_SESSION *session, const char *host,\n"
        "                                int port, const char *shost, int sport);\n"
    )
    api = anchor + (
        "\n"
        "/* Bounded asynchronous direct-tcpip OPEN. The send side is serialized;\n"
        " * up to sixteen sent OPEN requests may await out-of-order confirmations. */\n"
        "LIBSSH2_API int\n"
        "libssh2_channel_direct_tcpip_open_start(\n"
        "    LIBSSH2_SESSION *session, const char *host, int port,\n"
        "    const char *shost, int sport,\n"
        "    LIBSSH2_DIRECT_TCPIP_OPEN **request_out);\n"
        "LIBSSH2_API int\n"
        "libssh2_channel_direct_tcpip_open_poll(\n"
        "    LIBSSH2_DIRECT_TCPIP_OPEN **request_io,\n"
        "    LIBSSH2_CHANNEL **channel_out);\n"
        "LIBSSH2_API int\n"
        "libssh2_channel_direct_tcpip_open_is_sent(\n"
        "    LIBSSH2_DIRECT_TCPIP_OPEN *request);\n"
        "LIBSSH2_API int\n"
        "libssh2_channel_direct_tcpip_open_is_waiting_send_turn(\n"
        "    LIBSSH2_DIRECT_TCPIP_OPEN *request);\n"
        "LIBSSH2_API int\n"
        "libssh2_channel_direct_tcpip_open_is_send_owner(\n"
        "    LIBSSH2_DIRECT_TCPIP_OPEN *request);\n"
        "LIBSSH2_API int\n"
        "libssh2_channel_direct_tcpip_open_cancel_queued(\n"
        "    LIBSSH2_DIRECT_TCPIP_OPEN **request_io);\n"
        "LIBSSH2_API unsigned int\n"
        "libssh2_session_pending_direct_tcpip_opens(LIBSSH2_SESSION *session);\n"
    )
    path.write_text(once(src, anchor, api,
                         "declare pipelined direct-tcpip public APIs"))


def patch(root: Path) -> None:
    if not (root / ".passwall-session-pump-keepalive-ack-patched").is_file():
        raise RuntimeError("pipelined OPEN requires patch 22")
    if not (root / ".passwall-r61-window-backpressure-patched").is_file():
        raise RuntimeError("pipelined OPEN requires patch 15")
    if (root / MARKER).exists():
        raise RuntimeError("pipelined direct-tcpip OPEN patch already applied")
    header = (root / "include/libssh2.h").read_text()
    if '#define LIBSSH2_VERSION "1.11.1"' not in header:
        raise RuntimeError("pipelined OPEN patch is pinned to libssh2 1.11.1")

    patch_private_header(root)
    patch_channel(root)
    patch_channel_header(root)
    patch_session_free(root)
    patch_public_header(root)
    (root / MARKER).write_text(
        "libssh2 1.11.1 bounded pipelined direct-tcpip OPEN (max 16 in flight)\n"
    )
    print("PASS: bounded pipelined direct-tcpip OPEN API applied")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: 23-pipelined-direct-tcpip-open.py LIBSSH2_SOURCE_DIR")
    try:
        patch(Path(sys.argv[1]))
    except Exception as exc:
        print("FAIL: " + str(exc), file=sys.stderr)
        raise SystemExit(2)
