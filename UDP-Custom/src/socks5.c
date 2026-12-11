#define _POSIX_C_SOURCE 200809L
#include "udpc_socks5.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <stdint.h>
#include <unistd.h>
#define S5_VER 5u
#define S5_NOAUTH 0u
#define S5_REJECT 0xffu
#define S5_CONNECT 1u
#define S5_UDP_ASSOC 3u
#define S5_IPV4 1u
#define S5_DOMAIN 3u
#define S5_IPV6 4u
#define S5_OK 0u
#define S5_FAIL 1u
#define S5_CMD_UNSUPPORTED 7u
#define S5_ATYP_UNSUPPORTED 8u
#define S5_MAX_TCP 64u
#define S5_MAX_UDP_ASSOC 64u
#define S5_MAX_PENDING 64u
#define S5_HANDSHAKE_TIMEOUT_MS 10000u
#define S5_HS_GREETING_READ 0
#define S5_HS_GREETING_WRITE 1
#define S5_HS_REQUEST_READ 2
#define S5_TCP_RX_BATCHES_PER_PEER 16u
#define S5_TCP_BUF 16384u
#define S5_UDP_BUF 65535u
#define S5_QUIC_STATS_INTERVAL_MS 5000u
#define S5_TCP_TX_PACKET_BUDGET_PER_LOOP 80u
struct s5_tcp_peer {
    int active, fd, opening, reply_close;
    int local_eof, remote_eof, remote_write_shutdown;
    int poll_hold_hup;
    char destination_host[256];
    uint16_t destination_port;
    struct udpc_hysteria_tcp_stream *stream;
    uint8_t reply[10];
    size_t reply_len, reply_off;
    uint8_t pending[S5_TCP_BUF];
    size_t pending_len, pending_off;
    uint64_t pending_since_ns;
};
struct s5_pending_client {
    int active, fd, state, close_after_reply;
    uint8_t input[512];
    size_t input_len;
    uint8_t reply[10];
    size_t reply_len, reply_off;
    uint64_t deadline_ms;
};
struct s5_udp_assoc {
    int active, opening, ready, reply_close;
    int control_fd, relay_fd, client_locked;
    struct sockaddr_storage control_peer, client_addr, bound_addr;
    socklen_t control_peer_len, client_addr_len, bound_addr_len;
    struct udpc_hysteria_udp_session *session;
    uint8_t reply[22];
    size_t reply_len, reply_off;
    uint64_t outbound_packets, inbound_packets;
};
struct s5_io_stats {
    uint64_t local_to_quic_bytes;
    uint64_t quic_to_socks_bytes;
    uint64_t socks_to_local_bytes;
    uint64_t local_recv_calls;
    uint64_t local_send_calls;
    uint64_t local_send_eagain;
    uint64_t local_send_partial;
    uint64_t local_send_errors;
    uint64_t pending_hold_ns_total;
    uint64_t pending_hold_ns_max;
    uint64_t pending_hold_completed;
    uint64_t loop_iterations;
    uint64_t poll_wakeups;
    uint64_t poll_timeouts;
    uint64_t poll_wait_ns;
    uint64_t pending_bytes_peak;
};
static void s5_error(char *dst,size_t cap,const char *s){if(dst&&cap)(void)snprintf(dst,cap,"%s",s?s:"SOCKS5 error");}
static int s5_debug_enabled(void)
{
    const char *value = getenv("UDPC_DEBUG");
    return value != NULL && strcmp(value, "1") == 0;
}
static uint64_t s5_monotonic_ms(void){
    struct timespec ts;
    if(clock_gettime(CLOCK_MONOTONIC,&ts)!=0)return 0;
    return (uint64_t)ts.tv_sec*1000u+(uint64_t)ts.tv_nsec/1000000u;
}
static uint64_t s5_monotonic_ns(void){
    struct timespec ts;
    if(clock_gettime(CLOCK_MONOTONIC,&ts)!=0)return 0;
    return (uint64_t)ts.tv_sec*1000000000ull+(uint64_t)ts.tv_nsec;
}
static uint64_t s5_pending_bytes(const struct s5_tcp_peer*peers){
    uint64_t total=0;size_t i;
    for(i=0;i<S5_MAX_TCP;i++)if(peers[i].active&&peers[i].pending_len>peers[i].pending_off)
        total+=(uint64_t)(peers[i].pending_len-peers[i].pending_off);
    return total;
}
static void s5_update_pending_peak(struct s5_io_stats*io,const struct s5_tcp_peer*peers){
    uint64_t pending=s5_pending_bytes(peers);
    if(pending>io->pending_bytes_peak)io->pending_bytes_peak=pending;
}
static void s5_log_quic_stats(struct udpc_hysteria_client*client,uint64_t start_ms,const char*sample,
                               const struct s5_io_stats*io,const struct s5_tcp_peer*peers){
    struct udpc_hysteria_transport_stats st;
    uint64_t now_ms=s5_monotonic_ms();
    uint64_t elapsed_ms=now_ms>=start_ms?now_ms-start_ms:0;
    uint64_t pending_now=s5_pending_bytes(peers);
    double pending_hold_avg_ms=io->pending_hold_completed
        ? (double)io->pending_hold_ns_total/(double)io->pending_hold_completed/1000000.0 : 0.0;
    udpc_hysteria_get_transport_stats(client,&st);
    fprintf(stderr,
        "[QUIC-STAT] sample=%s elapsed_ms=%llu "
        "rtt_ms_latest/min/smoothed/var=%.3f/%.3f/%.3f/%.3f "
        "cwnd_bytes=%llu ssthresh_bytes=%llu in_flight_bytes=%llu pto_ms=%.3f "
        "stream_loss_pkts=%llu active_tcp_streams=%llu "
        "tx_udp=%llu rx_udp=%llu rx_quic=%llu "
        "rx_discard=%llu rx_error=%llu xplus_error=%llu truncated=%llu "
        "udp_tx_congestion_dropped=%llu\n",
        sample,(unsigned long long)elapsed_ms,
        (double)st.latest_rtt_ns/1000000.0,
        (double)st.min_rtt_ns/1000000.0,
        (double)st.smoothed_rtt_ns/1000000.0,
        (double)st.rttvar_ns/1000000.0,
        (unsigned long long)st.cwnd_bytes,
        (unsigned long long)st.ssthresh_bytes,
        (unsigned long long)st.bytes_in_flight,
        (double)st.pto_ns/1000000.0,
        (unsigned long long)st.stream_loss_packets,
        (unsigned long long)st.active_tcp_streams,
        (unsigned long long)st.tx_packets,
        (unsigned long long)st.rx_packets,
        (unsigned long long)st.quic_rx_packets,
        (unsigned long long)st.rx_discard_packets,
        (unsigned long long)st.rx_error_packets,
        (unsigned long long)st.rx_xplus_error_packets,
        (unsigned long long)st.rx_truncated_packets,
        (unsigned long long)st.datagrams_tx_congestion_dropped);
    fprintf(stderr,
        "[SOCKS-IO] sample=%s elapsed_ms=%llu "
        "quic_tcp_rx_bytes=%llu quic_rx_callbacks=%llu quic_to_socks_bytes=%llu transport_app_read_bytes=%llu "
        "quic_abandoned_rx_bytes=%llu quic_buf_now=%llu quic_buf_peak=%llu socks_to_local_bytes=%llu "
        "pending_now=%llu pending_peak=%llu send_calls=%llu send_eagain=%llu "
        "send_partial=%llu send_errors=%llu pending_hold_avg/max_ms=%.3f/%.3f "
        "pending_hold_batches=%llu local_to_quic_bytes=%llu local_recv_calls=%llu "
        "loop_iterations=%llu poll_wakeups=%llu poll_timeouts=%llu poll_wait_ms=%.3f\n",
        sample,(unsigned long long)elapsed_ms,
        (unsigned long long)st.tcp_stream_rx_bytes,
        (unsigned long long)st.tcp_stream_rx_callbacks,
        (unsigned long long)io->quic_to_socks_bytes,
        (unsigned long long)st.tcp_stream_app_read_bytes,
        (unsigned long long)st.tcp_stream_abandoned_rx_bytes,
        (unsigned long long)st.tcp_stream_buffered_bytes,
        (unsigned long long)st.tcp_stream_buffered_peak_bytes,
        (unsigned long long)io->socks_to_local_bytes,
        (unsigned long long)pending_now,
        (unsigned long long)io->pending_bytes_peak,
        (unsigned long long)io->local_send_calls,
        (unsigned long long)io->local_send_eagain,
        (unsigned long long)io->local_send_partial,
        (unsigned long long)io->local_send_errors,
        pending_hold_avg_ms,
        (double)io->pending_hold_ns_max/1000000.0,
        (unsigned long long)io->pending_hold_completed,
        (unsigned long long)io->local_to_quic_bytes,
        (unsigned long long)io->local_recv_calls,
        (unsigned long long)io->loop_iterations,
        (unsigned long long)io->poll_wakeups,
        (unsigned long long)io->poll_timeouts,
        (double)io->poll_wait_ns/1000000.0);
}
static uint16_t s5_be16(const uint8_t*p){return(uint16_t)(((uint16_t)p[0]<<8)|p[1]);}
static void s5_put16(uint8_t*p,uint16_t v){p[0]=(uint8_t)(v>>8);p[1]=(uint8_t)v;}
static int s5_nonblock(int fd){int f=fcntl(fd,F_GETFL,0);return f<0?-1:fcntl(fd,F_SETFL,f|O_NONBLOCK);}
static int s5_same_ip(const struct sockaddr_storage*a,const struct sockaddr_storage*b){
    if(a->ss_family!=b->ss_family)return 0;
    if(a->ss_family==AF_INET)return((const struct sockaddr_in*)a)->sin_addr.s_addr==((const struct sockaddr_in*)b)->sin_addr.s_addr;
    if(a->ss_family==AF_INET6)return memcmp(&((const struct sockaddr_in6*)a)->sin6_addr,&((const struct sockaddr_in6*)b)->sin6_addr,16)==0;
    return 0;
}
int udpc_socks5_parse_udp(const uint8_t*p,size_t n,struct udpc_socks5_udp_packet*out){
    size_t pos=4,hl;char text[INET6_ADDRSTRLEN];
    if(!p||!out||n<4||p[0]||p[1]||p[2]){errno=EPROTO;return-1;}memset(out,0,sizeof(*out));
    if(p[3]==S5_IPV4){if(n-pos<6){errno=EMSGSIZE;return-1;}if(!inet_ntop(AF_INET,p+pos,text,sizeof(text)))return-1;(void)snprintf(out->host,sizeof(out->host),"%s",text);pos+=4;}
    else if(p[3]==S5_IPV6){if(n-pos<18){errno=EMSGSIZE;return-1;}if(!inet_ntop(AF_INET6,p+pos,text,sizeof(text)))return-1;(void)snprintf(out->host,sizeof(out->host),"%s",text);pos+=16;}
    else if(p[3]==S5_DOMAIN){if(n-pos<1){errno=EMSGSIZE;return-1;}hl=p[pos++];if(!hl||hl>=sizeof(out->host)||n-pos<hl+2||memchr(p+pos,0,hl)){errno=EMSGSIZE;return-1;}memcpy(out->host,p+pos,hl);out->host[hl]=0;pos+=hl;}
    else{errno=EAFNOSUPPORT;return-1;}
    if(n-pos<2){errno=EMSGSIZE;return-1;}out->port=s5_be16(p+pos);pos+=2;if(!out->port){errno=EPROTO;return-1;}out->payload=p+pos;out->payload_len=n-pos;return 0;
}
int udpc_socks5_encode_udp(const char*host,uint16_t port,const uint8_t*payload,size_t payload_len,uint8_t*out,size_t cap,size_t*out_len){
    uint8_t ip[16];size_t hl,pos=0,need;int atyp;
    if(!host||!*host||!port||(!payload&&payload_len)||!out||!out_len){errno=EINVAL;return-1;}
    if(inet_pton(AF_INET,host,ip)==1)atyp=S5_IPV4;else if(inet_pton(AF_INET6,host,ip)==1)atyp=S5_IPV6;else atyp=S5_DOMAIN;
    hl=strlen(host);if(atyp==S5_DOMAIN&&(!hl||hl>255)){errno=EINVAL;return-1;}
    need=4+(atyp==S5_IPV4?4:atyp==S5_IPV6?16:1+hl)+2;
    if(payload_len>SIZE_MAX-need||cap<need+payload_len){errno=ENOSPC;return-1;}
    out[pos++]=0;out[pos++]=0;out[pos++]=0;out[pos++]=(uint8_t)atyp;
    if(atyp==S5_IPV4){(void)inet_pton(AF_INET,host,ip);memcpy(out+pos,ip,4);pos+=4;}
    else if(atyp==S5_IPV6){(void)inet_pton(AF_INET6,host,ip);memcpy(out+pos,ip,16);pos+=16;}
    else{out[pos++]=(uint8_t)hl;memcpy(out+pos,host,hl);pos+=hl;}
    s5_put16(out+pos,port);pos+=2;if(payload_len)memcpy(out+pos,payload,payload_len);*out_len=pos+payload_len;return 0;
}
static int s5_listener(const char*address,char*error,size_t cap){
    char host[256],service[16];const char*port,*colon;struct addrinfo h,*list=NULL,*it;size_t n;int fd=-1,rv;
    if(!address||!*address){s5_error(error,cap,"SOCKS5 listen address is empty");return-1;}
    if(address[0]=='['){const char*end=strchr(address,']');if(!end||end[1]!=':')return-1;n=(size_t)(end-address-1);if(n>=sizeof(host))return-1;memcpy(host,address+1,n);host[n]=0;port=end+2;}
    else{colon=strrchr(address,':');if(!colon)return-1;n=(size_t)(colon-address);if(n>=sizeof(host))return-1;memcpy(host,address,n);host[n]=0;port=colon+1;}
    if (!*port || strlen(port) >= sizeof(service)) return -1;
    (void)snprintf(service, sizeof(service), "%s", port);
    memset(&h,0,sizeof(h));h.ai_family=AF_UNSPEC;h.ai_socktype=SOCK_STREAM;h.ai_flags=AI_PASSIVE;
    rv=getaddrinfo(*host?host:NULL,service,&h,&list);if(rv){if(error&&cap)snprintf(error,cap,"resolve SOCKS5 listen address: %s",gai_strerror(rv));return-1;}
    for (it = list; it != NULL; it = it->ai_next) {
        int yes = 1;
        fd = socket(it->ai_family, it->ai_socktype, it->ai_protocol);
        if (fd < 0) continue;
        (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
        if (bind(fd, it->ai_addr, it->ai_addrlen) == 0 &&
            listen(fd, S5_MAX_TCP) == 0 && s5_nonblock(fd) == 0) break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(list);if(fd<0&&error&&cap)snprintf(error,cap,"bind/listen SOCKS5 on %s: %s",address,strerror(errno));return fd;
}
static int s5_make_udp(int control,int*relay,struct sockaddr_storage*bound,socklen_t*bound_len){
    struct sockaddr_storage local;socklen_t len=sizeof(local);int fd,yes=1;if(getsockname(control,(struct sockaddr*)&local,&len))return-1;
    fd=socket(local.ss_family,SOCK_DGRAM,IPPROTO_UDP);if(fd<0)return-1;
    if(local.ss_family==AF_INET)((struct sockaddr_in*)&local)->sin_port=0;
    else if(local.ss_family==AF_INET6){((struct sockaddr_in6*)&local)->sin6_port=0;(void)setsockopt(fd,IPPROTO_IPV6,IPV6_V6ONLY,&yes,sizeof(yes));}
    else{close(fd);errno=EAFNOSUPPORT;return-1;}
    if(bind(fd,(struct sockaddr*)&local,local.ss_family==AF_INET?sizeof(struct sockaddr_in):sizeof(struct sockaddr_in6))||getsockname(fd,(struct sockaddr*)bound,bound_len)||s5_nonblock(fd)){close(fd);return-1;}
    *relay=fd;return 0;
}
static void s5_queue_peer_reply(struct s5_tcp_peer *peer,
                                  uint8_t code, int close_after)
{
    if (peer == NULL) return;
    peer->reply[0] = S5_VER;
    peer->reply[1] = code;
    peer->reply[2] = 0;
    peer->reply[3] = S5_IPV4;
    memset(peer->reply + 4, 0, 6);
    peer->reply_len = 10u;
    peer->reply_off = 0;
    peer->reply_close = close_after;
}

static int s5_queue_udp_reply(struct s5_udp_assoc *ua, uint8_t code)
{
    static const uint8_t fail_reply[10] = {
        S5_VER, S5_FAIL, 0, S5_IPV4, 0, 0, 0, 0, 0, 0
    };

    if (ua == NULL) return -1;
    if (code != S5_OK) {
        memcpy(ua->reply, fail_reply, sizeof(fail_reply));
        ua->reply_len = sizeof(fail_reply);
        ua->reply_close = 1;
    } else if (ua->bound_addr.ss_family == AF_INET) {
        const struct sockaddr_in *a =
            (const struct sockaddr_in *)&ua->bound_addr;
        ua->reply[0] = S5_VER;
        ua->reply[1] = S5_OK;
        ua->reply[2] = 0;
        ua->reply[3] = S5_IPV4;
        memcpy(ua->reply + 4, &a->sin_addr, 4);
        memcpy(ua->reply + 8, &a->sin_port, 2);
        ua->reply_len = 10u;
        ua->reply_close = 0;
    } else if (ua->bound_addr.ss_family == AF_INET6) {
        const struct sockaddr_in6 *a =
            (const struct sockaddr_in6 *)&ua->bound_addr;
        ua->reply[0] = S5_VER;
        ua->reply[1] = S5_OK;
        ua->reply[2] = 0;
        ua->reply[3] = S5_IPV6;
        memcpy(ua->reply + 4, &a->sin6_addr, 16);
        memcpy(ua->reply + 20, &a->sin6_port, 2);
        ua->reply_len = 22u;
        ua->reply_close = 0;
    } else {
        return -1;
    }
    ua->reply_off = 0;
    return 0;
}

static void s5_log_udp_established(const struct s5_udp_assoc *ua)
{
    if (ua == NULL || ua->session == NULL) return;
    if (ua->bound_addr.ss_family == AF_INET) {
        const struct sockaddr_in *a =
            (const struct sockaddr_in *)&ua->bound_addr;
        char ip[INET_ADDRSTRLEN];
        if (inet_ntop(AF_INET, &a->sin_addr, ip, sizeof(ip)))
            fprintf(stderr,
                    "[SOCKS5-UDP] association established: relay=%s:%u session_id=%u\n",
                    ip, (unsigned int)ntohs(a->sin_port),
                    udpc_hysteria_udp_session_id(ua->session));
    } else if (ua->bound_addr.ss_family == AF_INET6) {
        const struct sockaddr_in6 *a =
            (const struct sockaddr_in6 *)&ua->bound_addr;
        char ip[INET6_ADDRSTRLEN];
        if (inet_ntop(AF_INET6, &a->sin6_addr, ip, sizeof(ip)))
            fprintf(stderr,
                    "[SOCKS5-UDP] association established: relay=[%s]:%u\n",
                    ip, (unsigned int)ntohs(a->sin6_port));
    }
}
static void s5_drop_peer(struct s5_tcp_peer*p){if(!p||!p->active)return;if(p->fd>=0)close(p->fd);udpc_hysteria_tcp_close(p->stream);memset(p,0,sizeof(*p));p->fd=-1;}
static void s5_drop_udp(struct s5_udp_assoc*a){
    if(!a||!a->active)return;
    if (a->ready)
        fprintf(stderr,"[SOCKS5-UDP] association closed: outbound_datagrams=%llu inbound_datagrams=%llu\n",
            (unsigned long long)a->outbound_packets,(unsigned long long)a->inbound_packets);
    if(a->session!=NULL)udpc_hysteria_udp_session_close(a->session);
    if(a->relay_fd>=0)close(a->relay_fd);
    if(a->control_fd>=0)close(a->control_fd);
    memset(a,0,sizeof(*a));a->control_fd=-1;a->relay_fd=-1;
}
static void s5_pending_drop(struct s5_pending_client *p)
{
    if (p == NULL || !p->active) return;
    if (p->fd >= 0) close(p->fd);
    memset(p, 0, sizeof(*p));
    p->fd = -1;
}

static void s5_pending_queue_method(struct s5_pending_client *p,
                                    uint8_t method, int close_after)
{
    p->reply[0] = S5_VER;
    p->reply[1] = method;
    p->reply_len = 2;
    p->reply_off = 0;
    p->close_after_reply = close_after;
    p->state = S5_HS_GREETING_WRITE;
}

static void s5_pending_queue_reply(struct s5_pending_client *p,
                                   uint8_t code)
{
    static const uint8_t prefix[10] = {
        S5_VER, 0, 0, S5_IPV4, 0, 0, 0, 0, 0, 0
    };
    memcpy(p->reply, prefix, sizeof(prefix));
    p->reply[1] = code;
    p->reply_len = sizeof(prefix);
    p->reply_off = 0;
    p->close_after_reply = 1;
}

/* Returns 1 if the request transferred fd ownership, 0 if a reply is queued. */
static int s5_pending_handle_request(
    struct udpc_hysteria_client *client, struct s5_pending_client *pending,
    struct s5_tcp_peer *peers, struct s5_udp_assoc *uas,
    uint8_t command, uint8_t atyp, const char *host, uint16_t port,
    char *error, size_t cap)
{
    size_t i;
    if (command == S5_CONNECT) {
        struct s5_tcp_peer *slot = NULL;
        struct udpc_hysteria_tcp_stream *stream = NULL;
        for (i = 0; i < S5_MAX_TCP; i++)
            if (!peers[i].active) { slot = &peers[i]; break; }
        if (slot == NULL) {
            s5_pending_queue_reply(pending, S5_FAIL);
            return 0;
        }
        if (udpc_hysteria_tcp_open_start(client, host, port, &stream, error, cap) != 0) {
            if (s5_debug_enabled())
                fprintf(stderr, "[UDPC-DEBUG] TCP CONNECT open start failed for %s:%u: %s\n",
                    host, (unsigned int)port,
                    error && cap && error[0] ? error : "unknown error");
            s5_pending_queue_reply(pending, S5_FAIL);
            return 0;
        }
        memset(slot, 0, sizeof(*slot));
        slot->active = 1;
        slot->opening = 1;
        slot->fd = pending->fd;
        slot->stream = stream;
        (void)snprintf(slot->destination_host, sizeof(slot->destination_host), "%s", host);
        slot->destination_port = port;
        pending->fd = -1;
        pending->active = 0;
        return 1;
    }

    if (command == S5_UDP_ASSOC) {
        struct s5_udp_assoc *ua = NULL;
        struct udpc_hysteria_udp_session *session = NULL;
        struct sockaddr_storage bound, peer;
        socklen_t bound_len = sizeof(bound), peer_len = sizeof(peer);
        int relay = -1;
        int saved_errno;
        size_t active = 0;

        for (i = 0; i < S5_MAX_UDP_ASSOC; i++) {
            if (uas[i].active) active++;
            else if (ua == NULL) ua = &uas[i];
        }
        if (s5_debug_enabled())
            fprintf(stderr, "[UDPC-DEBUG] UDP ASSOCIATE: ATYP=%u active=%zu/%u\n",
                    (unsigned int)atyp, active, (unsigned int)S5_MAX_UDP_ASSOC);
        if (ua == NULL) {
            s5_pending_queue_reply(pending, S5_FAIL);
            return 0;
        }
        memset(&bound, 0, sizeof(bound));
        if (s5_make_udp(pending->fd, &relay, &bound, &bound_len) != 0) {
            saved_errno = errno;
            if (s5_debug_enabled())
                fprintf(stderr, "[UDPC-DEBUG] UDP relay creation failed: %s\n",
                        strerror(saved_errno));
            s5_pending_queue_reply(pending, S5_FAIL);
            return 0;
        }
        if (getpeername(pending->fd, (struct sockaddr *)&peer, &peer_len) != 0) {
            saved_errno = errno;
            close(relay);
            if (s5_debug_enabled())
                fprintf(stderr, "[UDPC-DEBUG] UDP control peer lookup failed: %s\n",
                        strerror(saved_errno));
            s5_pending_queue_reply(pending, S5_FAIL);
            return 0;
        }
        if (udpc_hysteria_udp_session_open_start(client, &session, error, cap) != 0) {
            if (s5_debug_enabled())
                fprintf(stderr, "[UDPC-DEBUG] UDP association open start failed: %s\n",
                    error && cap && error[0] ? error : "unknown error");
            close(relay);
            s5_pending_queue_reply(pending, S5_FAIL);
            return 0;
        }
        memset(ua, 0, sizeof(*ua));
        ua->active = 1;
        ua->opening = 1;
        ua->control_fd = pending->fd;
        ua->relay_fd = relay;
        ua->session = session;
        memcpy(&ua->control_peer, &peer, peer_len);
        ua->control_peer_len = peer_len;
        memcpy(&ua->bound_addr, &bound, bound_len);
        ua->bound_addr_len = bound_len;
        pending->fd = -1;
        pending->active = 0;
        (void)host;
        (void)port;
        return 1;
    }

    s5_pending_queue_reply(pending, S5_CMD_UNSUPPORTED);
    return 0;
}

static size_t s5_pending_request_size(const struct s5_pending_client *p)
{
    uint8_t atyp;
    if (p->input_len < 4) return 4;
    atyp = p->input[3];
    if (atyp == S5_IPV4) return 10;
    if (atyp == S5_IPV6) return 22;
    if (atyp == S5_DOMAIN) {
        if (p->input_len < 5) return 5;
        if (p->input[4] == 0) return 5;
        return 7u + (size_t)p->input[4];
    }
    return 4;
}

static int s5_pending_advance(
    struct udpc_hysteria_client *client, struct s5_pending_client *p,
    struct s5_tcp_peer *peers, struct s5_udp_assoc *uas,
    char *error, size_t cap)
{
    if (p->state == S5_HS_GREETING_READ) {
        size_t need, i;
        int noauth = 0;
        if (p->input_len < 2) return 0;
        if (p->input[0] != S5_VER || p->input[1] == 0) return -1;
        need = 2u + (size_t)p->input[1];
        if (p->input_len < need) return 0;
        for (i = 2; i < need; i++)
            if (p->input[i] == S5_NOAUTH) noauth = 1;
        if (need < p->input_len)
            memmove(p->input, p->input + need, p->input_len - need);
        p->input_len -= need;
        s5_pending_queue_method(p, noauth ? S5_NOAUTH : S5_REJECT, !noauth);
        return 0;
    }

    if (p->state == S5_HS_REQUEST_READ) {
        size_t need, host_len, pos = 4;
        uint8_t command, atyp;
        uint16_t port;
        char host[256];
        if (p->input_len < 4) return 0;
        if (p->input[0] != S5_VER || p->input[2] != 0) {
            s5_pending_queue_reply(p, S5_FAIL);
            return 0;
        }
        atyp = p->input[3];
        need = s5_pending_request_size(p);
        if (need == 4 && atyp != S5_IPV4 && atyp != S5_IPV6 &&
            atyp != S5_DOMAIN) {
            s5_pending_queue_reply(p, S5_ATYP_UNSUPPORTED);
            return 0;
        }
        if (atyp == S5_DOMAIN && p->input_len >= 5 && p->input[4] == 0) {
            s5_pending_queue_reply(p, S5_FAIL);
            return 0;
        }
        if (p->input_len < need) return 0;

        if (atyp == S5_IPV4) {
            host_len = 4;
            if (inet_ntop(AF_INET, p->input + pos, host, sizeof(host)) == NULL)
                goto invalid_request;
            pos += host_len;
        } else if (atyp == S5_IPV6) {
            host_len = 16;
            if (inet_ntop(AF_INET6, p->input + pos, host, sizeof(host)) == NULL)
                goto invalid_request;
            pos += host_len;
        } else {
            host_len = p->input[pos++];
            if (host_len == 0 || host_len >= sizeof(host) ||
                memchr(p->input + pos, 0, host_len) != NULL)
                goto invalid_request;
            memcpy(host, p->input + pos, host_len);
            host[host_len] = '\0';
            pos += host_len;
        }
        port = s5_be16(p->input + pos);
        command = p->input[1];
        if (command == S5_CONNECT && port == 0)
            goto invalid_request;
        return s5_pending_handle_request(client, p, peers, uas,
                                          command, atyp, host, port,
                                          error, cap);
    }
    return 0;

invalid_request:
    s5_pending_queue_reply(p, S5_FAIL);
    return 0;
}

static int s5_pending_io(
    struct udpc_hysteria_client *client, struct s5_pending_client *p,
    struct s5_tcp_peer *peers, struct s5_udp_assoc *uas,
    short revents, char *error, size_t cap)
{
    if (p == NULL || !p->active) return 0;
    if (p->reply_off < p->reply_len && (revents & POLLOUT)) {
        while (p->reply_off < p->reply_len) {
            ssize_t n = send(p->fd, p->reply + p->reply_off,
                             p->reply_len - p->reply_off, MSG_NOSIGNAL);
            if (n > 0) p->reply_off += (size_t)n;
            else if (n < 0 && errno == EINTR) continue;
            else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
            else return -1;
        }
        if (p->reply_off == p->reply_len) {
            int close_after = p->close_after_reply;
            p->reply_off = p->reply_len = 0;
            p->close_after_reply = 0;
            if (close_after) return -1;
            if (p->state == S5_HS_GREETING_WRITE)
                p->state = S5_HS_REQUEST_READ;
        }
    }

    if (p->active && p->reply_len == 0 &&
        (revents & (POLLIN | POLLHUP))) {
        for (;;) {
            size_t need, remaining;
            ssize_t n;
            if (p->state == S5_HS_GREETING_READ)
                need = p->input_len < 2 ? 2u : 2u + (size_t)p->input[1];
            else if (p->state == S5_HS_REQUEST_READ)
                need = s5_pending_request_size(p);
            else
                break;

            if (p->input_len >= need) {
                int rv = s5_pending_advance(client, p, peers, uas, error, cap);
                if (rv != 0) return rv;
                if (!p->active || p->reply_len != 0) break;
                continue;
            }
            remaining = need - p->input_len;
            if (remaining > sizeof(p->input) - p->input_len)
                return -1;
            n = recv(p->fd, p->input + p->input_len, remaining, 0);
            if (n > 0) {
                p->input_len += (size_t)n;
                continue;
            }
            if (n == 0) return -1;
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            return -1;
        }
        if ((revents & POLLHUP) && p->active && p->reply_len == 0)
            return -1;
    }
    if (p->active && (revents & (POLLERR | POLLNVAL)))
        return -1;
    return 0;
}

static void s5_process_udp(struct s5_udp_assoc*ua){
    if(!ua->active||!ua->ready)return;
    uint8_t wire[S5_UDP_BUF];
    unsigned int budget = 32u;
    while(budget-- > 0){struct sockaddr_storage from;socklen_t fl=sizeof(from);struct udpc_socks5_udp_packet p;char err[256];ssize_t n=recvfrom(ua->relay_fd,wire,sizeof(wire),0,(struct sockaddr*)&from,&fl);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return;
        if (n < 0) { s5_drop_udp(ua); return; }
        if(!s5_same_ip(&from,&ua->control_peer)||udpc_socks5_parse_udp(wire,(size_t)n,&p))continue;
        if(ua->client_locked){if(from.ss_family==AF_INET){const struct sockaddr_in*x=(const struct sockaddr_in*)&from,*y=(const struct sockaddr_in*)&ua->client_addr;if(x->sin_port!=y->sin_port)continue;}
            else if(from.ss_family==AF_INET6){const struct sockaddr_in6*x=(const struct sockaddr_in6*)&from,*y=(const struct sockaddr_in6*)&ua->client_addr;if(x->sin6_port!=y->sin6_port)continue;}}
        else{memcpy(&ua->client_addr,&from,fl);ua->client_addr_len=fl;ua->client_locked=1;}
        {
            size_t accepted_frames = 0;
            if(udpc_hysteria_udp_session_send(ua->session,p.host,p.port,
                    p.payload,p.payload_len,&accepted_frames,err,sizeof(err))){
                fprintf(stderr,"[SOCKS5-UDP] Hysteria send failed for %s:%u: %s\n",
                        p.host,(unsigned int)p.port,err);
            }else if(accepted_frames == 0){
                if(s5_debug_enabled())
                    fprintf(stderr,"[UDPC-DEBUG] UDP datagram dropped by QUIC congestion control: %s:%u\n",
                            p.host,(unsigned int)p.port);
            }else{
                ua->outbound_packets++;
                if(ua->outbound_packets==1)
                    fprintf(stderr,"[SOCKS5-UDP] first client datagram accepted: destination=%s:%u payload_bytes=%zu\n",
                            p.host,(unsigned int)p.port,p.payload_len);
            }
        }
    }
}
static int s5_flush_udp(struct s5_udp_assoc*ua){
    unsigned int i;
    if(!ua->active||!ua->ready||!ua->client_locked)return 0;
    for(i=0;i<64;i++){
        struct udpc_udp_datagram d;
        uint8_t packet[S5_UDP_BUF+512];
        char host[256],err[256];
        size_t n=0;
        int rv=udpc_hysteria_udp_session_receive_available(ua->session,&d,err,sizeof(err));
        if(rv<0){
            fprintf(stderr,"[SOCKS5-UDP] Hysteria receive failed: %s\n",err);
            break;
        }
        if(rv==0)break;
        if(d.host_len>=sizeof(host)){
            fprintf(stderr,"[SOCKS5-UDP] dropped reply: destination host length %zu is invalid\n",d.host_len);
            udpc_udp_datagram_free(&d);
            continue;
        }
        memcpy(host,d.host,d.host_len);host[d.host_len]=0;
        if(udpc_socks5_encode_udp(host,d.port,d.data,d.data_len,packet,sizeof(packet),&n)!=0){
            fprintf(stderr,"[SOCKS5-UDP] failed to encode SOCKS5 UDP reply: %s\n",strerror(errno));
            udpc_udp_datagram_free(&d);
            continue;
        }
        {
            ssize_t sent=sendto(ua->relay_fd,packet,n,0,
                                (struct sockaddr*)&ua->client_addr,ua->client_addr_len);
            if(sent<0||(size_t)sent!=n){
                fprintf(stderr,"[SOCKS5-UDP] failed to return UDP reply to local client: %s\n",
                        sent<0?strerror(errno):"short datagram send");
            }else{
                ua->inbound_packets++;
                if(ua->inbound_packets==1)
                    fprintf(stderr,"[SOCKS5-UDP] first Hysteria reply returned to SOCKS5 client: source=%s:%u payload_bytes=%zu\n",
                            host,(unsigned int)d.port,d.data_len);
            }
        }
        udpc_udp_datagram_free(&d);
    }
    return i == 64u &&
        udpc_hysteria_udp_session_has_pending(ua->session);
}
int udpc_socks5_serve(struct udpc_hysteria_client*client,const char*address,volatile sig_atomic_t*stop,char*error,size_t cap){
    struct s5_tcp_peer peers[S5_MAX_TCP];
    struct s5_udp_assoc uas[S5_MAX_UDP_ASSOC];
    struct s5_pending_client pending[S5_MAX_PENDING];
    int listener,quic_fd;size_t i;
    size_t tx_rr_cursor=0;
    int need_immediate_poll=0;
    struct s5_io_stats io_stats;
    uint64_t stats_start_ms,next_stats_ms;
    if(!client||!address){s5_error(error,cap,"Hysteria client and SOCKS5 listen address are required");return-1;}
    memset(peers,0,sizeof(peers));
    for(i=0;i<S5_MAX_TCP;i++)peers[i].fd=-1;
    memset(pending,0,sizeof(pending));
    for(i=0;i<S5_MAX_PENDING;i++)pending[i].fd=-1;
    memset(uas,0,sizeof(uas));
    for(i=0;i<S5_MAX_UDP_ASSOC;i++){
        uas[i].control_fd=-1;
        uas[i].relay_fd=-1;
    }
    memset(&io_stats,0,sizeof(io_stats));
    quic_fd=udpc_hysteria_get_poll_fd(client);
    if(quic_fd<0){s5_error(error,cap,"Hysteria QUIC UDP socket is unavailable");return-1;}
    listener=s5_listener(address,error,cap);if(listener<0)return-1;
    stats_start_ms=s5_monotonic_ms();
    next_stats_ms=stats_start_ms+S5_QUIC_STATS_INTERVAL_MS;
    printf("SOCKS5 listening on %s (no local authentication; loopback is recommended)\n",address);fflush(stdout);
    while(!stop||!*stop){
        struct pollfd fds[2+2*S5_MAX_UDP_ASSOC+S5_MAX_TCP+S5_MAX_PENDING];
        struct{int kind;size_t idx;}map[2+2*S5_MAX_UDP_ASSOC+S5_MAX_TCP+S5_MAX_PENDING];
        nfds_t nf=0;int pr;
        int poll_timeout_ms;
        uint64_t poll_start_ns,poll_end_ns;
        io_stats.loop_iterations++;
        for(i=0;i<S5_MAX_PENDING;i++){
            if(pending[i].active &&
               s5_monotonic_ms() >= pending[i].deadline_ms){
                if(s5_debug_enabled())
                    fprintf(stderr,"[UDPC-DEBUG] SOCKS5 handshake timed out\n");
                s5_pending_drop(&pending[i]);
            }
        }
        fds[nf]=(struct pollfd){listener,POLLIN,0};map[nf].kind=1;map[nf].idx=0;nf++;
        /* QUIC input and queued socket output must wake the main loop. */
        fds[nf]=(struct pollfd){quic_fd,
            (short)(POLLIN | (udpc_hysteria_wants_write(client) ? POLLOUT : 0)),0};
        map[nf].kind=5;map[nf].idx=0;nf++;
        for(i=0;i<S5_MAX_UDP_ASSOC;i++)if(uas[i].active){
            short control_events=POLLIN;
            if(uas[i].reply_len>uas[i].reply_off)control_events|=POLLOUT;
            fds[nf]=(struct pollfd){uas[i].control_fd,control_events,0};map[nf].kind=2;map[nf].idx=i;nf++;
            if(uas[i].ready){
                fds[nf]=(struct pollfd){uas[i].relay_fd,POLLIN,0};map[nf].kind=3;map[nf].idx=i;nf++;
            }
        }
        for(i=0;i<S5_MAX_TCP;i++)if(peers[i].active){
            struct s5_tcp_peer *p=&peers[i];
            short ev=0;
            size_t capacity;
            if(p->fd<0)continue;
            capacity = (!p->opening && p->stream != NULL)
                ? udpc_hysteria_tcp_write_capacity(p->stream) : 0u;
            if(p->poll_hold_hup && !p->local_eof &&
               udpc_hysteria_tcp_write_stopped(p->stream)) {
                p->local_eof = 1;
                p->poll_hold_hup = 0;
            }
            if(p->poll_hold_hup) {
                if(!p->local_eof && capacity>0)
                    p->poll_hold_hup=0;
                else if(!p->local_eof && capacity==0)
                    continue; /* Do not poll a HUP fd until upload capacity returns. */
            }
            if(p->local_eof && p->pending_off==p->pending_len)
                continue; /* No local reads remain; RX is sent directly when QUIC data arrives. */
            if(p->reply_len>p->reply_off)ev|=POLLOUT;
            else if(!p->opening){
                if(!p->local_eof && capacity>0)ev|=POLLIN;
                if(p->pending_off<p->pending_len)ev|=POLLOUT;
            }
            fds[nf]=(struct pollfd){p->fd,ev,0};map[nf].kind=4;map[nf].idx=i;nf++;
        }
        for(i=0;i<S5_MAX_PENDING;i++)if(pending[i].active){
            short ev = pending[i].reply_len > pending[i].reply_off
                ? POLLOUT : POLLIN;
            fds[nf]=(struct pollfd){pending[i].fd,ev,0};map[nf].kind=6;map[nf].idx=i;nf++;
        }
        poll_timeout_ms = (need_immediate_poll &&
            !udpc_hysteria_output_pending(client))
            ? 0 : udpc_hysteria_next_timeout_ms(client);
        need_immediate_poll=0;
        poll_start_ns=s5_monotonic_ns();
        do{pr=poll(fds,nf,poll_timeout_ms);}
        while(pr<0&&errno==EINTR&&(!stop||!*stop));
        poll_end_ns=s5_monotonic_ns();
        if(poll_end_ns>=poll_start_ns)io_stats.poll_wait_ns+=poll_end_ns-poll_start_ns;
        if(pr>0)io_stats.poll_wakeups++;
        else if(pr==0)io_stats.poll_timeouts++;
        if(pr<0&&errno==EINTR&&stop&&*stop)break;
        if(pr<0&&errno!=EINTR){if(error&&cap)snprintf(error,cap,"poll SOCKS5: %s",strerror(errno));break;}
        /*
         * Drain QUIC input/ACKs and process due timers before handling local UDP
         * relays, even when another fd woke poll or the timer just expired.
         */
        if(pr>=0 && (pr==0 ||
           (fds[1].revents&(POLLIN|POLLOUT|POLLERR|POLLHUP)) ||
           udpc_hysteria_next_timeout_ms(client)==0)) {
            if(udpc_hysteria_poll(client,0,error,cap)){
                if(error&&cap)fprintf(stderr,"SOCKS5 QUIC pump: %s\n",error);
                break;
            }
        }
        if(pr>0)for(nfds_t k=0;k<nf;k++){if(!fds[k].revents)continue;
            if(map[k].kind==1&&(fds[k].revents&POLLIN)){
                for(;;){
                    struct sockaddr_storage peer;
                    socklen_t pl=sizeof(peer);
                    struct s5_pending_client *slot=NULL;
                    int fd=accept(listener,(struct sockaddr*)&peer,&pl);
                    if(fd<0){
                        if(errno==EINTR)continue;
                        if(errno!=EAGAIN&&errno!=EWOULDBLOCK&&s5_debug_enabled())
                            fprintf(stderr,"[UDPC-DEBUG] SOCKS accept failed: %s\n",strerror(errno));
                        break;
                    }
                    if(s5_nonblock(fd)!=0){close(fd);continue;}
                    for(i=0;i<S5_MAX_PENDING;i++)
                        if(!pending[i].active){slot=&pending[i];break;}
                    if(slot==NULL){close(fd);continue;}
                    memset(slot,0,sizeof(*slot));
                    slot->active=1;
                    slot->fd=fd;
                    slot->state=S5_HS_GREETING_READ;
                    slot->deadline_ms=s5_monotonic_ms()+S5_HANDSHAKE_TIMEOUT_MS;
                }
            }
            else if(map[k].kind==2&&map[k].idx<S5_MAX_UDP_ASSOC&&
                    uas[map[k].idx].active){
                struct s5_udp_assoc *ua=&uas[map[k].idx];
                if(fds[k].revents&(POLLERR|POLLHUP|POLLNVAL)){
                    s5_drop_udp(ua);
                    continue;
                }
                if(ua->reply_len>ua->reply_off&&
                   (fds[k].revents&POLLOUT)){
                    ssize_t n=send(ua->control_fd,
                                   ua->reply+ua->reply_off,
                                   ua->reply_len-ua->reply_off,
                                   MSG_NOSIGNAL);
                    if(n>0)ua->reply_off+=(size_t)n;
                    else if(n<0&&errno!=EINTR&&errno!=EAGAIN&&errno!=EWOULDBLOCK){
                        s5_drop_udp(ua);
                        continue;
                    }
                    if(ua->active&&ua->reply_off==ua->reply_len){
                        int close_after=ua->reply_close;
                        ua->reply_len=0;
                        ua->reply_off=0;
                        ua->reply_close=0;
                        if(close_after){
                            s5_drop_udp(ua);
                            continue;
                        }
                        ua->ready=1;
                        s5_log_udp_established(ua);
                    }
                }
                if(ua->active&&(fds[k].revents&POLLIN)){
                    uint8_t d[64];
                    ssize_t n=recv(ua->control_fd,d,sizeof(d),MSG_DONTWAIT);
                    if(n==0 || (n<0 && errno!=EINTR &&
                       errno!=EAGAIN && errno!=EWOULDBLOCK))
                        s5_drop_udp(ua);
                }
            }
            else if(map[k].kind==3&&map[k].idx<S5_MAX_UDP_ASSOC&&
                    uas[map[k].idx].active&&uas[map[k].idx].ready&&
                    (fds[k].revents&POLLIN))
                s5_process_udp(&uas[map[k].idx]);
            else if(map[k].kind==5){/* QUIC was pumped before local fd dispatch. */}
            else if(map[k].kind==6&&map[k].idx<S5_MAX_PENDING){
                struct s5_pending_client *p=&pending[map[k].idx];
                if(s5_pending_io(client,p,peers,uas,fds[k].revents,error,cap)!=0)
                    s5_pending_drop(p);
            }
            else if(map[k].kind==4){
                struct s5_tcp_peer *p=&peers[map[k].idx];
                short revents=fds[k].revents;
                if(!p->active)continue;
                if(revents&(POLLERR|POLLNVAL)){s5_drop_peer(p);continue;}
                if(p->opening){
                    if(revents&POLLHUP)s5_drop_peer(p);
                    continue;
                }
                if(p->fd<0)continue;

                /*
                 * When TX capacity is exhausted POLLIN is not subscribed.
                 * HUP may still repeat; peek without consuming kernel data and
                 * detach this fd from poll until QUIC TX frees capacity.
                 */
                if(!p->local_eof && (revents&POLLHUP) &&
                   udpc_hysteria_tcp_write_capacity(p->stream)==0) {
                    if(udpc_hysteria_tcp_write_stopped(p->stream)) {
                        p->local_eof=1;
                        p->poll_hold_hup=0;
                        if(udpc_hysteria_tcp_close_write_start(p->stream,error,cap))
                            s5_drop_peer(p);
                    } else {
                        uint8_t peek_byte;
                        ssize_t peek_result;
                        do {
                            peek_result=recv(p->fd,&peek_byte,1,MSG_PEEK|MSG_DONTWAIT);
                        } while(peek_result<0 && errno==EINTR);
                        if(peek_result==0) {
                            p->local_eof=1;
                            if(udpc_hysteria_tcp_close_write_start(p->stream,error,cap))
                                s5_drop_peer(p);
                        } else if(peek_result>0 ||
                                  (peek_result<0 && (errno==EAGAIN||errno==EWOULDBLOCK))) {
                            p->poll_hold_hup=1;
                        } else {
                            s5_drop_peer(p);
                        }
                    }
                }
                if(!p->active || p->fd<0)continue;

                if(p->reply_len>p->reply_off && (revents&POLLOUT)) {
                    ssize_t n=send(p->fd,p->reply+p->reply_off,
                                   p->reply_len-p->reply_off,MSG_NOSIGNAL|MSG_DONTWAIT);
                    if(n>0)p->reply_off+=(size_t)n;
                    else if(n<0&&errno!=EINTR&&errno!=EAGAIN&&errno!=EWOULDBLOCK){
                        s5_drop_peer(p);continue;
                    }
                    if(p->active&&p->reply_off==p->reply_len){
                        int close_after=p->reply_close;
                        p->reply_len=0;p->reply_off=0;p->reply_close=0;
                        if(close_after){s5_drop_peer(p);continue;}
                    }
                }
                if(p->active&&p->reply_len==0 &&
                   (revents&(POLLOUT|POLLHUP)) &&
                   p->pending_off<p->pending_len) {
                    size_t want=p->pending_len-p->pending_off;
                    ssize_t n;
                    io_stats.local_send_calls++;
                    do {
                        n=send(p->fd,p->pending+p->pending_off,want,
                               MSG_NOSIGNAL|MSG_DONTWAIT);
                    } while(n<0 && errno==EINTR);
                    if(n>0){
                        io_stats.socks_to_local_bytes+=(uint64_t)n;
                        if((size_t)n<want)io_stats.local_send_partial++;
                        p->pending_off+=(size_t)n;
                    }else if(n<0&&(errno==EAGAIN||errno==EWOULDBLOCK)){
                        io_stats.local_send_eagain++;
                        if(revents&POLLHUP){
                            io_stats.local_send_errors++;
                            if(s5_debug_enabled()) {
                                int saved_errno = errno;
                                fprintf(stderr,
                                    "[UDPC-DEBUG] local TCP send on POLLHUP: errno=%d (%s)\n",
                                    saved_errno, strerror(saved_errno));
                            }
                            s5_drop_peer(p);
                            continue;
                        }
                    }else{
                        io_stats.local_send_errors++;
                        if(s5_debug_enabled()) {
                            int saved_errno = n < 0 ? errno : 0;
                            fprintf(stderr,
                                "[UDPC-DEBUG] local TCP send failed: result=%zd errno=%d (%s)\n",
                                n, saved_errno,
                                saved_errno ? strerror(saved_errno) : "not set");
                        }
                        s5_drop_peer(p);
                        continue;
                    }
                    if(p->active&&p->pending_off==p->pending_len){
                        uint64_t now_ns=s5_monotonic_ns();
                        if(p->pending_since_ns&&now_ns>=p->pending_since_ns){
                            uint64_t hold=now_ns-p->pending_since_ns;
                            io_stats.pending_hold_ns_total+=hold;
                            if(hold>io_stats.pending_hold_ns_max)io_stats.pending_hold_ns_max=hold;
                            io_stats.pending_hold_completed++;
                        }
                        p->pending_since_ns=0;
                        p->pending_off=0;p->pending_len=0;
                        if(p->remote_eof&&!p->remote_write_shutdown&&p->fd>=0){
                            (void)shutdown(p->fd,SHUT_WR);
                            p->remote_write_shutdown=1;
                        }
                    }
                    s5_update_pending_peak(&io_stats,peers);
                }
                if(p->active&&p->fd>=0&&p->reply_len==0&&!p->local_eof&&
                   (revents&(POLLIN|POLLHUP)) &&
                   udpc_hysteria_tcp_write_capacity(p->stream)>0) {
                    uint8_t data[S5_TCP_BUF];
                    size_t capacity=udpc_hysteria_tcp_write_capacity(p->stream);
                    size_t want=capacity<sizeof(data)?capacity:sizeof(data);
                    ssize_t n;
                    io_stats.local_recv_calls++;
                    do {
                        n=recv(p->fd,data,want,MSG_DONTWAIT);
                    } while(n<0 && errno==EINTR);
                    if(n>0){
                        io_stats.local_to_quic_bytes+=(uint64_t)n;
                        if(udpc_hysteria_tcp_write_queue(p->stream,data,(size_t)n,error,cap))
                            s5_drop_peer(p);
                    }else if(n==0){
                        p->local_eof=1;
                        if(udpc_hysteria_tcp_close_write_start(p->stream,error,cap))
                            s5_drop_peer(p);
                    }else if(errno!=EAGAIN&&errno!=EWOULDBLOCK){
                        s5_drop_peer(p);
                    }
                }
            }
        }
        for(i=0;i<S5_MAX_TCP;i++)if(peers[i].active&&peers[i].opening){
            struct s5_tcp_peer *p=&peers[i];
            int open_rv=udpc_hysteria_tcp_open_progress(p->stream,error,cap);
            if(open_rv<0){
                if(s5_debug_enabled())
                    fprintf(stderr,"[UDPC-DEBUG] Hysteria TCP stream open failed for %s:%u: %s\n",
                            p->destination_host,(unsigned int)p->destination_port,
                            error&&cap&&error[0]?error:"unknown error");
                udpc_hysteria_tcp_close(p->stream);
                p->stream=NULL;
                p->opening=0;
                s5_queue_peer_reply(p,S5_FAIL,1);
            }else if(open_rv>0){
                p->opening=0;
                s5_queue_peer_reply(p,S5_OK,0);
            }
        }
        for(i=0;i<S5_MAX_UDP_ASSOC;i++)
            if(uas[i].active&&uas[i].opening){
                struct s5_udp_assoc *ua=&uas[i];
                int open_rv=udpc_hysteria_udp_session_open_progress(
                    ua->session,error,cap);
                if(open_rv<0){
                    if(s5_debug_enabled())
                        fprintf(stderr,"[UDPC-DEBUG] Hysteria UDP association open failed: %s\n",
                                error&&cap&&error[0]?error:"unknown error");
                    udpc_hysteria_udp_session_close(ua->session);
                    ua->session=NULL;
                    ua->opening=0;
                    if(s5_queue_udp_reply(ua,S5_FAIL)!=0)
                        s5_drop_udp(ua);
                }else if(open_rv>0){
                    ua->opening=0;
                    if(s5_queue_udp_reply(ua,S5_OK)!=0){
                        udpc_hysteria_udp_session_close(ua->session);
                        ua->session=NULL;
                        if(s5_queue_udp_reply(ua,S5_FAIL)!=0)
                            s5_drop_udp(ua);
                    }
                }
            }
        /*
         * Fair TCP upload scheduler: one QUIC packet per stream per turn,
         * rotating the first peer. Flow-control-blocked streams yield at once.
         */
        {
            unsigned int budget=S5_TCP_TX_PACKET_BUDGET_PER_LOOP;
            unsigned int scanned=0;
            while(budget>0 && scanned<S5_MAX_TCP){
                size_t idx=tx_rr_cursor;
                int progress_rv=0;
                tx_rr_cursor=(tx_rr_cursor+1u)%S5_MAX_TCP;
                if(peers[idx].active && !peers[idx].opening &&
                   peers[idx].stream!=NULL){
                    progress_rv=udpc_hysteria_tcp_write_progress(
                        peers[idx].stream,error,cap);
                    if(progress_rv<0){
                        if(s5_debug_enabled())
                            fprintf(stderr,"[UDPC-DEBUG] TCP stream write progress failed for %s:%u: %s\n",
                                peers[idx].destination_host,
                                (unsigned int)peers[idx].destination_port,
                                error&&cap&&error[0]?error:"unknown error");
                        s5_drop_peer(&peers[idx]);
                        progress_rv=0;
                    }
                }
                if(progress_rv>0){
                    budget--;
                    scanned=0;
                }else{
                    scanned++;
                }
            }
            if(budget==0)need_immediate_poll=1;
        }
        for(i=0;i<S5_MAX_UDP_ASSOC;i++)
            if(uas[i].active&&uas[i].ready&&s5_flush_udp(&uas[i]))
                need_immediate_poll=1;
        for(i=0;i<S5_MAX_TCP;i++)if(peers[i].active){
            struct s5_tcp_peer *p=&peers[i];
            unsigned int batch;
            if(p->fd<0||p->opening||p->reply_len>p->reply_off||p->stream==NULL)continue;
            for(batch=0;batch<S5_TCP_RX_BATCHES_PER_PEER && p->active &&
                         p->pending_len==p->pending_off;batch++){
                size_t got=0;
                int eof=0;
                ssize_t sent;
                if(udpc_hysteria_tcp_read_available(p->stream,p->pending,
                        sizeof(p->pending),&got,&eof,error,cap)){
                    s5_drop_peer(p);
                    break;
                }
                if(eof)p->remote_eof=1;
                if(got==0)break;
                io_stats.quic_to_socks_bytes+=(uint64_t)got;
                io_stats.local_send_calls++;
                do{
                    sent=send(p->fd,p->pending,got,MSG_NOSIGNAL);
                }while(sent<0&&errno==EINTR);
                if(sent>0){
                    io_stats.socks_to_local_bytes+=(uint64_t)sent;
                    if((size_t)sent==got)continue;
                    io_stats.local_send_partial++;
                    p->pending_off=(size_t)sent;
                    p->pending_len=got;
                }else if(sent<0&&(errno==EAGAIN||errno==EWOULDBLOCK)){
                    io_stats.local_send_eagain++;
                    p->pending_off=0;
                    p->pending_len=got;
                }else{
                    io_stats.local_send_errors++;
                    if(s5_debug_enabled()) {
                        int saved_errno = sent < 0 ? errno : 0;
                        fprintf(stderr,
                            "[UDPC-DEBUG] local TCP RX-drain send failed: result=%zd errno=%d (%s)\n",
                            sent, saved_errno,
                            saved_errno ? strerror(saved_errno) : "not set");
                    }
                    s5_drop_peer(p);
                    break;
                }
                p->pending_since_ns=s5_monotonic_ns();
                s5_update_pending_peak(&io_stats,peers);
                break;
            }
            if(p->active&&batch==S5_TCP_RX_BATCHES_PER_PEER&&
               p->pending_len==p->pending_off&&
               udpc_hysteria_tcp_has_rx_data(p->stream))
                need_immediate_poll=1;
            if(p->active&&p->remote_eof&&p->pending_len==0&&
               !p->remote_write_shutdown&&p->fd>=0){
                (void)shutdown(p->fd,SHUT_WR);
                p->remote_write_shutdown=1;
            }
            if(p->active&&p->local_eof&&p->remote_eof&&p->pending_len==0){
                if(p->fd>=0){close(p->fd);p->fd=-1;}
                if(!udpc_hysteria_tcp_tx_pending(p->stream))
                    s5_drop_peer(p);
            }
        }
        /* Send batched MAX_STREAM_DATA/MAX_DATA updates without a second RX drain. */
        if(udpc_hysteria_flush(client,error,cap)){
            if(error&&cap)fprintf(stderr,"SOCKS5 QUIC flush: %s\n",error);
            break;
        }
        {
            uint64_t now_ms=s5_monotonic_ms();
            if(next_stats_ms!=0&&now_ms>=next_stats_ms){
                s5_log_quic_stats(client,stats_start_ms,"periodic",&io_stats,peers);
                do{next_stats_ms+=S5_QUIC_STATS_INTERVAL_MS;}while(next_stats_ms<=now_ms);
            }
        }
    }
    s5_log_quic_stats(client,stats_start_ms,"final",&io_stats,peers);
    close(listener);
    for(i=0;i<S5_MAX_TCP;i++)s5_drop_peer(&peers[i]);
    for(i=0;i<S5_MAX_UDP_ASSOC;i++)s5_drop_udp(&uas[i]);
    for(i=0;i<S5_MAX_PENDING;i++)s5_pending_drop(&pending[i]);
    if(error&&cap)error[0]=0;
    return 0;
}
