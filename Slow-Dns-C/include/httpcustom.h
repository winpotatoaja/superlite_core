#ifndef SLOWDNS_HTTP_CUSTOM_H
#define SLOWDNS_HTTP_CUSTOM_H
#include <stddef.h>
#include <stdint.h>
#define HC_CLIENT_ID_LEN 8u
#define HC_MAX_KCP_PACKET 223u
#define HC_QTYPE_NS 2u
#define HC_MARKER_DATA 0xE3u
#define HC_MARKER_POLL 0xE8u
typedef struct hc_packet { uint8_t *data; size_t len; struct hc_packet *next; } hc_packet;
typedef struct hc_packet_queue { hc_packet *head,*tail; size_t count,limit; } hc_packet_queue;
int hc_encode_frame(const uint8_t client_id[8],const uint8_t *packet,size_t packet_len,const uint8_t *pad,size_t pad_len,uint8_t *out,size_t cap,size_t *out_len);
int hc_transport_mtu(const char *domain,uint16_t qtype);
int hc_build_query(const uint8_t client_id[8],const uint8_t *packet,size_t packet_len,const char *domain,uint16_t qtype,uint8_t *out,size_t cap,size_t *out_len);
int hc_decode_response(const uint8_t *wire,size_t wire_len,const char *domain,uint16_t qtype,uint8_t **payload,size_t *payload_len);
typedef int (*hc_packet_cb)(const uint8_t *packet,size_t packet_len,void *ctx);
int hc_dispatch_packets(const uint8_t *payload,size_t payload_len,hc_packet_cb cb,void *ctx);
int hc_has_matching_kcp_push(const uint8_t *packet,size_t packet_len,uint32_t expected_conv);
void hc_packet_queue_init(hc_packet_queue *q,size_t limit);
void hc_packet_queue_destroy(hc_packet_queue *q);
int hc_packet_queue_push(hc_packet_queue *q,const uint8_t *data,size_t len);
int hc_packet_queue_pop(hc_packet_queue *q,uint8_t **data,size_t *len);
int hc_take_selected_poll(hc_packet_queue *replay,hc_packet_queue *outgoing,uint8_t **packet,size_t *packet_len,int *is_replay);
#endif
