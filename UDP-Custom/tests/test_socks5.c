#include "udpc_socks5.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static void ipv4(void){const uint8_t w[]={0,0,0,1,1,1,1,1,0,53,0xaa,0xbb};struct udpc_socks5_udp_packet p;assert(!udpc_socks5_parse_udp(w,sizeof(w),&p));assert(!strcmp(p.host,"1.1.1.1")&&p.port==53&&p.payload_len==2&&p.payload[0]==0xaa);}
static void domain(void){const uint8_t w[]={0,0,0,3,11,'e','x','a','m','p','l','e','.','c','o','m',0,80,0x42};struct udpc_socks5_udp_packet p;assert(!udpc_socks5_parse_udp(w,sizeof(w),&p));assert(!strcmp(p.host,"example.com")&&p.port==80&&p.payload_len==1&&p.payload[0]==0x42);}
static void ipv6(void){uint8_t b[]={1,2,3},w[128];size_t n=0;struct udpc_socks5_udp_packet p;assert(!udpc_socks5_encode_udp("2001:4860:4860::8888",53,b,sizeof(b),w,sizeof(w),&n));assert(!udpc_socks5_parse_udp(w,n,&p));assert(!strcmp(p.host,"2001:4860:4860::8888")&&p.port==53&&p.payload_len==3&&!memcmp(p.payload,b,3));}
static void invalid(void){const uint8_t f[]={0,0,1,1,1,1,1,1,0,53},s[]={0,0,0,1,1,1,1};struct udpc_socks5_udp_packet p;assert(udpc_socks5_parse_udp(f,sizeof(f),&p));assert(udpc_socks5_parse_udp(s,sizeof(s),&p));}
int main(void){ipv4();domain();ipv6();invalid();puts("PASS: SOCKS5 UDP IPv4/domain/IPv6 codecs and invalid-packet tests");return 0;}
