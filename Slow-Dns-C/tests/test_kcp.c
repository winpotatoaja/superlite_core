#include "ikcp.h"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef struct capture { int calls; int len; unsigned char data[2048]; } capture;
static int output_cb(const char *buf,int len,ikcpcb *kcp,void *user){capture*c=(capture*)user;(void)kcp;c->calls++;c->len=len;assert(len<=(int)sizeof(c->data));memcpy(c->data,buf,(size_t)len);return len;}
static void le16(unsigned char*p,uint16_t v){p[0]=(unsigned char)v;p[1]=(unsigned char)(v>>8);}
static void le32(unsigned char*p,uint32_t v){p[0]=(unsigned char)v;p[1]=(unsigned char)(v>>8);p[2]=(unsigned char)(v>>16);p[3]=(unsigned char)(v>>24);}
static void test_ack_mode(int enabled){capture c={0};ikcpcb*k=ikcp_create(0x12345678,&c);unsigned char incoming[25]={0};assert(k);ikcp_setoutput(k,output_cb);ikcp_nodelay(k,1,20,2,1);ikcp_wndsize(k,512,512);ikcp_setmtu(k,130);ikcp_setstream(k,1);assert(ikcp_set_ack_nodelay(k,enabled)==0);ikcp_update(k,1000);le32(incoming,0x12345678);incoming[4]=81;le16(incoming+6,512);le32(incoming+8,990);le32(incoming+12,0);le32(incoming+16,0);le32(incoming+20,1);incoming[24]='x';assert(ikcp_input(k,(const char*)incoming,sizeof(incoming))==0);if(enabled){assert(c.calls==1&&c.len==24&&c.data[4]==82);}else{assert(c.calls==0);ikcp_update(k,1020);assert(c.calls>=1&&c.data[4]==82);}ikcp_release(k);}
int main(void){test_ack_mode(1);test_ack_mode(0);puts("KCP ACK no-delay tests: PASS");return 0;}
