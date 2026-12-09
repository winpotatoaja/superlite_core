#define _POSIX_C_SOURCE 200809L
#include "ikcp.h"
#include <assert.h>
#include <errno.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netdb.h>
typedef struct output_ctx { int fd; } output_ctx;
static uint32_t clock_ms(void) { struct timespec ts; clock_gettime(CLOCK_MONOTONIC,&ts); return (uint32_t)((uint64_t)ts.tv_sec*1000u+(uint64_t)ts.tv_nsec/1000000u); }
static int kcp_output(const char *buf,int len,ikcpcb*kcp,void*user){output_ctx*ctx=(output_ctx*)user;ssize_t n;(void)kcp;do{n=send(ctx->fd,buf,(size_t)len,0);}while(n<0&&errno==EINTR);fprintf(stderr,"C KCP TX %dB\\n",len);return n==len?len:-1;}
static uint32_t random_conv(void){uint32_t v=0;FILE*f=fopen("/dev/urandom","rb");if(!f)return 0xA17C0DE1u;if(fread(&v,sizeof(v),1,f)!=1)v=0xA17C0DE1u;fclose(f);return v?v:1u;}
static int kcp_read_exact(int fd,ikcpcb*kcp,uint32_t kcp_start,uint8_t*out,size_t want,unsigned timeout_ms){uint8_t packet[2048];size_t done=0;uint32_t deadline=clock_ms();while(done<want&&(uint32_t)(clock_ms()-deadline)<timeout_ms){int avail=ikcp_peeksize(kcp);if(avail>0){size_t take=(size_t)avail;int n;if(take>want-done)take=want-done;n=ikcp_recv(kcp,(char*)out+done,(int)take);if(n>0){done+=(size_t)n;continue;}if(n<0)return -1;}struct pollfd pfd={fd,POLLIN,0};int rc=poll(&pfd,1,10);if(rc<0&&errno!=EINTR)return -1;if(rc>0&&(pfd.revents&POLLIN)){ssize_t n=recv(fd,packet,sizeof(packet),0);if(n>0){int input_rc;fprintf(stderr,"C KCP RX %zdB\\n",n);input_rc=ikcp_input(kcp,(const char*)packet,n);if(input_rc!=0){fprintf(stderr,"KCP input error=%d datagram=%zd\\n",input_rc,n);return -1;}}}ikcp_update(kcp,clock_ms()-kcp_start);}fprintf(stderr,"KCP read timeout: received=%zu/%zu waitsnd=%d\\n",done,want,ikcp_waitsnd(kcp));return done==want?0:-1;}
static int kcp_write_now(ikcpcb*kcp,const uint8_t*p,size_t n){size_t off=0;while(off<n){size_t chunk=n-off;int rc;if(chunk>4096)chunk=4096;rc=ikcp_send(kcp,(const char*)p+off,(int)chunk);if(rc<0)return -1;off+=chunk;}ikcp_flush(kcp);return 0;}
int main(int argc,char**argv){int fd;char endpoint[128],*colon;struct addrinfo hints,*ai=NULL;struct sockaddr_in peer;output_ctx output;ikcpcb*kcp;uint32_t start;uint8_t buf[64];if(argc!=2||strlen(argv[1])>=sizeof(endpoint))return 2;strcpy(endpoint,argv[1]);colon=strrchr(endpoint,':');if(!colon||!colon[1])return 2;*colon++=0;memset(&hints,0,sizeof(hints));hints.ai_family=AF_INET;hints.ai_socktype=SOCK_DGRAM;if(getaddrinfo(endpoint,NULL,&hints,&ai)!=0||!ai)return 2;memset(&peer,0,sizeof(peer));peer=*(struct sockaddr_in*)ai->ai_addr;peer.sin_port=htons((uint16_t)atoi(colon));fd=socket(AF_INET,SOCK_DGRAM,0);assert(fd>=0);assert(connect(fd,(struct sockaddr*)&peer,sizeof(peer))==0);freeaddrinfo(ai);output.fd=fd;kcp=ikcp_create(random_conv(),&output);assert(kcp!=NULL);ikcp_setoutput(kcp,kcp_output);assert(ikcp_setmtu(kcp,130)==0);assert(ikcp_wndsize(kcp,512,512)==0);assert(ikcp_nodelay(kcp,1,20,2,1)==0);assert(ikcp_setstream(kcp,1)==0);assert(ikcp_set_ack_nodelay(kcp,1)==0);start=clock_ms();ikcp_update(kcp,0);assert(kcp_write_now(kcp,(const uint8_t*)"client-data",11)==0);fprintf(stderr,"C: client-data sent\\n");assert(kcp_read_exact(fd,kcp,start,buf,11,15000)==0);assert(!memcmp(buf,"server-data",11));fprintf(stderr,"C: server-data received\\n");assert(kcp_write_now(kcp,(const uint8_t*)"client-confirm",14)==0);fprintf(stderr,"C: client-confirm sent\\n");assert(kcp_read_exact(fd,kcp,start,buf,14,15000)==0);assert(!memcmp(buf,"server-confirm",14));fprintf(stderr,"C: server-confirm received\\n");assert(kcp_write_now(kcp,(const uint8_t*)"client-ack",10)==0);fprintf(stderr,"C: client-ack sent\\n");ikcp_release(kcp);close(fd);puts("KCP native profile C/Go interoperability: PASS");return 0;}
