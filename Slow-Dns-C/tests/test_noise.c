#include "noise.h"
#include <arpa/inet.h>
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
static ssize_t fdread(void*c,void*b,size_t n){return read(*(int*)c,b,n);}
static ssize_t fdwrite(void*c,const void*b,size_t n){return write(*(int*)c,b,n);}
static int unhex(const char*s,uint8_t out[32]){size_t i;if(strlen(s)!=64)return -1;for(i=0;i<32;i++){unsigned v;if(sscanf(s+2*i,"%2x",&v)!=1)return -1;out[i]=(uint8_t)v;}return 0;}
static int read_n(sd_noise*n,uint8_t*out,size_t want){size_t o=0;while(o<want){size_t z=0;if(sd_noise_read(n,out+o,want-o,&z)||!z)return -1;o+=z;}return 0;}
int main(int argc,char**argv){int fd;struct sockaddr_in sa;uint8_t pub[32],buf[32];sd_io io;sd_noise n;if(argc!=2||unhex(argv[1],pub))return 2;fd=socket(AF_INET,SOCK_STREAM,0);assert(fd>=0);memset(&sa,0,sizeof(sa));sa.sin_family=AF_INET;sa.sin_port=htons(39281);inet_pton(AF_INET,"127.0.0.1",&sa.sin_addr);assert(connect(fd,(struct sockaddr*)&sa,sizeof(sa))==0);io.ctx=&fd;io.read=fdread;io.write=fdwrite;assert(sd_noise_client_handshake(&n,&io,pub)==0);assert(read_n(&n,buf,11)==0&&!memcmp(buf,"server-data",11));assert(sd_noise_write(&n,"client-data",11)==0);assert(read_n(&n,buf,13)==0&&!memcmp(buf,"server-confirm",13));sd_noise_clear(&n);close(fd);puts("Noise NK C/Go interoperability: PASS");return 0;}
