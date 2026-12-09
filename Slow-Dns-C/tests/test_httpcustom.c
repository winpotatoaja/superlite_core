#include "httpcustom.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static void p16(uint8_t*p,uint16_t v){p[0]=(uint8_t)(v>>8);p[1]=(uint8_t)v;}
static void p32(uint8_t*p,uint32_t v){p[0]=(uint8_t)(v>>24);p[1]=(uint8_t)(v>>16);p[2]=(uint8_t)(v>>8);p[3]=(uint8_t)v;}
static size_t nameput(uint8_t*p,const char**ls,size_t n){size_t o=0,i;for(i=0;i<n;i++){size_t z=strlen(ls[i]);p[o++]=(uint8_t)z;memcpy(p+o,ls[i],z);o+=z;}p[o++]=0;return o;}
static void b32(const uint8_t*s,size_t n,char*d){static const char a[]="abcdefghijklmnopqrstuvwxyz234567";uint32_t acc=0;unsigned bits=0;size_t i,o=0;for(i=0;i<n;i++){acc=(acc<<8)|s[i];bits+=8;while(bits>=5){bits-=5;d[o++]=a[(acc>>bits)&31];}}if(bits)d[o++]=a[(acc<<(5-bits))&31];d[o]=0;}
static size_t nsresp(uint8_t*w,size_t cap,const char*suffix){const char*owner[]={"abc","example","com"};const uint8_t data[]="ns-payload";char enc[128],sb[128];const char*sl[8];size_t o=12,n,sc=0,rd;char*cur;b32(data,sizeof(data)-1,enc);memset(w,0,cap);p16(w,0x1234);p16(w+2,0x8180);p16(w+4,1);p16(w+6,1);n=nameput(w+o,owner,3);o+=n;p16(w+o,2);o+=2;p16(w+o,1);o+=2;n=nameput(w+o,owner,3);o+=n;p16(w+o,2);o+=2;p16(w+o,1);o+=2;p32(w+o,60);o+=4;rd=o;o+=2;size_t start=o;size_t z=strlen(enc);w[o++]=(uint8_t)z;memcpy(w+o,enc,z);o+=z;snprintf(sb,sizeof(sb),"%s",suffix);cur=sb;while(*cur){char*dot;sl[sc++]=cur;dot=strchr(cur,'.');if(!dot)break;*dot=0;cur=dot+1;}o+=nameput(w+o,sl,sc);p16(w+rd,(uint16_t)(o-start));return o;}
static int capcb(const uint8_t*p,size_t n,void*x){(void)p;*(size_t*)x+=n;return 0;}
int main(void){const uint8_t id[8]={0,1,2,3,4,5,6,7},pkt[]={0xaa,0xbb,0xcc},pad[]={9,8,7};uint8_t f[256],q[1500],dns[512],*out=NULL;size_t fn,qn,dn,on=0,bytes=0;uint8_t joined[]={0,3,0xaa,0xbb,0xcc,0,2,0xdd,0xee};uint8_t kcp[26]={0};hc_packet_queue r,o;uint8_t*sel=NULL;size_t sn=0;int ir=0;
assert(hc_encode_frame(id,pkt,3,pad,3,f,sizeof(f),&fn)==0&&fn==16&&f[8]==0xe3&&f[12]==3);assert(hc_encode_frame(id,NULL,0,pad,3,f,sizeof(f),&fn)!=0);
uint16_t parsed_qtype;
assert(hc_parse_qtype("auto", &parsed_qtype)==0 && parsed_qtype==HC_QTYPE_AUTO);
assert(hc_parse_qtype("TXT", &parsed_qtype)==0 && parsed_qtype==HC_QTYPE_TXT);
assert(hc_parse_qtype("null", &parsed_qtype)==0 && parsed_qtype==HC_QTYPE_NULL);
assert(hc_parse_qtype("unsupported", &parsed_qtype)!=0);
assert(hc_next_auto_qtype(HC_QTYPE_TXT)==HC_QTYPE_NS);
assert(hc_next_auto_qtype(HC_QTYPE_NS)==HC_QTYPE_CNAME);
assert(hc_next_auto_qtype(HC_QTYPE_CNAME)==HC_QTYPE_SRV);
assert(hc_next_auto_qtype(HC_QTYPE_SRV)==HC_QTYPE_MX);
assert(hc_next_auto_qtype(HC_QTYPE_MX)==HC_QTYPE_NULL);
assert(hc_next_auto_qtype(HC_QTYPE_NULL)==HC_QTYPE_TXT);
assert(hc_transport_mtu("ns.test.example.com",2)==130);
assert(hc_transport_mtu("ns.test.example.com",HC_QTYPE_AUTO)==130);
assert(hc_transport_mtu("ns.test.example.com",HC_QTYPE_TXT)==130);
assert(hc_transport_mtu("ns.test.example.com",HC_QTYPE_NULL)>130);
assert(hc_transport_mtu("example.com",2)>130);
assert(hc_build_query(id,pkt,3,"ns.test.example.com",HC_QTYPE_NS,q,sizeof(q),&qn)==0&&qn>40&&q[5]==1&&q[11]==1);
assert(hc_build_query(id,pkt,3,"ns.test.example.com",HC_QTYPE_AUTO,q,sizeof(q),&qn)==0&&qn>40);
assert(hc_build_query(id,pkt,3,"ns.test.example.com",HC_QTYPE_CNAME,q,sizeof(q),&qn)==0);
assert(hc_build_query(id,pkt,3,"ns.test.example.com",HC_QTYPE_NULL,q,sizeof(q),&qn)==0);
assert(hc_build_query(id,pkt,3,"ns.test.example.com",HC_QTYPE_MX,q,sizeof(q),&qn)==0);
assert(hc_build_query(id,pkt,3,"ns.test.example.com",HC_QTYPE_TXT,q,sizeof(q),&qn)==0);
assert(hc_build_query(id,pkt,3,"ns.test.example.com",HC_QTYPE_SRV,q,sizeof(q),&qn)==0);
assert(hc_build_query(id,pkt,131,"ns.test.example.com",2,q,sizeof(q),&qn)!=0);
dn=nsresp(dns,sizeof(dns),"dnstt.invalid");assert(hc_decode_response(dns,dn,"example.com",2,&out,&on)==0&&on==10&&!memcmp(out,"ns-payload",10));free(out);out=NULL;
dn=nsresp(dns,sizeof(dns),"example.com");assert(hc_decode_response(dns,dn,"example.com",2,&out,&on)==0&&on==10&&!memcmp(out,"ns-payload",10));free(out);out=NULL;
dn=nsresp(dns,sizeof(dns),"bad.invalid");assert(hc_decode_response(dns,dn,"example.com",2,&out,&on)==0&&on==0&&out==NULL);
assert(hc_dispatch_packets(joined,sizeof(joined),capcb,&bytes)==0&&bytes==5);assert(hc_dispatch_packets(joined,sizeof(joined)-1,capcb,&bytes)!=0);
kcp[0]=0x78;kcp[1]=0x56;kcp[2]=0x34;kcp[3]=0x12;kcp[4]=81;kcp[20]=2;assert(hc_has_matching_kcp_push(kcp,sizeof(kcp),0x12345678)==1);assert(!hc_has_matching_kcp_push(kcp,sizeof(kcp),0x12345679));assert(!hc_has_matching_kcp_push(kcp,sizeof(kcp)-1,0x12345678));
hc_packet_queue_init(&r,4);hc_packet_queue_init(&o,4);assert(!hc_packet_queue_push(&o,pkt,3));assert(hc_take_selected_poll(&r,&o,&sel,&sn,&ir)==1&&!ir&&sn==3);free(sel);assert(!hc_packet_queue_push(&o,pkt,3));assert(!hc_packet_queue_push(&r,pad,3));assert(hc_take_selected_poll(&r,&o,&sel,&sn,&ir)==1&&ir&&sn==3);free(sel);assert(hc_take_selected_poll(&r,&o,&sel,&sn,&ir)==1&&!ir&&sn==3);free(sel);assert(!hc_take_selected_poll(&r,&o,&sel,&sn,&ir));hc_packet_queue_destroy(&r);hc_packet_queue_destroy(&o);
puts("HTTP Custom C tests: PASS");return 0;}
