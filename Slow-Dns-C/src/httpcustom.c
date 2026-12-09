#include "httpcustom.h"
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>
#define DNS_H 12u
#define CLASS_IN 1u
#define TYPE_OPT 41u
#define FLAG_QR 0x8000u
#define KCP_H 24u
static uint16_t be16(const uint8_t*p){return (uint16_t)(((uint16_t)p[0]<<8)|p[1]);}
static uint32_t le32(const uint8_t*p){return (uint32_t)p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24);}
static void put16(uint8_t*p,uint16_t v){p[0]=(uint8_t)(v>>8);p[1]=(uint8_t)v;}
static int randbytes(uint8_t*p,size_t n){size_t d=0;int fd=open("/dev/urandom",O_RDONLY);if(fd<0)return -1;while(d<n){ssize_t z=read(fd,p+d,n-d);if(z<0&&errno==EINTR)continue;if(z<=0){close(fd);return -1;}d+=(size_t)z;}close(fd);return 0;}
static int b32enc(const uint8_t*s,size_t n,char*d,size_t cap,size_t*outn){static const char a[]="abcdefghijklmnopqrstuvwxyz234567";uint32_t acc=0;unsigned bits=0;size_t i,o=0;for(i=0;i<n;i++){acc=(acc<<8)|s[i];bits+=8;while(bits>=5){bits-=5;if(o>=cap)return -1;d[o++]=a[(acc>>bits)&31u];}}if(bits){if(o>=cap)return -1;d[o++]=a[(acc<<(5u-bits))&31u];}*outn=o;return 0;}
static int b32dec(const uint8_t*s,size_t n,uint8_t**out,size_t*outn){uint8_t*p;size_t cap=n*5u/8u+1u,o=0,i;uint32_t acc=0;unsigned bits=0;p=malloc(cap?cap:1);if(!p)return -1;for(i=0;i<n;i++){unsigned v;uint8_t c=s[i];if(c>='a'&&c<='z')c=(uint8_t)(c-'a'+'A');if(c>='A'&&c<='Z')v=c-'A';else if(c>='2'&&c<='7')v=c-'2'+26;else{free(p);return -1;}acc=(acc<<5)|v;bits+=5;if(bits>=8){bits-=8;if(o>=cap){free(p);return -1;}p[o++]=(uint8_t)(acc>>bits);}}if(bits&&(acc&((1u<<bits)-1u))){free(p);return -1;}*out=p;*outn=o;return 0;}
static int domain_split(const char*d,char ls[128][64],size_t*n){const char*p,*st;size_t i=0,w=1;if(!d||!*d)return -1;p=st=d;for(;;){if(*p=='.'||!*p){size_t z=(size_t)(p-st);if(!z||z>63||i>=128)return -1;memcpy(ls[i],st,z);ls[i][z]=0;w+=z+1;i++;if(!*p)break;st=p+1;}p++;}if(w>255)return -1;*n=i;return 0;}
static int putname(uint8_t*out,size_t cap,size_t*off,char ls[128][64],size_t n){size_t i;for(i=0;i<n;i++){size_t z=strlen(ls[i]);if(!z||z>63||*off+z+1>cap)return -1;out[(*off)++]=(uint8_t)z;memcpy(out+*off,ls[i],z);*off+=z;}if(*off>=cap)return -1;out[(*off)++]=0;return 0;}
int hc_encode_frame(const uint8_t id[8],const uint8_t*p,size_t n,const uint8_t*pad,size_t pn,uint8_t*out,size_t cap,size_t*outn){size_t need=n?3u:8u,o=0;if(!id||!pad||!out||!outn||(!p&&n)||n>HC_MAX_KCP_PACKET||pn!=need||cap<8+1+need+(n?1+n:0))return -1;memcpy(out,id,8);o=8;out[o++]=(uint8_t)(224u+need);memcpy(out+o,pad,need);o+=need;if(n){out[o++]=(uint8_t)n;memcpy(out+o,p,n);o+=n;}*outn=o;return 0;}
int hc_transport_mtu(const char *domain,uint16_t qt){char labels[128][64];size_t count=0,i;int capacity=254,encoded,frame,mtu;if(qt!=HC_QTYPE_NS||domain_split(domain,labels,&count))return 0;for(i=0;i<count;i++){int z=(int)strlen(labels[i]);if(capacity<z+1)return 0;capacity-=z+1;}if(capacity<=0)return 0;encoded=capacity*63/64;frame=encoded*5/8;mtu=frame-13;if(mtu>223)mtu=223;return mtu>0?mtu:0;}
int hc_build_query(const uint8_t id[8],const uint8_t*p,size_t n,const char*domain,uint16_t qt,uint8_t*out,size_t cap,size_t*outn){char dl[128][64],ql[128][64],enc[512];uint8_t frame[241],pad[8];size_t dc=0,en=0,fn=0,qc,i,pos=0,o=12;uint8_t dnsid[2];if(!id||!domain||!out||!outn||qt!=2||domain_split(domain,dl,&dc)||n>(size_t)hc_transport_mtu(domain,qt))return -1;if(randbytes(pad,n?3:8)||hc_encode_frame(id,p,n,pad,n?3:8,frame,sizeof(frame),&fn)||b32enc(frame,fn,enc,sizeof(enc),&en)||randbytes(dnsid,2))return -1;qc=(en+62)/63;if(qc+dc>128||cap<27)return -1;for(i=0;i<qc;i++){size_t z=en-pos;if(z>63)z=63;memcpy(ql[i],enc+pos,z);ql[i][z]=0;pos+=z;}for(i=0;i<dc;i++)strcpy(ql[qc+i],dl[i]);memset(out,0,12);memcpy(out,dnsid,2);out[2]=1;put16(out+4,1);put16(out+10,1);if(putname(out,cap,&o,ql,qc+dc)||o+15>cap)return -1;put16(out+o,qt);o+=2;put16(out+o,CLASS_IN);o+=2;out[o++]=0;put16(out+o,TYPE_OPT);o+=2;put16(out+o,4096);o+=2;memset(out+o,0,6);o+=6;*outn=o;return 0;}
typedef struct hc_name{uint8_t l[128][64];size_t z[128],n;}hc_name;
static int getname(const uint8_t*w,size_t wn,size_t off,size_t end,hc_name*n,size_t*cons){size_t p=off,res=SIZE_MAX,steps=0;uint8_t seen[16384]={0};memset(n,0,sizeof(*n));if(off>=wn||end>wn||end<off)return -1;for(;;){size_t lim=res==SIZE_MAX?end:wn;uint8_t z;if(p>=lim||++steps>128)return -1;z=w[p];if(!z){*cons=res==SIZE_MAX?p+1:res;return 0;}if((z&0xc0)==0xc0){size_t ptr;if(p+2>lim)return -1;ptr=((size_t)(z&0x3f)<<8)|w[p+1];if(ptr>=p||ptr>=wn||ptr>=sizeof(seen)||seen[ptr])return -1;seen[ptr]=1;if(res==SIZE_MAX)res=p+2;p=ptr;continue;}if((z&0xc0)||z>63||p+1+z>lim||n->n>=128)return -1;memcpy(n->l[n->n],w+p+1,z);n->z[n->n++]=z;p+=1+z;}}
static int eqci(const uint8_t*a,size_t n,const char*b){size_t i;if(n!=strlen(b))return 0;for(i=0;i<n;i++)if(tolower((unsigned char)a[i])!=tolower((unsigned char)b[i]))return 0;return 1;}
static int suffix(const hc_name*n,char ls[128][64],size_t c,size_t*prefix){size_t i,start;if(n->n<c)return 0;start=n->n-c;for(i=0;i<c;i++)if(!eqci(n->l[start+i],n->z[start+i],ls[i]))return 0;*prefix=start;return 1;}
static int decode_ns(const uint8_t*w,size_t wn,size_t off,size_t rdlen,char dl[128][64],size_t dc,uint8_t**out,size_t*outn){hc_name n;char ph[128][64]={{"dnstt"},{"invalid"}};size_t used,prefix=0,i,en=0;uint8_t*b;if(rdlen<2||off>wn||rdlen>wn-off||getname(w,wn,off,off+rdlen,&n,&used)||used>off+rdlen)return -1;if(!suffix(&n,dl,dc,&prefix)&&!suffix(&n,ph,2,&prefix))return -1;if(!prefix)return -1;for(i=0;i<prefix;i++)en+=n.z[i];if(!en||en>4096)return -1;b=malloc(en);if(!b)return -1;en=0;for(i=0;i<prefix;i++){size_t j;for(j=0;j<n.z[i];j++)b[en++]=(uint8_t)toupper(n.l[i][j]);}if(b32dec(b,en,out,outn)){free(b);return -1;}free(b);return 0;}
int hc_decode_response(const uint8_t *w,size_t wn,const char *domain,
                       uint16_t qt,uint8_t **out,size_t *outn) {
    char dl[128][64];
    size_t dc=0,off=12,i,total=0;
    uint16_t flags,qd,an,ns,ar;
    uint8_t *all=NULL;
    const char *stage="header";
    if(!w||!out||!outn||wn<12||qt!=2||domain_split(domain,dl,&dc)) return -1;
    *out=NULL; *outn=0;
    flags=be16(w+2);
    if(!(flags&0x8000)||(flags&15)) return 0;
    qd=be16(w+4); an=be16(w+6); ns=be16(w+8); ar=be16(w+10);
    stage="question section";
    for(i=0;i<qd;i++) {
        hc_name q;
        size_t e=0;
        if(getname(w,wn,off,wn,&q,&e)||e+4>wn) goto fail;
        off=e+4;
    }
    stage="resource record section";
    for(i=0;i<(size_t)an+ns+ar;i++) {
        hc_name owner;
        size_t e=0,rd,rdend;
        uint16_t type,cl,len;
        if(getname(w,wn,off,wn,&owner,&e)||e+10>wn) goto fail;
        type=be16(w+e);
        cl=be16(w+e+2);
        len=be16(w+e+8);
        rd=e+10;
        if(rd>wn||len>wn-rd) goto fail;
        rdend=rd+len;
        if(i<an && type==qt && cl==CLASS_IN) {
            size_t prefix=0;
            uint8_t *part=NULL;
            size_t pn=0;
            if(suffix(&owner,dl,dc,&prefix)&&prefix>0) {
                if(decode_ns(w,wn,rd,len,dl,dc,&part,&pn)!=0) {
                    fprintf(stderr,"HC NS RDATA decode failed: rd=%zu rdlen=%u wire=%zu owner_labels=%zu\\n",
                            rd,(unsigned)len,wn,owner.n);
                } else {
                    uint8_t *next;
                    if(pn>SIZE_MAX-total) { free(part); goto fail; }
                    next=realloc(all,total+pn);
                    if(!next&&pn) { free(part); goto fail; }
                    all=next;
                    if(pn) memcpy(all+total,part,pn);
                    total+=pn;
                    free(part);
                }
            }
        }
        off=rdend;
    }
    stage="trailing bytes";
    if(off!=wn) goto fail;
    *out=all;
    *outn=total;
    return 0;
fail:
    fprintf(stderr,"HC DNS response parse failed at %s: off=%zu wire=%zu qd=%u an=%u ns=%u ar=%u\\n",
            stage,off,wn,(unsigned)qd,(unsigned)an,(unsigned)ns,(unsigned)ar);
    free(all);
    return -1;
}
int hc_dispatch_packets(const uint8_t*p,size_t n,hc_packet_cb cb,void*ctx){size_t o=0;if((!p&&n)||!cb)return -1;while(o<n){uint16_t z;if(n-o<2)return -1;z=be16(p+o);o+=2;if(!z||z>n-o||cb(p+o,z,ctx))return -1;o+=z;}return 0;}
int hc_has_matching_kcp_push(const uint8_t*p,size_t n,uint32_t conv){size_t o=0;int found=0;if(!p||!n)return 0;while(o<n){uint32_t c,z;uint8_t cmd;if(n-o<KCP_H)return 0;c=le32(p+o);cmd=p[o+4];z=le32(p+o+20);if(z>n-o-KCP_H)return 0;if(c==conv&&cmd==81&&z)found=1;o+=KCP_H+(size_t)z;}return found;}
void hc_packet_queue_init(hc_packet_queue*q,size_t lim){if(q){memset(q,0,sizeof(*q));q->limit=lim?lim:128;}}
void hc_packet_queue_destroy(hc_packet_queue*q){hc_packet*p,*n;if(!q)return;for(p=q->head;p;p=n){n=p->next;free(p->data);free(p);}memset(q,0,sizeof(*q));}
int hc_packet_queue_push(hc_packet_queue*q,const uint8_t*d,size_t n){hc_packet*p;if(!q||(!d&&n)||q->count>=q->limit)return -1;p=calloc(1,sizeof(*p));if(!p)return -1;p->data=malloc(n?n:1);if(!p->data){free(p);return -1;}if(n)memcpy(p->data,d,n);p->len=n;if(q->tail)q->tail->next=p;else q->head=p;q->tail=p;q->count++;return 0;}
int hc_packet_queue_pop(hc_packet_queue*q,uint8_t**d,size_t*n){hc_packet*p;if(!q||!d||!n||!(p=q->head))return 0;q->head=p->next;if(!q->head)q->tail=NULL;q->count--;*d=p->data;*n=p->len;free(p);return 1;}
int hc_take_selected_poll(hc_packet_queue*r,hc_packet_queue*o,uint8_t**p,size_t*n,int*replay){int rc;if(!p||!n||!replay)return -1;*p=NULL;*n=0;*replay=0;rc=hc_packet_queue_pop(r,p,n);if(rc){*replay=1;return 1;}return hc_packet_queue_pop(o,p,n);}
