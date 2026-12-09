#include "noise.h"
#include "blake2s.h"
#include <limits.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

static const uint8_t k_prologue[]="dnstt 2020-04-13";
static const uint8_t k_protocol[]="Noise_NK_25519_ChaChaPoly_BLAKE2s";
typedef struct noise_symmetric { uint8_t h[32],ck[32],key[32]; uint64_t nonce; int has_key; } noise_symmetric;

static void put_be16(uint8_t*p,uint16_t v){p[0]=(uint8_t)(v>>8);p[1]=(uint8_t)v;}
static uint16_t get_be16(const uint8_t*p){return (uint16_t)(((uint16_t)p[0]<<8)|p[1]);}
static void put_le64(uint8_t*p,uint64_t v){unsigned i;for(i=0;i<8;i++)p[i]=(uint8_t)(v>>(8u*i));}
static void make_nonce(uint64_t n,uint8_t iv[12]){memset(iv,0,4);put_le64(iv+4,n);}

static int hash_parts(const uint8_t*a,size_t an,const uint8_t*b,size_t bn,uint8_t out[32]){
    sd_blake2s_ctx ctx;
    int ok = -1;

    memset(&ctx, 0, sizeof(ctx));
    if (sd_blake2s_init(&ctx)) goto done;
    if (an && sd_blake2s_update(&ctx, a, an)) goto done;
    if (bn && sd_blake2s_update(&ctx, b, bn)) goto done;
    if (sd_blake2s_final(&ctx, out)) goto done;
    ok = 0;

done:
    OPENSSL_cleanse(&ctx, sizeof(ctx));
    return ok;
}

/* Noise HKDF uses HMAC-BLAKE2s with the 64-byte BLAKE2s block size. */
static int hmac_blake2s(const uint8_t key[32],const uint8_t*msg,size_t msg_len,uint8_t out[32]){
    uint8_t ipad[64], opad[64], inner[32];
    sd_blake2s_ctx ctx;
    size_t i;
    int ok = -1;

    memset(&ctx, 0, sizeof(ctx));
    memset(ipad, 0x36, sizeof(ipad));
    memset(opad, 0x5c, sizeof(opad));
    memset(inner, 0, sizeof(inner));
    for (i = 0; i < 32; ++i) {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
    }

    if (sd_blake2s_init(&ctx) ||
        sd_blake2s_update(&ctx, ipad, sizeof(ipad)) ||
        (msg_len && sd_blake2s_update(&ctx, msg, msg_len)) ||
        sd_blake2s_final(&ctx, inner)) {
        goto done;
    }
    OPENSSL_cleanse(&ctx, sizeof(ctx));

    if (sd_blake2s_init(&ctx) ||
        sd_blake2s_update(&ctx, opad, sizeof(opad)) ||
        sd_blake2s_update(&ctx, inner, sizeof(inner)) ||
        sd_blake2s_final(&ctx, out)) {
        goto done;
    }
    ok = 0;

done:
    OPENSSL_cleanse(&ctx, sizeof(ctx));
    OPENSSL_cleanse(ipad, sizeof(ipad));
    OPENSSL_cleanse(opad, sizeof(opad));
    OPENSSL_cleanse(inner, sizeof(inner));
    return ok;
}

static int noise_init(noise_symmetric*s){
    size_t n=sizeof(k_protocol)-1;memset(s,0,sizeof(*s));
    if(n>32){if(hash_parts(k_protocol,n,NULL,0,s->h))return -1;}
    else memcpy(s->h,k_protocol,n);
    memcpy(s->ck,s->h,32);return 0;
}
static int mix_hash(noise_symmetric*s,const uint8_t*p,size_t n){uint8_t h[32];if(hash_parts(s->h,32,p,n,h))return -1;memcpy(s->h,h,32);OPENSSL_cleanse(h,sizeof(h));return 0;}
static int mix_key(noise_symmetric*s,const uint8_t*ikm,size_t n){
    uint8_t temp[32],one=1,two=2,buf[33],ck[32],key[32];
    if(hmac_blake2s(s->ck,ikm,n,temp))return -1;
    if(hmac_blake2s(temp,&one,1,ck))goto fail;
    memcpy(buf,ck,32);buf[32]=two;
    if(hmac_blake2s(temp,buf,sizeof(buf),key))goto fail;
    memcpy(s->ck,ck,32);memcpy(s->key,key,32);s->nonce=0;s->has_key=1;
    OPENSSL_cleanse(temp,sizeof(temp));OPENSSL_cleanse(buf,sizeof(buf));OPENSSL_cleanse(ck,sizeof(ck));OPENSSL_cleanse(key,sizeof(key));return 0;
fail:OPENSSL_cleanse(temp,sizeof(temp));OPENSSL_cleanse(buf,sizeof(buf));OPENSSL_cleanse(ck,sizeof(ck));OPENSSL_cleanse(key,sizeof(key));return -1;
}
static int split_keys(const uint8_t ck[32],uint8_t send_key[32],uint8_t recv_key[32]){
    uint8_t temp[32],one=1,two=2,buf[33];int rc=-1;
    if(hmac_blake2s(ck,NULL,0,temp))goto done;
    if(hmac_blake2s(temp,&one,1,send_key))goto done;
    memcpy(buf,send_key,32);buf[32]=two;
    if(hmac_blake2s(temp,buf,sizeof(buf),recv_key))goto done;
    rc=0;
done:OPENSSL_cleanse(temp,sizeof(temp));OPENSSL_cleanse(buf,sizeof(buf));return rc;
}
static int aead_encrypt(const uint8_t key[32],uint64_t nonce,const uint8_t*aad,size_t aad_len,const uint8_t*plain,size_t plain_len,uint8_t*out,size_t*out_len){
    EVP_CIPHER_CTX*c=NULL;uint8_t iv[12];int n=0,total=0,rc=-1;
    if(plain_len>INT_MAX||aad_len>INT_MAX)return -1;
    make_nonce(nonce,iv);c=EVP_CIPHER_CTX_new();if(!c)return -1;
    if(EVP_EncryptInit_ex(c,EVP_chacha20_poly1305(),NULL,NULL,NULL)!=1||EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_AEAD_SET_IVLEN,12,NULL)!=1||EVP_EncryptInit_ex(c,NULL,NULL,key,iv)!=1)goto done;
    if(aad_len&&EVP_EncryptUpdate(c,NULL,&n,aad,(int)aad_len)!=1)goto done;
    {
        static const uint8_t empty_input = 0;
        const uint8_t *input = plain ? plain : &empty_input;
        if(EVP_EncryptUpdate(c,out,&n,input,(int)plain_len)!=1)goto done;
    }
    total=n;if(EVP_EncryptFinal_ex(c,out+total,&n)!=1)goto done;total+=n;
    if(EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_AEAD_GET_TAG,16,out+total)!=1)goto done;
    total+=16;*out_len=(size_t)total;rc=0;
done:EVP_CIPHER_CTX_free(c);OPENSSL_cleanse(iv,sizeof(iv));return rc;
}
static int aead_decrypt(const uint8_t key[32],uint64_t nonce,const uint8_t*aad,size_t aad_len,const uint8_t*cipher,size_t cipher_len,uint8_t*out,size_t*out_len){
    EVP_CIPHER_CTX*c=NULL;uint8_t iv[12];int n=0,total=0,rc=-1;size_t body;
    if(cipher_len<16||cipher_len-16>INT_MAX||aad_len>INT_MAX)return -1;
    body=cipher_len-16;make_nonce(nonce,iv);c=EVP_CIPHER_CTX_new();if(!c)return -1;
    if(EVP_DecryptInit_ex(c,EVP_chacha20_poly1305(),NULL,NULL,NULL)!=1||EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_AEAD_SET_IVLEN,12,NULL)!=1||EVP_DecryptInit_ex(c,NULL,NULL,key,iv)!=1)goto done;
    if(aad_len&&EVP_DecryptUpdate(c,NULL,&n,aad,(int)aad_len)!=1)goto done;
    {
        static const uint8_t empty_input = 0;
        const uint8_t *input = body ? cipher : &empty_input;
        if(EVP_DecryptUpdate(c,out,&n,input,(int)body)!=1)goto done;
    }
    total=n;if(EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_AEAD_SET_TAG,16,(void*)(cipher+body))!=1)goto done;
    if(EVP_DecryptFinal_ex(c,out+total,&n)!=1)goto done;
    total+=n;*out_len=(size_t)total;rc=0;
done:EVP_CIPHER_CTX_free(c);OPENSSL_cleanse(iv,sizeof(iv));return rc;
}
static int x25519_public(const uint8_t priv[32], uint8_t pub[32]) {
    EVP_PKEY *key = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, priv, 32);
    size_t public_len = 32;
    int rc = -1;

    if (key != NULL && EVP_PKEY_get_raw_public_key(key, pub, &public_len) == 1 &&
        public_len == 32) {
        rc = 0;
    }
    EVP_PKEY_free(key);
    return rc;
}
static int x25519_dh(const uint8_t priv[32],const uint8_t pub[32],uint8_t out[32]){
    EVP_PKEY*sk=NULL,*pk=NULL;EVP_PKEY_CTX*c=NULL;size_t n=32;int rc=-1;
    sk=EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519,NULL,priv,32);pk=EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519,NULL,pub,32);if(!sk||!pk)goto done;
    c=EVP_PKEY_CTX_new(sk,NULL);if(!c||EVP_PKEY_derive_init(c)!=1||EVP_PKEY_derive_set_peer(c,pk)!=1||EVP_PKEY_derive(c,out,&n)!=1||n!=32)goto done;rc=0;
done:EVP_PKEY_CTX_free(c);EVP_PKEY_free(sk);EVP_PKEY_free(pk);return rc;
}
static int write_all(const sd_io*io,const uint8_t*p,size_t n){size_t o=0;while(o<n){ssize_t z=io->write(io->ctx,p+o,n-o);if(z<=0)return -1;o+=(size_t)z;}return 0;}
static int read_all(const sd_io*io,uint8_t*p,size_t n){size_t o=0;while(o<n){ssize_t z=io->read(io->ctx,p+o,n-o);if(z<=0)return -1;o+=(size_t)z;}return 0;}
static int write_msg(const sd_io*io,const uint8_t*p,size_t n){uint8_t h[2];if(n>UINT16_MAX)return -1;put_be16(h,(uint16_t)n);return write_all(io,h,2)||write_all(io,p,n)?-1:0;}
static int read_msg(const sd_io*io,uint8_t*p,size_t cap,size_t*n){uint8_t h[2];uint16_t z;if(read_all(io,h,2))return -1;z=get_be16(h);if(!z||z>cap||read_all(io,p,z))return -1;*n=z;return 0;}

int sd_noise_client_handshake(sd_noise*n,const sd_io*io,const uint8_t server_pub[32]){
    noise_symmetric s;
    uint8_t epriv[32]={0},epub[32]={0},dh[32]={0},m1[48]={0},m2[128]={0};
    uint8_t tag[32]={0},sk[32]={0},rk[32]={0},empty[1]={0};
    size_t m2n=0,tag_n=0,plain_n=0;
    const char *stage="argument validation";
    int rc=-1;
    if(!n||!io||!io->read||!io->write||!server_pub)return -1;
    memset(n,0,sizeof(*n));
    stage="Noise symmetric initialization";
    if(noise_init(&s))goto done;
    stage="Noise prologue and responder static transcript";
    if(mix_hash(&s,k_prologue,sizeof(k_prologue)-1)||mix_hash(&s,server_pub,32))goto done;
    stage="initiator ephemeral key generation";
    if(RAND_bytes(epriv,32)!=1||x25519_public(epriv,epub))goto done;
    stage="initiator ephemeral transcript";
    if(mix_hash(&s,epub,32))goto done;
    stage="es X25519";
    if(x25519_dh(epriv,server_pub,dh))goto done;
    stage="es HKDF";
    if(mix_key(&s,dh,32))goto done;
    stage="first-message empty-payload AEAD";
    if(aead_encrypt(s.key,s.nonce,s.h,32,NULL,0,tag,&tag_n)||tag_n!=16)goto done;
    s.nonce++;
    stage="first-message transcript hash";
    if(mix_hash(&s,tag,tag_n))goto done;
    memcpy(m1,epub,32);memcpy(m1+32,tag,16);
    stage="send first Noise message";
    if(write_msg(io,m1,sizeof(m1)))goto done;
    stage="read responder Noise message";
    if(read_msg(io,m2,sizeof(m2),&m2n)||m2n!=48)goto done;
    stage="responder ephemeral transcript";
    if(mix_hash(&s,m2,32))goto done;
    stage="ee X25519";
    if(x25519_dh(epriv,m2,dh))goto done;
    stage="ee HKDF";
    if(mix_key(&s,dh,32))goto done;
    stage="decrypt responder empty payload";
    if(aead_decrypt(s.key,s.nonce,s.h,32,m2+32,16,empty,&plain_n)||plain_n!=0)goto done;
    s.nonce++;
    stage="responder ciphertext transcript hash and split";
    if(mix_hash(&s,m2+32,16)||split_keys(s.ck,sk,rk))goto done;
    n->io=*io;memcpy(n->send_key,sk,32);memcpy(n->recv_key,rk,32);
    stage="send mutex initialization";
    if(pthread_mutex_init(&n->send_lock,NULL)!=0)goto done;
    stage="receive mutex initialization";
    if(pthread_mutex_init(&n->recv_lock,NULL)!=0){pthread_mutex_destroy(&n->send_lock);goto done;}
    n->mutex_ready=1;rc=0;
done:
    if(rc!=0)fprintf(stderr,"Noise NK C handshake failed at stage: %s\n",stage);
    OPENSSL_cleanse(&s,sizeof(s));OPENSSL_cleanse(epriv,sizeof(epriv));OPENSSL_cleanse(epub,sizeof(epub));OPENSSL_cleanse(dh,sizeof(dh));OPENSSL_cleanse(m1,sizeof(m1));OPENSSL_cleanse(m2,sizeof(m2));OPENSSL_cleanse(tag,sizeof(tag));OPENSSL_cleanse(sk,sizeof(sk));OPENSSL_cleanse(rk,sizeof(rk));OPENSSL_cleanse(empty,sizeof(empty));
    return rc;
}
int sd_noise_write(sd_noise*n,const void*buf,size_t len){
    const uint8_t*p=buf;int rc=-1;if(!n||(!buf&&len)||!n->mutex_ready)return -1;pthread_mutex_lock(&n->send_lock);
    while(len){uint8_t ct[SD_NOISE_MAX_CIPHERTEXT+2];size_t chunk=len>SD_NOISE_MAX_PLAINTEXT?SD_NOISE_MAX_PLAINTEXT:len,ctn=0;if(n->send_nonce==UINT64_MAX)goto done;if(aead_encrypt(n->send_key,n->send_nonce,NULL,0,p,chunk,ct+2,&ctn)||ctn>UINT16_MAX)goto done;put_be16(ct,(uint16_t)ctn);if(write_all(&n->io,ct,ctn+2))goto done;n->send_nonce++;p+=chunk;len-=chunk;}rc=0;
done:pthread_mutex_unlock(&n->send_lock);return rc;
}
int sd_noise_read(sd_noise*n,void*buf,size_t cap,size_t*out_len){
    uint8_t prefix[2],ct[SD_NOISE_MAX_CIPHERTEXT];uint16_t z;size_t plain=0,copy;int rc=-1;
    if(!n||!buf||!cap||!out_len||!n->mutex_ready)return -1;
    pthread_mutex_lock(&n->recv_lock);
    while (n->recv_off == n->recv_len) {
        if (n->recv_nonce == UINT64_MAX || read_all(&n->io, prefix, 2)) {
            goto done;
        }
        z = get_be16(prefix);
        if (z < SD_NOISE_TAG_LEN || z > sizeof(ct) ||
            read_all(&n->io, ct, z) ||
            aead_decrypt(n->recv_key, n->recv_nonce, NULL, 0, ct, z,
                         n->recv_plain, &plain)) {
            goto done;
        }
        n->recv_nonce++;
        n->recv_off = 0;
        n->recv_len = plain;
        OPENSSL_cleanse(ct, sizeof(ct));
        if (plain == 0) continue;
    }
    copy=n->recv_len-n->recv_off;if(copy>cap)copy=cap;memcpy(buf,n->recv_plain+n->recv_off,copy);n->recv_off+=copy;*out_len=copy;rc=0;
done:pthread_mutex_unlock(&n->recv_lock);return rc;
}
void sd_noise_clear(sd_noise*n){if(!n)return;if(n->mutex_ready){pthread_mutex_destroy(&n->send_lock);pthread_mutex_destroy(&n->recv_lock);}OPENSSL_cleanse(n,sizeof(*n));}
