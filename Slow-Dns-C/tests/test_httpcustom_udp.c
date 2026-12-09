#define _POSIX_C_SOURCE 200809L
#include "httpcustom.h"
#include "httpcustom_udp.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

int main(int argc, char **argv) {
    const char *test_zone = "ns.test.example.com";
    sd_hc_dns *dns;
    uint8_t packet[35] = {0};
    uint8_t echoed[128];
    size_t echoed_len = 0;
    uint32_t conv = 0x12345678u;
    int rc;

    assert(argc == 2);
    assert(hc_transport_mtu(test_zone, HC_QTYPE_AUTO) == 130);

    put_le32(packet, conv);
    packet[4] = 81; /* KCP PUSH */
    packet[5] = 0;
    packet[6] = 0x00;
    packet[7] = 0x02;
    put_le32(packet + 8, 1);
    put_le32(packet + 12, 0);
    put_le32(packet + 16, 0);
    put_le32(packet + 20, 11);
    memcpy(packet + 24, "udp-echo!!", 11);
    assert(hc_has_matching_kcp_push(packet, sizeof(packet), conv));

    dns = sd_hc_dns_open_qtype(argv[1], test_zone, HC_QTYPE_AUTO, conv);
    assert(dns != NULL);
    assert(sd_hc_dns_send(dns, packet, sizeof(packet)) == 0);
    rc = sd_hc_dns_recv(dns, echoed, sizeof(echoed), &echoed_len, 12000);
    if (rc != 1) {
        fprintf(stderr, "HTTP Custom AUTO UDP receive returned rc=%d len=%zu\n",
                rc, echoed_len);
        sd_hc_dns_close(dns);
        return 1;
    }
    assert(echoed_len == sizeof(packet));
    assert(memcmp(echoed, packet, sizeof(packet)) == 0);
    assert(sd_hc_dns_selected_qtype(dns) == HC_QTYPE_NS);

    /* A 131-byte packet cannot fit the test zone's 130-byte AUTO MTU. */
    assert(sd_hc_dns_send(dns, packet, 131) != 0);
    sd_hc_dns_close(dns);
    puts("HTTP Custom AUTO QTYPE selection and C/Go NS interoperability: PASS");
    return 0;
}
