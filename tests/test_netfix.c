#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ip_filter.h"

static uint32_t ipv4(uint8_t a, uint8_t b, uint8_t c, uint8_t d) {
    return ((uint32_t)a << 24) | ((uint32_t)b << 16) | ((uint32_t)c << 8) | (uint32_t)d;
}

static void test_parse_ipv4_port(void) {
    uint32_t ip = 0;
    uint16_t port = 0;

    assert(netfix_parse_ipv4_port("91.159.161.244:51234", 20, &ip, &port));
    assert(ip == ipv4(91, 159, 161, 244));
    assert(port == 51234);

    assert(netfix_parse_ipv4_port("1.2.3.4:1", 9, &ip, &port));
    assert(ip == ipv4(1, 2, 3, 4));
    assert(port == 1);

    assert(netfix_parse_ipv4_port("255.255.255.255:65535", 21, &ip, &port));
    assert(ip == ipv4(255, 255, 255, 255));
    assert(port == 65535);

    assert(netfix_parse_ipv4_port("0.0.0.0:80", 10, &ip, &port));
    assert(ip == ipv4(0, 0, 0, 0));
    assert(port == 80);

    /* Reject malformed / port 0 / overflow / leading zero / IPv6 / garbage */
    const char *bad[] = {
        "",
        "1.2.3.4",
        "1.2.3.4:",
        "1.2.3.4:0",
        "1.2.3.4:65536",
        "1.2.3.4:080",
        "01.2.3.4:80",
        "256.1.1.1:80",
        "1.2.3.4.5:80",
        "1.2.3:80",
        " 1.2.3.4:80",
        "1.2.3.4:80 ",
        "[::1]:7100",
        "hirui:7100",
        "1.2.3.4:-1",
        "1.2.3.4:80abc",
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        assert(!netfix_parse_ipv4_port(bad[i], strlen(bad[i]), &ip, &port));
    }
    assert(!netfix_parse_ipv4_port(NULL, 10, &ip, &port));
}

static void test_non_real_ip_ranges(void) {
    /* Non-real ranges MUST be blocked by default (allow_lan=false) */
    assert(netfix_non_real_ip_reason(ipv4(0, 0, 0, 0), true, false) != NULL);
    assert(netfix_non_real_ip_reason(ipv4(10, 0, 0, 1), true, false) != NULL);
    assert(netfix_non_real_ip_reason(ipv4(100, 64, 0, 1), true, false) != NULL);
    assert(netfix_non_real_ip_reason(ipv4(100, 80, 191, 28), true, false) != NULL);
    assert(netfix_non_real_ip_reason(ipv4(100, 127, 255, 254), true, false) != NULL);
    assert(netfix_non_real_ip_reason(ipv4(127, 0, 0, 1), true, false) != NULL);
    assert(netfix_non_real_ip_reason(ipv4(127, 0, 0, 2), true, false) != NULL);
    assert(netfix_non_real_ip_reason(ipv4(169, 254, 10, 20), true, false) != NULL);
    assert(netfix_non_real_ip_reason(ipv4(172, 16, 0, 1), true, false) != NULL);
    assert(netfix_non_real_ip_reason(ipv4(172, 31, 255, 254), true, false) != NULL);
    assert(netfix_non_real_ip_reason(ipv4(192, 0, 0, 1), true, false) != NULL);
    assert(netfix_non_real_ip_reason(ipv4(192, 0, 2, 1), true, false) != NULL);
    assert(netfix_non_real_ip_reason(ipv4(192, 88, 99, 1), true, false) != NULL);
    assert(netfix_non_real_ip_reason(ipv4(192, 168, 100, 13), true, false) != NULL);
    assert(netfix_non_real_ip_reason(ipv4(198, 18, 0, 1), true, false) != NULL);
    assert(netfix_non_real_ip_reason(ipv4(198, 19, 255, 1), true, false) != NULL);
    assert(netfix_non_real_ip_reason(ipv4(198, 51, 100, 5), true, false) != NULL);
    assert(netfix_non_real_ip_reason(ipv4(203, 0, 113, 9), true, false) != NULL);
    assert(netfix_non_real_ip_reason(ipv4(224, 0, 0, 1), true, false) != NULL);
    assert(netfix_non_real_ip_reason(ipv4(239, 255, 255, 250), true, false) != NULL);
    assert(netfix_non_real_ip_reason(ipv4(240, 0, 0, 1), true, false) != NULL);
    assert(netfix_non_real_ip_reason(ipv4(255, 255, 255, 255), true, false) != NULL);

    /* allow_lan=true permits RFC 1918 only; loopback/CGNAT/link-local/VPN stay blocked */
    assert(netfix_non_real_ip_reason(ipv4(10, 0, 0, 1), true, true) == NULL);
    assert(netfix_non_real_ip_reason(ipv4(172, 16, 0, 1), true, true) == NULL);
    assert(netfix_non_real_ip_reason(ipv4(192, 168, 1, 50), true, true) == NULL);
    assert(netfix_non_real_ip_reason(ipv4(127, 0, 0, 2), true, true) != NULL);
    assert(netfix_non_real_ip_reason(ipv4(100, 80, 191, 28), true, true) != NULL);
    assert(netfix_non_real_ip_reason(ipv4(169, 254, 1, 1), true, true) != NULL);
    assert(netfix_non_real_ip_reason(ipv4(26, 42, 1, 9), true, true) != NULL);

    /* Virtual LAN VPN ranges (Hamachi 25/8, Radmin 26/8) respect toggle */
    assert(netfix_non_real_ip_reason(ipv4(25, 10, 20, 30), true, false) != NULL);
    assert(netfix_non_real_ip_reason(ipv4(26, 42, 1, 9), true, false) != NULL);
    assert(netfix_non_real_ip_reason(ipv4(25, 10, 20, 30), false, false) == NULL);
    assert(netfix_non_real_ip_reason(ipv4(26, 42, 1, 9), false, false) == NULL);

    /* Real public unicast IPs (including adjacent boundaries) MUST be allowed */
    assert(netfix_non_real_ip_reason(ipv4(1, 1, 1, 1), true, false) == NULL);
    assert(netfix_non_real_ip_reason(ipv4(8, 8, 8, 8), true, false) == NULL);
    assert(netfix_non_real_ip_reason(ipv4(24, 255, 255, 255), true, false) == NULL);
    assert(netfix_non_real_ip_reason(ipv4(27, 0, 0, 1), true, false) == NULL);
    assert(netfix_non_real_ip_reason(ipv4(91, 159, 161, 244), true, false) == NULL);
    assert(netfix_non_real_ip_reason(ipv4(100, 63, 255, 255), true, false) == NULL);
    assert(netfix_non_real_ip_reason(ipv4(100, 128, 0, 1), true, false) == NULL);
    assert(netfix_non_real_ip_reason(ipv4(172, 15, 255, 255), true, false) == NULL);
    assert(netfix_non_real_ip_reason(ipv4(172, 32, 0, 1), true, false) == NULL);
    assert(netfix_non_real_ip_reason(ipv4(192, 167, 255, 255), true, false) == NULL);
    assert(netfix_non_real_ip_reason(ipv4(192, 169, 0, 1), true, false) == NULL);
    assert(netfix_non_real_ip_reason(ipv4(207, 175, 197, 83), true, false) == NULL);
    assert(netfix_non_real_ip_reason(ipv4(223, 255, 255, 254), true, false) == NULL);
}

static void test_aob_scanner(void) {
    const uint8_t buf[] = {
        0x90, 0x48, 0x8b, 0x05, 0x11, 0x22, 0x33, 0x44, 0x48, 0x33, 0xc4,
        0x90, 0x48, 0x8b, 0x05, 0xaa, 0xbb, 0xcc, 0xdd, 0x48, 0x33, 0xc4,
        0x55, 0x56, 0x57,
    };

    /* Unique match with leading wildcard */
    const int16_t unique_pat[] = {-1, 0x55, 0x56, 0x57};
    size_t off = 999, cnt = 999;
    assert(netfix_aob_scan_unique(buf, sizeof(buf), unique_pat, 4, &off, &cnt));
    assert(off == 21);
    assert(cnt == 1);

    /* Duplicate match MUST fail closed */
    const int16_t dup_pat[] = {0x48, 0x8b, 0x05, -1, -1, -1, -1, 0x48, 0x33, 0xc4};
    assert(!netfix_aob_scan_unique(buf, sizeof(buf), dup_pat, 10, &off, &cnt));
    assert(cnt == 2);

    /* Zero match MUST fail closed */
    const int16_t miss_pat[] = {0xde, 0xad, 0xbe, 0xef};
    assert(!netfix_aob_scan_unique(buf, sizeof(buf), miss_pat, 4, &off, &cnt));
    assert(cnt == 0);

    /* All-wildcard pattern MUST fail closed */
    const int16_t wild_pat[] = {-1, -1, -1};
    assert(!netfix_aob_scan_unique(buf, sizeof(buf), wild_pat, 3, &off, &cnt));
}

int main(void) {
    test_parse_ipv4_port();
    test_non_real_ip_ranges();
    test_aob_scanner();
    printf("all patcher unit tests passed\n");
    return 0;
}
