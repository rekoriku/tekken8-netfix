#include "ip_filter.h"

static bool parse_u32_decimal(
    const char *s,
    size_t len,
    size_t *pos,
    uint32_t max_val,
    bool allow_zero,
    uint32_t *out_val
) {
    if (*pos >= len) {
        return false;
    }
    char first = s[*pos];
    if (first < '0' || first > '9') {
        return false;
    }
    size_t start = *pos;
    uint32_t val = 0;
    while (*pos < len && s[*pos] >= '0' && s[*pos] <= '9') {
        uint32_t digit = (uint32_t)(s[*pos] - '0');
        if (val > (max_val - digit) / 10U) {
            return false;
        }
        val = val * 10U + digit;
        (*pos)++;
    }
    size_t digits = *pos - start;
    if (digits > 1 && first == '0') {
        return false;
    }
    if (!allow_zero && val == 0) {
        return false;
    }
    *out_val = val;
    return true;
}

bool netfix_parse_ipv4_port(const char *s, size_t len, uint32_t *out_ip_host, uint16_t *out_port) {
    if (s == NULL || len < 9 || len > 21) {
        return false;
    }

    size_t pos = 0;
    uint32_t octets[4] = {0, 0, 0, 0};
    for (int i = 0; i < 4; i++) {
        if (!parse_u32_decimal(s, len, &pos, 255U, true, &octets[i])) {
            return false;
        }
        if (i < 3) {
            if (pos >= len || s[pos] != '.') {
                return false;
            }
            pos++;
        }
    }

    if (pos >= len || s[pos] != ':') {
        return false;
    }
    pos++;

    uint32_t port = 0;
    if (!parse_u32_decimal(s, len, &pos, 65535U, false, &port)) {
        return false;
    }
    if (pos != len) {
        return false;
    }

    if (out_ip_host != NULL) {
        *out_ip_host = (octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3];
    }
    if (out_port != NULL) {
        *out_port = (uint16_t)port;
    }
    return true;
}

const char *netfix_non_real_ip_reason(
    uint32_t ip,
    bool block_vpn_virtual_ranges,
    bool allow_lan
) {
    uint32_t a = (ip >> 24) & 0xffU;
    uint32_t b = (ip >> 16) & 0xffU;
    uint32_t c = (ip >> 8) & 0xffU;

    if (a == 0U) {
        return "unspecified-0/8";
    }
    if (!allow_lan && a == 10U) {
        return "rfc1918-10/8";
    }
    if (a == 100U && (b & 0xc0U) == 64U) {
        return "cgnat-tailscale-100.64/10";
    }
    if (a == 127U) {
        return "loopback-127/8";
    }
    if (a == 169U && b == 254U) {
        return "link-local-169.254/16";
    }
    if (!allow_lan && a == 172U && b >= 16U && b <= 31U) {
        return "rfc1918-172.16/12";
    }
    if (a == 192U && b == 0U && c == 0U) {
        return "ietf-protocol-192.0.0/24";
    }
    if (a == 192U && b == 0U && c == 2U) {
        return "test-net-1-192.0.2/24";
    }
    if (a == 192U && b == 88U && c == 99U) {
        return "6to4-relay-192.88.99/24";
    }
    if (!allow_lan && a == 192U && b == 168U) {
        return "rfc1918-192.168/16";
    }
    if (a == 198U && (b == 18U || b == 19U)) {
        return "benchmark-198.18/15";
    }
    if (a == 198U && b == 51U && c == 100U) {
        return "test-net-2-198.51.100/24";
    }
    if (a == 203U && b == 0U && c == 113U) {
        return "test-net-3-203.0.113/24";
    }
    if (a >= 224U && a <= 239U) {
        return "multicast-224/4";
    }
    if (a >= 240U) {
        return "reserved-240/4";
    }
    if (block_vpn_virtual_ranges) {
        if (a == 25U) {
            return "hamachi-vpn-25/8";
        }
        if (a == 26U) {
            return "radmin-vpn-26/8";
        }
    }
    return NULL;
}

bool netfix_aob_scan_unique(
    const uint8_t *buf,
    size_t buf_len,
    const int16_t *pat,
    size_t pat_len,
    size_t *out_offset,
    size_t *out_count
) {
    if (out_count != NULL) {
        *out_count = 0;
    }
    if (buf == NULL || pat == NULL || pat_len == 0 || buf_len < pat_len) {
        return false;
    }

    /* Anchor on the first non-wildcard byte for fast linear scan. */
    size_t anchor = 0;
    while (anchor < pat_len && pat[anchor] < 0) {
        anchor++;
    }
    if (anchor == pat_len) {
        return false;
    }
    uint8_t anchor_byte = (uint8_t)pat[anchor];

    size_t count = 0;
    size_t first_hit = 0;
    size_t limit = buf_len - pat_len;
    for (size_t i = 0; i <= limit; i++) {
        if (buf[i + anchor] != anchor_byte) {
            continue;
        }
        bool ok = true;
        for (size_t j = 0; j < pat_len; j++) {
            if (pat[j] >= 0 && buf[i + j] != (uint8_t)pat[j]) {
                ok = false;
                break;
            }
        }
        if (ok) {
            if (count == 0) {
                first_hit = i;
            }
            count++;
            if (count > 1) {
                /* Already ambiguous; keep scanning would only increase count. */
                break;
            }
        }
    }

    if (out_count != NULL) {
        *out_count = count;
    }
    if (count == 1) {
        if (out_offset != NULL) {
            *out_offset = first_hit;
        }
        return true;
    }
    return false;
}
