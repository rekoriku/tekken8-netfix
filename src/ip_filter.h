#ifndef TEKKEN_NETFIX_IP_FILTER_H
#define TEKKEN_NETFIX_IP_FILTER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Strict parser for "A.B.C.D:PORT" candidate strings.
 *
 * Rejects leading/trailing whitespace, leading zeros on octets or port
 * (except "0" for an octet), out-of-range values, port 0, IPv6 literals,
 * and arbitrary garbage strings that cause Diarkis P2P::CreateEndpoint to fail.
 *
 * On success, writes the IPv4 address in host byte order (A<<24 | B<<16 | C<<8 | D)
 * to out_ip_host and the port (1..65535) to out_port.
 */
bool netfix_parse_ipv4_port(const char *s, size_t len, uint32_t *out_ip_host, uint16_t *out_port);

/**
 * Returns NULL if ip_host (host byte order) is an allowed peer IPv4 address,
 * or a short static reason string if it is non-routable/non-real.
 *
 * When block_vpn_virtual_ranges is true, also blocks common virtual LAN VPN
 * ranges frequently leaked by Tekken 8 opponents (25.0.0.0/8 Hamachi,
 * 26.0.0.0/8 Radmin VPN).
 *
 * When allow_lan is true, RFC 1918 private LAN ranges (10/8, 172.16/12,
 * 192.168/16) are allowed (opt-in escape hatch for same-LAN setups without
 * NAT hairpinning).
 */
const char *netfix_non_real_ip_reason(
    uint32_t ip_host,
    bool block_vpn_virtual_ranges,
    bool allow_lan
);

/**
 * Scans buf[0..buf_len) for an AOB pattern where -1 is a wildcard and 0..255
 * is an exact byte.
 *
 * Returns true if and only if the pattern occurs EXACTLY ONCE (fail-closed).
 * Writes total match count to out_count (if non-NULL) and the first match
 * offset to out_offset (if non-NULL and count >= 1).
 */
bool netfix_aob_scan_unique(
    const uint8_t *buf,
    size_t buf_len,
    const int16_t *pat,
    size_t pat_len,
    size_t *out_offset,
    size_t *out_count
);

#ifdef __cplusplus
}
#endif

#endif /* TEKKEN_NETFIX_IP_FILTER_H */
