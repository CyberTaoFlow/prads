#ifndef COMMUNITY_ID_H
#define COMMUNITY_ID_H

#include <stdint.h>
#include <stddef.h>

/*
 * Community ID flow hashing, version 1.
 *
 *   https://github.com/corelight/community-id-spec
 *
 * Produces the same identifier as Zeek, Suricata, Arkime and friends for a
 * given flow, which makes prads output joinable against those logs.
 *
 * The hash input is:
 *
 *   sha1( seed        : 2 bytes, big endian
 *         saddr       : 4 bytes (IPv4) or 16 bytes (IPv6)
 *         daddr       : 4 or 16 bytes
 *         proto       : 1 byte
 *         0x00        : 1 byte padding
 *         sport       : 2 bytes, big endian  ) only for port-bearing protocols
 *         dport       : 2 bytes, big endian  )
 *
 * rendered as "1:" followed by the base64 of the digest.
 *
 * The tuple is put in canonical order first (lower address wins, ports break
 * the tie), so both directions of a flow hash identically.
 */

/* "1:" + base64(20-byte digest) + NUL = 2 + 28 + 1 */
#define COMMUNITY_ID_LEN 31

/*
 * Render the community ID for one flow tuple into out (needs
 * COMMUNITY_ID_LEN bytes).
 *
 *   af          AF_INET or AF_INET6
 *   saddr/daddr the addresses in network byte order: 4 bytes for AF_INET,
 *               16 bytes for AF_INET6
 *   proto       IP protocol number
 *   sport/dport host byte order.  For ICMP (proto 1) and ICMPv6 (proto 58)
 *               pass the ICMP *type* as sport and the ICMP *code* as dport;
 *               the spec's type/counterpart mapping is applied here.
 *               Ignored for protocols that do not carry ports.
 *
 * Returns 0 on success, -1 on bad arguments.
 */
int community_id_v1(char *out, size_t outlen, uint16_t seed,
                    int af, const void *saddr, const void *daddr,
                    uint8_t proto, uint16_t sport, uint16_t dport);

/*
 * Resolve the configured seed once at startup.  Precedence:
 *   1. PRADS_COMMUNITY_ID_SEED environment variable
 *   2. the value already in *seed (from the config file / command line)
 * Returns 0 on success, -1 if the environment variable was set but malformed
 * (in which case *seed is left untouched).
 */
int community_id_seed_from_env(uint16_t *seed);

#endif /* COMMUNITY_ID_H */
