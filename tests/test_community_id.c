/*
 * Community ID conformance test.
 *
 * Vectors are the reference implementation's own baselines, covering IPv4,
 * IPv6, TCP, UDP, SCTP, ICMP, ICMPv6 and a port-less protocol (RSVP), with
 * seeds 0 and 1:
 *
 *   https://github.com/corelight/community-id-spec
 *     baseline/baseline_deflt.json  (seed 0)
 *     baseline/baseline_seed1.json  (seed 1)
 *
 * Cases describing the same flow from opposite directions must hash
 * identically -- that property is what makes the value a usable join key
 * against Zeek and Suricata output.
 */

#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>
#include <sys/socket.h>

#include "community_id.h"

struct tc {
    uint16_t    seed;
    const char *saddr;
    const char *daddr;
    uint8_t     proto;
    uint16_t    sport;   /* ICMP: message type */
    uint16_t    dport;   /* ICMP: code, or the type's counterpart */
    const char *expect;
};

static const struct tc cases[] = {
    {0, "fe80::200:86ff:fe05:80da", "fe80::260:97ff:fe07:69ea", 58, 135, 136, "1:dGHyGvjMfljg6Bppwm3bg0LO8TY="},
    {0, "fe80::260:97ff:fe07:69ea", "fe80::200:86ff:fe05:80da", 58, 136, 135, "1:dGHyGvjMfljg6Bppwm3bg0LO8TY="},
    {0, "fe80::260:97ff:fe07:69ea", "fe80::200:86ff:fe05:80da", 58, 135, 136, "1:zavyT/cezQr1fmImYCwYnMXbgck="},
    {0, "fe80::200:86ff:fe05:80da", "fe80::260:97ff:fe07:69ea", 58, 136, 135, "1:zavyT/cezQr1fmImYCwYnMXbgck="},
    {0, "3ffe:501:1800:2345::2", "3ffe:507:0:1:200:86ff:fe05:80da", 58, 3, 0, "1:2ObVBgIn28oZvibYZhZMBgh7WdQ="},
    {0, "3ffe:501:410:0:2c0:dfff:fe47:33e", "3ffe:507:0:1:200:86ff:fe05:80da", 58, 1, 4, "1:hLZd0XGWojozrvxqE0dWB1iM6R0="},
    {0, "3ffe:507:0:1:200:86ff:fe05:80da", "3ffe:501:0:1001::2", 58, 128, 129, "1:+TW+HtLHvV1xnGhV1lv7XoJrqQg="},
    {0, "3ffe:501:0:1001::2", "3ffe:507:0:1:200:86ff:fe05:80da", 58, 129, 128, "1:+TW+HtLHvV1xnGhV1lv7XoJrqQg="},
    {0, "fe80::200:86ff:fe05:80da", "ff02::2", 58, 133, 134, "1:hO+sN4H+MG5MY/8hIrXPqc4ZQz0="},
    {0, "fe80::260:97ff:fe07:69ea", "ff02::1", 58, 134, 133, "1:pkvHqCL88/tg1k4cPigmZXUtL00="},
    {0, "192.168.0.89", "192.168.0.1", 1, 8, 0, "1:X0snYXpgwiv9TZtqg64sgzUn6Dk="},
    {0, "192.168.0.1", "192.168.0.89", 1, 0, 8, "1:X0snYXpgwiv9TZtqg64sgzUn6Dk="},
    {0, "10.0.0.1", "10.0.0.2", 1, 11, 0, "1:YHxtAirCG//0OzkcVAukqKQN9xM="},
    {0, "2001:470:e5bf:dead:4957:2174:e82c:4887", "2607:f8b0:400c:c03::1a", 6, 63943, 25, "1:/qFaeAR+gFe1KYjMzVDsMv+wgU4="},
    {0, "2607:f8b0:400c:c03::1a", "2001:470:e5bf:dead:4957:2174:e82c:4887", 6, 25, 63943, "1:/qFaeAR+gFe1KYjMzVDsMv+wgU4="},
    {0, "192.168.170.8", "192.168.170.56", 132, 7, 7, "1:MP2EtRCAUIZvTw6MxJHLV7N7JDs="},
    {0, "192.168.170.56", "192.168.170.8", 132, 7, 7, "1:MP2EtRCAUIZvTw6MxJHLV7N7JDs="},
    {0, "128.232.110.120", "66.35.250.204", 6, 34855, 80, "1:LQU9qZlK+B5F3KDmev6m5PMibrg="},
    {0, "66.35.250.204", "128.232.110.120", 6, 80, 34855, "1:LQU9qZlK+B5F3KDmev6m5PMibrg="},
    {0, "192.168.1.52", "8.8.8.8", 17, 54585, 53, "1:d/FP5EW3wiY1vCndhwleRRKHowQ="},
    {0, "8.8.8.8", "192.168.1.52", 17, 53, 54585, "1:d/FP5EW3wiY1vCndhwleRRKHowQ="},
    {0, "10.1.12.1", "10.1.12.2", 46, 0, 0, "1:KHlLkgoJW7ifUTyTSgyVfkFHzKw="},
    {0, "10.1.12.2", "10.1.12.1", 46, 0, 0, "1:KHlLkgoJW7ifUTyTSgyVfkFHzKw="},
    {1, "fe80::200:86ff:fe05:80da", "fe80::260:97ff:fe07:69ea", 58, 135, 136, "1:kHa1FhMYIT6Ym2Vm2AOtoOARDzY="},
    {1, "fe80::260:97ff:fe07:69ea", "fe80::200:86ff:fe05:80da", 58, 136, 135, "1:kHa1FhMYIT6Ym2Vm2AOtoOARDzY="},
    {1, "fe80::260:97ff:fe07:69ea", "fe80::200:86ff:fe05:80da", 58, 135, 136, "1:2hSqmsDZ2kdcY9kbiUzOEBic0iM="},
    {1, "fe80::200:86ff:fe05:80da", "fe80::260:97ff:fe07:69ea", 58, 136, 135, "1:2hSqmsDZ2kdcY9kbiUzOEBic0iM="},
    {1, "3ffe:501:1800:2345::2", "3ffe:507:0:1:200:86ff:fe05:80da", 58, 3, 0, "1:lVEtCZpYu84Xqaa++3lXFyuu2n4="},
    {1, "3ffe:501:410:0:2c0:dfff:fe47:33e", "3ffe:507:0:1:200:86ff:fe05:80da", 58, 1, 4, "1:W8MHwXpWzpoSTD+cGcaJr4u0ys8="},
    {1, "3ffe:507:0:1:200:86ff:fe05:80da", "3ffe:501:0:1001::2", 58, 128, 129, "1:GfZxjAkDk2MkegpBYHV6tadtFXQ="},
    {1, "3ffe:501:0:1001::2", "3ffe:507:0:1:200:86ff:fe05:80da", 58, 129, 128, "1:GfZxjAkDk2MkegpBYHV6tadtFXQ="},
    {1, "fe80::200:86ff:fe05:80da", "ff02::2", 58, 133, 134, "1:L7Ka0ZMYu+J3bL4ulW2PrqyXNo8="},
    {1, "fe80::260:97ff:fe07:69ea", "ff02::1", 58, 134, 133, "1:K/ee5UCqAMAQXDorP5nSa2CGLjc="},
    {1, "192.168.0.89", "192.168.0.1", 1, 8, 0, "1:03g6IloqVBdcZlPyX8r0hgoE7kA="},
    {1, "192.168.0.1", "192.168.0.89", 1, 0, 8, "1:03g6IloqVBdcZlPyX8r0hgoE7kA="},
    {1, "10.0.0.1", "10.0.0.2", 1, 11, 0, "1:XjUibYHaafLQ3pxQeiMI8g25q20="},
    {1, "2001:470:e5bf:dead:4957:2174:e82c:4887", "2607:f8b0:400c:c03::1a", 6, 63943, 25, "1:eJYTW6AOzFLlSUoESovMjnu7rMw="},
    {1, "2607:f8b0:400c:c03::1a", "2001:470:e5bf:dead:4957:2174:e82c:4887", 6, 25, 63943, "1:eJYTW6AOzFLlSUoESovMjnu7rMw="},
    {1, "192.168.170.8", "192.168.170.56", 132, 7, 7, "1:5w3ZRjeKBzqT3zsaEECDGjUbYeg="},
    {1, "192.168.170.56", "192.168.170.8", 132, 7, 7, "1:5w3ZRjeKBzqT3zsaEECDGjUbYeg="},
    {1, "128.232.110.120", "66.35.250.204", 6, 34855, 80, "1:3V71V58M3Ksw/yuFALMcW0LAHvc="},
    {1, "66.35.250.204", "128.232.110.120", 6, 80, 34855, "1:3V71V58M3Ksw/yuFALMcW0LAHvc="},
    {1, "192.168.1.52", "8.8.8.8", 17, 54585, 53, "1:Q9We8WO3piVF8yEQBNJF4uiSVrI="},
    {1, "8.8.8.8", "192.168.1.52", 17, 53, 54585, "1:Q9We8WO3piVF8yEQBNJF4uiSVrI="},
    {1, "10.1.12.1", "10.1.12.2", 46, 0, 0, "1:rYir8gphR31noO9iDRQmF/BteEI="},
    {1, "10.1.12.2", "10.1.12.1", 46, 0, 0, "1:rYir8gphR31noO9iDRQmF/BteEI="},
};

int main(void)
{
    size_t i, n = sizeof(cases) / sizeof(cases[0]);
    int failures = 0;

    for (i = 0; i < n; i++) {
        const struct tc *t = &cases[i];
        char got[COMMUNITY_ID_LEN];
        unsigned char sbuf[16], dbuf[16];
        int af = strchr(t->saddr, ':') ? AF_INET6 : AF_INET;

        if (inet_pton(af, t->saddr, sbuf) != 1 ||
            inet_pton(af, t->daddr, dbuf) != 1) {
            fprintf(stderr, "case %zu: bad address literal\n", i);
            failures++;
            continue;
        }

        if (community_id_v1(got, sizeof(got), t->seed, af, sbuf, dbuf,
                            t->proto, t->sport, t->dport) != 0) {
            fprintf(stderr, "case %zu: community_id_v1() failed\n", i);
            failures++;
            continue;
        }

        if (strcmp(got, t->expect) != 0) {
            fprintf(stderr,
                    "case %zu FAIL seed=%u proto=%u %s:%u -> %s:%u\n"
                    "  expected %s\n  got      %s\n",
                    i, t->seed, t->proto, t->saddr, t->sport,
                    t->daddr, t->dport, t->expect, got);
            failures++;
        }
    }

    /* A buffer too small for the result must be rejected, not truncated. */
    {
        char small[8];
        unsigned char a[4] = {10, 0, 0, 1}, b[4] = {10, 0, 0, 2};
        if (community_id_v1(small, sizeof(small), 0, AF_INET, a, b, 6, 1, 2) != -1) {
            fprintf(stderr, "short-buffer case FAIL: expected -1\n");
            failures++;
        }
    }

    if (failures) {
        fprintf(stderr, "%d community-id case(s) failed\n", failures);
        return 1;
    }

    printf("community-id: all %zu cases passed\n", n);
    return 0;
}
