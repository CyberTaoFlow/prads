/*
 * Community ID flow hashing, version 1.
 * See community_id.h and https://github.com/corelight/community-id-spec
 */

#include <string.h>
#include <stdlib.h>
#include <errno.h>
#include <sys/socket.h>
#include <netinet/in.h>

#include "community_id.h"

/* ------------------------------------------------------------------ */
/* SHA-1 (RFC 3174).  Self-contained so prads gains no new dependency. */
/* ------------------------------------------------------------------ */

typedef struct {
    uint32_t state[5];
    uint64_t bitcount;
    uint8_t  buf[64];
    size_t   buflen;
} sha1_ctx;

#define ROL32(v, n) (((v) << (n)) | ((v) >> (32 - (n))))

static void sha1_transform(uint32_t state[5], const uint8_t block[64])
{
    uint32_t w[80];
    uint32_t a, b, c, d, e, tmp;
    int i;

    for (i = 0; i < 16; i++)
        w[i] = ((uint32_t)block[i * 4]     << 24) |
               ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] <<  8) |
               ((uint32_t)block[i * 4 + 3]);
    for (i = 16; i < 80; i++)
        w[i] = ROL32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);

    a = state[0]; b = state[1]; c = state[2]; d = state[3]; e = state[4];

    for (i = 0; i < 80; i++) {
        uint32_t f, k;
        if (i < 20) {
            f = (b & c) | ((~b) & d);        k = 0x5A827999;
        } else if (i < 40) {
            f = b ^ c ^ d;                   k = 0x6ED9EBA1;
        } else if (i < 60) {
            f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDC;
        } else {
            f = b ^ c ^ d;                   k = 0xCA62C1D6;
        }
        tmp = ROL32(a, 5) + f + e + k + w[i];
        e = d; d = c; c = ROL32(b, 30); b = a; a = tmp;
    }

    state[0] += a; state[1] += b; state[2] += c; state[3] += d; state[4] += e;
}

static void sha1_init(sha1_ctx *ctx)
{
    ctx->state[0] = 0x67452301;
    ctx->state[1] = 0xEFCDAB89;
    ctx->state[2] = 0x98BADCFE;
    ctx->state[3] = 0x10325476;
    ctx->state[4] = 0xC3D2E1F0;
    ctx->bitcount = 0;
    ctx->buflen   = 0;
}

static void sha1_update(sha1_ctx *ctx, const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;

    ctx->bitcount += (uint64_t)len * 8;

    while (len > 0) {
        size_t n = 64 - ctx->buflen;
        if (n > len)
            n = len;
        memcpy(ctx->buf + ctx->buflen, p, n);
        ctx->buflen += n;
        p   += n;
        len -= n;
        if (ctx->buflen == 64) {
            sha1_transform(ctx->state, ctx->buf);
            ctx->buflen = 0;
        }
    }
}

static void sha1_final(sha1_ctx *ctx, uint8_t digest[20])
{
    uint8_t pad = 0x80;
    uint8_t lenbe[8];
    uint64_t bits = ctx->bitcount;
    int i;

    for (i = 7; i >= 0; i--) {
        lenbe[i] = (uint8_t)(bits & 0xff);
        bits >>= 8;
    }

    /* lenbe already holds the pre-padding length, so the bitcount updates
     * from here on are irrelevant. */
    sha1_update(ctx, &pad, 1);
    while (ctx->buflen != 56) {
        uint8_t zero = 0x00;
        sha1_update(ctx, &zero, 1);
    }
    sha1_update(ctx, lenbe, 8);

    for (i = 0; i < 5; i++) {
        digest[i * 4]     = (uint8_t)(ctx->state[i] >> 24);
        digest[i * 4 + 1] = (uint8_t)(ctx->state[i] >> 16);
        digest[i * 4 + 2] = (uint8_t)(ctx->state[i] >>  8);
        digest[i * 4 + 3] = (uint8_t)(ctx->state[i]);
    }
}

/* ------------------------------------------------------------------ */
/* base64                                                              */
/* ------------------------------------------------------------------ */

static const char b64set[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static size_t b64encode(char *out, const uint8_t *in, size_t inlen)
{
    size_t i = 0, o = 0;

    while (i + 2 < inlen) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) | in[i + 2];
        out[o++] = b64set[(v >> 18) & 0x3f];
        out[o++] = b64set[(v >> 12) & 0x3f];
        out[o++] = b64set[(v >>  6) & 0x3f];
        out[o++] = b64set[ v        & 0x3f];
        i += 3;
    }

    if (i < inlen) {
        uint32_t v = (uint32_t)in[i] << 16;
        int rem = (int)(inlen - i);
        if (rem == 2)
            v |= (uint32_t)in[i + 1] << 8;
        out[o++] = b64set[(v >> 18) & 0x3f];
        out[o++] = b64set[(v >> 12) & 0x3f];
        out[o++] = (rem == 2) ? b64set[(v >> 6) & 0x3f] : '=';
        out[o++] = '=';
    }

    out[o] = '\0';
    return o;
}

/* ------------------------------------------------------------------ */
/* ICMP type/code -> port equivalents                                  */
/* ------------------------------------------------------------------ */

/*
 * Mirrors ICMP4_counterpart()/ICMP6_counterpart() in Zeek's ICMP.cc, as the
 * spec's reference implementation does.  When a type has a counterpart the
 * pair (type, counterpart) acts as (sport, dport) and the flow is treated as
 * bidirectional; otherwise (type, code) is used and the flow is one-way, which
 * suppresses the canonical reordering.
 */
static int icmp4_counterpart(uint8_t type, uint8_t *out)
{
    switch (type) {
    case 8:  *out = 0;  return 1;   /* echo request      -> echo reply      */
    case 0:  *out = 8;  return 1;
    case 13: *out = 14; return 1;   /* timestamp         -> timestamp reply */
    case 14: *out = 13; return 1;
    case 15: *out = 16; return 1;   /* info request      -> info reply      */
    case 16: *out = 15; return 1;
    case 10: *out = 9;  return 1;   /* router solicit    -> router advert   */
    case 9:  *out = 10; return 1;
    case 17: *out = 18; return 1;   /* address mask req  -> mask reply      */
    case 18: *out = 17; return 1;
    default: return 0;
    }
}

static int icmp6_counterpart(uint8_t type, uint8_t *out)
{
    switch (type) {
    case 128: *out = 129; return 1; /* echo request      -> echo reply      */
    case 129: *out = 128; return 1;
    case 133: *out = 134; return 1; /* router solicit    -> router advert   */
    case 134: *out = 133; return 1;
    case 135: *out = 136; return 1; /* neighbor solicit  -> neighbor advert */
    case 136: *out = 135; return 1;
    case 130: *out = 131; return 1; /* MLD query         -> MLD report      */
    case 131: *out = 130; return 1;
    case 139: *out = 140; return 1; /* WRU request       -> WRU reply       */
    case 140: *out = 139; return 1;
    case 144: *out = 145; return 1; /* HA discovery      -> reply           */
    case 145: *out = 144; return 1;
    default: return 0;
    }
}

/* ------------------------------------------------------------------ */

#define IPPROTO_NUM_ICMP    1
#define IPPROTO_NUM_TCP     6
#define IPPROTO_NUM_UDP    17
#define IPPROTO_NUM_ICMP6  58
#define IPPROTO_NUM_SCTP  132

int community_id_v1(char *out, size_t outlen, uint16_t seed,
                    int af, const void *saddr, const void *daddr,
                    uint8_t proto, uint16_t sport, uint16_t dport)
{
    const uint8_t *a1 = (const uint8_t *)saddr;
    const uint8_t *a2 = (const uint8_t *)daddr;
    size_t addrlen;
    int has_ports = 0, one_way = 0;
    uint16_t p1 = sport, p2 = dport;
    sha1_ctx ctx;
    uint8_t digest[20];
    uint8_t seed_be[2], pad = 0x00;
    uint8_t p1_be[2], p2_be[2];

    if (out == NULL || outlen < COMMUNITY_ID_LEN || a1 == NULL || a2 == NULL)
        return -1;

    if (af == AF_INET)
        addrlen = 4;
    else if (af == AF_INET6)
        addrlen = 16;
    else
        return -1;

    switch (proto) {
    case IPPROTO_NUM_TCP:
    case IPPROTO_NUM_UDP:
    case IPPROTO_NUM_SCTP:
        has_ports = 1;
        break;
    case IPPROTO_NUM_ICMP: {
        uint8_t cp;
        has_ports = 1;
        if (icmp4_counterpart((uint8_t)sport, &cp)) {
            p1 = (uint8_t)sport;
            p2 = cp;
        } else {
            p1 = (uint8_t)sport;
            p2 = (uint8_t)dport;
            one_way = 1;
        }
        break;
    }
    case IPPROTO_NUM_ICMP6: {
        uint8_t cp;
        has_ports = 1;
        if (icmp6_counterpart((uint8_t)sport, &cp)) {
            p1 = (uint8_t)sport;
            p2 = cp;
        } else {
            p1 = (uint8_t)sport;
            p2 = (uint8_t)dport;
            one_way = 1;
        }
        break;
    }
    default:
        has_ports = 0;
        break;
    }

    /* Canonical ordering: lower address first, ports break an address tie.
     * One-way ICMP keeps the observed order. */
    if (!one_way) {
        int cmp = memcmp(a1, a2, addrlen);
        if (cmp > 0 || (cmp == 0 && p1 > p2)) {
            const uint8_t *ta = a1;
            uint16_t tp = p1;
            a1 = a2; a2 = ta;
            p1 = p2; p2 = tp;
        }
    }

    seed_be[0] = (uint8_t)(seed >> 8);
    seed_be[1] = (uint8_t)(seed & 0xff);
    p1_be[0]   = (uint8_t)(p1 >> 8);
    p1_be[1]   = (uint8_t)(p1 & 0xff);
    p2_be[0]   = (uint8_t)(p2 >> 8);
    p2_be[1]   = (uint8_t)(p2 & 0xff);

    sha1_init(&ctx);
    sha1_update(&ctx, seed_be, 2);
    sha1_update(&ctx, a1, addrlen);
    sha1_update(&ctx, a2, addrlen);
    sha1_update(&ctx, &proto, 1);
    sha1_update(&ctx, &pad, 1);
    if (has_ports) {
        sha1_update(&ctx, p1_be, 2);
        sha1_update(&ctx, p2_be, 2);
    }
    sha1_final(&ctx, digest);

    out[0] = '1';
    out[1] = ':';
    b64encode(out + 2, digest, sizeof(digest));

    return 0;
}

int community_id_seed_from_env(uint16_t *seed)
{
    const char *env;
    char *end = NULL;
    unsigned long v;

    if (seed == NULL)
        return -1;

    env = getenv("PRADS_COMMUNITY_ID_SEED");
    if (env == NULL || *env == '\0')
        return 0;

    errno = 0;
    v = strtoul(env, &end, 0);
    if (errno != 0 || end == env || (end != NULL && *end != '\0') || v > 0xffff)
        return -1;

    *seed = (uint16_t)v;
    return 0;
}
