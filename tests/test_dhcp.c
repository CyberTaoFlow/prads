/*
 * DHCP option parser: bounds and framing.
 *
 * The parser consumes bytes any host on the monitored network can send, so
 * every buffer here ends exactly at a PROT_NONE page.  Reading one byte too
 * many is a crash, with or without a sanitizer.
 */

#include "prads.h"
#include "config.h"
#include "dhcp.h"
#include <sys/mman.h>

globalconfig config;

static int failures;
#define CHECK(cond, name) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s: %s (line %d)\n", (name), #cond, __LINE__); \
        failures++; \
    } } while (0)

#define HDR   236               /* fixed BOOTP header */
#define FIXED (HDR + 4)         /* ... plus the magic cookie */
#define AREA  8192

static uint8_t *area;           /* AREA usable bytes, then a guard page */

/* n bytes whose last byte is the last readable one */
static uint8_t *tail(size_t n) { return area + AREA - n; }

static void setup(void)
{
    long pg = sysconf(_SC_PAGESIZE);
    size_t map = (AREA + pg - 1) / pg * pg;
    uint8_t *m = mmap(NULL, map + pg, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m == MAP_FAILED || mprotect(m + map, pg, PROT_NONE) != 0) {
        perror("guard page");
        exit(2);
    }
    area = m + map - AREA;
}

static uint8_t *message(const uint8_t *opts, size_t n)
{
    static const uint8_t cookie[4] = { 99, 130, 83, 99 };
    uint8_t *p = tail(FIXED + n);
    memset(p, 0, HDR);
    p[0] = p[1] = 1; p[2] = 6;
    memcpy(p + HDR, cookie, 4);
    memcpy(p + FIXED, opts, n);
    return p;
}

static int parse(const uint8_t *opts, size_t n, dhcp_fp_entry *fp)
{
    memset(fp, 0, sizeof(*fp));
    return dhcp_parse(message(opts, n), FIXED + n, fp);
}

static void test_framing(void)
{
    dhcp_fp_entry fp;
    uint8_t o[1400];
    size_t i, n;

    {   /* A normal DISCOVER.  END is the last byte, and has no length. */
        static const uint8_t d[] = { 53,1,1, 50,4,192,168,1,2, 12,2,'h','i',
                                     55,3,1,28,2, 60,4,'M','S','F','T', 255 };
        static const uint8_t want[] = { 53, 50, 12, 55, 60, 255 };
        CHECK(parse(d, sizeof(d), &fp) == 0, "discover");
        CHECK(fp.type == 1, "discover");
        CHECK(fp.optcnt == 6 && !memcmp(fp.opt, want, 6), "discover");
        CHECK(fp.optreqcnt == 3 && fp.optreq[1] == 28, "discover");
        CHECK(fp.vc && !strcmp(fp.vc, "MSFT"), "discover");
        free(fp.vc);
    }
    {   /* PAD is one byte.  Reading a length for it misframes the rest. */
        static const uint8_t d[] = { 0, 53,1,3, 0,0,0, 12,1,'x', 255, 0,0 };
        static const uint8_t want[] = { 53, 12, 255 };
        CHECK(parse(d, sizeof(d), &fp) == 0, "pad");
        CHECK(fp.type == 3, "pad");
        CHECK(fp.optcnt == 3 && !memcmp(fp.opt, want, 3), "pad");
    }
    {   /* Truncated: no length byte, then a length that overruns. */
        static const uint8_t a[] = { 53,1,1, 60 };
        static const uint8_t b[] = { 53,1,1, 60,255,'A' };
        CHECK(parse(a, sizeof(a), &fp) == 0 && fp.optcnt == 1, "no length");
        CHECK(parse(b, sizeof(b), &fp) == 0 && fp.optcnt == 1, "overrun");
        CHECK(fp.vc == NULL, "overrun");
    }

    /* Every request list length.  254 and 255 used to loop forever, and
     * anything over 16 wrote past the array. */
    for (n = 0; n <= 255; n++) {
        o[0] = 55; o[1] = n;
        for (i = 0; i < n; i++) o[2 + i] = i + 1;
        o[2 + n] = 255;
        CHECK(parse(o, n + 3, &fp) == 0, "optreq");
        CHECK(fp.optreqcnt == n && !memcmp(fp.optreq, o + 2, n), "optreq");
        CHECK(fp.optcnt == 2, "optreq");
    }

    /* More options than the array can hold: stop, do not wrap. */
    for (i = 0; i < 600; i++) { o[2 * i] = 12; o[2 * i + 1] = 0; }
    CHECK(parse(o, 1200, &fp) == 0 && fp.optcnt == MAXDHCPOPTS, "many");

    /* An option area over 255 bytes used to be cut short by a uint8_t. */
    o[0] = 43; o[1] = 250; memset(o + 2, 'v', 250);
    o[252] = 12; o[253] = 20; memset(o + 254, 'h', 20);
    o[274] = 53; o[275] = 1; o[276] = 8; o[277] = 255;
    CHECK(parse(o, 278, &fp) == 0 && fp.type == 8 && fp.optcnt == 4, "long");

    /* Repeated class identifier: last one wins (and must not leak). */
    {
        static const uint8_t d[] = { 60,1,'a', 60,1,'b', 255 };
        CHECK(parse(d, sizeof(d), &fp) == 0, "repeat");
        CHECK(fp.vc && !strcmp(fp.vc, "b"), "repeat");
        free(fp.vc);
    }

    /* A requested address has 4 bytes.  Any other length must not be stored. */
    for (n = 0; n <= 255; n++) {
        o[0] = 50; o[1] = n; memset(o + 2, 9, n); o[2 + n] = 255;
        CHECK(parse(o, n + 3, &fp) == 0 && fp.optcnt == 2, "requested address");
        CHECK(fp.reqaddr == (n == 4 ? 0x09090909 : 0), "requested address");
        CHECK(fp.line == 0 && fp.next == NULL, "requested address");
    }

    /* Too short, or without the cookie: not DHCP. */
    for (n = 0; n < FIXED; n++) {
        memset(&fp, 0, sizeof(fp));
        CHECK(dhcp_parse(tail(n), n, &fp) == -1, "short");
    }
    {
        uint8_t *p = message(o, 278);
        p[HDR] ^= 1;
        memset(&fp, 0, sizeof(fp));
        CHECK(dhcp_parse(p, FIXED + 278, &fp) == -1, "cookie");
    }
}

static dhcp_client client;
#define FP(i) bdatae(client.match[i].fp, "")

/* Drive dhcp_fingerprint() the way prads does. */
static dhcp_fp_entry *fingerprint(const uint8_t *opts, size_t n, uint32_t plen)
{
    static ip4_header ip4;
    packetinfo pi;
    memset(&pi, 0, sizeof(pi));
    ip4.ip_ttl = 128;
    pi.af = AF_INET;
    pi.ip4 = &ip4;
    pi.payload = message(opts, n);
    pi.end_ptr = area + AREA;
    pi.plen = plen;
    dhcp_client_free(&client);
    return dhcp_fingerprint(&pi, &client);
}

static void test_lookup(void)
{
    static const uint8_t d[] = { 53,1,1, 12,1,'h', 55,2,1,28, 255 };
    /* 3 options of type 110: bucket 330, beyond the default table of 241 */
    static const uint8_t far[] = { 53,1,110, 12,0, 255 };
    dhcp_fp_entry sig, *m;
    packetinfo pi;

    /* The signature file could not be loaded. */
    config.sig_hashsize = 241;
    config.sig_dhcp = NULL;
    CHECK(fingerprint(d, sizeof(d), 0) == NULL, "no table");

    /* Table flush against its own guard page. */
    {
        long pg = sysconf(_SC_PAGESIZE);
        uint8_t *g = mmap(NULL, 2 * pg, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (g == MAP_FAILED || mprotect(g + pg, pg, PROT_NONE) != 0) exit(2);
        config.sig_dhcp = (dhcp_fp_entry **)(g + pg) - config.sig_hashsize;
    }
    CHECK(fingerprint(far, sizeof(far), 0) == NULL, "bucket");

    memset(&sig, 0, sizeof(sig));
    sig.type = 1; sig.optcnt = 4; sig.optreqcnt = 2;
    memcpy(sig.opt, "\x35\x0c\x37\xff", 4);
    memcpy(sig.optreq, "\x01\x1c", 2);
    sig.vc = "."; sig.os = "TestOS"; sig.desc = "1";
    config.sig_dhcp[DHCP_SIGHASH(1, 4) % config.sig_hashsize] = &sig;
    m = fingerprint(d, sizeof(d), sizeof(d) + FIXED);
    CHECK(m == &sig, "match");

    /* A tunnelled packet's plen is too large, a runt's wraps.  With the END
     * cut off, trusting it would walk off the end. */
    CHECK(fingerprint(d, sizeof(d) - 1, 0xffffff00u) == NULL, "plen");

    /* IPv6 has no ip4 header to take a TTL from. */
    memset(&pi, 0, sizeof(pi));
    pi.af = AF_INET6;
    pi.payload = message(d, sizeof(d));
    pi.end_ptr = area + AREA;
    CHECK(dhcp_fingerprint(&pi, &client) == NULL, "ipv6");

    /* Payload pointer already beyond the captured bytes. */
    pi.af = AF_INET;
    pi.ip4 = (ip4_header *)area;
    pi.payload = area + AREA;
    pi.end_ptr = area + AREA - 4;
    CHECK(dhcp_fingerprint(&pi, &client) == NULL, "runt");
}

#define IP(a, b, c, d) htonl((uint32_t)(a) << 24 | (b) << 16 | (c) << 8 | (d))

/* What goes in the log, for a client that has an address. */
static void test_log(void)
{
    static const char hex[] = "0123456789ABCDEF";
    uint8_t o[600];
    char want[2000], *w;
    size_t i, n;
    static ip4_header ip4;
    packetinfo pi;

    memset(&pi, 0, sizeof(pi));
    ip4.ip_src = IP(10,0,0,1);
    ip4.ip_ttl = 200;
    pi.af = AF_INET;
    pi.ip4 = &ip4;
    pi.end_ptr = area + AREA;
#define LOG(opts, len) (pi.payload = message((const uint8_t *)opts, len), dhcp_client_free(&client), \
                        dhcp_fingerprint(&pi, &client), client.n == 1 ? FP(0) : "")

    LOG("", 0);     /* picks up what test_lookup() left for this client */
    CHECK(!strcmp(LOG("\x35\1\3\x37\3\1\3\6\x3c\7MSFT 98\xff", 18),
                  "3:200:53-55-60-255:1-3-6:MSFT 98"), "log");
    CHECK(client.match[0].sig == NULL, "log");
    CHECK(!strcmp(LOG("", 0), "0:200:.:.:."), "log nothing");
    CHECK(!strcmp(LOG("\x3c\0", 2), "0:200:60:.:."), "log empty vendor");
    CHECK(!strcmp(LOG("\x3c\2\0a", 4), "0:200:60:.:."), "log empty vendor");

    /* The vendor string is up to the client.  Nothing in it may end the field,
     * the column or the line, or read as an escape. */
    o[0] = 60; o[1] = 255;
    w = want + sprintf(want, "0:200:60:.:");
    for (i = 1; i <= 255; i++) {
        o[1 + i] = i;
        if (i >= 32 && i < 127 && i != ',' && i != ':' && i != '[' && i != ']' && i != '"' && i != '%') {
            *w++ = i;
        } else {
            *w++ = '%'; *w++ = hex[i >> 4]; *w++ = hex[i & 15];
        }
    }
    *w = '\0';
    CHECK(!strcmp(LOG(o, 257), want), "log vendor");

    /* The longest there is */
    for (n = i = 0; i < 126; i++) { o[n++] = 200; o[n++] = 0; }
    o[n++] = 55; o[n++] = 255; memset(o + n, 201, 255); n += 255;
    w = want + sprintf(want, "0:200:");
    for (i = 0; i < 126; i++) w += sprintf(w, "200-");
    w += sprintf(w, "55:");
    for (i = 0; i < 255; i++) w += sprintf(w, "%s201", i ? "-" : "");
    sprintf(w, ":.");
    CHECK(!strcmp(LOG(o, n), want), "log long");
}

/* A message from a client: who it is, and the three places an address can be. */
static int ask(int type, uint32_t xid, int mac, uint32_t src, uint32_t ci, uint32_t req)
{
    static ip4_header ip4;
    uint8_t o[] = { 53,1,type, 12,1,'h', 50,4,0,0,0,0, 255 }, *p;
    packetinfo pi;

    memcpy(o + 8, &req, 4);
    p = message(o, sizeof(o));
    memcpy(p + 4, &xid, 4);
    memcpy(p + 12, &ci, 4);
    p[28 + 5] = mac;
    memset(&pi, 0, sizeof(pi));
    ip4.ip_src = src;
    ip4.ip_ttl = 60 + type;
    pi.af = AF_INET;
    pi.ip4 = &ip4;
    pi.payload = p;
    pi.end_ptr = area + AREA;
    dhcp_client_free(&client);
    dhcp_fingerprint(&pi, &client);
    return client.n;
}

static void test_client(void)
{
    const uint32_t none[] = { IP(0,0,0,0), IP(0,0,0,1), IP(127,0,0,1), IP(224,0,0,1),
                              IP(255,255,255,255) };
    const uint32_t a = IP(10,0,0,1), b = IP(10,0,0,2), c = IP(10,0,0,3);
    dhcp_fp_entry disc, req;
    size_t i;

    memset(&disc, 0, sizeof(disc));
    disc.type = 1; disc.optcnt = 4; disc.vc = "."; disc.os = "TestOS"; disc.desc = "discover";
    memcpy(disc.opt, "\x35\x0c\x32\xff", 4);
    req = disc;
    req.type = 3; req.desc = "request";
    config.sig_dhcp[DHCP_SIGHASH(1, 4) % config.sig_hashsize] = &disc;
    config.sig_dhcp[DHCP_SIGHASH(3, 4) % config.sig_hashsize] = &req;

    /* Which address: the one it has, else the one it says it has, else the one
     * it accepts.  Only a REQUEST accepts any. */
    for (i = 1; i <= 8; i++) {
        ask(i, 1, 1, a, b, c); CHECK(client.addr == a, "source address");
        ask(i, 1, 1, 0, b, c); CHECK(client.addr == b, "ciaddr");
        ask(i, 1, 1, 0, 0, c); CHECK(client.addr == (i == 3 ? c : 0), "requested address");
    }
    for (i = 0; i < sizeof(none) / sizeof(none[0]); i++) {
        ask(3, 1, 1, 0, 0, none[i]);
        CHECK(client.addr == 0, "not a host address");
    }

    /* The match for a DISCOVER comes back once, with the REQUEST. */
    CHECK(ask(1, 7, 1, 0, 0, b) == 0 && client.addr == 0, "discover");
    CHECK(ask(3, 7, 1, 0, 0, a) == 2 && client.addr == a, "discover, request");
    CHECK(client.match[0].sig == &disc && client.match[0].ttl == 61, "discover, request");
    CHECK(client.match[1].sig == &req && client.match[1].ttl == 63, "discover, request");
    CHECK(!strcmp(FP(0), "1:61:53-12-50-255:.:."), "discover, request");
    CHECK(!strcmp(FP(1), "3:63:53-12-50-255:.:."), "discover, request");
    CHECK(ask(3, 7, 1, 0, 0, a) == 1 && client.match[0].sig == &req, "request again");

    /* It belongs to one exchange of one client. */
    ask(1, 7, 1, 0, 0, 0);
    CHECK(ask(3, 8, 1, 0, 0, a) == 1, "other exchange");
    CHECK(ask(3, 7, 2, 0, 0, a) == 1, "other client");
    CHECK(ask(3, 7, 1, 0, 0, a) == 2, "others in between");

    /* It makes no difference if either of them is unknown. */
    config.sig_dhcp[DHCP_SIGHASH(3, 4) % config.sig_hashsize] = NULL;
    ask(1, 9, 1, 0, 0, 0);
    CHECK(ask(3, 9, 1, 0, 0, a) == 2 && client.match[0].sig == &disc, "unknown request");
    CHECK(client.match[1].sig == NULL && client.addr == a, "unknown request");
    config.sig_dhcp[DHCP_SIGHASH(1, 4) % config.sig_hashsize] = NULL;
    ask(1, 9, 1, 0, 0, 0);
    CHECK(ask(3, 9, 1, 0, 0, a) == 2 && client.match[0].sig == NULL, "both unknown");
    CHECK(!strcmp(FP(0), "1:61:53-12-50-255:.:."), "both unknown");

    /* Not even if they end up in the same slot, which some of these do. */
    for (i = 0; i < 256 * 8; i++) {
        if ((i & 0xff) == 1) continue;
        ask(1, 100 + (i >> 8), 1, 0, 0, 0);
        ask(3, 100 + (i >> 8), i & 0xff, 0, 0, a);
        CHECK(client.n == 1, "same slot");
    }

    /* Many at once: a slot is lost to a newer client, but never mixed up. */
    for (i = 0; i < 5000; i++)
        ask(1, i, i & 0xff, 0, 0, 0);
    for (i = 0; i < 5000; i++) {
        ask(3, i, (i & 0xff) ^ 1, 0, 0, a);
        CHECK(client.n == 1, "crowd");
    }
    CHECK(ask(3, 4999, 4999 & 0xff, 0, 0, a) == 2, "newest of a crowd");
}

/* xorshift32, fixed seed: failures must be reproducible */
static uint32_t rnd(void)
{
    static uint32_t r = 0x9e3779b9u;
    r ^= r << 13;
    r ^= r >> 17;
    r ^= r << 5;
    return r;
}

static void test_mutations(void)
{
    static const uint8_t tags[] = { 0, 12, 53, 55, 60, 255 };
    uint8_t o[600];
    int it;
    for (it = 0; it < 50000; it++) {
        dhcp_fp_entry fp;
        size_t n = rnd() % sizeof(o), i;
        for (i = 0; i < n; i++)
            o[i] = (rnd() & 1) ? tags[rnd() % sizeof(tags)]
                               : rnd() % ((rnd() & 3) ? 12 : 256);
        CHECK(parse(o, n, &fp) == 0, "mutation");
        free(fp.vc);
    }
}

int main(void)
{
    alarm(60);                  /* a parser that hangs must fail the test */
    setup();
    /* Every packet and match is printed */
    if (freopen("/dev/null", "w", stdout) == NULL) return 2;
    test_framing();
    test_lookup();
    test_log();
    test_client();
    test_mutations();
    if (failures) {
        fprintf(stderr, "%d DHCP check(s) failed\n", failures);
        return 1;
    }
    fprintf(stderr, "dhcp: all checks passed\n");
    return 0;
}
