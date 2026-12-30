/*
 * Packet bounds: what counts as payload, and that nothing outside the captured
 * bytes is ever read.
 *
 * Every frame ends exactly at a PROT_NONE page, so reading one byte too many
 * is a crash, with or without a sanitizer.
 */

#undef main                     /* renamed in the prads sources, not here */

#include "prads.h"
#include "config.h"
#include "sys_func.h"
#include "assets.h"
#include "cxt.h"
#include "dhcp.h"
#include "hs_engine.h"
#include "servicefp/servicefp.h"
#include "output-plugins/log.h"
#ifdef HAVE_NDPI
#include "ndpi_engine.h"
#endif
#include <sys/mman.h>

extern globalconfig config;
extern fmask network[];
extern int nets;
extern int n_outputs;
extern output_plugin *log_output[];

void got_packet(u_char *, const struct pcap_pkthdr *, const u_char *);
void parse_nets(const char *s_net, fmask *network);
void set_pkt_end_ptr(packetinfo *pi);
void prepare_eth(packetinfo *pi);
void check_vlan(packetinfo *pi);
int prepare_ip4(packetinfo *pi);
int prepare_ip6(packetinfo *pi);
int prepare_tcp(packetinfo *pi);
int prepare_udp(packetinfo *pi);

static int failures;
#define CHECK(cond, name) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s: %s (line %d)\n", (name), #cond, __LINE__); \
        failures++; \
    } } while (0)

/* ---- guarded frames --------------------------------------------------- */

#define HOME "10.0.0.0/8,fd00::/8"
#define AREA 16384
static uint8_t *area;

static void setup_area(void)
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

typedef struct { uint8_t b[4096]; size_t n; } frame;

/* Capture the first cap bytes of f, hard against the guard page. */
static const uint8_t *capture(const frame *f, size_t cap, struct pcap_pkthdr *h)
{
    memset(h, 0, sizeof(*h));
    h->ts.tv_sec = 1700000000;
    h->caplen = cap;
    h->len = f->n;
    return memcpy(area + AREA - cap, f->b, cap);
}

static void feed(const frame *f, size_t cap)
{
    struct pcap_pkthdr h;
    const uint8_t *p = capture(f, cap, &h);
    got_packet(NULL, &h, p);
}

/* ---- frame construction, innermost layer first ------------------------ */

static void push(frame *f, const void *hdr, size_t n)
{
    memmove(f->b + n, f->b, f->n);
    memcpy(f->b, hdr, n);
    f->n += n;
}

static frame data(const void *d, size_t n)
{
    frame f = { .n = n };
    memcpy(f.b, d, n);
    return f;
}

static frame tcp(frame f, int sp, int dp, int flags, const char *opts, int optlen)
{
    uint8_t h[60] = { sp >> 8, sp, dp >> 8, dp, 0,0,0,1, 0,0,0,1,
                      (5 + optlen / 4) << 4, flags, 0x20, 0 };
    memcpy(h + 20, opts, optlen);
    push(&f, h, 20 + optlen);
    return f;
}

static frame udp(frame f, int sp, int dp)
{
    size_t n = f.n + 8;
    uint8_t h[8] = { sp >> 8, sp, dp >> 8, dp, n >> 8, n };
    push(&f, h, 8);
    return f;
}

/* Hosts are 10.0.0.x and fd00::x. */
static frame ip4(frame f, int proto, int src, int dst)
{
    size_t n = f.n + 20;
    uint8_t h[20] = { 0x45, 0, n >> 8, n, 0,1, 0,0, 64, proto, 0,0,
                      10,0,0,src, 10,0,0,dst };
    push(&f, h, 20);
    return f;
}

static frame ip6(frame f, int proto, int src, int dst)
{
    uint8_t h[40] = { 0x60,0,0,0, f.n >> 8, f.n, proto, 64 };
    h[8] = h[24] = 0xfd; h[23] = src; h[39] = dst;
    push(&f, h, 40);
    return f;
}

/* opts: the optional fields the flags call for, in order */
static frame gre(frame f, int flags, int version, int type, const char *opts, int optlen)
{
    uint8_t h[4] = { flags, version, type >> 8, type };
    push(&f, opts, optlen);
    push(&f, h, 4);
    return f;
}

/* A reply from 10.0.0.src, whose MAC is a1:0:0:0:0:src */
static frame arp(int src)
{
    uint8_t h[28] = { 0, 1, 8, 0, 6, 4, 0, 2, 0xa1, 0, 0, 0, 0, src, 10, 0, 0, src,
                      2, 0, 0, 0, 0, 1, 10, 0, 0, 1 };
    return data(h, 28);
}

/* With the destination options that Linux tunnels add by default */
static frame encaplimit(frame f, int proto)
{
    uint8_t h[8] = { proto, 0, 4, 1, 4, 1, 0, 0 };
    push(&f, h, 8);
    return f;
}

static frame eth(frame f, int type)
{
    uint8_t h[14] = { 2,0,0,0,0,2, 2,0,0,0,0,1, type >> 8, type };
    push(&f, h, 14);
    return f;
}

static frame vlan(frame f, int type)
{
    uint8_t h[4] = { 0, 42, type >> 8, type };
    push(&f, h, 4);
    return eth(f, ETHERNET_TYPE_8021Q);
}

static frame trailer(frame f, const void *d, size_t n)
{
    memcpy(f.b + f.n, d, n);
    f.n += n;
    return f;
}

#define NONE  data("", 0)
#define SSH   "SSH-2.0-OpenSSH_9.9\r\n"
#define SSHD  data(SSH, sizeof(SSH) - 1)
#define SYNOPTS "\x02\x04\x05\xb4\x04\x02\x08\x0a\0\0\0\1\0\0\0\0\x01\x03\x03\x07"

/* ---- what prads reports ----------------------------------------------- */

static char seen[256];

static void rec_service(output_plugin *p, asset *a, serv_asset *s, connection *c)
{
    (void)p; (void)a; (void)c;
    snprintf(seen + strlen(seen), sizeof(seen) - strlen(seen), "%s:%s;",
             bdata(s->service), bdata(s->application));
}
static char dhcp_seen[1024];

static void rec_os(output_plugin *p, asset *a, os_asset *o, connection *c)
{
    size_t n = strlen(dhcp_seen);
    (void)p; (void)c;
    if (o->detection == CO_DHCP)
        snprintf(dhcp_seen + n, sizeof(dhcp_seen) - n, "%u %s %s %s %d;",
                 ntohl(IP4ADDR(&a->ip_addr)) & 0xffff, bdata(o->raw_fp),
                 o->fp.os ? o->fp.os : "unknown", o->fp.desc ? o->fp.desc : "unknown",
                 normalize_ttl(o->ttl) - o->ttl);
    snprintf(seen + strlen(seen), sizeof(seen) - strlen(seen), "os;");
}
static void rec_connection(output_plugin *p, connection *c, int mode)
{
    (void)p;
    if (mode == CX_NEW)
        snprintf(seen + strlen(seen), sizeof(seen) - strlen(seen), "%u>%u;",
                 ntohs(c->s_port), ntohs(c->d_port));
}
static void rec_arp(output_plugin *p, asset *a)
{
    (void)p;
    snprintf(seen + strlen(seen), sizeof(seen) - strlen(seen), "arp:%08x-%02x%02x;",
             ntohl(IP4ADDR(&a->ip_addr)), a->mac_addr[0], a->mac_addr[5]);
}
static char dpi_seen[1024];     /* the last nDPI result */

#ifdef HAVE_NDPI
static void rec_dpi(output_plugin *p, dpi_asset *d, connection *c)
{
    (void)p;
#define OR(s) ((s) ? (s) : "-")
    snprintf(dpi_seen, sizeof(dpi_seen), "%u>%u %s %s %s %s %s", ntohs(c->s_port), ntohs(c->d_port),
             d->proto, OR(d->hostname), OR(d->http_server), OR(d->ssh_client), OR(d->ssh_server));
}
#endif
static output_plugin recorder = {
    .arp = rec_arp, .service = rec_service, .os = rec_os, .connection = rec_connection,
#ifdef HAVE_NDPI
    .dpi = rec_dpi
#endif
};

/* ---- payload pointer and length --------------------------------------- */

/* Which layer turned the packet down */
enum { OK = 0, BAD_L4 = -1, BAD_IP = -2, NOT_IP = -3 };

static packetinfo prep(const frame *f, size_t cap, int *rc)
{
    static struct pcap_pkthdr h;
    packetinfo pi;
    int proto;

    memset(&pi, 0, sizeof(pi));
    pi.packet = capture(f, cap, &h);
    pi.pheader = &h;
    set_pkt_end_ptr(&pi);
    prepare_eth(&pi);
    check_vlan(&pi);
    *rc = BAD_IP;
    if (pi.eth_type == ETHERNET_TYPE_IP) {
        if (prepare_ip4(&pi) != 0) return pi;
        proto = pi.ip4->ip_p;
    } else if (pi.eth_type == ETHERNET_TYPE_IPV6) {
        if (prepare_ip6(&pi) != 0) return pi;
        proto = pi.ip6->next;
    } else {
        *rc = NOT_IP;
        return pi;
    }
    *rc = proto == IP_PROTO_TCP ? prepare_tcp(&pi) : prepare_udp(&pi);
    return pi;
}

static void expect(const char *name, frame f, size_t cap, int want_rc,
                   const char *want, size_t n)
{
    int rc;
    packetinfo pi = prep(&f, cap, &rc);
    CHECK(rc == want_rc, name);
    if (rc != OK || want_rc != OK)
        return;
    CHECK(pi.plen == n, name);
    if (pi.plen == n)
        CHECK(memcmp(pi.payload, want, n) == 0, name);
}
static void whole(const char *name, frame f, int want_rc, const char *want, size_t n)
{
    expect(name, f, f.n, want_rc, want, n);
}

static void test_lengths(void)
{
    frame f;

    whole("tcp4", eth(ip4(tcp(data("abc", 3), 1, 2, 0x18, "", 0), 6, 1, 2), 0x0800), OK, "abc", 3);
    whole("tcp4 options", eth(ip4(tcp(data("abc", 3), 1, 2, 0x18, SYNOPTS, 20), 6, 1, 2), 0x0800), OK, "abc", 3);
    whole("udp4", eth(ip4(udp(data("abc", 3), 1, 2), 17, 1, 2), 0x0800), OK, "abc", 3);
    whole("tcp6", eth(ip6(tcp(data("abc", 3), 1, 2, 0x18, "", 0), 6, 1, 2), 0x86dd), OK, "abc", 3);
    whole("udp6", eth(ip6(udp(data("abc", 3), 1, 2), 17, 1, 2), 0x86dd), OK, "abc", 3);
    whole("vlan", vlan(ip4(udp(data("abc", 3), 1, 2), 17, 1, 2), 0x0800), OK, "abc", 3);

    /* Frame bytes after the IP packet are not payload. */
    whole("padded ack", trailer(eth(ip4(tcp(NONE, 1, 2, 0x10, "", 0), 6, 1, 2), 0x0800), "\0\0\0\0\0\0", 6), OK, "", 0);
    whole("trailer4", trailer(eth(ip4(udp(data("abc", 3), 1, 2), 17, 1, 2), 0x0800), SSH, 21), OK, "abc", 3);
    whole("trailer6", trailer(eth(ip6(udp(data("abc", 3), 1, 2), 17, 1, 2), 0x86dd), SSH, 21), OK, "abc", 3);

    /* Cut short by the snap length: what was captured, no more. */
    f = eth(ip4(udp(SSHD, 1, 2), 17, 1, 2), 0x0800);
    expect("snapped", f, f.n - 14, OK, SSH, 7);

    /* No length claimed (TSO, jumbogram): go by the capture. */
    f = eth(ip4(tcp(SSHD, 1, 2, 0x18, "", 0), 6, 1, 2), 0x0800);
    f.b[16] = f.b[17] = 0;
    whole("tso4", f, OK, SSH, 21);
    f = eth(ip6(tcp(SSHD, 1, 2, 0x18, "", 0), 6, 1, 2), 0x86dd);
    f.b[18] = f.b[19] = 0;
    whole("tso6", f, OK, SSH, 21);

    /* Larger than SNAPLENGTH, as when reading a file or with GRO. */
    f = eth(ip4(udp(NONE, 1, 2), 17, 1, 2), 0x0800);
    memset(f.b + f.n, 'x', 3000);
    f.b[16] = 3028 >> 8; f.b[17] = 3028 & 0xff;
    f.n += 3000;
    whole("large", f, OK, (const char *)f.b + 42, 3000);

    /* TCP header length beyond the packet, or impossibly short: no payload,
     * but the ports are good and the packet is still tracked. */
    f = eth(ip4(tcp(SSHD, 1, 2, 0x18, "", 0), 6, 1, 2), 0x0800);
    f.b[14 + 20 + 12] = 0xf0;
    whole("tcp offset 15", f, OK, "", 0);
    f.b[14 + 20 + 12] = 0x40;
    whole("tcp offset 4", f, OK, "", 0);

    /* Headers that are malformed or missing: dropped. */
    whole("no udp header", eth(ip4(NONE, 17, 1, 2), 0x0800), BAD_L4, "", 0);
    whole("short udp header", eth(ip4(data("1234567", 7), 17, 1, 2), 0x0800), BAD_L4, "", 0);
    whole("short tcp header", eth(ip6(data("1234567890123456789", 19), 6, 1, 2), 0x86dd), BAD_L4, "", 0);
    f = eth(ip4(udp(SSHD, 1, 2), 17, 1, 2), 0x0800);
    f.b[14] = 0x44;
    whole("ihl 4", f, BAD_IP, "", 0);
    f.b[14] = 0x4f;
    whole("ihl 15", f, BAD_IP, "", 0);
    f.b[17] = 100;              /* room for the options, but not captured */
    whole("ip options cut off", f, BAD_IP, "", 0);
    f.b[14] = 0x45; f.b[16] = 0; f.b[17] = 19;
    whole("total length 19", f, BAD_IP, "", 0);
}

/* ---- through got_packet() --------------------------------------------- */

/* A new server each time: a service is only reported once per host. */
static const char *exchange(frame (*wrap)(frame, int, int), frame reply)
{
    static int srv = 1;
    const int cli = 1, port = 20000;
    frame f;

    srv++;
    f = wrap(tcp(NONE, port, 22, 0x02, SYNOPTS, 20), cli, srv);  feed(&f, f.n);
    f = wrap(tcp(NONE, 22, port, 0x12, SYNOPTS, 20), srv, cli);  feed(&f, f.n);
    f = wrap(tcp(NONE, port, 22, 0x10, "", 0), cli, srv);        feed(&f, f.n);
    seen[0] = '\0';
    f = wrap(tcp(reply, 22, port, 0x18, "", 0), srv, cli);       feed(&f, f.n);
    return seen;
}

static frame plain(frame f, int s, int d) { return eth(ip4(f, 6, s, d), 0x0800); }
static frame leaky(frame f, int s, int d)
{
    return trailer(eth(ip4(f, 6, s, d), 0x0800), SSH, sizeof(SSH) - 1);
}
/* The trailer sits inside the outer packet but outside the inner one. */
static frame leaky_tunnel(frame f, int s, int d)
{
    f = trailer(ip6(f, 6, s, d), SSH, sizeof(SSH) - 1);
    return eth(ip4(f, IP_PROTO_IP6, s, d), 0x0800);
}

/*
 * Tunnels.  The outer addresses are 100 higher, so that nothing found in these
 * can have come from the outer header.  All numbers are spelled out:
 * the constants in prads.h are part of what is being tested.
 */
static frame out4(frame f, int proto, int s, int d)
{
    f = ip4(f, proto, s + 100, d + 100);
    f.b[6] = 0x40;              /* DF, as tunnels normally set */
    return eth(f, 0x0800);
}
static frame out6(frame f, int proto, int s, int d)
{
    return eth(ip6(f, proto, s + 100, d + 100), 0x86dd);
}
#define TUNNEL(name, ...) \
    static frame name(frame f, int s, int d) { return __VA_ARGS__; }
#define IN4 ip4(f, 6, s, d)
#define IN6 ip6(f, 6, s, d)

TUNNEL(t_4in4,    out4(IN4, 4, s, d))
TUNNEL(t_4in4_94, out4(IN4, 94, s, d))
TUNNEL(t_6in4,    out4(IN6, 41, s, d))
TUNNEL(t_4in6,    out6(IN4, 4, s, d))
TUNNEL(t_6in6,    out6(IN6, 41, s, d))
TUNNEL(t_4in6_lim, out6(encaplimit(IN4, 4), 60, s, d))
TUNNEL(t_6in6_lim, out6(encaplimit(IN6, 41), 60, s, d))
TUNNEL(t_gre44,   out4(gre(IN4, 0, 0, 0x0800, "", 0), 47, s, d))
TUNNEL(t_gre64,   out4(gre(IN6, 0, 0, 0x86dd, "", 0), 47, s, d))
TUNNEL(t_gre46,   out6(gre(IN4, 0, 0, 0x0800, "", 0), 47, s, d))
TUNNEL(t_gre66_lim, out6(encaplimit(gre(IN6, 0, 0, 0x86dd, "", 0), 47), 60, s, d))
TUNNEL(t_gre_c,   out4(gre(IN4, 0x80, 0, 0x0800, "CCOO", 4), 47, s, d))
TUNNEL(t_gre_k,   out4(gre(IN4, 0x20, 0, 0x0800, "KKKK", 4), 47, s, d))
TUNNEL(t_gre_s,   out4(gre(IN4, 0x10, 0, 0x0800, "SSSS", 4), 47, s, d))
TUNNEL(t_gre_cks, out4(gre(IN4, 0xb0, 0, 0x0800, "CCOOKKKKSSSS", 12), 47, s, d))
/* One IPv4 source route of two hops, then the empty entry */
TUNNEL(t_gre_r,   out4(gre(IN4, 0x40, 0, 0x0800, "CCOO\x08\0\0\x08HOP1HOP2\0\0\0\0", 20), 47, s, d))
TUNNEL(t_gre_vlan, vlan(ip4(gre(IN4, 0, 0, 0x0800, "", 0), 47, s + 100, d + 100), 0x0800))
TUNNEL(t_gre_in_gre, out4(gre(ip4(gre(IN4, 0, 0, 0x0800, "", 0), 47, s + 50, d + 50), 0x20, 0, 0x0800, "KKKK", 4), 47, s, d))

/* Not decoded */
TUNNEL(n_pptp,    out4(gre(IN4, 0x20, 1, 0x0800, "LLCC", 4), 47, s, d))
TUNNEL(n_ether,   out4(gre(IN4, 0, 0, 0x6558, "", 0), 47, s, d))
TUNNEL(n_dstopts, out6(encaplimit(f, 6), 60, s, d))
static frame n_deep(frame f, int s, int d)
{
    int i;
    f = IN4;
    for (i = 0; i < 9; i++)
        f = ip4(f, 4, s + 50, d + 50);
    return eth(f, 0x0800);
}
static frame t_deep(frame f, int s, int d)
{
    int i;
    f = IN4;
    for (i = 0; i < 8; i++)
        f = ip4(f, 4, s + 50, d + 50);
    return eth(f, 0x0800);
}

/* off: the flags and fragment offset field */
static frame fragment(frame f, int off)
{
    f.b[14 + 6] = off >> 8;
    f.b[14 + 7] = off;
    return f;
}
TUNNEL(t_first_gre, fragment(t_gre44(f, s, d), 0x2000))
TUNNEL(t_first_ip,  fragment(t_4in4(f, s, d), 0x2000))
TUNNEL(n_later_gre, fragment(t_gre44(f, s, d), 185))
TUNNEL(n_later_ip,  fragment(t_4in4(f, s, d), 0x2000 | 185))

static const struct { const char *name; frame (*wrap)(frame, int, int); int found; } tunnels[] = {
#define T(f) { #f, t_##f, 1 }
#define N(f) { #f, n_##f, 0 }
    T(4in4), T(4in4_94), T(6in4), T(4in6), T(6in6), T(4in6_lim), T(6in6_lim),
    T(gre44), T(gre64), T(gre46), T(gre66_lim),
    T(gre_c), T(gre_k), T(gre_s), T(gre_cks), T(gre_r), T(gre_vlan), T(gre_in_gre),
    T(deep), T(first_gre), T(first_ip),
    N(pptp), N(ether), N(dstopts), N(deep), N(later_gre), N(later_ip),
};
#define N_TUNNELS (sizeof(tunnels) / sizeof(tunnels[0]))

static int asset_known(uint32_t ip)
{
    ip4_header h = { .ip_src = htonl(ip) };
    packetinfo pi = { .af = AF_INET, .ip4 = &h };
    return asset_lookup(&pi) == SUCCESS;
}

static void test_detection(void)
{
    size_t i;
    frame f;

    CHECK(strstr(exchange(plain, SSHD), "ssh:OpenSSH 9.9"), "ssh");
    CHECK(!strstr(exchange(leaky, NONE), "ssh:"), "ssh in frame trailer");
    CHECK(!strstr(exchange(leaky_tunnel, NONE), "ssh:"), "ssh in tunnel trailer");
    for (i = 0; i < N_TUNNELS; i++)
        CHECK(!strstr(exchange(tunnels[i].wrap, SSHD), "ssh:OpenSSH 9.9") == !tunnels[i].found,
              tunnels[i].name);

    /* A tunnel endpoint is an asset too, if it is in one of our networks. */
    f = eth(ip4(gre(NONE, 0, 0, 0x0800, "", 0), 47, 201, 1), 0x0800);
    feed(&f, f.n);
    CHECK(asset_known(0x0a0000c9), "gre endpoint");
    f.b[14 + 12] = 203;         /* 203.0.0.201 */
    feed(&f, f.n);
    CHECK(!asset_known(0xcb0000c9), "foreign gre endpoint");
}

static const char dns[] = "\x12\x34\x81\x80\0\1\0\0\0\0\0\0\1a\0\0\1\0\1";

/*
 * The data of a later fragment can look like anything, a transport header
 * included.  Each of these does, and nothing may come of it but a connection
 * without ports.
 */
static void test_fragments(void)
{
    static const struct { const char *name; int off; int header; } frags[] = {
        { "whole",         0x0000, 1 },
        { "whole, DF",     0x4000, 1 },
        { "first",         0x2000, 1 },
        { "middle",        0x20b9, 0 },
        { "last",          0x00b9, 0 },
        { "offset 1",      0x0001, 0 },
        { "offset 0x1f00", 0x1f00, 0 },
    };
    size_t i;
    int h = 60;
    frame f;

    for (i = 0; i < sizeof(frags) / sizeof(frags[0]); i++, h++) {
#define FRAGMENT(proto, body, expected) \
        seen[0] = '\0'; \
        f = fragment(eth(ip4(body, proto, h, 1), 0x0800), frags[i].off); \
        feed(&f, f.n); \
        CHECK(strcmp(seen, frags[i].header ? expected : "0>0;") == 0, frags[i].name)

        FRAGMENT(6, tcp(NONE, 1234, 80, 0x02, SYNOPTS, 20), "1234>80;os;");
        h += 20;
        FRAGMENT(17, udp(data(dns, sizeof(dns) - 1), 53, 1234),
                 "53>1234;domain:DNS SQR No Error;os;");
        h += 20;
        FRAGMENT(1, data("\x08\0\0\0\0\1\0\1abcdefgh", 16), "0>0;os;");
        h -= 40;
    }

    /* IPv6 has a header for it; fragments are not decoded, first or later. */
    for (i = 0; i < 2; i++) {
        uint8_t fh[8] = { 17, 0, i ? 5 : 0, i ? 0xc8 : 1, 0, 0, 0, 1 };
        f = udp(data(dns, sizeof(dns) - 1), 53, 1234);
        push(&f, fh, 8);
        f = eth(ip6(f, 44, 60 + i, 1), 0x86dd);
        seen[0] = '\0';
        feed(&f, f.n);
        CHECK(strcmp(seen, "0>0;") == 0, "ipv6 fragment");
    }
}

/* Hosts without an address yet send from 0.0.0.0, which is not an asset. */
static void test_no_address(void)
{
    static const uint8_t echo[] = "\x08\0\0\0\0\1\0\1abcdefgh";
    frame f[4];
    size_t i;

    f[0] = ip4(tcp(NONE, 30200, 80, 0x02, SYNOPTS, 20), 6, 1, 2);
    f[1] = ip4(tcp(SSHD, 22, 30201, 0x18, "", 0), 6, 1, 2);
    f[2] = ip4(udp(data(dns, sizeof(dns) - 1), 53, 30202), 17, 1, 2);
    f[3] = ip4(data(echo, 16), 1, 1, 2);
    nets = 0;
    parse_nets("0.0.0.0/0", network);
    seen[0] = '\0';
    for (i = 0; i < 4; i++) {
        f[i] = eth(f[i], 0x0800);
        memset(f[i].b + 14 + 12, 0, 4);
        feed(&f[i], f[i].n);
        feed(&f[i], f[i].n);
        CHECK(!strstr(seen, "os;") && !strstr(seen, ":"), "from 0.0.0.0");
    }
    CHECK(!asset_known(0), "0.0.0.0");
    nets = 0;
    parse_nets(HOME, network);
}

static const char *vendor = "udhcp 1.15.3";

/* What OpenWrt sends (it is in dhcp.fp), from and about hosts in 10.0.0.0/16. */
static void openwrt(int type, int mac, int ttl, int src, int req)
{
    uint8_t m[300] = { 1, 1, 6, 0, 0, 0, 0, mac }, *p = m + 240;
    frame f;

    m[28 + 5] = mac;
    memcpy(m + 236, "\x63\x82\x53\x63", 4);
    p += sprintf((char *)p, "\x35\1%c\x3d\1x", type);
    if (type != 7) {
        p += sprintf((char *)p, "\x3c%c%s", (int)strlen(vendor), vendor);
        *p++ = 50; *p++ = 4; *p++ = 10; *p++ = 0; *p++ = req >> 8; *p++ = req;
    }
    memcpy(p, type == 1 ? "\x39\2\2\x40" : "\x36\2\0\0", 4); p += 4;
    if (type != 7) {
        memcpy(p, "\x37\x08\1\3\6\x0c\x0f\x11\x1c\x2a", 10); p += 10;
    }
    *p++ = 255;
    f = eth(ip4(udp(data(m, p - m), 68, 67), 17, 0, 0), 0x0800);
    f.b[14 + 8] = ttl;
    memset(f.b + 14 + 12, 0, 4);
    memset(f.b + 14 + 16, 255, 4);
    if (src) {
        f.b[14 + 12] = 10; f.b[14 + 14] = src >> 8; f.b[14 + 15] = src;
    }
    feed(&f, f.n);
}
#define WRT(type, ttl, opts, vc) #type ":" #ttl ":" opts ":" vc " Linux OpenWrt Backfire (10.03) "
#define WRT1 WRT(1, 64, "53-61-60-50-57-55-255", "1-3-6-12-15-17-28-42:udhcp 1.15.3") "0;"
#define WRT3 WRT(3, 64, "53-61-60-50-54-55-255", "1-3-6-12-15-17-28-42:udhcp 1.15.3") "0;"

static void test_dhcp(void)
{
    static const struct { const char *name, *nets; int found; } home[] = {
        { "dhcp",               "0.0.0.0/0",     1 },
        { "dhcp, home net",     "10.0.0.0/16",   1 },
        { "dhcp, other nets",   "10.1.0.0/16",   0 },
        { "dhcp, only 0.0.0.0", "0.0.0.0/32",    0 },
    };
    size_t i;

    for (i = 0; i < sizeof(home) / sizeof(home[0]); i++) {
        nets = 0;
        parse_nets(home[i].nets, network);
        clear_asset_list();
        dhcp_seen[0] = '\0';
        /* Two clients at a time.  They wish for 99, and get 5 and 6. */
        openwrt(1, 1, 64, 0, 99);
        openwrt(1, 2, 64, 0, 99);
        CHECK(dhcp_seen[0] == '\0', "dhcp, no address yet");
        openwrt(3, 1, 64, 0, 5);
        CHECK(strcmp(dhcp_seen, home[i].found ? "5 " WRT1 "5 " WRT3 : "") == 0, home[i].name);
        CHECK(asset_known(0x0a000005) == home[i].found, home[i].name);
        CHECK(!asset_known(0) && !asset_known(0x0a000063), home[i].name);
        dhcp_seen[0] = '\0';
        openwrt(3, 2, 64, 0, 6);
        CHECK(strcmp(dhcp_seen, home[i].found ? "6 " WRT1 "6 " WRT3 : "") == 0, home[i].name);
        /* The next lease of a known client is not news. */
        dhcp_seen[0] = '\0';
        openwrt(1, 1, 64, 0, 5);
        openwrt(3, 1, 64, 0, 5);
        CHECK(dhcp_seen[0] == '\0', "dhcp, again");
        /* Once it has the address it sends from there, and may be routed. */
        openwrt(7, 1, 61, 5, 0);
        CHECK(strcmp(dhcp_seen, home[i].found ? "5 " WRT(7, 61, "53-61-54-255", ".:.") "3;" : "") == 0,
              home[i].name);
    }
    nets = 0;
    parse_nets(HOME, network);
}

#define NEW(type, ttl, opts, vc) #type ":" #ttl ":" opts ":1-3-6-12-15-17-28-42:" vc " unknown unknown "
#define NEW1(ttl, vc) NEW(1, ttl, "53-61-60-50-57-55-255", vc) "0;"
#define NEW3(ttl, vc) NEW(3, ttl, "53-61-60-50-54-55-255", vc) "0;"

static void test_dhcp_unknown(void)
{
    frame syn;
    char v[16];
    int i, n;

    clear_asset_list();
    dhcp_seen[0] = '\0';
    vendor = "new:1,[2]\n";
    openwrt(1, 1, 64, 0, 99);
    CHECK(dhcp_seen[0] == '\0', "unknown dhcp, no address yet");
    openwrt(3, 1, 64, 0, 5);
    CHECK(strcmp(dhcp_seen, "5 " NEW1(64, "new%3A1%2C%5B2%5D%0A")
                            "5 " NEW3(64, "new%3A1%2C%5B2%5D%0A")) == 0, "unknown dhcp");
    dhcp_seen[0] = '\0';
    openwrt(1, 1, 64, 0, 5);
    openwrt(3, 1, 64, 0, 5);
    CHECK(dhcp_seen[0] == '\0', "unknown dhcp, again");

    /* Another device gets the address.  This one starts at a TTL of 16. */
    vendor = "other";
    openwrt(3, 2, 16, 0, 5);
    CHECK(strcmp(dhcp_seen, "5 " NEW3(16, "other")) == 0, "unknown dhcp, next device");

    /* One that never sends the same thing twice is cut off, for that host. */
    clear_asset_list();
    syn = eth(ip4(tcp(NONE, 30300, 80, 0x02, SYNOPTS, 20), 6, 5, 1), 0x0800);
    seen[0] = '\0';
    feed(&syn, syn.n);
    CHECK(strstr(seen, "os;"), "unknown syn");      /* does not count */
    vendor = "udhcp 1.15.3";                        /* nor does a known one */
    dhcp_seen[0] = '\0';
    openwrt(1, 1, 64, 5, 0);
    CHECK(strcmp(dhcp_seen, "5 " WRT1) == 0, "known dhcp");
    vendor = v;
    for (i = n = 0; i < 500; i++) {
        snprintf(v, sizeof(v), "v%d", i);
        dhcp_seen[0] = '\0';
        openwrt(3, 1, 64, 0, 5);
        n += dhcp_seen[0] != '\0';
    }
    CHECK(n == 64, "unknown dhcp, limit");
    openwrt(3, 1, 64, 0, 6);
    CHECK(strncmp(dhcp_seen, "6 3:64:", 7) == 0, "unknown dhcp, limit is per host");
    dhcp_seen[0] = '\0';
    vendor = "udhcp 1.15.3";
    openwrt(3, 1, 64, 0, 5);
    CHECK(strcmp(dhcp_seen, "5 " WRT3) == 0, "unknown dhcp, limit is not for matches");
}

/* A signature that starts at a TTL of 16 is not 16 hops away. */
static void test_dhcp_ttl(void)
{
    static const struct { uint8_t sig, ttl; int distance; } t[] = {
        { 16, 16, 0 }, { 16, 14, 2 }, { 16, 64, 0 }, { 64, 64, 0 }, { 64, 60, 4 },
        { 128, 128, 0 }, { 128, 125, 3 }, { 255, 250, 5 }, { 64, 128, 0 },
    };
    dhcp_fp_entry *s = config.sig_dhcp[DHCP_SIGHASH(7, 4) % config.sig_hashsize];
    uint8_t was;
    char want[16];
    size_t i;

    while (s && (s->optcnt != 4 || memcmp(s->opt, "\x35\x3d\x36\xff", 4))) s = s->next;
    if (s == NULL) {
        CHECK(0, "signature for the dhcp test");
        return;
    }
    was = s->ttl;
    for (i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
        s->ttl = t[i].sig;
        clear_asset_list();
        dhcp_seen[0] = '\0';
        openwrt(7, 1, t[i].ttl, 5, 0);
        snprintf(want, sizeof(want), " %d;", t[i].distance);
        CHECK(strstr(dhcp_seen, want), "dhcp distance");
    }
    s->ttl = was;
}

static void test_arp(void)
{
    static const struct { const char *name; int at, value; } bad[] = {
        { "arp request", 7, 1 }, { "arp hardware length", 4, 8 },
        { "arp protocol length", 5, 16 }, { "arp foreign", 14, 11 },
    };
    size_t i, cap;
    frame f = eth(arp(200), 0x0806);

    seen[0] = '\0';
    for (cap = 0; cap < f.n; cap++)
        feed(&f, cap);
    CHECK(seen[0] == '\0', "arp cut off");
    feed(&f, f.n);
    CHECK(strcmp(seen, "arp:0a0000c8-a1c8;") == 0, "arp");

    seen[0] = '\0';
    f = vlan(arp(201), 0x0806);
    feed(&f, f.n);
    CHECK(strcmp(seen, "arp:0a0000c9-a1c9;") == 0, "arp vlan");

    seen[0] = '\0';
    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        f = arp(210 + i);
        f.b[bad[i].at] = bad[i].value;
        f = eth(f, 0x0806);
        feed(&f, f.n);
        CHECK(seen[0] == '\0', bad[i].name);
    }
}

/* The networks go right up to the guard page, like the frames. */
static fmask *home_nets(const char *s)
{
    fmask *n = (fmask *)(area + AREA) - MAX_NETS;
    memset(n, 0, MAX_NETS * sizeof(*n));
    nets = 0;
    parse_nets(s, n);
    return n;
}

static void test_nets(void)
{
    static const char *bad[] = {
        "/33", "/4294967295", "/-1", "/", "/x", "/255.255.0.300",
    }, *bad6[] = {
        "/129", "/1000", "/-1", "/", "/x", "/ffff::fffff",
    };
    char s[4096];
    size_t i, len;
    fmask *n;

    for (i = len = 0; i < MAX_NETS + 10; i++) {
        len += snprintf(s + len, sizeof(s) - len, "%s10.%zu.0.0/16", i ? "," : "", i);
        if (i + 1 >= MAX_NETS - 1) {
            n = home_nets(s);
            CHECK((size_t)nets == (i + 1 < MAX_NETS ? i + 1 : MAX_NETS), "number of nets");
            CHECK(ntohl(IP4ADDR(&n[nets - 1].addr)) == 0x0a000000u + ((nets - 1) << 16), "last net");
        }
    }

    n = home_nets("10.0.0.0/8 ,10.0.0.0/255.128.0.0 ,10.0.0.1/ 32,0.0.0.0/0\r");
    CHECK(nets == 4, "ipv4 masks");
    CHECK(ntohl(IP4ADDR(&n[0].mask)) == 0xff000000, "/8");
    CHECK(ntohl(IP4ADDR(&n[1].mask)) == 0xff800000, "/255.128.0.0");
    CHECK(ntohl(IP4ADDR(&n[2].mask)) == 0xffffffff, "/32");
    CHECK(IP4ADDR(&n[3].mask) == 0, "/0");
    n = home_nets("fd00::1/128 ,fd00::/ffff:ffff:ffff:ffff:: ,::/0\r");
    CHECK(nets == 3, "ipv6 masks");
    CHECK(ntohl(IP6ADDR1(&n[1].mask)) == 0xffffffff && IP6ADDR2(&n[1].mask) == 0, "/ffff:ffff:ffff:ffff::");

    /* Parsing stops at a bad one, and keeps those before it. */
    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        snprintf(s, sizeof(s), "10.0.0.0/8,10.0.0.0%s,10.0.0.0/8", bad[i]);
        home_nets(s);
        CHECK(nets == 1, bad[i]);
        snprintf(s, sizeof(s), "10.0.0.0/8,fd00::%s,10.0.0.0/8", bad6[i]);
        home_nets(s);
        CHECK(nets == 1, bad6[i]);
    }
    parse_nets(HOME, network);
}

/* Is a packet from this address taken to be from one of our networks? */
static int ours(int af, const uint8_t *src)
{
    int rc;
    frame f = udp(NONE, 1, 2);
    if (af == AF_INET) {
        f = eth(ip4(f, 17, 1, 2), 0x0800);
        memcpy(f.b + 14 + 12, src, 4);
    } else {
        f = eth(ip6(f, 17, 1, 2), 0x86dd);
        memcpy(f.b + 14 + 8, src, 16);
    }
    return prep(&f, f.n, &rc).our;
}

/*
 * For every prefix length: a network, given by some address in it, has that
 * address, and one that differs in a single bit if and only if that bit comes
 * after the prefix.
 */
static void test_home(int af, const uint8_t *addr)
{
    const int bits = af == AF_INET ? 32 : 128;
    char s[2 * INET6_ADDRSTRLEN], a[INET6_ADDRSTRLEN], m[INET6_ADDRSTRLEN], name[64];
    uint8_t mask[16], x[16];
    int len, bit, form;

    inet_ntop(af, addr, a, sizeof(a));
    for (len = 0; len <= bits; len++)
        for (form = 0; form < 2; form++) {
            memset(mask, 0, sizeof(mask));
            for (bit = 0; bit < len; bit++)
                mask[bit / 8] |= 0x80 >> bit % 8;
            inet_ntop(af, mask, m, sizeof(m));
            if (form)
                snprintf(s, sizeof(s), "%s/%s", a, m);
            else
                snprintf(s, sizeof(s), "%s/%d", a, len);
            nets = 0;
            parse_nets(s, network);
            CHECK(nets == 1 && ours(af, addr), s);
            for (bit = 0; bit < bits; bit++) {
                memcpy(x, addr, bits / 8);
                x[bit / 8] ^= 0x80 >> bit % 8;
                snprintf(name, sizeof(name), "/%d%s, bit %d", len, form ? " as mask" : "", bit);
                CHECK(ours(af, x) == (bit >= len), name);
            }
        }
}

static void test_filter(void)
{
    static const uint8_t a4[4] = { 172, 21, 254, 137 }, b4[4] = { 192, 168, 0, 1 },
        a6[16] = { 0x20, 1, 0xd, 0xb8, 0x85, 0xa3, 0x13, 0x37, 0x8a, 0x2e, 3, 0x70, 0x73, 0x34, 0xc, 0xa7 },
        b6[16] = { 0xfd, 0, 0, 1, 0, 2, [15] = 1 },
        c6[16] = { 0xfd, 0, 0, 1, 0, 3, [15] = 1 };

    test_home(AF_INET, a4);
    test_home(AF_INET6, a6);

    /* Any one of several networks will do, but only one of the same kind. */
    parse_nets("10.0.0.0/8,fd00:1:1::/48,192.168.0.0/16,fd00:1:2::/48", network);
    CHECK(ours(AF_INET, b4) && !ours(AF_INET, a4), "one of several");
    CHECK(ours(AF_INET6, b6) && !ours(AF_INET6, c6) && !ours(AF_INET6, a6), "one of several, ipv6");
    nets = 0;
    parse_nets("0.0.0.0/0", network);
    CHECK(ours(AF_INET, a4) && !ours(AF_INET6, a6), "all of ipv4 only");
    nets = 0;
    parse_nets("::/0", network);
    CHECK(!ours(AF_INET, a4) && ours(AF_INET6, a6), "all of ipv6 only");
    parse_nets(HOME, network);
}

/* ---- both sides of a conversation -------------------------------------- */

#define GET "GET / HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: Wget/1.21\r\n\r\n"
#define REPLY "HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nContent-Length: 2\r\n\r\nok"

/* Hosts 1 (client) and 2 (server), on a new connection each time. */
static int talk_port = 40000;

static connection *say(int v6, frame f, int proto, int src, int dst)
{
    struct pcap_pkthdr h;
    packetinfo pi;
    int rc;

    f = v6 ? eth(ip6(f, proto, src, dst), 0x86dd) : eth(ip4(f, proto, src, dst), 0x0800);
    feed(&f, f.n);
    /* The connection, looked up like the packet just did */
    memset(&pi, 0, sizeof(pi));
    pi.packet = capture(&f, f.n, &h);
    pi.pheader = &h;
    set_pkt_end_ptr(&pi);
    prepare_eth(&pi);
    rc = v6 ? prepare_ip6(&pi) : prepare_ip4(&pi);
    CHECK(rc == 0, "say");
    pi.proto = proto;
    pi.s_port = *(const uint16_t *)(f.b + 14 + (v6 ? 40 : 20));
    pi.d_port = *(const uint16_t *)(f.b + 14 + (v6 ? 40 : 20) + 2);
    pi.tcph = NULL;
    cx_track(&pi);
    return pi.cxt;
}

/* An HTTP request and its answer.  Returns the connection. */
static connection *web(int v6, int with_syn)
{
    int port = ++talk_port;
    connection *c;

    seen[0] = dpi_seen[0] = '\0';
    if (with_syn)
        say(v6, tcp(NONE, port, 80, 0x02, SYNOPTS, 20), 6, 1, 2);
    c = say(v6, tcp(NONE, 80, port, 0x12, SYNOPTS, 20), 6, 2, 1);
    CHECK(ntohs(c->s_port) == port && ntohs(c->d_port) == 80, "the client comes first");
    say(v6, tcp(NONE, port, 80, 0x10, "", 0), 6, 1, 2);
    say(v6, tcp(data(GET, sizeof(GET) - 1), port, 80, 0x18, "", 0), 6, 1, 2);
    return say(v6, tcp(data(REPLY, sizeof(REPLY) - 1), 80, port, 0x18, "", 0), 6, 2, 1);
}

#ifdef HAVE_NDPI
#define KEXINIT "\0\0\0\x5c\6\x14" "0123456789abcdef" \
    "\0\0\0\4aaaa" "\0\0\0\4bbbb" "\0\0\0\4cccc" "\0\0\0\4cccc" "\0\0\0\4dddd" \
    "\0\0\0\4dddd" "\0\0\0\4none" "\0\0\0\4none" "\0\0\0\0" "\0\0\0\0" "\0" "\0\0\0\0" "\0\0\0\0\0\0"

/* An SSH handshake.  Either side may send its version first, and the server may
 * do so in the first packet we see. */
enum { CLIENT_FIRST, SERVER_FIRST, SERVER_IN_SYNACK, SSH_ORDERS };

static void ssh(int v6, int order)
{
    static const char ver[2][24] = { "SSH-2.0-client_1\r\n", "SSH-2.0-server_2\r\n" };
    int port = ++talk_port, i = 0, srv;

    dpi_seen[0] = '\0';
    if (order == SERVER_IN_SYNACK) {
        say(v6, tcp(data(ver[1], 18), 22, port, 0x12, SYNOPTS, 20), 6, 2, 1);
        i = 1;
    } else {
        say(v6, tcp(NONE, port, 22, 0x02, SYNOPTS, 20), 6, 1, 2);
        say(v6, tcp(NONE, 22, port, 0x12, SYNOPTS, 20), 6, 2, 1);
        say(v6, tcp(NONE, port, 22, 0x10, "", 0), 6, 1, 2);
    }
    for (; i < 4; i++) {
        frame f;
        srv = (i ^ (order != CLIENT_FIRST)) & 1;
        f = i < 2 ? data(ver[srv], 18) : data(KEXINIT, sizeof(KEXINIT) - 1);
        say(v6, srv ? tcp(f, 22, port, 0x18, "", 0) : tcp(f, port, 22, 0x18, "", 0), 6, 1 + srv, 2 - srv);
    }
}
#endif

static void test_sides(void)
{
    static const struct { const char *name, *nets; int cli, srv; } home[] = {
        { "both at home",   "10.0.0.0/8,fd00::/8",      1, 1 },
        { "client at home", "10.0.0.1/32,fd00::1/128",  1, 0 },
        { "server at home", "10.0.0.2/32,fd00::2/128",  0, 1 },
        { "none at home",   "10.0.0.3/32,fd00::3/128",  0, 0 },
    };
    size_t i;
    int v6, syn;
    connection *c;

    for (i = 0; i < sizeof(home) / sizeof(home[0]); i++)
        for (v6 = 0; v6 < 2; v6++)
            for (syn = 0; syn < 2; syn++) {
                nets = 0;
                parse_nets(home[i].nets, network);
                clear_asset_list();
                c = web(v6, syn);
                /* What is said about a host needs that host to be ours... */
                CHECK(!strstr(seen, "Wget") == !home[i].cli, home[i].name);
                CHECK(!strstr(seen, "nginx") == !home[i].srv, home[i].name);
#ifdef HAVE_NDPI
                /* ...and about a conversation, either one. */
                if (home[i].cli || home[i].srv) {
                    char want[128];
                    snprintf(want, sizeof(want), "%d>80 HTTP www.example.com nginx/1.24.0 - -", talk_port);
                    CHECK(strcmp(dpi_seen, want) == 0, home[i].name);
                } else {
                    CHECK(dpi_seen[0] == '\0' && c->ndpi_flow == NULL, home[i].name);
                }
#else
                (void)c;
#endif
            }

#ifdef HAVE_NDPI
    /* The same for UDP, and for a server that speaks first */
    for (i = 0; i < sizeof(home) / sizeof(home[0]); i++)
        for (v6 = 0; v6 < 2; v6++) {
#define NAME "\3www\7example\3com\0\0\1\0\1"
            static const char q[] = "\x12\x34\1\0\0\1\0\0\0\0\0\0" NAME,
                a[] = "\x12\x34\x81\x80\0\1\0\1\0\0\0\0" NAME "\xc0\x0c\0\1\0\1\0\0\0\x3c\0\4\xc0\0\2\1";
            int port = ++talk_port, order, some = home[i].cli || home[i].srv;
            nets = 0;
            parse_nets(home[i].nets, network);
            dpi_seen[0] = '\0';
            say(v6, udp(data(q, sizeof(q) - 1), port, 53), 17, 1, 2);
            c = say(v6, udp(data(a, sizeof(a) - 1), 53, port), 17, 2, 1);
            CHECK(!strstr(dpi_seen, "DNS www.example.com") == !some, home[i].name);
            CHECK((c->ndpi_flow != NULL) == some, home[i].name);
            for (order = 0; order < SSH_ORDERS; order++) {
                ssh(v6, order);
                CHECK(!strstr(dpi_seen, " SSH - - SSH-2.0-client_1 SSH-2.0-server_2") == !some, home[i].name);
            }
        }
#endif
    nets = 0;
    parse_nets(HOME, network);
}

static size_t samples(frame *out)
{
    static uint8_t dhcp[260] = { 1, 1, 6 };
    frame q = data(dns, sizeof(dns) - 1);
    size_t n = 0, i;

    memcpy(dhcp + 236, "\x63\x82\x53\x63\x35\1\1\x37\3\1\3\6\x0c\2hi\xff", 17);
    out[n++] = eth(ip4(tcp(NONE, 30000, 80, 0x02, SYNOPTS, 20), 6, 1, 2), 0x0800);
    out[n++] = eth(ip4(tcp(SSHD, 22, 30001, 0x18, "\1\1\x08\x0a\0\0\0\1\0\0\0\1", 12), 6, 2, 1), 0x0800);
    out[n++] = eth(ip6(tcp(SSHD, 22, 30002, 0x18, "\1\1\x08\x0a\0\0\0\1\0\0\0\1", 12), 6, 2, 1), 0x86dd);
    out[n++] = eth(ip4(udp(q, 53, 30003), 17, 2, 1), 0x0800);
    out[n++] = eth(ip6(udp(q, 53, 30004), 17, 2, 1), 0x86dd);
    out[n++] = vlan(ip4(udp(q, 53, 30005), 17, 2, 1), 0x0800);
    out[n++] = eth(ip4(udp(data(dhcp, 253), 68, 67), 17, 1, 2), 0x0800);
    out[n++] = eth(ip4(data("\x08\0\0\0\0\1\0\1abcdefgh", 16), 1, 1, 2), 0x0800);
    out[n++] = eth(ip6(data("\x80\0\0\0\0\1\0\1abcdefgh", 16), 58, 1, 2), 0x86dd);
    out[n++] = eth(arp(1), 0x0806);
    for (i = 0; i < N_TUNNELS; i++)
        out[n++] = tunnels[i].wrap(tcp(SSHD, 22, 30100 + i, 0x18, "", 0), 2, 1);
    return n;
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

static void test_overreads(void)
{
    static frame s[16 + N_TUNNELS];
    size_t count = samples(s), i, cap;
    int it, k;

    /* Every sample, cut off at every length. */
    for (i = 0; i < count; i++)
        for (cap = 0; cap <= s[i].n; cap++) {
            feed(&s[i], cap);
            feed(&s[i], cap);   /* again, now as a known connection */
        }

    /* Damaged headers, whole and cut off. */
    for (it = 0; it < 60000; it++) {
        frame f = s[rnd() % count];
        size_t span = f.n - 14 < 80 ? f.n - 14 : 80;
        for (k = rnd() % 4; k >= 0; k--)
            f.b[14 + rnd() % span] = (rnd() & 1) ? rnd() : (rnd() & 1) ? 0xff : 0;
        feed(&f, (rnd() & 1) ? f.n : rnd() % (f.n + 1));
    }
}

static void init_prads(void)
{
    static char tcps[] = PRADS_ETC "tcp-service.sig";
    static char tcpc[] = PRADS_ETC "tcp-clients.sig";
    static char udps[] = PRADS_ETC "udp-service.sig";

    set_default_config_options(&config);
    config.ctf |= CO_ACK | CO_ICMP | CO_UDP | CO_DHCP;
    config.cof |= CS_ARP;
    parse_nets(HOME, network);
    if (load_servicefp_file(tcps, &config.sig_serv_tcp, 0) ||
        load_servicefp_file(tcpc, &config.sig_client_tcp, 0) ||
        load_servicefp_file(udps, &config.sig_serv_udp, 0) ||
        load_dhcp_sigs(PRADS_ETC "dhcp.fp", &config.sig_dhcp, config.sig_hashsize)) {
        fprintf(stderr, "cannot load signatures from " PRADS_ETC "\n");
        exit(2);
    }
    config.hs_serv_tcp = hs_sigdb_compile(config.sig_serv_tcp, "serv_tcp");
    config.hs_client_tcp = hs_sigdb_compile(config.sig_client_tcp, "client_tcp");
    config.hs_serv_udp = hs_sigdb_compile(config.sig_serv_udp, "serv_udp");
#ifdef HAVE_NDPI
    if (ndpi_engine_init(&config) != 0) {
        fprintf(stderr, "cannot initialize nDPI\n");
        exit(2);
    }
#endif
    log_output[0] = &recorder;
    n_outputs = 1;
}

int main(void)
{
    alarm(120);                 /* a hang must fail the test */
    setup_area();
    /* The fingerprinters print each match */
    if (freopen("/dev/null", "w", stdout) == NULL) return 2;
    init_prads();
    test_lengths();
    test_detection();
    test_fragments();
    test_no_address();
    test_dhcp();
    test_dhcp_unknown();
    test_dhcp_ttl();
    test_arp();
    test_nets();
    test_filter();
    test_sides();
    test_overreads();
    if (failures) {
        fprintf(stderr, "%d packet check(s) failed\n", failures);
        return 1;
    }
    fprintf(stderr, "packet: all checks passed\n");
    return 0;
}
