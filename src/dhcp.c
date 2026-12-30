#include "prads.h"
#include "config.h"
#include "sys_func.h"
#include "dhcp.h"

extern globalconfig config;

static int parse_dhcp_sig_opts(dhcp_fp_entry *sig, char* p);
static int parse_dhcp_sig_optreq(dhcp_fp_entry *sig, char* p);
static dhcp_fp_entry *alloc_dhcp_sig(dhcp_fp_entry *e);
static void free_dhcp_sigs(dhcp_fp_entry *e);

static const unsigned char vendcookie[] = { 99, 130, 83, 99 };
#define BOOTP_COOKIE_SIZE 4
#define PKT_MAXPAY 16

void print_dhcp_header(dhcp_header *dhcph)
{
    plog("OP:%d\n",dhcph->op);
    plog("HTYPE:%d\n",dhcph->htype);
    plog("HLEN:%d\n",dhcph->hlen);
    plog("HOPS:%d\n",dhcph->hops);
    plog("XID:%d\n",dhcph->xid);
    plog("SECS:%d\n",dhcph->secs);
    plog("FLAGS:%d\n",dhcph->flags);

    char dest[INET_ADDRSTRLEN];
    inet_ntop(AF_INET,&(dhcph->ciaddr),dest,INET_ADDRSTRLEN + 1);
    plog("CIP:%s\n",dest);
    inet_ntop(AF_INET,&(dhcph->yiaddr),dest,INET_ADDRSTRLEN + 1);
    plog("YIP:%s\n",dest);
    inet_ntop(AF_INET,&(dhcph->siaddr),dest,INET_ADDRSTRLEN + 1);
    plog("SIP:%s\n",dest);
    inet_ntop(AF_INET,&(dhcph->giaddr),dest,INET_ADDRSTRLEN + 1);
    plog("GIP:%s\n",dest);
    plog("CHADDR:");
    uint8_t i;
    for(i = 0; i < 6; i++){
        printf("%02hhx", dhcph->chaddr[i]);
        if (i != dhcph->hlen-1)
            printf(":");
    }
    plog("\n");
    plog("SNAME:%s\n",dhcph->sname);
    plog("FILE:%s\n",dhcph->file);
}


int dhcp_parse(const uint8_t *payload, size_t len, dhcp_fp_entry *fp)
{
    const uint8_t *p, *end;

    if (len < sizeof(dhcp_header) + BOOTP_COOKIE_SIZE)
        return -1;
    if (memcmp(payload + sizeof(dhcp_header), vendcookie, BOOTP_COOKIE_SIZE) != 0)
        return -1;

    p   = payload + sizeof(dhcp_header) + BOOTP_COOKIE_SIZE;
    end = payload + len;

    while (p < end && fp->optcnt < MAXDHCPOPTS) {
        uint8_t opt = *p++;

        /* PAD and END are a lone tag byte, with no length (RFC 2132, 3.1-3.2) */
        if (opt == DHCP_OPTION_PAD)
            continue;
        if (opt == DHCP_OPTION_END) {
            fp->opt[fp->optcnt++] = opt;
            break;
        }

        /* Everything else is tag, length, data.  Stop at a truncated one. */
        if (p == end)
            break;
        uint8_t optsize = *p++;
        if (optsize > end - p)
            break;

        fp->opt[fp->optcnt++] = opt;

        switch (opt) {
            case DHCP_OPTION_REQADDR: /* 50 */
                if (optsize == sizeof(fp->reqaddr))
                    memcpy(&fp->reqaddr, p, optsize);
                break;
            case DHCP_OPTION_TYPE: /* 53 */
                if (optsize == 1)
                    fp->type = *p;
                break;
            case DHCP_OPTION_OPTIONREQ: /* 55 */
                /* optsize <= 255 == sizeof(fp->optreq) */
                memcpy(fp->optreq, p, optsize);
                fp->optreqcnt = optsize;
                break;
            case DHCP_OPTION_CLASS_IDENTIFIER: /* 60 */
                if (optsize > 0) {
                    char *vc = calloc(1, optsize + 1);
                    if (vc != NULL) {
                        memcpy(vc, p, optsize);
                        free(fp->vc); /* the option may be repeated */
                        fp->vc = vc;
                    }
                }
                break;
            default:
                break;
        }

        p += optsize;
    }

    return 0;
}

/* The address of the client, or 0 if it does not have one yet. */
static uint32_t client_addr(const packetinfo *pi, const dhcp_header *h,
                            const dhcp_fp_entry *fp)
{
    uint32_t addr = pi->ip4->ip_src;
    uint8_t first;

    if (addr == 0)
        addr = h->ciaddr;
    /* In a REQUEST this is what a server has offered, or what the client had
     * before.  In a DISCOVER it is a wish, and in a DECLINE it is refused. */
    if (addr == 0 && fp->type == DHCP_TYPE_REQUEST)
        addr = fp->reqaddr;

    /* Nothing that a host could not have */
    memcpy(&first, &addr, 1);
    return first == 0 || first == 127 || first >= 224 ? 0 : addr;
}

static void append_opts(bstring s, const uint8_t *opt, int n)
{
    int i;

    for (i = 0; i < n; i++)
        bformata(s, "%s%u", i ? "-" : "", opt[i]);
    if (n == 0)
        bconchar(s, '.');
}

/* The fingerprint in the format of dhcp.fp, but without anything that has a
 * meaning in the log.  There are dashes instead of commas between options, and
 * the vendor string can hold any bytes the client likes, so that is escaped. */
static bstring gen_fp_dhcp(const dhcp_fp_entry *fp)
{
    bstring s = bformat("%u:%u:", fp->type, fp->ttl);
    const char *c = fp->vc;

    append_opts(s, fp->opt, fp->optcnt);
    bconchar(s, ':');
    append_opts(s, fp->optreq, fp->optreqcnt);
    bconchar(s, ':');
    if (c == NULL || *c == '\0')
        bconchar(s, '.');
    else for (; *c; c++) {
        if (*c < 0x20 || *c >= 0x7f || strchr(",:[]\"%", *c))
            bformata(s, "%%%02X", (uint8_t)*c);
        else
            bconchar(s, *c);
    }
    return s;
}

/* Fingerprints of clients without an address, until we learn it.  A newer one
 * replaces an older one in the same slot, so this never grows. */
#define DHCP_PENDING 256
static struct pending {
    dhcp_match match;               /* .fp is NULL if the slot is free */
    uint32_t xid;
    char chaddr[16];
} pending[DHCP_PENDING];

static struct pending *pending_slot(const dhcp_header *h)
{
    uint32_t hash = h->xid;
    size_t i;

    for (i = 0; i < sizeof(h->chaddr); i++)
        hash = hash * 31 + (uint8_t)h->chaddr[i];
    return &pending[(hash ^ hash >> 16) % DHCP_PENDING];
}

void dhcp_client_free(dhcp_client *client)
{
    while (client->n > 0)
        bdestroy(client->match[--client->n].fp);
}

dhcp_fp_entry *dhcp_fingerprint(packetinfo *pi, dhcp_client *client)
{
    dhcp_fp_entry dhcpfp = {0}; //guarantee it's empty this sig
    dhcp_fp_entry *match;
    dhcp_match this;
    dhcp_header h;
    struct pending *slot;

    memset(client, 0, sizeof(*client));

    /* Ports 68 -> 67 over IPv6 is not DHCP, and there is no ip4 header */
    if (pi->af != AF_INET || pi->ip4 == NULL)
        return NULL;

    if (pi->payload == NULL || pi->payload >= pi->end_ptr)
        return NULL;
    if (dhcp_parse(pi->payload, pi->end_ptr - pi->payload, &dhcpfp) != 0)
        return NULL;

    plog("Got DHCP packet:\n");
    dhcpfp.ttl = pi->ip4->ip_ttl;

    print_dhcp_sig(&dhcpfp);
    plog("\n");

    match = find_dhcp_match(&dhcpfp, pi);
    this.sig = match;
    this.fp = gen_fp_dhcp(&dhcpfp);
    this.ttl = dhcpfp.ttl;
    free(dhcpfp.vc);

    memcpy(&h, pi->payload, sizeof(h));
    slot = pending_slot(&h);
    client->addr = client_addr(pi, &h, &dhcpfp);
    if (client->addr == 0) {
        bdestroy(slot->match.fp);
        slot->match = this;
        slot->xid = h.xid;
        memcpy(slot->chaddr, h.chaddr, sizeof(h.chaddr));
        return match;
    }
    if (slot->match.fp != NULL && slot->xid == h.xid
        && memcmp(slot->chaddr, h.chaddr, sizeof(h.chaddr)) == 0) {
        client->match[client->n++] = slot->match;
        slot->match.fp = NULL;
    }
    client->match[client->n++] = this;
    return match;
}

dhcp_fp_entry *find_dhcp_match(dhcp_fp_entry *dhcpfp, packetinfo *pi)
{
    dhcp_fp_entry* p;
    uint32_t j;
    
    uint32_t index;

    /* No table if the signature file could not be loaded */
    if (config.sig_dhcp == NULL || config.sig_hashsize == 0)
        return NULL;

    index = (DHCP_SIGHASH(dhcpfp->type, dhcpfp->optcnt) % config.sig_hashsize);

    p = config.sig_dhcp[index];
    while (p) {
        /* Cheap and specific checks first... */
        if (dhcpfp->type ^ p->type) { p = p->next; continue; }
        if (dhcpfp->optcnt ^ p->optcnt) { p = p->next; continue; }
        if (dhcpfp->optreqcnt ^ p->optreqcnt) { p = p->next; continue; }

        /* Numbers agree. Let's check options 53 first */
        if (dhcpfp->optreqcnt != 0) {
            for (j=0;j<dhcpfp->optreqcnt;j++){
                if (p->optreq[j] ^ dhcpfp->optreq[j]) goto continue_search;
            }
        }

        /* Let's check options */
        if (dhcpfp->optcnt != 0) {
            for (j=0;j<dhcpfp->optcnt;j++){
                if (p->opt[j] ^ dhcpfp->opt[j]) goto continue_search;
            }
        }

        /* Numbers agree. Lets match Vendor Code */
        if (p->vc != NULL && dhcpfp->vc != NULL) {
            if (strcmp(p->vc, dhcpfp->vc) == 0) {
                /* Huston - we have a match */
                plog("[*] We have a match (");
                print_dhcp_sig(p);
                plog(")\n");
                //plog("OS: %s\n",p->os);
                //plog("DESC: %s\n",p->desc);
                break;
            }
        } else {
            /* Huston - we have a match */
            plog("[*] We have a match (");
            print_dhcp_sig(p);
            plog(")\n");
            //plog("OS: %s, ",p->os);
            //plog("DESC: %s)\n",p->desc);
            break;
        }

continue_search:
        p = p->next;
    }
    return p;
}

void print_data(const uint8_t* data, uint16_t dlen) {
  uint8_t  tbuf[PKT_MAXPAY+2];
  uint8_t* t = tbuf;
  uint8_t  i;
  uint8_t  max = dlen > PKT_MAXPAY ? PKT_MAXPAY : dlen;

  if (!dlen) return;

  for (i=0;i<max;i++) {
    if (isprint(*data)) *(t++) = *data;
      else if (!*data)  *(t++) = '?';
      else *(t++) = '.';
    data++;
  }

  *t = 0;

  plog("%s",tbuf);
}

int load_dhcp_sigs(const char *file, dhcp_fp_entry **dhcpsp[], int hashsize)
{
    // sigp == dhcpsp
    dhcp_fp_entry **sig; // output
    uint32_t ln = 0;
    FILE *f = fopen(file, "r");
    char buf[MAXLINE];
    char *p;
    if (!f) {
        perror("failed to open file");
        return errno;
    }
    if(!dhcpsp){
        fclose(f);
        perror("need a pointer to fill");
        return -1;
    }
    if(!hashsize)
        hashsize = DHCP_SIG_HASHSIZE;
    if(*dhcpsp == NULL){
        *dhcpsp = calloc(hashsize, sizeof(dhcp_fp_entry*));
    }
    sig = *dhcpsp;

    while ((p = fgets(buf, sizeof(buf), f))) {
        uint32_t l;

        char opts[MAXLINE], optreq[MAXLINE], genre[MAXLINE], desc[MAXLINE];
        char vc[MAXLINE];
        char *gptr = genre;
        uint32_t t, type;
        dhcp_fp_entry asig = {0}; //guarantee it's empty this sig
        dhcp_fp_entry *e;

        ln++;

        /* Remove leading and trailing blanks */
        while (isspace(*p))
            p++;
        l = strlen(p);
        while (l && isspace(*(p + l - 1)))
            *(p + (l--) - 1) = 0;

        /* Skip empty lines and comments */
        if (!l)
            continue;
        if (*p == '#')
            continue;

        /* T4:64:1:60:M*,S,T,N,W7:.:Linux:2.6 (newer, 7) */
        /* 53-OPTION:TTL:ALL-OPTIONS:55-OPTIONS:60-OPTIONS:OS:OS Details */
        /* 1:128:53,116,61,12,60,55,43:1,15,3,6,44,46,47,31,33,121,249,43:MSFT 5.0:Windows:Windows XP SP3 */
        if (sscanf
            (p, "%d:%d:%[^:]:%[^:]:%[^:]:%[^:]:%[^:]",
            &type, &t, opts, optreq, vc, genre, desc) != 7)
            fatal("Syntax error in config line %d.\n", ln);

        gptr = genre;

        asig.type = type;
        asig.ttl = t;
        asig.os = strdup(gptr);
        asig.desc = strdup(desc);
        asig.vc = strdup(vc);
        asig.line = ln;

        parse_dhcp_sig_opts(&asig, opts);
        parse_dhcp_sig_optreq(&asig, optreq);

        uint32_t index = (DHCP_SIGHASH(asig.type, asig.optcnt) % hashsize);
        e = sig[index];
 
        if (!e) {
            sig[index] = alloc_dhcp_sig(&asig);
        } else {
            int cc = 0;
            // collision!
            while (e->next){
                e = e->next;
                cc++;
            }
            /*
            fprintf(stderr, "hash collision: %s\n", p);
            */
            e->next = alloc_dhcp_sig(&asig);
        }
    }

    fclose(f);
#ifdef DUMP_SIG_HASH
    {
        int i;
        for (i = 0; i < sigcnt; i++) {
            print_dhcp_sig(&sig[i]);
        }
    }
#endif
#ifdef DEBUG_HASH
    {
        int i;
        dhcp_fp_entry *p;
        printf("DHCP hash table layout: ");
        for (i = 0; i < hashsize; i++) {
            int z = 0;
            p = sig[i];
            while (p) {
                p = p->next;
                z++;
            }
            printf("%d ", z);
        }
        putchar('\n');
    }
#endif                          /* DEBUG_HASH */

//    if (check_collide)
//        debug("[+] DHCP signature collision check successful.\n");

    return 0;
}

/* run through the hash, free entries, then free hash */
void unload_dhcp_sigs(dhcp_fp_entry **sigp, int size)
{
    int i = size;
    dhcp_fp_entry *e;
    while(i--){
        e = sigp[i];
        if (e)
            free_dhcp_sigs(e);
        sigp[i] = NULL; // clear
    }
    free(*sigp);
    *sigp = NULL;
}

/* alloc_sig return a newly allocated copy of *e */
static dhcp_fp_entry *alloc_dhcp_sig(dhcp_fp_entry *e)
{
    dhcp_fp_entry *n = calloc(1, sizeof(dhcp_fp_entry));
    *n = *e; // copy
    return n;
}

/* recursively free signatures */
static void free_dhcp_sigs(dhcp_fp_entry *e){
    if(e->next)
        free_dhcp_sigs(e->next);
    free(e);
}

void dump_dhcp_sigs(dhcp_fp_entry *mysig[], int max)
{
    int i;
    for (i = 0; i < max; i++){
        if (!mysig[i] || !mysig[i]->os)
            continue;
        print_dhcp_sig(mysig[i]);
    }
}

void print_dhcp_sig(dhcp_fp_entry * e)
{
    int32_t j;

    plog("[%d:%d:",e->type,e->ttl);
    for (j=0;j<e->optcnt;j++){
        plog("%d",e->opt[j]);
        if ((j+1) < (e->optcnt)) plog(",");
    }
    plog(":");
    for (j=0;j<e->optreqcnt;j++){
        plog("%d",e->optreq[j]);
        if ((j+1) < (e->optreqcnt)) plog(",");
    }
    if (e->optreqcnt==0) plog(".");
    plog(":");
    if (e->vc == NULL) {
        plog(".");
    } else {
        plog("%s",e->vc);
    }
    plog(":");
    if (e->os == NULL) {
        plog("unknown");
    } else {
       plog("%s",e->os);
    }
    plog(":");
    if (e->desc == NULL) {
        plog("unknown");
    } else {
       plog("%s",e->desc);
    }
    plog("]");
}
void print_dhcp_sigs(dhcp_fp_entry * e)
{
    print_dhcp_sig(e);
    if (e->next)
        print_dhcp_sigs(e->next);
}


/* parse the option field of the signature line */
static int parse_dhcp_sig_opts(dhcp_fp_entry *sig, char* p)
{
   uint8_t optcnt = 0;
   if (*p == '.')
        p++;

    while (*p) {

        if (!isdigit(*(p))) {
            fatal("Bogus DHCP value in line %d.\n", sig->line);
        } else {
            if (!isdigit(*(p+1))) {
               sig->opt[optcnt] = atoi(p);
            } else if (!isdigit(*(p+2))) {
               sig->opt[optcnt] = atoi(p);
               p++;
            } else if (!isdigit(*(p+3))) {
               sig->opt[optcnt] = atoi(p);
               p++;
               p++;
            }
        }

        if (++optcnt >= MAXDHCPOPTS)
            fatal
                ("Too many DHCP options specified in config line %d.\n",
                 sig->line);
        /*
         * Skip separators 
         */
        do {
            p++;
        } while (*p && !isdigit(*p));
    }
    sig->optcnt = optcnt;
    return 0;
}

/* parse the option field of the signature line */
static int parse_dhcp_sig_optreq(dhcp_fp_entry *sig, char* p)
{
   uint8_t optreqcnt = 0;

   if (*p == '.')
        p++;

    while (*p) {
        if (!isdigit(*(p))) {
            fatal("Bogus DHCP value in line %d.\n", sig->line);
        } else {
            if (!isdigit(*(p + 1))) {
               sig->optreq[optreqcnt] = atoi(p);
            } else if (!isdigit(*(p + 2))) {
               sig->optreq[optreqcnt] = atoi(p);
               p++;
            } else if (!isdigit(*(p + 3))) {
               sig->optreq[optreqcnt] = atoi(p);
               p++;
               p++;
            }
        }

        if (++optreqcnt >= MAXDHCPOPTS)
            fatal
                ("Too many DHCP request options specified in config line %d.\n",
                 sig->line);
        /*
         * Skip separators 
         */
        do {
            p++;
        } while (*p && !isdigit(*p));
    }
    sig->optreqcnt = optreqcnt;
    return 0;
}

