#ifdef HAVE_NDPI

#include <string.h>
#include <ndpi_api.h>

#include "common.h"
#include "prads.h"
#include "config.h"
#include "assets.h"
#include "ndpi_engine.h"
#include "sys_func.h"
#include "output-plugins/log.h"

extern globalconfig config;

#define NDPI_MAX_PKT_CHECK 20

/* ---- internal helpers -------------------------------------------------- */

/* Collect security-relevant nDPI risk flags (informational ones skipped). */
static void collect_risk_flags(dpi_asset *d, ndpi_risk risk)
{
    if (risk == 0)
        return;

    static const ndpi_risk_enum security_risks[] = {
        NDPI_TLS_SELFSIGNED_CERTIFICATE,
        NDPI_TLS_OBSOLETE_VERSION,
        NDPI_TLS_WEAK_CIPHER,
        NDPI_TLS_CERTIFICATE_EXPIRED,
        NDPI_TLS_CERTIFICATE_MISMATCH,
        NDPI_TLS_MISSING_SNI,
        NDPI_TLS_FATAL_ALERT,
        NDPI_TLS_CERTIFICATE_ABOUT_TO_EXPIRE,
        NDPI_SSH_OBSOLETE_CLIENT_VERSION_OR_CIPHER,
        NDPI_SSH_OBSOLETE_SERVER_VERSION_OR_CIPHER,
        NDPI_CLEAR_TEXT_CREDENTIALS,
        NDPI_KNOWN_PROTOCOL_ON_NON_STANDARD_PORT,
        NDPI_SUSPICIOUS_DGA_DOMAIN,
        NDPI_MALICIOUS_FINGERPRINT,
        NDPI_MALICIOUS_SHA1_CERTIFICATE,
        NDPI_MALWARE_HOST_CONTACTED,
        NDPI_POSSIBLE_EXPLOIT,
        NDPI_OBFUSCATED_TRAFFIC,
    };

    for (size_t i = 0; i < sizeof(security_risks)/sizeof(security_risks[0]); i++) {
        if (d->n_risks >= DPI_MAX_RISKS)
            break;
        if (risk & (1ULL << security_risks[i]))
            d->risks[d->n_risks++] = ndpi_risk2str(security_risks[i]);
    }
}

static void ndpi_engine_surface_result(struct _globalconfig *conf,
                                       packetinfo *pi,
                                       struct ndpi_flow_struct *flow,
                                       ndpi_protocol result)
{
    struct ndpi_detection_module_struct *mod =
        (struct ndpi_detection_module_struct *)conf->ndpi_module;

    u_int16_t master = result.proto.master_protocol;
    u_int16_t app    = result.proto.app_protocol;

    if (master == NDPI_PROTOCOL_UNKNOWN && app == NDPI_PROTOCOL_UNKNOWN)
        return;

    u_int16_t proto_id = (app != NDPI_PROTOCOL_UNKNOWN) ? app : master;
    char *name = ndpi_get_proto_name(mod, proto_id);
    if (!name || !name[0])
        return;

    /* Emit one structured record on the DPI stream.  Every field stays a
     * discrete value here -- no packing into a single string -- so hostnames,
     * user agents and certificate DNs keep their commas, colons and brackets
     * without colliding with any delimiter.
     *
     * The record is joined to the native asset log through the flow's
     * community ID, which log_dpi() reads off the connection. */
    dpi_asset d;
    char ver_buf[24];

    memset(&d, 0, sizeof(d));
    d.proto      = name;
    d.category   = ndpi_category_get_name(mod, result.category);
    d.confidence = ndpi_confidence_get_name(flow->confidence);
    d.role       = pi->sc;
    d.final      = (result.state >= NDPI_STATE_CLASSIFIED);

    int is_tls = (master == NDPI_PROTOCOL_TLS  || app == NDPI_PROTOCOL_TLS
               || master == NDPI_PROTOCOL_QUIC || app == NDPI_PROTOCOL_QUIC
               || master == NDPI_PROTOCOL_DTLS || app == NDPI_PROTOCOL_DTLS);
    int is_http = (master == NDPI_PROTOCOL_HTTP || app == NDPI_PROTOCOL_HTTP);
    int is_ssh  = (master == NDPI_PROTOCOL_SSH  || app == NDPI_PROTOCOL_SSH);

    /* Hostname (TLS SNI, HTTP Host, etc.) */
    if (flow->host_server_name[0])
        d.hostname = (const char *)flow->host_server_name;

    /* TLS / QUIC / DTLS metadata */
    if (is_tls) {
        if (flow->protos.tls_quic.ssl_version) {
            u_int8_t unknown = 0;
            ndpi_ssl_version2str(ver_buf, sizeof(ver_buf),
                                 flow->protos.tls_quic.ssl_version, &unknown);
            if (!unknown)
                d.tls_version = ver_buf;
        }

        if (flow->protos.tls_quic.ja4_client[0])
            d.ja4_client = flow->protos.tls_quic.ja4_client;
        if (flow->protos.tls_quic.ja3_server[0])
            d.ja3_server = flow->protos.tls_quic.ja3_server;

        if (flow->protos.tls_quic.negotiated_alpn != NULL
            && flow->protos.tls_quic.negotiated_alpn[0])
            d.alpn = flow->protos.tls_quic.negotiated_alpn;

        if (flow->protos.tls_quic.server_names != NULL
            && flow->protos.tls_quic.server_names[0])
            d.cert_subject = flow->protos.tls_quic.server_names;
        if (flow->protos.tls_quic.issuerDN != NULL
            && flow->protos.tls_quic.issuerDN[0])
            d.cert_issuer = flow->protos.tls_quic.issuerDN;

        if (flow->protos.tls_quic.server_unsafe_cipher == ndpi_cipher_weak)
            d.cipher_safety = "weak";
        else if (flow->protos.tls_quic.server_unsafe_cipher == ndpi_cipher_insecure)
            d.cipher_safety = "insecure";
    }

    /* SSH metadata */
    if (is_ssh) {
        if (flow->protos.ssh.client_signature[0])
            d.ssh_client = flow->protos.ssh.client_signature;
        if (flow->protos.ssh.server_signature[0])
            d.ssh_server = flow->protos.ssh.server_signature;
        if (flow->protos.ssh.hassh_client[0])
            d.hassh_client = flow->protos.ssh.hassh_client;
        if (flow->protos.ssh.hassh_server[0])
            d.hassh_server = flow->protos.ssh.hassh_server;
    }

    /* HTTP metadata */
    if (is_http) {
        if (flow->http.server != NULL && flow->http.server[0])
            d.http_server = flow->http.server;
        if (flow->http.user_agent != NULL && flow->http.user_agent[0])
            d.http_user_agent = flow->http.user_agent;
    }

    /* Kerberos metadata */
    if (master == NDPI_PROTOCOL_KERBEROS || app == NDPI_PROTOCOL_KERBEROS) {
        if (flow->protos.kerberos.domain[0])
            d.krb_domain = flow->protos.kerberos.domain;
        if (flow->protos.kerberos.hostname[0])
            d.krb_hostname = flow->protos.kerberos.hostname;
        if (flow->protos.kerberos.username[0])
            d.krb_username = flow->protos.kerberos.username;
    }

    collect_risk_flags(&d, flow->risk);

    log_dpi(&d, pi->cxt);
}

/* ---- public API -------------------------------------------------------- */

int ndpi_engine_init(struct _globalconfig *conf)
{
    struct ndpi_global_context *gctx = ndpi_global_init();
    /* gctx may be NULL on older nDPI — that's acceptable */

    struct ndpi_detection_module_struct *mod =
        ndpi_init_detection_module(gctx);
    if (mod == NULL) {
        if (gctx) ndpi_global_deinit(gctx);
        return -1;
    }

    /* Validate ABI compatibility -- a mismatch means the nDPI library was
     * built with a different struct layout than our headers.  Continuing
     * would cause heap buffer overflow on every flow allocation. */
    {
        u_int32_t lib_sz = ndpi_detection_get_sizeof_ndpi_flow_struct();
        u_int32_t hdr_sz = (u_int32_t)sizeof(struct ndpi_flow_struct);
        if (lib_sz != hdr_sz) {
            elog("[!] nDPI ABI mismatch: library ndpi_flow_struct = %u bytes, "
                 "header = %u bytes -- aborting DPI init\n", lib_sz, hdr_sz);
            ndpi_exit_detection_module(mod);
            if (gctx) ndpi_global_deinit(gctx);
            return -1;
        }
    }

    if (ndpi_finalize_initialization(mod) != 0) {
        ndpi_exit_detection_module(mod);
        if (gctx) ndpi_global_deinit(gctx);
        return -1;
    }

    conf->ndpi_module = mod;
    conf->ndpi_gctx   = gctx;

    olog("[*] nDPI %s initialized (%u bytes/flow)\n",
         ndpi_revision(),
         ndpi_detection_get_sizeof_ndpi_flow_struct());
    return 0;
}

void ndpi_engine_destroy(struct _globalconfig *conf)
{
    if (conf->ndpi_module) {
        ndpi_exit_detection_module(
            (struct ndpi_detection_module_struct *)conf->ndpi_module);
        conf->ndpi_module = NULL;
    }
    if (conf->ndpi_gctx) {
        ndpi_global_deinit(
            (struct ndpi_global_context *)conf->ndpi_gctx);
        conf->ndpi_gctx = NULL;
    }
}

void ndpi_engine_process_packet(struct _globalconfig *conf, packetinfo *pi)
{
    struct ndpi_detection_module_struct *mod =
        (struct ndpi_detection_module_struct *)conf->ndpi_module;
    connection *cxt = pi->cxt;

    if (mod == NULL || cxt == NULL)
        return;

    /* Lazy-allocate the per-flow nDPI state.
     *
     * nDPI's own SIZEOF_FLOW_STRUCT macro uses compile-time sizeof,
     * but we use the runtime size from ndpi_detection_get_sizeof_ndpi_flow_struct()
     * for consistency with our ABI check in ndpi_engine_init().  When the
     * ABI matches (which we enforce at init), the two values are identical.
     *
     * Note: zero-init via memset is fragile for a third-party struct whose
     * internals may change across versions.  nDPI does not provide an
     * ndpi_flow_calloc or explicit flow-init function, so memset is
     * currently the only option -- this matches upstream's own pattern
     * in ndpiReader and ndpiSimpleIntegration. */
    if (cxt->ndpi_flow == NULL) {
        u_int32_t flow_sz = ndpi_detection_get_sizeof_ndpi_flow_struct();
        cxt->ndpi_flow = ndpi_flow_malloc(flow_sz);
        if (cxt->ndpi_flow == NULL)
            return;
        memset(cxt->ndpi_flow, 0, flow_sz);
    }

    struct ndpi_flow_struct *flow =
        (struct ndpi_flow_struct *)cxt->ndpi_flow;

    /* Packet budget check */
    uint64_t pkt_count = cxt->s_total_pkts + cxt->d_total_pkts;
    if (pkt_count > NDPI_MAX_PKT_CHECK) {
        ndpi_protocol result = ndpi_detection_giveup(mod, flow);
        cxt->ndpi_flags |= NDPI_FL_GIVEUP;
        ndpi_engine_surface_result(conf, pi, flow, result);
        return;
    }

    /* L3 pointer — use pi->ip4/ip6 directly (inherits VLAN correction) */
    const uint8_t *l3_ptr;
    size_t l3_len;
    if (pi->af == AF_INET) {
        l3_ptr = (const uint8_t *)pi->ip4;
    } else {
        l3_ptr = (const uint8_t *)pi->ip6;
    }
    /* To the end of this IP packet; caplen would count what surrounds it. */
    l3_len = pi->end_ptr - l3_ptr;
    if (l3_len > UINT16_MAX)
        l3_len = UINT16_MAX;

    /* Timestamp in milliseconds */
    uint64_t ts_ms = (uint64_t)pi->pheader->ts.tv_sec * 1000ULL
                   + (uint64_t)pi->pheader->ts.tv_usec / 1000ULL;

    /* Direction hint, in line with the connection we report this under.  nDPI
     * takes who is the client from the first one it gets.  pi->sc is not set
     * for the first packet of a connection, which counts as the client's. */
    struct ndpi_flow_input_info finfo;
    memset(&finfo, 0, sizeof(finfo));
    finfo.in_pkt_dir = pi->sc == SC_SERVER ? NDPI_IN_PKT_DIR_S_TO_C
                                           : NDPI_IN_PKT_DIR_C_TO_S;
    /* prads always tracks flows from the SYN — tell nDPI we saw the
     * beginning so it can properly parse TLS ClientHello metadata
     * (SNI, JA4).  The old (pkt_count <= 1) test was always 0 for TCP
     * data packets because SYN/SYNACK/ACK are counted first. */
    finfo.seen_flow_beginning = 1;

    ndpi_protocol result = ndpi_detection_process_packet(
        mod, flow, l3_ptr, l3_len, ts_ms, &finfo);

    /*
     * Surface results progressively:
     * - MONITORING: classification final, but nDPI wants more packets for
     *   metadata (hostname, JA4, etc).  Surface what's available, keep going.
     * - CLASSIFIED: fully done.  Surface final metadata, stop processing.
     */
    if (result.state >= NDPI_STATE_MONITORING) {
        ndpi_engine_surface_result(conf, pi, flow, result);
        if (result.state >= NDPI_STATE_CLASSIFIED)
            cxt->ndpi_flags |= NDPI_FL_DONE;
    }
}

void ndpi_engine_free_flow(connection *cxt)
{
    if (cxt->ndpi_flow != NULL) {
        ndpi_flow_free(cxt->ndpi_flow);
        cxt->ndpi_flow = NULL;
    }
}

#endif /* HAVE_NDPI */
