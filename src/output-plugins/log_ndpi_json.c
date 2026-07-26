/*
 * nDPI NDJSON output stream.
 *
 * Writes one JSON object per line (newline-delimited JSON), entirely separate
 * from the native prads asset CSV.  The two streams are joined on
 * "community_id", which is also what Zeek and Suricata emit, so this output
 * correlates against those logs too.
 *
 * Keeping DPI results out of the CSV is deliberate.  nDPI's field set is wide,
 * sparse and full of attacker-controlled strings (hostnames, user agents,
 * certificate DNs) containing commas, colons and brackets -- none of which
 * survive prads' unquoted "[service:application]" column intact.
 */

#include "../prads.h"
#include "../config.h"
#include "../sys_func.h"
#include "../cxt.h"
#include "log.h"
#include "log_ndpi_json.h"

#ifdef HAVE_NDPI

#include <string.h>
#include <errno.h>

/* olog()/elog() in sys_func.h consult the global config */
extern globalconfig config;

/* Emit a JSON string body (without the surrounding quotes).
 *
 * Everything outside printable ASCII is escaped as \u00XX.  nDPI hands us raw
 * bytes lifted off the wire, which are not guaranteed to be valid UTF-8, and
 * emitting those verbatim would produce JSON that strict parsers reject. */
static void json_escape(FILE *fp, const char *s)
{
    const unsigned char *p = (const unsigned char *)s;

    for (; *p; p++) {
        switch (*p) {
        case '"':  fputs("\\\"", fp); break;
        case '\\': fputs("\\\\", fp); break;
        case '\b': fputs("\\b", fp);  break;
        case '\f': fputs("\\f", fp);  break;
        case '\n': fputs("\\n", fp);  break;
        case '\r': fputs("\\r", fp);  break;
        case '\t': fputs("\\t", fp);  break;
        default:
            if (*p < 0x20 || *p >= 0x7f)
                fprintf(fp, "\\u%04x", *p);
            else
                fputc(*p, fp);
        }
    }
}

/* Write  ,"key":"value"  skipping the field entirely when value is unset. */
static void json_kv(FILE *fp, const char *key, const char *val)
{
    if (val == NULL || *val == '\0')
        return;
    fprintf(fp, ",\"%s\":\"", key);
    json_escape(fp, val);
    fputc('"', fp);
}

static int ndpi_json_init(output_plugin *log, const char *file, int flags)
{
    FILE *fp;

    if (file == NULL || *file == '\0')
        return 1;

    if (!is_valid_path(file)) {
        elog("[!] nDPI JSON log path '%s' is not writable\n", file);
        return 1;
    }

    fp = fopen(file, "a");
    if (fp == NULL) {
        elog("[!] cannot open nDPI JSON log '%s': %s\n", file, strerror(errno));
        return 1;
    }

    log->path  = file;
    log->data  = fp;
    log->flags = flags;

    olog("logging nDPI results to '%s'\n", file);
    return 0;
}

static void ndpi_json_dpi(output_plugin *log, dpi_asset *dpi, connection *cxt)
{
    FILE *fp = (FILE *)log->data;
    static char src_ip[INET6_ADDRSTRLEN];
    static char dst_ip[INET6_ADDRSTRLEN];
    int i;

    if (fp == NULL || dpi == NULL || cxt == NULL)
        return;

    u_ntop(cxt->s_ip, cxt->af, src_ip);
    u_ntop(cxt->d_ip, cxt->af, dst_ip);

    fputc('{', fp);

    fprintf(fp, "\"ts\":%lu", (unsigned long)cxt->last_pkt_time);
    fprintf(fp, ",\"cxid\":%" PRIu64, cxt->cxid);

    if (cxt->community_id[0] != '\0') {
        fputs(",\"community_id\":\"", fp);
        json_escape(fp, cxt->community_id);
        fputc('"', fp);
    }

    fprintf(fp, ",\"src_ip\":\"%s\",\"src_port\":%u", src_ip, ntohs(cxt->s_port));
    fprintf(fp, ",\"dst_ip\":\"%s\",\"dst_port\":%u", dst_ip, ntohs(cxt->d_port));
    fprintf(fp, ",\"proto\":%u", cxt->proto);

    /* Which side sent the packet this observation came from.  The tuple above
     * is always in connection order (client first), independent of this. */
    fprintf(fp, ",\"role\":\"%s\"",
            dpi->role == SC_SERVER ? "server" : "client");
    fprintf(fp, ",\"final\":%s", dpi->final ? "true" : "false");

    json_kv(fp, "proto_name",   dpi->proto);
    json_kv(fp, "category",     dpi->category);
    json_kv(fp, "confidence",   dpi->confidence);
    json_kv(fp, "hostname",     dpi->hostname);

    json_kv(fp, "tls_version",  dpi->tls_version);
    json_kv(fp, "ja4_client",   dpi->ja4_client);
    json_kv(fp, "ja3_server",   dpi->ja3_server);
    json_kv(fp, "alpn",         dpi->alpn);
    json_kv(fp, "cert_subject", dpi->cert_subject);
    json_kv(fp, "cert_issuer",  dpi->cert_issuer);
    json_kv(fp, "cipher_safety", dpi->cipher_safety);

    json_kv(fp, "ssh_client",   dpi->ssh_client);
    json_kv(fp, "ssh_server",   dpi->ssh_server);
    json_kv(fp, "hassh_client", dpi->hassh_client);
    json_kv(fp, "hassh_server", dpi->hassh_server);

    json_kv(fp, "http_server",     dpi->http_server);
    json_kv(fp, "http_user_agent", dpi->http_user_agent);

    json_kv(fp, "krb_domain",   dpi->krb_domain);
    json_kv(fp, "krb_hostname", dpi->krb_hostname);
    json_kv(fp, "krb_username", dpi->krb_username);

    if (dpi->n_risks > 0) {
        fputs(",\"risks\":[", fp);
        for (i = 0; i < dpi->n_risks; i++) {
            if (i)
                fputc(',', fp);
            fputc('"', fp);
            json_escape(fp, dpi->risks[i]);
            fputc('"', fp);
        }
        fputc(']', fp);
    }

    fputs("}\n", fp);
    fflush(fp);
}

static int ndpi_json_denit(output_plugin *log)
{
    if (log->data) {
        fclose((FILE *)log->data);
        log->data = NULL;
    }
    return 0;
}

static void ndpi_json_rotate(output_plugin *log, time_t t)
{
    FILE *fp = (FILE *)log->data;

    (void)t;
    if (fp == NULL || log->path == NULL)
        return;

    fclose(fp);
    fp = fopen(log->path, "a");
    if (fp == NULL) {
        elog("[!] cannot reopen nDPI JSON log '%s': %s\n",
             log->path, strerror(errno));
        log->data = NULL;
        return;
    }
    log->data = fp;
}

static output_plugin p_ndpi_json = {
    .init   = &ndpi_json_init,
    .dpi    = &ndpi_json_dpi,
    .denit  = &ndpi_json_denit,
    .rotate = &ndpi_json_rotate,
};

output_plugin *init_log_ndpi_json(void)
{
    return &p_ndpi_json;
}

#endif /* HAVE_NDPI */
