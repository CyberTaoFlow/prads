/*  D A T A  S T R U C T U R E S  *********************************************/
typedef struct _log_file_conf
{
    FILE *file;         /* File Reference */
    bstring filename;   /* File's OS name */
}   log_file_conf;

#ifdef HAVE_NDPI
/*
 * One deep-packet-inspection observation for a flow.
 *
 * This is deliberately kept apart from serv_asset: nDPI's output is
 * flow-scoped and has a wide, sparse, mostly-optional field set, which does
 * not survive being flattened into the asset-scoped (port, proto) service
 * slot.  Consumers correlate the two streams on connection->community_id.
 *
 * All members are borrowed pointers owned by the caller and valid only for
 * the duration of the log_dpi() call.  NULL means "not observed".
 */
#define DPI_MAX_RISKS 24

typedef struct _dpi_asset {
    const char *proto;            /* nDPI protocol name, e.g. "TLS" */
    const char *category;
    const char *confidence;
    const char *hostname;         /* TLS SNI, HTTP Host, ... */
    /* TLS / QUIC / DTLS */
    const char *tls_version;
    const char *ja4_client;
    const char *ja3_server;
    const char *alpn;
    const char *cert_subject;
    const char *cert_issuer;
    const char *cipher_safety;
    /* SSH */
    const char *ssh_client;
    const char *ssh_server;
    const char *hassh_client;
    const char *hassh_server;
    /* HTTP */
    const char *http_server;
    const char *http_user_agent;
    /* Kerberos */
    const char *krb_domain;
    const char *krb_hostname;
    const char *krb_username;
    /* nDPI security risks */
    const char *risks[DPI_MAX_RISKS];
    int         n_risks;
    uint8_t     role;             /* SC_CLIENT or SC_SERVER for this packet */
    int         final;            /* nDPI regards the classification as final */
} dpi_asset;
#endif /* HAVE_NDPI */

/* fill this struct with your logging functions */
typedef struct _output_plugin {
   int flags;
   int (*init)(struct _output_plugin*, const char*, int);
   void (*arp)(struct _output_plugin*, asset *);                   /* call on arp */
   void (*os)(struct _output_plugin*, asset *, os_asset *os, connection *cxt);      /* call on os */
   void (*service)(struct _output_plugin*, asset*, serv_asset *, connection *cxt);  /* call on service */
   void (*connection)(struct _output_plugin*, connection *ctx, int outputmode); /* call on connection */
#ifdef HAVE_NDPI
   void (*dpi)(struct _output_plugin*, dpi_asset *, connection *cxt); /* call on DPI result */
#endif
   int (*denit)(struct _output_plugin*);                          /* deinitialize */
   void (*rotate)(struct _output_plugin*, time_t);
   const char *path;                                           /* file, socket etc */
   void *data;                                                 /* anything else */
} output_plugin;

extern enum { LOG_STDOUT, LOG_FILE, LOG_FIFO, LOG_UNIFIED, LOG_SGUIL, LOG_RINGBUFFER, LOG_NDPI_JSON, LOG_MAX } log_types;
extern enum { VERBOSE = 0x01, FLAGS } log_flags;

void log_asset_arp (asset *main);
void log_asset_os (asset *main, os_asset *os, connection *cxt);
void log_asset_service (asset *main, serv_asset *service, connection *cxt);
#ifdef HAVE_NDPI
void log_dpi (dpi_asset *dpi, connection *cxt);
#endif
void log_rotate(time_t);
int init_logging(int type, const char *path, int flags);
void end_logging();

// connection tracking logging function
void log_connection(connection *cxt, int cxstatus);

