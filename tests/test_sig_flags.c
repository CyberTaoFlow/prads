/*
 * Signature compile-flag semantics.
 *
 * prads compiles service signatures with dot-matches-newline OFF, because the
 * shipped signatures are line-oriented and use \r / \n as their own
 * terminators.  Compiling them with DOTALL makes a greedy (.*) run past the
 * end of its header line and swallow the headers that follow, silently
 * corrupting the captured value.
 *
 * Binary signatures opt back in with a leading (?s).  Both PCRE2 (the
 * confirmation pass) and Vectorscan/Hyperscan (the prefilter) must honour
 * that inline flag identically, or the prefilter and the confirmation
 * disagree and matches are lost.
 *
 * These are the exact invariants that regressed when the Vectorscan port
 * introduced a blanket DOTALL, so they are asserted directly here.
 */

#include <stdio.h>
#include <stdarg.h>
#include <string.h>

#define PCRE2_CODE_UNIT_WIDTH 8
#include <pcre2.h>
#include <hs/hs.h>

/* The engine's PCRE2 compile flags (hs_engine.c) */
#define PRADS_PCRE2_FLAGS 0
/* The engine's Vectorscan pattern flags (hs_engine.c) */
#define PRADS_HS_FLAGS    HS_FLAG_SINGLEMATCH

static int failures;

static void fail(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    failures++;
}

/* Capture group `group` of `pat` against `subj`, into out. Returns 1 on match. */
static int capture(const char *pat, const char *subj, size_t subjlen,
                   uint32_t group, char *out, size_t outlen)
{
    int errcode, matched = 0;
    PCRE2_SIZE erroffset;
    pcre2_code *re = pcre2_compile((PCRE2_SPTR)pat, PCRE2_ZERO_TERMINATED,
                                   PRADS_PCRE2_FLAGS, &errcode, &erroffset, NULL);
    if (re == NULL) {
        fail("pcre2_compile failed for %s\n", pat);
        return 0;
    }

    pcre2_match_data *md = pcre2_match_data_create_from_pattern(re, NULL);
    int rc = pcre2_match(re, (PCRE2_SPTR)subj, subjlen, 0, 0, md, NULL);

    out[0] = '\0';
    if (rc > (int)group) {
        PCRE2_UCHAR *sub = NULL;
        PCRE2_SIZE sublen = 0;
        if (pcre2_substring_get_bynumber(md, group, &sub, &sublen) == 0 && sub) {
            if (sublen < outlen) {
                memcpy(out, sub, sublen);
                out[sublen] = '\0';
                matched = 1;
            }
            pcre2_substring_free(sub);
        }
    } else if (rc >= 0) {
        matched = 1;
    }

    pcre2_match_data_free(md);
    pcre2_code_free(re);
    return matched;
}

static int hs_cb(unsigned id, unsigned long long f, unsigned long long t,
                 unsigned flags, void *ctx)
{
    (void)id; (void)f; (void)t; (void)flags;
    *(int *)ctx = 1;
    return 0;
}

/* Does `pat` match `subj` under the engine's Vectorscan flags? */
static int hs_matches(const char *pat, const char *subj, size_t subjlen)
{
    hs_database_t *db = NULL;
    hs_compile_error_t *err = NULL;
    hs_scratch_t *scratch = NULL;
    int hit = 0;

    if (hs_compile(pat, PRADS_HS_FLAGS, HS_MODE_BLOCK, NULL, &db, &err) != HS_SUCCESS) {
        fail("hs_compile failed for %s: %s\n", pat, err ? err->message : "?");
        if (err) hs_free_compile_error(err);
        return -1;
    }
    if (hs_alloc_scratch(db, &scratch) != HS_SUCCESS) {
        fail("hs_alloc_scratch failed\n");
        hs_free_database(db);
        return -1;
    }
    hs_scan(db, subj, subjlen, 0, scratch, hs_cb, &hit);
    hs_free_scratch(scratch);
    hs_free_database(db);
    return hit;
}

int main(void)
{
    char got[512];

    /* An HTTP request with headers after the User-Agent line. */
    static const char req[] =
        "GET / HTTP/1.1\r\n"
        "Host: example.org\r\n"
        "User-Agent: Mozilla/5.0 (X11; Linux x86_64) Firefox/115.0\r\n"
        "Accept: text/html\r\n"
        "\r\n";
    const size_t reqlen = sizeof(req) - 1;

    /* --- 1. A line-oriented capture must stop at its own line. ---------- */
    {
        const char *pat = "User-Agent\\x3a (.*)\\r";
        const char *want = "Mozilla/5.0 (X11; Linux x86_64) Firefox/115.0";

        if (!capture(pat, req, reqlen, 1, got, sizeof(got)))
            fail("line-oriented UA signature did not match\n");
        else if (strcmp(got, want) != 0)
            fail("UA capture crossed the header boundary\n"
                 "  expected [%s]\n  got      [%s]\n", want, got);
    }

    /* --- 2. Two-group variant: neither group may cross the boundary. ---- */
    {
        const char *pat = "User-Agent\\x3A (.*)[+-](.*)\\r";
        if (capture(pat, req, reqlen, 2, got, sizeof(got))) {
            if (strchr(got, '\n') || strstr(got, "Accept"))
                fail("two-group UA capture leaked the next header: [%s]\n", got);
        }
    }

    /* --- 3. (?s) restores any-byte semantics for binary framing. -------
     * TLS record whose length octet is 0x0a, i.e. a newline. */
    {
        static const char hello[] = {
            0x16, 0x03, 0x01, 0x0a, 0x00, 0x01, 0x09, 0xfc,
            0x00, 0x03, 0x01, 'A', 'A', 'A', 'A'
        };
        const char *plain  = "^\\x16\\x03\\x01..\\x01...\\x03\\x01";
        const char *dotall = "(?s)^\\x16\\x03\\x01..\\x01...\\x03\\x01";

        if (capture(plain, hello, sizeof(hello), 0, got, sizeof(got)))
            fail("binary TLS pattern matched 0x0a without (?s) -- the "
                 "annotation would be pointless\n");

        if (!capture(dotall, hello, sizeof(hello), 0, got, sizeof(got)))
            fail("(?s) binary TLS pattern failed to match a 0x0a length octet\n");

        /* --- 4. Prefilter and confirmation must agree on (?s). ---------- */
        if (hs_matches(dotall, hello, sizeof(hello)) == 0)
            fail("Vectorscan did not honour (?s); prefilter would drop a "
                 "packet PCRE2 accepts\n");
        if (hs_matches(plain, hello, sizeof(hello)) == 1)
            fail("Vectorscan matched 0x0a without (?s); it disagrees with "
                 "PCRE2\n");
    }

    if (failures) {
        fprintf(stderr, "%d signature-flag check(s) failed\n", failures);
        return 1;
    }

    printf("signature flags: all checks passed\n");
    return 0;
}
