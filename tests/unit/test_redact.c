#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "record.h"
#include "redact.h"
#include "suites.h"
#include "test.h"
#include "util.h"

static arena g_scratch;
static buf   g_out;
static bool  g_init;

static arena *scratch(void)
{
    if (!g_init) {
        arena_init(&g_scratch, 32 * 1024);
        g_init = true;
    }
    return &g_scratch;
}

/* The suite's standard rule: a handful of keys and every shape. "auth" is in
 * it partly to prove what it does NOT match: "oauth" and "Authorization". */
static redact_rule std_rule(void)
{
    redact_rule r         = { 0 };
    r.keys[r.key_count++] = "password";
    r.keys[r.key_count++] = "token";
    r.keys[r.key_count++] = "api_key";
    r.keys[r.key_count++] = "auth";
    r.keys[r.key_count++] = "secret";
    r.shapes = REDACT_SHAPE_BEARER | REDACT_SHAPE_JWT | REDACT_SHAPE_AWS_KEY |
               REDACT_SHAPE_GCP_KEY | REDACT_SHAPE_PEM;
    return r;
}

/* Returns the spans the agent masks in s. There are none when
 * redact_may_mask() returns false, else they are those of the full scan. */
static uint32_t scan_masked(const redact_rule *r, const char *s, size_t len, redact_span *spans,
                            uint32_t cap)
{
    redact_plan plan;
    redact_plan_init(&plan, r);
    return redact_may_mask(&plan, s, len) ? redact_scan_all(r, s, len, spans, cap) : 0;
}

static bool contains(const char *hay, size_t hay_len, const char *needle)
{
    size_t n = strlen(needle);
    if (hay_len < n)
        return false;
    for (size_t i = 0; i + n <= hay_len; i++)
        if (hay[i] == needle[0] && memcmp(hay + i, needle, n) == 0)
            return true;
    return false;
}

#define CHECK_MASKED(rule, in, want, want_n)                                                   \
    do {                                                                                       \
        const char *msg_ = (in);                                                               \
        size_t      len_ = strlen(in);                                                         \
        uint32_t    n_   = redact_apply((rule), scratch(), &g_out, &msg_, &len_, nullptr, 0);     \
        CHECK_U64(n_, (want_n));                                                               \
        CHECK_MEM(msg_, len_, (want));                                                         \
    } while (0)

/* A credential glued onto the end of a token is found at the separator it
 * follows, however long the token before it is. Seventy bytes with no
 * separator in them are past what a key may be, and the token is then skipped
 * as a payload -- up to its first sub-boundary, wherever that falls. */
static void test_shape_after_a_long_token(void)
{
    redact_rule r = std_rule();
    char        in[256], want[256];
    char        run[71];
    memset(run, 'x', 70);
    run[70] = '\0';

    /* The same credential after a short run and after a long one. */
    CHECK_MASKED(&r, "abc-AKIAIOSFODNN7EXAMPLE end", "abc-[REDACTED] end", 1);

    snprintf(in, sizeof(in), "%s-AKIAIOSFODNN7EXAMPLE end", run);
    snprintf(want, sizeof(want), "%s-[REDACTED] end", run);
    CHECK_MASKED(&r, in, want, 1);

    snprintf(in, sizeof(in),
             "%s.eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJl end", run);
    snprintf(want, sizeof(want), "%s.[REDACTED] end", run);
    CHECK_MASKED(&r, in, want, 1);

    /* And after a second separator, far into the token. */
    snprintf(in, sizeof(in), "%s_%s_AKIAIOSFODNN7EXAMPLE end", run, run);
    snprintf(want, sizeof(want), "%s_%s_[REDACTED] end", run, run);
    CHECK_MASKED(&r, in, want, 1);

    /* The separator may be the token's own first byte: what stands in front
     * of the credential is not a word byte, which is all a shape asks. */
    CHECK_MASKED(&r, "see -AKIAIOSFODNN7EXAMPLE end", "see -[REDACTED] end", 1);
    CHECK_MASKED(&r, "see .eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJl end",
                 "see .[REDACTED] end", 1);
    CHECK_MASKED(&r, "see _ya29.a0AfH6SMBx1234567890abcdef end", "see _[REDACTED] end", 1);

    /* A long token is still nobody's key: seventy bytes and an equals sign
     * are a payload with something after it, whatever the bytes spell. */
    snprintf(in, sizeof(in), "%spassword=hunter2 end", run);
    CHECK_MASKED(&r, in, in, 0);
}

/* A plain word is stepped over without being read as a pair, and that is
 * only right while it is not one: the same word in front of '=' or ':' is a
 * key, at the end of the text it is nothing, and behind a separator it is
 * the tail a key is matched by. */
static void test_plain_words_and_keys(void)
{
    redact_rule r = std_rule();
    CHECK_MASKED(&r, "token", "token", 0);
    CHECK_MASKED(&r, "token expired for user", "token expired for user", 0);
    CHECK_MASKED(&r, "token=abc123 next", "token=[REDACTED] next", 1);
    CHECK_MASKED(&r, "token: abc123, next", "token: [REDACTED], next", 1);
    CHECK_MASKED(&r, "a token=abc123", "a token=[REDACTED]", 1);
    CHECK_MASKED(&r, "x.token=abc123 y_token: def456", "x.token=[REDACTED] y_token: [REDACTED]", 2);
    CHECK_MASKED(&r, "tokens=abc123 mytoken=abc123", "tokens=abc123 mytoken=abc123", 0);
    CHECK_MASKED(&r, "token=", "token=", 0);
    CHECK_MASKED(&r, "9token=abc 1=2 a=b", "9token=abc 1=2 a=b", 0);
}

/* A rule made ready once gives what the rule gives, record after record:
 * the pipeline scans with the one it made when it resolved the file. */
static void test_plan_is_the_rule(void)
{
    static const char *const LINES[] = {
        "login ok password=hunter2 user=bob",
        "X-Api-Key: sk-treasure123 and DB_PASSWORD=\"p w\" and oauth=fine",
        "Authorization: Bearer abcdefghijklmnopqrstuvwxyz012345",
        "nothing to see here, move along",
        "{\"user\":\"bob\",\"secret\":\"s3cr3t\",\"n\":1}",
        "AKIAIOSFODNN7EXAMPLE and token=t0k3n and session=open",
    };
    redact_rule r = std_rule();
    redact_plan plan;
    redact_plan_init(&plan, &r);

    static buf out_rule, out_plan;
    for (int round = 0; round < 3; round++) {
        for (size_t i = 0; i < _Countof(LINES); i++) {
            const char *a = LINES[i], *b = LINES[i];
            size_t      an = strlen(a), bn = an;
            log_field   fa[2] = { { .key = "password", .key_len = 8, .val = "hunter2", .val_len = 7 },
                                  { .key = "note", .key_len = 4, .val = "token=abc", .val_len = 9 } };
            log_field   fb[2] = { fa[0], fa[1] };

            uint32_t na = redact_apply(&r, scratch(), &out_rule, &a, &an, fa, 2);
            uint32_t nb = redact_apply_plan(&plan, scratch(), &out_plan, &b, &bn, fb, 2);
            CHECK_U64(nb, na);
            CHECK_U64(bn, an);
            CHECK(memcmp(b, a, an) == 0);
            for (int f = 0; f < 2; f++) {
                CHECK_U64(fb[f].val_len, fa[f].val_len);
                CHECK(memcmp(fb[f].val, fa[f].val, fa[f].val_len) == 0);
            }
            CHECK_MEM(fb[0].val, fb[0].val_len, REDACT_MASK);
            CHECK_MEM(fb[1].val, fb[1].val_len, "token=" REDACT_MASK);
        }
    }

    /* A key list that changed is a plan to make again; made again, it is
     * the new list and none of the old. */
    r.keys[0] = "user";
    redact_plan_init(&plan, &r);
    const char *m  = "password=hunter2 user=bob";
    size_t      mn = strlen(m);
    CHECK_U64(redact_apply_plan(&plan, scratch(), &out_plan, &m, &mn, nullptr, 0), 1);
    CHECK_MEM(m, mn, "password=hunter2 user=[REDACTED]");

    buf_free(&out_rule);
    buf_free(&out_plan);
}

/* A line of near-misses costs a walk, as any line does. Each of these is a
 * quarter of a megabyte of something that opens like a credential and is
 * not one, strung on separators so that every one of them is a place a
 * shape could begin. Read to the end of its run each time, the first two
 * take seconds; the bound is processor time, and wide enough for a scanner
 * running under an instrumenting checker. */
static void test_near_misses_cost_a_walk(void)
{
    static const char *const UNITS[] = { "eyJ-", "AIza-", "-e", "GOOG1-", "a.b_", "\"a" };
    static char              line[256 * 1024];
    static redact_span       spans[REDACT_MAX_SPANS];
    redact_rule              r = std_rule();

    for (size_t u = 0; u < _Countof(UNITS); u++) {
        size_t ul = strlen(UNITS[u]), n = 0;
        while (n + ul <= sizeof(line)) {
            memcpy(line + n, UNITS[u], ul);
            n += ul;
        }
        struct timespec t0, t1;
        clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &t0);
        uint32_t found = scan_masked(&r, line, n, spans, REDACT_MAX_SPANS);
        clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &t1);
        double took = (double)(t1.tv_sec - t0.tv_sec) + (double)(t1.tv_nsec - t0.tv_nsec) / 1e9;
        CHECK_U64(found, 0);
        CHECK(took < 1.0);
    }
}

/* A scan given no room for spans writes none. The overflow path extends the
 * last span to the end of the line, and with a capacity of zero there is no
 * last span -- the slot before the table is somebody else's memory. */
static void test_scan_with_no_room(void)
{
    redact_rule r    = std_rule();
    const char *line = "password=hunter2 token=abc";
    redact_span spans[1] = { { 0xdead, 0xbeef } };
    CHECK_U64(scan_masked(&r, line, strlen(line), spans, 0), 0);
    CHECK_U64(spans[0].start, 0xdead);
    CHECK_U64(spans[0].end, 0xbeef);
}

static void test_clean_line_untouched(void)
{
    redact_rule r   = std_rule();
    const char *in  = "GET /healthz 200 3ms user=bob region=eu";
    const char *msg = in;
    size_t      len = strlen(in);
    uint32_t    n   = redact_apply(&r, scratch(), &g_out, &msg, &len, nullptr, 0);
    CHECK_U64(n, 0);
    CHECK(msg == in); /* not merely equal: untouched */
    CHECK_U64(len, strlen(in));
}

static void test_logfmt_password(void)
{
    redact_rule r = std_rule();
    CHECK_MASKED(&r, "login ok user=bob password=hunter2 n=1",
                 "login ok user=bob password=[REDACTED] n=1", 1);
}

static void test_quoted_value_with_escapes(void)
{
    redact_rule r = std_rule();
    /* err="a \"b\" c" must mask to the real closing quote, quotes kept. */
    CHECK_MASKED(&r, "err=x password=\"a \\\"b\\\" c\" k=v", "err=x password=\"[REDACTED]\" k=v",
                 1);
    /* An unterminated quote masks through to the end: fail closed. */
    CHECK_MASKED(&r, "password=\"oops it never closes", "password=\"[REDACTED]", 1);
}

static void test_colon_form(void)
{
    redact_rule r = std_rule();
    CHECK_MASKED(&r, "api_key: abc123 rest of prose", "api_key: [REDACTED] rest of prose", 1);
    CHECK_MASKED(&r, "retry after 5s: waiting", "retry after 5s: waiting", 0);
}

static void test_json_pair_inside_text(void)
{
    redact_rule r = std_rule();
    CHECK_MASKED(&r, "refused {\"token\":\"abc\",\"a\":1}",
                 "refused {\"token\":\"[REDACTED]\",\"a\":1}", 1);
}

/* A document logged inside a document: the pairs of a string that was
 * serialised wear a backslash on every quote -- three after a second round
 * -- and are still pairs. The lifted field is masked from its decoded value;
 * this is the same text where it is still text, in a message. */
static void test_serialised_pairs(void)
{
    redact_rule r = std_rule();

    /* One round: a request body logged as a member of a JSON line. */
    CHECK_MASKED(&r, "{\"event\":\"login\",\"payload\":\"{\\\"user\\\":\\\"bob\\\",\\\"password\\\":\\\"hunter2\\\"}\"}",
                 "{\"event\":\"login\",\"payload\":\"{\\\"user\\\":\\\"bob\\\",\\\"password\\\":\\\"[REDACTED]\\\"}\"}", 1);

    /* The same pair in plain text, the way a client logs the body it sent. */
    CHECK_MASKED(&r, "request body: {\\\"user\\\":\\\"bob\\\",\\\"password\\\":\\\"hunter2\\\"}",
                 "request body: {\\\"user\\\":\\\"bob\\\",\\\"password\\\":\\\"[REDACTED]\\\"}", 1);

    /* Two rounds: that line as the message of another. */
    CHECK_MASKED(&r, "{\"log\":\"{\\\"payload\\\":\\\"{\\\\\\\"password\\\\\\\":\\\\\\\"hunter2\\\\\\\"}\\\"}\"}",
                 "{\"log\":\"{\\\"payload\\\":\\\"{\\\\\\\"password\\\\\\\":\\\\\\\"[REDACTED]\\\\\\\"}\\\"}\"}", 1);

    /* A quote the value itself holds wears more backslashes than the one
     * that closes it, and does not end the value. */
    CHECK_MASKED(&r, "{\\\"password\\\":\\\"a\\\\\\\"b\\\",\\\"n\\\":1}",
                 "{\\\"password\\\":\\\"[REDACTED]\\\",\\\"n\\\":1}", 1);

    /* A value that ends in a backslash: the closing quote's own escaping is
     * the last one of the run. */
    CHECK_MASKED(&r, "{\\\"password\\\":\\\"a\\\\\\\\\\\",\\\"n\\\":1}",
                 "{\\\"password\\\":\\\"[REDACTED]\\\",\\\"n\\\":1}", 1);

    /* A bare key with an escaped value: a logfmt pair inside a serialised
     * string. */
    CHECK_MASKED(&r, "{\"msg\":\"login password=\\\"hunter2\\\" ok\"}",
                 "{\"msg\":\"login password=\\\"[REDACTED]\\\" ok\"}", 1);

    /* A bare number under an escaped key ends where the structure resumes. */
    CHECK_MASKED(&r, "{\\\"token\\\":12345,\\\"a\\\":1} and {\\\"token\\\":777}\\\"",
                 "{\\\"token\\\":[REDACTED],\\\"a\\\":1} and {\\\"token\\\":[REDACTED]}\\\"", 2);

    /* Unterminated masks through to the end: fail closed. */
    CHECK_MASKED(&r, "{\\\"password\\\":\\\"it never closes",
                 "{\\\"password\\\":\\\"[REDACTED]", 1);

    /* An empty value carries nothing to hide, a key that names no secret is
     * left alone, and what is already masked scans to nothing. */
    CHECK_MASKED(&r, "{\\\"password\\\":\\\"\\\",\\\"user\\\":\\\"bob\\\",\\\"token\\\":\\\"[REDACTED]\\\"}",
                 "{\\\"password\\\":\\\"\\\",\\\"user\\\":\\\"bob\\\",\\\"token\\\":\\\"[REDACTED]\\\"}", 0);
}

static void test_case_and_suffix(void)
{
    redact_rule r = std_rule();
    /* DB_PASSWORD by suffix after '_', X-Api-Key by '-'/'_' folding; oauth
     * is not auth, and Authorization is not a suffix match either. */
    CHECK_MASKED(&r, "DB_PASSWORD=x X-Api-Key: y oauth=keep",
                 "DB_PASSWORD=[REDACTED] X-Api-Key: [REDACTED] oauth=keep", 2);
    CHECK_MASKED(&r, "Authorization=custom", "Authorization=custom", 0);
}

static void test_empty_value_untouched(void)
{
    redact_rule r = std_rule();
    CHECK_MASKED(&r, "password= next=1", "password= next=1", 0);
    CHECK_MASKED(&r, "token=\"\" done", "token=\"\" done", 0);
}

static void test_bearer_and_basic(void)
{
    redact_rule r = std_rule();
    /* No configured key fires here ("auth" does not match Authorization);
     * the shape alone must catch both schemes' tokens, keeping the scheme
     * word readable. */
    CHECK_MASKED(&r,
                 "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc "
                 "and Basic dXNlcjpwYXNzd29yZDEyMw==",
                 "Authorization: Bearer [REDACTED] and Basic [REDACTED]", 2);
    /* Prose survives: a short word after the scheme word is language. */
    CHECK_MASKED(&r, "Basic auth failed for bob", "Basic auth failed for bob", 0);
    CHECK_MASKED(&r, "Basically abcdefghijklmnopqrstuvwxyz", "Basically abcdefghijklmnopqrstuvwxyz",
                 0);
    /* More than one blank between the scheme and its token, or a tab. */
    CHECK_MASKED(&r, "hdr Bearer  abcdefghijklmnopqrstuvwxyz", "hdr Bearer  [REDACTED]", 1);
    CHECK_MASKED(&r, "hdr Bearer\tabcdefghijklmnopqrstuvwxyz", "hdr Bearer\t[REDACTED]", 1);
    /* A token whose '/' or '+' an encoder escaped is one token still. */
    CHECK_MASKED(&r, "{\"h\":\"x Bearer abcdefghijklmnop\\/qrstuvwxyz0123\"}",
                 "{\"h\":\"x Bearer [REDACTED]\"}", 1);
    CHECK_MASKED(&r, "{\"h\":\"x Basic dXNlcjpwYXNzd29y\\u002BZDEyMw==\"}",
                 "{\"h\":\"x Basic [REDACTED]\"}", 1);
}

/* A scheme is not a secret, and two of them are not either. A client that
 * prepends "Bearer" to a value that already has one is ordinary, and taking
 * only the first token after the scheme masked both words and left the
 * credential -- with scanning resumed past the second scheme word, so the
 * standalone shape, which gets this right on its own, never saw it. */
static void test_doubled_scheme_under_a_key(void)
{
    redact_rule r = std_rule();
    CHECK_MASKED(&r, "token: Bearer Bearer abcdefghijklmnop",
                 "token: [REDACTED]", 1);
    CHECK_MASKED(&r, "token: Bearer Basic abcdefghijklmnop",
                 "token: [REDACTED]", 1);
    /* The ordinary case is unchanged: one scheme, one token, and the word
     * after the token is not part of the value. */
    CHECK_MASKED(&r, "token: Bearer abcdefghijklmnop expired",
                 "token: [REDACTED] expired", 1);
    /* A scheme with nothing after it is the whole value. */
    CHECK_MASKED(&r, "token: Bearer Bearer", "token: [REDACTED]", 1);
}

static void test_jwt_gate_strictness(void)
{
    redact_rule r = std_rule();
    CHECK_MASKED(&r, "ctx eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMiJ9.sig9 tail",
                 "ctx [REDACTED] tail", 1);
    /* Two segments and no signature -- a token cut by a size limit -- still
     * masks. */
    CHECK_MASKED(&r, "cut eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMiJ9", "cut [REDACTED]", 1);
    /* One segment is not a JWT, and neither is a second segment that does
     * not open like one. */
    CHECK_MASKED(&r, "eyJhbGciOiJIUzI1NiJ9", "eyJhbGciOiJIUzI1NiJ9", 0);
    CHECK_MASKED(&r, "eyJhbGciOiJIUzI1NiJ9.notbase64at all", "eyJhbGciOiJIUzI1NiJ9.notbase64at all",
                 0);
    /* A JWT inside a JSON string whose key is nobody's secret: the quoted
     * key comes to nothing, and the interior must still be scanned. */
    CHECK_MASKED(&r, "{\"data\":\"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMiJ9\"}",
                 "{\"data\":\"[REDACTED]\"}", 1);
}

static void test_aws_key_boundaries(void)
{
    redact_rule r = std_rule();
    CHECK_MASKED(&r, "using AKIAIOSFODNN7EXAMPLE now", "using [REDACTED] now", 1);
    /* Fifteen or seventeen following characters is some other token. */
    CHECK_MASKED(&r, "using AKIAIOSFODNN7EXAMPL now", "using AKIAIOSFODNN7EXAMPL now", 0);
    CHECK_MASKED(&r, "using AKIAIOSFODNN7EXAMPLE2 now", "using AKIAIOSFODNN7EXAMPLE2 now", 0);
    /* No word boundary before it: part of something else. */
    CHECK_MASKED(&r, "xAKIAIOSFODNN7EXAMPLE", "xAKIAIOSFODNN7EXAMPLE", 0);
}

static void test_gcp_key_shapes(void)
{
    redact_rule r = std_rule();
    /* An API key is AIza + exactly 35 more; one short is some other token. The made-up keys
     * here are written as two literals, so that the source holds nothing a secret scanner
     * reports as a leaked key; the compiler joins them. */
    CHECK_MASKED(&r, "key AIza" "SyC93b4Fak3K3yF0rT3st1ngPurp0s3XYZW set", "key [REDACTED] set", 1);
    CHECK_MASKED(&r, "key AIzaSyC93b4Fak3K3yF0rT3st1ngPurp0s3XYZ set",
                 "key AIzaSyC93b4Fak3K3yF0rT3st1ngPurp0s3XYZ set", 0);
    /* An OAuth access token: the ya29. prefix and a long opaque run. */
    CHECK_MASKED(&r, "tok ya29.a0AfH6SMBxFak3T0k3nF0rT3sts done", "tok [REDACTED] done", 1);
    CHECK_MASKED(&r, "ya29.short", "ya29.short", 0);
    /* A GCS HMAC access ID for the S3-interoperable API. */
    CHECK_MASKED(&r, "id GOOG1EXAMPLEFAKEHMACID123456 secret elsewhere",
                 "id [REDACTED] secret elsewhere", 1);
    CHECK_MASKED(&r, "GOOG1SHORT", "GOOG1SHORT", 0);
}

static void test_pem_block(void)
{
    redact_rule r = std_rule();
    CHECK_MASKED(&r,
                 "-----BEGIN RSA PRIVATE KEY-----\nMIIabc\ndef\n-----END RSA PRIVATE KEY----- ok",
                 "[REDACTED] ok", 1);
    /* Truncated: no END armor masks through to the end. */
    CHECK_MASKED(&r, "-----BEGIN PRIVATE KEY-----\nMIIabc", "[REDACTED]", 1);
    /* A certificate is handed out, not leaked. */
    CHECK_MASKED(&r, "-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----",
                 "-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----", 0);

    /* Serialised: behind an escaped line break, a key after a certificate
     * -- a combined .pem -- and a token on the line after a word. */
    CHECK_MASKED(&r,
                 "{\"b\":\"-----BEGIN CERTIFICATE-----\\nMIIBcertificatebodycertificatebody\\n"
                 "-----END CERTIFICATE-----\\n"
                 "-----BEGIN PRIVATE KEY-----\\nMIIEsecret\\n-----END PRIVATE KEY-----\\n\"}",
                 "{\"b\":\"-----BEGIN CERTIFICATE-----\\nMIIBcertificatebodycertificatebody\\n"
                 "-----END CERTIFICATE-----\\n[REDACTED]\\n\"}",
                 1);
    CHECK_MASKED(&r, "out=\"issued\\neyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2ln\"",
                 "out=\"issued\\n[REDACTED]\"", 1);
    CHECK_MASKED(&r, "keys:\\tAKIAIOSFODNN7EXAMPLE\\r\\nnext", "keys:\\t[REDACTED]\\r\\nnext", 1);
    /* And the escape's letter still opens a key of its own, as in a path. */
    CHECK_MASKED(&r, "dir=C:\\token=abc", "dir=C:\\token=[REDACTED]", 1);

    /* Two blocks, each ending where it says it does. */
    CHECK_MASKED(&r,
                 "-----BEGIN RSA PRIVATE KEY-----\nAAA\n-----END RSA PRIVATE KEY-----\n"
                 "-----BEGIN RSA PRIVATE KEY-----\nBBB\n-----END RSA PRIVATE KEY-----",
                 "[REDACTED]\n[REDACTED]", 2);

    /* A bundle whose armor does not line up: the END here belongs to a
     * certificate, so the key block above it never closes. The next header's
     * own "PRIVATE KEY-----" is 16 bytes that would serve as a terminator for
     * anything looking for one, and taking it would end the first block past
     * the second's header -- consuming the "-----BEGIN " that would have been
     * recognised on its own and leaving MIIsecret in the clear. The search
     * for an armor stops where the next block starts, so the unterminated
     * block masks through the one after it instead. */
    CHECK_MASKED(&r,
                 "-----BEGIN PRIVATE KEY-----\nAAA\n-----END CERTIFICATE-----\n"
                 "-----BEGIN RSA PRIVATE KEY-----\nMIIsecret\n-----END RSA PRIVATE KEY-----",
                 "[REDACTED]", 1);
}

/* A key whose value opens a PEM block. The value walk ends at the first
 * space, inside the header line, and scanning would resume past the
 * "-----BEGIN " that the block detector needs -- masking the ten bytes of the
 * marker and shipping the key underneath it. */
static void test_pem_as_a_keyed_value(void)
{
    redact_rule r = std_rule();
    CHECK_MASKED(&r,
                 "api_key: -----BEGIN RSA PRIVATE KEY-----\nMIIsecret\n"
                 "-----END RSA PRIVATE KEY----- done",
                 "api_key: [REDACTED] done", 1);
    /* And behind a scheme word, where the value is "Basic" and the marker is
     * the token the scheme walk took after it. */
    CHECK_MASKED(&r,
                 "api_key: Basic -----BEGIN RSA PRIVATE KEY-----\nMIIsecret\n"
                 "-----END RSA PRIVATE KEY----- done",
                 "api_key: [REDACTED] done", 1);
    /* A quoted one already ended where its quote did. */
    CHECK_MASKED(&r, "api_key: \"-----BEGIN RSA PRIVATE KEY-----\" done",
                 "api_key: \"[REDACTED]\" done", 1);
}

static void test_mask_idempotent(void)
{
    redact_rule r = std_rule();
    /* Already-masked output must scan to nothing: replayed or double-parsed
     * logs must not inflate the counter or grow the line. */
    CHECK_MASKED(&r, "password=[REDACTED] x Bearer [REDACTED]",
                 "password=[REDACTED] x Bearer [REDACTED]", 0);
}

/* Short values, on both sides of the line. A value under a secret's name is
 * masked however short it is -- a password of "200" included -- because the
 * name decides before the value is looked at. A short value under any other
 * name is scanned for what it holds, and one holding a secret of its own is
 * masked like a long one; the rest, a status or a duration, stay as they are. */
static void test_short_values(void)
{
    redact_rule r = std_rule();
    log_field   f[6];
    f[0] = (log_field){ .key = "password", .key_len = 8, .val = "200", .val_len = 3 };
    f[1] = (log_field){ .key = "token", .key_len = 5, .val = "1", .val_len = 1 };
    f[2] = (log_field){ .key = "note", .key_len = 4, .val = "password=200", .val_len = 12 };
    f[3] = (log_field){ .key = "note", .key_len = 4, .val = "token: 7", .val_len = 8 };
    f[4] = (log_field){ .key = "status", .key_len = 6, .val = "200", .val_len = 3 };
    f[5] = (log_field){ .key = "duration", .key_len = 8, .val = "12", .val_len = 2 };
    const char *msg = "ok";
    size_t      len = 2;
    uint32_t    n   = redact_apply(&r, scratch(), &g_out, &msg, &len, f, 6);
    CHECK_U64(n, 4);
    CHECK_MEM(f[0].val, f[0].val_len, "[REDACTED]");
    CHECK_MEM(f[1].val, f[1].val_len, "[REDACTED]");
    CHECK_MEM(f[2].val, f[2].val_len, "password=[REDACTED]");
    CHECK_MEM(f[3].val, f[3].val_len, "token: [REDACTED]");
    CHECK_MEM(f[4].val, f[4].val_len, "200");
    CHECK_MEM(f[5].val, f[5].val_len, "12");
}

static void test_fields_masking(void)
{
    redact_rule r = std_rule();
    log_field   f[4];
    f[0] = (log_field){ .key = "password", .key_len = 8, .val = "hunter2", .val_len = 7 };
    f[1] = (log_field){ .key = "note",
                        .key_len = 4,
                        .val     = "call me AKIAIOSFODNN7EXAMPLE ok",
                        .val_len = 31 };
    f[2] = (log_field){ .key = "token", .key_len = 5, .val = "x", .val_len = 0 };
    f[3] = (log_field){ .key     = "payload",
                        .key_len = 7,
                        .val     = "{\"password\":\"x\"}",
                        .val_len = 16 };
    const char *msg = "m";
    size_t      len = 1;
    uint32_t    n   = redact_apply(&r, scratch(), &g_out, &msg, &len, f, 4);
    CHECK_U64(n, 3);
    CHECK_MEM(f[0].val, f[0].val_len, "[REDACTED]");
    CHECK_MEM(f[1].val, f[1].val_len, "call me [REDACTED] ok");
    CHECK_U64(f[2].val_len, 0); /* an empty value has nothing to hide */
    CHECK_MEM(f[3].val, f[3].val_len, "{\"password\":\"[REDACTED]\"}");
    CHECK_MEM(msg, len, "m"); /* a clean message beside dirty fields stays put */
}

/* A lifted field's name is a key whatever its length -- JSON lifts names of
 * up to 128 bytes and logfmt any -- and a property name's last segment is
 * the key there as it is in the text. */
static void test_a_long_field_name_is_read_by_its_tail(void)
{
    redact_rule       r      = std_rule();
    static const char secret[] =
        "spring.security.oauth2.client.registration.my-client-name.client-secret";
    static const char id[] = "spring.security.oauth2.client.registration.my-client-name.client-id";
    log_field         f[2];
    f[0] = (log_field){ .key = secret, .key_len = sizeof(secret) - 1, .val = "abc123", .val_len = 6 };
    f[1] = (log_field){ .key = id, .key_len = sizeof(id) - 1, .val = "app", .val_len = 3 };
    const char *msg = "m";
    size_t      len = 1;
    uint32_t    n   = redact_apply(&r, scratch(), &g_out, &msg, &len, f, 2);
    CHECK_U64(n, 1);
    CHECK_MEM(f[0].val, f[0].val_len, "[REDACTED]");
    CHECK_MEM(f[1].val, f[1].val_len, "app");
}

static void test_span_overflow_fails_closed(void)
{
    redact_rule r  = std_rule();
    buf         in = BUF_INIT;
    for (int i = 0; i < 70; i++)
        MUST_OK(buf_puts(&in, "password=verysecret "));
    const char *msg = in.p;
    size_t      len = in.len;
    uint32_t    n   = redact_apply(&r, scratch(), &g_out, &msg, &len, nullptr, 0);
    CHECK_U64(n, REDACT_MAX_SPANS);
    /* More hits than the table holds: everything past the last slot is
     * masked wholesale, scanned or not. */
    CHECK(!contains(msg, len, "verysecret"));
    buf_free(&in);
}

static void test_utf8_value_whole(void)
{
    redact_rule r = std_rule();
    CHECK_MASKED(&r, "password=пароль x=1", "password=[REDACTED] x=1", 1);
}

/* The standard rule and the two header names a secret travels under. */
static redact_rule header_rule(void)
{
    redact_rule r         = std_rule();
    r.keys[r.key_count++] = "authorization";
    r.keys[r.key_count++] = "cookie";
    return r;
}

/* A value that comes wrapped is the whole of what is wrapped. The walk of an
 * unquoted value ends at a quote, which is right for a value that is
 * followed by the quote closing the string round it -- and masked the
 * wrapper and shipped the secret for every dialect that puts something in
 * front of the quote: a list, a hash rocket, a constructor, a bytes prefix,
 * a nested object. */
static void test_a_wrapped_value_is_masked_whole(void)
{
    redact_rule r = std_rule();
    /* Go's http.Header marshals a header as a list. */
    CHECK_MASKED(&r, "{\"X-Api-Key\":[\"sk_live_abc\"]}", "{\"X-Api-Key\":[REDACTED]}", 1);
    CHECK_MASKED(&r, "token: [abc, def, ghi] rest", "token: [REDACTED] rest", 1);
    CHECK_MASKED(&r, "{\"secret\":[\"one\",\"two\"],\"n\":1}", "{\"secret\":[REDACTED],\"n\":1}", 1);
    /* Ruby, PHP and Elixir write a pair with a rocket. */
    CHECK_MASKED(&r, "{\"password\"=>\"hunter2\"}", "{\"password\"=>\"[REDACTED]\"}", 1);
    CHECK_MASKED(&r, ":password => 'hunter2', :user => 'bob'",
                 ":password => '[REDACTED]', :user => 'bob'", 1);
    /* Rust's Debug, and anything else that names a constructor. */
    CHECK_MASKED(&r, "password: Some(\"hunter2\") next", "password: [REDACTED] next", 1);
    CHECK_MASKED(&r, "secret=SecretString(\"hunter2\"), id=3", "secret=[REDACTED], id=3", 1);
    /* Python's bytes and raw strings. */
    CHECK_MASKED(&r, "password=b'hunter2' x=1", "password=[REDACTED] x=1", 1);
    CHECK_MASKED(&r, "password=rb\"hun ter2\" x=1", "password=[REDACTED] x=1", 1);
    /* A nested object under a secret's name is the secret. */
    CHECK_MASKED(&r, "\"secret\":{\"pass\":\"x\",\"n\":[1,2]} tail", "\"secret\":[REDACTED] tail", 1);
    /* And what follows the wrapper is still the value: Spring's {bcrypt}. */
    CHECK_MASKED(&r, "password={bcrypt}$2a$10$abcdefghij user=bob",
                 "password=[REDACTED] user=bob", 1);
    /* Never closed: to the end, which is the direction to fail in. */
    CHECK_MASKED(&r, "password=[abc def", "password=[REDACTED]", 1);

    /* What it must not become: a value followed by the quote that closes
     * the string round it ends at that quote, as it always has. */
    CHECK_MASKED(&r, "{\"msg\":\"login password=abc\",\"user\":\"bob\"}",
                 "{\"msg\":\"login password=[REDACTED]\",\"user\":\"bob\"}", 1);
    CHECK_MASKED(&r, "'user=bob password=abc' and more", "'user=bob password=[REDACTED]' and more",
                 1);
    CHECK_MASKED(&r, "password: [REDACTED] again", "password: [REDACTED] again", 0);
}

/* A header's value is everything the header says. Bearer and Basic are two
 * schemes of many -- Token, ApiKey, Negotiate, NTLM, SSWS -- and with only
 * those two known, the others had the scheme's name masked and the
 * credential shipped beside it. A Cookie is a list, and its first member is
 * not the session. */
static void test_a_header_value_is_masked_whole(void)
{
    redact_rule r = header_rule();
    /* However many blanks stand between the scheme and the token. */
    CHECK_MASKED(&r, "Authorization: Bearer  abcdefghijklmnopqrstuvwxyz", "Authorization: [REDACTED]",
                 1);
    CHECK_MASKED(&r, "Authorization: Token\t9944b09199c62bcf9418ad846dd0e4bbdfc6ee4b",
                 "Authorization: [REDACTED]", 1);
    CHECK_MASKED(&r, "Authorization: Token 9944b09199c62bcf9418ad846dd0e4bbdfc6ee4b",
                 "Authorization: [REDACTED]", 1);
    CHECK_MASKED(&r, "authorization: token ghp_abcdefghijklmnopqrstuvwxyz0123456789 status=200",
                 "authorization: [REDACTED] status=200", 1);
    CHECK_MASKED(&r, "Authorization: Negotiate YIIJvwYGKwYBBQUCoIIJszCCCa8=, x: 1",
                 "Authorization: [REDACTED], x: 1", 1);
    CHECK_MASKED(&r, "Cookie: a=1; sessionid=S3ssion; theme=dark next",
                 "Cookie: [REDACTED] next", 1);
    CHECK_MASKED(&r, "Set-Cookie: sid=abc123; Path=/; HttpOnly", "Set-Cookie: [REDACTED]", 1);
    CHECK_MASKED(&r,
                 "Authorization: Digest username=\"bob\", realm=\"x\", response=\"6629fae4\" done",
                 "Authorization: [REDACTED] done", 1);
    /* The next header is the next header. */
    CHECK_MASKED(&r, "x-api-key: abc123, user-agent: curl", "x-api-key: [REDACTED], user-agent: curl",
                 1);
    CHECK_MASKED(&r, "password: abc, user: bob", "password: [REDACTED], user: bob", 1);
}

/* A value given with an equals sign ends at white space, or where the next
 * pair begins -- not at the first comma or ampersand in it. A password is
 * where such characters are. */
static void test_a_value_ends_where_the_next_pair_begins(void)
{
    redact_rule r = std_rule();
    CHECK_MASKED(&r, "password=p@ss,w0rd! user=bob", "password=[REDACTED] user=bob", 1);
    CHECK_MASKED(&r, "password=a;b&c;d user=bob", "password=[REDACTED] user=bob", 1);
    /* The lists of pairs that are written with them still are. */
    CHECK_MASKED(&r, "User(name=bob, password=x1, id=3)", "User(name=bob, password=[REDACTED], id=3)",
                 1);
    CHECK_MASKED(&r, "GET /login?password=abc&user=bob HTTP/1.1",
                 "GET /login?password=[REDACTED]&user=bob HTTP/1.1", 1);
    CHECK_MASKED(&r, "token=abc,user=bob", "token=[REDACTED],user=bob", 1);
    CHECK_MASKED(&r, "secret=abc; path=/", "secret=[REDACTED]; path=/", 1);
    CHECK_MASKED(&r, "{password=abc}", "{password=[REDACTED]}", 1);
}

/* Blanks round the separator are still a pair. Jackson's pretty printer
 * writes "key" : "value"; INI, TOML, HCL and half of all code write
 * key = value. With the separator required to touch the key, each of those
 * shipped its secret in the message. */
static void test_blanks_round_the_separator(void)
{
    redact_rule r = std_rule();
    CHECK_MASKED(&r, "{\"user\":\"bob\",\"password\" : \"hunter2\"}",
                 "{\"user\":\"bob\",\"password\" : \"[REDACTED]\"}", 1);
    CHECK_MASKED(&r, "password = hunter2", "password = [REDACTED]", 1);
    CHECK_MASKED(&r, "password =hunter2 x", "password =[REDACTED] x", 1);
    CHECK_MASKED(&r, "password= hunter2 x", "password= [REDACTED] x", 1);
    CHECK_MASKED(&r, "db_password   =   \"hunter2\"", "db_password   =   \"[REDACTED]\"", 1);
    CHECK_MASKED(&r, "secret\t:\thunter2", "secret\t:\t[REDACTED]", 1);
    /* A word with a blank after it and no separator is a word. */
    CHECK_MASKED(&r, "the password was wrong = rejected", "the password was wrong = rejected", 0);
}

/* Where a key begins and ends. A key is not always a token with nothing
 * against it: an escape letter sits in front of one in a string that was
 * serialised, some dialects quote theirs with an apostrophe, a form body
 * brackets it, and a property name is longer than a key may be while its
 * last segment is one. */
static void test_where_a_key_begins_and_ends(void)
{
    redact_rule r = header_rule();
    /* An escaped line break, then the header. */
    CHECK_MASKED(&r, "send: b'GET / HTTP/1.1\\r\\nAuthorization: Token abc\\r\\n'",
                 "send: b'GET / HTTP/1.1\\r\\nAuthorization: [REDACTED]\\r\\n'", 1);
    CHECK_MASKED(&r, "{\"stdout\":\"HOME=/root\\nPASSWORD=hunter2\\n\"}",
                 "{\"stdout\":\"HOME=/root\\nPASSWORD=[REDACTED]\\n\"}", 1);
    /* Python's dict repr. */
    CHECK_MASKED(&r, "{'user': 'bob', 'password': 'hunter2'}",
                 "{'user': 'bob', 'password': '[REDACTED]'}", 1);
    /* A quoted key with an escape letter against its quote. */
    CHECK_MASKED(&r, "x\\t\"password\":\"hunter2\"", "x\\t\"password\":\"[REDACTED]\"", 1);
    /* Rails and PHP form bodies. */
    CHECK_MASKED(&r, "user[password]=hunter2&user[name]=bob",
                 "user[password]=[REDACTED]&user[name]=bob", 1);
    /* Seventy-two bytes of property name, the last segment of which is the
     * key. */
    CHECK_MASKED(&r,
                 "spring.security.oauth2.client.registration.my-client-name.client-secret=abc123 end",
                 "spring.security.oauth2.client.registration.my-client-name.client-secret=[REDACTED] "
                 "end",
                 1);
    /* The same name quoted, as JSON writes a member's and a nested object
     * serialised into a field's value carries it. */
    CHECK_MASKED(&r,
                 "{\"spring.security.oauth2.client.registration.my-client-name.client-secret\":"
                 "\"abc123\"}",
                 "{\"spring.security.oauth2.client.registration.my-client-name.client-secret\":"
                 "\"[REDACTED]\"}",
                 1);
    /* Sixty-five bytes, one past what a key may be, is such a name too. */
    char name[66], in[128], want[128];
    memset(name, 'a', 58);
    memcpy(name + 58, "-secret", sizeof("-secret"));
    snprintf(in, sizeof(in), "%s=abc123 end", name);
    snprintf(want, sizeof(want), "%s=[REDACTED] end", name);
    CHECK_MASKED(&r, in, want, 1);
    snprintf(in, sizeof(in), "{\"%s\":\"abc123\"}", name);
    snprintf(want, sizeof(want), "{\"%s\":\"[REDACTED]\"}", name);
    CHECK_MASKED(&r, in, want, 1);
    /* An apostrophe after a word is not a key's. */
    CHECK_MASKED(&r, "the token's owner: bob", "the token's owner: bob", 0);
}

/* The two shapes that were told apart from prose too strictly. Basic's
 * credential is base64 of user:password, and that of root:root is twelve
 * characters; what tells it from a word is what it decodes to. And a PGP
 * private key's armor says BLOCK after KEY. */
static void test_short_basic_and_pgp_armor(void)
{
    redact_rule r = std_rule();
    CHECK_MASKED(&r, "the header was Basic cm9vdDpyb290 today", "the header was Basic [REDACTED] today",
                 1);
    CHECK_MASKED(&r, "Basic dXNlcjpwYXNz", "Basic [REDACTED]", 1);
    /* Words of the same length and alphabet that are not a credential. */
    CHECK_MASKED(&r, "Basic settings were applied", "Basic settings were applied", 0);
    CHECK_MASKED(&r, "Basic authentication failed", "Basic authentication failed", 0);
    CHECK_MASKED(&r, "Basic checksum mismatch", "Basic checksum mismatch", 0);

    CHECK_MASKED(&r,
                 "key: -----BEGIN PGP PRIVATE KEY BLOCK-----\nlQOYBF\n=abcd\n"
                 "-----END PGP PRIVATE KEY BLOCK----- after",
                 "key: [REDACTED] after", 1);
}

/* A match hides nothing. What stands inside a value, or is glued on behind
 * it, is scanned like any other text and found as what it is. With the
 * scan going on behind the value instead -- which is how it went -- every
 * new way of reading a pair was also a new way of taking the next pair's
 * key along with the value and leaving that pair's own value standing. Each
 * of these lines is one a comparison of the two scanners over ten million
 * random ones turned up. */
static void test_a_match_hides_nothing(void)
{
    redact_rule r = header_rule();

    /* The value runs into the key of the pair behind it, and that pair's
     * value is masked too. */
    CHECK_MASKED(&r, "token => p@ss!_db_password:\t\"hunter2\" x",
                 "token => [REDACTED]\t\"[REDACTED]\" x", 2);
    CHECK_MASKED(&r, "password: abc_x-api-key: s3cr3t next", "password: [REDACTED] [REDACTED] next",
                 2);
    /* A quoted value that is itself the key of what follows. */
    CHECK_MASKED(&r, "client-secret:\"auth\":12345 x", "client-secret:\"[REDACTED]\":[REDACTED] x", 2);
    CHECK_MASKED(&r, "'client-secret':'PASSWORD:'p@ss,w0rd!' x",
                 "'client-secret':'[REDACTED]'[REDACTED]' x", 2);
    /* A scheme and its token behind a character that was part of the
     * value. */
    CHECK_MASKED(&r, "token = x&Bearer abcdefghijklmnopqrstuvwxyz end",
                 "token = [REDACTED] [REDACTED] end", 2);
    /* A PEM block whose armor the value ended in. */
    CHECK_MASKED(&r,
                 "secret=x,-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY----- "
                 "end",
                 "secret=[REDACTED] end", 1);
    /* A credential glued into the key of a pair that matched. */
    CHECK_MASKED(&r, "id.AKIAIOSFODNN7EXAMPLE-client-secret : \"x1\" end",
                 "id.[REDACTED]-client-secret : \"[REDACTED]\" end", 2);
    /* A key glued to the end of a credential. */
    CHECK_MASKED(&r, "Basic cm9vdDpyb290cm9vdDpyb290-x-api-key: s3cr3t end",
                 "Basic [REDACTED]: [REDACTED] end", 2);
    /* A key whose opening quote closed the value before it. */
    CHECK_MASKED(&r, "password= \"a b \"token\"=>p@ss end",
                 "password= \"[REDACTED]\"token\"=>[REDACTED] end", 2);
}

/* The spans are sorted and disjoint whatever order they are found in: a
 * shape inside a key is found after the value behind that key, and a pair
 * inside a value after the value. */
static void test_spans_are_sorted_whatever_the_order(void)
{
    redact_rule r = header_rule();
    static const char line[] =
        "a.AKIAIOSFODNN7EXAMPLE-token : \"x1 password=y2\" k.AKIAIOSFODNN7EXAMPLE_secret=z3";
    redact_span sp[REDACT_MAX_SPANS];
    uint32_t    n = scan_masked(&r, line, sizeof(line) - 1, sp, REDACT_MAX_SPANS);
    CHECK_U64(n, 4);
    for (uint32_t i = 0; i < n; i++) {
        CHECK(sp[i].start < sp[i].end && sp[i].end <= sizeof(line) - 1);
        if (i)
            CHECK(sp[i].start > sp[i - 1].end);
    }
    /* The inner pair's value is inside the outer one's, and is one span
     * with it. */
    CHECK_MASKED(&r, line, "a.[REDACTED]-token : \"[REDACTED]\" k.[REDACTED]_secret=[REDACTED]", 4);
}

/* A key is the token or the tail of it behind a separator, whichever of the
 * rule's keys it is and however many of them end in the same letter -- and
 * a word that only ends like a key, or has one in its middle, is not one.
 * Every key of the rule, as the whole token and as a tail, in each of the
 * three spellings of a pair; and its neighbours that must stay. */
static void test_a_key_is_a_tokens_tail(void)
{
    static const char *const keys[] = { "password", "passwd",     "secret",      "token",
                                        "api_key",  "apikey",     "access_key",  "secret_key",
                                        "private_key", "authorization", "credential", "cookie",
                                        "session" };
    redact_rule r = { .key_count = _Countof(keys) };
    for (size_t k = 0; k < _Countof(keys); k++)
        r.keys[k] = keys[k];

    static const char *const before[] = { "", "db_", "user.", "X-", "a.b-c_" };
    static const char *const seps[]   = { "=", ": ", "=>" };
    for (size_t k = 0; k < _Countof(keys); k++) {
        for (size_t b = 0; b < _Countof(before); b++) {
            for (size_t sp = 0; sp < _Countof(seps); sp++) {
                char line[160], want[160];
                snprintf(line, sizeof(line), "at 10:42 %s%s%sv4lue-%zu end", before[b], keys[k],
                         seps[sp], k);
                snprintf(want, sizeof(want), "at 10:42 %s%s%s[REDACTED] end", before[b], keys[k],
                         seps[sp]);
                CHECK_MASKED(&r, line, want, 1);
            }
        }
        /* The key with a letter in front of it, or behind it, is another
         * word. */
        char line[160];
        snprintf(line, sizeof(line), "x%s=v4lue end", keys[k]);
        CHECK_MASKED(&r, line, line, 0);
        snprintf(line, sizeof(line), "%sx: v4lue end", keys[k]);
        CHECK_MASKED(&r, line, line, 0);
    }
    /* Words that end as a key ends, in front of a separator, by the dozen. */
    CHECK_MASKED(&r, "http://gateway:8080/ok thread: main and: then upstream=logdemo",
                 "http://gateway:8080/ok thread: main and: then upstream=logdemo", 0);
    /* The upper case of it, and the dash for the underscore. */
    CHECK_MASKED(&r, "X-API-KEY: abc123 PASSWORD=hunter2", "X-API-KEY: [REDACTED] PASSWORD=[REDACTED]",
                 2);
    /* A token shorter than every key that ends as it does, at the very start
     * of a text that has nothing in front of it: there is no tail of the
     * token to look at, and no byte before the token to read. */
    static const char shorts[] = "d=1 n: 2 y=3 e: 4 t=5 l: 6";
    char             *exact    = malloc(sizeof(shorts) - 1);
    CHECK(exact != nullptr);
    if (exact) {
        memcpy(exact, shorts, sizeof(shorts) - 1);
        redact_span sp[REDACT_MAX_SPANS];
        for (size_t from = 0; from < sizeof(shorts) - 1; from += 4)
            CHECK_U64(scan_masked(&r, exact + from, sizeof(shorts) - 1 - from, sp, REDACT_MAX_SPANS), 0);
        /* And as the name of a field, which is asked the same question. */
        char *key = malloc(1);
        CHECK(key != nullptr);
        if (key) {
            key[0]             = 'd';
            log_field fields[] = { { .key = key, .key_len = 1, .val = "v", .val_len = 1 } };
            const char *msg    = "m";
            size_t      mlen   = 1;
            CHECK_U64(redact_apply(&r, scratch(), &g_out, &msg, &mlen, fields, 1), 0);
            free(key);
        }
        free(exact);
    }
    /* A word behind a backslash may begin with an escape's letter. */
    CHECK_MASKED(&r, "line one\\ntoken=abc123 x", "line one\\ntoken=[REDACTED] x", 1);
    CHECK_MASKED(&r, "line one\\nnotes=abc123 x", "line one\\nnotes=abc123 x", 0);
}

/* ------------------------------------------------- the proof before the scan -- */

static uint32_t g_rng = 2463534242u;

static uint32_t rnd(uint32_t n)
{
    g_rng ^= g_rng << 13;
    g_rng ^= g_rng >> 17;
    g_rng ^= g_rng << 5;
    return n ? g_rng % n : 0;
}

/* Appends what fits of `str`, always leaving room for nothing more than cap
 * allows. */
static void app(char *out, size_t cap, size_t *n, const char *str)
{
    for (size_t i = 0; str[i] && *n + 1 < cap; i++)
        out[(*n)++] = str[i];
}

/* A piece of a line: a key in some spelling, a separator, a value, a shape
 * whole or cut short, something that looks like one and is not, or bytes. */
static size_t put_piece(char *out, size_t cap, const redact_rule *r)
{
    static const char *const SEPS[]   = { "=", ":", " = ", " : ", "=>", "\":\"", ": ", "'='", "]=" };
    static const char *const VALUES[] = { "hunter2", "\"quoted value\"", "'single'", "\\\"esc\\\"",
                                          "Bearer abcdefghijklmnopqrstu", "Basic cm9vdDpyb290",
                                          "x", "", "[REDACTED]", "a,b;c&d" };
    /* The Google API key in two literals, as in test_gcp_key_shapes. */
    static const char *const SHAPES[] = {
        "Bearer abcdefghijklmnopqrstuvwxyz", "bearer 0123456789abcdef", "BASIC cm9vdDpyb290",
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2ln", "eyJhbGciOiJIUzI1NiJ9.",
        "AKIAABCDEFGHIJKLMNOP", "AKIAABCDEFGHIJKLMNOPQ", ("AIza" "SyA-0123456789abcdefghijklmnopqrstu"),
        "ya29.a0AfH6SMBxxxxxxxxxxxxxxxxxxxxx", "GOOG1ABCDEFGHIJKLMNOPQRSTU",
        "-----BEGIN RSA PRIVATE KEY-----\nMIIB\n-----END RSA PRIVATE KEY-----",
        "-----BEGIN PRIVATE KEY-----", "-----BEGIN CERTIFICATE-----",
    };
    static const char *const NEAR[] = { "pass", "tok", "AKI", "eyX", "----", "Bear", "ya2", "GOO",
                                        "AIz", "oauth", "secre", "--- ", "basicly", "eyJ" };
    size_t n = 0;
    switch (rnd(7)) {
    case 0:
    case 1: { /* a key, spelled any way, with something round it */
        if (!r->key_count)
            break;
        const char *k = r->keys[rnd(r->key_count)];
        static const char *const PRE[] = { "", "", "X-", "db_", "user.", "\"", "'", "[", "\\n" };
        const char *pre = PRE[rnd(_Countof(PRE))];
        app(out, cap, &n, pre);
        for (size_t i = 0; k[i] && n + 1 < cap; i++) {
            char c = k[i];
            if (rnd(2) && c >= 'a' && c <= 'z')
                c = (char)(c - 32);
            if (c == '_' && rnd(2))
                c = '-';
            else if (c == '-' && rnd(2))
                c = '_';
            out[n++] = c;
        }
        if (*pre == '"' && n + 1 < cap)
            out[n++] = '"';
        app(out, cap, &n, SEPS[rnd(_Countof(SEPS))]);
        app(out, cap, &n, VALUES[rnd(_Countof(VALUES))]);
        break;
    }
    case 2:
        app(out, cap, &n, SHAPES[rnd(_Countof(SHAPES))]);
        break;
    case 3:
        app(out, cap, &n, NEAR[rnd(_Countof(NEAR))]);
        break;
    case 4: { /* printable */
        unsigned len = rnd(24);
        for (unsigned i = 0; i < len && n + 1 < cap; i++)
            out[n++] = (char)(' ' + rnd(95));
        break;
    }
    case 5: { /* anything at all */
        unsigned len = rnd(12);
        for (unsigned i = 0; i < len && n + 1 < cap; i++)
            out[n++] = (char)rnd(256);
        break;
    }
    default: { /* words */
        static const char *const WORDS[] = { "upstream", "http://logdemo:8080/ok", "answered",
                                             "2026-11-28T17:48:02.602+01:00", "INFO", "[nio-8080-exec-7]",
                                             "dev.logagent.logdemo.Gateway", "GET", "/api/v1/items",
                                             "\"level\":\"info\"", "{", "}", "\\" };
        app(out, cap, &n, WORDS[rnd(_Countof(WORDS))]);
        break;
    }
    }
    if (n + 1 < cap && rnd(3))
        out[n++] = rnd(4) ? ' ' : (char)",;&\t\n"[rnd(5)];
    return n;
}

/* The proof is a filter in front of the scanner, so the scanner is its
 * oracle: over lines made of every kind of piece, under rules of every
 * shape, whatever the full walk masks the proof must not clear -- and the
 * scan the agent makes, proof and all, must come to the same spans. */
static void test_the_proof_never_clears_what_is_masked(void)
{
    static const char *const POOL[] = { "password", "passwd",      "secret",     "token",
                                        "api_key",  "apikey",      "access_key", "secret_key",
                                        "private_key", "authorization", "credential", "cookie",
                                        "session",  "pw",          "sid",        "x.y-z_9" };
    static const char *const WAYS[] = { "scalar", "neon", "ssse3" };
    char        line[512] = { 0 };
    redact_span a[REDACT_MAX_SPANS], b[REDACT_MAX_SPANS];
    unsigned    lines = 0, masked = 0, cleared = 0, wrong = 0, differ = 0, ways_differ = 0;
    unsigned    ways = 0;
    for (unsigned round = 0; round < 40; round++) {
        redact_rule r = { 0 };
        unsigned    nk = rnd(6);
        for (unsigned i = 0; i < nk; i++)
            r.keys[r.key_count++] = POOL[rnd(_Countof(POOL))];
        r.shapes = rnd(32);
        if (!r.key_count && !r.shapes)
            r.shapes = REDACT_SHAPE_PEM;
        redact_plan plan;
        redact_plan_init(&plan, &r);
        for (unsigned l = 0; l < 2500; l++) {
            size_t n = 0, want = 1 + rnd(sizeof(line) - 1);
            while (n + 1 < want)
                n += put_piece(line + n, want - n, &r);
            lines++;
            uint32_t na = redact_scan_all(&r, line, n, a, REDACT_MAX_SPANS);
            uint32_t nb = scan_masked(&r, line, n, b, REDACT_MAX_SPANS);
            bool     may = redact_may_mask(&plan, line, n);
            masked += na > 0;
            cleared += !may;
            if (na && !may)
                wrong++;
            if (na != nb || memcmp(a, b, na * sizeof(*a)) != 0)
                differ++;
            /* Every way the machine has comes to the same answer, at every
             * length. */
            unsigned had = 0;
            bool     first = false;
            for (size_t w = 0; w < _Countof(WAYS); w++) {
                bool got = false;
                if (!redact_may_mask_by(&plan, WAYS[w], line, n, &got))
                    continue;
                if (had++ == 0)
                    first = got;
                else if (got != first)
                    ways_differ++;
                if (na && !got)
                    wrong++;
            }
            ways = had;
        }
    }
    CHECK(lines == 100000);
    CHECK(masked > 10000); /* the generator does make secrets */
    CHECK(cleared > 1000); /* and lines the proof can clear */
    CHECK(ways >= 2);      /* the scalar way and this machine's own */
    CHECK_U64(wrong, 0);
    CHECK_U64(differ, 0);
    CHECK_U64(ways_differ, 0);
}

/* What a node writes, cleared without a walk; and each opening, wherever it
 * stands in a text -- either side of every sixteen-byte step, in the tail the
 * last step reads moved down from the text's end, and in a text shorter than
 * a step -- not cleared. */
static void test_the_proof_clears_clean_lines(void)
{
    redact_rule r = std_rule();
    r.keys[r.key_count++] = "access_key";
    r.keys[r.key_count++] = "x.y";
    redact_plan plan;
    redact_plan_init(&plan, &r);

    static const char *const CLEAN[] = {
        "2026-11-28T17:48:02.602+01:00  INFO 1 --- [gateway] [nio-8080-exec-7] "
        "dev.logagent.logdemo.Gateway             : upstream http://logdemo:8080/ok answered 200 in 0ms",
        "upstream http://logdemo:8080/missing answered 404 in 0ms",
        "10.244.3.9 - - [28/Nov/2026:17:48:02 +0000] \"GET /api/v1/items?page=2 HTTP/1.1\" 200 512 "
        "\"-\" \"oha/1.4.6\"",
        "{\"level\":\"info\",\"ts\":\"2026-11-28T17:48:02.602Z\",\"msg\":\"request served\","
        "\"status\":200,\"duration_ms\":3}",
        "I1128 17:48:02.602903       1 controller.go:42] \"Observed a change\" pod=\"demo/web-1\"",
        "nio-8080-exec-7", "gateway", "200", "1", "0ms", "INFO",
    };
    for (size_t i = 0; i < _Countof(CLEAN); i++) {
        CHECK(!redact_may_mask(&plan, CLEAN[i], strlen(CLEAN[i])));
        redact_span sp[REDACT_MAX_SPANS];
        CHECK_U64(redact_scan_all(&r, CLEAN[i], strlen(CLEAN[i]), sp, REDACT_MAX_SPANS), 0);
    }

    static const char *const OPENINGS[] = { "PASSWORD", "Token",  "api-key", "auth", "secret",
                                            "ACCESS_KEY", "x.y", "Bearer ", "basic ", "eyJ",
                                            "AKIA", "AIza", "ya29.", "GOOG1", "-----BEGIN " };
    char text[96];
    int  missed = 0;
    for (size_t o = 0; o < _Countof(OPENINGS); o++) {
        size_t ol = strlen(OPENINGS[o]);
        for (size_t at = 0; at + ol <= 70; at++) {
            for (size_t total = at + ol; total <= 72; total += 7) {
                memset(text, 'z', sizeof(text));
                memcpy(text + at, OPENINGS[o], ol);
                missed += !redact_may_mask(&plan, text, total);
            }
        }
    }
    CHECK_U64(missed, 0);
}

/* A text shorter than a step is one step from its two halves, and a longer
 * one ends in a step whose second half is moved down from the text's end: at
 * every length up to four steps, so every length of that last half, with
 * bytes of the openings in every place, the same answer as the proof a place
 * at a time. And a text shorter than every opening is cleared without a look,
 * which is exact: none fits in it. */
static void test_texts_proven_alike_at_every_length(void)
{
    static const char *const WAYS[]  = { "neon", "ssse3" };
    static const char        ALPHA[] = "pPwWaAsSoOrRdDtTkKeEnNyYjJiIbBuUhHcC-_. =:\"0129GgZz";
    static const char *const OPENINGS[] = { "PASSWORD", "Token", "api-key", "auth", "secret",
                                            "pw", "Bearer ", "basic ", "eyJ", "AKIA",
                                            "AIza", "ya29.", "GOOG1", "-----BEGIN " };
    redact_rule r = std_rule();
    r.keys[r.key_count++] = "pw";
    redact_plan plan;
    redact_plan_init(&plan, &r);
    CHECK_U64(plan.open_min, 2);

    char     text[64];
    unsigned differ = 0, tried = 0, found = 0;
    for (size_t len = 1; len <= sizeof(text); len++) {
        for (unsigned n = 0; n < (len < 16 ? 20000u : 4000u); n++) {
            for (size_t i = 0; i < len; i++)
                text[i] = ALPHA[rnd(sizeof(ALPHA) - 1)];
            /* Half of them with an opening, or the first bytes of one -- the
             * near misses -- somewhere in them, cut off where the text ends. */
            if (rnd(2)) {
                const char *o  = OPENINGS[rnd(_Countof(OPENINGS))];
                size_t      at = rnd((uint32_t)len), ol = 1 + rnd((uint32_t)strlen(o));
                for (size_t i = 0; i < ol && at + i < len; i++)
                    text[at + i] = o[i];
            }
            bool want = false;
            differ += !redact_may_mask_by(&plan, "scalar", text, len, &want);
            found += want;
            for (size_t w = 0; w < _Countof(WAYS); w++) {
                bool got = false;
                if (!redact_may_mask_by(&plan, WAYS[w], text, len, &got))
                    continue;
                tried++;
                differ += got != want;
            }
            differ += redact_may_mask(&plan, text, len) != want;
        }
    }
    CHECK(tried >= 15 * 20000 + 49 * 4000); /* this machine has a vector way */
    CHECK(found > 30000);
    CHECK_U64(differ, 0);

    redact_rule one = { 0 };
    one.keys[one.key_count++] = "token";
    redact_plan_init(&plan, &one);
    CHECK_U64(plan.open_min, 5);
    CHECK(!redact_may_mask(&plan, "toke", 4));
    CHECK(redact_may_mask(&plan, "token", 5));
    CHECK(redact_may_mask(&plan, "a TOKEN", 7));
}

/* A terminal's colours are no part of a word: a key or a credential right
 * behind one stands at a boundary like any other. Loggers colour what they
 * write when it is piped as well -- zerolog's console writer, Traefik's --
 * and a line no parser strips comes to the redactor with the codes in it. */
static void test_colour_codes_are_boundaries(void)
{
    redact_rule r = std_rule();
    CHECK_MASKED(&r, "x \x1b[36mpassword=\x1b[0mhunter2 y", "x \x1b[36mpassword=\x1b[0m[REDACTED] y",
                 1);
    CHECK_MASKED(&r, "\x1b[32mpassword=hunter2\x1b[39m done", "\x1b[32mpassword=[REDACTED] done", 1);
    CHECK_MASKED(&r, "\x1b[1;31mDB_PASSWORD\x1b[0m=hunter2", "\x1b[1;31mDB_PASSWORD\x1b[0m=[REDACTED]",
                 1);
    CHECK_MASKED(&r, "jwt \x1b[33meyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMiJ9.sig9\x1b[0m end",
                 "jwt \x1b[33m[REDACTED]\x1b[0m end", 1);
    CHECK_MASKED(&r, "hdr \x1b[1mBearer abcdefghijklmnopqrstuvwxyz\x1b[22m",
                 "hdr \x1b[1mBearer [REDACTED]\x1b[22m", 1);
    CHECK_MASKED(&r, "key \x1b[35mAKIAIOSFODNN7EXAMPLE\x1b[0m", "key \x1b[35m[REDACTED]\x1b[0m", 1);
    /* A space is no part of a code, whatever the grammar allows. */
    CHECK_MASKED(&r, "\x1b[ eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMiJ9.sig9", "\x1b[ [REDACTED]", 1);
    /* Whatever stands before the code. */
    CHECK_MASKED(&r, "x\x1b[1mpassword=hunter2", "x\x1b[1mpassword=[REDACTED]", 1);
    /* A key with no separator is no pair, coloured or not. */
    CHECK_MASKED(&r, "\x1b[1mpassword\x1b[0m reset", "\x1b[1mpassword\x1b[0m reset", 0);
}

/* JSON may write any character as \uXXXX, and Go's encoder writes '&', '<'
 * and '>' so by default: a query string inside a JSON line has its pairs
 * behind \u0026. The key, or the credential, begins after the escape. */
static void test_unicode_escape_before_a_key(void)
{
    redact_rule r = std_rule();
    CHECK_MASKED(&r, "{\"uri\":\"/l?u=b\\u0026password=hunter2\",\"status\":200}",
                 "{\"uri\":\"/l?u=b\\u0026password=[REDACTED]\",\"status\":200}", 1);
    CHECK_MASKED(&r, "{\"q\":\"a=1\\u0026API_KEY=k3y\\u0026b=2\"}",
                 "{\"q\":\"a=1\\u0026API_KEY=[REDACTED]\\u0026b=2\"}", 1);
    CHECK_MASKED(&r, "{\"h\":\"\\u003ceyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMiJ9.sig9\\u003e\"}",
                 "{\"h\":\"\\u003c[REDACTED]\\u003e\"}", 1);
    /* Four hex digits make the escape; a word that only looks like the
     * end of one is a word. */
    CHECK_MASKED(&r, "{\"q\":\"u0026password=x\"}", "{\"q\":\"u0026password=x\"}", 0);
    CHECK_MASKED(&r, "{\"q\":\"\\u00g6password=x\"}", "{\"q\":\"\\u00g6password=x\"}", 0);
}

/* A form body's bracketed name -- user[password] -- names a secret in a JSON
 * key as it does in the body itself: as a lifted field's name, and as the
 * key of a pair in the raw line. */
static void test_bracketed_json_key(void)
{
    redact_rule r = std_rule();
    log_field   f[3];
    f[0] = (log_field){ .key = "user[password]", .key_len = 14, .val = "hunter2", .val_len = 7 };
    f[1] = (log_field){ .key = "a[b][api_key]", .key_len = 13, .val = "k3y", .val_len = 3 };
    f[2] = (log_field){ .key = "user[name]", .key_len = 10, .val = "bob", .val_len = 3 };
    const char *msg = "m";
    size_t      len = 1;
    CHECK_U64(redact_apply(&r, scratch(), &g_out, &msg, &len, f, 3), 2);
    CHECK_MEM(f[0].val, f[0].val_len, "[REDACTED]");
    CHECK_MEM(f[1].val, f[1].val_len, "[REDACTED]");
    CHECK_MEM(f[2].val, f[2].val_len, "bob");

    CHECK_MASKED(&r, "{\"user[password]\":\"hunter2\",\"user[name]\":\"bob\"}",
                 "{\"user[password]\":\"[REDACTED]\",\"user[name]\":\"bob\"}", 1);
    CHECK_MASKED(&r, "{\"user[password]\" : \"hunter2\"}", "{\"user[password]\" : \"[REDACTED]\"}",
                 1);
    CHECK_MASKED(&r, "{\\\"user[password]\\\":\\\"hunter2\\\"}",
                 "{\\\"user[password]\\\":\\\"[REDACTED]\\\"}", 1);
}

/* A value may stand on the line after its key: YAML writes a long scalar so,
 * and a block scalar always; a multiline record joins such lines with real
 * line breaks, a serialised string with escaped ones. */
/* A table full of spans masks from the last span it holds to the end: a
 * credential glued into the key whose value overflowed it lies behind that
 * span, and is masked with the rest. */
static void test_overflow_covers_a_credential_in_the_key(void)
{
    redact_rule r = std_rule();
    char        text[2048];
    size_t      at = 0;
    for (int k = 0; k < REDACT_MAX_SPANS; k++)
        at += (size_t)snprintf(text + at, sizeof(text) - at, "password=x%d ", k);
    snprintf(text + at, sizeof(text) - at, "trace-AKIAIOSFODNN7EXAMPLE-password=hunter2");
    redact_span spans[REDACT_MAX_SPANS];
    uint32_t    n = scan_masked(&r, text, strlen(text), spans, REDACT_MAX_SPANS);
    CHECK(n > 0);
    size_t glued = (size_t)(strstr(text, "AKIA") - text);
    bool   hidden = false;
    for (uint32_t k = 0; k < n; k++)
        hidden = hidden || (spans[k].start <= glued && spans[k].end > glued);
    CHECK(hidden);
}

static void test_value_on_the_next_line(void)
{
    redact_rule r = std_rule();
    CHECK_MASKED(&r, "password:\n  hunter2", "password:\n  [REDACTED]", 1);
    CHECK_MASKED(&r, "password:\r\n  hunter2\r\nuser: bob", "password:\r\n  [REDACTED]\r\nuser: bob",
                 1);
    CHECK_MASKED(&r, "password=\nhunter2", "password=\n[REDACTED]", 1);
    CHECK_MASKED(&r, "{\"log\":\"password:\\n  hunter2\"}", "{\"log\":\"password:\\n  [REDACTED]\"}",
                 1);
    /* A block scalar is every line indented as far as its first. */
    CHECK_MASKED(&r, "db:\n  password: |\n    hunter2\n    and more\n  user: bob",
                 "db:\n  password: |\n    [REDACTED]\n  user: bob", 1);
    CHECK_MASKED(&r, "secret: >-\n  folded\n\n  still\nnext: 1", "secret: >-\n  [REDACTED]\nnext: 1",
                 1);
    /* An escaped break with nothing indented behind it is no break, and the
     * value begins at the backslash -- masked with it, as it always was. */
    CHECK_MASKED(&r, "{\"log\":\"password:\\nhunter2\"}", "{\"log\":\"password:[REDACTED]\"}", 1);
    CHECK_MASKED(&r, "password=\\nimda1 x", "password=[REDACTED] x", 1);
    CHECK_MASKED(&r, "password: \\r\\nhunter2", "password: [REDACTED]", 1);
    /* A key at the end of the text has nothing to hide. */
    CHECK_MASKED(&r, "password:\n", "password:\n", 0);
}

void suite_redact(void)
{
    test_run("redact/clean_line_untouched", test_clean_line_untouched);
    test_run("redact/scan_with_no_room", test_scan_with_no_room);
    test_run("redact/logfmt_password", test_logfmt_password);
    test_run("redact/quoted_value_with_escapes", test_quoted_value_with_escapes);
    test_run("redact/colon_form", test_colon_form);
    test_run("redact/json_pair_inside_text", test_json_pair_inside_text);
    test_run("redact/serialised_pairs", test_serialised_pairs);
    test_run("redact/case_and_suffix", test_case_and_suffix);
    test_run("redact/empty_value_untouched", test_empty_value_untouched);
    test_run("redact/bearer_and_basic", test_bearer_and_basic);
    test_run("redact/doubled_scheme_under_a_key", test_doubled_scheme_under_a_key);
    test_run("redact/jwt_gate_strictness", test_jwt_gate_strictness);
    test_run("redact/colour_codes_are_boundaries", test_colour_codes_are_boundaries);
    test_run("redact/unicode_escape_before_a_key", test_unicode_escape_before_a_key);
    test_run("redact/bracketed_json_key", test_bracketed_json_key);
    test_run("redact/value_on_the_next_line", test_value_on_the_next_line);
    test_run("redact/aws_key_boundaries", test_aws_key_boundaries);
    test_run("redact/gcp_key_shapes", test_gcp_key_shapes);
    test_run("redact/pem_block", test_pem_block);
    test_run("redact/pem_as_a_keyed_value", test_pem_as_a_keyed_value);
    test_run("redact/mask_idempotent", test_mask_idempotent);
    test_run("redact/overflow_covers_a_credential_in_the_key",
             test_overflow_covers_a_credential_in_the_key);
    test_run("redact/fields_masking", test_fields_masking);
    test_run("redact/a_long_field_name_is_read_by_its_tail", test_a_long_field_name_is_read_by_its_tail);
    test_run("redact/short_values", test_short_values);
    test_run("redact/texts_proven_alike_at_every_length",
             test_texts_proven_alike_at_every_length);
    test_run("redact/span_overflow_fails_closed", test_span_overflow_fails_closed);
    test_run("redact/utf8_value_whole", test_utf8_value_whole);
    test_run("redact/shape_after_a_long_token", test_shape_after_a_long_token);
    test_run("redact/plain_words_and_keys", test_plain_words_and_keys);
    test_run("redact/plan_is_the_rule", test_plan_is_the_rule);
    test_run("redact/near_misses_cost_a_walk", test_near_misses_cost_a_walk);
    test_run("redact/a_wrapped_value_is_masked_whole", test_a_wrapped_value_is_masked_whole);
    test_run("redact/a_header_value_is_masked_whole", test_a_header_value_is_masked_whole);
    test_run("redact/a_value_ends_where_the_next_pair_begins",
             test_a_value_ends_where_the_next_pair_begins);
    test_run("redact/blanks_round_the_separator", test_blanks_round_the_separator);
    test_run("redact/where_a_key_begins_and_ends", test_where_a_key_begins_and_ends);
    test_run("redact/short_basic_and_pgp_armor", test_short_basic_and_pgp_armor);
    test_run("redact/a_match_hides_nothing", test_a_match_hides_nothing);
    test_run("redact/a_key_is_a_tokens_tail", test_a_key_is_a_tokens_tail);
    test_run("redact/spans_are_sorted_whatever_the_order", test_spans_are_sorted_whatever_the_order);
    test_run("redact/the_proof_never_clears_what_is_masked",
             test_the_proof_never_clears_what_is_masked);
    test_run("redact/the_proof_clears_clean_lines", test_the_proof_clears_clean_lines);
    arena_free(&g_scratch);
    buf_free(&g_out);
}
