#include <stdio.h>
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
        uint32_t found = redact_scan(&r, line, n, spans, REDACT_MAX_SPANS);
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
    CHECK_U64(redact_scan(&r, line, strlen(line), spans, 0), 0);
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
    /* An API key is AIza + exactly 35 more; one short is some other token. */
    CHECK_MASKED(&r, "key AIzaSyC93b4Fak3K3yF0rT3st1ngPurp0s3XYZW set", "key [REDACTED] set", 1);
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
    test_run("redact/aws_key_boundaries", test_aws_key_boundaries);
    test_run("redact/gcp_key_shapes", test_gcp_key_shapes);
    test_run("redact/pem_block", test_pem_block);
    test_run("redact/pem_as_a_keyed_value", test_pem_as_a_keyed_value);
    test_run("redact/mask_idempotent", test_mask_idempotent);
    test_run("redact/fields_masking", test_fields_masking);
    test_run("redact/span_overflow_fails_closed", test_span_overflow_fails_closed);
    test_run("redact/utf8_value_whole", test_utf8_value_whole);
    test_run("redact/shape_after_a_long_token", test_shape_after_a_long_token);
    test_run("redact/plain_words_and_keys", test_plain_words_and_keys);
    test_run("redact/plan_is_the_rule", test_plan_is_the_rule);
    test_run("redact/near_misses_cost_a_walk", test_near_misses_cost_a_walk);
    arena_free(&g_scratch);
    buf_free(&g_out);
}
