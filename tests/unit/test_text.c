/* Parsers for the formats that are not JSON.
 *
 * Every line in here was copied out of a real Istio 1.30 sidecar running in
 * the development cluster, not written from memory of the format. That is the
 * whole point of these tests: the formats are somebody else's and the only
 * thing worth asserting against is what they actually emit.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "parse.h"
#include "record.h"
#include "suites.h"
#include "test.h"
#include "text.h"

static json_parse_config limits(void)
{
    json_parse_config c;
    parse_config_defaults(&c);
    return c;
}

/* The value of one lifted field, or nullptr. */
static const char *field(const parsed_line *pl, const char *key, size_t *len)
{
    size_t klen = strlen(key);
    for (uint32_t i = 0; i < pl->field_count; i++) {
        if (pl->fields[i].key_len == klen && memcmp(pl->fields[i].key, key, klen) == 0) {
            *len = pl->fields[i].val_len;
            return pl->fields[i].val;
        }
    }
    *len = 0;
    return nullptr;
}

static bool field_is(const parsed_line *pl, const char *key, const char *want)
{
    size_t      len;
    const char *v = field(pl, key, &len);
    return v && len == strlen(want) && memcmp(v, want, len) == 0;
}

/* One scratch arena for every test here, freed at the suite's end so the
 * valgrind target sees an empty table -- the same reasoning the runner
 * applies to the metric registry and the logger. */
static arena g_scratch;
static bool  g_scratch_ready;

static arena *scratch_arena(void)
{
    if (!g_scratch_ready) {
        arena_init(&g_scratch, 8192);
        g_scratch_ready = true;
    }
    return &g_scratch;
}

static parsed_line run(text_mode mode, const char *line)
{
    arena *a = scratch_arena();
    arena_reset(a);

    parsed_line       pl  = { 0 };
    json_parse_config cfg = limits();

    /* Deliberately pre-filled, even though the pipeline no longer does this:
     * a text parser must not depend on what a parser that declined the line
     * left behind. That coupling was a real bug once. */
    pl.msg     = line;
    pl.msg_len = strlen(line);

    text_parse(mode, a, &cfg, line, strlen(line), &pl);
    return pl;
}

/* ------------------------------------------------------------- logfmt -- */

static void test_logfmt(void)
{
    parsed_line pl = run(TEXT_LOGFMT,
                         "starting up component=pilot version=1.30.3 msg=\"all good now\"");
    CHECK(pl.matched);
    CHECK(field_is(&pl, "component", "pilot"));
    CHECK(field_is(&pl, "version", "1.30.3"));

    /* msg is the record's message, not one of its fields: a quoted value keeps
     * its spaces and loses its quotes. */
    CHECK(pl.msg_len == strlen("all good now"));
    CHECK(memcmp(pl.msg, "all good now", pl.msg_len) == 0);
    size_t len;
    CHECK(field(&pl, "msg", &len) == nullptr);

    /* A line with no pairs in it is not logfmt, and saying so leaves it to
     * travel as an ordinary message rather than as an empty parse. */
    pl = run(TEXT_LOGFMT, "just a sentence with no pairs");
    CHECK(!pl.matched);
    CHECK_U64(pl.field_count, 0);
}

/* A repeated key is one field, and it is the first one.
 *
 * A logged command line is where this comes from -- `--source=a --source=b` is
 * two well-formed logfmt pairs sharing a key. It matters beyond tidiness: a
 * sink that maps fields onto a keyed namespace refuses the repeat, and Cloud
 * Logging refuses the whole request rather than the entry, permanently. The
 * JSON lifter has always collapsed these; this is the text side agreeing. */
static void test_logfmt_repeated_key(void)
{
    parsed_line pl = run(TEXT_LOGFMT,
                         "msg=start --source=a keep=x --source=b trip=1 trip=2 trip=3");
    CHECK(pl.matched);
    CHECK(field_is(&pl, "--source", "a"));
    CHECK(field_is(&pl, "trip", "1"));
    CHECK(field_is(&pl, "keep", "x"));

    /* Two fields, not five: one --source, one trip, one keep -- and msg is the
     * message rather than a field. */
    CHECK_U64(pl.field_count, 3);

    /* Keys that merely share a fingerprint are not collapsed. The gate is a
     * length and two end bytes, so these three collide on it and must still
     * survive the exact comparison behind it. */
    pl = run(TEXT_LOGFMT, "aXc=1 aYc=2 aZc=3");
    CHECK(pl.matched);
    CHECK_U64(pl.field_count, 3);
    CHECK(field_is(&pl, "aXc", "1"));
    CHECK(field_is(&pl, "aYc", "2"));
    CHECK(field_is(&pl, "aZc", "3"));
}

/* A key is a name: it has a letter or a digit in it. A dash, a dot and an
 * underscore are key characters and are not keys, and where they stand in
 * front of an equals sign is a line of code in a program's output --
 * "bytes -= n" -- which is not a pair. Lifted, it is a field called "-" that
 * no destination can name, and one of them refuses the whole request it
 * arrives in. */
static void test_logfmt_a_key_is_a_name(void)
{
    parsed_line pl = run(TEXT_LOGFMT,
                         "    q->bytes -= record_footprint(r); _=y .=x --=z kept=1 -v=2 _a=3");
    CHECK(pl.matched);
    CHECK_U64(pl.field_count, 3);
    CHECK(field_is(&pl, "kept", "1"));
    CHECK(field_is(&pl, "-v", "2"));
    CHECK(field_is(&pl, "_a", "3"));
    size_t len;
    CHECK(field(&pl, "-", &len) == nullptr);
    CHECK(field(&pl, "_", &len) == nullptr);
    CHECK(field(&pl, ".", &len) == nullptr);
    CHECK(field(&pl, "--", &len) == nullptr);

    /* With nothing else on it, such a line is not logfmt at all. */
    pl = run(TEXT_LOGFMT, "    q->bytes -= record_footprint(r);");
    CHECK(!pl.matched);
    CHECK_U64(pl.field_count, 0);

    /* The same in the pairs that trail another format's line. */
    pl = run(TEXT_GO, "2026/08/22 13:20:12 INFO queue deep: n -= 4 ._=1 component=store");
    CHECK(pl.matched);
    CHECK(field_is(&pl, "component", "store"));
    CHECK(field(&pl, "-", &len) == nullptr);
    CHECK(field(&pl, "._", &len) == nullptr);
}

/* A line copied out of the Grafana running in the development cluster. Its
 * timestamp key is "t", its level is a pair, and everything else is context --
 * which is exactly the shape a viewer needs to be told about. */
static void test_logfmt_grafana(void)
{
    parsed_line pl =
        run(TEXT_LOGFMT,
            "logger=cleanup t=2026-08-22T13:30:12.077449378Z level=info "
            "msg=\"Completed cleanup jobs\" duration=1.798887ms");
    CHECK(pl.matched);

    CHECK(pl.has_ts);
    CHECK(pl.severity == LOG_SEV_INFO);
    CHECK(pl.msg_len == strlen("Completed cleanup jobs"));
    CHECK(memcmp(pl.msg, "Completed cleanup jobs", pl.msg_len) == 0);

    /* The rest travels as structured metadata. */
    CHECK(field_is(&pl, "logger", "cleanup"));
    CHECK(field_is(&pl, "duration", "1.798887ms"));

    /* And the three that became the record are not also fields. */
    size_t len;
    CHECK(field(&pl, "t", &len) == nullptr);
    CHECK(field(&pl, "level", &len) == nullptr);
    CHECK(field(&pl, "msg", &len) == nullptr);
}

/* -------------------------------------------------------------- istio -- */

/* Copied from the sidecar: tab-separated, with a scope. */
static void test_istio_operational_line(void)
{
    parsed_line pl = run(TEXT_ISTIO,
                         "2026-08-22T13:10:33.737257Z\terror\tcontrollers\t"
                         "error handling istio-validator-istio-system\tcontroller=validation");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_ERROR);
    CHECK(pl.has_ts);
    CHECK(field_is(&pl, "scope", "controllers"));
    CHECK(field_is(&pl, "controller", "validation"));
    CHECK(strncmp(pl.msg, "error handling", 14) == 0);
}

/* The trailing pairs are context, not part of the message. This line is real:
 * "id=2" used to arrive twice, once as metadata and once glued to the end of
 * the message. */
/* One tab is not yet an istio line. Declining must leave the output
 * untouched -- the AUTO probe and the ISTIO cascade both rely on it -- or a
 * timestamp left behind replaces the CRI clock on a line nothing matched. */
static void test_istio_decline_leaves_no_trace(void)
{
    parsed_line pl = run(TEXT_ISTIO, "2026-08-22T13:10:33.737257Z\tonly one tab");
    CHECK(!pl.matched);
    CHECK(!pl.has_ts);
}

static void test_istio_message_excludes_trailing_pairs(void)
{
    parsed_line pl = run(TEXT_ISTIO,
                         "2026-08-22T13:20:12.346879Z\tinfo\tads\t"
                         "connected to delta upstream XDS server: istiod.istio-system.svc:15012"
                         "\tid=2");
    CHECK(pl.matched);
    CHECK(field_is(&pl, "scope", "ads"));
    CHECK(field_is(&pl, "id", "2"));

    const char *want = "connected to delta upstream XDS server: istiod.istio-system.svc:15012";
    CHECK(pl.msg_len == strlen(want));
    CHECK(memcmp(pl.msg, want, pl.msg_len) == 0);

    /* And a message that happens to contain an '=' is still a message: the
     * trailing chunk only counts as pairs when all of it is pairs. */
    pl = run(TEXT_ISTIO, "2026-08-22T13:20:12.346879Z\tinfo\tcache\tGET /a?b=c took 3ms");
    CHECK(pl.matched);
    CHECK(strncmp(pl.msg, "GET /a?b=c took 3ms", pl.msg_len) == 0);
}

/* And without one, which is what most of them look like. */
/* A message with a tab in it. istio does not usually emit one, but the format
 * gives the message no way to escape a tab, so anything a workload logs through
 * it can contain one -- and everything past the fourth tab-separated chunk used
 * to be dropped from the message entirely rather than kept. */
/* A tab that ends the line is not a chunk: the message stays the message
 * rather than being filed as the scope of an empty one. */
static void test_istio_trailing_tab(void)
{
    parsed_line pl = run(TEXT_ISTIO, "2026-08-22T13:20:12.346879Z\tinfo\tconnected to upstream\t");
    CHECK(pl.matched);
    size_t n = 0;
    CHECK(field(&pl, "scope", &n) == nullptr);
    CHECK(pl.msg_len == strlen("connected to upstream"));
    CHECK(memcmp(pl.msg, "connected to upstream", pl.msg_len) == 0);
}

/* Envoy's shape or nothing. A hand-rolled "[<clock>] message" prefix is
 * common, and read as an access log its words become response codes and
 * byte counts. */
static void test_envoy_needs_a_request_and_a_status(void)
{
    parsed_line pl = run(TEXT_ISTIO, "[2026-08-24T10:00:00Z] Starting server on port 8080");
    CHECK(!pl.matched);
    size_t n = 0;
    CHECK(field(&pl, "response_code", &n) == nullptr);

    pl = run(TEXT_ISTIO, "[2026-08-24T10:00:00.000Z] INFO: worker 3 ready after 12 ms");
    CHECK(!pl.matched);

    /* And a TCP line, whose request is "- - -", lifts no method, path or
     * protocol for it. */
    pl = run(TEXT_ISTIO,
             "[2026-08-24T10:00:00.000Z] \"- - -\" 0 UF,URX via_upstream - \"-\" 0 0 5 - \"-\" "
             "\"-\" \"-\" \"-\" \"10.0.0.1:443\" outbound|443||svc 10.1.1.1:5000 10.0.0.2:443 "
             "10.0.0.3:50000 - -");
    CHECK(pl.matched);
    CHECK(field(&pl, "method", &n) == nullptr);
    CHECK(field(&pl, "path", &n) == nullptr);
    CHECK(field(&pl, "protocol", &n) == nullptr);
    CHECK(field_is(&pl, "response_code", "0"));
}

/* A status is three digits: "2000" is something else, and the line is not an
 * access log. */
static void test_nginx_status_is_three_digits(void)
{
    parsed_line pl = run(TEXT_NGINX,
                         "127.0.0.1 - - [24/Aug/2026:10:49:01 +0000] \"GET / HTTP/1.1\" 2000 5 "
                         "\"-\" \"Wget\" \"-\"");
    CHECK(!pl.matched);
}

static void test_istio_tabs_inside_the_message(void)
{
    parsed_line pl = run(TEXT_ISTIO,
                         "2026-08-22T13:20:12.346879Z\tinfo\tads\t"
                         "column one\tcolumn two\tcolumn three");
    CHECK(pl.matched);
    CHECK(field_is(&pl, "scope", "ads"));

    const char *want = "column one\tcolumn two\tcolumn three";
    CHECK_U64(pl.msg_len, strlen(want));
    CHECK(pl.msg_len == strlen(want) && memcmp(pl.msg, want, pl.msg_len) == 0);
}

static void test_istio_operational_without_scope(void)
{
    parsed_line pl = run(TEXT_ISTIO, "2026-08-22T13:20:12.346879Z\tinfo\tFLAG: --concurrency=\"0\"");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_INFO);
    CHECK(pl.has_ts);
    CHECK(strncmp(pl.msg, "FLAG:", 5) == 0);
}

/* Parts of the sidecar use Go's standard logger instead. */
static void test_istio_go_standard_line(void)
{
    parsed_line pl = run(TEXT_ISTIO,
                         "2026/08/22 13:20:12 INFO GOMEMLIMIT is already set, skipping "
                         "package=github.com/KimMachineGun/automemlimit/memlimit "
                         "GOMEMLIMIT=1073741824");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_INFO);
    CHECK(field_is(&pl, "GOMEMLIMIT", "1073741824"));
}

/* -------------------------------------------------------------- go std -- */

static bool msg_is(const parsed_line *pl, const char *want)
{
    size_t n = strlen(want);
    return pl->msg_len == n && memcmp(pl->msg, want, n) == 0;
}

/* Go's standard logger as a mode of its own: what a binary writes when
 * nobody chose a logging library. Every optional piece -- level, caller,
 * pairs -- in every seat it actually appears in. */
static void test_go_std_console(void)
{
    parsed_line pl = run(TEXT_GO, "2026/08/22 13:20:12 INFO starting server port=8080");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_INFO);
    CHECK(!pl.has_ts);
    CHECK(field_is(&pl, "port", "8080"));
    CHECK(msg_is(&pl, "starting server port=8080"));

    /* The Lmicroseconds flag widens the clock. */
    pl = run(TEXT_GO, "2026/08/22 13:20:12.123456 WARN disk nearly full");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_WARN);
    CHECK(msg_is(&pl, "disk nearly full"));

    /* log.Printf carries no level at all; the clock still comes off. */
    pl = run(TEXT_GO, "2026/08/22 13:20:12 starting server on :8080");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_UNKNOWN);
    CHECK(msg_is(&pl, "starting server on :8080"));

    /* Lshortfile puts the file:line before the message. */
    pl = run(TEXT_GO, "2026/08/22 13:20:12 server.go:42: listening");
    CHECK(pl.matched);
    CHECK(field_is(&pl, "caller", "server.go:42"));
    CHECK(msg_is(&pl, "listening"));

    /* The printf convention: any-case level with the colon meant as one. */
    pl = run(TEXT_GO, "2026/08/22 13:20:12 error: connection refused");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_ERROR);
    CHECK(msg_is(&pl, "connection refused"));

    /* A lower-case bare word may just open a sentence, and stays one. */
    pl = run(TEXT_GO, "2026/08/22 13:20:12 error rate is low");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_UNKNOWN);
    CHECK(msg_is(&pl, "error rate is low"));

    /* Nor is a number one, bare or with a colon: log.Printf("%d ...") opens
     * with a count, a status, a duration, which syslog's and bunyan's
     * numbering would read as ERROR, FATAL and WARN -- and take out of the
     * message. */
    static const char *const counted[] = {
        "2026/08/22 13:20:12 3 workers started", "2026/08/22 13:20:12 0 rows affected",
        "2026/08/22 13:20:12 404 not found",     "2026/08/22 13:20:12 200 GET /healthz 1.2ms",
        "2026/08/22 13:20:12 3: workers started",
    };
    for (size_t k = 0; k < _Countof(counted); k++) {
        pl = run(TEXT_GO, counted[k]);
        CHECK(pl.matched);
        CHECK(pl.severity == LOG_SEV_UNKNOWN);
        CHECK(msg_is(&pl, counted[k] + strlen("2026/08/22 13:20:12 ")));
    }

    /* The haproxy ingress controller's order: level first, then file:line. */
    pl = run(TEXT_GO, "2024/07/26 20:23:24 INFO    controller/monitor.go:118  restart required");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_INFO);
    CHECK(field_is(&pl, "caller", "controller/monitor.go:118"));
    CHECK(msg_is(&pl, "restart required"));

    /* slog's fine-grained spelling still reads as its base level. */
    pl = run(TEXT_GO, "2026/08/22 13:20:12 DEBUG+3 cache warm");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_DEBUG);

    /* A URL's port is not a caller. */
    pl = run(TEXT_GO, "2026/08/22 13:20:12 INFO http://x.com/a:8080 down");
    CHECK(pl.matched);
    size_t      flen;
    const char *fv = field(&pl, "caller", &flen);
    CHECK(fv == nullptr);
    CHECK(msg_is(&pl, "http://x.com/a:8080 down"));

    /* The istio sidecar's stderr voice -- the line whose haproxy claim once
     * cost a fleet its access-log severities. */
    pl = run(TEXT_GO, "2026/08/25 14:07:21 INFO GOMEMLIMIT is already set, skipping "
                      "package=github.com/KimMachineGun/automemlimit/memlimit "
                      "GOMEMLIMIT=1073741824");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_INFO);
    CHECK(field_is(&pl, "GOMEMLIMIT", "1073741824"));

    /* A bracket after the clock is nginx's error voice, not claimed here. */
    CHECK(!run(TEXT_GO, "2026/08/22 13:20:12 [error] 44#44: *8 open() failed").matched);
    /* Not the clock's shape: a short date, a short time, prose. */
    CHECK(!run(TEXT_GO, "2026/8/22 13:20:12 INFO m").matched);
    CHECK(!run(TEXT_GO, "2026/08/22 13:20 INFO m").matched);
    CHECK(!run(TEXT_GO, "2026/08/22 was warn day").matched);

    /* The logfmt tail is gated on pairs through and through: a foreign line
     * with one stray equals sign must decline, so the auto memo can move. */
    pl = run(TEXT_GO, "level=warn msg=\"queue deep\" component=store");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_WARN);
    CHECK(!run(TEXT_GO, "plain prose with one stray=pair inside").matched);
}

/* The chain claims the generic Go voice as itself, ahead of the haproxy
 * ingress-controller voice that wears the same shape -- a fresh istio
 * sidecar file opens with exactly this stderr line, and haproxy claiming it
 * is how six minutes of access logs once shipped without a severity. */
static void test_go_std_auto_detected(void)
{
    arena            *a   = scratch_arena();
    json_parse_config cfg = limits();

    parsed_line pl = { 0 };
    const char *gm = "2026/08/25 14:07:21 INFO GOMEMLIMIT is already set, skipping "
                     "package=github.com/KimMachineGun/automemlimit/memlimit "
                     "GOMEMLIMIT=1073741824";
    CHECK(text_detect(a, &cfg, gm, strlen(gm), &pl, TEXT_NONE) == TEXT_GO);
    CHECK(pl.matched && pl.severity == LOG_SEV_INFO);

    /* The ingress controller's own line is the same voice, and now says so. */
    memset(&pl, 0, sizeof(pl));
    const char *ic = "2024/07/26 20:23:24 INFO    controller/monitor.go:118  restart required";
    CHECK(text_detect(a, &cfg, ic, strlen(ic), &pl, TEXT_NONE) == TEXT_GO);
    CHECK(pl.matched && field_is(&pl, "caller", "controller/monitor.go:118"));

    /* nginx's slash-dated error voice still lands on nginx. */
    memset(&pl, 0, sizeof(pl));
    const char *ng = "2026/08/24 10:49:01 [error] 44#44: *8 open() \"/x\" failed, "
                     "client: 10.0.0.9, server: localhost";
    CHECK(text_detect(a, &cfg, ng, strlen(ng), &pl, TEXT_NONE) == TEXT_NGINX);
    CHECK(pl.matched && pl.severity == LOG_SEV_ERROR);

    /* The sidecar's dash-dated tab voice still lands on istio. */
    memset(&pl, 0, sizeof(pl));
    const char *fl = "2026-08-25T14:07:21.210225Z\tinfo\tFLAG: --concurrency=\"0\"";
    CHECK(text_detect(a, &cfg, fl, strlen(fl), &pl, TEXT_NONE) == TEXT_ISTIO);

    /* haproxy's traffic voice keeps its claim. */
    memset(&pl, 0, sizeof(pl));
    const char *hap = "127.0.0.1:33318 [15/Oct/2003:08:31:57.130] px-http px-http/srv1 "
                      "6559/0/7/147/6723 200 243 - - ---- 5/3/3/1/0 0/0 \"HEAD / HTTP/1.0\"";
    CHECK(text_detect(a, &cfg, hap, strlen(hap), &pl, TEXT_NONE) == TEXT_HAPROXY);

    /* And spring's dash-dated console never looked slash-dated. */
    memset(&pl, 0, sizeof(pl));
    const char *sp = "2026-08-24T10:11:33.100Z  WARN 1 --- [main] d.l.Noise : queue deep";
    CHECK(text_detect(a, &cfg, sp, strlen(sp), &pl, TEXT_NONE) == TEXT_SPRING);
}

/* Every voice changing to every other voice: with any stream memo as the
 * hint, a line of any format must yield that format's own answer. The hint
 * may accelerate detection, never distort it -- a hinted claim carries the
 * severity the full chain would have found (possibly under a sibling mode
 * that reads the same shape the same way), and a declined hint falls
 * through to the chain. Bare prose claims nothing under any hint and leaves
 * the record untouched, so the memo it did not move stays available for the
 * next recognisable line. */
static void test_every_voice_after_every_other(void)
{
    static const struct {
        const char  *name;
        text_mode    mode; /* what the unhinted chain answers */
        const char  *line;
        log_severity sev;
    } V[] = {
        { "spring", TEXT_SPRING,
          "2026-08-24T10:11:33.100Z  WARN 1 --- [main] d.l.Noise : queue deep",
          LOG_SEV_WARN },
        { "klog", TEXT_KLOG,
          "E0203 21:49:52.058394       1 controller.go:157] \"re-queuing item due to error "
          "processing\" err=\"ACME client not initialised\"",
          LOG_SEV_ERROR },
        { "nats", TEXT_NATS, "[7] 2025/02/05 23:24:52.677852 [INF] Starting nats-server",
          LOG_SEV_INFO },
        { "go", TEXT_GO,
          "2026/08/25 14:07:21 INFO GOMEMLIMIT is already set, skipping "
          "package=github.com/KimMachineGun/automemlimit/memlimit GOMEMLIMIT=1073741824",
          LOG_SEV_INFO },
        { "haproxy-diag", TEXT_HAPROXY, "[NOTICE]   (1) : New worker (8) forked",
          LOG_SEV_NOTICE },
        { "haproxy-traffic", TEXT_HAPROXY,
          "127.0.0.1:33318 [15/Oct/2003:08:31:57.130] px-http px-http/srv1 "
          "6559/0/7/147/6723 200 243 - - ---- 5/3/3/1/0 0/0 \"HEAD / HTTP/1.0\"",
          LOG_SEV_INFO },
        { "node", TEXT_NODE, "[20:18:42.698] INFO (1): order accepted", LOG_SEV_INFO },
        { "envoy-access", TEXT_ISTIO,
          "[2026-08-25T13:53:33.644Z] \"GET /boom HTTP/1.1\" 500 - via_upstream - \"-\" 0 5 "
          "30 30 \"-\" \"oha/1.15.0\" \"43250c38-af5d-4f06-937d-cc8a3673b6b3\" "
          "\"logdemo:8080\" \"10.244.0.41:8080\" inbound|8080|| 127.0.0.6:41129 "
          "10.244.0.41:8080 10.244.0.12:34012 - default",
          LOG_SEV_ERROR },
        { "istio-tab", TEXT_ISTIO,
          "2026-08-25T14:07:21.210225Z\tinfo\tFLAG: --concurrency=\"0\"", LOG_SEV_INFO },
        { "nginx-access", TEXT_NGINX,
          "10.0.0.9 - - [24/Aug/2026:10:49:01 +0000] \"GET /b HTTP/1.1\" 404 5 \"-\" \"x\"",
          LOG_SEV_WARN },
        { "nginx-error", TEXT_NGINX,
          "2026/08/24 10:49:01 [error] 44#44: *8 open() \"/x\" failed, client: 10.0.0.9",
          LOG_SEV_ERROR },
        { "redis", TEXT_REDIS, "1:M 06 Jan 2021 02:19:16.201 * Ready to accept connections",
          LOG_SEV_NOTICE },
        { "varnish", TEXT_VARNISH,
          "Debug: Version: varnish-6.0.18 revision 38d88c9ede52a19a2d7bbae3", LOG_SEV_DEBUG },
        { "nextjs", TEXT_NEXTJS, " \xe2\x9a\xa0 metadata.metadataBase is not set",
          LOG_SEV_WARN },
        { "zerolog", TEXT_ZEROLOG, "2024-04-09T06:49:32Z INF Stats collection is enabled.",
          LOG_SEV_INFO },
        { "logfmt", TEXT_LOGFMT,
          "time=\"2025-10-01T11:20:26Z\" level=info msg=\"finished call\" grpc.code=OK",
          LOG_SEV_INFO },
        { "postgres", TEXT_POSTGRES,
          "2026-09-07 11:03:55.845 UTC [81] ERROR:  duplicate key value violates unique "
          "constraint \"users_pkey\"",
          LOG_SEV_ERROR },
        { "pgpool", TEXT_POSTGRES,
          "2026-09-07 11:02:55: pid 174: WARNING:  failed to open status file at: "
          "\"/var/log/pgpool/pgpool_status\"",
          LOG_SEV_WARN },
    };

    arena            *a   = scratch_arena();
    json_parse_config cfg = limits();

    /* The chain's own answers first: the baseline every hinted run below
     * must reproduce. */
    for (size_t b = 0; b < _Countof(V); b++) {
        parsed_line pl = { 0 };
        arena_reset(a);
        text_mode won = text_detect(a, &cfg, V[b].line, strlen(V[b].line), &pl, TEXT_NONE);
        if (won != V[b].mode || !pl.matched || pl.severity != V[b].sev)
            fprintf(stderr, "  baseline %s: mode %s, matched %d, severity %d\n", V[b].name,
                    text_mode_name(won), (int)pl.matched, (int)pl.severity);
        CHECK(won == V[b].mode);
        CHECK(pl.matched && pl.severity == V[b].sev);
    }

    for (size_t h = 0; h < _Countof(V); h++) {
        for (size_t b = 0; b < _Countof(V); b++) {
            parsed_line pl = { 0 };
            arena_reset(a);
            text_mode won =
                text_detect(a, &cfg, V[b].line, strlen(V[b].line), &pl, V[h].mode);
            if (won == TEXT_NONE || !pl.matched || pl.severity != V[b].sev)
                fprintf(stderr, "  %s then %s: mode %s, matched %d, severity %d\n",
                        V[h].name, V[b].name, text_mode_name(won), (int)pl.matched,
                        (int)pl.severity);
            CHECK(won != TEXT_NONE);
            CHECK(pl.matched);
            CHECK(pl.severity == V[b].sev);
        }
    }

    /* Bare prose after every voice. */
    const char *bare = "   Hello! just some words with no format at all";
    for (size_t h = 0; h < _Countof(V); h++) {
        parsed_line pl = { 0 };
        pl.msg     = bare;
        pl.msg_len = strlen(bare);
        arena_reset(a);
        text_mode won = text_detect(a, &cfg, bare, strlen(bare), &pl, V[h].mode);
        if (won != TEXT_NONE)
            fprintf(stderr, "  %s then prose: claimed as %s\n", V[h].name, text_mode_name(won));
        CHECK(won == TEXT_NONE);
        CHECK(!pl.matched);
        CHECK(pl.severity == LOG_SEV_UNKNOWN);
        CHECK(pl.msg == bare && pl.msg_len == strlen(bare));
    }

    /* And lines shaped like the voices a settled mode reads beyond what the
     * chain does -- winston's "level: message" and a runtime's Error-led
     * head are a settled node stream's, and in another stream a sentence --
     * read after every voice as the chain reads them with none: what a
     * stream showed before, which a restart or a rotation forgets, does not
     * change how a line is read. */
    static const char *const LIKE[] = {
        "warn: disk low",
        "error: the build failed, see above",
        "note: retrying in 5s",
        "TypeError: Cannot read properties of undefined (reading 'name')",
    };
    for (size_t p = 0; p < _Countof(LIKE); p++) {
        const char *line = LIKE[p];
        size_t      n    = strlen(line);
        parsed_line base = { 0 };
        base.msg         = line;
        base.msg_len     = n;
        arena_reset(a);
        text_mode chain = text_detect(a, &cfg, line, n, &base, TEXT_NONE);
        char      want[256];
        snprintf(want, sizeof(want), "%.*s", (int)base.msg_len, base.msg);
        for (size_t h = 0; h < _Countof(V); h++) {
            parsed_line pl = { 0 };
            pl.msg         = line;
            pl.msg_len     = n;
            arena_reset(a);
            text_mode won = text_detect(a, &cfg, line, n, &pl, V[h].mode);
            bool      same = won == chain && pl.matched == base.matched &&
                        pl.severity == base.severity && pl.msg_len == strlen(want) &&
                        memcmp(pl.msg, want, pl.msg_len) == 0;
            if (!same)
                fprintf(stderr, "  %s then \"%s\": %s, severity %d; with none: %s, severity %d\n",
                        V[h].name, line, text_mode_name(won), (int)pl.severity,
                        text_mode_name(chain), (int)base.severity);
            CHECK(same);
        }
    }
}

/* --------------------------------------------------------------- envoy -- */

#define ACCESS_500                                                                            \
    "[2026-08-22T13:21:06.564Z] \"GET /boom HTTP/1.1\" 500 - via_upstream - \"-\" 0 5 0 0 "    \
    "\"-\" \"curl/8.14.1\" \"d87d23ea-0647-433c-8ee6-6f5e782b2579\" \"logdemo:8080\" "         \
    "\"10.244.0.26:8080\" inbound|8080|| 127.0.0.6:42005 10.244.0.26:8080 "                    \
    "10.244.0.27:57110 outbound_.8080_._.logdemo.demo.svc.cluster.local default"

#define ACCESS_200                                                                            \
    "[2026-08-22T13:21:06.558Z] \"GET /ok HTTP/1.1\" 200 - via_upstream - \"-\" 0 3 0 0 "      \
    "\"-\" \"curl/8.14.1\" \"323dfad4-789b-450c-b761-fbb708c23c6d\" \"logdemo:8080\" "         \
    "\"10.244.0.26:8080\" inbound|8080|| 127.0.0.6:47353 10.244.0.26:8080 "                    \
    "10.244.0.27:57124 outbound_.8080_._.logdemo.demo.svc.cluster.local default"

static void test_envoy_access_log(void)
{
    parsed_line pl = run(TEXT_ENVOY, ACCESS_500);
    CHECK(pl.matched);
    CHECK(pl.has_ts);

    CHECK(field_is(&pl, "method", "GET"));
    CHECK(field_is(&pl, "path", "/boom"));
    CHECK(field_is(&pl, "protocol", "HTTP/1.1"));
    CHECK(field_is(&pl, "response_code", "500"));
    CHECK(field_is(&pl, "response_code_details", "via_upstream"));
    CHECK(field_is(&pl, "bytes_received", "0"));
    CHECK(field_is(&pl, "bytes_sent", "5"));
    CHECK(field_is(&pl, "user_agent", "curl/8.14.1"));
    CHECK(field_is(&pl, "authority", "logdemo:8080"));
    CHECK(field_is(&pl, "upstream_host", "10.244.0.26:8080"));

    /* Envoy writes "-" where it has no value, which is not a value. */
    size_t len;
    CHECK(field(&pl, "response_flags", &len) == nullptr);
}

/* The severity an access log does not carry. Without this a 500 arrives with
 * no level at all, and every log viewer shows it as unknown. */
static void test_envoy_severity_from_status(void)
{
    CHECK(run(TEXT_ENVOY, ACCESS_500).severity == LOG_SEV_ERROR);
    CHECK(run(TEXT_ENVOY, ACCESS_200).severity == LOG_SEV_INFO);

    parsed_line pl = run(TEXT_ENVOY,
                         "[2026-08-22T13:21:06.561Z] \"GET /missing HTTP/1.1\" 404 - "
                         "via_upstream - \"-\" 0 10 0 0 \"-\" \"curl/8.14.1\" \"x\" "
                         "\"logdemo:8080\" \"10.244.0.26:8080\" inbound|8080|| 127.0.0.6:1 "
                         "10.244.0.26:8080 10.244.0.27:2 - default");
    CHECK(pl.severity == LOG_SEV_WARN);
    CHECK(field_is(&pl, "response_code", "404"));
}

/* The sidecar's own [ts][pid][level][component] lines and the [LEVEL]-led
 * voices (CoreDNS's, notably) are a level and prose, not access fields --
 * response_code="Running" is how the old fall-through read them. */
static void test_envoy_own_and_bracket_severity(void)
{
    parsed_line own = run(TEXT_ENVOY,
                          "[2026-08-22T13:20:11.529Z][19][warning][config] gRPC config "
                          "stream to xds-grpc closed: 13,");
    CHECK(own.matched);
    CHECK(own.severity == LOG_SEV_WARN);
    CHECK(own.has_ts);
    CHECK(field_is(&own, "component", "config"));
    CHECK(!field_is(&own, "response_code", "warning"));
    CHECK(own.msg_len == strlen("gRPC config stream to xds-grpc closed: 13,"));
    CHECK(memcmp(own.msg, "gRPC config stream", 18) == 0);

    parsed_line dns =
        run(TEXT_ENVOY, "[INFO] plugin/reload: Running configuration SHA512 = 1b22");
    CHECK(dns.matched);
    CHECK(dns.severity == LOG_SEV_INFO);
    CHECK(dns.field_count == 0);
    CHECK(memcmp(dns.msg, "plugin/reload:", 14) == 0);

    /* A bracket that opens neither a clock nor a level is not envoy. */
    CHECK(!run(TEXT_ENVOY, "[foo] bar baz").matched);

    /* gunicorn's "[ts] [pid] [LEVEL] msg" has spaces between its brackets;
     * the proxy's own voice does not, and the difference is the claim. */
    CHECK(!run(TEXT_ENVOY, "[2026-08-24 12:00:00 +0000] [1] [INFO] Starting gunicorn").matched);
}

/* Vanilla Envoy's default format has no details/termination/transport
 * columns; the same positions carry different fields than Istio's. */
static void test_envoy_vanilla_field_order(void)
{
    parsed_line pl = run(TEXT_ENVOY,
                         "[2026-08-24T12:00:00.123Z] \"GET /healthz HTTP/1.1\" 200 - 0 61 3 2 "
                         "\"-\" \"kube-probe/1.29\" \"8b6f4c1d\" \"10.0.0.5:8080\" "
                         "\"10.1.2.3:8080\"");
    CHECK(pl.matched);
    CHECK(field_is(&pl, "bytes_sent", "61"));
    CHECK(field_is(&pl, "duration", "3"));
    CHECK(field_is(&pl, "user_agent", "kube-probe/1.29"));
    CHECK(field_is(&pl, "authority", "10.0.0.5:8080"));
    CHECK(!field_is(&pl, "duration", "kube-probe/1.29"));

    /* Istio's longer line keeps its own order. */
    parsed_line ist = run(TEXT_ENVOY, ACCESS_500);
    CHECK(ist.matched);
    CHECK(field_is(&ist, "response_code", "500"));
}

/* One container, two formats, told apart per line -- which is what makes a
 * single rule for the sidecar enough. */
static void test_istio_mode_handles_both(void)
{
    parsed_line access = run(TEXT_ISTIO, ACCESS_500);
    CHECK(access.matched);
    CHECK(field_is(&access, "response_code", "500"));
    CHECK(access.severity == LOG_SEV_ERROR);

    parsed_line own = run(TEXT_ISTIO, "2026-08-22T13:20:12.346879Z\twarn\tads\tsomething odd");
    CHECK(own.matched);
    CHECK(own.severity == LOG_SEV_WARN);
    CHECK(field_is(&own, "scope", "ads"));
}

/* A line that is not the format the mode expects stays a plain message. */
static void test_rejects_other_shapes(void)
{
    CHECK(!run(TEXT_ENVOY, "not an access log at all").matched);
    CHECK(!run(TEXT_ENVOY, "{\"json\":true}").matched);
    CHECK(!run(TEXT_NONE, ACCESS_500).matched);
    CHECK(!run(TEXT_ISTIO, "").matched);
}

static void test_mode_names(void)
{
    text_mode m;
    CHECK(text_mode_from_name("istio", &m) && m == TEXT_ISTIO);
    CHECK(text_mode_from_name("envoy", &m) && m == TEXT_ENVOY);
    CHECK(text_mode_from_name("logfmt", &m) && m == TEXT_LOGFMT);
    CHECK(text_mode_from_name("none", &m) && m == TEXT_NONE);
    CHECK(!text_mode_from_name("Istio", &m));
    CHECK(!text_mode_from_name("grok", &m));
    CHECK_STR(text_mode_name(TEXT_ENVOY), "envoy");
}

/* A value past max_field_bytes is cut on a code-point boundary and marked.
 *
 * A plain length clamp severs a multi-byte character, and the value then
 * reaches a sink as invalid UTF-8 for something downstream to replace with
 * U+FFFD: corrupted at the end, with nothing to show it was ever longer. The
 * JSON path cuts and marks; this path has to agree, because which parser ran
 * is not something a reader of the output can see.
 *
 * Ten bytes is chosen so the two behaviours cannot be confused. The value is
 * euro signs, three bytes each: a clamp gives ten bytes, which is three
 * characters and one severed byte. Cutting leaves room for the marker, takes
 * the largest whole number of characters that fits in seven, and appends it --
 * six bytes and a marker, nine in all. */
static void test_long_field_is_cut_on_a_boundary(void)
{
    arena a;
    arena_init(&a, 8192);

    json_parse_config cfg = limits();
    cfg.max_field_bytes   = 10;

    static const char LINE[] = "msg=hi detail=€€€€€€";

    parsed_line pl = { 0 };
    pl.msg         = LINE;
    pl.msg_len     = sizeof(LINE) - 1;
    CHECK(text_parse(TEXT_LOGFMT, &a, &cfg, LINE, sizeof(LINE) - 1, &pl));

    size_t      len = 0;
    const char *v   = field(&pl, "detail", &len);
    CHECK(v != nullptr);
    if (v) {
        /* Exactly what the comment above says: two euro signs, six bytes,
         * and the marker. Bounds alone are also satisfied by a cut that
         * threw a whole code point away. */
        CHECK_U64(len, 6 + CUT_MARKER_LEN);
        CHECK(len <= cfg.max_field_bytes);
        CHECK(len > CUT_MARKER_LEN);
        /* Marked, so a reader can tell this from a value that was this long. */
        CHECK(memcmp(v + len - CUT_MARKER_LEN, CUT_MARKER, CUT_MARKER_LEN) == 0);
        /* And whole: every byte before the marker belongs to a complete
         * character, which for this input means a multiple of three. */
        CHECK_U64((len - CUT_MARKER_LEN) % 3, 0);
    }

    /* A value that fits is untouched -- no marker, no copy. */
    parsed_line pl2 = { 0 };
    static const char SHORT[] = "msg=hi detail=ok";
    pl2.msg     = SHORT;
    pl2.msg_len = sizeof(SHORT) - 1;
    CHECK(text_parse(TEXT_LOGFMT, &a, &cfg, SHORT, sizeof(SHORT) - 1, &pl2));
    CHECK(field_is(&pl2, "detail", "ok"));

    arena_free(&a);
}

/* logfmt names the pair its time came from, as parse.c names the member. */
static void test_logfmt_names_the_pair_the_time_came_from(void)
{
    arena a;
    arena_init(&a, 8192);
    json_parse_config cfg = limits();

    static const char LINE[] = "t=3 msg=hi";
    parsed_line       pl     = { 0 };
    CHECK(text_parse(TEXT_LOGFMT, &a, &cfg, LINE, sizeof(LINE) - 1, &pl));
    CHECK(pl.has_ts);
    CHECK(pl.ts_key != nullptr && pl.ts_val != nullptr);
    if (pl.ts_key && pl.ts_val) {
        CHECK_MEM(pl.ts_key, pl.ts_key_len, "t");
        CHECK_MEM(pl.ts_val, pl.ts_val_len, "3");
    }
    arena_free(&a);
}

/* logfmt says when its fields are not the whole line, as parse.c does: a
 * value cut, a pair past the cap, a repeated key, a second time or message
 * displacing the first. */
static void test_logfmt_says_when_the_fields_are_not_the_whole_line(void)
{
    static const struct {
        const char *line;
        uint32_t    max_fields;
        size_t      max_field_bytes;
        bool        incomplete;
    } t[] = {
        { "msg=hi a=1 b=2", 0, 0, false },
        { "msg=hi a=1 b=2 c=3", 2, 0, true },
        { "msg=hi a=0123456789abcdef", 0, 8, true },
        { "msg=hi a=1 a=2", 0, 0, true },
        { "message=first msg=second a=1", 0, 0, true },
        { "ts=2026-08-21T09:00:00Z time=2026-08-21T10:00:00Z a=1", 0, 0, true },
        { "severity=warn level=info a=1", 0, 0, true },
    };
    for (size_t i = 0; i < _Countof(t); i++) {
        arena a;
        arena_init(&a, 8192);
        json_parse_config cfg = limits();
        if (t[i].max_fields)
            cfg.max_fields = t[i].max_fields;
        if (t[i].max_field_bytes)
            cfg.max_field_bytes = t[i].max_field_bytes;
        parsed_line pl = { 0 };
        CHECK(text_parse(TEXT_LOGFMT, &a, &cfg, t[i].line, strlen(t[i].line), &pl));
        if (pl.lift_incomplete != t[i].incomplete)
            test_failf(__FILE__, __LINE__, "%s: incomplete %d, want %d", t[i].line,
                       pl.lift_incomplete, t[i].incomplete);
        arena_free(&a);
    }
}

/* Copied from the logdemo pod in the development cluster, like everything
 * else in this file: Boot 3.4's default layout, application name included. */
static void test_spring_default_layout(void)
{
    parsed_line pl =
        run(TEXT_SPRING,
            "2026-08-24T09:55:33.242Z  INFO 1 --- [logdemo] [      log-noise] "
            "dev.logagent.logdemo.LogNoise            : order 8411 accepted for customer "
            "cust-4");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_INFO);
    CHECK(pl.has_ts);
    CHECK(field_is(&pl, "pid", "1"));
    CHECK(field_is(&pl, "application", "logdemo"));
    CHECK(field_is(&pl, "thread", "log-noise"));
    CHECK(field_is(&pl, "logger", "dev.logagent.logdemo.LogNoise"));
    CHECK(pl.msg_len == strlen("order 8411 accepted for customer cust-4"));
    CHECK(memcmp(pl.msg, "order 8411 accepted for customer cust-4", pl.msg_len) == 0);
}

/* A parser's own names are marked plain, so that no sink looks at them
 * again; a name that came out of the line is not, however plain it looks;
 * and whatever is marked is plain in fact. */
static void test_literal_names_are_plain(void)
{
    parsed_line pl =
        run(TEXT_SPRING,
            "2026-08-24T09:55:33.242Z  INFO 1 --- [logdemo] [      log-noise] "
            "dev.logagent.logdemo.LogNoise            : order 8411 accepted");
    CHECK(pl.matched);
    CHECK_U64(pl.field_count, 4);
    CHECK(pl.keys_plain);

    pl = run(TEXT_LOGFMT, "starting up component=pilot version=1.30.3");
    CHECK(pl.matched);
    CHECK(pl.field_count > 0);
    CHECK(!pl.keys_plain);

    static const struct {
        text_mode   mode;
        const char *line;
    } LINES[] = {
        { TEXT_SPRING, "2026-08-24T09:55:33.242Z  WARN 7 --- [main] c.e.App : started" },
        { TEXT_NGINX, "10.244.3.9 - - [28/Nov/2026:17:48:02 +0000] \"GET /a?b=2 HTTP/1.1\" "
                      "200 512 \"-\" \"oha/1.4.6\"" },
        { TEXT_KLOG, "I0203 21:49:52.049002       1 util.go:96] \"owning resource not found\" "
                     "logger=\"cert-manager.controller\" resource_name=\"tls-1\"" },
        { TEXT_LOGFMT, "level=info ts=2026-08-23T10:00:00Z caller=flush.go:224 msg=done" },
    };
    unsigned all_plain = 0;
    for (size_t l = 0; l < _Countof(LINES); l++) {
        pl = run(LINES[l].mode, LINES[l].line);
        CHECK(pl.matched);
        if (pl.field_count == 0 || !pl.keys_plain)
            continue;
        all_plain++;
        for (uint32_t i = 0; i < pl.field_count; i++)
            CHECK(record_name_is_plain(pl.fields[i].key, pl.fields[i].key_len));
    }
    CHECK(all_plain >= 2); /* the Spring Boot line and the access log */
}

/* Before Boot 3.4 -- or without spring.application.name -- there is one
 * bracketed token, and it is the thread. */
static void test_spring_single_bracket(void)
{
    parsed_line pl =
        run(TEXT_SPRING, "2026-08-24T09:55:33.242Z ERROR 7 --- [nio-8080-exec-1] "
                         "c.e.demo.Handler : boom");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_ERROR);
    CHECK(field_is(&pl, "thread", "nio-8080-exec-1"));
    CHECK(field_is(&pl, "logger", "c.e.demo.Handler"));
    size_t len;
    CHECK(field(&pl, "application", &len) == nullptr);
    CHECK(pl.msg_len == 4 && memcmp(pl.msg, "boom", 4) == 0);
}

/* A joined stack trace: the multiline joiner put the continuation lines
 * behind the message, and they stay there. */
static void test_spring_joined_trace(void)
{
    parsed_line pl =
        run(TEXT_SPRING, "2026-08-24T09:55:33.242Z ERROR 1 --- [logdemo] [exec-2] "
                         "d.l.Handler : boom\njava.lang.RuntimeException: no\n"
                         "\tat d.l.Handler.go(Handler.java:12)");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_ERROR);
    CHECK(memcmp(pl.msg, "boom\njava.lang.RuntimeException", 31) == 0);
}

/* Boot 2.7.18, copied from the springnoise pod: local wall-clock with a
 * space where 3.0 onward puts the T, no zone anywhere, one bracket. The
 * shape parses -- the severity is the point -- but the timestamp is not
 * believed: the CRI timestamp is exact and a zoneless guess is not. */
static void test_spring_boot2_layout(void)
{
    parsed_line pl =
        run(TEXT_SPRING,
            "2026-08-24 10:11:33.918  INFO 1 --- [      log-noise] "
            "dev.logagent.springnoise.LogNoise        : order 1 accepted for customer cust-1");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_INFO);
    CHECK(!pl.has_ts);
    CHECK(field_is(&pl, "thread", "log-noise"));
    CHECK(field_is(&pl, "logger", "dev.logagent.springnoise.LogNoise"));
    CHECK(pl.msg_len == strlen("order 1 accepted for customer cust-1"));
}

/* Boot 3.5.4, copied from the springnoise pod: the zoned timestamp arrived
 * in 3.0 and the application-name bracket in 3.4 -- the same shape Boot 4
 * still writes, which the cases above cover. */
static void test_spring_boot35_layout(void)
{
    parsed_line pl =
        run(TEXT_SPRING,
            "2026-08-24T10:11:33.957Z  INFO 1 --- [springnoise] [      log-noise] "
            "dev.logagent.springnoise.LogNoise        : order 1 accepted for customer cust-1");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_INFO);
    CHECK(pl.has_ts);
    CHECK(field_is(&pl, "application", "springnoise"));
    CHECK(field_is(&pl, "thread", "log-noise"));
}

/* Everything that is not the layout ships as a message, untouched. */
static void test_spring_rejects_other_shapes(void)
{
    CHECK(!run(TEXT_SPRING, "  .   ____          _            __ _ _").matched);
    CHECK(!run(TEXT_SPRING, "plain words, no timestamp").matched);
    CHECK(!run(TEXT_SPRING, "2026-08-24T09:55:33.242Z  INFO 1 -- missing the dashes").matched);
    CHECK(!run(TEXT_SPRING, "2026-08-24T09:55:33.242Z  NOISE 1 --- [t] l : not a severity")
               .matched);
}

/* TEXT_AUTO's probe: the first parser that recognises a line names the
 * file's format; prose names nothing and is left untouched. */
static void test_auto_detection_probe(void)
{
    arena            *a   = scratch_arena();
    json_parse_config cfg = limits();

    parsed_line pl  = { 0 };
    const char *spr = "2026-08-24T10:11:33.957Z  INFO 1 --- [springnoise] [      log-noise] "
                      "d.l.LogNoise : order 1 accepted";
    CHECK(text_detect(a, &cfg, spr, strlen(spr), &pl, TEXT_NONE) == TEXT_SPRING);
    CHECK(pl.matched && pl.severity == LOG_SEV_INFO);

    memset(&pl, 0, sizeof(pl));
    const char *lf = "level=warn msg=\"queue deep\" queue=ingest depth=90210";
    CHECK(text_detect(a, &cfg, lf, strlen(lf), &pl, TEXT_NONE) == TEXT_LOGFMT);
    CHECK(pl.matched && pl.severity == LOG_SEV_WARN);

    /* Prose with a stray equals sign must not lock the file to logfmt. */
    memset(&pl, 0, sizeof(pl));
    const char *prose = "cache ratio hit=miss imbalance detected during warmup";
    CHECK(text_detect(a, &cfg, prose, strlen(prose), &pl, TEXT_NONE) == TEXT_NONE);
    CHECK(!pl.matched);

    memset(&pl, 0, sizeof(pl));
    const char *banner = "  .   ____          _            __ _ _";
    CHECK(text_detect(a, &cfg, banner, strlen(banner), &pl, TEXT_NONE) == TEXT_NONE);
}

/* nginx, copied from the pod in the development cluster: the docker image's
 * access format is "combined" plus a trailing x-forwarded-for, which the
 * parser tolerates by not demanding the line end where combined does. */
static void test_nginx_access_log(void)
{
    parsed_line pl =
        run(TEXT_NGINX,
            "127.0.0.1 - - [24/Aug/2026:10:49:01 +0000] \"GET / HTTP/1.1\" 200 896 \"-\" "
            "\"Wget\" \"-\"");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_INFO);
    CHECK(pl.has_ts);
    CHECK(field_is(&pl, "remote_addr", "127.0.0.1"));
    CHECK(field_is(&pl, "method", "GET"));
    CHECK(field_is(&pl, "path", "/"));
    CHECK(field_is(&pl, "protocol", "HTTP/1.1"));
    CHECK(field_is(&pl, "response_code", "200"));
    CHECK(field_is(&pl, "bytes", "896"));
    CHECK(field_is(&pl, "user_agent", "Wget"));

    pl = run(TEXT_NGINX,
             "127.0.0.1 - - [24/Aug/2026:10:49:01 +0000] \"GET /missing-3 HTTP/1.1\" 404 153 "
             "\"-\" \"Wget\" \"-\"");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_WARN);
    CHECK(field_is(&pl, "response_code", "404"));
    CHECK(field_is(&pl, "path", "/missing-3"));

    /* A fabricated clock is refused, not folded into a plausible one: the
     * 99ths would shift the timestamp silently, and a year that far out
     * wraps uint64 nanoseconds. */
    pl = run(TEXT_NGINX,
             "127.0.0.1 - - [99/Aug/2026:99:99:99 +0000] \"GET / HTTP/1.1\" 200 1 \"-\" "
             "\"-\" \"-\"");
    CHECK(!pl.matched);
    pl = run(TEXT_NGINX,
             "127.0.0.1 - - [24/Aug/9999:10:49:01 +0000] \"GET / HTTP/1.1\" 200 1 \"-\" "
             "\"-\" \"-\"");
    CHECK(!pl.matched);

    /* A day the month does not have. "day > 31" alone let this through, and
     * the civil-day arithmetic then carried it forward -- 31 February became
     * the 3rd of March, three days in the future and believed over the
     * runtime's own stamp. rfc3339_parse refuses the same date. */
    pl = run(TEXT_NGINX,
             "127.0.0.1 - - [31/Feb/2026:00:00:00 +0000] \"GET / HTTP/1.1\" 200 1 \"-\" "
             "\"-\" \"-\"");
    CHECK(!pl.matched);
    pl = run(TEXT_NGINX,
             "127.0.0.1 - - [30/Feb/2024:00:00:00 +0000] \"GET / HTTP/1.1\" 200 1 \"-\" "
             "\"-\" \"-\"");
    CHECK(!pl.matched);
    /* The 29th of a leap February is a real date and still parses. */
    pl = run(TEXT_NGINX,
             "127.0.0.1 - - [29/Feb/2024:00:00:00 +0000] \"GET / HTTP/1.1\" 200 1 \"-\" "
             "\"-\" \"-\"");
    CHECK(pl.matched);
    CHECK(pl.has_ts);

    /* A leap second is clamped rather than rolled into the next day, which is
     * what rfc3339_parse does with the same instant. */
    parsed_line leap = run(TEXT_NGINX,
                           "127.0.0.1 - - [31/Dec/2016:23:59:60 +0000] \"GET / HTTP/1.1\" 200 1 "
                           "\"-\" \"-\" \"-\"");
    parsed_line just = run(TEXT_NGINX,
                           "127.0.0.1 - - [31/Dec/2016:23:59:59 +0000] \"GET / HTTP/1.1\" 200 1 "
                           "\"-\" \"-\" \"-\"");
    CHECK(leap.matched && just.matched);
    CHECK_U64(leap.ts_ns, just.ts_ns);

    /* And the bracket has to hold a clock and nothing else: a tail after the
     * zone was read as a timestamp's business and thrown away. */
    pl = run(TEXT_NGINX,
             "127.0.0.1 - - [24/Aug/2026:10:49:01 +0000 junk] \"GET / HTTP/1.1\" 200 1 \"-\" "
             "\"-\" \"-\"");
    CHECK(!pl.matched);
}

/* The logfmt parser and the JSON parser read the same configured key lists off
 * the same line, so they have to answer "which key wins" the same way -- by
 * the configured order, not by which key the line wrote first. */
static void test_logfmt_keys_rank_like_json(void)
{
    /* `time` outranks `timestamp` in the default list, whichever comes first
     * in the line. */
    parsed_line pl = run(TEXT_LOGFMT,
                         "timestamp=2020-01-01T00:00:00Z time=2026-08-21T00:00:00Z msg=hi");
    CHECK(pl.matched);
    CHECK(pl.has_ts);
    uint64_t chosen = pl.ts_ns;
    pl = run(TEXT_LOGFMT, "time=2026-08-21T00:00:00Z timestamp=2020-01-01T00:00:00Z msg=hi");
    CHECK(pl.matched && pl.has_ts);
    CHECK_U64(pl.ts_ns, chosen); /* the same key won both times */
    pl = run(TEXT_LOGFMT, "time=2026-08-21T00:00:00Z msg=hi");
    CHECK(pl.matched && pl.has_ts);
    CHECK_U64(pl.ts_ns, chosen);

    /* And the same for the message, which the same lists rank. */
    pl = run(TEXT_LOGFMT, "message=second msg=first level=info");
    CHECK(pl.matched);
    CHECK(pl.msg_len == 5 && memcmp(pl.msg, "first", 5) == 0);

    /* Epoch zero is an unset field, not the first instant of 1970: the JSON
     * parser says so and this one shipped it. */
    pl = run(TEXT_LOGFMT, "time=1970-01-01T00:00:00Z msg=hi");
    CHECK(pl.matched);
    CHECK(!pl.has_ts);

    /* An epoch number is a timestamp here as it is there. */
    pl = run(TEXT_LOGFMT, "time=1756000000 msg=hi");
    CHECK(pl.matched);
    CHECK(pl.has_ts);
    CHECK_U64(pl.ts_ns, 1756000000ull * 1000000000ull);
}

static void test_nginx_error_log(void)
{
    parsed_line pl =
        run(TEXT_NGINX,
            "2026/08/24 10:49:01 [error] 44#44: *8 open() \"/usr/share/nginx/html/missing-3\" "
            "failed (2: No such file or directory), client: 127.0.0.1, server: localhost, "
            "request: \"GET /missing-3 HTTP/1.1\", host: \"127.0.0.1\"");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_ERROR);
    /* Local wall clock, no zone: the CRI timestamp is believed instead. */
    CHECK(!pl.has_ts);
    CHECK(field_is(&pl, "client", "127.0.0.1"));
    CHECK(field_is(&pl, "server", "localhost"));
    CHECK(field_is(&pl, "request", "GET /missing-3 HTTP/1.1"));
    CHECK(field_is(&pl, "host", "127.0.0.1"));
    CHECK(pl.msg_len > 2 && memcmp(pl.msg, "*8", 2) == 0);

    /* A request's own path, decoded into open()'s message, can spell the
     * context nginx appends. Which address nginx wrote is then not something
     * the line can say, and it is not read for context at all: no client
     * rather than the request's. */
    size_t flen;
    pl = run(TEXT_NGINX,
             "2026/08/24 10:00:00 [error] 29#29: *1 open() \"/usr/share/nginx/html/x, client: "
             "6.6.6.6, y\" failed (2: No such file or directory), client: 10.244.0.1, server: "
             "localhost, request: \"GET /x,%20client:%206.6.6.6,%20y HTTP/1.1\", host: "
             "\"localhost\"");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_ERROR);
    CHECK(field(&pl, "client", &flen) == nullptr);
    CHECK(field(&pl, "server", &flen) == nullptr);

    /* nginx writes its context in one order -- client, server, request,
     * upstream, host, referrer -- and a key the order has passed is a
     * header's text, not nginx's: here the Referer's. */
    pl = run(TEXT_NGINX,
             "2026/08/24 10:00:00 [error] 29#29: *1 open() \"/usr/share/nginx/html/x\" failed "
             "(2: No such file or directory), client: 10.244.0.1, server: localhost, request: "
             "\"GET /x HTTP/1.1\", host: \"localhost\", referrer: \"a\", upstream: "
             "\"http://10.0.0.1/\"");
    CHECK(pl.matched);
    CHECK(field_is(&pl, "client", "10.244.0.1"));
    CHECK(field_is(&pl, "referrer", "a"));
    CHECK(field(&pl, "upstream", &flen) == nullptr);

    /* And without nginx's client there is no context: the words in a
     * message that is not about a connection are its own. */
    pl = run(TEXT_NGINX, "2026/08/24 10:00:00 [warn] 1#1: no upstream, server: x");
    CHECK(pl.matched);
    CHECK(field(&pl, "server", &flen) == nullptr);

    pl = run(TEXT_NGINX, "2026/08/24 10:48:57 [notice] 1#1: nginx/1.29.1");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_NOTICE);

    /* The entrypoint's own chatter is neither format. */
    CHECK(!run(TEXT_NGINX,
               "/docker-entrypoint.sh: Configuration complete; ready for start up").matched);
}

static void test_nginx_auto_detected(void)
{
    arena *a = scratch_arena();
    json_parse_config cfg = limits();
    parsed_line       pl  = { 0 };

    const char *acc = "127.0.0.1 - - [24/Aug/2026:10:49:01 +0000] \"GET / HTTP/1.1\" 200 896 "
                      "\"-\" \"Wget\" \"-\"";
    CHECK(text_detect(a, &cfg, acc, strlen(acc), &pl, TEXT_NONE) == TEXT_NGINX);

    memset(&pl, 0, sizeof(pl));
    const char *err = "2026/08/24 10:49:01 [error] 44#44: *8 open() failed";
    CHECK(text_detect(a, &cfg, err, strlen(err), &pl, TEXT_NONE) == TEXT_NGINX);
}

/* Next.js 15.5.23 in production, copied from the pod: the framework's own
 * lines are glyph-led, and a route-handler failure is a bare V8 stack that
 * the node joiner has already made one record by the time it parses. */
static void test_nextjs_glyph_lines(void)
{
    parsed_line pl = run(TEXT_NEXTJS, " \xe2\x9c\x93 Ready in 143ms");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_INFO);
    CHECK(pl.msg_len == strlen("Ready in 143ms"));
    CHECK(memcmp(pl.msg, "Ready in 143ms", pl.msg_len) == 0);

    pl = run(TEXT_NEXTJS, "   \xe2\x96\xb2 Next.js 15.5.23");
    CHECK(pl.matched && pl.severity == LOG_SEV_INFO);

    pl = run(TEXT_NEXTJS, " \xe2\x9a\xa0 metadata.metadataBase is not set");
    CHECK(pl.matched && pl.severity == LOG_SEV_WARN);

    pl = run(TEXT_NEXTJS, " \xe2\xa8\xaf unhandledRejection: something");
    CHECK(pl.matched && pl.severity == LOG_SEV_ERROR);
}

static void test_nextjs_error_stack(void)
{
    parsed_line pl =
        run(TEXT_NEXTJS, "Error: reservation failed for the current order\n"
                         "    at u (.next/server/app/api/boom/route.js:1:618)");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_ERROR);

    pl = run(TEXT_NEXTJS, "TypeError: x is not a function");
    CHECK(pl.matched && pl.severity == LOG_SEV_ERROR);

    /* A lone frame is not an error line; and the app's own prose is prose. */
    CHECK(!run(TEXT_NEXTJS, "    at u (.next/server/app/api/boom/route.js:1:618)").matched);
    CHECK(!run(TEXT_NEXTJS, "handled hello 1 for customer cust-1").matched);
    CHECK(!run(TEXT_NEXTJS, "   - Local:        http://localhost:3000").matched);
}

/* varnishd, copied from the version-matrix pods -- the same console from
 * the 6.0 LTS through 9. The relayed child lines carry the honest level
 * inside; the bare ones carry none and ship as prose. */
/* The very common shape "<ts> LEVEL <number> <text>" is not a Spring line --
 * there is no " --- " -- and declining must leave nothing behind: no fields,
 * no timestamp. The AUTO probe trusts that, and so does whatever parses the
 * line next. */
static void test_spring_decline_leaves_no_trace(void)
{
    parsed_line pl = run(TEXT_SPRING,
                         "2026-08-24T10:00:00.000000000Z ERROR 42 database connection lost");
    CHECK(!pl.matched);
    CHECK(!pl.has_ts);
    CHECK_U64(pl.field_count, 0);
}

/* Kubernetes' klog text, in all three payload shapes the ecosystem writes:
 * the structured quoted-message form (cert-manager v1.14+), the old
 * quoted-key form with a logger prefix (trust-manager before v0.11), and
 * the plain text every dependency's unstructured call sites still produce.
 * The header's clock has no year and no zone, so it is never believed. */
static void test_klog_console(void)
{
    parsed_line pl = run(TEXT_KLOG,
                         "I0203 21:49:52.049002       1 util.go:96] \"owning resource not found "
                         "in cache\" logger=\"cert-manager.controller\" resource_name=\"tls-1\"");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_INFO);
    CHECK(!pl.has_ts);
    CHECK(field_is(&pl, "logger", "cert-manager.controller"));
    CHECK(field_is(&pl, "resource_name", "tls-1"));
    CHECK(pl.msg_len == 34 && memcmp(pl.msg, "owning resource not found in cache", 34) == 0);

    pl = run(TEXT_KLOG,
             "E0203 21:49:52.058394       1 controller.go:157] \"re-queuing item due to error "
             "processing\" err=\"ACME client for issuer not initialised/available\"");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_ERROR);
    CHECK(field_is(&pl, "err", "ACME client for issuer not initialised/available"));

    /* client-go's unstructured lines share only the header. */
    pl = run(TEXT_KLOG,
             "W0615 15:13:10.657792       1 reflector.go:533] "
             "k8s.io/client-go@v0.27.1/tools/cache/reflector.go:231: failed to list "
             "*v1.Challenge: the server could not find the requested resource");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_WARN);
    CHECK(pl.msg_len > 4 && memcmp(pl.msg, "k8s.io", 6) == 0);

    /* The old klogr serialisation, logger prefix included. */
    pl = run(TEXT_KLOG,
             "I0824 12:00:00.000000       1 sync.go:123] trust/bundle \"msg\"=\"syncing "
             "bundle\" \"bundle\"=\"my-bundle\"");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_INFO);
    CHECK(field_is(&pl, "logger", "trust/bundle"));
    CHECK(field_is(&pl, "bundle", "my-bundle"));
    CHECK(pl.msg_len == 14 && memcmp(pl.msg, "syncing bundle", 14) == 0);

    /* An escaped quote inside the message stays inside the message. */
    pl = run(TEXT_KLOG,
             "E0116 00:56:43.353000       1 x.go:1] \"cannot list \\\"secrets\\\" here\" "
             "type=\"*v1.PartialObjectMetadata\"");
    CHECK(pl.matched);
    CHECK(pl.msg_len == 26 && memcmp(pl.msg, "cannot list \"secrets\" here", 26) == 0);
    CHECK(field_is(&pl, "type", "*v1.PartialObjectMetadata"));

    /* An escape Go never writes keeps its backslash instead of guessing. */
    pl = run(TEXT_KLOG,
             "E0116 00:56:43.353000       1 x.go:1] \"m\" err=\"a\\\\x41b\"");
    CHECK(pl.matched);
    CHECK(field_is(&pl, "err", "a\\x41b"));

    /* Not the header's shape: prose, a 99th month, a truncated clock. */
    CHECK(!run(TEXT_KLOG, "Info: something else entirely happened here today").matched);
    CHECK(!run(TEXT_KLOG, "I9924 21:49:52.049002       1 util.go:96] \"m\"").matched);
    CHECK(!run(TEXT_KLOG, "I0203 21:49:52       1 util.go:96] plain").matched);
}

/* trust-manager v0.11+ writes slog text -- logfmt with conditionally quoted
 * values, DEBUG+3-style level names, and Go escapes inside quoted values. */
static void test_slog_text_reads_as_logfmt(void)
{
    parsed_line pl = run(TEXT_LOGFMT,
                         "time=2024-09-10T13:37:16.460Z level=DEBUG+3 msg=\"Failed to build "
                         "bundle sources\" logger=trust/manager/events type=Warning");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_DEBUG);
    CHECK(pl.has_ts);
    CHECK(field_is(&pl, "logger", "trust/manager/events"));
    CHECK(field_is(&pl, "type", "Warning"));

    /* Escaped quotes inside a value must not end it early. */
    pl = run(TEXT_LOGFMT,
             "time=2026-01-16T00:56:43.353Z level=ERROR msg=\"Failed to watch\" "
             "err=\"secrets is forbidden: User \\\"system:serviceaccount:cert-manager:"
             "trust-manager\\\" cannot list\" reflector=k8s.io/client-go@v0.34.3");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_ERROR);
    CHECK(field_is(&pl, "err", "secrets is forbidden: User "
                               "\"system:serviceaccount:cert-manager:trust-manager\" "
                               "cannot list"));
    CHECK(field_is(&pl, "reflector", "k8s.io/client-go@v0.34.3"));

    /* The default slog handler's line, source included, under auto: pairs
     * through and through, so the chain lands it on logfmt with the clock
     * believed, the level read and the source kept as a field. */
    arena            *a   = scratch_arena();
    json_parse_config cfg = limits();
    memset(&pl, 0, sizeof(pl));
    arena_reset(a);
    const char *slog = "time=2026-09-07T11:25:39.164Z level=INFO source=clusterinfo.go:182 "
                       "msg=\"providing consumers with updated cluster info label\"";
    CHECK(text_detect(a, &cfg, slog, strlen(slog), &pl, TEXT_NONE) == TEXT_LOGFMT);
    CHECK(pl.matched && pl.severity == LOG_SEV_INFO && pl.has_ts);
    uint64_t want;
    CHECK(rfc3339_parse("2026-09-07T11:25:39.164Z", 24, &want) && pl.ts_ns == want);
    CHECK(field_is(&pl, "source", "clusterinfo.go:182"));
    CHECK(pl.field_count == 1);
    const char *msg = "providing consumers with updated cluster info label";
    CHECK(pl.msg_len == strlen(msg) && memcmp(pl.msg, msg, pl.msg_len) == 0);
}

/* Argo CD and Argo Rollouts write logrus text: time/level/msg first, data
 * keys sorted, values bare unless they need quoting, empty values as
 * nothing at all after the equals sign. */
static void test_logrus_reads_as_logfmt(void)
{
    parsed_line pl = run(TEXT_LOGFMT,
                         "time=\"2025-10-01T11:20:26Z\" level=info msg=\"finished call\" "
                         "grpc.code=Unauthenticated grpc.component=server "
                         "grpc.error=\"rpc error: code = Unauthenticated desc = invalid "
                         "session\" grpc.method=WatchResourceTree grpc.time_ms=0.507 "
                         "peer.address=\"[::1]:55068\" protocol=grpc");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_INFO);
    CHECK(pl.has_ts);
    CHECK(field_is(&pl, "grpc.code", "Unauthenticated"));
    CHECK(field_is(&pl, "grpc.time_ms", "0.507"));
    CHECK(field_is(&pl, "peer.address", "[::1]:55068"));
    CHECK(pl.msg_len == 13 && memcmp(pl.msg, "finished call", 13) == 0);

    /* logrus spells it "warning", and an empty value is nothing at all. */
    pl = run(TEXT_LOGFMT,
             "time=\"2022-01-05T09:49:34Z\" level=warning msg=\"Reconciliation completed\" "
             "application=bm-in dest-name= dest-namespace=automation time_ms=583");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_WARN);
    CHECK(field_is(&pl, "dest-name", ""));
    CHECK(field_is(&pl, "dest-namespace", "automation"));

    /* An escaped URL inside a quoted error value survives whole. */
    pl = run(TEXT_LOGFMT,
             "time=\"2023-05-28T20:45:26Z\" level=error msg=\"finished unary call\" "
             "error=\"Get \\\"https://github.com/x.git/info/refs\\\": EOF\" "
             "grpc.code=Unknown");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_ERROR);
    CHECK(field_is(&pl, "error", "Get \"https://github.com/x.git/info/refs\": EOF"));

    /* A bare msg= token is still the message. */
    pl = run(TEXT_LOGFMT,
             "time=\"2025-03-26T10:31:37Z\" level=info msg=Trace "
             "operation_name=\"exec git\" time_ms=8.437247");
    CHECK(pl.matched);
    CHECK(pl.msg_len == 5 && memcmp(pl.msg, "Trace", 5) == 0);
    CHECK(field_is(&pl, "operation_name", "exec git"));
}

/* zerolog's console encoding, Traefik v3's default voice. Its clock has a
 * zone, so unlike most consoles it is believed. */
static void test_zerolog_console(void)
{
    parsed_line pl = run(TEXT_ZEROLOG, "2024-04-09T06:49:32Z INF Stats collection is enabled.");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_INFO);
    CHECK(pl.has_ts);
    CHECK(pl.msg_len == 28 && memcmp(pl.msg, "Stats collection is enabled.", 28) == 0);

    /* Context pairs at the tail, the error's escapes resolved. */
    pl = run(TEXT_ZEROLOG,
             "2024-05-09T14:49:01Z ERR error=\"service \\\"redacted\\\" error: port is "
             "missing\" container=redacted-szcg providerName=swarm");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_ERROR);
    CHECK(field_is(&pl, "error", "service \"redacted\" error: port is missing"));
    CHECK(field_is(&pl, "providerName", "swarm"));
    CHECK_U64(pl.msg_len, 0);

    /* The caller segment debug level adds, and a bare error value. */
    pl = run(TEXT_ZEROLOG,
             "2024-11-25T21:40:19+01:00 ERR "
             "github.com/traefik/traefik/v3/pkg/server/router/tcp/router.go:407 > "
             "Error while peeking client hello bytes error=EOF");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_ERROR);
    CHECK(field_is(&pl, "caller",
                   "github.com/traefik/traefik/v3/pkg/server/router/tcp/router.go:407"));
    CHECK(field_is(&pl, "error", "EOF"));
    CHECK(pl.msg_len == 38 && memcmp(pl.msg, "Error while peeking", 19) == 0);

    /* The colors are on by default, even piped into a container. */
    pl = run(TEXT_ZEROLOG,
             "\x1b[90m2024-04-09T06:49:32Z\x1b[0m \x1b[32mINF\x1b[0m "
             "\x1b[1mStats collection is enabled.\x1b[0m");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_INFO);
    CHECK(pl.msg_len == 28 && memcmp(pl.msg, "Stats collection is enabled.", 28) == 0);

    /* The mode is a cascade: a Traefik container's access-log voice parses
     * through the same nginx CLF reader the AUTO probe would pick. */
    pl = run(TEXT_ZEROLOG,
             "172.24.0.1 - - [14/Aug/2022:00:00:00 +0000] \"GET / HTTP/1.1\" 200 691 \"-\" "
             "\"-\" 6 \"whoami@docker\" \"http://172.24.0.2:80\" 1ms");
    CHECK(pl.matched);
    CHECK(field_is(&pl, "router", "whoami@docker"));

    /* A line torn mid-escape still strips clean. */
    pl = run(TEXT_ZEROLOG,
             "\x1b[90m2024-04-09T06:49:32Z\x1b[0m \x1b[32mINF\x1b[0m truncated tail\x1b[");
    CHECK(pl.matched);
    CHECK(pl.msg_len == 14 && memcmp(pl.msg, "truncated tail", 14) == 0);

    /* A message opening with a colon-word is not a caller; it keeps its head. */
    pl = run(TEXT_ZEROLOG, "2024-04-09T06:49:32Z INF error: > threshold exceeded");
    CHECK(pl.matched);
    CHECK(field(&pl, "caller", &(size_t){0}) == nullptr);
    CHECK(pl.msg_len > 6 && memcmp(pl.msg, "error:", 6) == 0);

    /* A four-letter token is somebody else's level. */
    CHECK(!run(TEXT_ZEROLOG, "2024-04-09T06:49:32Z INFO not zerolog").matched);
    CHECK(!run(TEXT_ZEROLOG, "prose that starts with words").matched);
}

/* Traefik's access log is nginx's CLF with a longer tail; the nginx parser
 * reads it and lifts the extras. */
static void test_traefik_clf_reads_as_nginx(void)
{
    parsed_line pl =
        run(TEXT_NGINX,
            "172.24.0.1 - - [14/Aug/2022:00:00:00 +0000] \"GET / HTTP/1.1\" 200 691 \"-\" "
            "\"-\" 6 \"whoami@docker\" \"http://172.24.0.2:80\" 1ms");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_INFO);
    CHECK(pl.has_ts);
    CHECK(field_is(&pl, "response_code", "200"));
    CHECK(field_is(&pl, "request_count", "6"));
    CHECK(field_is(&pl, "router", "whoami@docker"));
    CHECK(field_is(&pl, "service_url", "http://172.24.0.2:80"));
    CHECK(field_is(&pl, "duration_ms", "1"));

    /* And plain nginx lines gain nothing. */
    pl = run(TEXT_NGINX,
             "127.0.0.1 - - [24/Aug/2026:10:49:01 +0000] \"GET / HTTP/1.1\" 200 896 \"-\" "
             "\"Wget\" \"-\"");
    CHECK(pl.matched);
    CHECK(!field_is(&pl, "request_count", "6"));
}

/* haproxy's three voices: the padded stderr diagnostics, the httplog and
 * tcplog traffic lines, and the kubernetes-ingress controller's own log. */
static void test_haproxy_console(void)
{
    parsed_line pl = run(TEXT_HAPROXY, "[NOTICE]   (1) : New worker (8) forked");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_NOTICE);
    CHECK(pl.msg_len == 21 && memcmp(pl.msg, "New worker (8) forked", 21) == 0);

    pl = run(TEXT_HAPROXY, "[ALERT]    (8) : [haproxy.main()] Cannot chroot(/dummydir).");
    CHECK(pl.matched && pl.severity == LOG_SEV_FATAL);

    pl = run(TEXT_HAPROXY, "[WARNING]  (1) : Current worker (8) exited with code 1 (Exit)");
    CHECK(pl.matched && pl.severity == LOG_SEV_WARN);

    /* Releases before 2.4 kept a day-of-year clock in the middle. */
    pl = run(TEXT_HAPROXY, "[NOTICE] 283/143500 (1) : New worker #1 (8) forked");
    CHECK(pl.matched && pl.severity == LOG_SEV_NOTICE);
    CHECK(pl.msg_len == 24 && memcmp(pl.msg, "New worker #1 (8) forked", 24) == 0);

    /* httplog: status-led severity, the request split into fields. */
    pl = run(TEXT_HAPROXY,
             "127.0.0.1:33318 [15/Oct/2003:08:31:57.130] px-http px-http/srv1 "
             "6559/0/7/147/6723 200 243 - - ---- 5/3/3/1/0 0/0 \"HEAD / HTTP/1.0\"");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_INFO);
    CHECK(!pl.has_ts);
    CHECK(field_is(&pl, "frontend", "px-http"));
    CHECK(field_is(&pl, "backend", "px-http"));
    CHECK(field_is(&pl, "server", "srv1"));
    CHECK(field_is(&pl, "response_code", "200"));
    CHECK(field_is(&pl, "bytes", "243"));
    CHECK(field_is(&pl, "method", "HEAD"));
    CHECK(field_is(&pl, "path", "/"));
    CHECK(field_is(&pl, "protocol", "HTTP/1.0"));

    pl = run(TEXT_HAPROXY,
             "haproxy[674]: 127.0.0.1:33320 [15/Oct/2003:08:32:17.925] px-http px-http/srv1 "
             "9/0/7/14/30 502 243 - - PH-- 3/2/2/0/0 0/0 \"GET /cgi-bin/bug.cgi? HTTP/1.0\"");
    CHECK(pl.matched && pl.severity == LOG_SEV_ERROR);
    CHECK(field_is(&pl, "path", "/cgi-bin/bug.cgi?"));

    /* A connection that never reached a server: -1 status, empty request. */
    pl = run(TEXT_HAPROXY,
             "127.0.0.1:34548 [15/Oct/2003:15:18:55.798] px-http px-http/<NOSRV> "
             "-1/-1/-1/-1/8490 -1 0 - - CR-- 2/2/2/0/0 0/0 \"\"");
    CHECK(pl.matched && pl.severity == LOG_SEV_ERROR);
    CHECK(field_is(&pl, "server", "<NOSRV>"));

    /* tcplog: three timers, no request. */
    pl = run(TEXT_HAPROXY,
             "127.0.0.1:34550 [15/Oct/2003:15:24:28.312] px-tcp px-tcp/srv1 0/0/5007 0 cD "
             "0/0/0/0/0 0/0");
    CHECK(pl.matched && pl.severity == LOG_SEV_INFO);
    CHECK(field_is(&pl, "frontend", "px-tcp"));

    /* The ingress controller's own Go log shares the stream. */
    pl = run(TEXT_HAPROXY,
             "2024/07/26 20:23:24 INFO    controller/monitor.go:118  restart required : "
             "auxiliary configuration file created");
    CHECK(pl.matched && pl.severity == LOG_SEV_INFO);
    CHECK(field_is(&pl, "caller", "controller/monitor.go:118"));
    CHECK(pl.msg_len > 16 && memcmp(pl.msg, "restart required", 16) == 0);

    /* An unleveled banner line is prose. */
    CHECK(!run(TEXT_HAPROXY, "2021/02/03 17:19:42 HAProxy Ingress Controller v1.5.0 a5e81ae")
               .matched);

    /* A quote inside the client's own request line cannot steer the field
     * split: the opener is the first quote after a space, forward. */
    pl = run(TEXT_HAPROXY,
             "127.0.0.1:1 [15/Oct/2003:08:31:57.130] fe be/s1 1/0/7/1/6 200 4 - - ---- "
             "1/1/0/0/0 0/0 \"GET /a\\\"b HTTP/1.0\"");
    CHECK(pl.matched);
    CHECK(field_is(&pl, "method", "GET"));
    CHECK(field_is(&pl, "protocol", "HTTP/1.0"));

    /* A request that is not method-led lifts no method or path, but the line
     * still parses on its structure. */
    pl = run(TEXT_HAPROXY,
             "127.0.0.1:1 [15/Oct/2003:08:31:57.130] fe be/s1 1/0/7/1/6 400 4 - - ---- "
             "1/1/0/0/0 0/0 \"<garbage>\"");
    CHECK(pl.matched);
    CHECK(field(&pl, "method", &(size_t){0}) == nullptr);

    /* The ingress controller's caller must be shaped like one; a message
     * that opens with a URL keeps its head. */
    pl = run(TEXT_HAPROXY, "2024/07/26 20:23:24 INFO  http://x is down");
    CHECK(pl.matched);
    CHECK(field(&pl, "caller", &(size_t){0}) == nullptr);
    CHECK(pl.msg_len > 8 && memcmp(pl.msg, "http://x", 8) == 0);
}

/* The Node ecosystem's console voices under one mode. Only the distinctive
 * three -- NestJS, pino-pretty, morgan dev -- may claim a file in AUTO;
 * winston's "info: ..." and Error-led stack heads parse once locked. */
static void test_node_console(void)
{
    parsed_line pl = run(TEXT_NODE,
                         "[Nest] 71270  - 08/24/2026, 5:56:11 PM     LOG [NestFactory] "
                         "Starting Nest application...");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_INFO);
    CHECK(!pl.has_ts);
    CHECK(field_is(&pl, "context", "NestFactory"));
    CHECK(pl.msg_len == 28 && memcmp(pl.msg, "Starting Nest application...", 28) == 0);

    /* The bootstrap loggers append a time diff; it is the logger's, not the
     * message's. */
    pl = run(TEXT_NODE,
             "[Nest] 71270  - 08/24/2026, 5:56:11 PM     LOG [RouterExplorer] "
             "Mapped {/health, GET} route +1ms");
    CHECK(pl.matched);
    CHECK(field_is(&pl, "diff_ms", "1"));
    CHECK(pl.msg_len == 27 && memcmp(pl.msg, "Mapped {/health, GET} route", 27) == 0);

    pl = run(TEXT_NODE,
             "[Nest] 68247  - 08/24/2026, 5:47:22 PM   ERROR [RouterExplorer] "
             "Cannot read properties of undefined +0ms");
    CHECK(pl.matched && pl.severity == LOG_SEV_ERROR);

    /* Colored, as Nest actually writes into a pipe. */
    pl = run(TEXT_NODE,
             "\x1b[32m[Nest] 1  - \x1b[39m08/24/2026, 3:49:28 PM \x1b[32m    LOG\x1b[39m "
             "\x1b[38;5;3m[NoiseService] \x1b[39m\x1b[32morder 4 accepted\x1b[39m");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_INFO);
    CHECK(field_is(&pl, "context", "NoiseService"));
    CHECK(pl.msg_len == 16 && memcmp(pl.msg, "order 4 accepted", 16) == 0);

    /* A German locale writes dots and a 24-hour clock; ICU 72 a narrow
     * no-break space before the PM. */
    pl = run(TEXT_NODE, "[Nest] 1  - 24.08.2026, 15:47:42     LOG [Ctx] served");
    CHECK(pl.matched && pl.severity == LOG_SEV_INFO);
    pl = run(TEXT_NODE, "[Nest] 1  - 08/24/2026, 3:49:28\xe2\x80\xafPM   ERROR [Ctx] boom");
    CHECK(pl.matched && pl.severity == LOG_SEV_ERROR);

    /* pino-pretty, current and the epoch bracket of v6. */
    pl = run(TEXT_NODE, "[17:48:24.011] ERROR (68579): db connect failed");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_ERROR);
    CHECK(!pl.has_ts);
    CHECK(field_is(&pl, "process", "68579"));
    CHECK(pl.msg_len == 17 && memcmp(pl.msg, "db connect failed", 17) == 0);

    pl = run(TEXT_NODE,
             "[1787586591488] INFO (69120 on mac.local): Server listening at "
             "http://0.0.0.0:3000");
    CHECK(pl.matched && pl.severity == LOG_SEV_INFO);
    CHECK(field_is(&pl, "process", "69120 on mac.local"));

    /* morgan's dev format colors its status even piped. */
    pl = run(TEXT_NODE, "\x1b[0mGET /missing \x1b[33m404\x1b[0m 0.130 ms - 4\x1b[0m");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_WARN);
    CHECK(field_is(&pl, "method", "GET"));
    CHECK(field_is(&pl, "path", "/missing"));
    CHECK(field_is(&pl, "response_code", "404"));
    CHECK(field_is(&pl, "duration_ms", "0.130"));
    CHECK(field_is(&pl, "bytes", "4"));

    pl = run(TEXT_NODE, "\x1b[0mGET /boom \x1b[31m500\x1b[0m 0.082 ms - 3\x1b[0m");
    CHECK(pl.matched && pl.severity == LOG_SEV_ERROR);

    /* A multiline rule can glue the timestamp-less voices underneath a
     * morgan line; the head still names the record. */
    pl = run(TEXT_NODE, "GET / 200 1.073 ms - 2\ninfo: shipment 4 scheduled");
    CHECK(pl.matched && pl.severity == LOG_SEV_INFO);
    CHECK(field_is(&pl, "response_code", "200"));

    /* And two colored morgan lines glued by the join, exactly as captured
     * live. */
    pl = run(TEXT_NODE,
             "\x1b[0mGET / \x1b[32m200\x1b[0m 0.480 ms - 2\x1b[0m\n"
             "\x1b[0mGET /missing \x1b[33m404\x1b[0m 0.467 ms - 2\x1b[0m");
    CHECK(pl.matched && pl.severity == LOG_SEV_INFO);
    CHECK(field_is(&pl, "response_code", "200"));

    /* winston: simple, simple with its meta blob, and the padded cli form. */
    pl = run(TEXT_NODE, "info: shipment 4 scheduled");
    CHECK(pl.matched && pl.severity == LOG_SEV_INFO);
    CHECK(pl.msg_len == 20 && memcmp(pl.msg, "shipment 4 scheduled", 20) == 0);

    pl = run(TEXT_NODE, "warn: cache miss ratio high {\"ratio\":0.93,\"window\":\"5m\"}");
    CHECK(pl.matched && pl.severity == LOG_SEV_WARN);

    pl = run(TEXT_NODE,
             "\x1b[32minfo\x1b[39m:    Server started on port 3000");
    CHECK(pl.matched && pl.severity == LOG_SEV_INFO);
    CHECK(pl.msg_len == 27 && memcmp(pl.msg, "Server started on port 3000", 27) == 0);

    /* The debug package's ISO clock carries a zone: the one Node clock that
     * is believed. */
    pl = run(TEXT_NODE, "2026-08-24T15:51:09.402Z app:server listening on port 3000");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_DEBUG);
    CHECK(pl.has_ts);
    CHECK(field_is(&pl, "namespace", "app:server"));
    CHECK(pl.msg_len == 22 && memcmp(pl.msg, "listening on port 3000", 22) == 0);

    /* The runtime's own voices: process warnings and stack heads. */
    pl = run(TEXT_NODE,
             "(node:1) [DEP0005] DeprecationWarning: Buffer() is deprecated due to "
             "security and usability issues.");
    CHECK(pl.matched && pl.severity == LOG_SEV_WARN);

    pl = run(TEXT_NODE, "TypeError: Cannot read properties of undefined (reading 'name')");
    CHECK(pl.matched && pl.severity == LOG_SEV_ERROR);

    /* Frames and prose stay prose. */
    CHECK(!run(TEXT_NODE, "    at handler (/app/server.js:4:14)").matched);
    CHECK(!run(TEXT_NODE, "Info: not a winston line, wrong case").matched);

    /* A pino-shaped line whose paren is not followed by a colon declines and
     * leaves nothing behind -- a phantom "process" field would ride whatever
     * parses the line next and could flip a container's locked mode. */
    pl = run(TEXT_NODE, "[12:34:56.789] INFO (1) hello");
    CHECK(!pl.matched);
    CHECK_U64(pl.field_count, 0);

    /* A joined morgan record keeps only the bytes count in "bytes", not the
     * stack trace glued underneath it. */
    pl = run(TEXT_NODE, "GET /x 500 12.3 ms - 99\nError: boom\n    at f (/a.js:1:1)");
    CHECK(pl.matched);
    CHECK(field_is(&pl, "bytes", "99"));
}

static void test_node_auto_detected(void)
{
    arena            *a   = scratch_arena();
    json_parse_config cfg = limits();

    parsed_line pl   = { 0 };
    const char *nest = "\x1b[32m[Nest] 1  - \x1b[39m08/24/2026, 3:49:28 PM \x1b[32m    "
                       "LOG\x1b[39m \x1b[38;5;3m[NoiseService] \x1b[39m\x1b[32morder 4 "
                       "accepted\x1b[39m";
    CHECK(text_detect(a, &cfg, nest, strlen(nest), &pl, TEXT_NONE) == TEXT_NODE);
    CHECK(pl.matched && pl.severity == LOG_SEV_INFO);

    memset(&pl, 0, sizeof(pl));
    const char *pp = "[17:48:24.011] WARN (68579): disk usage above 80%";
    CHECK(text_detect(a, &cfg, pp, strlen(pp), &pl, TEXT_NONE) == TEXT_NODE);

    memset(&pl, 0, sizeof(pl));
    const char *mg = "\x1b[0mGET / \x1b[32m200\x1b[0m 1.073 ms - 2\x1b[0m";
    CHECK(text_detect(a, &cfg, mg, strlen(mg), &pl, TEXT_NONE) == TEXT_NODE);

    /* winston's shape is one prose can wear; it never claims a file. */
    memset(&pl, 0, sizeof(pl));
    const char *ws = "info: shipment 4 scheduled";
    CHECK(text_detect(a, &cfg, ws, strlen(ws), &pl, TEXT_NONE) == TEXT_NONE);

    /* And pino-pretty's bracket does not get mistaken for envoy's -- an
     * envoy win locks the istio mode, which reads both sidecar voices. */
    memset(&pl, 0, sizeof(pl));
    const char *ev = "[2026-08-24T13:12:01.001Z] \"GET /ok HTTP/1.1\" 200 - 1 12";
    CHECK(text_detect(a, &cfg, ev, strlen(ev), &pl, TEXT_NONE) == TEXT_ISTIO);
}

/* A container that speaks two formats locks the mode that reads both: an
 * Envoy access line locks istio (the sidecar's tab lines still parse), and
 * a Traefik-tailed CLF locks zerolog (the app log still parses). */
static void test_detect_locks_the_wider_voice(void)
{
    arena            *a = scratch_arena();
    json_parse_config cfg;
    parse_config_defaults(&cfg);
    parsed_line pl;

    memset(&pl, 0, sizeof(pl));
    const char *clf = "10.0.0.1 - - [24/Aug/2026:10:00:00 +0000] \"GET / HTTP/1.1\" 200 615 "
                      "\"-\" \"-\" 6 \"whoami@docker\" \"http://172.24.0.2:80\" 1ms";
    CHECK(text_detect(a, &cfg, clf, strlen(clf), &pl, TEXT_NONE) == TEXT_ZEROLOG);

    /* Plain nginx CLF stays nginx. */
    memset(&pl, 0, sizeof(pl));
    const char *ngx = "10.0.0.1 - - [24/Aug/2026:10:00:00 +0000] \"GET / HTTP/1.1\" 200 615 "
                      "\"-\" \"curl/8.0\"";
    CHECK(text_detect(a, &cfg, ngx, strlen(ngx), &pl, TEXT_NONE) == TEXT_NGINX);

    /* Traefik's zerolog voice then parses under the zerolog lock. */
    memset(&pl, 0, sizeof(pl));
    CHECK(text_parse(TEXT_ZEROLOG, a, &cfg, clf, strlen(clf), &pl));
    CHECK(field_is(&pl, "router", "whoami@docker"));
}

/* The varnish manager's relay is varnish's own line, inner level and all --
 * not the head of a Node stack. */
static void test_varnish_relay_detected(void)
{
    arena            *a = scratch_arena();
    json_parse_config cfg;
    parse_config_defaults(&cfg);
    parsed_line pl;

    memset(&pl, 0, sizeof(pl));
    const char *relay = "Error: Child (27) said Info: Child starts";
    CHECK(text_detect(a, &cfg, relay, strlen(relay), &pl, TEXT_NONE) == TEXT_VARNISH);
    CHECK(pl.severity == LOG_SEV_INFO);

    /* A bare Error line is still not varnish's to claim. */
    memset(&pl, 0, sizeof(pl));
    const char *bare = "Error: reservation failed for order 12";
    CHECK(text_detect(a, &cfg, bare, strlen(bare), &pl, TEXT_NONE) == TEXT_NEXTJS);
}

/* An istio chunk with a tab glued to a pair is message, not context; judging
 * it all-pairs dropped the text from the record. */
static void test_istio_tab_chunk_stays(void)
{
    parsed_line pl =
        run(TEXT_ISTIO, "2026-08-22T13:10:33.737257Z\tinfo\tads\tpart-a\tpart-b\tpart-c\tid=2");
    CHECK(pl.matched);
    CHECK(memmem(pl.msg, pl.msg_len, "part-c", 6) != nullptr);
}

/* morgan writes "-" for a response with no Content-Length; a placeholder is
 * not a value. */
static void test_morgan_dash_placeholder(void)
{
    parsed_line pl = run(TEXT_NODE, "GET /style.css 304 1.234 ms - -");
    CHECK(pl.matched);
    CHECK(!field_is(&pl, "bytes", "-"));
    CHECK(field_is(&pl, "response_code", "304"));
}

/* The branches the coverage report said nothing had ever walked: logfmt's
 * escape decoding, klog's bare pair values, winston's http and silly
 * levels, Traefik's unquoted service URL, and the field-name export. */
static void test_logfmt_escapes_decode(void)
{
    parsed_line pl = run(TEXT_LOGFMT, "level=info msg=\"a\\nb\\tc\" q=1");
    CHECK(pl.matched);
    CHECK(pl.msg_len == 5);
    CHECK(memcmp(pl.msg, "a\nb\tc", 5) == 0);
}

static void test_klog_bare_pair_value(void)
{
    parsed_line pl =
        run(TEXT_KLOG, "I0824 10:00:00.000000       1 x.go:1] \"done\" count=3 logger=cm");
    CHECK(pl.matched);
    CHECK(field_is(&pl, "count", "3"));
    CHECK(field_is(&pl, "logger", "cm"));
}

static void test_winston_minor_levels(void)
{
    parsed_line http = run(TEXT_NODE, "http: GET /health 200 2ms");
    CHECK(http.matched);
    CHECK(http.severity == LOG_SEV_DEBUG);

    parsed_line silly = run(TEXT_NODE, "silly: cache warm in 3ms");
    CHECK(silly.matched);
    CHECK(silly.severity == LOG_SEV_TRACE);
}

static void test_traefik_unquoted_service_url(void)
{
    parsed_line pl = run(TEXT_NGINX,
                         "10.0.0.1 - - [24/Aug/2026:10:00:00 +0000] \"GET / HTTP/1.1\" 200 615 "
                         "\"-\" \"-\" 6 \"whoami@docker\" http://172.24.0.2:80 1ms");
    CHECK(pl.matched);
    CHECK(field_is(&pl, "router", "whoami@docker"));
    CHECK(field_is(&pl, "service_url", "http://172.24.0.2:80"));
}

static void test_mode_names_round_trip(void)
{
    static const text_mode MODES[] = {
        TEXT_LOGFMT, TEXT_ISTIO,   TEXT_ENVOY, TEXT_SPRING, TEXT_NGINX,
        TEXT_NEXTJS, TEXT_VARNISH, TEXT_KLOG,  TEXT_NATS,   TEXT_REDIS,
        TEXT_ZEROLOG, TEXT_HAPROXY, TEXT_NODE, TEXT_GO,     TEXT_POSTGRES,
        TEXT_AUTO,
    };
    for (size_t i = 0; i < _Countof(MODES); i++) {
        text_mode back;
        CHECK(text_mode_from_name(text_mode_name(MODES[i]), &back));
        CHECK(back == MODES[i]);
    }
    CHECK_STR(text_mode_name(TEXT_NONE), "none");
}

static void test_access_log_field_export(void)
{
    const char *names[32];
    uint32_t    n = text_access_log_fields(names, 32);
    CHECK(n >= 10);
    CHECK_STR(names[0], "method");
    bool has_code = false;
    for (uint32_t i = 0; i < n; i++)
        if (strcmp(names[i], "response_code") == 0)
            has_code = true;
    CHECK(has_code);
}

/* nats-server, which argo-events' eventbus pods run verbatim. */
static void test_nats_console(void)
{
    parsed_line pl = run(TEXT_NATS, "[7] 2025/02/05 23:24:52.677852 [INF] Starting nats-server");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_INFO);
    CHECK(!pl.has_ts);
    CHECK(pl.msg_len == 20 && memcmp(pl.msg, "Starting nats-server", 20) == 0);

    pl = run(TEXT_NATS,
             "[7] 2025/02/05 23:24:33.242146 [DBG] 10.1.2.3:6222 - rid:24 - Router Ping Timer");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_DEBUG);

    pl = run(TEXT_NATS, "[1] 2025/02/05 23:24:35.274423 [ERR] connection refused");
    CHECK(pl.matched && pl.severity == LOG_SEV_ERROR);

    /* An aligned continuation line has no header of its own. */
    CHECK(!run(TEXT_NATS, "  Version:  2.10.25").matched);
    CHECK(!run(TEXT_NATS, "[7] 2025/99/05 23:24:52.677852 [INF] bad month").matched);
}

/* redis-server, running beside every Argo CD. */
static void test_redis_console(void)
{
    parsed_line pl = run(TEXT_REDIS, "1:M 06 Jan 2021 02:19:16.201 * Ready to accept connections");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_NOTICE);
    CHECK(!pl.has_ts);
    CHECK(pl.msg_len == 27 && memcmp(pl.msg, "Ready to accept connections", 27) == 0);

    pl = run(TEXT_REDIS,
             "1:C 06 Jan 2021 02:19:16.025 # oO0OoO0OoO0Oo Redis is starting oO0OoO0OoO0Oo");
    CHECK(pl.matched && pl.severity == LOG_SEV_WARN);

    /* The day arrives unpadded too. */
    pl = run(TEXT_REDIS, "14:S 6 Jan 2021 02:19:16.025 - Connecting to MASTER 10.0.0.5:6379");
    CHECK(pl.matched && pl.severity == LOG_SEV_DEBUG);

    CHECK(!run(TEXT_REDIS, "1:Q 06 Jan 2021 02:19:16.201 * bad role").matched);
    CHECK(!run(TEXT_REDIS, "1:M 06 Jan 2021 02:19:16.201 ! bad level").matched);
}

/* The AUTO probe recognises all three new formats on their first lines. */
static void test_new_formats_auto_detected(void)
{
    arena            *a   = scratch_arena();
    json_parse_config cfg = limits();

    parsed_line pl = { 0 };
    const char *kl = "I0203 21:49:52.049002       1 util.go:96] \"owning resource not found in "
                     "cache\" logger=\"cert-manager.controller\"";
    CHECK(text_detect(a, &cfg, kl, strlen(kl), &pl, TEXT_NONE) == TEXT_KLOG);
    CHECK(pl.matched && pl.severity == LOG_SEV_INFO);

    memset(&pl, 0, sizeof(pl));
    const char *nats = "[7] 2025/02/05 23:24:52.677852 [INF] Starting nats-server";
    CHECK(text_detect(a, &cfg, nats, strlen(nats), &pl, TEXT_NONE) == TEXT_NATS);

    memset(&pl, 0, sizeof(pl));
    const char *redis = "1:M 06 Jan 2021 02:19:16.201 * Ready to accept connections";
    CHECK(text_detect(a, &cfg, redis, strlen(redis), &pl, TEXT_NONE) == TEXT_REDIS);

    memset(&pl, 0, sizeof(pl));
    const char *zl = "2024-04-09T06:49:32Z INF Stats collection is enabled.";
    CHECK(text_detect(a, &cfg, zl, strlen(zl), &pl, TEXT_NONE) == TEXT_ZEROLOG);

    memset(&pl, 0, sizeof(pl));
    const char *hap = "127.0.0.1:33318 [15/Oct/2003:08:31:57.130] px-http px-http/srv1 "
                      "6559/0/7/147/6723 200 243 - - ---- 5/3/3/1/0 0/0 \"HEAD / HTTP/1.0\"";
    CHECK(text_detect(a, &cfg, hap, strlen(hap), &pl, TEXT_NONE) == TEXT_HAPROXY);

    memset(&pl, 0, sizeof(pl));
    const char *hd = "[NOTICE]   (1) : New worker (8) forked";
    CHECK(text_detect(a, &cfg, hd, strlen(hd), &pl, TEXT_NONE) == TEXT_HAPROXY);

    /* An Argo CD logrus line lands on logfmt, as it always has. */
    memset(&pl, 0, sizeof(pl));
    const char *lr = "time=\"2025-10-01T11:20:26Z\" level=info msg=\"finished call\" "
                     "grpc.code=OK protocol=grpc";
    CHECK(text_detect(a, &cfg, lr, strlen(lr), &pl, TEXT_NONE) == TEXT_LOGFMT);
}

/* PostgreSQL's stderr log under the prefixes operators actually run: the
 * default, Debian's %u@%d, the pgBadger-recommended pairs, and Spilo's run
 * of bare escapes. Every line here was captured from a postgres:16 pod. */
static void test_postgres_console(void)
{
    parsed_line pl = run(TEXT_POSTGRES,
                         "2026-09-07 11:03:55.845 UTC [81] ERROR:  duplicate key value violates "
                         "unique constraint \"users_pkey\"");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_ERROR);
    CHECK(field_is(&pl, "pid", "81"));
    const char *msg = "duplicate key value violates unique constraint \"users_pkey\"";
    CHECK(pl.msg_len == strlen(msg) && memcmp(pl.msg, msg, pl.msg_len) == 0);
    /* UTC is a zone with a known offset, so the clock is believed. */
    uint64_t want;
    CHECK(rfc3339_parse("2026-09-07T11:03:55.845Z", 24, &want));
    CHECK(pl.has_ts && pl.ts_ns == want);
    CHECK(pl.field_count == 1);

    /* A part on its own keeps its name and has no severity of its own. */
    pl = run(TEXT_POSTGRES,
             "2026-09-07 11:03:56.166 UTC [81] postgres@postgres STATEMENT:  insert into users "
             "values (1)");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_UNKNOWN);
    CHECK(field_is(&pl, "user", "postgres"));
    CHECK(field_is(&pl, "db", "postgres"));
    CHECK(pl.msg_len == 40 && memcmp(pl.msg, "STATEMENT:  insert into users values (1)", 40) == 0);

    /* [unknown] is the server saying it does not know yet. */
    pl = run(TEXT_POSTGRES,
             "2026-09-07 11:03:56.161 UTC [81] [unknown]@[unknown] LOG:  connection received: "
             "host=[local]");
    CHECK(pl.matched && pl.severity == LOG_SEV_INFO);
    CHECK(field_is(&pl, "pid", "81"));
    CHECK(pl.field_count == 1);

    /* The pairs keep their configured names; the [5-1] line counter is
     * noise; CEST names a zone without saying its offset, so the CRI clock
     * stands; and the duration line's number is a field. */
    pl = run(TEXT_POSTGRES,
             "2026-09-07 13:03:56 CEST [81]: [12-1] user=postgres,db=postgres,app=sampler,"
             "client=[local] LOG:  duration: 202.081 ms  statement: select pg_sleep(0.2)");
    CHECK(pl.matched && pl.severity == LOG_SEV_INFO);
    CHECK(!pl.has_ts);
    CHECK(field_is(&pl, "pid", "81"));
    CHECK(field_is(&pl, "user", "postgres"));
    CHECK(field_is(&pl, "db", "postgres"));
    CHECK(field_is(&pl, "app", "sampler"));
    CHECK(field_is(&pl, "client", "[local]"));
    CHECK(field_is(&pl, "duration", "202.081"));
    CHECK(pl.field_count == 6);
    msg = "duration: 202.081 ms  statement: select pg_sleep(0.2)";
    CHECK(pl.msg_len == strlen(msg) && memcmp(pl.msg, msg, pl.msg_len) == 0);

    /* Empty pairs, from a process with no session, lift nothing. */
    pl = run(TEXT_POSTGRES,
             "2026-09-07 13:03:04 CEST [55]: [3-1] user=,db=,app=,client= LOG:  database "
             "system is ready to accept connections");
    CHECK(pl.matched && pl.field_count == 1 && field_is(&pl, "pid", "55"));

    /* Spilo's bare run stays whole, as the prefix it is. */
    pl = run(TEXT_POSTGRES,
             "2026-09-07 16:33:56 IST [81]: [5-1] 6a9e9a1c.51 744 postgres postgres psql "
             "[local] ERROR:  duplicate key value violates unique constraint \"users_pkey\"");
    CHECK(pl.matched && pl.severity == LOG_SEV_ERROR && !pl.has_ts);
    CHECK(field_is(&pl, "pid", "81"));
    CHECK(field_is(&pl, "prefix", "6a9e9a1c.51 744 postgres postgres psql [local]"));
    CHECK(pl.field_count == 2);
    pl = run(TEXT_POSTGRES,
             "2026-09-07 16:33:05 IST [55]: [2-1] 6a9e99e9.37 0     LOG:  listening on Unix "
             "socket \"/var/run/postgresql/.s.PGSQL.5432\"");
    CHECK(pl.matched && field_is(&pl, "prefix", "6a9e99e9.37 0"));

    /* A numeric zone, the way tzdata abbreviates most of the world now, is
     * an offset and is believed -- in both widths. */
    pl = run(TEXT_POSTGRES, "2026-09-07 13:03:56 +02 [81] FATAL:  role \"nobody\" does not exist");
    CHECK(pl.matched && pl.severity == LOG_SEV_FATAL);
    CHECK(rfc3339_parse("2026-09-07T13:03:56+02:00", 25, &want));
    CHECK(pl.has_ts && pl.ts_ns == want);
    pl = run(TEXT_POSTGRES, "2026-09-07 13:03:56.500 +0545 [81] PANIC:  out of memory");
    CHECK(pl.matched && pl.severity == LOG_SEV_FATAL);
    CHECK(rfc3339_parse("2026-09-07T13:03:56.500+05:45", 29, &want));
    CHECK(pl.has_ts && pl.ts_ns == want);
    pl = run(TEXT_POSTGRES, "2026-09-07 13:03:56 -03:30 [81] WARNING:  hello warning");
    CHECK(pl.matched && pl.severity == LOG_SEV_WARN);
    CHECK(rfc3339_parse("2026-09-07T13:03:56-03:30", 25, &want));
    CHECK(pl.has_ts && pl.ts_ns == want);

    pl = run(TEXT_POSTGRES, "2026-09-07 11:03:56.080 UTC [85] NOTICE:  hello notice");
    CHECK(pl.matched && pl.severity == LOG_SEV_NOTICE);
    pl = run(TEXT_POSTGRES,
             "2026-09-07 11:03:56.080 UTC [85] CONTEXT:  PL/pgSQL function inline_code_block "
             "line 1 at RAISE");
    CHECK(pl.matched && pl.severity == LOG_SEV_UNKNOWN);
    CHECK(pl.msg_len > 9 && memcmp(pl.msg, "CONTEXT:  ", 10) == 0);

    /* The prefix managed services ship, "%t:%r:%u@%d:[%p]:", joins every
     * escape with a colon and no space: the same three shapes, read the
     * same way, and the client address is what is left over. */
    pl = run(TEXT_POSTGRES,
             "2026-09-07 11:03:56 UTC:10.0.0.5(52314):app@appdb:[81]:LOG:  connection "
             "authorized: user=app database=appdb");
    CHECK(pl.matched && pl.severity == LOG_SEV_INFO);
    CHECK(rfc3339_parse("2026-09-07T11:03:56Z", 20, &want));
    CHECK(pl.has_ts && pl.ts_ns == want);
    CHECK(field_is(&pl, "user", "app"));
    CHECK(field_is(&pl, "db", "appdb"));
    CHECK(field_is(&pl, "pid", "81"));
    CHECK(field_is(&pl, "prefix", "10.0.0.5(52314)"));
    CHECK(pl.field_count == 4);
    msg = "connection authorized: user=app database=appdb";
    CHECK(pl.msg_len == strlen(msg) && memcmp(pl.msg, msg, pl.msg_len) == 0);

    /* An IPv6 client is split at its colons and whole again as the prefix. */
    pl = run(TEXT_POSTGRES,
             "2026-09-07 11:03:56 UTC:2001:db8::1(52314):app@appdb:[81]:LOG:  disconnection");
    CHECK(pl.matched && field_is(&pl, "prefix", "2001:db8::1(52314)"));
    CHECK(field_is(&pl, "user", "app") && field_is(&pl, "pid", "81"));

    /* A word of pairs keeps the colons its values hold. */
    pl = run(TEXT_POSTGRES,
             "2026-09-07 11:03:56 UTC [81]: user=app,db=appdb,client=2001:db8::1 LOG:  hello");
    CHECK(pl.matched && field_is(&pl, "client", "2001:db8::1"));
    CHECK(field_is(&pl, "pid", "81") && pl.field_count == 4);

    /* Under a numeric zone that prefix puts a colon and two digits straight
     * behind the hours. They are the client's, not the zone's minutes: the
     * offset is three hours and the clock is believed. */
    pl = run(TEXT_POSTGRES,
             "2026-09-07 08:03:56 -03:10.0.0.5(52314):app@appdb:[81]:LOG:  connection received");
    CHECK(pl.matched);
    CHECK(rfc3339_parse("2026-09-07T08:03:56-03:00", 25, &want));
    CHECK(pl.has_ts && pl.ts_ns == want);
    CHECK(field_is(&pl, "user", "app") && field_is(&pl, "pid", "81"));
    CHECK(field_is(&pl, "prefix", "10.0.0.5(52314)"));

    /* A date the record's clock cannot hold is refused, the way the shared
     * RFC 3339 parser refuses it: nanoseconds in a uint64 end in 2554. The
     * last representable second is believed. */
    pl = run(TEXT_POSTGRES, "2554-07-21 23:34:33.709 UTC [1] LOG:  the last second");
    CHECK(pl.matched && pl.has_ts);
    CHECK(rfc3339_parse("2554-07-21T23:34:33.709Z", 24, &want));
    CHECK(pl.ts_ns == want);

    /* Not the format: one space after the colon, a colon with no tag, a
     * lower-case tag, a month that does not exist, a day its month does
     * not have, a year past the clock's range, and a spring line whose
     * clock has the same first ten bytes. Each declines without a trace. */
    static const char *const NOT[] = {
        "2026-09-07 11:03:55.845 UTC [81] LOG: one space",
        "2026-09-07 11:03:55.845 UTC [81] hello:  world",
        "2026-09-07 11:03:55.845 UTC [81] log:  lower",
        "2026-13-07 11:03:55.845 UTC [81] LOG:  bad month",
        "2026-02-30 11:03:55.845 UTC [81] LOG:  bad day",
        "9999-12-31 23:59:59.999 UTC [81] LOG:  past the clock",
        "2554-07-21 23:34:33.709551616 UTC [81] LOG:  past it by a nanosecond",
        "2026-09-07 11:03:55.845  INFO 1 --- [main] d.l.Noise : queue deep",
        "2026-09-07 11:03:55",
        "2026-09-07 11:03:55.845 UTC [81] LOG",
    };
    for (size_t i = 0; i < _Countof(NOT); i++) {
        pl = run(TEXT_POSTGRES, NOT[i]);
        if (pl.matched)
            fprintf(stderr, "  claimed: %s\n", NOT[i]);
        CHECK(!pl.matched);
        CHECK(pl.field_count == 0 && pl.severity == LOG_SEV_UNKNOWN && !pl.has_ts);
        CHECK(pl.msg == NOT[i] && pl.msg_len == strlen(NOT[i]));
    }
}

/* Pgpool-II, whose elog is PostgreSQL's: the 4.2+ default prefix names the
 * process, the older one only the pid, and neither carries a zone. Captured
 * from pgpool/pgpool:latest and :4.1 pods. */
static void test_pgpool_console(void)
{
    parsed_line pl =
        run(TEXT_POSTGRES, "2026-09-07 11:05:10.946: main pid 166: LOG:  memory cache initialized");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_INFO);
    CHECK(!pl.has_ts);
    CHECK(field_is(&pl, "pid", "166"));
    CHECK(field_is(&pl, "process", "main"));
    CHECK(pl.field_count == 2);
    CHECK(pl.msg_len == 24 && memcmp(pl.msg, "memory cache initialized", 24) == 0);

    pl = run(TEXT_POSTGRES,
             "2026-09-07 11:05:11.026: health_check0 pid 189: DEBUG:  initializing backend "
             "status");
    CHECK(pl.matched && pl.severity == LOG_SEV_DEBUG);
    CHECK(field_is(&pl, "process", "health_check0"));
    CHECK(field_is(&pl, "pid", "189"));

    pl = run(TEXT_POSTGRES,
             "2026-09-07 11:02:55: pid 249: ERROR:  failed to make persistent db connection");
    CHECK(pl.matched && pl.severity == LOG_SEV_ERROR);
    CHECK(field_is(&pl, "pid", "249"));
    CHECK(pl.field_count == 1);

    pl = run(TEXT_POSTGRES,
             "2026-09-07 11:02:55: pid 249: DETAIL:  connection to host:\"pg-default:5432\" "
             "failed");
    CHECK(pl.matched && pl.severity == LOG_SEV_UNKNOWN);
    const char *msg = "DETAIL:  connection to host:\"pg-default:5432\" failed";
    CHECK(pl.msg_len == strlen(msg) && memcmp(pl.msg, msg, pl.msg_len) == 0);
}

/* A record the postgres joiner assembled: the parts behind their message,
 * each relieved of the prefix it repeated, and a statement's tab-led lines
 * as they were. */
static void test_postgres_joined_parts(void)
{
    parsed_line pl = run(TEXT_POSTGRES,
                         "2026-09-07 11:03:55.845 UTC [81] ERROR:  duplicate key value violates "
                         "unique constraint \"users_pkey\"\n"
                         "2026-09-07 11:03:55.845 UTC [81] DETAIL:  Key (id)=(1) already exists.\n"
                         "2026-09-07 11:03:55.845 UTC [81] STATEMENT:  insert into users values (1)");
    CHECK(pl.matched && pl.severity == LOG_SEV_ERROR);
    CHECK(field_is(&pl, "pid", "81"));
    const char *want = "duplicate key value violates unique constraint \"users_pkey\"\n"
                       "DETAIL:  Key (id)=(1) already exists.\n"
                       "STATEMENT:  insert into users values (1)";
    CHECK(pl.msg_len == strlen(want) && memcmp(pl.msg, want, pl.msg_len) == 0);

    pl = run(TEXT_POSTGRES,
             "2026-09-07 11:03:55.846 UTC [81] LOG:  duration: 0.176 ms  statement: select 1\n"
             "\t from users\n"
             "\t where id = 1");
    CHECK(pl.matched && pl.severity == LOG_SEV_INFO);
    CHECK(field_is(&pl, "duration", "0.176"));
    want = "duration: 0.176 ms  statement: select 1\n\t from users\n\t where id = 1";
    CHECK(pl.msg_len == strlen(want) && memcmp(pl.msg, want, pl.msg_len) == 0);

    /* pgpool's parts, the same way. */
    pl = run(TEXT_POSTGRES,
             "2026-09-07 11:02:55: pid 249: ERROR:  failed to make persistent db connection\n"
             "2026-09-07 11:02:55: pid 249: DETAIL:  connection to host:\"pg-default:5432\" "
             "failed");
    CHECK(pl.matched && pl.severity == LOG_SEV_ERROR);
    want = "failed to make persistent db connection\n"
           "DETAIL:  connection to host:\"pg-default:5432\" failed";
    CHECK(pl.msg_len == strlen(want) && memcmp(pl.msg, want, pl.msg_len) == 0);

    /* The tag is looked for on the first line only: a joined line's own
     * tag cannot become the record's. */
    pl = run(TEXT_POSTGRES, "2026-09-07 11:03:55.845 UTC [81] prose\n"
                            "2026-09-07 11:03:55.845 UTC [81] ERROR:  not this one");
    CHECK(!pl.matched);
}

static void test_postgres_auto_detected(void)
{
    arena            *a   = scratch_arena();
    json_parse_config cfg = limits();

    parsed_line pl = { 0 };
    const char *pg = "2026-09-07 11:03:03.047 UTC [1] LOG:  database system is ready to accept "
                     "connections";
    CHECK(text_detect(a, &cfg, pg, strlen(pg), &pl, TEXT_NONE) == TEXT_POSTGRES);
    CHECK(pl.matched && pl.severity == LOG_SEV_INFO && field_is(&pl, "pid", "1"));

    memset(&pl, 0, sizeof(pl));
    const char *pp = "2026-09-07 11:05:11.024: main pid 166: LOG:  Setting up socket for 0.0.0.0:9999";
    CHECK(text_detect(a, &cfg, pp, strlen(pp), &pl, TEXT_NONE) == TEXT_POSTGRES);
    CHECK(pl.matched && field_is(&pl, "process", "main"));

    /* The memo declines the prose around a container's first start and the
     * chain finds nothing else, so it ships plain -- and the memo stays. */
    memset(&pl, 0, sizeof(pl));
    const char *init = "PostgreSQL init process complete; ready for start up.";
    pl.msg     = init;
    pl.msg_len = strlen(init);
    CHECK(text_detect(a, &cfg, init, strlen(init), &pl, TEXT_POSTGRES) == TEXT_NONE);
    CHECK(!pl.matched);

    /* Spring's clock shares the first ten bytes and still lands on spring. */
    memset(&pl, 0, sizeof(pl));
    const char *sp = "2026-08-24 09:55:33.242  INFO 1 --- [main] d.l.LogNoise : order accepted";
    CHECK(text_detect(a, &cfg, sp, strlen(sp), &pl, TEXT_POSTGRES) == TEXT_SPRING);
}

/* A line is its bytes and a length, and nothing promises a terminator behind
 * it: the tailer hands over a slice of its read buffer, or a reassembly
 * buffer that still holds an earlier record's bytes past the end. Every cut
 * of these lines is read from a block of exactly its size, so a read past
 * the length is one the sanitiser sees. */
static void test_postgres_reads_within_the_line(void)
{
    static const char *const LINES[] = {
        "2026-09-07 11:03:55.8451 +05:30 [81] LOG:  x",
        "2026-09-07 11:03:55.845 -0330 [81] ERROR:  y",
        "2026-09-07 11:03:55 UTC:10.0.0.5(52314):app@appdb:[81]:LOG:  z",
        "2026-09-07 11:03:55.845 UTC [81] ERROR:  e\n2026-09-07 11:03:55.8451 +05:30 DETAIL:  d",
    };
    json_parse_config cfg = limits();
    for (size_t i = 0; i < _Countof(LINES); i++) {
        size_t full = strlen(LINES[i]);
        for (size_t n = 1; n <= full; n++) {
            char *exact = malloc(n);
            CHECK(exact != nullptr);
            if (!exact)
                return;
            memcpy(exact, LINES[i], n);
            bool part = false;
            (void)text_postgres_head(exact, n, &part);
            parsed_line pl = { 0 };
            arena_reset(scratch_arena());
            (void)text_parse(TEXT_POSTGRES, scratch_arena(), &cfg, exact, n, &pl);
            free(exact);
        }
    }

    /* The zone's sign as the last byte, and two digits of an earlier record
     * behind it: they are not this line's, so there is no zone, no tag, and
     * no claim. */
    char   stale[64];
    size_t n = strlen("2026-09-07 11:03:55.8451 +");
    memset(stale, '0', sizeof(stale));
    memcpy(stale, "2026-09-07 11:03:55.8451 +", n);
    bool part = false;
    CHECK(!text_postgres_head(stale, n, &part));
    parsed_line pl = { 0 };
    CHECK(!text_parse(TEXT_POSTGRES, scratch_arena(), &cfg, stale, n, &pl));
    CHECK(!pl.matched && pl.field_count == 0 && !pl.has_ts);
}

static void test_varnish_console(void)
{
    parsed_line pl = run(TEXT_VARNISH,
                         "Debug: Version: varnish-6.0.18 revision 38d88c9ede52a19a2d7bbae3");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_DEBUG);
    CHECK(pl.msg_len > 8 && memcmp(pl.msg, "Version:", 8) == 0);

    pl = run(TEXT_VARNISH, "Info: Child (27) said Child starts");
    CHECK(pl.matched && pl.severity == LOG_SEV_INFO);

    /* The relay: outer Info, inner Warning -- the inner one is the truth. */
    pl = run(TEXT_VARNISH,
             "Info: Child (27) said Warning: mlock() of VSM failed: Cannot allocate memory");
    CHECK(pl.matched);
    CHECK(pl.severity == LOG_SEV_WARN);

    pl = run(TEXT_VARNISH, "Error: Child (27) died signal=6 (core dumped)");
    CHECK(pl.matched && pl.severity == LOG_SEV_ERROR);

    /* The launch-time relay runs at Error -- the inner level still wins,
     * downward as well as up. */
    pl = run(TEXT_VARNISH, "Error: Child (25) said Info: Child starts");
    CHECK(pl.matched && pl.severity == LOG_SEV_INFO);

    /* The two rarer manager prefixes, from the mgt sources: CLI
     * authentication failures and CLI command traffic. */
    pl = run(TEXT_VARNISH, "Security: CLI Authentication failure from telnet");
    CHECK(pl.matched && pl.severity == LOG_SEV_WARN);
    pl = run(TEXT_VARNISH, "Cli: CLI telnet Rd ping");
    CHECK(pl.matched && pl.severity == LOG_SEV_INFO);

    /* A panic's head line is a plain Error line; its backtrace body arrives
     * as bare lines and ships as prose, as do the launch messages. varnishd
     * never says Notice. */
    pl = run(TEXT_VARNISH,
             "Error: Child (27) Panic at: Mon, 24 Aug 2026 12:00:00 GMT");
    CHECK(pl.matched && pl.severity == LOG_SEV_ERROR);
    CHECK(!run(TEXT_VARNISH, "Assert error in CNT_Request(), cache_req_fsm.c line 820:").matched);
    CHECK(!run(TEXT_VARNISH, "Child launched OK").matched);
    CHECK(!run(TEXT_VARNISH, "VCL compiled.").matched);
    CHECK(!run(TEXT_VARNISH, "Notice: nothing varnish would ever say").matched);
}

/* varnishncsa's NCSA output -- the request URL absolute rather than a bare
 * path -- is the nginx parser's food, and detection agrees. */
static void test_varnishncsa_reads_as_nginx(void)
{
    arena *a = scratch_arena();
    json_parse_config cfg = limits();
    parsed_line       pl  = { 0 };

    const char *acc = "127.0.0.1 - - [24/Aug/2026:11:05:30 +0000] "
                      "\"GET http://127.0.0.1/ HTTP/1.1\" 200 896 \"-\" \"Wget\"";
    CHECK(text_detect(a, &cfg, acc, strlen(acc), &pl, TEXT_NONE) == TEXT_NGINX);
    CHECK(pl.severity == LOG_SEV_INFO);
    CHECK(field_is(&pl, "path", "http://127.0.0.1/"));

    /* And a varnishd file is claimed on its Debug opener, not mistaken for
     * a Node console. */
    memset(&pl, 0, sizeof(pl));
    const char *dbg = "Debug: Version: varnish-9.0.0 revision abc";
    CHECK(text_detect(a, &cfg, dbg, strlen(dbg), &pl, TEXT_NONE) == TEXT_VARNISH);
}

void suite_text(void)
{
    test_run("text/spring-default-layout", test_spring_default_layout);
    test_run("text/literal-names-are-plain", test_literal_names_are_plain);
    test_run("text/spring-single-bracket", test_spring_single_bracket);
    test_run("text/spring-joined-trace", test_spring_joined_trace);
    test_run("text/klog-console", test_klog_console);
    test_run("text/slog-reads-as-logfmt", test_slog_text_reads_as_logfmt);
    test_run("text/logrus-reads-as-logfmt", test_logrus_reads_as_logfmt);
    test_run("text/zerolog-console", test_zerolog_console);
    test_run("text/traefik-clf-reads-as-nginx", test_traefik_clf_reads_as_nginx);
    test_run("text/haproxy-console", test_haproxy_console);
    test_run("text/node-console", test_node_console);
    test_run("text/node-auto-detected", test_node_auto_detected);
    test_run("text/nats-console", test_nats_console);
    test_run("text/redis-console", test_redis_console);
    test_run("text/new-formats-auto-detected", test_new_formats_auto_detected);
    test_run("text/postgres-console", test_postgres_console);
    test_run("text/pgpool-console", test_pgpool_console);
    test_run("text/postgres-joined-parts", test_postgres_joined_parts);
    test_run("text/postgres-auto-detected", test_postgres_auto_detected);
    test_run("text/postgres-reads-within-the-line", test_postgres_reads_within_the_line);
    test_run("text/varnish-console", test_varnish_console);
    test_run("text/varnishncsa-reads-as-nginx", test_varnishncsa_reads_as_nginx);
    test_run("text/nextjs-glyph-lines", test_nextjs_glyph_lines);
    test_run("text/nextjs-error-stack", test_nextjs_error_stack);
    test_run("text/nginx-access-log", test_nginx_access_log);
    test_run("text/istio-decline-leaves-no-trace", test_istio_decline_leaves_no_trace);
    test_run("text/logfmt-keys-rank-like-json", test_logfmt_keys_rank_like_json);
    test_run("text/nginx-error-log", test_nginx_error_log);
    test_run("text/nginx-auto-detected", test_nginx_auto_detected);
    test_run("text/auto-detection-probe", test_auto_detection_probe);
    test_run("text/spring-boot2-layout", test_spring_boot2_layout);
    test_run("text/spring-boot35-layout", test_spring_boot35_layout);
    test_run("text/spring-rejects-other-shapes", test_spring_rejects_other_shapes);
    test_run("text/spring-decline-leaves-no-trace", test_spring_decline_leaves_no_trace);
    test_run("text/logfmt", test_logfmt);
    test_run("text/logfmt-repeated-key", test_logfmt_repeated_key);
    test_run("text/logfmt-a-key-is-a-name", test_logfmt_a_key_is_a_name);
    test_run("text/long-field-cut-on-boundary", test_long_field_is_cut_on_a_boundary);
    test_run("text/logfmt-names-the-pair-the-time-came-from",
             test_logfmt_names_the_pair_the_time_came_from);
    test_run("text/logfmt-says-when-the-fields-are-not-the-whole-line",
             test_logfmt_says_when_the_fields_are_not_the_whole_line);
    test_run("text/logfmt-grafana", test_logfmt_grafana);
    test_run("text/istio-operational", test_istio_operational_line);
    test_run("text/istio-trailing-pairs",
             test_istio_message_excludes_trailing_pairs);
    test_run("text/istio-tabs-in-message", test_istio_tabs_inside_the_message);
    test_run("text/istio-no-scope", test_istio_operational_without_scope);
    test_run("text/istio-go-standard", test_istio_go_standard_line);
    test_run("text/go-std-console", test_go_std_console);
    test_run("text/go-std-auto-detected", test_go_std_auto_detected);
    test_run("text/every-voice-after-every-other", test_every_voice_after_every_other);
    test_run("text/envoy-access-log", test_envoy_access_log);
    test_run("text/envoy-severity", test_envoy_severity_from_status);
    test_run("text/envoy-own-voice", test_envoy_own_and_bracket_severity);
    test_run("text/envoy-vanilla-order", test_envoy_vanilla_field_order);
    test_run("text/detect-multi-voice", test_detect_locks_the_wider_voice);
    test_run("text/varnish-relay-detected", test_varnish_relay_detected);
    test_run("text/istio-tab-chunk-stays", test_istio_tab_chunk_stays);
    test_run("text/morgan-dash-placeholder", test_morgan_dash_placeholder);
    test_run("text/logfmt-escapes", test_logfmt_escapes_decode);
    test_run("text/klog-bare-pair", test_klog_bare_pair_value);
    test_run("text/winston-minor-levels", test_winston_minor_levels);
    test_run("text/traefik-unquoted-service", test_traefik_unquoted_service_url);
    test_run("text/mode-name-round-trip", test_mode_names_round_trip);
    test_run("text/access-field-export", test_access_log_field_export);
    test_run("text/istio-both-formats", test_istio_mode_handles_both);
    test_run("text/rejects-other-shapes", test_rejects_other_shapes);
    test_run("text/istio-trailing-tab", test_istio_trailing_tab);
    test_run("text/envoy-needs-request-and-status", test_envoy_needs_a_request_and_a_status);
    test_run("text/nginx-status-three-digits", test_nginx_status_is_three_digits);
    test_run("text/mode-names", test_mode_names);

    if (g_scratch_ready) {
        arena_free(&g_scratch);
        g_scratch_ready = false;
    }
}
