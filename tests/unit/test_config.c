#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "config.h"
#include "suites.h"
#include "test.h"

static char g_err[CONFIG_ERROR_MAX];

static config *load(const char *text)
{
    g_err[0] = '\0';
    return config_parse(text, strlen(text), g_err, sizeof(g_err));
}

/* Asserts that a document is refused and that the error mentions `hint`,
 * because an error that users cannot act on is little better than none. */
static void reject(const char *text, const char *hint)
{
    config *c = load(text);
    CHECK(c == nullptr);
    if (c) {
        config_free(c);
        return;
    }
    CHECK(g_err[0] != '\0');
    if (hint && !strstr(g_err, hint))
        test_failf(__FILE__, __LINE__, "error \"%s\" does not mention \"%s\"", g_err, hint);
}

/* Checks that source: control_plane without a control_plane.endpoint is
 * refused when the document is read, so the configuration check and a
 * reload refuse it too. If it were accepted, every agent would start without
 * pod metadata and keep its saved documents active for good, and the check
 * would still pass. With enrichment off, no endpoint is needed. */
static void test_a_control_plane_source_needs_an_endpoint(void)
{
    reject("enrich:\n  kubernetes:\n    enabled: true\n    source: control_plane\n",
           "enrich.kubernetes.control_plane.endpoint");
    reject("enrich:\n  kubernetes:\n    enabled: true\n    source: control_plane\n"
           "    control_plane:\n      token_file: /etc/cp/token\n",
           "enrich.kubernetes.control_plane.endpoint");
    config *ok = load("enrich:\n  kubernetes:\n    enabled: true\n    source: control_plane\n"
                      "    control_plane:\n      endpoint: \"cp:9551\"\n");
    CHECK(ok != nullptr);
    config_free(ok);
    ok = load("enrich:\n  kubernetes:\n    enabled: false\n    source: control_plane\n");
    CHECK(ok != nullptr);
    config_free(ok);
}

/* Checks that credentials in a sink url are refused when the document is
 * read, and that the error does not repeat them. The url goes into the
 * agent's log, and more people read that log than should see a password. An
 * @ after the host is part of the path and is accepted, and so is an IPv6
 * literal. */
static void test_url_credentials(void)
{
    static const char *const REFUSED[] = {
        "sinks:\n  - { name: a, type: loki, url: "
        "\"https://u53r:hunter2@logs.example/loki/api/v1/push\" }\n",
        "sinks:\n  - { name: a, type: elasticsearch, index: logs, "
        "url: \"http://u53r:hunter2@es:9200\" }\n",
        "sinks:\n  - { name: a, type: otlp, url: \"http://u53r@collector:4318/v1/logs\" }\n",
        "sinks:\n  - { name: a, type: cloud_logging, url: "
        "\"https://hunter2@logging.googleapis.com\" }\n",
    };
    for (size_t i = 0; i < _Countof(REFUSED); i++) {
        reject(REFUSED[i], "credentials before the host");
        CHECK(strstr(g_err, "hunter2") == nullptr);
        CHECK(strstr(g_err, "u53r") == nullptr);
    }

    config *c = load("sinks:\n  - { name: a, type: loki, url: \"http://loki/push@v1\" }\n"
                     "  - { name: b, type: loki, url: \"http://[::1]:3100/loki/api/v1/push\" }\n"
                     "routes:\n  - { match: {}, sinks: [a, b] }\n");
    CHECK(c != nullptr);
    if (!c)
        test_failf(__FILE__, __LINE__, "refused: %s", g_err);
    config_free(c);
}

/* Checks that settings the agent cannot apply as written are refused: a sink
 * name the pod annotation cannot name, a backoff whose minimum is above its
 * maximum, a keepalive so long that agents give up on the connection before
 * it fires, and a tenant that would become two headers. */
static void test_settings_the_runtime_cannot_honour(void)
{
    reject("sinks:\n  - {name: none, type: stdout}\nroutes:\n  - {match: {}, sinks: [none]}\n",
           "none");
    reject("sinks:\n  - {name: \"a,b\", type: stdout}\nroutes:\n  - {match: {}, sinks: [\"a,b\"]}\n",
           "letters, digits");
    /* Names that would change meaning when written unquoted in a flow list
     * or on a line. */
    reject("sinks:\n  - {name: \"s3]\\n  - match: {}\", type: stdout}\n", "letters, digits");
    reject("sinks:\n  - {name: \"a: b\", type: stdout}\n", "letters, digits");
    reject("sinks:\n  - {name: \"a #b\", type: stdout}\n", "letters, digits");
    reject("sinks:\n  - {name: \"*a\", type: stdout}\n", "letters, digits");
    config *ok = load("sinks:\n  - {name: Loki-prod_2.eu, type: stdout}\nroutes:\n"
                      "  - {match: {}, sinks: [Loki-prod_2.eu]}\n");
    CHECK(ok != nullptr);
    config_free(ok);
    reject("enrich:\n  kubernetes:\n    enabled: true\n    source: control_plane\n"
           "    control_plane:\n      endpoint: \"cp:9551\"\n      reconnect_min: 45s\n"
           "      reconnect_max: 1s\n",
           "reconnect_min");
    reject("control_plane:\n  keepalive: 2m\n", "keepalive");
    reject("sinks:\n  - {name: l, type: loki, url: \"http://loki:3100/loki/api/v1/push\", "
           "tenant: \"a\\r\\nb\"}\nroutes:\n  - {match: {}, sinks: [l]}\n",
           "tenant");

    /* input.max_deleted_bytes, the bytes kept of deleted files: 1 GiB by
     * default, and none when set to 0. */
    config *c = load("input: { max_deleted_bytes: 64KB }\n");
    CHECK(c != nullptr);
    if (c) {
        CHECK_U64(c->input.max_deleted_bytes, 64u * 1024u);
        config_free(c);
    }
    c = load("input: { max_deleted_bytes: 0 }\n");
    CHECK(c != nullptr);
    if (c) {
        CHECK_U64(c->input.max_deleted_bytes, 0);
        config_free(c);
    }
    c = load("");
    CHECK(c != nullptr);
    if (c) {
        CHECK_U64(c->input.max_deleted_bytes, 1u << 30);
        config_free(c);
    }

    /* JSON parsing covers the whole line: json.max_line_bytes follows
     * input.max_line_bytes. */
    c = load("input: { max_line_bytes: 512KB, max_record_bytes: 1MB }\n");
    CHECK(c != nullptr);
    if (c) {
        CHECK_U64(c->json.max_line_bytes, 512u * 1024u);
        config_free(c);
    }

    /* lift_nulls is fixed in every sink when the sink is built. A reload that
     * changes it is refused and the error names it, so that it is not half
     * applied. */
    config *base = load("parse: { json: { lift_nulls: false } }\n"
                        "sinks:\n  - {name: out, type: stdout}\nroutes:\n  - {match: {}, sinks: [out]}\n");
    config *next = load("parse: { json: { lift_nulls: true } }\n"
                        "sinks:\n  - {name: out, type: stdout}\nroutes:\n  - {match: {}, sinks: [out]}\n");
    CHECK(base != nullptr && next != nullptr);
    if (base && next) {
        char err[CONFIG_ERROR_MAX] = { 0 };
        CHECK(!config_reload_ok(base, next, err, sizeof(err)));
        CHECK(strstr(err, "parse.json.lift_nulls") != nullptr);
    }
    config_free(base);
    config_free(next);

    /* Every control_plane.* setting is startup-only, including this one. */
    base = load("control_plane: { restart_when_stale: 15m }\n");
    next = load("control_plane: { restart_when_stale: 30m }\n");
    CHECK(base != nullptr && next != nullptr);
    if (base && next) {
        char err[CONFIG_ERROR_MAX] = { 0 };
        CHECK(!config_reload_ok(base, next, err, sizeof(err)));
        CHECK(strstr(err, "control_plane.restart_when_stale") != nullptr);
    }
    config_free(base);
    config_free(next);
}

/* Checks that routes accept a message glob, and that filters refuse it, in
 * expression form too, because filters decide for a whole file. */
static void test_message_condition_binding(void)
{
    config *c = load("routes:\n"
                     "  - { match: { message: \"*heartbeat*\" }, action: drop }\n"
                     "  - { match: {}, sinks: [stdout] }\n");
    CHECK(c != nullptr);
    if (c) {
        CHECK_STR(c->routes.rules[0].match.message, "*heartbeat*");
        config_free(c);
    }

    reject("input:\n  exclude:\n    - { message: \"*x*\" }\n", "the message");
    reject("input:\n  exclude:\n    - { where: 'msg = \"*x*\"' }\n", "the message");
}

static void test_defaults(void)
{
    config *c = config_defaults();
    CHECK(c != nullptr);
    if (!c)
        return;

    CHECK_STR(c->input.pods_dir, "/var/log/pods");
    CHECK(c->input.start_at_end);
    /* The index of the JSON key lists is built with the configuration, so
     * that parsing a line does not build it again. */
    CHECK(c->json.indexed);
    CHECK((c->json.message_first & (1u << ('m' & 31u))) != 0);
    CHECK(!c->input.collect_self);
    CHECK_U64(c->input.read_chunk, 64 * 1024);
    CHECK_STR(c->checkpoint.path, "/var/lib/logagent/positions");
    CHECK_STR(c->telemetry.listen, "0.0.0.0:9550");
    CHECK(c->telemetry.level == LOG_INFO);
    CHECK(c->json.enabled);
    CHECK(c->multiline.dflt.mode == ML_NONE);

    /* json.max_line_bytes equals input.max_line_bytes, with no file and with
     * a file that sets nothing. An agent started without a configuration
     * parses the same lines as one started with an empty file. */
    CHECK_U64(c->json.max_line_bytes, c->input.max_line_bytes);
    config *unset = load("# nothing set\n");
    CHECK(unset != nullptr);
    if (unset) {
        CHECK_U64(unset->json.max_line_bytes, c->json.max_line_bytes);
        CHECK_U64(unset->input.max_line_bytes, c->input.max_line_bytes);
        config_free(unset);
    }

    /* One stdout sink and a catch-all route, so the agent works without a
     * file. */
    CHECK_U64(c->sink_count, 1);
    CHECK_STR(c->sinks[0].name, "stdout");
    CHECK_U64(c->routes.count, 1);
    CHECK_U64(c->routes.rules[0].sinks, 1);
    CHECK(!c->routes.rules[0].drop);
    CHECK_U64(c->routes.rules[0].priority, ROUTE_PRIORITY_STEP);
    CHECK(c->generation != 0);

    config_free(c);
}

/* Checks that an empty document is valid and means the defaults. */
static void test_empty_document(void)
{
    config *c = load("# nothing here\n");
    CHECK(c != nullptr);
    if (c) {
        CHECK_STR(c->input.pods_dir, "/var/log/pods");
        config_free(c);
    }
}

/* Writes `text` to a temporary file and loads it as a reload does. */
static config *reload_from(const char *text)
{
    char tmpl[] = "/tmp/logagent-test-config-XXXXXX";
    int  fd     = mkstemp(tmpl);
    CHECK(fd >= 0);
    if (fd < 0)
        return nullptr;
    size_t len = strlen(text);
    CHECK(write(fd, text, len) == (ssize_t)len);
    close(fd);
    g_err[0]  = '\0';
    config *c = config_load_for_reload(tmpl, g_err, sizeof(g_err));
    unlink(tmpl);
    return c;
}

/* Checks that a reload refuses a file of only blanks, which is what a writer
 * leaves between truncating and writing. A file with only a comment gives the
 * built-in defaults, as at startup. */
static void test_reload_refuses_blanks(void)
{
    static const char *const blank[] = { "", "\n", "  \n\t\r\n" };
    for (size_t i = 0; i < _Countof(blank); i++) {
        config *c = reload_from(blank[i]);
        CHECK(c == nullptr);
        config_free(c);
        if (!strstr(g_err, "is empty"))
            test_failf(__FILE__, __LINE__, "error \"%s\" does not say the file is empty", g_err);
    }
    static const char *const nothing[] = { "# defaults", "\n# nothing here\n" };
    for (size_t i = 0; i < _Countof(nothing); i++) {
        config *c = reload_from(nothing[i]);
        if (!c)
            test_failf(__FILE__, __LINE__, "\"%s\" refused: %s", nothing[i], g_err);
        else
            CHECK_STR(c->input.pods_dir, "/var/log/pods");
        config_free(c);
    }
}

static void test_partial_override(void)
{
    config *c = load("input:\n"
                     "  pods_dir: /tmp/pods\n"
                     "  start_position: beginning\n"
                     "  read_chunk: 8KB\n"
                     "checkpoint: { path: /tmp/pos, interval: 1s }\n"
                     "telemetry: { listen: \"127.0.0.1:0\", log_level: debug }\n");
    CHECK(c != nullptr);
    if (!c)
        return;

    CHECK_STR(c->input.pods_dir, "/tmp/pods");
    CHECK(!c->input.start_at_end);
    CHECK_U64(c->input.read_chunk, 8192);
    CHECK_STR(c->checkpoint.path, "/tmp/pos");
    CHECK_U64(c->checkpoint.interval_ms, 1000);
    CHECK_STR(c->telemetry.listen, "127.0.0.1:0");
    CHECK(c->telemetry.level == LOG_DEBUG);

    /* Everything not mentioned keeps its default. */
    CHECK_U64(c->input.max_open_files, 512);
    CHECK_U64(c->input.read_interval_ms, 100);
    /* One file may have a whole batch unacknowledged, or it could never
     * fill a batch. */
    CHECK(c->input.inflight_per_file >= c->sinks[0].batch_entries);
    CHECK_U64(c->sink_count, 1);

    config_free(c);
}

static void test_sinks_and_routes(void)
{
    config *c = load("sinks:\n"
                     "  - name: primary\n"
                     "    type: stdout\n"
                     "    path: /tmp/a.ndjson\n"
                     "  - { name: secondary, type: stdout, path: /tmp/b.ndjson }\n"
                     "routes:\n"
                     "  - match: { container: noisy }\n"
                     "    action: drop\n"
                     "  - match: { namespace: \"prod-*\", stream: stderr }\n"
                     "    sinks: [primary, secondary]\n"
                     "  - match: {}\n"
                     "    sinks: [primary]\n");
    CHECK(c != nullptr);
    if (!c)
        return;

    CHECK_U64(c->sink_count, 2);
    CHECK_STR(c->sinks[0].name, "primary");
    CHECK_STR(c->sinks[1].path, "/tmp/b.ndjson");
    CHECK_U64((uint64_t)config_sink_index(c, "secondary"), 1);
    CHECK(config_sink_index(c, "nope") == -1);

    CHECK_U64(c->routes.count, 3);
    CHECK(c->routes.rules[0].drop);
    CHECK_STR(c->routes.rules[0].match.container, "noisy");
    CHECK_U64(c->routes.rules[1].sinks, 0x3);
    CHECK(c->routes.rules[1].match.has_stream);
    CHECK(c->routes.rules[1].match.stream == LOG_STREAM_STDERR);
    CHECK_U64(c->routes.rules[2].sinks, 0x1);
    /* An empty match block matches everything. */
    CHECK(c->routes.rules[2].match.namespace_ == nullptr);

    config_free(c);
}

static void test_filters(void)
{
    config *c = load("input:\n"
                     "  include:\n"
                     "    - { namespace: \"prod-*\" }\n"
                     "    - { label: \"logging=enabled\" }\n"
                     "  exclude:\n"
                     "    - { container: istio-proxy }\n"
                     "    - { annotation: \"logagent.dev/exclude\" }\n");
    CHECK(c != nullptr);
    if (!c)
        return;

    const filter_set *f = &c->input.filter;
    CHECK_U64(f->include_count, 2);
    CHECK_U64(f->exclude_count, 2);
    CHECK_STR(f->include[0].namespace_, "prod-*");

    /* "key=value" is split into key and value. A bare key tests presence. */
    CHECK_STR(f->include[1].label.key, "logging");
    CHECK_STR(f->include[1].label.value, "enabled");
    CHECK_STR(f->exclude[1].annotation.key, "logagent.dev/exclude");
    CHECK(f->exclude[1].annotation.value == nullptr);

    CHECK(filter_needs_meta(f));
    config_free(c);
}

static void test_multiline(void)
{
    config *c = load("parse:\n"
                     "  multiline:\n"
                     "    default: java\n"
                     "    flush_timeout: 2s\n"
                     "    max_lines: 200\n"
                     "    max_bytes: 32KB\n"
                     "    rules:\n"
                     "      - match: { container: py }\n"
                     "        mode: python\n"
                     "      - match: { namespace: \"ts-*\" }\n"
                     "        mode: pattern\n"
                     "        start: \"[0-9][0-9][0-9][0-9]-*\"\n"
                     "        max_lines: 10\n");
    CHECK(c != nullptr);
    if (!c)
        return;

    CHECK(c->multiline.dflt.mode == ML_JAVA);
    CHECK_U64(c->multiline.dflt.flush_timeout_ms, 2000);
    CHECK_U64(c->multiline.rule_count, 2);

    pod_identity py = { .namespace_ = (char *)"any", .pod = (char *)"p",
                        .container = (char *)"py" };
    const multiline_rule *r = config_multiline_for(c, &py);
    CHECK(r->mode == ML_PYTHON);
    /* A rule inherits the limits it does not set. */
    CHECK_U64(r->flush_timeout_ms, 2000);
    CHECK_U64(r->max_lines, 200);

    pod_identity ts = { .namespace_ = (char *)"ts-1", .pod = (char *)"p",
                        .container = (char *)"c" };
    r = config_multiline_for(c, &ts);
    CHECK(r->mode == ML_PATTERN);
    CHECK_STR(r->start, "[0-9][0-9][0-9][0-9]-*");
    CHECK_U64(r->max_lines, 10);

    pod_identity other = { .namespace_ = (char *)"x", .pod = (char *)"p",
                           .container = (char *)"c" };
    CHECK(config_multiline_for(c, &other)->mode == ML_JAVA);

    config_free(c);
}

static void test_json_parse_section(void)
{
    config *c = load("parse:\n"
                     "  json:\n"
                     "    enabled: true\n"
                     "    severity_keys: [lvl, level]\n"
                     "    time_keys: [at]\n"
                     "    message_keys: [text]\n"
                     "    max_fields: 8\n"
                     "    max_field_bytes: 256\n"
                     "    lift_fields: false\n");
    CHECK(c != nullptr);
    if (!c)
        return;

    CHECK(c->json.enabled);
    CHECK(!c->json.lift_fields);
    CHECK_U64(c->json.severity_key_count, 2);
    CHECK_STR(c->json.severity_keys[0], "lvl");
    CHECK_U64(c->json.time_key_count, 1);
    CHECK_STR(c->json.message_keys[0], "text");
    /* The index is built for the configured list, not for the default list. */
    CHECK(c->json.indexed);
    CHECK(c->json.message_first == (1u << ('t' & 31u)));
    CHECK_U64(c->json.max_fields, 8);
    CHECK_U64(c->json.max_field_bytes, 256);

    config_free(c);
}

/* Checks that a misspelled setting is an error. A silently ignored typo is
 * the configuration bug that takes longest to find. */
static void test_unknown_keys(void)
{
    reject("inputt:\n  pods_dir: /x\n", "inputt");
    reject("input:\n  pods_dirr: /x\n", "pods_dirr");
    reject("parse:\n  json:\n    enable: true\n", "enable");
    reject("routes:\n  - match: { namesapce: x }\n    action: drop\n", "namesapce");
}

static void test_type_errors(void)
{
    reject("input: 5\n", "must be a map");
    reject("input:\n  pods_dir: []\n", "must be a value");
    reject("input:\n  max_open_files: lots\n", "whole number");
    reject("input:\n  read_chunk: 5 apples\n", "size");
    reject("checkpoint:\n  interval: soon\n", "duration");
    reject("input:\n  start_position: middle\n", "start_position");
    reject("telemetry:\n  log_level: shout\n", "log_level");
    reject("input:\n  include: {}\n", "must be a list");
}

/* Checks input.read_interval: 0 turns it off, and the maximum is 1 s. A longer
 * interval would delay the kernel's event queue for longer than that queue
 * can hold on a busy node. */
static void test_read_interval(void)
{
    config *off = load("input: { pods_dir: /a, read_interval: 0 }\n");
    CHECK(off != nullptr);
    if (off) {
        CHECK_U64(off->input.read_interval_ms, 0);
        config_free(off);
    }
    config *set = load("input: { pods_dir: /a, read_interval: 50ms }\n");
    CHECK(set != nullptr);
    if (set) {
        CHECK_U64(set->input.read_interval_ms, 50);
        config_free(set);
    }
    config *most = load("input: { pods_dir: /a, read_interval: 1s }\n");
    CHECK(most != nullptr);
    if (most) {
        CHECK_U64(most->input.read_interval_ms, 1000);
        config_free(most);
    }
    reject("input:\n  read_interval: 2s\n", "between");
    reject("input:\n  read_interval: often\n", "duration");

    /* A reload applies it. */
    config *base = load("input: { pods_dir: /a }\ncheckpoint: { path: /p }\n");
    config *next = load("input: { pods_dir: /a, read_interval: 100ms }\ncheckpoint: { path: /p }\n");
    CHECK(base != nullptr && next != nullptr);
    if (base && next) {
        char err[CONFIG_ERROR_MAX];
        CHECK(config_reload_ok(base, next, err, sizeof(err)));
    }
    if (base)
        config_free(base);
    if (next)
        config_free(next);
}

/* Checks that setting enrich.kubernetes.max_pods to its default value is no
 * change, so a reload that writes it out is accepted. A different value needs
 * a restart, so a reload refuses it. */
static void test_max_pods_said_as_its_default_reloads(void)
{
    config *unsaid = load("input: { pods_dir: /a }\n");
    config *said   = load("input: { pods_dir: /a }\nenrich: { kubernetes: { max_pods: 512 } }\n");
    config *more   = load("input: { pods_dir: /a }\nenrich: { kubernetes: { max_pods: 1024 } }\n");
    CHECK(unsaid != nullptr && said != nullptr && more != nullptr);
    if (unsaid && said && more) {
        char err[CONFIG_ERROR_MAX] = "";
        CHECK(config_reload_ok(unsaid, said, err, sizeof(err)));
        CHECK(config_reload_ok(said, unsaid, err, sizeof(err)));
        CHECK(!config_reload_ok(unsaid, more, err, sizeof(err)));
        CHECK(strstr(err, "max_pods") != nullptr);
        CHECK_U64(config_max_pods(unsaid, false), 512);
        CHECK_U64(config_max_pods(unsaid, true), 32768);
        CHECK_U64(config_max_pods(more, true), 1024);
    }
    if (unsaid)
        config_free(unsaid);
    if (said)
        config_free(said);
    if (more)
        config_free(more);
}

#define LOKI_SINK(extra) \
    "sinks:\n  - { name: l, type: loki, url: \"http://h:3100/loki/api/v1/push\"" extra " }\n" \
    "routes:\n  - { match: {}, sinks: [l] }\n"

/* Checks that a reload from cur to next is accepted. With `setting` given,
 * the reload must replace the first sink, and config_sink_same() must name
 * `setting` as the change. With nullptr, the reload must keep the first
 * sink. */
static void check_sink_change(const config *cur, const config *next, const char *setting,
                              const char *file, int line)
{
    char err[CONFIG_ERROR_MAX] = "";
    if (!config_reload_ok(cur, next, err, sizeof(err)))
        test_failf(file, line, "reload refused: %s", err);
    const char *what = nullptr;
    bool        same = config_sink_same(&cur->sinks[0], &next->sinks[0], &what);
    if (!setting && !same)
        test_failf(file, line, "the sink is made anew, for %s", what ? what : "?");
    else if (setting && same)
        test_failf(file, line, "changing %s keeps the sink as it was", setting);
    else if (setting && (!what || strcmp(what, setting) != 0))
        test_failf(file, line, "changing %s is taken for a change of %s", setting,
                   what ? what : "nothing");
}
#define CHECK_SINK_CHANGE(cur, next, setting) \
    check_sink_change(cur, next, setting, __FILE__, __LINE__)

/* Checks batches_in_flight, the number of batches a sink may have sent
 * without a response yet. It is 1 by default and at most 16, and a stdout
 * sink has no such setting. A reload that changes it replaces the sink,
 * because the sink's lanes are built from it. */
static void test_batches_in_flight(void)
{
    config *one = load(LOKI_SINK(""));
    CHECK(one != nullptr);
    if (one) {
        CHECK_U64(one->sinks[0].batches_in_flight, 1);
        config_free(one);
    }
    config *four = load(LOKI_SINK(", batches_in_flight: 4"));
    CHECK(four != nullptr);
    if (four) {
        CHECK_U64(four->sinks[0].batches_in_flight, 4);
        config_free(four);
    }
    config *most = load(LOKI_SINK(", batches_in_flight: 16"));
    CHECK(most != nullptr);
    if (most)
        config_free(most);
    reject(LOKI_SINK(", batches_in_flight: 0"), "between");
    reject(LOKI_SINK(", batches_in_flight: 17"), "between");
    reject("sinks:\n  - { name: o, type: stdout, batches_in_flight: 2 }\n"
           "routes:\n  - { match: {}, sinks: [o] }\n",
           "a stdout sink has no batches");

    /* The built-in default sink has 1 as well. */
    config *none = load("input: { pods_dir: /a }\n");
    CHECK(none != nullptr);
    if (none) {
        CHECK_U64(none->sinks[0].batches_in_flight, 1);
        config_free(none);
    }

    /* The lanes are built from it, so a reload that changes it replaces the
     * sink. */
    config *base = load(LOKI_SINK(", batches_in_flight: 2"));
    config *next = load(LOKI_SINK(", batches_in_flight: 3"));
    CHECK(base != nullptr && next != nullptr);
    if (base && next)
        CHECK_SINK_CHANGE(base, next, "batches_in_flight");
    if (base)
        config_free(base);
    if (next)
        config_free(next);
}

/* Checks the default of input.inflight_per_file, the records one file may
 * have in flight. It is the largest batch_entries * batches_in_flight of all
 * sinks, and at least 1024. A value set in the file is used as is. */
static void test_inflight_follows_the_sinks(void)
{
    static const struct {
        const char *text;
        uint32_t    want;
    } cases[] = {
        { "input: { pods_dir: /a }\n", 1024 },
        { LOKI_SINK(""), 1024 },
        { LOKI_SINK(", batch_entries: 200"), 1024 },
        { LOKI_SINK(", batches_in_flight: 4"), 4000 },
        { LOKI_SINK(", batch_entries: 5000"), 5000 },
        { LOKI_SINK(", batch_entries: 500, batches_in_flight: 8"), 4000 },
        /* No more than the setting's own maximum, 65536. */
        { LOKI_SINK(", batch_entries: 100000, batches_in_flight: 16"), 65536 },
        /* With several sinks, the one that carries the most decides. */
        { "sinks:\n"
          "  - { name: a, type: loki, url: \"http://h:3100/loki/api/v1/push\" }\n"
          "  - { name: b, type: loki, url: \"http://h:3100/loki/api/v1/push\","
          " batches_in_flight: 3 }\n"
          "routes:\n  - { match: {}, sinks: [a, b] }\n",
          3000 },
        { "input: { inflight_per_file: 256 }\n" LOKI_SINK(", batches_in_flight: 4"), 256 },
        { "input: { inflight_per_file: 8 }\n" LOKI_SINK(""), 8 },
    };
    for (size_t i = 0; i < _Countof(cases); i++) {
        config *c = load(cases[i].text);
        CHECK(c != nullptr);
        if (!c)
            continue;
        CHECK_U64(c->input.inflight_per_file, cases[i].want);
        config_free(c);
    }
    reject("input: { inflight_per_file: 4 }\n", "between");
    reject("input: { inflight_per_file: 70000 }\n", "between");

    /* A reload applies the new value to every file, whether it changed
     * because it was set, because it was unset, or because the sink it
     * follows changed. In the last case the sink is replaced, and the change
     * is named after the sink setting that was edited. */
    static const struct {
        const char *cur, *next, *changed;
        uint32_t    want;
    } reloads[] = {
        { "input: { inflight_per_file: 2000 }\n" LOKI_SINK(""),
          "input: { inflight_per_file: 3000 }\n" LOKI_SINK(""), nullptr, 3000 },
        { LOKI_SINK(""), "input: { inflight_per_file: 3000 }\n" LOKI_SINK(""), nullptr, 3000 },
        { LOKI_SINK(""), LOKI_SINK(", batch_entries: 3000"), "batch_entries", 3000 },
    };
    for (size_t i = 0; i < _Countof(reloads); i++) {
        config *cur  = load(reloads[i].cur);
        config *next = load(reloads[i].next);
        CHECK(cur != nullptr && next != nullptr);
        if (cur && next) {
            CHECK_SINK_CHANGE(cur, next, reloads[i].changed);
            CHECK_U64(next->input.inflight_per_file, reloads[i].want);
        }
        if (cur)
            config_free(cur);
        if (next)
            config_free(next);
    }
    /* Setting it to the value it has anyway is no change, so the reload is
     * accepted. */
    config *unsaid = load(LOKI_SINK(""));
    config *said   = load("input: { inflight_per_file: 1024 }\n" LOKI_SINK(""));
    CHECK(unsaid != nullptr && said != nullptr);
    if (unsaid && said) {
        char err[CONFIG_ERROR_MAX] = "";
        CHECK(config_reload_ok(unsaid, said, err, sizeof(err)));
    }
    if (unsaid)
        config_free(unsaid);
    if (said)
        config_free(said);
}

/* Checks the default of queue_records, a sink's queue depth. It is one batch
 * plus one, because a queue of n slots holds n - 1 records, and at least 16.
 * buffer.max_records sets it for every sink, and queue_records for one. */
static void test_queue_follows_the_batch(void)
{
    static const struct {
        const char *text;
        uint32_t    want;
    } cases[] = {
        { "input: { pods_dir: /a }\n", 1001 },
        { LOKI_SINK(""), 1001 },
        { LOKI_SINK(", batch_entries: 5000"), 5001 },
        { LOKI_SINK(", batch_entries: 4"), 16 },
        /* The lanes hold the batches in flight, not the queue. */
        { LOKI_SINK(", batches_in_flight: 4"), 1001 },
        { "buffer: { max_records: 8192 }\n" LOKI_SINK(""), 8192 },
        { "buffer: { max_records: 8192 }\n" LOKI_SINK(", batch_entries: 5000"), 8192 },
        { "buffer: { max_records: 8192 }\n" LOKI_SINK(", queue_records: 64"), 64 },
        { LOKI_SINK(", queue_records: 64, batch_entries: 5000"), 64 },
        { "buffer: { max_records: 4096 }\n", 4096 },
    };
    for (size_t i = 0; i < _Countof(cases); i++) {
        config *c = load(cases[i].text);
        CHECK(c != nullptr);
        if (!c)
            continue;
        CHECK_U64(c->sinks[0].queue_records, cases[i].want);
        config_free(c);
    }

    /* queue_bytes defaults the same way, from batch_bytes. It is what limits
     * a queue of long lines. */
    static const struct {
        const char *text;
        uint64_t    want;
    } bytes[] = {
        { "input: { pods_dir: /a }\n", 1u << 20 },
        { LOKI_SINK(""), 1u << 20 },
        { LOKI_SINK(", batch_bytes: 256KB"), 256u << 10 },
        { LOKI_SINK(", batch_bytes: 4KB"), 4096 },
        { "buffer: { max_bytes: 32MB }\n" LOKI_SINK(""), 32u << 20 },
        { "buffer: { max_bytes: 32MB }\n", 32u << 20 },
        { "buffer: { max_bytes: 32MB }\n" LOKI_SINK(", queue_bytes: 2MB"), 2u << 20 },
        { LOKI_SINK(", queue_bytes: 2MB, batch_bytes: 256KB"), 2u << 20 },
        /* A queue set deeper than one batch gets 16 MiB, not one batch's
         * bytes. */
        { "buffer: { max_records: 32768 }\n" LOKI_SINK(""), 16u << 20 },
        { "buffer: { max_records: 32768 }\n", 16u << 20 },
        { LOKI_SINK(", queue_records: 32768, batch_bytes: 256KB"), 16u << 20 },
        /* It never gets fewer bytes than one batch. */
        { LOKI_SINK(", queue_records: 65536, batch_bytes: 32MB"), 32u << 20 },
        /* A queue set no deeper than one batch keeps one batch's bytes. */
        { LOKI_SINK(", queue_records: 256"), 1u << 20 },
        { LOKI_SINK(", queue_records: 1001"), 1u << 20 },
#if LOGAGENT_HAVE_TLS
        /* A Cloud Logging batch is at most 4.5 MiB, whatever batch_bytes
         * says. */
        { "sinks:\n  - { name: g, type: cloud_logging, batch_bytes: 32MB }\n"
          "routes:\n  - { match: {}, sinks: [g] }\n",
          CLOUD_LOGGING_MAX_REQUEST / 2 },
#endif
    };
    for (size_t i = 0; i < _Countof(bytes); i++) {
        config *c = load(bytes[i].text);
        CHECK(c != nullptr);
        if (!c)
            continue;
        CHECK_U64(c->sinks[0].queue_bytes, bytes[i].want);
        config_free(c);
    }

#if LOGAGENT_HAVE_TLS
    /* sink_batch_entries() applies the destination's own limit. A Cloud
     * Logging sink set to 5000 entries sends 1000. Its queue and the per-file
     * in-flight limit are sized for 1000. */
    config *g = load("sinks:\n  - { name: g, type: cloud_logging, batch_entries: 5000,"
                     " batches_in_flight: 4 }\n"
                     "routes:\n  - { match: {}, sinks: [g] }\n");
    CHECK(g != nullptr);
    if (g) {
        CHECK_U64(sink_batch_entries(&g->sinks[0]), 1000);
        CHECK_U64(g->sinks[0].batch_entries, 5000);
        CHECK_U64(g->sinks[0].queue_records, 1001);
        CHECK_U64(g->input.inflight_per_file, 4000);
        config_free(g);
    }
#endif
    config *l = load(LOKI_SINK(", batch_entries: 5000"));
    CHECK(l != nullptr);
    if (l) {
        CHECK_U64(sink_batch_entries(&l->sinks[0]), 5000);
        CHECK_U64(sink_batch_bytes(&l->sinks[0]), 1u << 20);
        config_free(l);
    }

    /* Setting queue_records to its default value is no change, so the
     * reload is accepted. */
    config *unsaid = load(LOKI_SINK(""));
    config *said   = load(LOKI_SINK(", queue_records: 1001"));
    CHECK(unsaid != nullptr && said != nullptr);
    if (unsaid && said) {
        char err[CONFIG_ERROR_MAX] = "";
        CHECK(config_reload_ok(unsaid, said, err, sizeof(err)));
    }
    if (unsaid)
        config_free(unsaid);
    if (said)
        config_free(said);

    /* An agent started with no file and then given one replaces its sink.
     * The change is named after the setting in the file, not after a derived
     * value the file does not mention. */
    config *none = config_defaults();
    config *file = load("sinks:\n  - { name: stdout, type: stdout, batch_entries: 2000 }\n"
                        "routes:\n  - { match: {}, sinks: [stdout] }\n");
    CHECK(none != nullptr && file != nullptr);
    if (none && file)
        CHECK_SINK_CHANGE(none, file, "batch_entries");
    if (none)
        config_free(none);
    if (file)
        config_free(file);

    /* A reload that changes the batch names the batch setting as the change,
     * not the queue that follows it. A reload that changes the queue names
     * the queue setting. */
    static const struct {
        const char *cur, *next, *changed;
    } reloads[] = {
        { LOKI_SINK(""), LOKI_SINK(", batch_entries: 2000"), "batch_entries" },
        { LOKI_SINK(""), LOKI_SINK(", batch_bytes: 2MB"), "batch_bytes" },
        { LOKI_SINK(""), LOKI_SINK(", queue_bytes: 2MB"), "queue_bytes" },
        { LOKI_SINK(""), LOKI_SINK(", queue_records: 4096"), "queue_records" },
        { LOKI_SINK(""), "buffer: { max_records: 4096 }\n" LOKI_SINK(""), "queue_records" },
    };
    for (size_t i = 0; i < _Countof(reloads); i++) {
        config *cur  = load(reloads[i].cur);
        config *next = load(reloads[i].next);
        CHECK(cur != nullptr && next != nullptr);
        if (cur && next)
            CHECK_SINK_CHANGE(cur, next, reloads[i].changed);
        if (cur)
            config_free(cur);
        if (next)
            config_free(next);
    }
}

static void test_range_checks(void)
{
    reject("input:\n  read_chunk: 16\n", "between");
    reject("input:\n  max_open_files: 0\n", "between");
    reject("input:\n  max_line_bytes: 1MB\n  max_record_bytes: 2KB\n", "at least");
}

static void test_sink_and_route_errors(void)
{
    reject("sinks: []\n", "must not be empty");
    reject("sinks:\n  - { type: stdout }\n", "name and a type");
    reject("sinks:\n  - { name: a, type: stdout }\n  - { name: a, type: stdout }\n",
           "two sinks are named");
#if LOGAGENT_HAVE_TLS
    /* A promoted field cannot use the name of a label this sink already
     * writes. The entry labels hold the workload and what the agent did to
     * the entry, and label_fields adds lifted fields next to them. A
     * duplicate name is a duplicate JSON key over REST, and over gRPC a
     * protobuf map entry where one value silently wins. The test sets
     * `labels`, so that `app` is refused by this check and not by the Loki
     * rule about the default `labels`. */
    static const char *const GCP_TAKEN[] = { "app", "instance", "component",
                                             "truncated", "reassembled", "joined_lines" };
    for (size_t i = 0; i < _Countof(GCP_TAKEN); i++) {
        char text[512];
        snprintf(text, sizeof(text),
                 "sinks:\n  - { name: gcp, type: cloud_logging, labels: [namespace],"
                 " label_fields: [%s] }\n"
                 "routes:\n  - { match: {}, sinks: [gcp] }\n",
                 GCP_TAKEN[i]);
        reject(text, "already writes");
    }

    /* An ordinary field name is accepted. */
    config *ok = load("sinks:\n  - { name: gcp, type: cloud_logging,"
                      " label_fields: [response_code, tenant] }\n"
                      "routes:\n  - { match: {}, sinks: [gcp] }\n");
    CHECK(ok != nullptr);
    config_free(ok);
#endif

    reject("sinks:\n  - { name: a, type: kafka }\n", "not implemented");
    reject("routes: []\n", "must not be empty");
    reject("routes:\n  - match: {}\n", "must name sinks");
    reject("routes:\n  - { match: {}, sinks: [ghost] }\n", "not configured");
    reject("routes:\n  - { match: {}, action: keep }\n", "only be \"drop\"");
    reject("routes:\n  - { match: {}, action: drop, sinks: [stdout] }\n",
           "both action and sinks");
    reject("routes:\n  - { match: {}, sinks: [] }\n", "empty");
}

/* Checks the Loki sink settings. A wrong setting must be a startup error,
 * not a stream that silently ends up somewhere unexpected. */
static void test_loki_sink(void)
{
    reject("sinks:\n  - { name: a, type: loki }\n", "needs a url");
    /* A url the sink cannot parse is refused by -t, not found at startup. */
    reject("sinks:\n  - { name: a, type: loki, url: \"http://x:notaport/\" }\n",
           "not one this agent can use");
    reject("sinks:\n  - { name: a, type: loki, url: \"loki:3100/loki/api/v1/push\" }\n",
           "not one this agent can use");
    reject("sinks:\n  - { name: a, type: loki, url: \"http://x\", labels: [nope] }\n",
           "is not a label");
    reject("sinks:\n  - { name: a, type: loki, url: \"http://x\", labels: [] }\n",
           "at least one stream label");

    /* max_push_bytes follows Loki's own message limit, so it is a setting
     * with bounds, not a constant. Below one record the sink would drop
     * everything, and above 1 GB the value is a typo. */
    reject("sinks:\n  - { name: a, type: loki, url: \"http://x\", max_push_bytes: 1KB }\n",
           "max_push_bytes");
    reject("sinks:\n  - { name: a, type: loki, url: \"http://x\", max_push_bytes: 2GB }\n",
           "max_push_bytes");

    config *c = load("sinks:\n"
                   "  - name: loki\n"
                   "    type: loki\n"
                   "    url: \"http://loki.monitoring:3100/loki/api/v1/push\"\n"
                   "    tenant: team-a\n"
                   "    batch_bytes: 2MB\n"
                   "    batch_timeout: 250ms\n"
                   "    max_push_bytes: 12MB\n"
                   "    structured_metadata: false\n"
                   "    labels: [namespace, container]\n"
                   "routes:\n  - { match: {}, sinks: [loki] }\n");
    CHECK_U64(c->sink_count, 1);
    CHECK_STR(c->sinks[0].type, "loki");
    CHECK_STR(c->sinks[0].tenant, "team-a");
    CHECK_U64(c->sinks[0].batch_bytes, 2u << 20);
    CHECK_U64(c->sinks[0].batch_timeout_ms, 250);
    CHECK_U64(c->sinks[0].max_push_bytes, 12u << 20);
    CHECK(!c->sinks[0].structured_metadata);
    CHECK_U64(c->sinks[0].labels, SINK_LABEL_NAMESPACE | SINK_LABEL_CONTAINER);
    config_free(c);

    /* The default, 3 MiB, is below Loki's default limit of 4 MiB. */
    c = load("sinks:\n"
             "  - { name: loki, type: loki, url: \"http://x\" }\n"
             "routes:\n  - { match: {}, sinks: [loki] }\n");
    CHECK(c != nullptr);
    if (c) {
        CHECK_U64(c->sinks[0].max_push_bytes, 3u << 20);
        /* 0 when not set, which means the client's CONN_IDLE_TIMEOUT_MS. */
        CHECK_U64(c->sinks[0].idle_timeout_ms, 0);
        config_free(c);
    }

    /* idle_timeout, how long a connection may stay unused, ranges from
     * 100 ms (one or two loop ticks) to 1 hour. */
    reject("sinks:\n  - { name: a, type: loki, url: \"http://x\", idle_timeout: 50ms }\n",
           "idle_timeout");
    reject("sinks:\n  - { name: a, type: loki, url: \"http://x\", idle_timeout: 2h }\n",
           "idle_timeout");
    c = load("sinks:\n"
             "  - { name: loki, type: loki, url: \"http://x\", idle_timeout: 5s }\n"
             "routes:\n  - { match: {}, sinks: [loki] }\n");
    CHECK(c != nullptr);
    if (c) {
        CHECK_U64(c->sinks[0].idle_timeout_ms, 5000);
        config_free(c);
    }

    /* The default labels are the ones in docs/config.md: the two values worth
     * indexing. Everything else goes as structured metadata, not into the
     * stream identity. */
    c = load("sinks:\n  - { name: l, type: loki, url: \"http://x:3100/p\" }\n"
           "routes:\n  - { match: {}, sinks: [l] }\n");
    CHECK_U64(c->sinks[0].labels, SINK_LABEL_APP | SINK_LABEL_CONTAINER);
    CHECK(c->sinks[0].structured_metadata);
    config_free(c);
}

/* Checks that parse.text is accepted whatever else the parse block contains.
 * An "unknown setting text" error here would be the worst kind, because the
 * setting is in the documentation. */
static void test_text_parsing_section(void)
{
    config *c = load("parse:\n"
                     "  text:\n"
                     "    default: logfmt\n"
                     "routes:\n  - { match: {}, sinks: [stdout] }\n");
    CHECK(c != nullptr);
    if (c) {
        CHECK(c->text.dflt == TEXT_LOGFMT);
        config_free(c);
    }

    /* It is also accepted next to a multiline block that has no rules. */
    c = load("parse:\n"
             "  json: { enabled: true }\n"
             "  multiline:\n"
             "    default: java\n"
             "  text:\n"
             "    rules:\n"
             "      - { match: { container: istio-proxy }, mode: istio }\n"
             "routes:\n  - { match: {}, sinks: [stdout] }\n");
    CHECK(c != nullptr);
    if (c) {
        CHECK_U64(c->text.rule_count, 1);
        pod_identity proxy = { .namespace_ = (char *)"prod", .pod = (char *)"p",
                               .container = (char *)"istio-proxy" };
        pod_identity other = { .namespace_ = (char *)"prod", .pod = (char *)"p",
                               .container = (char *)"app" };
        CHECK(config_text_for(c, &proxy) == TEXT_ISTIO);
        CHECK(config_text_for(c, &other) == TEXT_NONE);
        config_free(c);
    }

    reject("parse:\n  text:\n    default: yaml\n",
           "none, logfmt, istio, envoy, spring, nginx, nextjs, varnish, klog, nats, redis, "
           "zerolog, haproxy, node, go, postgres or auto");
    reject("parse:\n"
           "  text:\n"
           "    rules:\n"
           "      - { match: { stream: stderr }, mode: logfmt }\n",
           "cannot use stream, min_severity, a field");
}

/* Checks what a LogConfig's `auto` gives way to: a configured rule that sets
 * this container's format. It never gives way to the configured default, nor
 * to a configured rule that itself says auto. */
static void test_auto_yields_to_configured_rules(void)
{
    config *c = load("parse:\n"
                     "  text:\n"
                     "    default: logfmt\n"
                     "    rules:\n"
                     "      - { match: { container: probe }, mode: auto }\n"
                     "      - { match: { container: istio-proxy }, mode: istio }\n"
                     "  multiline:\n"
                     "    default: java\n"
                     "    rules:\n"
                     "      - { match: { container: crashy }, mode: go }\n"
                     "routes:\n  - { match: {}, sinks: [stdout] }\n");
    CHECK(c != nullptr);
    if (!c)
        return;

    pod_identity proxy  = { .namespace_ = (char *)"prod", .pod = (char *)"p",
                            .container = (char *)"istio-proxy" };
    pod_identity plain  = { .namespace_ = (char *)"prod", .pod = (char *)"p",
                            .container = (char *)"app" };
    pod_identity probe  = { .namespace_ = (char *)"prod", .pod = (char *)"p",
                            .container = (char *)"probe" };
    pod_identity crashy = { .namespace_ = (char *)"prod", .pod = (char *)"p",
                            .container = (char *)"crashy" };

    text_mode m;
    CHECK(config_text_rule_for_meta(c, &proxy, nullptr, &m) && m == TEXT_ISTIO);
    /* No rule matches this container, and the default is not used. */
    CHECK(!config_text_rule_for_meta(c, &plain, nullptr, &m));
    /* The first matching rule says auto, which does not set a format. */
    CHECK(!config_text_rule_for_meta(c, &probe, nullptr, &m));

    const multiline_rule *r = config_multiline_rule_for(c, &crashy);
    CHECK(r != nullptr && r->mode == ML_GO);
    CHECK(config_multiline_rule_for(c, &plain) == nullptr);

    config_free(c);
}

static void test_cloud_logging_sink(void)
{
#if LOGAGENT_HAVE_TLS
    /* Unlike Loki, the endpoint has a correct default, because there is only
     * one Cloud Logging. So a sink with only a type is valid. */
    config *c = load("sinks:\n  - { name: gcp, type: cloud_logging }\n"
                     "routes:\n  - { match: {}, sinks: [gcp] }\n");
    CHECK_U64(c->sink_count, 1);
    CHECK_STR(c->sinks[0].type, "cloud_logging");
    CHECK(c->sinks[0].url == nullptr);
    CHECK(c->sinks[0].project == nullptr);
    config_free(c);

    c = load("sinks:\n"
             "  - name: gcp\n"
             "    type: cloud_logging\n"
             "    project: my-project\n"
             "    cluster: my-cluster\n"
             "    location: europe-west3\n"
             "    metadata_endpoint: \"127.0.0.1:8080\"\n"
             "    batch_entries: 500\n"
             "    batch_timeout: 2s\n"
             "routes:\n  - { match: {}, sinks: [gcp] }\n");
    CHECK_STR(c->sinks[0].project, "my-project");
    CHECK_STR(c->sinks[0].cluster, "my-cluster");
    CHECK_STR(c->sinks[0].location, "europe-west3");
    CHECK_STR(c->sinks[0].metadata_endpoint, "127.0.0.1:8080");
    CHECK_U64(c->sinks[0].batch_entries, 500);
    CHECK_U64(c->sinks[0].batch_timeout_ms, 2000);
    config_free(c);
#endif

    reject("sinks:\n  - { name: a, type: kafka }\n",
           "\"stdout\", \"loki\", \"cloud_logging\", \"elasticsearch\" and \"otlp\" are "
           "available");
}

/* Checks the Elasticsearch sink. It needs a url and an index name. Both are
 * checked when the file is read, not at startup, so that -t reports them. For
 * the same reason the index template is compiled and then discarded, so that
 * a broken template is not first found by the first record. */
static void test_elasticsearch_sink(void)
{
    config *c = load("sinks:\n"
                     "  - name: es\n"
                     "    type: elasticsearch\n"
                     "    url: \"http://es:9200\"\n"
                     "    index: \"logs-k8s-%{namespace}\"\n"
                     "    pipeline: enrich\n"
                     "    label_fields: [response_code]\n"
                     "routes:\n  - { match: {}, sinks: [es] }\n");
    CHECK_U64(c->sink_count, 1);
    CHECK_STR(c->sinks[0].type, "elasticsearch");
    CHECK_STR(c->sinks[0].index, "logs-k8s-%{namespace}");
    CHECK_STR(c->sinks[0].pipeline, "enrich");
    config_free(c);

    c = load("sinks:\n"
             "  - name: es\n"
             "    type: elasticsearch\n"
             "    url: \"http://es:9200\"\n"
             "    index: logs\n"
             "    username: elastic\n"
             "    password_file: /var/run/es/password\n"
             "routes:\n  - { match: {}, sinks: [es] }\n");
    CHECK_STR(c->sinks[0].username, "elastic");
    CHECK_STR(c->sinks[0].password_file, "/var/run/es/password");
    /* document_ids is on by default, so that a document sent twice is stored
     * once. */
    CHECK(c->sinks[0].document_ids);
    config_free(c);

    c = load("sinks:\n  - { name: es, type: elasticsearch, url: \"http://es:9200\","
             " index: logs, document_ids: false }\n"
             "routes:\n  - { match: {}, sinks: [es] }\n");
    CHECK(c != nullptr);
    if (c) {
        CHECK(!c->sinks[0].document_ids);
        config_free(c);
    }

    reject("sinks:\n  - { name: es, type: elasticsearch, index: logs }\n"
           "routes:\n  - { match: {}, sinks: [es] }\n",
           "needs a url");
    reject("sinks:\n  - { name: es, type: elasticsearch, url: \"http://es:9200\" }\n"
           "routes:\n  - { match: {}, sinks: [es] }\n",
           "an index name is required");
    /* A name in %{...} must be one the template knows, so that "namespaces"
     * does not silently become part of a literal index name. */
    reject("sinks:\n  - { name: es, type: elasticsearch, url: \"http://es:9200\","
           " index: \"logs-%{namespaces}\" }\n"
           "routes:\n  - { match: {}, sinks: [es] }\n",
           "is not a name the index can be built from");
    reject("sinks:\n  - { name: es, type: elasticsearch, url: \"http://es:9200\","
           " index: \"Logs\" }\n"
           "routes:\n  - { match: {}, sinks: [es] }\n",
           "lowercase");
    /* A username without a password_file authenticates as nobody. */
    reject("sinks:\n  - { name: es, type: elasticsearch, url: \"http://es:9200\","
           " index: logs, username: elastic }\n"
           "routes:\n  - { match: {}, sinks: [es] }\n",
           "username and password_file together");
    reject("sinks:\n  - { name: es, type: elasticsearch, url: \"http://es:9200\","
           " index: logs, api_key_file: /k, username: elastic, password_file: /p }\n"
           "routes:\n  - { match: {}, sinks: [es] }\n",
           "choose");

    /* Promoting a field to a name the encoder already writes makes a document
     * with the same field twice. Elasticsearch refuses it the same way every
     * time, so a retry does not help and every record from that sink is lost.
     * This check catches it in the file, not in production. */
    static const char *const TAKEN[] = { "message", "stream", "log", "http", "labels",
                                         "kubernetes", "service", "client" };
    for (size_t i = 0; i < _Countof(TAKEN); i++) {
        char text[512];
        snprintf(text, sizeof(text),
                 "sinks:\n  - { name: es, type: elasticsearch, url: \"http://es:9200\","
                 " index: logs, label_fields: [%s] }\n"
                 "routes:\n  - { match: {}, sinks: [es] }\n",
                 TAKEN[i]);
        reject(text, "already writes");
    }

    /* A name that only looks like one of them is accepted. The check is
     * exact, because `logger` and `messages` are ordinary field names. */
    config *fine = load("sinks:\n  - { name: es, type: elasticsearch,"
                        " url: \"http://es:9200\", index: logs,"
                        " label_fields: [logger, messages] }\n"
                        "routes:\n  - { match: {}, sinks: [es] }\n");
    CHECK(fine != nullptr);
    config_free(fine);

    /* The same names are accepted on sinks that do not write them. The rule
     * belongs to the Elasticsearch encoder, not to the setting. */
    config *loki = load("sinks:\n  - { name: loki, type: loki,"
                        " url: \"http://loki:3100/loki/api/v1/push\","
                        " label_fields: [message] }\n"
                        "routes:\n  - { match: {}, sinks: [loki] }\n");
    CHECK(loki != nullptr);
    config_free(loki);
}

/* Checks label_fields, which index a value from the log line instead of from
 * the path. This is useful for a status code and dangerous for a request id,
 * so the names are validated and the list is short. */
static void test_loki_label_fields(void)
{
    config *c = load("sinks:\n"
                     "  - name: loki\n"
                     "    type: loki\n"
                     "    url: \"http://loki:3100/loki/api/v1/push\"\n"
                     "    labels: [app, container]\n"
                     "    label_fields: [response_code]\n"
                     "routes:\n  - { match: {}, sinks: [loki] }\n");
    CHECK(c != nullptr);
    if (c) {
        CHECK_U64(c->sinks[0].label_field_count, 1);
        CHECK_STR(c->sinks[0].label_fields[0], "response_code");
        config_free(c);
    }

    /* Loki rejects the whole push if one label name is malformed, so such a
     * name is refused here. */
    reject("sinks:\n"
           "  - { name: l, type: loki, url: \"http://x:3100/p\", label_fields: [\"has-dash\"] }\n",
           "not a usable label name");
    /* A name of only underscores uses valid characters but is not a valid
     * name. */
    reject("sinks:\n"
           "  - { name: l, type: loki, url: \"http://x:3100/p\", label_fields: [\"__\"] }\n",
           "needs a letter or a digit");
    reject("sinks:\n"
           "  - { name: l, type: loki, url: \"http://x:3100/p\", "
           "label_fields: [a, b, c, d, e] }\n",
           "at most 4");
}

/* Returns whether `key` is in enrich.keep_first, the names a pod keeps before
 * its other labels and annotations. kept_names() returns how many there
 * are. */
static bool keeps(const config *c, const char *key)
{
    size_t klen = strlen(key);
    for (const char *p = c->enrich.keep_first; p && *p;) {
        const char *nl = strchr(p, '\n');
        size_t      n  = nl ? (size_t)(nl - p) : strlen(p);
        if (n == klen && memcmp(p, key, n) == 0)
            return true;
        p += n + (nl ? 1 : 0);
    }
    return false;
}

static unsigned kept_names(const config *c)
{
    unsigned n = 0;
    for (const char *p = c->enrich.keep_first; p && *p; p++)
        n += p[1] == '\0' || *p == '\n';
    return n;
}

/* Checks that a setting with no effect, or one that would write the same name
 * twice, is refused when the file is read. No setting may be accepted and
 * then ignored. */
static void test_settings_that_cannot_do_what_they_say(void)
{
    /* enrich.fields, and a Loki sink's tenant_from that uses one, are read
     * from the pods, so they need enrich.kubernetes.enabled. */
    reject("enrich:\n  kubernetes: { enabled: false }\n  fields: { team: team }\n",
           "enrich.kubernetes.enabled is false");
    reject("enrich:\n  kubernetes: { enabled: false }\n  fields: { team: team }\n"
           "sinks:\n  - { name: l, type: loki, url: \"http://x:3100/p\", tenant: t, "
           "tenant_from: team }\n",
           "enrich.kubernetes.enabled is false");

    /* A stdout sink does not write a cluster. */
    reject("sinks:\n  - { name: out, type: stdout, cluster: prod }\n",
           "cluster is for");

    /* An OTLP Resource has each attribute once. The attributes the sink
     * writes for the pod, the workload and the cluster cannot also be set in
     * resource_attributes. */
    static const char *const WRITTEN[] = {
        "k8s.namespace.name", "k8s.pod.name",      "k8s.pod.uid",         "k8s.container.name",
        "k8s.node.name",      "service.name",      "service.namespace",   "service.instance.id",
        "k8s.workload.component",
    };
    for (size_t i = 0; i < _Countof(WRITTEN); i++) {
        char yaml[512];
        snprintf(yaml, sizeof(yaml),
                 "sinks:\n  - { name: o, type: otlp, url: \"http://x:4318/v1/logs\", "
                 "resource_attributes: { \"%s\": \"mine\" } }\n",
                 WRITTEN[i]);
        reject(yaml, WRITTEN[i]);
    }
    reject("sinks:\n  - { name: o, type: otlp, url: \"http://x:4318/v1/logs\", cluster: prod, "
           "resource_attributes: { \"k8s.cluster.name\": \"prod\" } }\n",
           "k8s.cluster.name");
    /* Without `cluster`, k8s.cluster.name may be set as a resource attribute,
     * and any other attribute may be set too. */
    config *c = load("sinks:\n  - { name: o, type: otlp, url: \"http://x:4318/v1/logs\", "
                     "resource_attributes: { \"k8s.cluster.name\": \"prod\", "
                     "\"deployment.environment.name\": \"live\" } }\n"
                     "routes:\n  - { match: {}, sinks: [o] }\n");
    CHECK(c != nullptr);
    config_free(c);

    /* config_stream_label_names() counts the label names on a Loki sink's
     * streams, to compare with the server's limit. */
    c = load("enrich:\n  fields: { team: team, tier: tier }\n"
             "sinks:\n"
             "  - name: l\n"
             "    type: loki\n"
             "    url: \"http://x:3100/p\"\n"
             "    cluster: prod\n"
             "    labels: [namespace, pod, container, stream]\n"
             "    label_fields: [team, tier, status]\n"
             "    static_labels: { env: live, region: eu, service_name: logs }\n"
             "  - { name: e, type: elasticsearch, url: \"http://es:9200\", index: logs }\n"
             "routes:\n  - { match: {}, sinks: [l, e] }\n");
    CHECK(c != nullptr);
    if (c) {
        /* Loki does not count service_name. */
        CHECK_U64(config_stream_label_names(&c->sinks[0]), 4 + 3 + 1 + 2);
        CHECK_U64(config_stream_label_names(&c->sinks[1]), 0);
        config_free(c);
    }
}

/* Checks enrich.fields. Each field has a name and the pod labels or
 * annotations its value is read from. The names are on every record of every
 * sink, so each must be valid for all sinks. A pod with too many annotations
 * keeps the ones named here. */
static void test_enrich_fields(void)
{
    config *c = config_defaults();
    CHECK(c != nullptr);
    if (c) {
        CHECK_U64(c->enrich.field_count, 0);
        /* Without a file, keep_first holds the sink annotation and the
         * workload labels, so that a pod with too many annotations or labels
         * still keeps them. Each name is listed once and sorted, so that a
         * file that only reorders its lists gives the same keep_first and
         * does not make every pod be read again. */
        CHECK_STR(c->enrich.sink_annotation, "logagent.dev/sinks");
        CHECK_STR(c->enrich.keep_first ? c->enrich.keep_first : "(none)",
                  "app\napp.kubernetes.io/component\napp.kubernetes.io/instance\n"
                  "app.kubernetes.io/name\ncomponent\nk8s-app\nlogagent.dev/sinks\nrelease");
        config_free(c);
    }

    c = load("enrich:\n"
             "  fields:\n"
             "    version: [app.kubernetes.io/version, version]\n"
             "    tier: tier\n"
             "    commit: { annotations: [example.com/git-commit] }\n"
             "    team: { labels: team, annotations: [example.com/team, example.com/owner] }\n");
    CHECK(c != nullptr);
    if (c) {
        const enrich_config *en = &c->enrich;
        CHECK_U64(en->field_count, 4);
        CHECK_STR(en->fields[0].name, "version");
        CHECK_U64(en->fields[0].labels.count, 2);
        CHECK_STR(en->fields[0].labels.labels[0], "app.kubernetes.io/version");
        CHECK_STR(en->fields[0].labels.labels[1], "version");
        CHECK_U64(en->fields[0].annotations.count, 0);
        CHECK_STR(en->fields[1].name, "tier");
        CHECK_U64(en->fields[1].labels.count, 1);
        CHECK_STR(en->fields[1].labels.labels[0], "tier");
        CHECK_STR(en->fields[2].name, "commit");
        CHECK_U64(en->fields[2].labels.count, 0);
        CHECK_U64(en->fields[2].annotations.count, 1);
        CHECK_STR(en->fields[2].annotations.labels[0], "example.com/git-commit");
        CHECK_STR(en->fields[3].name, "team");
        CHECK_U64(en->fields[3].labels.count, 1);
        CHECK_U64(en->fields[3].annotations.count, 2);
        /* keep_first holds the sink annotation, the workload labels, and
         * every label and annotation that enrich.fields reads. */
        CHECK(keeps(c, "logagent.dev/sinks"));
        CHECK(keeps(c, "app.kubernetes.io/name"));
        CHECK(keeps(c, "example.com/git-commit"));
        CHECK(keeps(c, "example.com/team"));
        CHECK(keeps(c, "example.com/owner"));
        CHECK(keeps(c, "app.kubernetes.io/version"));
        CHECK(keeps(c, "version"));
        CHECK(keeps(c, "tier"));
        CHECK(keeps(c, "team"));
        CHECK(!keeps(c, "commit")); /* a field name is not a label */
        CHECK_U64(kept_names(c), 15);
        config_free(c);
    } else {
        test_failf(__FILE__, __LINE__, "enrich.fields refused: %s", g_err);
    }

    /* With an empty sink_annotation, keep_first has no sink annotation. A
     * label or annotation that a field reads is still kept. */
    c = load("enrich:\n  sink_annotation: \"\"\n  fields: { version: version }\n");
    CHECK(c != nullptr);
    if (c) {
        CHECK(!keeps(c, "logagent.dev/sinks"));
        CHECK(keeps(c, "version"));
        CHECK_U64(kept_names(c), 8);
        config_free(c);
    }
    c = load("enrich:\n  sink_annotation: \"\"\n"
             "  fields: { commit: { annotations: example.com/commit } }\n");
    CHECK(c != nullptr);
    if (c) {
        CHECK(keeps(c, "example.com/commit"));
        CHECK_U64(kept_names(c), 8);
        config_free(c);
    }
    c = load("enrich:\n  workload_metrics: false\n");
    CHECK(c != nullptr);
    if (c) {
        CHECK(keeps(c, "logagent.dev/sinks"));
        CHECK_U64(kept_names(c), 8);
        config_free(c);
    }
    /* The same names in another order give the same keep_first. */
    {
        config *one = load("enrich:\n  fields:\n    version: [version, rev]\n    team: team\n");
        config *two = load("enrich:\n  fields:\n    team: team\n    version: [rev, version]\n");
        CHECK(one != nullptr && two != nullptr);
        if (one && two)
            CHECK_STR(one->enrich.keep_first, two->enrich.keep_first);
        if (one)
            config_free(one);
        if (two)
            config_free(two);
    }

    /* Refused: a field name no sink can write, and a name every record
     * already has. */
    reject("enrich:\n  fields: { \"app.version\": version }\n", "not a usable field name");
    reject("enrich:\n  fields: { Version: version }\n", "not a usable field name");
    reject("enrich:\n  fields: { namespace: team }\n", "already has");
    reject("enrich:\n  fields: { app: team }\n", "already has");
    reject("enrich:\n  fields: { cluster: team }\n", "already has");
    reject("enrich:\n  fields: { severity: team }\n", "already has");
    reject("enrich:\n  fields: { truncated: team }\n", "already has");
    reject("enrich:\n  fields: { pod_uid: team }\n", "already has");
    reject("enrich:\n  fields: { message: team }\n", "already has");
    reject("enrich:\n  fields: { fields: team }\n", "already has");
    /* Every member of a stdout sink's line is refused as a field name. */
    static const char *const MEMBERS[] = { "ts",       "stream",   "namespace",   "pod",
                                           "container", "pod_uid", "app",         "instance",
                                           "component", "severity", "truncated",  "reassembled",
                                           "joined",   "lines",    "fields",      "message" };
    for (size_t i = 0; i < _Countof(MEMBERS); i++) {
        char text[96];
        snprintf(text, sizeof(text), "enrich:\n  fields: { %s: team }\n", MEMBERS[i]);
        reject(text, "already has");
    }
    /* Refused: a field with no label or annotation to read, and malformed
     * settings. */
    reject("enrich:\n  fields: { version: {} }\n", "names no label and no annotation");
    reject("enrich:\n  fields: { version: [] }\n", "names no label and no annotation");
    reject("enrich:\n  fields: { version: \"\" }\n", "must not be empty");
    reject("enrich:\n  fields: { version: { label: version } }\n", "{ labels: [...]");
    reject("enrich:\n  fields: { version: { labels: version, label: v } }\n", "unknown setting");
    reject("enrich:\n  fields: [version]\n", "enrich.fields");
    reject("enrich:\n  fields: { a: a, b: b, c: c, d: d, e: e, f: f, g: g, h: h, i: i }\n",
           "at most 8");
    c = load("enrich:\n  fields: { a: a, b: b, c: c, d: d, e: e, f: f, g: g, h: h }\n");
    CHECK(c != nullptr);
    config_free(c);

    /* Refused: a field name that a sink also writes from its own
     * settings. */
    reject("enrich:\n  fields: { env: environment }\n"
           "sinks:\n  - { name: l, type: loki, url: \"http://x:3100/p\", "
           "static_labels: { env: live } }\n",
           "static_labels of sink \"l\"");
    reject("enrich:\n  fields: { version: version }\n"
           "sinks:\n  - { name: o, type: otlp, url: \"http://x:4318/v1/logs\", "
           "resource_attributes: { \"k8s.pod.label.version\": \"1\" } }\n",
           "resource_attributes of sink \"o\"");
    reject("enrich:\n  fields: { version: version }\n"
           "sinks:\n  - { name: g, type: cloud_logging, url: \"http://x:1/v2/entries:write\", "
           "project: p, location: l, cluster: c, label_fields: [version] }\n",
           "label_fields of sink \"g\"");
    /* Accepted, because nothing is written twice. An Elasticsearch document
     * has a separate place for each, an OTLP Resource uses its own names for
     * the pod's fields, and label_fields is how a Loki sink makes a pod's
     * field a stream label. */
    c = load("enrich:\n  fields: { env: environment, version: version }\n"
             "sinks:\n"
             "  - { name: e, type: elasticsearch, url: \"http://es:9200\", index: logs, "
             "static_labels: { env: live } }\n"
             "  - { name: o, type: otlp, url: \"http://x:4318/v1/logs\", "
             "resource_attributes: { version: \"1\" } }\n"
             "  - { name: l, type: loki, url: \"http://x:3100/p\", label_fields: [version] }\n"
             "routes:\n  - { match: {}, sinks: [e, o, l] }\n");
    CHECK(c != nullptr);
    if (c)
        config_free(c);
    else
        test_failf(__FILE__, __LINE__, "refused: %s", g_err);
}

/* Checks a sink's cluster and static_labels. They are on every record the sink
 * sends, so a name or value the destination refuses would make every push
 * fail. Each is checked against the destination's rules when the file is
 * read. */
static void test_static_labels(void)
{
    config *c = load("sinks:\n"
                     "  - name: loki\n"
                     "    type: loki\n"
                     "    url: \"http://loki:3100/loki/api/v1/push\"\n"
                     "    cluster: prod-eu\n"
                     "    static_labels: { env: live, region: \"eu west\" }\n"
                     "  - name: es\n"
                     "    type: elasticsearch\n"
                     "    url: \"http://es:9200\"\n"
                     "    index: logs\n"
                     "    cluster: prod-eu\n"
                     "    static_labels: { env: live, pod: \"not a label here\" }\n"
                     "routes:\n  - { match: {}, sinks: [loki, es] }\n");
    CHECK(c != nullptr);
    if (c) {
        CHECK_STR(c->sinks[0].cluster, "prod-eu");
        CHECK_U64(c->sinks[0].static_label_count, 2);
        CHECK_STR(c->sinks[0].static_labels[0].name, "env");
        CHECK_STR(c->sinks[0].static_labels[0].value, "live");
        CHECK_STR(c->sinks[0].static_labels[1].name, "region");
        CHECK_STR(c->sinks[0].static_labels[1].value, "eu west");
        CHECK_U64(c->sinks[1].static_label_count, 2);
        config_free(c);
    } else {
        test_failf(__FILE__, __LINE__, "static labels refused: %s", g_err);
    }

#define LOKI "sinks:\n  - { name: l, type: loki, url: \"http://x:3100/p\", "
    /* Refused: a name Loki would refuse, and a name the sink writes itself. */
    reject(LOKI "static_labels: { \"has-dash\": v } }\n", "not a usable label name");
    reject(LOKI "static_labels: { Env: v } }\n", "not a usable label name");
    reject(LOKI "static_labels: { namespace: v } }\n", "already writes");
    reject(LOKI "static_labels: { app: v } }\n", "already writes");
    reject(LOKI "static_labels: { cluster: v } }\n", "already writes");
    reject(LOKI "static_labels: { severity: v } }\n", "already writes");
    reject(LOKI "static_labels: { truncated: v } }\n", "already writes");
    /* Refused: a promoted field with the same name as a static label or the
     * cluster label. */
    reject(LOKI "label_fields: [env], static_labels: { env: v } }\n", "named twice");
    reject(LOKI "label_fields: [cluster], cluster: c }\n", "named twice");
    /* A sink with no `cluster` may promote a field called cluster. */
    c = load(LOKI "label_fields: [cluster] }\n");
    CHECK(c != nullptr);
    if (c)
        config_free(c);

    /* Refused values: Loki drops a label with an empty value, and refuses a
     * push with a value it cannot decode. */
    reject(LOKI "static_labels: { env: \"\" } }\n", nullptr);
    reject(LOKI "static_labels: { env: \"a\\tb\" } }\n", "control character");
    reject(LOKI "static_labels: { env: \"\xff\" } }\n", "not UTF-8");
    reject(LOKI "static_labels: { env: \"\xEF\xBF\xBD\" } }\n", "U+FFFD");
    reject(LOKI "cluster: \"\xff\" }\n", "cluster is not UTF-8");
    reject(LOKI "static_labels: { env: "
                "\"0123456789012345678901234567890123456789012345678901234567890123\" } }\n",
           "longer than 63");
    reject(LOKI "static_labels: { a: v, b: v, c: v, d: v, e: v, f: v, g: v, h: v, i: v } }\n",
           "at most 8");
    /* Together they are part of every stream's label set, which is limited
     * to 512 bytes including the pod's own labels. */
#define V40 "0123456789012345678901234567890123456789"
    reject(LOKI "static_labels: { aaaaaaaaaa: " V40 ", bbbbbbbbbb: " V40 ", cccccccccc: " V40
                ", dddddddddd: " V40 " } }\n",
           "bytes of every stream's label set");
    /* An Elasticsearch sink has no such limit. It writes static labels under
     * a key of their own, so none can collide with a name the sink writes. */
    c = load("sinks:\n  - { name: e, type: elasticsearch, url: \"http://x:9200\", index: i, "
             "static_labels: { aaaaaaaaaa: " V40 ", bbbbbbbbbb: " V40 ", cccccccccc: " V40
             ", dddddddddd: " V40 ", namespace: n } }\n");
    CHECK(c != nullptr);
    if (c)
        config_free(c);
#undef V40
#undef LOKI

    /* Other sink types do not use static_labels, so it is refused there. */
    reject("sinks:\n  - { name: o, type: otlp, url: \"http://x:4318\", "
           "static_labels: { env: v } }\n",
           "resource_attributes");
    reject("sinks:\n  - { name: s, type: stdout, static_labels: { env: v } }\n",
           "for a loki or an elasticsearch sink");
#if LOGAGENT_HAVE_TLS /* without TLS, the cloud_logging type is refused first */
    reject("sinks:\n  - { name: g, type: cloud_logging, static_labels: { env: v } }\n",
           "for a loki or an elasticsearch sink");
#endif
    /* Refused: a promoted field named like an object the sink writes. */
    reject("sinks:\n  - { name: e, type: elasticsearch, url: \"http://x:9200\", index: i, "
           "label_fields: [fields] }\n",
           "already writes");
    reject("sinks:\n  - { name: e, type: elasticsearch, url: \"http://x:9200\", index: i, "
           "label_fields: [orchestrator] }\n",
           "already writes");
}

/* Checks scope errors at load time. Filters decide for a whole file, so they
 * cannot test values that vary per record. Multiline rules are applied per
 * line, so they cannot wait for pod metadata. */
static void test_scope_errors(void)
{
    reject("input:\n  exclude:\n    - { container: c, stream: stderr }\n", "stream");
    reject("input:\n  include:\n    - { namespace: n, min_severity: warn }\n", "min_severity");
    reject("input:\n  include:\n    - {}\n", "tests nothing");
    reject("parse:\n  multiline:\n    rules:\n"
           "      - match: { label: \"a=b\" }\n        mode: java\n",
           "label or annotation");
}

static void test_multiline_pattern_errors(void)
{
    reject("parse:\n  multiline:\n    default: pattern\n", "neither start nor continuation");
    reject("parse:\n  multiline:\n    default: java\n    start: \"x*\"\n", "only apply to mode");
    reject("parse:\n  multiline:\n    default: none\n"
           "    rules:\n      - { match: { container: c }, mode: pattern }\n",
           "neither start nor continuation");
    reject("parse:\n  multiline:\n    default: nope\n", "not a mode");
}

/* Checks that a reload that changes any Elasticsearch setting replaces the
 * sink, because a sink is never changed while a batch is in flight. A setting
 * that a reload accepts but does not apply is the bug this test prevents, so
 * each setting is checked by name. */
static void test_elasticsearch_reload_rules(void)
{
    static const char *const BASE =
        "input: { pods_dir: /a }\ncheckpoint: { path: /p }\n"
        "sinks:\n"
        "  - name: es\n"
        "    type: elasticsearch\n"
        "    url: \"http://es:9200\"\n"
        "    index: logs\n"
        "    pipeline: p1\n"
        "    username: elastic\n"
        "    password_file: /run/a\n"
        "routes:\n  - { match: {}, sinks: [es] }\n";

    config *base = load(BASE);
    CHECK(base != nullptr);
    if (!base)
        return;

    const struct {
        const char *what;
        const char *from;
        const char *to;
    } CHANGES[] = {
        { "index", "index: logs\n", "index: other\n" },
        { "pipeline", "pipeline: p1\n", "pipeline: p2\n" },
        { "username", "username: elastic\n", "username: someone\n" },
        /* Only the path counts, not the file's content. A rotated Secret
         * keeps the file name, and the sink reads the file again after the
         * next rejected request. That is why these settings are files. A
         * different path replaces the sink. */
        { "password_file", "password_file: /run/a\n", "password_file: /run/b\n" },
    };

    for (size_t i = 0; i < _Countof(CHANGES); i++) {
        char text[1024];
        str_copy(text, sizeof(text), BASE);
        char *at = strstr(text, CHANGES[i].from);
        CHECK(at != nullptr);
        if (!at)
            continue;
        char tail[1024];
        str_copy(tail, sizeof(tail), at + strlen(CHANGES[i].from));
        snprintf(at, sizeof(text) - (size_t)(at - text), "%s%s", CHANGES[i].to, tail);

        config *next = load(text);
        CHECK(next != nullptr);
        if (!next)
            continue;
        CHECK_SINK_CHANGE(base, next, CHANGES[i].what);
        config_free(next);
    }

    /* The ids are part of every action line the sink writes, so changing
     * document_ids replaces the sink. */
    config *with_ids = load("input: { pods_dir: /a }\ncheckpoint: { path: /p }\n"
                            "sinks:\n  - { name: es, type: elasticsearch,"
                            " url: \"http://es:9200\", index: logs }\n"
                            "routes:\n  - { match: {}, sinks: [es] }\n");
    config *without = load("input: { pods_dir: /a }\ncheckpoint: { path: /p }\n"
                           "sinks:\n  - { name: es, type: elasticsearch,"
                           " url: \"http://es:9200\", index: logs, document_ids: false }\n"
                           "routes:\n  - { match: {}, sinks: [es] }\n");
    CHECK(with_ids != nullptr && without != nullptr);
    if (with_ids && without)
        CHECK_SINK_CHANGE(with_ids, without, "document_ids");
    config_free(with_ids);
    config_free(without);

    /* api_key_file cannot go in BASE, because it excludes username. So it is
     * tested with its own pair of documents. */
    config *keyed = load("input: { pods_dir: /a }\ncheckpoint: { path: /p }\n"
                         "sinks:\n  - { name: es, type: elasticsearch,"
                         " url: \"http://es:9200\", index: logs, api_key_file: /run/k1 }\n"
                         "routes:\n  - { match: {}, sinks: [es] }\n");
    config *rekeyed = load("input: { pods_dir: /a }\ncheckpoint: { path: /p }\n"
                           "sinks:\n  - { name: es, type: elasticsearch,"
                           " url: \"http://es:9200\", index: logs, api_key_file: /run/k2 }\n"
                           "routes:\n  - { match: {}, sinks: [es] }\n");
    CHECK(keyed != nullptr);
    CHECK(rekeyed != nullptr);
    if (keyed && rekeyed) {
        CHECK_SINK_CHANGE(keyed, rekeyed, "api_key_file");
        /* An unchanged sink is kept. This shows that the replacement above
         * comes from the change, not from the sink type. */
        config *identical = load(
            "input: { pods_dir: /a }\ncheckpoint: { path: /p }\n"
            "sinks:\n  - { name: es, type: elasticsearch,"
            " url: \"http://es:9200\", index: logs, api_key_file: /run/k1 }\n"
            "routes:\n  - { match: {}, action: drop }\n"
            "  - { match: {}, sinks: [es] }\n");
        CHECK(identical != nullptr);
        if (identical) {
            CHECK_SINK_CHANGE(keyed, identical, nullptr);
            config_free(identical);
        }
    }
    config_free(keyed);
    config_free(rekeyed);
    config_free(base);
}

/* Checks telemetry.instructions. The instruction counter is a setting
 * because it needs perf_event_open, and a node's policy may not want that
 * syscall attempted. */
static void test_telemetry_instructions(void)
{
    /* On by default. Where it works, it is the agent's best efficiency
     * metric. Where it does not, it costs one syscall. */
    config *c = load("telemetry: {}\n");
    CHECK(c != nullptr);
    if (c) {
        CHECK(c->telemetry.instructions);
        config_free(c);
    }

    c = load("telemetry: { instructions: false }\n");
    CHECK(c != nullptr);
    if (c) {
        CHECK(!c->telemetry.instructions);
        config_free(c);
    }

    reject("telemetry: { instructions: maybe }\n", "instructions");

    /* The counter is opened once, at startup, and the metric is defined only
     * if that worked. A reload cannot apply a change, so it is refused. */
    config *base = load("input: { pods_dir: /a }\ncheckpoint: { path: /p }\n");
    config *off  = load("input: { pods_dir: /a }\ncheckpoint: { path: /p }\n"
                        "telemetry: { instructions: false }\n");
    CHECK(base != nullptr);
    CHECK(off != nullptr);
    if (base && off) {
        char err[CONFIG_ERROR_MAX] = "";
        CHECK(!config_reload_ok(base, off, err, sizeof(err)));
        CHECK(strstr(err, "telemetry.instructions") != nullptr);
    }
    config_free(base);
    config_free(off);
}

/* Checks which settings a reload may change. */
static void test_reload_rules(void)
{
    config *base = load("input: { pods_dir: /a }\ncheckpoint: { path: /p }\n");
    CHECK(base != nullptr);
    if (!base)
        return;

    char    err[CONFIG_ERROR_MAX];
    config *same = load("input: { pods_dir: /a }\ncheckpoint: { path: /p }\n"
                        "routes:\n  - { match: {}, action: drop }\n");
    CHECK(same != nullptr);
    if (same) {
        /* A reload may change routes. */
        CHECK(config_reload_ok(base, same, err, sizeof(err)));
        /* Each load gets a new generation. This invalidates the per-source
         * caches that point into the old configuration's arena. */
        CHECK(base->generation != same->generation);
        config_free(same);
    }

    config *moved = load("input: { pods_dir: /b }\ncheckpoint: { path: /p }\n");
    CHECK(moved != nullptr);
    if (moved) {
        err[0] = '\0';
        CHECK(!config_reload_ok(base, moved, err, sizeof(err)));
        CHECK(strstr(err, "pods_dir") != nullptr);
        config_free(moved);
    }

    config *repositioned = load("input: { pods_dir: /a }\ncheckpoint: { path: /q }\n");
    CHECK(repositioned != nullptr);
    if (repositioned) {
        CHECK(!config_reload_ok(base, repositioned, err, sizeof(err)));
        config_free(repositioned);
    }

    config *resized = load("input: { pods_dir: /a, read_chunk: 128KB }\n"
                           "checkpoint: { path: /p }\n");
    CHECK(resized != nullptr);
    if (resized) {
        CHECK(!config_reload_ok(base, resized, err, sizeof(err)));
        config_free(resized);
    }

    /* input.skip_unrouted is set in the watcher once, at startup. */
    config *unrouted = load("input: { pods_dir: /a, skip_unrouted: false }\n"
                            "checkpoint: { path: /p }\n");
    CHECK(unrouted != nullptr);
    if (unrouted) {
        err[0] = '\0';
        CHECK(!config_reload_ok(base, unrouted, err, sizeof(err)));
        CHECK(strstr(err, "skip_unrouted") != nullptr);
        config_free(unrouted);
    }

    /* shutdown.drain_timeout is read from the current configuration when
     * shutdown starts, so a reload applies it. This is tested because the
     * docs list every setting as reloadable or startup-only. A setting on
     * neither list would be accepted and ignored. */
    config *patient = load("input: { pods_dir: /a }\ncheckpoint: { path: /p }\n"
                           "shutdown: { drain_timeout: 30s }\n");
    CHECK(patient != nullptr);
    if (patient) {
        err[0] = '\0';
        CHECK(config_reload_ok(base, patient, err, sizeof(err)));
        CHECK(patient->shutdown.drain_timeout_ms == 30000);
        config_free(patient);
    }

    /* A reload may add, remove and change sinks. See config_sink_same(). */
    config *extra_sink = load("input: { pods_dir: /a }\ncheckpoint: { path: /p }\n"
                              "sinks:\n  - { name: a, type: stdout }\n"
                              "  - { name: b, type: stdout }\n"
                              "routes:\n  - { match: {}, sinks: [a, b] }\n");
    CHECK(extra_sink != nullptr);
    if (extra_sink) {
        err[0] = '\0';
        CHECK(config_reload_ok(base, extra_sink, err, sizeof(err)));
        CHECK(config_reload_ok(extra_sink, base, err, sizeof(err)));
        config_free(extra_sink);
    }

    config_free(base);
}

/* Checks that config_sink_same() detects a change in every sink setting and
 * names it as the file does. A missed setting would be a change that a reload
 * accepts and does not apply. The test changes each field in turn, directly
 * in the struct and not through a file, so that no default can hide a field.
 * A size check next to config_sink_same() fails the build when a field is
 * added. */
static void test_sink_same_sees_every_setting(void)
{
    static const sink_kv one_kv[]   = { { "k", "v" } };
    static const sink_kv other_kv[] = { { "k", "w" } };
    sink_config base = {
        .name = "s", .type = "loki", .path = "/p", .url = "http://u",
        .queue_records = 1, .queue_bytes = 1, .batch_bytes = 1, .batch_entries = 1,
        .batch_timeout_ms = 1, .batches_in_flight = 1, .tenant = "t", .max_push_bytes = 1,
        .tenant_from = "namespace",
        .ca_file = "/ca", .timeout_ms = 1, .idle_timeout_ms = 1, .labels = 1,
        .label_fields = { "f" }, .label_field_count = 1, .project = "p", .cluster = "c",
        .location = "l", .metadata_endpoint = "m:1", .index = "i", .pipeline = "pl",
        .username = "u", .password_file = "/pw", .api_key_file = "/ak",
        .headers = { one_kv[0] }, .header_count = 1, .header_file = "/h",
        .resource_attributes = { one_kv[0] }, .resource_attr_count = 1,
        .static_labels = { one_kv[0] }, .static_label_count = 1,
        .body_mode = SINK_BODY_LINE, .compression = SINK_COMPRESS_NONE,
    };
    const char *what = "";
    CHECK(config_sink_same(&base, &base, &what));
    for (int k = 0;; k++) {
        sink_config s    = base;
        const char *want = nullptr;
        switch (k) {
        case 0: s.name = "other"; want = "name"; break;
        case 1: s.type = "otlp"; want = "type"; break;
        case 2: s.url = "http://v"; want = "url"; break;
        case 3: s.path = "/q"; want = "path"; break;
        case 4: s.tenant = "t2"; want = "tenant"; break;
        case 5: s.ca_file = "/ca2"; want = "ca_file"; break;
        case 6: s.project = "p2"; want = "project"; break;
        case 7: s.cluster = "c2"; want = "cluster"; break;
        case 8: s.location = "l2"; want = "location"; break;
        case 9: s.metadata_endpoint = "m:2"; want = "metadata_endpoint"; break;
        case 10: s.index = "i2"; want = "index"; break;
        case 11: s.pipeline = "pl2"; want = "pipeline"; break;
        case 12: s.username = "u2"; want = "username"; break;
        case 13: s.password_file = "/pw2"; want = "password_file"; break;
        case 14: s.api_key_file = "/ak2"; want = "api_key_file"; break;
        case 15: s.document_ids = true; want = "document_ids"; break;
        case 16: s.header_file = "/h2"; want = "header_file"; break;
        case 17: s.headers[0] = other_kv[0]; want = "headers"; break;
        case 18: s.header_count = 0; want = "headers"; break;
        case 19: s.resource_attributes[0] = other_kv[0]; want = "resource_attributes"; break;
        case 20: s.resource_attr_count = 0; want = "resource_attributes"; break;
        case 21: s.body_mode = SINK_BODY_NONE; want = "body"; break;
        case 22: s.compression = SINK_COMPRESS_GZIP; want = "compression"; break;
        case 23: s.insecure = true; want = "insecure"; break;
        case 24: s.grpc = true; want = "transport"; break;
        case 25: s.structured_metadata = true; want = "structured_metadata"; break;
        case 26: s.labels = 2; want = "labels"; break;
        case 27: s.label_fields[0] = "g"; want = "label_fields"; break;
        case 28: s.label_field_count = 0; want = "label_fields"; break;
        case 29: s.batch_entries = 2; want = "batch_entries"; break;
        case 30: s.batch_bytes = 2; want = "batch_bytes"; break;
        case 31: s.queue_records = 2; want = "queue_records"; break;
        case 32: s.queue_bytes = 2; want = "queue_bytes"; break;
        case 33: s.batch_timeout_ms = 2; want = "batch_timeout"; break;
        case 34: s.batches_in_flight = 2; want = "batches_in_flight"; break;
        case 35: s.max_push_bytes = 2; want = "max_push_bytes"; break;
        case 36: s.timeout_ms = 2; want = "timeout"; break;
        case 37: s.idle_timeout_ms = 2; want = "idle_timeout"; break;
        case 38: s.lift_nulls = true; want = "parse.json.lift_nulls"; break;
        case 39: s.static_labels[0] = other_kv[0]; want = "static_labels"; break;
        case 40: s.static_label_count = 0; want = "static_labels"; break;
        case 41: s.tenant_from = "team"; want = "tenant_from"; break;
        case 42: s.tenant_from = nullptr; want = "tenant_from"; break;
        }
        if (!want)
            break;
        what = nullptr;
        if (config_sink_same(&base, &s, &what) || !what || strcmp(what, want) != 0)
            test_failf(__FILE__, __LINE__, "a changed %s is seen as %s", want,
                       what ? what : "no change");
    }
}

/* Checks namespace labels. A rule or a field may use them only when
 * enrich.kubernetes.namespaces is true. This is an explicit setting because
 * watching namespaces needs a permission the agent may not have. */
static void test_namespace_labels(void)
{
    config *c = config_defaults();
    CHECK(c != nullptr);
    if (c) {
        CHECK(!c->enrich.namespaces);
        config_free(c);
    }

#define NS_ON "enrich:\n  kubernetes: { namespaces: true }\n"
    c = load(NS_ON
             "  fields:\n"
             "    tenant: { namespace_labels: [example.com/tenant, tenant] }\n"
             "    team: { labels: team, annotations: example.com/team, namespace_labels: team }\n"
             "input:\n"
             "  include:\n"
             "    - { namespace_label: \"logging=enabled\" }\n"
             "    - { where: \"namespace_label.env = prod\" }\n"
             "  exclude:\n"
             "    - { namespace_label: \"logging!=enabled\" }\n"
             "sinks:\n  - { name: out, type: stdout }\n"
             "routes:\n"
             "  - { match: { namespace_label: \"team\" }, sinks: [out] }\n");
    CHECK(c != nullptr);
    if (c) {
        const enrich_config *en = &c->enrich;
        CHECK(en->namespaces);
        CHECK_U64(en->field_count, 2);
        CHECK_U64(en->fields[0].labels.count, 0);
        CHECK_U64(en->fields[0].namespace_labels.count, 2);
        CHECK_STR(en->fields[0].namespace_labels.labels[0], "example.com/tenant");
        CHECK_STR(en->fields[0].namespace_labels.labels[1], "tenant");
        CHECK_U64(en->fields[1].namespace_labels.count, 1);
        CHECK_U64(en->fields[1].labels.count, 1);
        /* keep_first also holds the namespace labels that fields read. */
        CHECK(keeps(c, "example.com/team"));
        CHECK(keeps(c, "example.com/tenant"));
        CHECK(keeps(c, "tenant"));
        CHECK(keeps(c, "team"));
        CHECK_U64(kept_names(c), 12);
        CHECK_U64(c->input.filter.include_count, 2);
        CHECK_STR(c->input.filter.include[0].namespace_label.key, "logging");
        CHECK_STR(c->input.filter.include[0].namespace_label.value, "enabled");
        CHECK(!c->input.filter.include[0].namespace_label.negated);
        CHECK(c->input.filter.exclude[0].namespace_label.negated);
        CHECK(expr_needs_namespaces(c->input.filter.include[1].where));
        CHECK_STR(c->routes.rules[0].match.namespace_label.key, "team");
        CHECK(c->routes.rules[0].match.namespace_label.value == nullptr);
        config_free(c);
    } else {
        test_failf(__FILE__, __LINE__, "namespace labels refused: %s", g_err);
    }

    /* Refused: every way to use namespace labels without the namespace
     * watch. */
    reject("input:\n  include:\n    - { namespace_label: \"logging=enabled\" }\n",
           "enrich.kubernetes.namespaces: true");
    reject("input:\n  exclude:\n    - { where: \"!namespace_label.logging\" }\n",
           "nothing watches the namespaces");
    reject("sinks:\n  - { name: out, type: stdout }\n"
           "routes:\n  - { match: { namespace_label: team }, sinks: [out] }\n",
           "nothing watches the namespaces");
    reject("enrich:\n  fields: { tenant: { namespace_labels: tenant } }\n",
           "nothing watches the namespaces");
    reject("enrich:\n  kubernetes: { namespaces: false }\n"
           "  fields: { tenant: { namespace_labels: tenant } }\n",
           "nothing watches the namespaces");
    /* Refused: with enrichment off, nothing watches the namespaces. */
    reject("enrich:\n  kubernetes: { enabled: false, namespaces: true }\n"
           "input:\n  include:\n    - { namespace_label: a }\n",
           "nothing watches the namespaces");
    reject(NS_ON "input:\n  include:\n    - { namespace_label: \"\" }\n", "namespace_label");
    reject("enrich:\n  kubernetes: { namespaces: sometimes }\n", "enrich.kubernetes.namespaces");

    /* The namespace watch is a second watch, started at startup, so a reload
     * cannot change it. */
    config *a = load(NS_ON);
    config *b = load("enrich:\n  kubernetes: { namespaces: false }\n");
    CHECK(a != nullptr && b != nullptr);
    if (a && b) {
        char why[CONFIG_ERROR_MAX] = "";
        CHECK(!config_reload_ok(a, b, why, sizeof(why)));
        CHECK(strstr(why, "enrich.kubernetes.namespaces") != nullptr);
    }
    config_free(a);
    config_free(b);
#undef NS_ON
}

/* Checks tenant_from. A Loki sink takes each record's tenant from its
 * namespace or from an enrich field. `tenant` is the fallback for a record
 * without one. */
static void test_loki_tenant_from(void)
{
#define LOKI "sinks:\n  - { name: l, type: loki, url: \"http://x:3100/loki/api/v1/push\""
    config *c = load(LOKI ", tenant_from: namespace, tenant: unsorted }\n");
    CHECK(c != nullptr);
    if (c) {
        CHECK_STR(c->sinks[0].tenant_from, "namespace");
        CHECK_STR(c->sinks[0].tenant, "unsorted");
        config_free(c);
    } else {
        test_failf(__FILE__, __LINE__, "tenant_from refused: %s", g_err);
    }
    c = load("enrich:\n  fields: { org: { labels: example.com/org } }\n" LOKI
             ", tenant_from: org, tenant: \"fall-back_(1)\" }\n");
    CHECK(c != nullptr);
    if (c) {
        CHECK_STR(c->sinks[0].tenant_from, "org");
        config_free(c);
    } else {
        test_failf(__FILE__, __LINE__, "tenant_from a field refused: %s", g_err);
    }
    c = load(LOKI ", tenant: team-a }\n");
    CHECK(c != nullptr);
    if (c) {
        CHECK(c->sinks[0].tenant_from == nullptr);
        config_free(c);
    }

    reject(LOKI ", tenant_from: org, tenant: t }\n", "nor the name of an entry of enrich.fields");
    reject(LOKI ", tenant_from: namespace }\n", "needs sinks[0].tenant beside it");
    reject(LOKI ", tenant_from: namespace, tenant: \"a b\" }\n", "not a tenant id Loki takes");
    reject(LOKI ", tenant_from: namespace, tenant: \"..\" }\n", "not a tenant id Loki takes");
    reject(LOKI ", tenant_from: namespace, tenant: \"a|b\" }\n", "not a tenant id Loki takes");
    reject(LOKI ", tenant_from: \"\", tenant: t }\n", "tenant_from");
    reject("sinks:\n  - { name: e, type: elasticsearch, url: \"http://x:9200\", "
           "tenant_from: namespace, tenant: t }\n",
           "is for a loki sink");
    /* Without tenant_from, `tenant` is used as written and is not checked
     * against Loki's tenant id rules. */
    c = load(LOKI ", tenant: \"a|b\" }\n");
    CHECK(c != nullptr);
    config_free(c);

    CHECK(config_loki_tenant_ok("a"));
    CHECK(config_loki_tenant_ok("Team-1_x.y*'(z)!"));
    CHECK(!config_loki_tenant_ok(""));
    CHECK(!config_loki_tenant_ok("."));
    CHECK(!config_loki_tenant_ok(".."));
    CHECK(config_loki_tenant_ok("..."));
    CHECK(!config_loki_tenant_ok("a/b"));
    CHECK(!config_loki_tenant_ok("a b"));
    CHECK(!config_loki_tenant_ok("t\xc3\xa9"));
    char longest[152];
    memset(longest, 'a', sizeof(longest));
    longest[150] = '\0';
    CHECK(config_loki_tenant_ok(longest));
    longest[150] = 'a';
    longest[151] = '\0';
    CHECK(!config_loki_tenant_ok(longest));
#undef LOKI
}

/* Checks the workload labels. A workload has three parts, each resolved from
 * its own ordered list of pod labels. One name is not enough: a cluster may
 * run two Prometheus instances, each with a server and an alertmanager, and
 * "app: prometheus" does not tell them apart. */
static void test_workload_labels(void)
{
    config *c = config_defaults();
    CHECK(c != nullptr);
    if (c) {
        const label_fallbacks *app = &c->enrich.workload[WL_APP];

        /* "app" stays first, because a new order would rename existing
         * workloads in every cluster. */
        CHECK(app->count >= 4);
        CHECK_STR(app->labels[0], "app");

        /* In a real cluster these two labels carry the name when "app" is
         * absent: k8s-app on the add-ons, and component on the static control
         * plane pods. */
        bool has_k8s_app = false, has_component = false, has_recommended = false;
        for (uint32_t i = 0; i < app->count; i++) {
            if (strcmp(app->labels[i], "k8s-app") == 0)
                has_k8s_app = true;
            if (strcmp(app->labels[i], "component") == 0)
                has_component = true;
            if (strcmp(app->labels[i], "app.kubernetes.io/name") == 0)
                has_recommended = true;
        }
        CHECK(has_k8s_app);
        CHECK(has_component);
        CHECK(has_recommended);

        /* "tier" must not be in any list. Four different control-plane
         * workloads all have tier=control-plane, so etcd and the apiserver
         * would get one name. That is worse than no name, because it merges
         * their metric series and their log streams. */
        for (unsigned d = 0; d < WL_COUNT; d++)
            for (uint32_t i = 0; i < c->enrich.workload[d].count; i++)
                CHECK(strcmp(c->enrich.workload[d].labels[i], "tier") != 0);

        CHECK(c->enrich.workload[WL_INSTANCE].count >= 1);
        CHECK_STR(c->enrich.workload[WL_INSTANCE].labels[0], "app.kubernetes.io/instance");
        CHECK(c->enrich.workload[WL_COMPONENT].count >= 1);
        CHECK_STR(c->enrich.workload[WL_COMPONENT].labels[0], "app.kubernetes.io/component");
        config_free(c);
    }

    /* app_label is an older name for workload.app and still works. */
    c = load("enrich:\n  app_label: service\n");
    CHECK(c != nullptr);
    if (c) {
        CHECK_U64(c->enrich.workload[WL_APP].count, 1);
        CHECK_STR(c->enrich.workload[WL_APP].labels[0], "service");
        config_free(c);
    }

    /* Each part takes one name or a list, used in the given order. */
    c = load("enrich:\n"
             "  workload:\n"
             "    app: [mine, app.kubernetes.io/name, app]\n"
             "    instance: release\n"
             "    component: [part, app.kubernetes.io/component]\n");
    CHECK(c != nullptr);
    if (c) {
        CHECK_U64(c->enrich.workload[WL_APP].count, 3);
        CHECK_STR(c->enrich.workload[WL_APP].labels[0], "mine");
        CHECK_STR(c->enrich.workload[WL_APP].labels[2], "app");
        CHECK_U64(c->enrich.workload[WL_INSTANCE].count, 1);
        CHECK_STR(c->enrich.workload[WL_INSTANCE].labels[0], "release");
        CHECK_U64(c->enrich.workload[WL_COMPONENT].count, 2);
        CHECK_STR(c->enrich.workload[WL_COMPONENT].labels[0], "part");
        config_free(c);
    }

    reject("enrich:\n  app_label: \"\"\n", "app_label");
    reject("enrich:\n  workload:\n    app: [ok, \"\"]\n", "workload.app");
    reject("enrich:\n  workload:\n    instance: { a: b }\n", "workload.instance");
    reject("enrich:\n  workload:\n    nope: x\n", "nope");
    reject("enrich:\n"
           "  workload:\n"
           "    app: [a, b, c, d, e, f, g, h, i]\n",
           "workload.app");
}

/* Checks that the example from the documentation parses, because it is the
 * first thing users copy. */
static void test_documented_example(void)
{
    config *c = load(
        "input:\n"
        "  pods_dir: /var/log/pods\n"
        "  start_position: end\n"
        "  read_chunk: 64KB\n"
        "  max_line_bytes: 256KB\n"
        "  exclude:\n"
        "    - { namespace: kube-system, container: istio-proxy }\n"
        "checkpoint: { path: /var/lib/logagent/positions, interval: 5s }\n"
        "buffer:     { max_bytes: 16MB, max_records: 8192 }\n"
        "parse:\n"
        "  json:\n"
        "    enabled: true\n"
        "    severity_keys: [level, severity, lvl]\n"
        "    time_keys: [time, ts, timestamp]\n"
        "    message_keys: [msg, message]\n"
        "  multiline: { default: none, flush_timeout: 1s, max_lines: 500, max_bytes: 64KB }\n"
        "redact:\n"
        "  keys: [password, api_key]\n"
        "  shapes: [bearer, jwt, aws_key, gcp_key, pem]\n"
        "sinks:\n"
        "  - { name: dev, type: stdout, path: \"-\" }\n"
        "routes:\n"
        "  - { match: { namespace: kube-system }, action: drop }\n"
        "  - { match: {}, sinks: [dev] }\n"
        "telemetry: { listen: \"0.0.0.0:9550\", log_level: info }\n");

    CHECK(c != nullptr);
    if (!c) {
        test_failf(__FILE__, __LINE__, "documented example failed: %s", g_err);
        return;
    }
    CHECK_U64(c->sink_count, 1);
    CHECK_U64(c->routes.count, 2);
    CHECK_U64(c->input.filter.exclude_count, 1);
    CHECK_U64(c->buffer.queue_bytes, 16u * 1024 * 1024);
    config_free(c);
}

/* Checks that an empty sink_annotation is accepted. It is the documented way
 * to turn off choosing sinks by annotation. An empty value is refused
 * everywhere else in the file, because for example `pods_dir: ""` is always a
 * mistake. */
static void test_empty_sink_annotation(void)
{
    config *c = load("enrich: { sink_annotation: \"\" }\n");
    CHECK(c != nullptr);
    if (c) {
        CHECK_STR(c->enrich.sink_annotation, "");
        config_free(c);
    }

    /* The default is a non-empty annotation name, so an empty one is a real
     * change. */
    c = config_defaults();
    CHECK(c != nullptr);
    if (c) {
        CHECK(c->enrich.sink_annotation != nullptr && c->enrich.sink_annotation[0] != '\0');
        config_free(c);
    }

    /* Elsewhere an empty value is refused. */
    reject("input: { pods_dir: \"\" }\n", "pods_dir");
}

/* Checks that a stream label name can appear only once. Loki rejects a push
 * whose label set repeats a name, and a 4xx is permanent, so the sink would
 * drop every batch. The check runs at load time and names the label. */
static void test_duplicate_label_names(void)
{
    reject("sinks:\n"
           "  - { name: l, type: loki, url: \"http://x:3100/p\", label_fields: [a, b, a] }\n",
           "listed twice");

    /* A field may not repeat a built-in label either. Those are set in a
     * different list but end up in the same label set. The parser needs a
     * flow map on one line, so these documents use block style. */
    reject("sinks:\n"
           "  - name: l\n"
           "    type: loki\n"
           "    url: \"http://x:3100/p\"\n"
           "    labels: [app, container]\n"
           "    label_fields: [app]\n",
           "already a stream label");

    /* A field named like a built-in label that this sink does not use is
     * accepted, because there is no collision. */
    config *c = load("sinks:\n"
                     "  - name: l\n"
                     "    type: loki\n"
                     "    url: \"http://x:3100/p\"\n"
                     "    labels: [container]\n"
                     "    label_fields: [app, instance]\n"
                     "routes:\n  - { match: {}, sinks: [l] }\n");
    CHECK(c != nullptr);
    if (c) {
        CHECK_U64(c->sinks[0].label_field_count, 2);
        config_free(c);
    }

#if LOGAGENT_HAVE_TLS
    /* The collision exists only in a Loki stream. Other sinks write the
     * built-in names in a different place than promoted fields. So a Cloud
     * Logging sink may promote a field called container, and the check does
     * not apply the Loki default labels to it. */
    c = load("sinks:\n"
             "  - name: g\n"
             "    type: cloud_logging\n"
             "    project: p\n"
             "    label_fields: [container]\n"
             "routes:\n  - { match: {}, sinks: [g] }\n");
    CHECK(c != nullptr);
    if (!c)
        test_failf(__FILE__, __LINE__, "cloud_logging label_fields refused: %s", g_err);
    else
        config_free(c);
#endif
}

/* The enrich settings that the reload tests change, one field per setting.
 * A test copies the defaults and changes one field, which builds a document
 * that differs in exactly one setting. Writing a key twice is not an option,
 * because the YAML parser refuses duplicate keys. */
typedef struct {
    const char *annotation, *workload_metrics, *app_label;
    const char *enabled, *resync, *max_pods, *max_labels, *grace;
    const char *endpoint, *ca_file, *token_file, *insecure, *plaintext;
} k8s_vars;

static const k8s_vars K8S_DEFAULTS = {
    "logagent.io/sinks", "false", "app",
    "true", "5m", "512", "32", "2s",
    "127.0.0.1:6443", "/etc/ca.crt", "/var/run/token", "false", "false",
};

/* Checks that without a sinks: block the built-in stdout sink stays, and that
 * it takes the buffer sizes from the file, as a listed sink would. */
static void test_buffer_seeds_default_sink(void)
{
    config *c = load("buffer: { max_records: 32768, max_bytes: 64MB }\n");
    CHECK(c != nullptr);
    if (!c)
        return;
    CHECK_U64(c->sink_count, 1);
    CHECK_U64(c->sinks[0].queue_records, 32768);
    CHECK_U64(c->sinks[0].queue_bytes, 64u * 1024 * 1024);
    config_free(c);
}

static config *load_k8s(const k8s_vars *v)
{
    char text[1024];
    snprintf(text, sizeof(text),
             "input: { pods_dir: /a }\ncheckpoint: { path: /p }\n"
             "enrich:\n"
             "  sink_annotation: %s\n"
             "  workload_metrics: %s\n"
             "  workload: { app: [%s] }\n"
             "  kubernetes:\n"
             "    enabled: %s\n"
             "    resync: %s\n"
             "    max_pods: %s\n"
             "    max_labels_per_pod: %s\n"
             "    startup_grace: %s\n"
             "    endpoint: \"%s\"\n"
             "    ca_file: %s\n"
             "    token_file: %s\n"
             "    insecure: %s\n"
             "    plaintext: %s\n",
             v->annotation, v->workload_metrics, v->app_label, v->enabled, v->resync,
             v->max_pods, v->max_labels, v->grace, v->endpoint, v->ca_file, v->token_file,
             v->insecure, v->plaintext);
    return load(text);
}

/* Checks whether a reload from `base` to the document built from `v` is
 * allowed, and that a refusal names `names`. */
static void reload_of(const config *base, const k8s_vars *v, bool want_ok, const char *names)
{
    config *next = load_k8s(v);
    CHECK(next != nullptr);
    if (!next)
        return;

    char err[CONFIG_ERROR_MAX];
    err[0] = '\0';
    bool ok = config_reload_ok(base, next, err, sizeof(err));
    if (ok != want_ok)
        test_failf(__FILE__, __LINE__, "reload %s (%s), wanted %s",
                   ok ? "allowed" : "refused", ok ? "no message" : err,
                   want_ok ? "allowed" : "refused");
    else if (!want_ok && names && !strstr(err, names))
        test_failf(__FILE__, __LINE__, "error \"%s\" does not name %s", err, names);
    config_free(next);
}

/* Checks that a reload refuses any change to enrich.kubernetes. The apiserver
 * watch is built once, at startup, and there is no k8s_reconfigure. Without
 * the refusal the change would be accepted and silently ignored, which is the
 * failure the reload check exists to prevent. */
static void test_reload_refuses_kubernetes(void)
{
    config *base = load_k8s(&K8S_DEFAULTS);
    CHECK(base != nullptr);
    if (!base)
        return;

    /* An identical document must reload, or the refusals below prove
     * nothing. */
    reload_of(base, &K8S_DEFAULTS, true, nullptr);

    k8s_vars v;

    v = K8S_DEFAULTS; v.enabled = "false";
    reload_of(base, &v, false, "enrich.kubernetes.enabled");
    v = K8S_DEFAULTS; v.resync = "10m";
    reload_of(base, &v, false, "enrich.kubernetes.resync");
    v = K8S_DEFAULTS; v.max_pods = "1024";
    reload_of(base, &v, false, "enrich.kubernetes.max_pods");
    v = K8S_DEFAULTS; v.max_labels = "64";
    reload_of(base, &v, false, "enrich.kubernetes.max_labels_per_pod");
    v = K8S_DEFAULTS; v.grace = "5s";
    reload_of(base, &v, false, "enrich.kubernetes.startup_grace");
    v = K8S_DEFAULTS; v.endpoint = "127.0.0.1:6444";
    reload_of(base, &v, false, "enrich.kubernetes.endpoint");
    v = K8S_DEFAULTS; v.ca_file = "/etc/other.crt";
    reload_of(base, &v, false, "enrich.kubernetes.ca_file");
    v = K8S_DEFAULTS; v.token_file = "/var/run/other";
    reload_of(base, &v, false, "enrich.kubernetes.token_file");
    v = K8S_DEFAULTS; v.insecure = "true";
    reload_of(base, &v, false, "enrich.kubernetes.insecure");
    v = K8S_DEFAULTS; v.plaintext = "true";
    reload_of(base, &v, false, "enrich.kubernetes.plaintext");

    /* The control plane's LogConfig watch is also built once, so changes to
     * it are refused too. */
    {
#define WITH_LC                                                                            \
    "sinks:\n  - {name: out, type: stdout}\n"                                              \
    "routes:\n  - {match: {}, sinks: [out]}\n"                                             \
    "control_plane:\n  logconfigs: {enabled: %s, resync: %s, status_updates: %s}\n"
        char a[512], b[512];
        snprintf(a, sizeof(a), WITH_LC, "true", "10m", "true");
        config *lc_base = load(a);
        CHECK(lc_base != nullptr);
        if (lc_base) {
            const struct { const char *en, *re, *st, *hint; } cases[] = {
                { "false", "10m", "true", "control_plane.logconfigs.enabled" },
                { "true", "5m", "true", "control_plane.logconfigs.resync" },
                { "true", "10m", "false", "control_plane.logconfigs.status_updates" },
            };
            for (size_t i = 0; i < _Countof(cases); i++) {
                snprintf(b, sizeof(b), WITH_LC, cases[i].en, cases[i].re, cases[i].st);
                config *next = load(b);
                CHECK(next != nullptr);
                if (!next)
                    continue;
                char rerr[CONFIG_ERROR_MAX] = { 0 };
                CHECK(!config_reload_ok(lc_base, next, rerr, sizeof(rerr)));
                if (!strstr(rerr, cases[i].hint))
                    test_failf(__FILE__, __LINE__, "\"%s\" does not mention %s", rerr,
                               cases[i].hint);
                config_free(next);
            }
            config_free(lc_base);
        }
    }

    /* The three enrich settings that a running agent does apply must still
     * reload. Otherwise a reload check that refuses everything would pass. */
    v = K8S_DEFAULTS; v.annotation = "other.io/sinks";
    reload_of(base, &v, true, nullptr);
    v = K8S_DEFAULTS; v.workload_metrics = "true";
    reload_of(base, &v, true, nullptr);
    v = K8S_DEFAULTS; v.app_label = "k8s-app";
    reload_of(base, &v, true, nullptr);

    config_free(base);
}

/* Checks that a text rule may test a label, and that config_text_for_meta()
 * honors the condition. Text rules must be file-scoped, which allows labels.
 * A rule that cannot be decided does not match, so that the parser choice
 * never blocks a line on pod metadata. */
static void test_text_rules_honor_labels(void)
{
    config *c = load("parse:\n"
                     "  text:\n"
                     "    default: none\n"
                     "    rules:\n"
                     "      - { match: { label: \"format=logfmt\" }, mode: logfmt }\n"
                     "routes:\n  - { match: {}, sinks: [stdout] }\n");
    CHECK(c != nullptr);
    if (!c)
        return;

    pod_identity id = { .namespace_ = (char *)"prod", .pod = (char *)"p",
                        .container = (char *)"app" };

    /* Without a pod cache the rule cannot be decided, so it does not apply. */
    CHECK(config_text_for_meta(c, &id, nullptr) == TEXT_NONE);

    /* The pipeline can see both reasons: the rules read metadata, and this
     * container's metadata is not there yet. So when the file is accepted,
     * the pipeline delays it instead of fixing the default parser for it. */
    CHECK(config_text_needs_meta(c));
    CHECK(config_text_undecided(c, &id, nullptr));

    /* Rules that test only the path need no metadata. */
    config *plain = load("parse:\n"
                         "  text:\n"
                         "    rules:\n"
                         "      - { match: { container: app }, mode: logfmt }\n"
                         "routes:\n  - { match: {}, sinks: [stdout] }\n");
    CHECK(plain != nullptr);
    if (plain) {
        CHECK(!config_text_needs_meta(plain));
        CHECK(!config_text_undecided(plain, &id, nullptr));
        config_free(plain);
    }

    /* test_matching.c tests label conditions with a fake pod cache. This
     * test covers only the undecidable case and the default. */
    config_free(c);
}

#if LOGAGENT_HAVE_TLS
/* Checks label_fields on a Cloud Logging sink. Both Loki and Cloud Logging
 * have an indexed space and a cheaper one, and label_fields chooses which
 * fields go into the indexed space. The validation is shared with Loki, so
 * this test checks that the sink keeps the list and that the shared rules
 * still apply. */
static void test_gcp_label_fields(void)
{
    config *c = load("sinks:\n"
                     "  - name: gcp\n"
                     "    type: cloud_logging\n"
                     "    project: my-project\n"
                     "    label_fields: [response_code, tenant]\n"
                     "routes:\n  - { match: {}, sinks: [gcp] }\n");
    CHECK(c != nullptr);
    if (c) {
        CHECK_U64(c->sinks[0].label_field_count, 2);
        CHECK_STR(c->sinks[0].label_fields[0], "response_code");
        CHECK_STR(c->sinks[0].label_fields[1], "tenant");
        CHECK_STR(c->sinks[0].project, "my-project");
        config_free(c);
    }

    /* Refused: a name Cloud Logging cannot carry, and a name listed twice. */
    reject("sinks:\n  - { name: gcp, type: cloud_logging, label_fields: [\"has-dash\"] }\n"
           "routes:\n  - { match: {}, sinks: [gcp] }\n",
           "not a usable label name");
    reject("sinks:\n  - { name: gcp, type: cloud_logging, label_fields: [a, a] }\n"
           "routes:\n  - { match: {}, sinks: [gcp] }\n",
           "listed twice");

    /* The limit is 4. A fifth name is refused, not ignored. */
    reject("sinks:\n  - { name: gcp, type: cloud_logging, label_fields: [a, b, c, d, e] }\n"
           "routes:\n  - { match: {}, sinks: [gcp] }\n",
           "at most");
}
#endif /* LOGAGENT_HAVE_TLS */

static void test_redact_section(void)
{
    config *c = load("redact:\n"
                     "  keys: [password, api_key]\n"
                     "  shapes: [bearer, jwt]\n"
                     "  rules:\n"
                     "    - match: { namespace: vault }\n"
                     "      keys: []\n"
                     "      shapes: []\n"
                     "    - match: { container: gateway }\n"
                     "      shapes: [bearer, jwt, aws_key, pem]\n");
    CHECK(c != nullptr);
    if (!c)
        return;

    CHECK_U64(c->redact.dflt.key_count, 2);
    CHECK_STR(c->redact.dflt.keys[0], "password");
    CHECK_U64(c->redact.dflt.shapes, REDACT_SHAPE_BEARER | REDACT_SHAPE_JWT);
    CHECK_U64(c->redact.rule_count, 2);

    /* Empty lists clear the inherited rule, so vault opts out of masking. */
    pod_identity vault = { .namespace_ = (char *)"vault", .pod = (char *)"p",
                           .container = (char *)"c" };
    const redact_rule *r = config_redact_for(c, &vault);
    CHECK(!redact_rule_active(r));

    /* An override that sets only shapes inherits the keys. */
    pod_identity gw = { .namespace_ = (char *)"demo", .pod = (char *)"p",
                       .container = (char *)"gateway" };
    r = config_redact_for(c, &gw);
    CHECK_U64(r->key_count, 2);
    CHECK_U64(r->shapes, REDACT_SHAPE_BEARER | REDACT_SHAPE_JWT | REDACT_SHAPE_AWS_KEY |
                             REDACT_SHAPE_PEM);

    /* Everything else gets the default. */
    pod_identity other = { .namespace_ = (char *)"x", .pod = (char *)"p",
                           .container = (char *)"c" };
    CHECK(config_redact_for(c, &other) == &c->redact.dflt);

    config_free(c);

    /* Without a redact section masking is off, which is the built-in
     * default. */
    config *off = load("input: { pods_dir: /a }\n");
    CHECK(off != nullptr);
    if (off) {
        CHECK(!redact_rule_active(&off->redact.dflt));
        CHECK_U64(off->redact.rule_count, 0);
        config_free(off);
    }
}

static void test_redact_errors(void)
{
    reject("redact:\n  shapes: [jwts]\n", "not a shape");
    reject("redact:\n  keys: [\"has space\"]\n", "cannot name a key");
    reject("redact:\n  keys: [x]\n", "cannot name a key");
    reject("redact:\n  mask: \"***\"\n", "unknown setting");
    reject("redact:\n  rules:\n    - match: { label: \"a=b\" }\n      keys: [password]\n",
           "label or annotation");
    reject("redact:\n  rules:\n    - match: { message: \"*x*\" }\n      keys: [password]\n",
           "whole file");
}

static void test_redact_reload_is_live(void)
{
    config *base = load("input: { pods_dir: /a }\n");
    CHECK(base != nullptr);
    if (!base)
        return;
    config *masked = load("input: { pods_dir: /a }\nredact: { keys: [password] }\n");
    CHECK(masked != nullptr);
    if (masked) {
        /* A reload may turn masking on, because that must not wait for a
         * restart. */
        char err[CONFIG_ERROR_MAX];
        CHECK(config_reload_ok(base, masked, err, sizeof(err)));
        config_free(masked);
    }
    config_free(base);
}

#if !LOGAGENT_HAVE_TLS
/* Checks that a build without TLS refuses anything that needs TLS when the
 * configuration is read, so that -t reports it too. This covers an https url,
 * which must never be reached in plain text, and a Cloud Logging sink at its
 * default endpoint, which is https only. The other Cloud Logging tests run
 * only in builds with TLS. */
static void test_no_tls(void)
{
    reject("sinks:\n  - { name: gcp, type: cloud_logging }\n"
           "routes:\n  - { match: {}, sinks: [gcp] }\n",
           "needs TLS");
    reject("sinks:\n  - { name: l, type: loki, url: \"https://loki:3100\" }\n"
           "routes:\n  - { match: {}, sinks: [l] }\n",
           "no TLS support");
    reject("sinks:\n  - { name: gcp, type: cloud_logging, url: \"https://logging.googleapis.com\" }\n"
           "routes:\n  - { match: {}, sinks: [gcp] }\n",
           "no TLS support");

    /* With a plain http url, such as an emulator, the Cloud Logging sink is
     * accepted. */
    config *c = load("sinks:\n  - { name: gcp, type: cloud_logging, url: \"http://127.0.0.1:8085\" }\n"
                     "routes:\n  - { match: {}, sinks: [gcp] }\n");
    CHECK(c != nullptr);
    config_free(c);
}
#endif /* !LOGAGENT_HAVE_TLS */

#if !LOGAGENT_HAVE_H2
/* Checks that a build without HTTP/2 refuses transport: grpc when the file is
 * read, because gRPC needs HTTP/2. Otherwise the sink would start and never
 * send. */
static void test_grpc_needs_http2(void)
{
#if LOGAGENT_HAVE_TLS
    reject("sinks:\n  - { name: gcp, type: cloud_logging, transport: grpc }\n"
           "routes:\n  - { match: {}, sinks: [gcp] }\n",
           "cannot speak");
#endif
    reject("sinks:\n  - { name: otlp, type: otlp, url: \"http://collector:4317\", "
           "transport: grpc }\nroutes:\n  - { match: {}, sinks: [otlp] }\n",
           "cannot speak");
}
#endif

#if LOGAGENT_HAVE_H2 && LOGAGENT_HAVE_TLS
/* Checks the Cloud Logging transport setting, rest or grpc. It is a name and
 * not a flag, so that a typo is refused instead of read as "not grpc". */
static void test_gcp_transport(void)
{
    config *c = load("sinks:\n"
                     "  - name: gcp\n"
                     "    type: cloud_logging\n"
                     "    transport: grpc\n"
                     "routes:\n  - { match: {}, sinks: [gcp] }\n");
    CHECK(c != nullptr);
    if (c) {
        CHECK(c->sinks[0].grpc);
        config_free(c);
    }

    /* rest written out, and rest as the default. The default must be the
     * proven transport, not the newer one. */
    c = load("sinks:\n"
             "  - { name: gcp, type: cloud_logging, transport: rest }\n"
             "routes:\n  - { match: {}, sinks: [gcp] }\n");
    CHECK(c != nullptr);
    if (c) {
        CHECK(!c->sinks[0].grpc);
        config_free(c);
    }

    c = load("sinks:\n"
             "  - { name: gcp, type: cloud_logging }\n"
             "routes:\n  - { match: {}, sinks: [gcp] }\n");
    CHECK(c != nullptr);
    if (c) {
        CHECK(!c->sinks[0].grpc);
        config_free(c);
    }

    /* Any other value is refused at load, with no silent fallback. A sink
     * that used the other transport would still deliver, so nobody would
     * notice. */
    reject("sinks:\n  - { name: gcp, type: cloud_logging, transport: http2 }\n"
           "routes:\n  - { match: {}, sinks: [gcp] }\n",
           "transport");
    reject("sinks:\n  - { name: gcp, type: cloud_logging, transport: \"\" }\n"
           "routes:\n  - { match: {}, sinks: [gcp] }\n",
           "transport");
}
#endif /* LOGAGENT_HAVE_H2 && LOGAGENT_HAVE_TLS */

#if LOGAGENT_HAVE_H2 && LOGAGENT_HAVE_TLS
/* Checks that changing the transport replaces the sink. The transport decides
 * which client the sink is built with, and a sink is never changed while a
 * batch is in flight. */
static void test_reload_remakes_for_transport(void)
{
    const char *before = "sinks:\n"
                         "  - { name: gcp, type: cloud_logging }\n"
                         "routes:\n  - { match: {}, sinks: [gcp] }\n";
    const char *after  = "sinks:\n"
                         "  - { name: gcp, type: cloud_logging, transport: grpc }\n"
                         "routes:\n  - { match: {}, sinks: [gcp] }\n";

    config *a = load(before);
    config *b = load(after);
    CHECK(a != nullptr && b != nullptr);
    if (a && b)
        CHECK_SINK_CHANGE(a, b, "transport");
    config_free(a);
    config_free(b);
}
#endif /* LOGAGENT_HAVE_H2 && LOGAGENT_HAVE_TLS */

/* Checks that changing max_push_bytes replaces the sink. Like every batch
 * setting, it is read once, when the sink is built. */
static void test_reload_remakes_for_max_push_bytes(void)
{
    const char *before = "sinks:\n"
                         "  - { name: loki, type: loki, url: \"http://x\" }\n"
                         "routes:\n  - { match: {}, sinks: [loki] }\n";
    const char *after  = "sinks:\n"
                         "  - { name: loki, type: loki, url: \"http://x\", max_push_bytes: 8MB }\n"
                         "routes:\n  - { match: {}, sinks: [loki] }\n";

    config *a = load(before);
    config *b = load(after);
    CHECK(a != nullptr && b != nullptr);
    if (a && b)
        CHECK_SINK_CHANGE(a, b, "max_push_bytes");
    config_free(a);
    config_free(b);
}

#if LOGAGENT_HAVE_H2
/* Checks the OTLP sink. It needs only a url. The test covers the two settings
 * no other sink has: headers, a map whose keys are not known before the file
 * is read, and body, which picks one of three things for the record's body. */
static void test_otlp_sink(void)
{
    config *c = load("sinks:\n"
                     "  - name: otlp\n"
                     "    type: otlp\n"
                     "    url: \"http://collector:4318\"\n"
                     "routes:\n  - { match: {}, sinks: [otlp] }\n");
    CHECK(c != nullptr);
    if (c) {
        CHECK_STR(c->sinks[0].type, "otlp");
        CHECK(!c->sinks[0].grpc); /* http, which every build supports */
        CHECK_U64(c->sinks[0].body_mode, SINK_BODY_LINE);
        CHECK_U64(c->sinks[0].header_count, 0);
        CHECK_U64(c->sinks[0].resource_attr_count, 0);
        config_free(c);
    }

    c = load("sinks:\n"
             "  - name: otlp\n"
             "    type: otlp\n"
             "    url: \"http://collector:4317\"\n"
             "    transport: grpc\n"
             "    body: message\n"
             "    header_file: /run/otlp/headers\n"
             "    headers:\n"
             "      x-scope-orgid: tenant-a\n"
             "      x-custom: \"a value with spaces\"\n"
             "    resource_attributes:\n"
             "      deployment.environment: prod\n"
             "      cloud.region: europe-west3\n"
             "routes:\n  - { match: {}, sinks: [otlp] }\n");
    CHECK(c != nullptr);
    if (c) {
        CHECK(c->sinks[0].grpc);
        CHECK_U64(c->sinks[0].body_mode, SINK_BODY_MESSAGE);
        CHECK_STR(c->sinks[0].header_file, "/run/otlp/headers");
        CHECK_U64(c->sinks[0].header_count, 2);
        CHECK_STR(c->sinks[0].headers[0].name, "x-scope-orgid");
        CHECK_STR(c->sinks[0].headers[0].value, "tenant-a");
        CHECK_STR(c->sinks[0].headers[1].name, "x-custom");
        CHECK_STR(c->sinks[0].headers[1].value, "a value with spaces");
        CHECK_U64(c->sinks[0].resource_attr_count, 2);
        CHECK_STR(c->sinks[0].resource_attributes[0].name, "deployment.environment");
        CHECK_STR(c->sinks[0].resource_attributes[0].value, "prod");
        CHECK_STR(c->sinks[0].resource_attributes[1].name, "cloud.region");
        config_free(c);
    }

    /* transport: http written out, which is the default, and body: none. */
    c = load("sinks:\n"
             "  - { name: o, type: otlp, url: \"http://c:4318\", transport: http, body: none }\n"
             "routes:\n  - { match: {}, sinks: [o] }\n");
    CHECK(c != nullptr);
    if (c) {
        CHECK(!c->sinks[0].grpc);
        CHECK_U64(c->sinks[0].body_mode, SINK_BODY_NONE);
        config_free(c);
    }

    reject("sinks:\n  - { name: o, type: otlp }\n"
           "routes:\n  - { match: {}, sinks: [o] }\n",
           "needs a url");
    reject("sinks:\n  - { name: o, type: otlp, url: \"http://c:4318\", body: raw }\n"
           "routes:\n  - { match: {}, sinks: [o] }\n",
           "\"line\", \"message\" and \"none\" are");

    /* The transport other than gRPC has a different name per sink type: rest
     * for Cloud Logging and http for OTLP. The error must name the right one,
     * or it sends users to the wrong value. */
    reject("sinks:\n  - { name: o, type: otlp, url: \"http://c:4318\", transport: rest }\n"
           "routes:\n  - { match: {}, sinks: [o] }\n",
           "\"http\" and \"grpc\" are");
}
#endif /* LOGAGENT_HAVE_H2 */

/* Checks sink compression: gzip by default, lz4 or none when set. lz4 is
 * allowed only for an OTLP sink over HTTP, because gRPC receivers and
 * Elasticsearch would refuse every request. */
static void test_sink_compression(void)
{
    static const struct {
        const char      *spelled;
        sink_compression want;
    } OK[] = {
        { "", SINK_COMPRESS_DEFAULT },
        { ", compression: gzip", SINK_COMPRESS_GZIP },
        { ", compression: lz4", SINK_COMPRESS_LZ4 },
        { ", compression: none", SINK_COMPRESS_NONE },
    };
    for (size_t i = 0; i < _Countof(OK); i++) {
        char text[256];
        snprintf(text, sizeof(text),
                 "sinks:\n  - { name: o, type: otlp, url: \"http://c:4318\"%s }\n"
                 "routes:\n  - { match: {}, sinks: [o] }\n",
                 OK[i].spelled);
        config *c = load(text);
        CHECK(c != nullptr);
        if (c) {
            CHECK_U64(c->sinks[0].compression, OK[i].want);
            config_free(c);
        }
    }
    reject("sinks:\n  - { name: o, type: otlp, url: \"http://c:4318\", compression: zstd }\n"
           "routes:\n  - { match: {}, sinks: [o] }\n",
           "\"gzip\", \"lz4\" and \"none\" are");
    reject("sinks:\n  - { name: e, type: elasticsearch, url: \"http://es:9200\", compression: lz4 }\n"
           "routes:\n  - { match: {}, sinks: [e] }\n",
           "lz4 is for an otlp sink");
    reject("sinks:\n  - { name: o, type: otlp, url: \"http://c:4317\", transport: grpc, "
           "compression: lz4 }\n"
           "routes:\n  - { match: {}, sinks: [o] }\n",
           "lz4 is for transport http");
}

/* Checks that header names and values are validated when the file is read. A
 * newline in a header splits one request into two. http.c also refuses it
 * when it builds the request, but refusing it here makes `logagent -t` report
 * it before anything is deployed. */
static void test_otlp_header_hygiene(void)
{
    static const char *const HEAD = "sinks:\n"
                                    "  - name: o\n"
                                    "    type: otlp\n"
                                    "    url: \"http://c:4318\"\n"
                                    "    headers:\n";
    static const char *const TAIL = "routes:\n  - { match: {}, sinks: [o] }\n";

    char text[1024];

    snprintf(text, sizeof(text), "%s      \"x-bad\": \"a\\nb\"\n%s", HEAD, TAIL);
    reject(text, "newline");

    snprintf(text, sizeof(text), "%s      \"x-bad\": \"a\\rb\"\n%s", HEAD, TAIL);
    reject(text, "carriage return");

    /* A header name must be a token. A space is not allowed, and neither is
     * a colon, which a parser would read as the end of the name. */
    snprintf(text, sizeof(text), "%s      \"bad name\": v\n%s", HEAD, TAIL);
    reject(text, "header name");

    snprintf(text, sizeof(text), "%s      \"x-bad:\": v\n%s", HEAD, TAIL);
    reject(text, "header name");

    /* RFC 9110 allows a tab in a field value, so it is accepted. */
    snprintf(text, sizeof(text), "%s      x-ok: \"a\\tb\"\n%s", HEAD, TAIL);
    config *c = load(text);
    CHECK(c != nullptr);
    if (c) {
        CHECK_STR(c->sinks[0].headers[0].value, "a\tb");
        config_free(c);
    }

    /* headers must be a map, and each value must be a scalar. */
    reject("sinks:\n  - { name: o, type: otlp, url: \"http://c:4318\", headers: [a, b] }\n"
           "routes:\n  - { match: {}, sinks: [o] }\n",
           "headers must be a map");
    reject("sinks:\n"
           "  - name: o\n    type: otlp\n    url: \"http://c:4318\"\n"
           "    headers:\n      x-nested:\n        a: b\n"
           "routes:\n  - { match: {}, sinks: [o] }\n",
           "must be a value");

    /* The limit is 8 headers. A longer list belongs in a Secret, read
     * through header_file. */
    snprintf(text, sizeof(text),
             "%s      a1: v\n      a2: v\n      a3: v\n      a4: v\n"
             "      a5: v\n      a6: v\n      a7: v\n      a8: v\n      a9: v\n%s",
             HEAD, TAIL);
    reject(text, "at most 8");
}

/* Checks that a reload that changes any OTLP setting replaces the sink. A
 * sink is built once, around a client and a batch, and is never changed while
 * a request is in flight. */
static void test_otlp_reload_rules(void)
{
    static const char *const BASE = "input: { pods_dir: /a }\ncheckpoint: { path: /p }\n"
                                    "sinks:\n"
                                    "  - name: otlp\n"
                                    "    type: otlp\n"
                                    "    url: \"http://c:4318\"\n"
                                    "    body: line\n"
                                    "    header_file: /run/a\n"
                                    "    headers:\n"
                                    "      x-scope-orgid: tenant-a\n"
                                    "    resource_attributes:\n"
                                    "      deployment.environment: prod\n"
                                    "routes:\n  - { match: {}, sinks: [otlp] }\n";

    config *base = load(BASE);
    CHECK(base != nullptr);
    if (!base)
        return;

    const struct {
        const char *what;
        const char *from;
        const char *to;
    } CHANGES[] = {
        { "url", "url: \"http://c:4318\"\n", "url: \"http://d:4318\"\n" },
        { "body", "body: line\n", "body: none\n" },
        { "header_file", "header_file: /run/a\n", "header_file: /run/b\n" },
        { "headers", "x-scope-orgid: tenant-a\n", "x-scope-orgid: tenant-b\n" },
        { "resource_attributes", "deployment.environment: prod\n",
          "deployment.environment: staging\n" },
    };

    for (size_t i = 0; i < _Countof(CHANGES); i++) {
        char text[1024];
        str_copy(text, sizeof(text), BASE);
        char *at = strstr(text, CHANGES[i].from);
        CHECK(at != nullptr);
        if (!at)
            continue;
        char tail[1024];
        str_copy(tail, sizeof(tail), at + strlen(CHANGES[i].from));
        snprintf(at, sizeof(text) - (size_t)(at - text), "%s%s", CHANGES[i].to, tail);

        config *next = load(text);
        CHECK(next != nullptr);
        if (!next)
            continue;
        CHECK_SINK_CHANGE(base, next, CHANGES[i].what);
        config_free(next);
    }

    /* An unchanged file keeps the sink. This shows that the replacements
     * above come from the changes, not from the sink type. */
    config *identical = load(BASE);
    CHECK(identical != nullptr);
    if (identical) {
        CHECK_SINK_CHANGE(base, identical, nullptr);
        config_free(identical);
    }
    config_free(base);
}

/* Checks text_hash and text_len, which record the text a configuration was
 * parsed from. The same text gives the same pair, and a different text a
 * different pair. The built-in defaults have 0 and 0. */
static void test_a_configuration_knows_its_text(void)
{
    static const char TEXT[] = "input:\n  start_position: end\n";
    config           *a      = config_parse(TEXT, sizeof(TEXT) - 1, g_err, sizeof(g_err));
    config           *b      = config_parse(TEXT, sizeof(TEXT) - 1, g_err, sizeof(g_err));
    config           *c      = config_parse(TEXT, sizeof(TEXT) - 2, g_err, sizeof(g_err));
    config           *d      = config_defaults();
    CHECK(a && b && c && d);
    if (a && b && c && d) {
        CHECK_U64(a->text_hash, fnv1a64(TEXT, sizeof(TEXT) - 1));
        CHECK_U64(a->text_len, sizeof(TEXT) - 1);
        CHECK_U64(b->text_hash, a->text_hash);
        CHECK(c->text_hash != a->text_hash);
        CHECK_U64(c->text_len, sizeof(TEXT) - 2);
        CHECK_U64(d->text_hash, 0);
        CHECK_U64(d->text_len, 0);
    }
    config_free(a);
    config_free(b);
    config_free(c);
    config_free(d);
}

void suite_config(void)
{
    test_run("config/a-control-plane-source-needs-an-endpoint",
             test_a_control_plane_source_needs_an_endpoint);
    test_run("config/defaults", test_defaults);
    test_run("config/a-configuration-knows-its-text", test_a_configuration_knows_its_text);
    test_run("config/max-pods-said-as-its-default-reloads",
             test_max_pods_said_as_its_default_reloads);
    test_run("config/message-condition-binding", test_message_condition_binding);
    test_run("config/empty-document", test_empty_document);
    test_run("config/reload-refuses-blanks", test_reload_refuses_blanks);
    test_run("config/partial-override", test_partial_override);
    test_run("config/sinks-and-routes", test_sinks_and_routes);
    test_run("config/buffer-seeds-default-sink", test_buffer_seeds_default_sink);
    test_run("config/filters", test_filters);
    test_run("config/multiline", test_multiline);
    test_run("config/parse-json", test_json_parse_section);
    test_run("config/unknown-keys", test_unknown_keys);
    test_run("config/type-errors", test_type_errors);
    test_run("config/range-checks", test_range_checks);
    test_run("config/read-interval", test_read_interval);
    test_run("config/batches-in-flight", test_batches_in_flight);
    test_run("config/inflight-follows-the-sinks", test_inflight_follows_the_sinks);
    test_run("config/queue-follows-the-batch", test_queue_follows_the_batch);
    test_run("config/sink-and-route-errors", test_sink_and_route_errors);
    test_run("config/loki-sink", test_loki_sink);
    test_run("config/url-credentials", test_url_credentials);
    test_run("config/text-parsing", test_text_parsing_section);
    test_run("config/auto-yields-to-rules", test_auto_yields_to_configured_rules);
    test_run("config/text-rules-honor-labels", test_text_rules_honor_labels);
    test_run("config/loki-label-fields", test_loki_label_fields);
    test_run("config/static-labels", test_static_labels);
    test_run("config/enrich-fields", test_enrich_fields);
    test_run("config/settings-that-cannot-do-what-they-say",
             test_settings_that_cannot_do_what_they_say);
    test_run("config/namespace-labels", test_namespace_labels);
    test_run("config/loki-tenant-from", test_loki_tenant_from);
    test_run("config/cloud-logging-sink", test_cloud_logging_sink);
    test_run("config/elasticsearch-sink", test_elasticsearch_sink);
    test_run("config/elasticsearch-reload-rules", test_elasticsearch_reload_rules);
#if LOGAGENT_HAVE_H2
    test_run("config/otlp-sink", test_otlp_sink);
#endif
    test_run("config/otlp-header-hygiene", test_otlp_header_hygiene);
    test_run("config/sink-compression", test_sink_compression);
    test_run("config/otlp-reload-rules", test_otlp_reload_rules);
    test_run("config/telemetry-instructions", test_telemetry_instructions);
    test_run("config/scope-errors", test_scope_errors);
    test_run("config/multiline-pattern-errors", test_multiline_pattern_errors);
    test_run("config/workload-labels", test_workload_labels);
    test_run("config/reload-rules", test_reload_rules);
    test_run("config/sink-same-sees-every-setting", test_sink_same_sees_every_setting);
    test_run("config/documented-example", test_documented_example);
    test_run("config/empty-sink-annotation", test_empty_sink_annotation);
    test_run("config/duplicate-label-names", test_duplicate_label_names);
    test_run("config/reload-refuses-kubernetes", test_reload_refuses_kubernetes);
#if LOGAGENT_HAVE_TLS
    test_run("config/gcp-label-fields", test_gcp_label_fields);
#else
    test_run("config/no-tls", test_no_tls);
#endif
#if !LOGAGENT_HAVE_H2
    test_run("config/grpc-needs-http2", test_grpc_needs_http2);
#endif
#if LOGAGENT_HAVE_H2 && LOGAGENT_HAVE_TLS
    test_run("config/gcp-transport", test_gcp_transport);
    test_run("config/reload-remakes-for-transport", test_reload_remakes_for_transport);
#endif
    test_run("config/reload-remakes-for-max-push-bytes",
             test_reload_remakes_for_max_push_bytes);
    test_run("config/redact-section", test_redact_section);
    test_run("config/redact-errors", test_redact_errors);
    test_run("config/redact-reload-is-live", test_redact_reload_is_live);
    test_run("config/settings-the-runtime-cannot-honour", test_settings_the_runtime_cannot_honour);
}
