#include "config.h"
#include "pattern.h"
#include "suites.h"
#include "test.h"

static const unsigned char example[] = {
#embed "../../examples/runtime-infra.yaml" suffix(, 0)
};

static config *load_example(void)
{
    char err[CONFIG_ERROR_MAX];
    config *c = config_parse((const char *)example, sizeof(example) - 1, err, sizeof(err));
    if (!c)
        test_failf(__FILE__, __LINE__, "runtime-infra.yaml: %s", err);
    return c;
}

static parsed_line parse_sample(config *c, arena *a, const char *container, const char *line)
{
    char name[64];
    snprintf(name, sizeof(name), "%s", container);
    pod_identity id = { .container = name };
    const text_override *rule = config_text_match(c, &id, nullptr);
    CHECK(rule);
    arena_reset(a);
    parsed_line out = { .msg = line, .msg_len = strlen(line) };
    if (rule && rule->program) {
        pat_context ctx = { .raw = line, .len = strlen(line), .scratch = a, .json = &c->json };
        uint16_t hint = 0;
        (void)format_run(rule->program, &ctx, &out, &hint);
    } else if (rule) {
        (void)text_parse(rule->mode, a, &c->json, line, strlen(line), &out);
    }
    return out;
}

static void check_field(const parsed_line *out, const char *key, const char *want)
{
    for (uint32_t i = 0; i < out->field_count; i++) {
        const log_field *f = &out->fields[i];
        if (f->key_len != strlen(key) || memcmp(f->key, key, f->key_len))
            continue;
        CHECK(want);
        if (want)
            CHECK_MEM(f->val, f->val_len, want);
        return;
    }
    if (want)
        test_failf(__FILE__, __LINE__, "missing field %s", key);
}

#define APACHE "192.0.2.4 ident alice [18/Dec/2026:09:10:11 +0130] "
#define TIME "2026-12-18T07:40:11Z"

static void test_custom_formats(void)
{
    config *c = load_example();
    if (!c)
        return;
    arena a;
    arena_init(&a, 4096);
    static const char access[] = APACHE "\"GET /cart?q=a HTTP/1.1\" 503 19 \"-\" \"Example Bot/1.0\"\r";
    parsed_line out = parse_sample(c, &a, "httpd", access);
    CHECK(out.matched && out.severity == LOG_SEV_ERROR && out.has_ts);
    uint64_t ns;
    CHECK(rfc3339_parse(TIME, strlen(TIME), &ns));
    CHECK_U64(out.ts_ns, ns);
    CHECK_MEM(out.msg, out.msg_len, access);
    check_field(&out, "remote_addr", "192.0.2.4");
    check_field(&out, "ident", "ident");
    check_field(&out, "user", "alice");
    check_field(&out, "method", "GET");
    check_field(&out, "path", "/cart?q=a");
    check_field(&out, "protocol", "HTTP/1.1");
    check_field(&out, "response_code", "503");
    check_field(&out, "bytes", "19");
    check_field(&out, "referer", nullptr);
    check_field(&out, "user_agent", "Example Bot/1.0");
    out = parse_sample(c, &a, "apache", APACHE "\"-\" 400 -");
    CHECK(out.matched && out.severity == LOG_SEV_WARN);
    check_field(&out, "method", nullptr);
    check_field(&out, "bytes", nullptr);
    out = parse_sample(c, &a, "apache", APACHE "\"HEAD /health HTTP/2\" 204 -");
    CHECK(out.matched && out.severity == LOG_SEV_INFO);
    check_field(&out, "path", "/health");
    out = parse_sample(c, &a, "syslog",
        "<165>1 " TIME " router agent 123 E42 [meta@32473 job=\"live run\"] complete");
    CHECK(out.matched && out.severity == LOG_SEV_NOTICE && out.has_ts);
    CHECK_U64(out.ts_ns, ns);
    CHECK_MEM(out.msg, out.msg_len, "complete");
    check_field(&out, "priority", "165");
    check_field(&out, "host", "router");
    check_field(&out, "app", "agent");
    check_field(&out, "procid", "123");
    check_field(&out, "msgid", "E42");
    check_field(&out, "structured_data", "meta@32473 job=\"live run\"");
    out = parse_sample(c, &a, "syslog", "<11>1 - - - - - - disk full");
    CHECK(out.matched && !out.has_ts && out.severity == LOG_SEV_ERROR);
    CHECK_MEM(out.msg, out.msg_len, "disk full");
    CHECK_U64(out.field_count, 1);
    out = parse_sample(c, &a, "syslog", "<34>Oct  7 11:22:33 host sshd[84]: refused");
    CHECK(out.matched && !out.has_ts && out.severity == LOG_SEV_FATAL);
    CHECK_MEM(out.msg, out.msg_len, "refused");
    check_field(&out, "day", "7");
    check_field(&out, "clock", "11:22:33");
    check_field(&out, "pid", "84");
    out = parse_sample(c, &a, "syslog", "Dec 18 03:04:05 host app: ready");
    CHECK(out.matched && !out.has_ts && out.severity == LOG_SEV_UNKNOWN);
    CHECK_MEM(out.msg, out.msg_len, "ready");
    check_field(&out, "priority", nullptr);
    static const char *const invalid[] = {
        "<192>1 - host app 42 - - rejected", "<03>Dec 18 03:04:05 host app: invalid",
        "<8>1 - host app 42 - [unterminated", "<8>1 - host app 42 - [a][b] complex",
        "Dec 32 12:00:00 host app: invalid", "Dec 18 25:00:00 host app: invalid",
        "<24>2 - host app 42 - - unsupported",
    };
    for (unsigned i = 0; i < _Countof(invalid); i++) {
        out = parse_sample(c, &a, "syslog", invalid[i]);
        CHECK(!out.matched && !out.field_count && !out.has_ts);
    }
    CHECK(!parse_sample(c, &a, "httpd", APACHE "\"GET / HTTP/2\" 200 3 \"x\"").matched);
    CHECK(!parse_sample(c, &a, "httpd", APACHE "\"GET / HTTP/2\" 601 3").matched);
    arena_free(&a);
    config_free(c);
}

static void test_native_formats(void)
{
    static const struct {
        const char *container, *line, *key, *value;
        log_severity level;
    } cases[] = {
        { "nginx", "192.0.2.1 - - [18/Dec/2026:09:10:11 +0000] \"GET / HTTP/1.1\" "
                   "404 30 \"-\" \"check/1\"", "response_code", "404", LOG_SEV_WARN },
        { "envoy", "[" TIME "] \"GET /health HTTP/2\" 503 UF 0 11 3 2 \"-\" \"test/1\" "
                   "\"req-id\" \"proxy\" \"192.0.2.1:8080\"", "bytes_sent", "11", LOG_SEV_ERROR },
        { "istio-proxy", "[" TIME "] \"GET /orders HTTP/1.1\" 418 - via_upstream - \"-\" "
                         "0 35 2 1 \"-\" \"curl\" \"r1\" \"orders\" \"192.0.2.1:80\" "
                         "outbound|80||orders", "upstream_cluster", "outbound|80||orders", LOG_SEV_WARN },
        { "istio-proxy", "level=info method=GET path=\"/api/v2\" response_code=200",
          "path", "/api/v2", LOG_SEV_INFO },
        { "haproxy", "192.0.2.1:321 [18/Dec/2026:09:10:11.321] fe api/s1 0/0/1/1/2 "
                     "502 15 - - ---- 1/1/1/1/0 0/0 \"GET / HTTP/1.1\"", "backend", "api", LOG_SEV_ERROR },
        { "postgres", "2026-12-18 07:40:11.321 UTC [17] ERROR:  bad key",
          "pid", "17", LOG_SEV_ERROR },
        { "kube-apiserver", "E1218 07:40:11.321456       1 auth.go:12] \"failed\" err=denied",
          "err", "denied", LOG_SEV_ERROR },
        { "redis", "1:M 18 Dec 2026 07:40:11.321 * Listening", nullptr, "Listening", LOG_SEV_NOTICE },
    };
    config *c = load_example();
    if (!c)
        return;
    arena a;
    arena_init(&a, 4096);
    for (unsigned i = 0; i < _Countof(cases); i++) {
        parsed_line out = parse_sample(c, &a, cases[i].container, cases[i].line);
        CHECK(out.matched && out.severity == cases[i].level);
        if (cases[i].key)
            check_field(&out, cases[i].key, cases[i].value);
        else
            CHECK_MEM(out.msg, out.msg_len, cases[i].value);
    }
    arena_free(&a);
    config_free(c);
}

void suite_runtime_infra(void)
{
    test_run("runtime-infra/custom-formats", test_custom_formats);
    test_run("runtime-infra/native-formats", test_native_formats);
}
