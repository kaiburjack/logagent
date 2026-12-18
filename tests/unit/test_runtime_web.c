#include <stdlib.h>
#include <unistd.h>

#include "parse_debug.h"
#include "suites.h"
#include "test.h"

#define CRI "2026-01-01T00:00:01Z stdout F "
#define LOCAL "time_ns=1767225601000000000"
#define UTC "time_ns=1767225600000000000"

// Run the documented file through the same selectors, joining and JSON
// precedence as --trace-parse. Match complete emissions in source order.
static void replay(const config *cfg, const char *container, const char *cri,
                   const char *const *expected, size_t count)
{
    char path[] = "/tmp/logagent-runtime-web-XXXXXX";
    int fd = mkstemp(path);
    CHECK(fd >= 0);
    if (fd < 0)
        return;
    CHECK(write(fd, cri, strlen(cri)) == (ssize_t)strlen(cri));
    close(fd);
    char identity[128];
    snprintf(identity, sizeof(identity), "/var/log/pods/demo_orders_uid/%s/0.log", container);
    char *text = nullptr;
    size_t bytes = 0;
    FILE *out = open_memstream(&text, &bytes);
    CHECK(out);
    if (out) {
        CHECK(parse_trace(cfg, path, identity, out));
        CHECK(fclose(out) == 0);
        const char *p = text;
        for (size_t i = 0; i < count; i++) {
            const char *line = strstr(p, "  emit ");
            const char *end = line ? strchr(line, '\n') : nullptr;
            const char *hit = line ? strstr(line, expected[i]) : nullptr;
            test_checks++;
            if (!hit || !end || hit >= end) {
                test_failf(__FILE__, __LINE__, "%s event %zu expected %s in\n%s",
                           container, i, expected[i], text);
                break;
            }
            p = end + 1;
        }
        CHECK(!strstr(p, "  emit "));
        free(text);
    }
    unlink(path);
}

static void test_runtime_web(void)
{
    static const unsigned char yaml[] = {
#embed "../../examples/runtime-web.yaml" suffix(, 0)
    };
    char err[CONFIG_ERROR_MAX] = "";
    config *cfg = config_parse((const char *)yaml, sizeof(yaml) - 1, err, sizeof(err));
    if (!cfg) {
        test_failf(__FILE__, __LINE__, "examples/runtime-web.yaml: %s", err);
        return;
    }
    static const char *const python[] = {
        "level=WARNING matched=1 truncated=0 message=\"retry: 2\" \"logger\"=\"orders.api\"",
        "time_ns=1767225600123000000 level=INFO matched=1 truncated=0 message=\"paid\" \"module\"=\"app\" \"function\"=\"buy\" \"line\"=\"42\"",
        LOCAL " level=ERROR matched=1 truncated=0 message=\"declined\" \"module\"=\"app\" \"function\"=\"buy\" \"line\"=\"43\" \"local_time\"=\"2026-01-01 00:00:00.200\"",
        "level=INFO matched=1 truncated=0 message=\"created\" \"order\"=\"73\"",
        "matched=0 truncated=0 message=\"OTHER:app:unrecognized\"",
    };
    replay(cfg, "python",
           CRI "WARNING:orders.api:retry: 2\n"
           CRI "2026-01-01 01:00:00.123 +01:00 | SUCCESS  | app:buy:42 - paid\n"
           CRI "2026-01-01 00:00:00.200 | ERROR    | app:buy:43 - declined\n"
           CRI "{\"event\":\"created\",\"level\":\"info\",\"order\":73}\n"
           CRI "OTHER:app:unrecognized\n", python, _Countof(python));

    static const char *const node[] = {
        "time_ns=1767225600123000000 level=INFO matched=1 truncated=0 message=\"paid\" \"pid\"=\"15\"",
        "level=ERROR matched=1 truncated=0 message=\"declined\"",
        "level=WARNING matched=1 truncated=0 message=\"cache miss\"",
        "matched=0 truncated=0 message=\"ready for requests\"",
        "message=\"Error: offline\\n    at send (api.js:7:2)\"",
    };
    replay(cfg, "node",
           CRI "{\"level\":30,\"time\":1767225600123,\"pid\":15,\"msg\":\"paid\"}\n"
           CRI "{\"level\":\"error\",\"message\":\"declined\"}\n"
           CRI "warn: cache miss\n"
           CRI "ready for requests\n"
           CRI "Error: offline\n"
           CRI "    at send (api.js:7:2)\n", node, _Countof(node));

    static const char *const ruby[] = {
        LOCAL " level=INFO matched=1 truncated=0 message=\"paid\" \"pid\"=\"31\" \"program\"=\"Main\"",
        UTC " level=INFO matched=1 truncated=0 message=\"Started GET \\\"/cart\\\" for ::1 at 2026-01-01 01:00:00 +0100\" \"method\"=\"GET\" \"path\"=\"/cart\" \"client\"=\"::1\"",
        "matched=0 truncated=0 message=\"Started GET \\\"/cart\\\" for invalid at 2026-01-01 01:00:00 +0100\"",
    };
    replay(cfg, "ruby",
           CRI "I, [2026-01-01T00:00:00.123456 #31]  INFO -- Main: paid\n"
           CRI "Started GET \"/cart\" for ::1 at 2026-01-01 01:00:00 +0100\n"
           CRI "Started GET \"/cart\" for invalid at 2026-01-01 01:00:00 +0100\n",
           ruby, _Countof(ruby));

    static const char *const php[] = {
        UTC " level=ERROR matched=1 truncated=0 message=\"declined [] []\" \"channel\"=\"shop.api\"",
        LOCAL " level=WARNING matched=1 truncated=0 message=\"retry\" \"channel\"=\"production\" \"local_time\"=\"2026-01-01 00:00:00\"",
        "matched=0 truncated=0 message=\"[2026-01-01 00:00:00] shop.UNKNOWN: raw\"",
    };
    replay(cfg, "php",
           CRI "[2026-01-01T01:00:00+01:00] shop.api.ERROR: declined [] []\n"
           CRI "[2026-01-01 00:00:00] production.WARNING: retry\n"
           CRI "[2026-01-01 00:00:00] shop.UNKNOWN: raw\n", php, _Countof(php));
    config_free(cfg);
}

void suite_runtime_web(void)
{
    test_run("runtime_web/trace", test_runtime_web);
}
