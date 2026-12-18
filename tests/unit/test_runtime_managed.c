#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#include "config.h"
#include "parse_debug.h"
#include "suites.h"
#include "test.h"

static const unsigned char managed[] = {
#embed "../../examples/runtime-managed.yaml" suffix(, 0)
};

#define CRI "2026-12-18T14:31:06Z stdout F "

// Exercise the published selectors and the actual tailer, including EOF.
static char *replay(const char *container, const char *input, unsigned expected)
{
    char err[CONFIG_ERROR_MAX];
    config *cfg = config_parse((const char *)managed, sizeof(managed) - 1, err, sizeof(err));
    if (!cfg) {
        test_failf(__FILE__, __LINE__, "managed example: %s", err);
        return nullptr;
    }
    char path[] = "/tmp/logagent-managed-XXXXXX";
    int fd = mkstemp(path);
    CHECK(fd >= 0);
    char *result = nullptr;
    if (fd >= 0) {
        CHECK(write(fd, input, strlen(input)) == (ssize_t)strlen(input));
        close(fd);
        char identity[128];
        snprintf(identity, sizeof(identity), "/var/log/pods/test_demo_uid/%s/0.log", container);
        size_t len = 0;
        FILE *out = open_memstream(&result, &len);
        CHECK(out != nullptr);
        if (out) {
            CHECK(parse_trace(cfg, path, identity, out));
            CHECK(fclose(out) == 0);
        }
        unlink(path);
    }
    config_free(cfg);
    if (result) {
        unsigned emitted = 0;
        for (const char *p = result; (p = strstr(p, "  emit stream=")); p++)
            emitted++;
        CHECK_U64(emitted, expected);
    }
    return result;
}

static void test_jvm(void)
{
    char *s = replay("jvm",
        CRI "12:34:56.789 [main] INFO  shop.Api - ready\n"
        CRI "12:34:57.001 [worker-2] ERROR shop.Api -- failed\n"
        CRI "java.lang.IllegalStateException: closed\n"
        CRI "\tat shop.Api.read(Api.kt:7)\n"
        CRI "Caused by: java.io.IOException: disk\n"
        CRI "12:34:58,123 [pool] WARN  svc.Cart$ -user=\"a\"- retry\n"
        CRI "2026-12-18T14:31:07Z  INFO 42 --- [store] [       main] s.App  : started\n", 4);
    if (!s)
        return;
    CHECK(strstr(s, "message=\"ready\" \"thread\"=\"main\" \"logger\"=\"shop.Api\""));
    CHECK(strstr(s, "lines=4 ") && strstr(s, "level=ERROR matched=1"));
    CHECK(strstr(s, "message=\"failed\\njava.lang.IllegalStateException: closed\\n"
                    "\\tat shop.Api.read(Api.kt:7)\\nCaused by: java.io.IOException: disk\""));
    CHECK(strstr(s, "level=WARNING matched=1") && strstr(s, "\"logger\"=\"svc.Cart$\""));
    CHECK(strstr(s, "\"context\"=\"user=\\\"a\\\"\""));
    CHECK(strstr(s, "time_ns=1797604267000000000 level=INFO matched=1"));
    CHECK(strstr(s, "message=\"started\" \"pid\"=\"42\" \"application\"=\"store\" "
                    "\"thread\"=\"main\" \"logger\"=\"s.App\""));
    free(s);
}

static void test_jul(void)
{
    char *s = replay("jul",
        CRI "Dec 18, 2026 2:31:08 PM com.shop.Api read\n"
        CRI "SEVERE: bad key\n"
        CRI "java.lang.Exception: details\n"
        CRI "\tat Main.main(Main.java:7)\n"
        CRI "Dec 18, 2026 2:31:09 PM Main main\r\n"
        CRI "INFO: ready\r\n"
        CRI "Dec 18, 2026 2:31:10 PM Main main\n", 3);
    if (!s)
        return;
    CHECK(strstr(s, "lines=4 ") && strstr(s, "level=ERROR matched=1"));
    CHECK(strstr(s, "message=\"bad key\\njava.lang.Exception: details\\n"
                    "\\tat Main.main(Main.java:7)\" \"source\"=\"com.shop.Api read\""));
    CHECK(strstr(s, "level=INFO matched=1 truncated=0 message=\"ready\" \"source\"=\"Main main\""));
    CHECK(strstr(s, "matched=0 truncated=0 message=\"Dec 18, 2026 2:31:10 PM Main main\""));
    free(s);
}

static void test_dotnet(void)
{
    char *s = replay("dotnet",
        CRI "fail: Shop.Api[503]\n"
        CRI "      failed\n"
        CRI "      System.Exception: details\n"
        CRI "         at Shop.Read()\n"
        CRI "warn: Shop.Api[5] retry\n"
        CRI "14:31:09 info: Shop.Api[7]\n"
        CRI "      {\"ready\":true}\n"
        CRI "{\"LogLevel\":\"Information\",\"EventId\":8,\"Category\":\"Host\","
            "\"Message\":\"ready\",\"State\":{\"Key\":\"x\"}}\n"
        CRI "crit: Worker[1] offline\n"
        CRI "unrelated\n", 6);
    if (!s)
        return;
    CHECK(strstr(s, "lines=4 ") && strstr(s, "level=ERROR matched=1"));
    CHECK(strstr(s, "message=\"failed\\n      System.Exception: details\\n         at Shop.Read()\" "
                    "\"category\"=\"Shop.Api\" \"event_id\"=\"503\""));
    CHECK(strstr(s, "level=WARNING matched=1 truncated=0 message=\"retry\""));
    CHECK(strstr(s, "message=\"{\\\"ready\\\":true}\" \"category\"=\"Shop.Api\" \"event_id\"=\"7\""));
    CHECK(strstr(s, "level=INFO matched=1 truncated=0 message=\"ready\" \"EventId\"=\"8\""));
    CHECK(strstr(s, "\"State\"=\"{\\\"Key\\\":\\\"x\\\"}\""));
    CHECK(strstr(s, "level=CRITICAL matched=1 truncated=0 message=\"offline\""));
    CHECK(strstr(s, "matched=0 truncated=0 message=\"unrelated\""));
    free(s);
}

static void test_serilog(void)
{
    char *s = replay("serilog",
        CRI "[14:31:08 ERR] request failed\n"
        CRI "System.TimeoutException: timeout\n"
        CRI "   at Shop.Get()\n"
        CRI "[14:31:09 INF] ready\n"
        CRI "{\"@t\":\"2026-12-18T14:31:07.0000000Z\",\"@m\":\"done\",\"TaskId\":17}\n"
        CRI "{\"@mt\":\"bad {Id}\",\"Id\":3,\"@l\":\"Error\",\"@x\":\"System.Exception\"}\n"
        CRI "[14:31:10 VRB] detail\n", 5);
    if (!s)
        return;
    CHECK(strstr(s, "lines=3 ") && strstr(s, "level=ERROR matched=1"));
    CHECK(strstr(s, "message=\"request failed\\nSystem.TimeoutException: timeout\\n   at Shop.Get()\""));
    CHECK(strstr(s, "level=INFO matched=1 truncated=0 message=\"ready\""));
    CHECK(strstr(s, "time_ns=1797604267000000000 level=INFO matched=1 truncated=0 "
                    "message=\"done\" \"TaskId\"=\"17\""));
    CHECK(strstr(s, "level=ERROR matched=1 truncated=0 message=\"bad {Id}\" "
                    "\"Id\"=\"3\" \"@x\"=\"System.Exception\""));
    CHECK(strstr(s, "level=TRACE matched=1 truncated=0 message=\"detail\""));
    free(s);
}

void suite_runtime_managed(void)
{
    test_run("runtime-managed/jvm", test_jvm);
    test_run("runtime-managed/jul", test_jul);
    test_run("runtime-managed/dotnet", test_dotnet);
    test_run("runtime-managed/serilog", test_serilog);
}
