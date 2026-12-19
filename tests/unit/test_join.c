#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "checkpoint.h"
#include "config.h"
#include "join.h"
#include "suites.h"
#include "test.h"

#define TS "2026-12-18T14:31:06Z"
#define OUT TS " stdout F "
#define ERR TS " stderr F "
#define LIB "parse:\n  library:\n    version: 1\n"
#define PROGRAM LIB "    joins:\n      test:\n"
#define USE "  multiline: { use: test }\n"

typedef struct {
    tailer t;
    source *src;
    const multiline_rule *rule;
    bool track;
    int refuse;
    unsigned n;
    struct {
        char msg[512];
        uint32_t lines;
        uint64_t safe;
        bool reassembled;
        bool captures;
        unsigned pairs;
        log_stream stream;
    } events[32];
} fixture;

static config *parse(const char *text)
{
    char err[CONFIG_ERROR_MAX];
    config *c = config_parse(text, strlen(text), err, sizeof(err));
    if (!c)
        test_failf(__FILE__, __LINE__, "config: %s\n%s", err, text);
    return c;
}

static const multiline_rule *current(void *ud, source *src)
{
    (void)src;
    return ((fixture *)ud)->rule;
}

static bool collect(void *ud, const entry *e)
{
    fixture *f = ud;
    if ((int)f->n == f->refuse) {
        f->refuse = -1;
        return false;
    }
    if (f->n >= _Countof(f->events))
        return false;
    if (f->track) {
        uint64_t seq;
        if (!source_track(e->src, e->safe_end, &seq))
            return false;
    } else {
        source_settle_dropped(e->src, e->safe_end);
    }
    unsigned at = f->n++;
    size_t n = LA_MIN(sizeof(f->events[at].msg) - 1, e->msg_len);
    memcpy(f->events[at].msg, e->msg, n);
    f->events[at].msg[n] = '\0';
    f->events[at].lines = e->line_count;
    f->events[at].safe = e->safe_end;
    f->events[at].reassembled = e->reassembled;
    f->events[at].stream = e->stream;
    f->events[at].captures =
        e->captures && e->captures->raw == e->msg && e->captures->len == e->msg_len;
    if (e->pairs) {
        CHECK(e->pairs->line == e->msg && e->pairs->len == e->msg_len);
        f->events[at].pairs = e->pairs->count;
    }
    return true;
}

static void setup(fixture *f, const multiline_rule *rule)
{
    *f = (fixture){ .refuse = -1, .rule = rule };
    CHECK(tailer_init(&f->t, 4096, 2048, 4096, collect, f));
    tailer_set_multiline(&f->t, current, f);
    char path[] = "/tmp/logagent-join-XXXXXX";
    int fd = mkstemp(path);
    CHECK(fd >= 0);
    unlink(path);
    f->src = source_new("/var/log/pods/default_pod_uid/app/0.log", 101, 202, 64);
    CHECK(f->src != nullptr);
    f->src->fd = fd;
    f->src->birth_ns = 303;
}

static void cleanup(fixture *f)
{
    source_release(f->src);
    tailer_free(&f->t);
}

static bool feed(fixture *f, const char *input)
{
    if (*input)
        CHECK(write(f->src->fd, input, strlen(input)) == (ssize_t)strlen(input));
    bool blocked;
    do {
        size_t n = tailer_pump(&f->t, f->src, 4096, &blocked);
        if (!n || blocked)
            break;
    } while (true);
    return !blocked;
}

#define REPORT LIB \
    "    patterns:\n" \
    "      begin: { scan: [{ literal: 'BEGIN REPORT' }] }\n" \
    "      finish: { scan: [{ literal: 'END REPORT' }] }\n" \
    "    joins:\n" \
    "      test:\n" \
    "        rules:\n" \
    "          - { pattern: begin, action: start, next: report }\n" \
    "          - { pattern: finish, when: 'state = report', action: end }\n" \
    "          - { when: 'state = report', action: append }\n" \
    "        fallback: single\n"

static void test_reports(void)
{
    config *c = parse(REPORT USE);
    if (!c)
        return;
    fixture f;
    setup(&f, &c->multiline.dflt);
    const char *input =
        OUT "END REPORT\n"
        TS " stdout P BEGIN \n" OUT "REPORT\r\n"
        OUT "{\"value\": 5}\n"
        OUT "END REPORT\r\n"
        OUT "BEGIN REPORT\n" OUT "interrupted\n"
        OUT "BEGIN REPORT\n" ERR "END REPORT\n";
    f.refuse = 1;
    CHECK(!feed(&f, input));
    CHECK_U64(f.n, 1);
    CHECK(f.src->join_active && f.src->join_lines == 2);
    CHECK_U64(f.src->safe_offset, strlen(OUT "END REPORT\n"));
    CHECK(feed(&f, ""));
    CHECK_U64(f.n, 5);
    CHECK_STR(f.events[0].msg, "END REPORT");
    CHECK_STR(f.events[1].msg, "BEGIN REPORT\r\n{\"value\": 5}\nEND REPORT\r");
    CHECK(f.events[1].reassembled);
    CHECK_U64(f.events[1].lines, 3);
    CHECK_STR(f.events[2].msg, "BEGIN REPORT\ninterrupted");
    CHECK_STR(f.events[3].msg, "BEGIN REPORT");
    CHECK_STR(f.events[4].msg, "END REPORT");
    CHECK(f.events[4].stream == LOG_STREAM_STDERR);
    CHECK_U64(f.src->safe_offset, strlen(input));
    CHECK(!f.src->join_active);
    cleanup(&f);
    config_free(c);
}

static void test_cut_and_timeout_reset_state(void)
{
    config *c = parse(REPORT USE);
    if (!c)
        return;
    multiline_rule rule = c->multiline.dflt;
    rule.max_bytes = 16;
    fixture f;
    setup(&f, &rule);
    CHECK(feed(&f, OUT "BEGIN REPORT\n" OUT "ok\n" OUT "END REPORT\n" OUT "orphan\n"));
    CHECK_U64(f.n, 3);
    CHECK_STR(f.events[0].msg, "BEGIN REPORT\nok");
    CHECK_STR(f.events[1].msg, "END REPORT");
    CHECK_STR(f.events[2].msg, "orphan");
    rule.max_lines = 2;
    CHECK(feed(&f, OUT "BEGIN REPORT\n" OUT "ok\n" OUT "orphan\n"));
    CHECK_U64(f.n, 5);
    CHECK_STR(f.events[4].msg, "orphan");
    CHECK(feed(&f, OUT "BEGIN REPORT\n"));
    CHECK(!tailer_flush_expired(&f.t, f.src, UINT64_MAX));
    CHECK(!f.src->join_active);
    CHECK(feed(&f, OUT "orphan\n"));
    CHECK_U64(f.n, 7);
    CHECK_STR(f.events[6].msg, "orphan");
    cleanup(&f);
    config_free(c);
}

static void test_full_header_retry(void)
{
    config *c = parse(PROGRAM
        "        rules:\n"
        "          - { when: 'raw = HEADER', action: start }\n"
        "          - { when: open, action: append }\n"
        "        fallback: single\n" USE);
    if (!c)
        return;
    multiline_rule rule = c->multiline.dflt;
    rule.max_bytes = 6;
    const char *input = OUT "HEADER\n" OUT "a\n" OUT "b\n";
    for (int refuse = -1; refuse <= 0; refuse++) {
        fixture f;
        setup(&f, &rule);
        f.refuse = refuse;
        CHECK(feed(&f, input));
        CHECK(tailer_flush_eof(&f.t, f.src));
        CHECK_U64(f.n, 3);
        CHECK_STR(f.events[0].msg, "HEADER");
        CHECK_STR(f.events[1].msg, "a");
        CHECK_STR(f.events[2].msg, "b");
        CHECK_U64(f.src->safe_offset, strlen(input));
        cleanup(&f);
    }
    config_free(c);
}

static void test_auto_single_after_dump_retry(void)
{
    config *c = parse("parse:\n  multiline: { use: builtin.auto }\n");
    if (!c)
        return;
    static const char *const singles[] = {
        "method=GET path=/health response_code=200",
        "10.0.0.5 - - [10/Oct/2000:13:55:36 -0700] \"GET /index HTTP/1.1\" 200 7",
    };
    for (unsigned named = 0; named < 2; named++) {
        multiline_rule rule = named ? c->multiline.dflt : multiline_rule_defaults();
        if (!named)
            rule.mode = ML_AUTO;
        for (size_t i = 0; i < _Countof(singles); i++) {
            fixture f;
            setup(&f, &rule);
            // A klog process temporarily uses Go dump boundaries. The
            // receiver accepts the panic and then refuses the access line.
            const char *before = OUT "I0101 13:15:36.123456       1 server.go:77] \"done\"\n"
                                 OUT "panic: timeout\n";
            CHECK(feed(&f, before));
            char input[256];
            snprintf(input, sizeof(input), OUT "%s\n" OUT "  next\n" OUT "  detail\n", singles[i]);
            f.refuse = 2;
            CHECK(!feed(&f, input));
            CHECK_U64(f.n, 2);
            CHECK_U64(f.src->safe_offset, strlen(before));
            f.refuse = 2;
            CHECK(!feed(&f, ""));
            CHECK(feed(&f, ""));
            CHECK(tailer_flush_eof(&f.t, f.src));
            CHECK_U64(f.n, 4);
            CHECK_STR(f.events[2].msg, singles[i]);
            CHECK_STR(f.events[3].msg, "  next\n  detail");
            CHECK_U64(f.src->safe_offset, strlen(before) + strlen(input));
            cleanup(&f);
        }
    }
    config_free(c);
}

static void test_final_fragments_retry_order(void)
{
    config *c = parse("parse:\n  multiline: { use: builtin.go }\n");
    if (!c)
        return;
    for (unsigned named = 0; named < 2; named++) {
        multiline_rule rule = named ? c->multiline.dflt : multiline_rule_defaults();
        if (!named)
            rule.mode = ML_GO;
        for (int refuse = -1; refuse < 3; refuse++) {
            fixture f;
            setup(&f, &rule);
            f.track = true;
            // Finish the open group's stream first even though the other
            // stream began its fragment earlier. A retry may see no group.
            const char *input = OUT "hello\n" TS " stderr P other\n" TS " stdout P {}\n";
            CHECK(feed(&f, input));
            CHECK(f.src->join_active && f.n == 0);
            f.src->finished = true;
            if (refuse >= 0) {
                for (int i = 0; i < 2; i++) {
                    f.refuse = refuse;
                    CHECK(!tailer_flush_eof(&f.t, f.src));
                    CHECK_U64(f.n, (unsigned)refuse);
                    CHECK_U64(f.src->safe_offset, 0);
                }
            }
            CHECK(tailer_flush_eof(&f.t, f.src));
            CHECK_U64(f.n, 3);
            CHECK_STR(f.events[0].msg, "hello");
            CHECK_STR(f.events[1].msg, "{}");
            CHECK_STR(f.events[2].msg, "other");
            CHECK(f.events[1].reassembled && f.events[2].reassembled);
            CHECK_U64(f.events[1].safe, strlen(OUT "hello\n"));
            CHECK(!tailer_has_buffered(f.src));
            uint64_t first = f.src->ring_head;
            source_ack(f.src, first);
            source_ack(f.src, first + 1);
            CHECK_U64(f.src->safe_offset, strlen(OUT "hello\n"));
            source_ack(f.src, first + 2);
            CHECK_U64(f.src->safe_offset, strlen(input));
            cleanup(&f);
        }
    }
    config_free(c);
}

static void test_final_fragments_after_capped_group(void)
{
    multiline_rule rule = multiline_rule_defaults();
    rule.mode = ML_INDENTED;
    rule.max_lines = 1;
    const char *input = TS " stderr P earlier\n" OUT "full\n" TS " stdout P later\n";
    for (int refuse = -1; refuse <= 0; refuse++) {
        fixture f;
        setup(&f, &rule);
        f.refuse = refuse;
        CHECK(feed(&f, input));
        CHECK_U64(f.src->safe_offset, 0);
        f.src->finished = true;
        CHECK(tailer_flush_eof(&f.t, f.src));
        CHECK_U64(f.n, 3);
        CHECK_STR(f.events[0].msg, "full");
        CHECK_STR(f.events[1].msg, "earlier");
        CHECK_STR(f.events[2].msg, "later");
        CHECK_U64(f.src->safe_offset, strlen(input));
        cleanup(&f);
    }
}

static void test_discarded_after_group(void)
{
    multiline_rule rule = multiline_rule_defaults();
    rule.mode = ML_INDENTED;
    const char *input = OUT "header\n" OUT "  detail\n" TS " stderr P \n" TS " stdout P \n";
    for (unsigned expire = 0; expire < 2; expire++) {
        fixture f;
        setup(&f, &rule);
        f.track = true;
        CHECK(feed(&f, input));
        CHECK(f.src->join_active && f.n == 0);
        CHECK_U64(f.src->safe_offset, 0);
        f.refuse = 0;
        CHECK(!tailer_flush_eof(&f.t, f.src));
        CHECK(tailer_flush(&f.t, f.src));
        CHECK_U64(f.src->safe_offset, 0);
        if (expire)
            CHECK(!tailer_flush_expired(&f.t, f.src, UINT64_MAX));
        else
            CHECK(tailer_flush_eof(&f.t, f.src));
        CHECK_U64(f.n, 1);
        CHECK_STR(f.events[0].msg, "header\n  detail");
        CHECK_U64(f.events[0].safe, strlen(OUT "header\n" OUT "  detail\n"));
        CHECK(!tailer_has_buffered(f.src));
        CHECK_U64(f.src->safe_offset, 0);
        source_ack(f.src, f.src->ring_head);
        CHECK_U64(f.src->safe_offset, strlen(input));
        cleanup(&f);
    }
}

static void test_traceback_byte_limit(void)
{
    config *c = parse("parse:\n  multiline: { use: builtin.auto }\n");
    if (!c)
        return;
    const char *header = "Traceback (most recent call last):";
    for (unsigned named = 0; named < 2; named++) {
        multiline_rule rule = named ? c->multiline.dflt : multiline_rule_defaults();
        if (!named)
            rule.mode = ML_AUTO;
        rule.max_bytes = (uint32_t)strlen(header);
        for (int refuse = -1; refuse <= 0; refuse++) {
            fixture f;
            setup(&f, &rule);
            f.refuse = refuse;
            // The traceback filled its group. The next header must be
            // able to select Node even if the first flush had to retry.
            const char *input = OUT "Traceback (most recent call last):\n"
                                OUT "TypeError: bad\n" OUT "  detail\n";
            CHECK(feed(&f, input));
            CHECK(tailer_flush_eof(&f.t, f.src));
            CHECK_U64(f.n, 2);
            CHECK_STR(f.events[0].msg, header);
            CHECK_STR(f.events[1].msg, "TypeError: bad\n  detail");
            CHECK_U64(f.src->safe_offset, strlen(input));
            cleanup(&f);
        }
        fixture f;
        rule.max_bytes += 2;
        setup(&f, &rule);
        // The continuation itself crosses the cap. Its new group starts
        // without the Python state that belonged to the previous header.
        const char *input = OUT "Traceback (most recent call last):\n"
                            OUT "    print(x)\n" OUT "TypeError: bad\n";
        CHECK(feed(&f, input));
        CHECK(tailer_flush_eof(&f.t, f.src));
        CHECK_U64(f.n, 3);
        CHECK_STR(f.events[0].msg, header);
        CHECK_STR(f.events[1].msg, "    print(x)");
        CHECK_STR(f.events[2].msg, "TypeError: bad");
        CHECK_U64(f.src->safe_offset, strlen(input));
        cleanup(&f);
    }
    config_free(c);
}

#define DB(prefix) LIB \
    "    patterns:\n" \
    "      db:\n" \
    "        scan:\n" \
    "          - timestamp: { layout: rfc3339, as: clock }\n" \
    "          - literal: '" prefix "'\n" \
    "          - unsigned: { as: pid }\n" \
    "          - literal: '] '\n" \
    "          - word: { as: tag }\n" \
    "          - literal: ':  '\n" \
    "          - rest: { as: body }\n" \
    "    joins:\n" \
    "      test:\n" \
    "        rules:\n" \
    "          - { pattern: db, when: 'open && (tag = DETAIL || tag = HINT) && same(pid, head.pid)', action: append }\n" \
    "          - { pattern: db, action: start }\n" \
    "          - { when: 'open && indented', action: append }\n" \
    "        fallback: single\n"

static void test_json_reload(void)
{
#define JSON_POLICY LIB \
    "    patterns:\n" \
    "      obj: {scan: [{json: {as: m}}]}\n" \
    "      wrapper: {scan: [{ref: obj}]}\n" \
    "    joins:\n" \
    "      test:\n" \
    "        select: [{when: 'matches(wrapper, raw)', remember: objects}]\n" \
    "        rules:\n" \
    "          - {when: 'open && mode = objects', action: append}\n" \
    "          - {when: 'mode = objects', action: start}\n" \
    "        fallback: single\n" USE
    config *on = parse(JSON_POLICY "  json: {enabled: true}\n");
    config *off = parse(JSON_POLICY "  json: {enabled: false}\n");
    config *other = parse(DB(" [") USE);
    config *same = parse(DB(" [") USE "  json: {enabled: false}\n");
    if (on && off && other && same) {
        fixture f;
        setup(&f, &on->multiline.dflt);
        CHECK(feed(&f, OUT "{\"n\":1}\n" OUT "first detail\n"));
        CHECK_U64(f.n, 0);
        CHECK(f.rule->pattern_hash != off->multiline.dflt.pattern_hash);
        CHECK_U64(other->multiline.dflt.pattern_hash, same->multiline.dflt.pattern_hash);
        multiline_rule collision = off->multiline.dflt;
        collision.pattern_hash = f.rule->pattern_hash;
        CHECK(!join_matches(f.src, &collision));
        f.rule = &off->multiline.dflt;
        tailer_refresh_group(&f.t, f.src);
        CHECK(feed(&f, OUT "next record\n"));
        CHECK(tailer_flush_eof(&f.t, f.src));
        CHECK_U64(f.n, 2);
        CHECK_STR(f.events[0].msg, "{\"n\":1}\nfirst detail");
        CHECK_STR(f.events[1].msg, "next record");
        cleanup(&f);
    }
    config_free(on);
    config_free(off);
    config_free(other);
    config_free(same);
#undef JSON_POLICY
}

static void test_head_captures_after_reload(void)
{
    config *c = parse(DB(" [") USE);
    config *same = parse(DB(" [") "  multiline: { use: test, flush_timeout: 2s }\n");
    config *other = parse(DB(" pid=[") USE);
    if (!c || !same || !other)
        goto done;
    fixture f;
    setup(&f, &c->multiline.dflt);
    CHECK(feed(&f, OUT TS " [41] ERROR:  insert failed\n" OUT TS " [41] DETAIL:  duplicate\n"));
    CHECK_U64(f.n, 0);
    CHECK_U64(f.rule->pattern_hash, same->multiline.dflt.pattern_hash);
    f.rule = &same->multiline.dflt;
    config_free(c);
    c = nullptr;
    tailer_refresh_group(&f.t, f.src);
    CHECK_U64(f.src->join_deadline_ms, f.src->join_last_ms + 2000);
    CHECK(feed(&f, OUT TS " [41] HINT:  retry\n" OUT TS " [041] HINT:  other backend\n"));
    CHECK_U64(f.n, 1);
    CHECK_STR(f.events[0].msg, TS " [41] ERROR:  insert failed\n" TS " [41] DETAIL:  duplicate\n"
                                TS " [41] HINT:  retry");
    CHECK(f.rule->pattern_hash != other->multiline.dflt.pattern_hash);
    // Force a fingerprint hit. The expanded program must still be compared.
    multiline_rule collision = other->multiline.dflt;
    collision.pattern_hash = f.rule->pattern_hash;
    f.rule = &collision;
    config_free(same);
    same = nullptr;
    tailer_refresh_group(&f.t, f.src);
    CHECK_U64(f.src->join_deadline_ms, 0);
    f.refuse = 1;
    CHECK(!feed(&f, OUT "  detail outside old group\n"));
    CHECK(feed(&f, ""));
    CHECK_U64(f.n, 3);
    CHECK_STR(f.events[1].msg, TS " [041] HINT:  other backend");
    CHECK_STR(f.events[2].msg, "  detail outside old group");
    cleanup(&f);
done:
    config_free(c);
    config_free(same);
    config_free(other);
}

static void test_single_priority_and_retry(void)
{
    config *c = parse(PROGRAM
        "        select:\n"
        "          - { when: 'open && raw = GO', remember: enabled }\n"
        "          - { when: 'raw = SKIP', remember: disabled }\n"
        "        rules:\n"
        "          - { when: 'open && raw = GO', action: single }\n"
        "          - { when: 'mode = enabled && indented', action: append }\n"
        "        fallback: start\n"
        "  multiline: { use: test, single: SKIP }\n");
    if (!c)
        return;
    fixture f;
    setup(&f, &c->multiline.dflt);
    f.refuse = 1;
    CHECK(!feed(&f, OUT "startup\n" OUT "GO\n"));
    CHECK_U64(f.n, 1);
    CHECK(!f.src->join_active);
    join_modes modes;
    CHECK(!join_snapshot(f.src, &modes));
    CHECK(feed(&f, ""));
    CHECK_U64(f.n, 2);
    CHECK_STR(f.events[1].msg, "GO");
    CHECK(join_snapshot(f.src, &modes));
    CHECK(feed(&f, OUT "SKIP\r\n" OUT "header\n" OUT "  data\n" ERR "other\n" ERR "  data\n"));
    CHECK(tailer_flush_eof(&f.t, f.src));
    CHECK_U64(f.n, 6);
    CHECK_STR(f.events[2].msg, "SKIP\r");
    CHECK_STR(f.events[3].msg, "header\n  data");
    CHECK_STR(f.events[4].msg, "other");
    CHECK_STR(f.events[5].msg, "  data");
    cleanup(&f);
    config_free(c);
}

static void test_decoded_maps_survive_group_growth_and_retry(void)
{
    config *c = parse(LIB
        "    patterns:\n"
        "      request: { scan: [{ pairs: { syntax: logfmt, as: kv, min: 2 } }] }\n"
        "    joins:\n"
        "      test:\n"
        "        rules:\n"
        "          - { pattern: request, when: 'kv.kind = open', action: start }\n"
        "          - { pattern: request, when: 'same(kv.user, head.kv.user)', action: end }\n"
        "          - { when: 'open && indented', action: append }\n"
        "        fallback: single\n" USE);
    if (!c)
        return;
    fixture f;
    setup(&f, &c->multiline.dflt);
    CHECK(feed(&f, OUT "kind=open user=\"a\\\"b\"\n"));
    char payload[1500];
    memset(payload, 'x', sizeof(payload) - 1);
    payload[sizeof(payload) - 1] = '\0';
    char input[2048];
    snprintf(input, sizeof(input), OUT "  %s\n" OUT "kind=close user=\"a\\\"b\"\n", payload);
    f.refuse = 0;
    CHECK(!feed(&f, input));
    CHECK(f.src->join_active && f.src->join_lines == 2);
    CHECK_U64(f.src->safe_offset, 0);
    CHECK(feed(&f, ""));
    CHECK_U64(f.n, 1);
    CHECK_U64(f.events[0].lines, 3);
    CHECK(!f.src->join_active);
    CHECK(feed(&f, OUT "kind=open user=A\n" OUT "kind=close user=B\n"));
    CHECK_U64(f.n, 3);
    CHECK_STR(f.events[1].msg, "kind=open user=A");
    CHECK_STR(f.events[2].msg, "kind=close user=B");
    cleanup(&f);
    // Repeat with a learned plain layout and a new scratch arena on retry.
    // The opening map has to outlive the scan that produced it.
    setup(&f, &c->multiline.dflt);
    for (unsigned i = 0; i < 24; i++)
        CHECK(feed(&f, OUT "kind=ready user=A a=1 b=2 c=3 d=4\n"));
    CHECK_U64(f.n, 24);
    CHECK(feed(&f, OUT "kind=open user=alice a=1 b=2 c=3 d=4\n"));
    f.refuse = 24;
    CHECK(!feed(&f, OUT "  detail\n" OUT "kind=close user=alice a=5 b=6 c=7 d=8\n"));
    CHECK(f.src->join_active && f.src->join_lines == 2);
    CHECK(feed(&f, ""));
    CHECK_U64(f.n, 25);
    CHECK_U64(f.events[24].lines, 3);
    CHECK_STR(f.events[24].msg, "kind=open user=alice a=1 b=2 c=3 d=4\n"
                               "  detail\nkind=close user=alice a=5 b=6 c=7 d=8");
    cleanup(&f);
    config_free(c);
}

static void test_end_refusal_does_not_change_mode(void)
{
    config *c = parse(PROGRAM
        "        select:\n"
        "          - { when: 'raw = OPEN', remember: active }\n"
        "          - { include: switches, except: [ignore] }\n"
        "        rules:\n"
        "          - { when: 'raw = OPEN', action: start }\n"
        "          - { when: 'open && mode = done', action: end }\n"
        "          - { when: 'open && mode = active', action: append }\n"
        "        fallback: single\n"
        "      switches:\n"
        "        select:\n"
        "          - { id: ignore, when: 'raw = KEEP', remember: done }\n"
        "          - { id: stop, when: 'mode = active && raw = STOP', remember: done }\n"
        "          - { id: begin, when: 'raw = OPEN', remember: active }\n"
        "        rules: []\n"
        "        fallback: start\n" USE);
    if (!c)
        return;
    fixture f;
    setup(&f, &c->multiline.dflt);
    f.refuse = 0;
    CHECK(!feed(&f, OUT "OPEN\n" OUT "KEEP\n" OUT "STOP\n"));
    CHECK_U64(f.src->join_lines, 2);
    f.refuse = 0;
    CHECK(!feed(&f, ""));
    CHECK_U64(f.src->join_lines, 2);
    CHECK(feed(&f, ""));
    CHECK_U64(f.n, 1);
    CHECK_STR(f.events[0].msg, "OPEN\nKEEP\nSTOP");
    join_modes m;
    CHECK(join_snapshot(f.src, &m));
    CHECK_U64(m.stream[0].name, fnv1a64("done", 4));
    CHECK_U64(m.stream[0].end, f.src->safe_offset);
    cleanup(&f);
    config_free(c);
}

static void test_short_single_overrides(void)
{
    config *c = parse("parse:\n  multiline: { default: auto, single: 'panic:*' }\n");
    if (!c)
        return;
    fixture f;
    setup(&f, &c->multiline.dflt);
    CHECK(feed(&f, OUT "panic: ignored\r\n"));
    CHECK_U64(f.n, 1);
    CHECK_U64(f.src->ml_auto[0], 0);
    CHECK(feed(&f, OUT TS " startup\n" OUT "    detail\n" OUT "panic: handled\n"));
    CHECK_U64(f.n, 3);
    CHECK_STR(f.events[1].msg, TS " startup\n    detail");
    CHECK_STR(f.events[2].msg, "panic: handled");
    CHECK_U64(f.src->ml_auto[0], 1);
    cleanup(&f);
    config_free(c);
    c = parse("parse:\n  multiline: { start: 'APP *', single: 'AUDIT *' }\n");
    if (!c)
        return;
    setup(&f, &c->multiline.dflt);
    CHECK(feed(&f, OUT "APP one\n" OUT "more\n" OUT "AUDIT event\n"));
    CHECK_U64(f.n, 2);
    CHECK_STR(f.events[0].msg, "APP one\nmore");
    CHECK_STR(f.events[1].msg, "AUDIT event");
    cleanup(&f);
    config_free(c);
}

static void test_previous_and_include(void)
{
    config *c = parse(PROGRAM
        "        rules:\n"
        "          - { when: 'malformed', action: single }\n"
        "          - { when: 'open && previous = AGAIN && same(last, previous)', action: end }\n"
        "          - { include: base, except: [ignore] }\n"
        "        fallback: start\n"
        "      base:\n"
        "        rules:\n"
        "          - { id: ignore, action: single }\n"
        "          - { id: again, when: 'raw = AGAIN', action: append }\n"
        "          - { include: builtin.java, except: [suppressed] }\n"
        "        fallback: single\n" USE);
    if (!c)
        return;
    fixture f;
    setup(&f, &c->multiline.dflt);
    CHECK(feed(&f, OUT "head\n" OUT "Caused by: x\n" OUT "Suppressed: y\n"
                   OUT "AGAIN\n" OUT "tail\n" "malformed\n"));
    CHECK_U64(f.n, 3);
    CHECK_STR(f.events[0].msg, "head\nCaused by: x");
    CHECK_STR(f.events[1].msg, "Suppressed: y\nAGAIN\ntail");
    CHECK_STR(f.events[2].msg, "malformed");
    cleanup(&f);
    config_free(c);
}

static void test_shared_probe_conditions(void)
{
    config *c = parse(PROGRAM
        "        select: [{include: base}]\n"
        "        rules:\n"
        "          - {include: base, except: [date]}\n"
        "          - {when: 'mode = dated && open && indented', action: append}\n"
        "        fallback: start\n"
        "      base:\n"
        "        select:\n"
        "          - {probe: go, when: '!mode', remember: dump}\n"
        "          - {probe: timestamp, when: '!mode', remember: dated}\n"
        "        rules:\n"
        "          - {probe: map, when: '!mode', action: single}\n"
        "          - {probe: object, when: '!mode', action: single}\n"
        "          - {id: date, probe: timestamp, when: '!mode', action: single}\n"
        "        fallback: start\n" USE);
    if (!c)
        return;
    fixture f;
    setup(&f, &c->multiline.dflt);
    // Try the second probe on success. A changed mode must invalidate the
    // selector's condition, and the excluded step must not extend a skip.
    CHECK(feed(&f, OUT "{\"n\":1}\n" OUT TS " ready\n" OUT "  {\"n\":2}\n"
                   OUT "  more\n" ERR "{\"n\":3}\n"));
    CHECK_U64(f.n, 3);
    CHECK_STR(f.events[0].msg, "{\"n\":1}");
    CHECK_STR(f.events[1].msg, TS " ready\n  {\"n\":2}\n  more");
    CHECK_STR(f.events[2].msg, "{\"n\":3}");
    cleanup(&f);
    config_free(c);
}

static void test_declined_scans_release_scratch(void)
{
    config *c = parse(LIB
        "    patterns:\n"
        "      first: {scan: [{quoted: {as: text}}]}\n"
        "      select: {scan: [{quoted: {as: marker}}]}\n"
        "      second: {scan: [{quoted: {as: detail}}]}\n"
        "      rejected: {scan: [{quoted: {as: tag}}], require: 'tag = other'}\n"
        "      winner: {scan: [{quoted: {as: body}}]}\n"
        "    joins:\n"
        "      direct:\n"
        "        rules: [{pattern: winner, action: single}]\n"
        "        fallback: start\n"
        "      test:\n"
        "        select:\n"
        "          - {pattern: first, when: 'text = other', remember: other}\n"
        "          - {pattern: select, remember: selected}\n"
        "        rules:\n"
        "          - {pattern: second, when: 'detail = other', action: start}\n"
        "          - {pattern: rejected, action: start}\n"
        "          - {pattern: first, when: 'text = other', action: start}\n"
        "          - {pattern: winner, when: 'body = other', action: start}\n"
        "          - {pattern: winner, when: 'mode = selected', action: single}\n"
        "        fallback: start\n"
        "  multiline:\n"
        "    use: test\n"
        "    rules: [{match: {container: direct}, use: direct}]\n");
    if (!c)
        return;
    fixture f;
    setup(&f, &c->multiline.dflt);
    // Force decoded values into their own blocks. Only the winning scan
    // should remain live for the synchronous handoff to the formatter.
    arena scratch;
    arena_init(&scratch, 128);
    char input[512], expected[512];
    snprintf(input, sizeof(input), "\"%0400u\\nend\"", 1u);
    snprintf(expected, sizeof(expected), "%0400u\nend", 1u);
    entry e = { .src = f.src, .msg = input, .msg_len = strlen(input) };
    join_decision d = { 0 };
    CHECK(join_decide(&c->multiline.rules[0].rule, &e, &scratch, 4096, &d));
    CHECK(d.action == ML_SINGLE && d.captures);
    size_t direct = arena_bytes(&scratch);
    CHECK(join_decide(f.rule, &e, &scratch, 4096, &d));
    CHECK(d.action == ML_SINGLE && d.captures && d.remember);
    CHECK_U64(arena_bytes(&scratch), direct);
    pat_value tmp;
    const pat_value *body = d.captures ? pat_lookup(d.captures, "body", &tmp) : nullptr;
    CHECK(body && body->s);
    if (body && body->s)
        CHECK_MEM(body->s, body->len, expected);
    arena_free(&scratch);
    cleanup(&f);
    config_free(c);
}

static void test_proxy_capture_handoff(void)
{
    config *c = parse(LIB
        "    patterns:\n"
        "      access:\n"
        "        scan:\n"
        "          - pairs: { syntax: logfmt, as: kv, min: 2, leading_space: false, complete: true }\n"
        "        require: 'kv.method && kv.path && kv.response_code = \"[0-9][0-9][0-9]\"'\n"
        "    joins:\n"
        "      test:\n"
        "        rules:\n"
        "          - { pattern: access, action: single }\n"
        "          - { probe: timestamp, action: start }\n"
        "          - { when: 'open && indented', action: append }\n"
        "        fallback: single\n" USE);
    if (!c)
        return;
    fixture f;
    setup(&f, &c->multiline.dflt);
    CHECK(feed(&f, OUT TS "\terror\tupstream reset\n" OUT "\tat dial.go:27\n"
                   OUT "method=GET path=\"/ready\" response_code=503\r\n"
                   OUT "method=GET path=\"/ready\" response_code=x\n"
                   OUT "method=GET path=\"/ready response_code=503\n"));
    CHECK_U64(f.n, 4);
    CHECK_STR(f.events[0].msg, TS "\terror\tupstream reset\n\tat dial.go:27");
    CHECK(f.events[1].captures && !f.events[2].captures && !f.events[3].captures);
    CHECK(f.events[2].pairs == 3 && !f.events[3].pairs);
    cleanup(&f);
    config_free(c);
}

static void test_declined_map_handoff(void)
{
    config *c = parse(LIB
        "    patterns:\n"
        "      head: { scan: [{ref: builtin.access}], require: 'kv.kind = group' }\n"
        "      other: { scan: [{ref: builtin.access}], require: 'kv.kind = single' }\n"
        "    joins:\n"
        "      test:\n"
        "        rules:\n"
        "          - { pattern: head, action: start }\n"
        "          - { pattern: other, action: single }\n"
        "        fallback: single\n" USE);
    if (!c)
        return;
    fixture f;
    setup(&f, &c->multiline.dflt);
    CHECK(feed(&f, OUT "kind=other id=11\n" OUT "kind=single id=12\n"
                   OUT "kind=group id=13\n"));
    CHECK(f.n == 2 && f.src->join_active);
    CHECK(!f.events[0].captures && f.events[0].pairs == 2);
    CHECK(f.events[1].captures && f.events[1].pairs == 2);
    // The open group flushes before the single line is refused. Replaying
    // the decision must not replay pointers into the reset scratch arena.
    f.refuse = 3;
    CHECK(!feed(&f, OUT "kind=other id=14\n"));
    CHECK(f.n == 3 && !f.events[2].pairs);
    CHECK(feed(&f, ""));
    CHECK(f.n == 4 && !f.events[3].pairs && !f.events[3].captures);
    CHECK_STR(f.events[3].msg, "kind=other id=14");
    CHECK(feed(&f, TS " stdout P kind=other i\n" OUT "d=15\n"
                   OUT "kind=other id=\"a\\\"b\"\n"));
    CHECK(f.events[4].reassembled && f.events[4].pairs == 2);
    CHECK(!f.events[5].pairs);
    f.t.max_record_bytes = 6;
    CHECK(feed(&f, OUT "kind=single id=16\n"));
    CHECK(f.n == 7 && !f.events[6].pairs && !f.events[6].captures);
    CHECK_STR(f.events[6].msg, "kind=s");
    cleanup(&f);
    config_free(c);
}

#define SELECT PROGRAM \
    "        select:\n" \
    "          - { when: 'raw = A', remember: fold }\n" \
    "          - { when: 'raw = B', remember: separate }\n" \
    "        rules:\n" \
    "          - { when: 'mode = fold && indented', action: append }\n" \
    "          - { when: 'mode = fold', action: start }\n" \
    "        fallback: single\n"

static void test_blocked_reload_releases_generations(void)
{
    config *c = parse(SELECT USE);
    if (!c)
        return;
    fixture f;
    setup(&f, &c->multiline.dflt);
    CHECK(feed(&f, OUT "A\n" OUT "  detail\n"));
    CHECK_U64(c->holds, 1);
    // Lowering a cap makes the group due now. A stalled sink can keep
    // it there through many more reloads, including an incompatible one.
    for (unsigned i = 0; i < 4; i++) {
        config *next = parse(SELECT "  multiline: { use: test, max_lines: 2 }\n");
        if (!next)
            goto done;
        f.rule = &next->multiline.dflt;
        tailer_refresh_group(&f.t, f.src);
        CHECK_U64(f.src->join_deadline_ms, 0);
        CHECK_U64(c->holds, 0);
        CHECK_U64(next->holds, 1);
        config_free(c);
        c = next;
        f.refuse = 0;
        CHECK(tailer_flush_expired(&f.t, f.src, UINT64_MAX));
        CHECK_U64(f.n, 0);
    }

    config *other = parse(REPORT USE);
    if (!other)
        goto done;
    f.rule = &other->multiline.dflt;
    tailer_refresh_group(&f.t, f.src);
    CHECK_U64(c->holds, 0);
    config_free(c);
    c = other;
    f.refuse = 0;
    CHECK(!feed(&f, OUT "BEGIN REPORT\n"));
    CHECK(feed(&f, ""));
    CHECK_U64(f.n, 1);
    CHECK_STR(f.events[0].msg, "A\n  detail");
    CHECK_U64(c->holds, 1);

    // A copy-truncate must drain the old group before releasing its owner.
    CHECK(ftruncate(f.src->fd, 0) == 0);
    f.refuse = 1;
    CHECK(!feed(&f, ""));
    CHECK_U64(c->holds, 1);
    CHECK(feed(&f, ""));
    CHECK_U64(f.n, 2);
    CHECK_STR(f.events[1].msg, "BEGIN REPORT");
    CHECK_U64(c->holds, 0);
    CHECK_U64(f.src->safe_offset, 0);
done:
    cleanup(&f);
    config_free(c);
}

static void test_selections_with_lagging_acks(void)
{
    config *c = parse(SELECT USE);
    if (!c)
        return;
    fixture f;
    setup(&f, &c->multiline.dflt);
    f.track = true;
    // Keep a batch outstanding while both the source ring and the selector
    // history wrap repeatedly. The last two records change the mode twice.
    enum { BATCH = 30, WINDOWS = 16 };
    const size_t width = strlen(OUT "A\n");
    char input[BATCH * (sizeof(OUT "A\n") - 1) + 1];
    for (unsigned i = 0; i < BATCH; i += 2)
        memcpy(input + i * width, OUT "A\n" OUT "B\n", 2 * width);
    input[sizeof(input) - 1] = '\0';
    join_modes m;
    for (unsigned i = 0; i <= WINDOWS; i++) {
        if (i < WINDOWS) {
            f.n = 0;
            CHECK(feed(&f, input));
            CHECK_U64(f.n, BATCH);
        }
        if (!i)
            continue;
        uint64_t base = (uint64_t)(i - 1) * BATCH;
        for (unsigned j = 1; j < BATCH - 1; j++)
            source_ack(f.src, base + j);
        CHECK_U64(f.src->safe_offset, base * width);
        source_ack(f.src, base);
        CHECK(join_snapshot(f.src, &m));
        CHECK_U64(m.stream[0].name, fnv1a64("fold", 4));
        CHECK_U64(m.stream[0].end, (base + BATCH - 1) * width);
        source_ack(f.src, base + BATCH - 1);
        CHECK(join_snapshot(f.src, &m));
        CHECK_U64(m.stream[0].name, fnv1a64("separate", 8));
        CHECK_U64(m.stream[0].end, (base + BATCH) * width);
    }
    source_rest(f.src);
    source_rest(f.src);
    CHECK(join_snapshot(f.src, &m));
    CHECK_U64(m.stream[0].end, WINDOWS * BATCH * width);
    cleanup(&f);
    CHECK_U64(c->holds, 0);
    config_free(c);
}

static void test_grow_wrapped_history(void)
{
    config *c = parse(PROGRAM
        "        select:\n"
        "          - {when: 'raw = A', remember: fold}\n"
        "          - {when: 'raw = B', remember: separate}\n"
        "        rules: []\n"
        "        fallback: single\n" USE);
    if (!c)
        return;
    fixture f;
    setup(&f, &c->multiline.dflt);
    f.track = true;
    // Rotate the initial eight slots, then grow twice with a wrapped prefix.
    for (unsigned i = 0; i < 29; i++) {
        if (i >= 8 && i < 13)
            source_ack(f.src, i - 8);
        CHECK(feed(&f, i % 2 ? OUT "B\n" : OUT "A\n"));
        CHECK_U64(join_pending(f.src), source_inflight(f.src));
    }
    CHECK(tailer_flush_eof(&f.t, f.src));
    for (unsigned i = 5; i < 29; i++) {
        source_ack(f.src, i);
        join_modes modes;
        CHECK(join_snapshot(f.src, &modes));
        CHECK_U64(modes.stream[0].name, i % 2 ? fnv1a64("separate", 8) : fnv1a64("fold", 4));
        CHECK_U64(modes.stream[0].end, (i + 1) * strlen(OUT "A\n"));
    }
    cleanup(&f);
    config_free(c);
}

static void test_dropped_selections_share_ack(void)
{
    config *c = parse(PROGRAM
        "        select:\n"
        "          - {when: 'raw = A || raw = GROUP', remember: fold}\n"
        "          - {when: 'raw = B || raw = GROUP2', remember: separate}\n"
        "        rules: [{when: 'raw = \"GROUP*\"', action: start}]\n"
        "        fallback: single\n" USE);
    if (!c)
        return;
    fixture f;
    setup(&f, &c->multiline.dflt);
    f.track = true;
    CHECK(feed(&f, OUT "A\n" OUT "B\n"));
    CHECK_U64(source_inflight(f.src), 2);
    CHECK_U64(join_pending(f.src), 2);

    // Dropped records advance the second ACK's position in place. No ACK
    // can ever select an intermediate mode, even after a group flush.
    f.track = false;
    static const char *const pairs[] = { OUT "A\n" OUT "B\n", OUT "GROUP\n" OUT "B\n" };
    for (unsigned i = 0; i < _Countof(pairs); i++) {
        size_t width = strlen(pairs[i]);
        char batch[15 * (sizeof(OUT "GROUP\n" OUT "B\n") - 1) + 1];
        for (unsigned j = 0; j < 15; j++)
            memcpy(batch + j * width, pairs[i], width);
        batch[15 * width] = '\0';
        for (unsigned j = 0; j < 8; j++) {
            f.n = 0;
            CHECK(feed(&f, batch));
            CHECK_U64(f.n, 30);
        }
        CHECK_U64(source_inflight(f.src), 2);
        CHECK_U64(join_pending(f.src), 2);
    }

    // A group still awaiting delivery has its own future ACK. The original
    // two ACKs must each recover the selection at their own boundary.
    // A series of dropped *groups* can advance the same ACK while
    // leaving a newer selection in an as-yet undelivered group.
    f.n = 0;
    CHECK(feed(&f, OUT "GROUP\n" OUT "GROUP2\n" OUT "GROUP\n" OUT "GROUP2\n" OUT "GROUP\n"));
    uint64_t dropped_end = f.src->read_offset - strlen(OUT "GROUP\n");
    CHECK(f.src->join_active);
    CHECK_U64(join_pending(f.src), 3);
    join_modes m;
    CHECK(!join_snapshot(f.src, &m));
    source_ack(f.src, 0);
    CHECK(join_snapshot(f.src, &m));
    CHECK_U64(m.stream[0].name, fnv1a64("fold", 4));
    CHECK_U64(m.stream[0].end, strlen(OUT "A\n"));
    source_ack(f.src, 1);
    CHECK(join_snapshot(f.src, &m));
    CHECK_U64(m.stream[0].name, fnv1a64("separate", 8));
    CHECK_U64(m.stream[0].end, dropped_end);
    f.track = true;
    CHECK(tailer_flush_eof(&f.t, f.src));
    source_ack(f.src, 2);
    CHECK(join_snapshot(f.src, &m));
    CHECK_U64(m.stream[0].name, fnv1a64("fold", 4));
    CHECK_U64(m.stream[0].end, f.src->read_offset);
    cleanup(&f);
    config_free(c);
}

static void test_checkpoint_selection(void)
{
    config *c = parse(SELECT USE);
    if (!c)
        return;
    fixture f;
    setup(&f, &c->multiline.dflt);
    f.track = true;
    CHECK(feed(&f, OUT "A\n" ERR "B\n" OUT "B\n"));
    CHECK_U64(f.n, 3);
    join_modes m;
    CHECK(!join_snapshot(f.src, &m));
    source_ack(f.src, 1);
    CHECK(!join_snapshot(f.src, &m));
    source_ack(f.src, 0);
    CHECK(join_snapshot(f.src, &m));
    CHECK_U64(m.stream[0].name, fnv1a64("fold", 4));
    CHECK_U64(m.stream[1].name, fnv1a64("separate", 8));
    CHECK_U64(m.stream[0].end, strlen(OUT "A\n"));

    char path[] = "/tmp/logagent-join-cp-XXXXXX";
    int fd = mkstemp(path);
    CHECK(fd >= 0);
    close(fd);
    unlink(path);
    checkpoint *cp = checkpoint_open(path);
    CHECK(cp != nullptr);
    if (!cp) {
        cleanup(&f);
        config_free(c);
        return;
    }
    f.src->ml_auto[0] = 4;
    f.src->ml_auto_at[0] = 2;
    checkpoint_update(cp, f.src);
    CHECK(checkpoint_flush(cp) == 0);
    checkpoint_close(cp);

    FILE *disk = fopen(path, "r");
    char original[1024];
    size_t size = disk ? fread(original, 1, sizeof(original), disk) : 0;
    CHECK(size && size < sizeof(original));
    if (disk)
        CHECK(fclose(disk) == 0);
    uint64_t saved = f.src->safe_offset;
    cp = checkpoint_open(path);
    uint8_t voice[2];
    uint64_t at[2];
    CHECK(checkpoint_voices(cp, 101, 202, 303, voice, at));
    CHECK_U64(voice[0], 4);
    CHECK_U64(at[0], 2);

    fixture other;
    setup(&other, f.rule);
    source_seek(other.src, f.src->safe_offset);
    CHECK(lseek(other.src->fd, (off_t)other.src->safe_offset, SEEK_SET) >= 0);
    checkpoint_recall_join(cp, other.src);
    CHECK(feed(&other, OUT "header\n" OUT "  detail\n" ERR "other\n" ERR "  separate\n"));
    CHECK_U64(other.n, 3);
    CHECK_STR(other.events[0].msg, "header\n  detail");
    CHECK_STR(other.events[1].msg, "other");
    CHECK_STR(other.events[2].msg, "  separate");

    source_seek(other.src, 0);
    checkpoint_recall_join(cp, other.src);
    CHECK(!join_snapshot(other.src, &m));
    other.src->birth_ns++;
    source_seek(other.src, f.src->safe_offset);
    checkpoint_recall_join(cp, other.src);
    CHECK(!join_snapshot(other.src, &m));
    cleanup(&other);

    source_ack(f.src, 2);
    checkpoint_update(cp, f.src);
    CHECK(checkpoint_flush(cp) == 0);
    checkpoint_close(cp);
    cp = checkpoint_open(path);
    source_seek(f.src, f.src->safe_offset);
    checkpoint_recall_join(cp, f.src);
    CHECK(join_snapshot(f.src, &m));
    CHECK_U64(m.stream[0].name, fnv1a64("separate", 8));
    checkpoint_close(cp);

    // Simulate a crash after the sidecar rename but before the new position
    // file became durable. The earlier selection must still be recoverable.
    disk = fopen(path, "w");
    CHECK(disk != nullptr);
    if (disk) {
        CHECK_U64(fwrite(original, 1, size, disk), size);
        CHECK(fclose(disk) == 0);
    }
    cp = checkpoint_open(path);
    source_seek(f.src, saved);
    checkpoint_recall_join(cp, f.src);
    CHECK(join_snapshot(f.src, &m));
    CHECK_U64(m.stream[0].name, fnv1a64("fold", 4));
    CHECK_U64(m.stream[1].name, fnv1a64("separate", 8));

    // A changed single override is part of the effective plan.
    config *changed = parse(SELECT "  multiline: { use: test, single: pass }\n");
    if (changed) {
        f.rule = &changed->multiline.dflt;
        CHECK(feed(&f, OUT "header\n"));
        CHECK(!join_snapshot(f.src, &m));
        config_free(changed);
    }
    checkpoint_close(cp);
    unlink(path);
    char side[128];
    snprintf(side, sizeof(side), "%s.joins", path);
    CHECK(unlink(side) == 0);
    snprintf(side, sizeof(side), "%s.voices", path);
    CHECK(unlink(side) == 0);
    snprintf(side, sizeof(side), "%s.guards", path);
    unlink(side);
    cleanup(&f);
    config_free(c);
}

// Retry a refused event with the same bytes still pending. Deliberately
// split CRI headers, timestamps, UTF-8 characters and line endings.
static void feed_in_pieces(fixture *f, const char *input)
{
    size_t n = strlen(input);
    f->refuse = 0;
    for (size_t i = 0; i < n;) {
        char piece[18];
        size_t len = LA_MIN(n - i, 1 + i % (sizeof(piece) - 1));
        memcpy(piece, input + i, len);
        piece[len] = '\0';
        if (!feed(f, piece))
            CHECK(feed(f, ""));
        i += len;
    }
    if (!tailer_flush_eof(&f->t, f->src))
        CHECK(tailer_flush_eof(&f->t, f->src));
    CHECK(f->refuse == -1);
}

static void test_presets_match_native(void)
{
    static const struct {
        const char *name;
        const char *input;
    } CASES[] = {
        { "none", OUT "hello\n" OUT "  still separate\n" },
        { "indented", OUT "first\n" OUT "\tmore\n" OUT "  {}\n" OUT "last\n" },
        { "java", OUT "failed\n" OUT "Caused by: timeout\n" OUT "Suppressed: e\n"
                  OUT "... 2 more\n" OUT TS " another\n" OUT "not dated\n" },
        { "timestamp", OUT TS " start\n" OUT "detail\n" OUT "{\"a\":1}\n" OUT "another\n" },
        { "postgres", OUT "2026-12-01 03:04:05 UTC [1] ERROR:  bad key\n"
                      OUT "2026-12-01 03:04:05 UTC [1] DETAIL:  abc\n"
                      OUT "2026-12-01 03:04:05 UTC [2] DETAIL:  other backend\n" },
        { "go", OUT "panic: timeout\n" OUT "\n" OUT "goroutine 1 [running]:\n"
                OUT "main.main()\n" OUT "exit status 2\n" OUT "recovered\n" },
        { "node", OUT "TypeError: bad type\n" OUT "  at f (x:1)\n" OUT "  code: 4\n"
                  OUT "}\r\n" OUT "unrelated\n" OUT "   at f (y:1)\n" },
        { "python", OUT "Traceback (most recent call last):\n" OUT "  File \"x.py\", line 8\n"
                    OUT "    {}\n" OUT "TypeError: bad\n" OUT "INFO: delivered\n" },
        { "auto", OUT TS " ready\n" OUT "method=GET path=/x\n" OUT TS " ERROR failed\n"
                  OUT "    at here\n" ERR "SIGSEGV: boom\n" ERR "PC=0x5 m=4 sigcode=2\n"
                  ERR "goroutine 1 [running]:\n" ERR "main.main()\n" ERR "exit status 2\n" },
        { "auto", OUT "Traceback (most recent call last):\n" OUT "  File \"a.py\", line 2\n"
                  OUT "TypeError: bad\n" OUT "ready\n" OUT TS " ERROR failed\n" OUT "detail\n" },
        { "python-state",
          OUT "Traceback (most recent call last):\r\n" OUT "  File \"a.py\", line 2\r\n"
          OUT "    {\"code\": 1}\r\n" OUT "TypeError: bad\r\n" OUT "\r\n"
          OUT "The above exception was the direct cause of the following exception:\r\n"
          OUT "\r\n" OUT "Traceback (most recent call last):\r\n"
          OUT "  File \"b.py\", line 5\r\n" OUT "driver.EOF: failed\r\n"
          OUT "Traceback (most recent call last):\n" OUT "RuntimeError: failed\n"
          OUT "INFO: delivered\n" },
        { "auto-mixed",
          OUT TS " startup\n" OUT "method=GET path=\"/a b\" response_code=200\r\n"
          OUT TS " ERROR failed\n" OUT "Traceback (most recent call last):\n"
          OUT "  File \"a.py\", line 8\n" OUT "    {}\n" OUT "TypeError: bad\n"
          OUT "INFO: delivered\n" ERR "SIGSEGV: boom\n" ERR "PC=0x5 m=4 sigcode=2\n"
          ERR "goroutine 1 [running]:\n" ERR "main.main()\n" ERR "exit status 2\n" },
        { "auto-mixed",
          OUT "E0824 10:00:01.000000       1 x.go:1] \"failed\" err=<\n"
          OUT "\t{\"code\":1}\n" OUT " > detail=<\n" OUT "\t{}\n" OUT " >\r\n"
          OUT "panic: timeout\n" OUT "[signal SIGSEGV: invalid]\n" OUT "goroutine 1 [running]:\n"
          OUT "main.main()\n" OUT "[INFO] recovered\n" },
        { "auto-mixed", OUT "Traceback (most recent call last):\n" OUT "  File \"a.py\", line 2\n"
                        OUT "TypeError: bad\n" OUT "ready\n" OUT TS " ERROR failed\n" OUT "detail\n" },
        { "none", TS " stdout P requ\n" OUT "est=17\n" ERR "sample\r\n" },
        { "indented", OUT "α\r\n" OUT "  β\r\n" OUT "{\"ready\":true}\r\n" OUT "  γ\r\n" },
        { "java", OUT "java.lang.Error: failure\n" OUT "\tat app.Main.run(Main.java:1)\n"
                  OUT "Caused by: java.io.IOException\n" OUT "\t... 7 more\n"
                  OUT "{\"next\":1}\n" OUT "plain\n" },
        { "go", OUT "http: panic serving client\n" OUT "_worker.run()\n" OUT "1234.run()\n"
                OUT "panic: timeout\n" OUT "goroutine 42 [running]:\n" OUT "exit status 1\r\n"
                OUT "request completed\n" OUT "main.run()\n" },
        { "node", OUT "[10:00:00.002] WARN\r\n" OUT "\tport: 80\r\n"
                  OUT "[10:00:00,002] WARN\n" OUT "\tport: 81\n"
                  OUT "RangeError: invalid\n" OUT "  at f (x:1:2)\n" OUT "}\n" },
        { "postgres", OUT "2026-12-01 03:04:05 UTC [1] ERROR:  bad key\n"
                      OUT "2026-12-01 03:04:05 UTC [1] HINT:  abc\n"
                      OUT "2026-12-01 03:04:05 UTC [11] DETAIL:  other backend\n"
                      OUT "  select 1\n" OUT "{\"status\":\"done\"}\n" },
        { "timestamp", OUT TS " start\n" OUT "May   \n" OUT "Jun xx\n"
                       OUT "Jun  1 ready\n" OUT "2028-02-29 valid\n" OUT "2027-02-29 invalid\n" },
        { "auto-mixed", OUT TS " ERROR failed:\n"
                        OUT "Traceback (most recent call last):\n" OUT "  File \"app.py\", line 2\n"
                        OUT "    {\"k\":1}\n" OUT "    ^~~~~\n" OUT "TypeError: bad input\n"
                        OUT "method=GET path=/health response_code=200\n" },
        { "auto-mixed", OUT TS " started\n" ERR "panic: failure\n" ERR "goroutine 2 [running]:\n"
                        ERR "example.run()\n" ERR "exit status 2\n"
                        OUT "method=GET path=\"/a b\" status=200\n" OUT "{\"seq\":17}\n" },
        { "auto", TS " stdout P 2026-12-18T14:31:\n" OUT "06Z ERROR first\n"
                  OUT "  at app.run()\n" OUT TS " second\n" ERR "exit status 1\n" },
    };
    arena a;
    arena_init(&a, 16384);
    char err[CONFIG_ERROR_MAX] = { 0 };
    pat_builder b = { .mem = &a, .err = err, .errcap = sizeof(err), .path = "parse.library" };
    CHECK(pat_library(&b, nullptr));
    for (size_t i = 0; i < _Countof(CASES); i++) {
        char name[64];
        snprintf(name, sizeof(name), "builtin.%s", CASES[i].name);
        yaml_node ref = { .kind = YAML_SCALAR, .u.scalar = { name, strlen(name) } };
        const join_program *p = pat_join(&b, &ref);
        if (!p) {
            test_failf(__FILE__, __LINE__, "preset %s: %s", name, err);
            break;
        }
        multiline_rule custom = multiline_rule_defaults(), native = multiline_rule_defaults();
        custom.program = p;
        custom.mode = ML_PATTERN;
        custom.pattern_hash = join_hash(p, true);
        if (strcmp(CASES[i].name, "python-state") == 0)
            native.mode = ML_PYTHON;
        else if (strcmp(CASES[i].name, "auto-mixed") == 0)
            native.mode = ML_AUTO;
        else
            CHECK(multiline_mode_from_name(CASES[i].name, &native.mode));
        fixture x;
        setup(&x, &native);
        CHECK(feed(&x, CASES[i].input));
        CHECK(tailer_flush_eof(&x.t, x.src));
        CHECK(x.n > 0);
        CHECK_U64(x.src->safe_offset, strlen(CASES[i].input));
        for (unsigned split = 0; split < 2; split++) {
            fixture y;
            setup(&y, &custom);
            if (split)
                feed_in_pieces(&y, CASES[i].input);
            else {
                CHECK(feed(&y, CASES[i].input));
                CHECK(tailer_flush_eof(&y.t, y.src));
            }
            CHECK_U64(y.src->safe_offset, strlen(CASES[i].input));
            if (x.n != y.n)
                test_failf(__FILE__, __LINE__, "%s produced %u events, native %u", name, y.n, x.n);
            for (unsigned j = 0; j < LA_MIN(x.n, y.n); j++) {
                CHECK_STR(y.events[j].msg, x.events[j].msg);
                CHECK_U64(y.events[j].lines, x.events[j].lines);
                CHECK_U64(y.events[j].safe, x.events[j].safe);
                CHECK(y.events[j].stream == x.events[j].stream);
                CHECK(y.events[j].reassembled == x.events[j].reassembled);
            }
            cleanup(&y);
        }
        cleanup(&x);
    }
    arena_free(&a);
}

static void test_editable_presets(void)
{
    config *c = parse("parse:\n  multiline: { use: builtin.auto-mixed }\n");
    if (!c)
        return;
    fixture f;
    setup(&f, &c->multiline.dflt);
    CHECK(feed(&f, OUT TS " started\n" OUT "[INFO] detail\n" OUT "AUDIT event\n"));
    CHECK(tailer_flush_eof(&f.t, f.src));
    CHECK_U64(f.n, 2);
    CHECK_STR(f.events[0].msg, TS " started");
    CHECK_STR(f.events[1].msg, "[INFO] detail\nAUDIT event");
    cleanup(&f);
    config_free(c);

    c = parse(PROGRAM
        "        select: [{ include: builtin.auto-mixed }]\n"
        "        rules:\n"
        "          - { when: 'raw = \"AUDIT *\"', action: single }\n"
        "          - { include: builtin.auto-mixed, except: [bracket] }\n"
        "        fallback: single\n" USE);
    if (!c)
        return;
    setup(&f, &c->multiline.dflt);
    CHECK(feed(&f, OUT TS " started\n" OUT "[INFO] detail\n" OUT "AUDIT event\n"));
    CHECK_U64(f.n, 2);
    CHECK_STR(f.events[0].msg, TS " started\n[INFO] detail");
    CHECK_STR(f.events[1].msg, "AUDIT event");
    cleanup(&f);
    config_free(c);
}

static void test_reject_invalid_joins(void)
{
    static const char *const BAD[] = {
        "rules: []",
        "fallback: start",
        "rules: [], fallback: append",
        "rules: [{ action: unknown }], fallback: single",
        "rules: [{ action: single, next: waiting }], fallback: single",
        "rules: [{ action: end, next: waiting }], fallback: single",
        "rules: [{ when: 'state = typo', action: append }], fallback: start",
        "rules: [{ when: 'mode = typo', action: append }], fallback: start",
        "rules: [{ when: 'head.typo', action: append }], fallback: start",
        "rules: [{ when: 'result.level = error', action: append }], fallback: start",
        "rules: [{ probe: nonexistent, action: append }], fallback: start",
        "rules: [{ action: start, extra: true }], fallback: single",
        "rules: [{ include: test }], fallback: single",
        "rules: [{ include: builtin.java, except: [typo] }], fallback: single",
        "rules: [{ include: builtin.java, except: [cause, cause] }], fallback: single",
        "rules: [{ id: r, action: single }, { id: r, action: start }], fallback: single",
        "select: [{ when: open }], rules: [], fallback: single",
        "select: [{ remember: name, action: start }], rules: [], fallback: single",
        "rules: [{ action: start, next: 'bad state' }], fallback: single",
    };
    for (size_t i = 0; i < _Countof(BAD); i++) {
        char text[1024], err[CONFIG_ERROR_MAX] = { 0 };
        snprintf(text, sizeof(text), LIB "    joins:\n      test: { %s }\n" USE, BAD[i]);
        config *c = config_parse(text, strlen(text), err, sizeof(err));
        if (c)
            test_failf(__FILE__, __LINE__, "accepted %s", BAD[i]);
        CHECK(strstr(err, "parse.library.joins.test") != nullptr);
        config_free(c);
    }
}

void suite_join(void)
{
    test_run("join/json-reload", test_json_reload);
    test_run("join/reports", test_reports);
    test_run("join/cuts", test_cut_and_timeout_reset_state);
    test_run("join/full-header-retry", test_full_header_retry);
    test_run("join/auto-single-after-dump-retry", test_auto_single_after_dump_retry);
    test_run("join/final-fragments-retry-order", test_final_fragments_retry_order);
    test_run("join/final-fragments-capped", test_final_fragments_after_capped_group);
    test_run("join/discarded-after-group", test_discarded_after_group);
    test_run("join/traceback-byte-limit", test_traceback_byte_limit);
    test_run("join/head-captures-reload", test_head_captures_after_reload);
    test_run("join/single-retry", test_single_priority_and_retry);
    test_run("join/decoded-map-head", test_decoded_maps_survive_group_growth_and_retry);
    test_run("join/end-retry", test_end_refusal_does_not_change_mode);
    test_run("join/single-override", test_short_single_overrides);
    test_run("join/previous-include", test_previous_and_include);
    test_run("join/shared-probe-conditions", test_shared_probe_conditions);
    test_run("join/proxy-handoff", test_proxy_capture_handoff);
    test_run("join/declined-map-handoff", test_declined_map_handoff);
    test_run("join/declined-scan-scratch", test_declined_scans_release_scratch);
    test_run("join/blocked-reload", test_blocked_reload_releases_generations);
    test_run("join/lagging-acks", test_selections_with_lagging_acks);
    test_run("join/dropped-selections-share-ack", test_dropped_selections_share_ack);
    test_run("join/grow-wrapped-history", test_grow_wrapped_history);
    test_run("join/checkpoint", test_checkpoint_selection);
    test_run("join/presets-match-native", test_presets_match_native);
    test_run("join/editable-presets", test_editable_presets);
    test_run("join/invalid", test_reject_invalid_joins);
}
