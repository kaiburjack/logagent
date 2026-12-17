#include <string.h>

#include "suites.h"
#include "test.h"
#include "yaml.h"

static arena      g_arena;
static yaml_error g_err;

static yaml_node *parse(const char *text)
{
    arena_reset(&g_arena);
    return yaml_parse(&g_arena, text, strlen(text), &g_err);
}

/* Checks that a document is rejected, and that the error names line
 * `want_line` if it is not negative. */
static void reject(const char *text, int want_line)
{
    yaml_node *n = parse(text);
    CHECK(n == nullptr);
    if (n)
        return;
    CHECK(g_err.msg[0] != '\0');
    if (want_line >= 0)
        CHECK_U64((uint64_t)g_err.line, (uint64_t)want_line);
}

static const char *scalar_of(yaml_node *map, const char *key)
{
    yaml_node  *n = yaml_map_get(map, key);
    const char *s = nullptr;
    if (n)
        yaml_as_string(n, &s);
    return s;
}

static void test_flat_map(void)
{
    yaml_node *n = parse("a: 1\nb: two\nc: three words here\n");
    CHECK(n != nullptr);
    if (!n)
        return;
    CHECK(n->kind == YAML_MAP);
    CHECK_U64(n->u.map.count, 3);
    CHECK_STR(scalar_of(n, "a"), "1");
    CHECK_STR(scalar_of(n, "b"), "two");
    /* A plain scalar takes the rest of its line, including spaces. */
    CHECK_STR(scalar_of(n, "c"), "three words here");
    CHECK(yaml_map_get(n, "missing") == nullptr);
}

static void test_nested_map(void)
{
    yaml_node *n = parse("input:\n"
                         "  pods_dir: /var/log/pods\n"
                         "  nested:\n"
                         "    deep: yes\n"
                         "other: 1\n");
    CHECK(n != nullptr);
    if (!n)
        return;

    yaml_node *in = yaml_map_get(n, "input");
    CHECK(in && in->kind == YAML_MAP);
    CHECK_STR(scalar_of(in, "pods_dir"), "/var/log/pods");

    yaml_node *deep = yaml_map_get(in, "nested");
    CHECK(deep && deep->kind == YAML_MAP);
    CHECK_STR(scalar_of(deep, "deep"), "yes");

    /* Going back to column zero continues the outer map. */
    CHECK_STR(scalar_of(n, "other"), "1");
}

static void test_block_sequence(void)
{
    yaml_node *n = parse("keys:\n  - one\n  - two\n  - three\n");
    CHECK(n != nullptr);
    if (!n)
        return;

    yaml_node *s = yaml_map_get(n, "keys");
    CHECK(s && s->kind == YAML_SEQ);
    if (!s || s->kind != YAML_SEQ)
        return;
    CHECK_U64(s->u.seq.count, 3);
    CHECK_STR(s->u.seq.items[0]->u.scalar.s, "one");
    CHECK_STR(s->u.seq.items[2]->u.scalar.s, "three");
}

/* Checks "- key: value" with more keys aligned under it. Every list of sinks
 * or routes uses this form. */
static void test_sequence_of_maps(void)
{
    yaml_node *n = parse("sinks:\n"
                         "  - name: loki\n"
                         "    type: loki\n"
                         "  - name: gcp\n"
                         "    type: cloud_logging\n");
    CHECK(n != nullptr);
    if (!n)
        return;

    yaml_node *s = yaml_map_get(n, "sinks");
    CHECK(s && s->kind == YAML_SEQ);
    if (!s || s->kind != YAML_SEQ)
        return;
    CHECK_U64(s->u.seq.count, 2);
    CHECK(s->u.seq.items[0]->kind == YAML_MAP);
    CHECK_STR(scalar_of(s->u.seq.items[0], "name"), "loki");
    CHECK_STR(scalar_of(s->u.seq.items[0], "type"), "loki");
    CHECK_STR(scalar_of(s->u.seq.items[1], "name"), "gcp");
    CHECK_STR(scalar_of(s->u.seq.items[1], "type"), "cloud_logging");
}

static void test_nested_block_in_sequence(void)
{
    yaml_node *n = parse("routes:\n"
                         "  - match:\n"
                         "      namespace: kube-system\n"
                         "    sinks:\n"
                         "      - loki\n");
    CHECK(n != nullptr);
    if (!n)
        return;

    yaml_node *r = yaml_map_get(n, "routes");
    CHECK(r && r->kind == YAML_SEQ && r->u.seq.count == 1);
    if (!r || r->kind != YAML_SEQ || r->u.seq.count != 1)
        return;

    yaml_node *m = yaml_map_get(r->u.seq.items[0], "match");
    CHECK(m && m->kind == YAML_MAP);
    CHECK_STR(scalar_of(m, "namespace"), "kube-system");

    yaml_node *sinks = yaml_map_get(r->u.seq.items[0], "sinks");
    CHECK(sinks && sinks->kind == YAML_SEQ && sinks->u.seq.count == 1);
    if (sinks && sinks->kind == YAML_SEQ && sinks->u.seq.count == 1)
        CHECK_STR(sinks->u.seq.items[0]->u.scalar.s, "loki");
}

static void test_flow_collections(void)
{
    yaml_node *n = parse("checkpoint: { path: /var/lib/x, interval: 5s }\n"
                         "keys: [level, severity, lvl]\n"
                         "empty_map: {}\n"
                         "empty_seq: []\n"
                         "nested: { a: [1, 2], b: { c: d } }\n");
    CHECK(n != nullptr);
    if (!n)
        return;

    yaml_node *cp = yaml_map_get(n, "checkpoint");
    CHECK(cp && cp->kind == YAML_MAP);
    CHECK_STR(scalar_of(cp, "path"), "/var/lib/x");
    CHECK_STR(scalar_of(cp, "interval"), "5s");

    yaml_node *keys = yaml_map_get(n, "keys");
    CHECK(keys && keys->kind == YAML_SEQ);
    if (keys && keys->kind == YAML_SEQ) {
        CHECK_U64(keys->u.seq.count, 3);
        CHECK_STR(keys->u.seq.items[1]->u.scalar.s, "severity");
    }

    CHECK(yaml_map_get(n, "empty_map")->u.map.count == 0);
    CHECK(yaml_map_get(n, "empty_seq")->u.seq.count == 0);

    yaml_node *nested = yaml_map_get(n, "nested");
    yaml_node *b      = yaml_map_get(nested, "b");
    CHECK(b && b->kind == YAML_MAP);
    CHECK_STR(scalar_of(b, "c"), "d");
}

static void test_quoting_and_comments(void)
{
    yaml_node *n = parse("# leading comment\n"
                         "plain: hello # trailing comment\n"
                         "hashed: \"a # b\"\n"
                         "escaped: \"line\\nbreak\\ttab\"\n"
                         "single: 'it''s here'\n"
                         "paired: 'it''s # inside' # note\n"
                         "apo: don't-match-* # note\n"
                         "url: http://loki.loki-dev:3100/loki/api/v1/push\n"
                         "\n"
                         "   # indented comment on its own line\n"
                         "after: 1\n");
    CHECK(n != nullptr);
    if (!n)
        return;

    CHECK_STR(scalar_of(n, "plain"), "hello");
    CHECK_STR(scalar_of(n, "hashed"), "a # b");
    CHECK_STR(scalar_of(n, "escaped"), "line\nbreak\ttab");
    CHECK_STR(scalar_of(n, "single"), "it's here");
    /* '' is an escaped apostrophe, so the scalar is still open at the '#'. */
    CHECK_STR(scalar_of(n, "paired"), "it's # inside");
    /* An apostrophe inside a plain scalar is a normal character, not a
     * quote. The comment after it is still removed. */
    CHECK_STR(scalar_of(n, "apo"), "don't-match-*");
    /* The first ':' followed by a space is the separator, so a URL stays
     * intact. */
    CHECK_STR(scalar_of(n, "url"), "http://loki.loki-dev:3100/loki/api/v1/push");
    CHECK_STR(scalar_of(n, "after"), "1");
}

static void test_conversions(void)
{
    yaml_node *n = parse("t: true\nf: no\nnum: 1_000\nsize: 64KB\ndur: 250ms\nbad: hello\n"
                         "und: _\n");
    CHECK(n != nullptr);
    if (!n)
        return;

    bool     b = false;
    uint64_t v = 0;

    CHECK(yaml_as_bool(yaml_map_get(n, "t"), &b) && b);
    CHECK(yaml_as_bool(yaml_map_get(n, "f"), &b) && !b);
    CHECK(yaml_as_u64(yaml_map_get(n, "num"), &v));
    CHECK_U64(v, 1000);
    /* Underscores alone are not a number, so they do not parse as zero. */
    CHECK(!yaml_as_u64(yaml_map_get(n, "und"), &v));
    CHECK(yaml_as_size(yaml_map_get(n, "size"), &v));
    CHECK_U64(v, 65536);
    CHECK(yaml_as_duration(yaml_map_get(n, "dur"), &v));
    CHECK_U64(v, 250);

    CHECK(!yaml_as_bool(yaml_map_get(n, "bad"), &b));
    CHECK(!yaml_as_u64(yaml_map_get(n, "bad"), &v));
    CHECK(!yaml_as_size(yaml_map_get(n, "bad"), &v));
}

static void test_unused_keys(void)
{
    yaml_node *n = parse("known: 1\ntypo: 2\n");
    CHECK(n != nullptr);
    if (!n)
        return;

    const char *key  = nullptr;
    int         line = 0;

    /* Before anything is read, the first key is unused. */
    CHECK(yaml_unused_key(n, &key, &line));
    CHECK_STR(key, "known");

    yaml_map_get(n, "known");
    CHECK(yaml_unused_key(n, &key, &line));
    CHECK_STR(key, "typo");
    CHECK_U64((uint64_t)line, 2);

    yaml_map_get(n, "typo");
    CHECK(!yaml_unused_key(n, &key, &line));
}

static void test_empty_documents(void)
{
    yaml_node *n = parse("");
    CHECK(n != nullptr && n->kind == YAML_MAP && n->u.map.count == 0);

    n = parse("# only a comment\n\n   \n");
    CHECK(n != nullptr && n->kind == YAML_MAP && n->u.map.count == 0);

    /* A leading document marker is accepted, but multiple documents are
     * not. */
    n = parse("---\na: 1\n");
    CHECK(n != nullptr);
    if (n)
        CHECK_STR(scalar_of(n, "a"), "1");
}

static void test_rejections(void)
{
    reject("a: 1\n\tb: 2\n", 2);                 /* tab indentation */
    reject("a: 1\na: 2\n", 2);                   /* duplicate key */
    reject("a: 1\n  b: 2\n", 2);                 /* unexpected indentation */
    reject("just a bare scalar\n", 1);           /* not a "key: value" */
    reject("a: \"unterminated\n", 1);            /* open quote */
    reject("a: { b: 1\n", 1);                    /* open flow map */
    reject("a: [1, 2\n", 1);                     /* open flow sequence */
    reject("a: \"bad \\q escape\"\n", 1);        /* unknown escape */
    reject("a: \"embedded \\0 nul\"\n", 1);      /* a NUL through an escape */
    reject("a: 1\n---\nb: 2\n", 2);              /* second document */
    reject("a: [1, 2] trailing\n", 1);           /* text after a flow value */
    reject("a:\n  - x\n  y: 1\n", 3);            /* map entry inside a sequence */
    /* Anchors, aliases and tags are refused. Read as text, they would give a
     * URL of "*loki" that -t accepts but the sink refuses at startup. */
    reject("a: *loki\n", 1);
    reject("a: &loki http://x\n", 1);
    reject("a: !!int 5\n", 1);
    reject("a: [*x]\n", 1);
}

/* Checks that a NUL byte in the document is refused. Fuzzing found this case.
 * A scalar has both a length and a terminator, and a NUL makes the two
 * describe different strings from that byte on. A key could then hide from
 * the unknown-setting check, which reads it one way, while the duplicate
 * check reads it the other way. */
static void test_nul_byte(void)
{
    static const char doc[] = "a: 1\nb\0hidden: 2\n";

    arena_reset(&g_arena);
    CHECK(yaml_parse(&g_arena, doc, sizeof(doc) - 1, &g_err) == nullptr);
    CHECK(strstr(g_err.msg, "NUL") != nullptr);
    CHECK_U64((uint64_t)g_err.line, 2);

    /* A NUL as the last byte is also refused, because the document is
     * defined by its length, not by a terminator. */
    static const char tail[] = "a: 1\n\0";
    arena_reset(&g_arena);
    CHECK(yaml_parse(&g_arena, tail, sizeof(tail) - 1, &g_err) == nullptr);
}

/* Checks that a document nested past the nesting limit is refused, instead
 * of parsed with a stack that keeps growing. */
static void test_depth_limit(void)
{
    buf b = BUF_INIT;
    for (int i = 0; i < 60; i++)
        MUST_OK(buf_puts(&b, "["));
    MUST_OK(buf_puts(&b, "x"));
    for (int i = 0; i < 60; i++)
        MUST_OK(buf_puts(&b, "]"));

    buf doc = BUF_INIT;
    MUST_OK(buf_puts(&doc, "a: "));
    MUST_OK(buf_append(&doc, b.p, b.len));
    MUST_OK(buf_putc(&doc, '\n'));

    arena_reset(&g_arena);
    CHECK(yaml_parse(&g_arena, doc.p, doc.len, &g_err) == nullptr);

    buf_free(&b);
    buf_free(&doc);
}

/* Checks that a byte-order mark at the start of the document is removed.
 *
 * Windows editors add one and then never show it. If it stayed, it would
 * become part of the first key, and the whole first section would be reported
 * as an unknown setting. The name looks correct in the error message, so the
 * agent would report that "input" is not a known key in a document whose
 * first word is input. */
static void test_byte_order_mark(void)
{
    yaml_node *n = parse("\xEF\xBB\xBF" "input:\n  pods_dir: /a\n");
    CHECK(n != nullptr);
    if (n) {
        yaml_node *in = yaml_map_get(n, "input");
        CHECK(in != nullptr);
        if (in)
            CHECK_STR(scalar_of(in, "pods_dir"), "/a");
    }

    /* Only one BOM is removed, and only at the very start. A BOM anywhere
     * else is content, and removing a second one would corrupt a value that
     * really begins with U+FEFF. */
    n = parse("a: \xEF\xBB\xBF" "b\n");
    CHECK(n != nullptr);
    if (n)
        CHECK_STR(scalar_of(n, "a"), "\xEF\xBB\xBF" "b");

    n = parse("\xEF\xBB\xBF" "\xEF\xBB\xBF" "a: 1\n");
    CHECK(n != nullptr);
    if (n)
        CHECK_STR(scalar_of(n, "\xEF\xBB\xBF" "a"), "1");

    /* A document that contains only a BOM is an empty document, not a parse
     * error and not a map with one key named "". */
    n = parse("\xEF\xBB\xBF");
    CHECK(n != nullptr);
    if (n) {
        CHECK(n->kind == YAML_MAP);
        CHECK_U64(n->u.map.count, 0);
    }

    /* A truncated BOM is left unchanged, not partly removed. */
    n = parse("\xEF\xBB" "a: 1\n");
    CHECK(n != nullptr);
    if (n)
        CHECK_STR(scalar_of(n, "\xEF\xBB" "a"), "1");
}

void suite_yaml(void)
{
    arena_init(&g_arena, 16 * 1024);

    test_run("yaml/flat-map", test_flat_map);
    test_run("yaml/nested-map", test_nested_map);
    test_run("yaml/block-sequence", test_block_sequence);
    test_run("yaml/sequence-of-maps", test_sequence_of_maps);
    test_run("yaml/nested-block-in-sequence", test_nested_block_in_sequence);
    test_run("yaml/flow-collections", test_flow_collections);
    test_run("yaml/quoting-and-comments", test_quoting_and_comments);
    test_run("yaml/conversions", test_conversions);
    test_run("yaml/unused-keys", test_unused_keys);
    test_run("yaml/empty-documents", test_empty_documents);
    test_run("yaml/rejections", test_rejections);
    test_run("yaml/nul-byte", test_nul_byte);
    test_run("yaml/depth-limit", test_depth_limit);
    test_run("yaml/byte-order-mark", test_byte_order_mark);

    arena_free(&g_arena);
}
