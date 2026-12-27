#include "fuzz.h"
#include "json.h"

static void walk(const json_value *v, unsigned depth)
{
    if (!v || depth > 128)
        return;
    sink_bytes(&v->kind, sizeof(v->kind));
    switch (v->kind) {
    case JSON_STRING:
        sink_bytes(v->u.str.s, v->u.str.len);
        break;
    case JSON_NUMBER:
        sink_bytes(v->u.num.raw, v->u.num.raw_len);
        sink_u64((uint64_t)v->u.num.i);
        break;
    case JSON_ARRAY:
        for (uint32_t i = 0; i < v->u.arr.count; i++)
            walk(v->u.arr.items[i], depth + 1);
        break;
    case JSON_OBJECT:
        for (const json_member *m = v->u.obj.first; m; m = m->next) {
            sink_bytes(m->key, m->key_len);
            walk(m->value, depth + 1);
        }
        break;
    case JSON_BOOL:
        sink_bool(v->u.b);
        break;
    case JSON_NULL:
        break;
    }
}

static bool capture(void *ud, const json_value *event)
{
    json_write(ud, event);
    return true;
}

static void check_lines(const uint8_t *data, size_t size)
{
    if (!size || !memchr(data, '\n', size))
        return;
    const char *s = (const char *)data;
    size_t limit = data[0] ? data[0] : size + 1;
    size_t step = 1u + data[size / 2];
    buf whole = BUF_INIT, split = BUF_INIT;
    json_lines lines;
    json_lines_init(&lines);
    bool ok = json_lines_feed(&lines, s, size, limit, capture, &whole);
    if (ok)
        ok = json_lines_feed(&lines, "\n", 1, limit, capture, &whole);
    json_lines_reset(&lines);
    bool parts_ok = true;
    for (size_t i = 0; parts_ok && i < size; i += step)
        parts_ok = json_lines_feed(&lines, s + i, LA_MIN(size - i, step), limit, capture, &split);
    if (parts_ok)
        parts_ok = json_lines_feed(&lines, "\n", 1, limit, capture, &split);
    FUZZ_ASSERT(ok == parts_ok, "the frame limit depends on the chunk boundaries");
    FUZZ_ASSERT(whole.len == split.len && (!whole.len || !memcmp(whole.p, split.p, whole.len)),
                "the events depend on the chunk boundaries");
    json_lines_free(&lines);
    buf_free(&whole);
    buf_free(&split);
}

static void check_nested_text(arena *a, const char *text, size_t len, const json_value *obj)
{
    json_scan sc;
    if (!json_scan_begin(&sc, a, text, len))
        return;
    sc.nested_as_text    = true;
    const json_member *m = obj ? obj->u.obj.first : nullptr;
    const char        *key;
    size_t             key_len;
    json_scalar        v;
    int                rc;
    while ((rc = json_scan_next(&sc, &key, &key_len, &v)) > 0) {
        if (!obj || (v.kind != JSON_OBJECT && v.kind != JSON_ARRAY)) {
            m = m ? m->next : nullptr;
            continue;
        }
        FUZZ_ASSERT(m && m->value->kind == v.kind, "the kind of a nested value changed");
        FUZZ_ASSERT(!v.s != !v.nested, "a nested value is neither text nor a tree, or both");
        if (v.s) {
            buf written = BUF_INIT;
            json_write(&written, m->value);
            FUZZ_ASSERT(written.len == v.len && !memcmp(written.p, v.s, v.len),
                        "the text of a nested value differs from its written form");
            buf_free(&written);
        }
        m = m->next;
    }
    FUZZ_ASSERT((rc == 0) == (obj != nullptr), "text for nested values changed what is accepted");
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    check_lines(data, size);
    arena *a = fuzz_scratch();

    walk(json_parse(a, (const char *)data, size), 0);

    const json_value *obj = json_parse_object(a, (const char *)data, size);
    if (obj) {
        FUZZ_ASSERT(obj->kind == JSON_OBJECT,
                    "json_parse_object returned something that is not an object");
        walk(obj, 0);
    }

    json_scan sc;
    if (json_scan_begin(&sc, a, (const char *)data, size)) {
        const json_member *m = obj ? obj->u.obj.first : nullptr;
        for (;;) {
            const char *key;
            size_t      key_len;
            json_scalar v;
            int         rc = json_scan_next(&sc, &key, &key_len, &v);
            if (rc < 0) {
                FUZZ_ASSERT(obj == nullptr, "the scanner refused a line the tree took");
                break;
            }
            if (rc == 0) {
                FUZZ_ASSERT(obj != nullptr, "the scanner took a line the tree refused");
                FUZZ_ASSERT(m == nullptr, "the scanner ended before the tree's members did");
                break;
            }
            if (!obj)
                continue;
            FUZZ_ASSERT(m != nullptr, "the scanner handed over more members than the tree");
            FUZZ_ASSERT(m->key_len == key_len && memcmp(m->key, key, key_len) == 0,
                        "the scanner's key differs from the tree's");
            FUZZ_ASSERT(m->value->kind == v.kind, "the scanner's kind differs from the tree's");
            switch (v.kind) {
            case JSON_STRING:
                FUZZ_ASSERT(m->value->u.str.len == v.len &&
                                memcmp(m->value->u.str.s, v.s, v.len) == 0,
                            "the scanner's string differs from the tree's");
                break;
            case JSON_NUMBER:
                FUZZ_ASSERT(m->value->u.num.raw_len == v.len &&
                                memcmp(m->value->u.num.raw, v.s, v.len) == 0 &&
                                m->value->u.num.is_int == v.is_int &&
                                (!v.is_int || m->value->u.num.i == v.i),
                            "the scanner's number differs from the tree's");
                break;
            case JSON_BOOL:
                FUZZ_ASSERT(m->value->u.b == v.b, "the scanner's bool differs from the tree's");
                break;
            case JSON_NULL:
                break;
            default: {
                buf x = { 0 }, y = { 0 };
                json_write(&x, m->value);
                json_write(&y, v.nested);
                FUZZ_ASSERT(x.len == y.len && memcmp(x.p, y.p, x.len) == 0,
                            "the scanner's nested value differs from the tree's");
                buf_free(&x);
                buf_free(&y);
                break;
            }
            }
            m = m->next;
        }
    } else {
        FUZZ_ASSERT(obj == nullptr, "the scanner declined a line the tree took");
    }
    check_nested_text(a, (const char *)data, size, obj);

    buf b = { 0 };
    if (obj)
        json_write(&b, obj);
    sink_bytes(b.p, b.len);
    buf_free(&b);
    return 0;
}
