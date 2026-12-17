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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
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

    buf b = { 0 };
    if (obj)
        json_write(&b, obj);
    sink_bytes(b.p, b.len);
    buf_free(&b);
    return 0;
}
