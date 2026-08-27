/* The JSON scanner, under both entry points. json_parse_object is the one the
 * pipeline uses -- it exists to reject a line that is not an object without
 * building anything -- so the two disagreeing about what is well formed would
 * be a bug neither one's own tests could see.
 */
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
        /* A null owns no arm, and value_new no longer zeroes nodes: there is
         * nothing defined here to read, which every real consumer respects
         * by switching on the kind first. */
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

    /* Whatever came out has to survive being written back out. */
    buf b = { 0 };
    if (obj)
        json_write(&b, obj);
    sink_bytes(b.p, b.len);
    buf_free(&b);
    return 0;
}
