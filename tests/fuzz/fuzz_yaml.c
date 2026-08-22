/* The YAML parser. Its input is a ConfigMap rather than a log line, so the
 * threat is smaller -- but it is the largest hand-written parser in the tree,
 * it runs before anything else does, and a crash in it is an agent that will
 * not start on a node whose config was mangled in transit.
 */
#include "fuzz.h"
#include "yaml.h"

static void walk(yaml_node *n, unsigned depth)
{
    if (!n || depth > 128)
        return;
    sink_bytes(&n->kind, sizeof(n->kind));
    switch (n->kind) {
    case YAML_SCALAR:
        /* The length and the NUL have to agree: a scalar the parser measured
         * as longer than it terminated is a read off the end, later, in
         * whichever binder calls yaml_as_string on it. */
        sink_bytes(n->u.scalar.s, n->u.scalar.len);
        FUZZ_ASSERT(strlen(n->u.scalar.s) == n->u.scalar.len,
                    "a scalar's length and its NUL disagree");
        break;
    case YAML_SEQ:
        for (uint32_t i = 0; i < n->u.seq.count; i++)
            walk(n->u.seq.items[i], depth + 1);
        break;
    case YAML_MAP: {
        uint32_t seen = 0;
        for (yaml_pair *m = n->u.map.first; m; m = m->next, seen++) {
            sink_bytes(m->key, strlen(m->key));
            walk(m->value, depth + 1);
        }
        FUZZ_ASSERT(seen == n->u.map.count, "a map's count and its pair list disagree");
        break;
    }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    arena     *a = fuzz_scratch();
    yaml_error err;
    memset(&err, 0, sizeof(err));

    yaml_node *root = yaml_parse(a, (const char *)data, size, &err);
    if (root)
        walk(root, 0);
    else
        sink_bytes(err.msg, strlen(err.msg));
    return 0;
}
