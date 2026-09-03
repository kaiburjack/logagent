/* The protobuf writer, and whether what it wrote is what a reader finds.
 *
 * The reader has its own target; this is the other half, and it was the one
 * with no round-trip check anywhere. The writer's interesting part is not the
 * scalars, it is pb_begin/pb_end: the length of a nested message is written
 * before the body exists, guessed at one varint width, and rewritten when the
 * body turns out to need another -- a memmove over everything already
 * emitted. A wrong length there is not a crash. It is a message the server
 * reads as some other message, which is the failure that reaches a user as
 * "half the batch went missing" and reaches a maintainer as nothing at all.
 *
 * So the input is read as a script: each byte says what to write next, and
 * nesting follows the script's own shape. Then the buffer is walked with the
 * reader and every frame has to close exactly where the script said it would.
 */
#include "fuzz.h"
#include "proto.h"
#include "util.h"

enum { MAX_DEPTH = 12 };

/* What the script asked for, so the walk can check the buffer against it. */
typedef struct {
    uint32_t field;
    uint32_t wire;
    uint64_t varint; /* for a scalar */
    size_t   len;    /* for a length-delimited leaf */
    int      first_child;
    int      next;
} node;

enum { MAX_NODES = 256 };

typedef struct {
    node     n[MAX_NODES];
    uint32_t count;
} plan;

static int plan_add(plan *pl, uint32_t field, uint32_t wire)
{
    if (pl->count >= MAX_NODES)
        return -1;
    int at              = (int)pl->count++;
    pl->n[at].field       = field;
    pl->n[at].wire        = wire;
    pl->n[at].varint      = 0;
    pl->n[at].len         = 0;
    pl->n[at].first_child = -1;
    pl->n[at].next        = -1;
    return at;
}

static void plan_attach(plan *pl, int parent, int child, int *last)
{
    if (parent < 0) {
        if (*last >= 0)
            pl->n[*last].next = child;
    } else if (pl->n[parent].first_child < 0) {
        pl->n[parent].first_child = child;
    } else if (*last >= 0) {
        pl->n[*last].next = child;
    }
    *last = child;
}

/* Writes what the script says and records it, returning false when the buffer
 * or the plan is full -- neither is a finding. */
static bool build(buf *b, plan *pl, const uint8_t *data, size_t size)
{
    size_t markers[MAX_DEPTH];
    int    parents[MAX_DEPTH];
    int    lasts[MAX_DEPTH];
    bool   big[MAX_DEPTH];
    unsigned depth = 0;
    parents[0]     = -1;
    lasts[0]       = -1;

    for (size_t i = 0; i < size; i++) {
        uint8_t op = data[i];
        /* Field numbers spread across the varint widths of a tag: 1, 16,
         * 2048 and 262144 are where the key grows a byte. */
        static const uint32_t FIELDS[] = { 1, 5, 15, 16, 127, 2047, 2048, 262143, 262144, 536870911 };
        uint32_t f = FIELDS[(op >> 4) % (sizeof(FIELDS) / sizeof(FIELDS[0]))];

        switch (op % 6) {
        case 0: { /* a varint, at a magnitude the encoding cares about */
            static const uint64_t V[] = { 0, 1, 127, 128, 16383, 16384, 0xffffffffull,
                                          0xffffffffffffffffull };
            uint64_t v = V[(op >> 1) % (sizeof(V) / sizeof(V[0]))];
            int      at = plan_add(pl, f, PB_WIRE_VARINT);
            if (at < 0 || pb_uint64(b, f, v) != 0)
                return false;
            pl->n[at].varint = v;
            plan_attach(pl, parents[depth], at, &lasts[depth]);
            break;
        }
        case 1: { /* a fixed64 */
            int at = plan_add(pl, f, PB_WIRE_I64);
            if (at < 0 || pb_fixed64(b, f, (uint64_t)op * 0x0101010101010101ull) != 0)
                return false;
            plan_attach(pl, parents[depth], at, &lasts[depth]);
            break;
        }
        case 2: { /* bytes, at the lengths where the length varint grows */
            static const size_t L[] = { 0, 1, 126, 127, 128, 129, 16382, 16384, 16386 };
            size_t n = L[(op >> 1) % (sizeof(L) / sizeof(L[0]))];
            if (n > 1u << 16)
                return false;
            /* fuzz_scratch() resets on every call, which is fine here: the
             * bytes are copied into the buffer before the next one. */
            char *tmp = arena_calloc(fuzz_scratch(), n ? n : 1);
            if (!tmp)
                return false;
            for (size_t k = 0; k < n; k++)
                tmp[k] = (char)(k + op);
            int at = plan_add(pl, f, PB_WIRE_LEN);
            if (at < 0 || pb_bytes(b, f, tmp, n) != 0)
                return false;
            pl->n[at].len = n;
            plan_attach(pl, parents[depth], at, &lasts[depth]);
            break;
        }
        case 3:   /* open a nested message, one way or the other */
        case 4: {
            if (depth + 1 >= MAX_DEPTH)
                break;
            int at = plan_add(pl, f, PB_WIRE_LEN);
            if (at < 0)
                return false;
            bool wide = (op % 6) == 4;
            if ((wide ? pb_begin_big(b, f, &markers[depth]) : pb_begin(b, f, &markers[depth])) != 0)
                return false;
            big[depth] = wide;
            plan_attach(pl, parents[depth], at, &lasts[depth]);
            depth++;
            parents[depth] = at;
            lasts[depth]   = -1;
            break;
        }
        default: /* close one */
            if (depth == 0)
                break;
            depth--;
            if ((big[depth] ? pb_end_big(b, markers[depth]) : pb_end(b, markers[depth])) != 0)
                return false;
            break;
        }
    }
    while (depth > 0) {
        depth--;
        if ((big[depth] ? pb_end_big(b, markers[depth]) : pb_end(b, markers[depth])) != 0)
            return false;
    }
    return true;
}

/* Walks the bytes against the plan: same fields, same order, same values, and
 * a nested message whose frame ends exactly where its children do. */
static void verify(const void *data, size_t len, const plan *pl, int first)
{
    pb_reader r;
    pb_field  f;
    pb_read_init(&r, data, len);

    int at = first;
    while (at >= 0) {
        FUZZ_ASSERT(pb_read(&r, &f), "the writer emitted fewer fields than it was asked for");
        FUZZ_ASSERT(f.field == pl->n[at].field, "a field number came back changed");
        FUZZ_ASSERT(f.wire == pl->n[at].wire, "a wire type came back changed");
        if (f.wire == PB_WIRE_VARINT)
            FUZZ_ASSERT(f.varint == pl->n[at].varint, "a varint came back changed");
        if (f.wire == PB_WIRE_LEN) {
            FUZZ_ASSERT((const uint8_t *)f.data >= (const uint8_t *)data &&
                            (const uint8_t *)f.data + f.len <= (const uint8_t *)data + len,
                        "a length-delimited field pointing outside the message");
            if (pl->n[at].first_child >= 0)
                verify(f.data, f.len, pl, pl->n[at].first_child);
            else
                FUZZ_ASSERT(f.len == pl->n[at].len, "a byte string came back a different length");
        }
        sink_bytes(&f, sizeof f);
        at = pl->n[at].next;
    }
    /* And nothing after the last one: a frame that closed too late would show
     * up here as a field the plan never asked for. */
    FUZZ_ASSERT(!pb_read(&r, &f), "the writer emitted more than it was asked for");
    FUZZ_ASSERT(pb_read_ok(&r), "the writer produced bytes its own reader refuses");
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size > 4096)
        size = 4096;

    buf  b  = BUF_INIT;
    plan pl = { .count = 0 };
    if (build(&b, &pl, data, size) && pl.count > 0)
        verify(b.p, b.len, &pl, 0);
    sink_bytes(b.p, b.len);
    buf_free(&b);
    return 0;
}
