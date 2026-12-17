#include "fuzz.h"
#include "proto.h"
#include "util.h"

enum { MAX_DEPTH = 12 };

typedef struct {
    uint32_t field;
    uint32_t wire;
    uint64_t varint;
    size_t   len;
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
        static const uint32_t FIELDS[] = { 1, 5, 15, 16, 127, 2047, 2048, 262143, 262144, 536870911 };
        uint32_t f = FIELDS[(op >> 4) % (sizeof(FIELDS) / sizeof(FIELDS[0]))];

        switch (op % 6) {
        case 0: {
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
        case 1: {
            int at = plan_add(pl, f, PB_WIRE_I64);
            if (at < 0 || pb_fixed64(b, f, (uint64_t)op * 0x0101010101010101ull) != 0)
                return false;
            plan_attach(pl, parents[depth], at, &lasts[depth]);
            break;
        }
        case 2: {
            static const size_t L[] = { 0, 1, 126, 127, 128, 129, 16382, 16384, 16386 };
            size_t n = L[(op >> 1) % (sizeof(L) / sizeof(L[0]))];
            if (n > 1u << 16)
                return false;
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
        case 3:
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
        default:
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
