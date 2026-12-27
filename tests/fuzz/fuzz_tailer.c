#include <fcntl.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "fuzz.h"
#include "multiline.h"
#include "source.h"
#include "tailer.h"

#define POD_PATH "/var/log/pods/default_web-1_11111111-2222-3333-4444-555555555555/app/0.log"

static constexpr size_t READ_CHUNK = 64u * 1024u;
static constexpr size_t INPUT_MAX  = 16u * 1024u;
static constexpr size_t LINE_MAX[] = { 1024u * 1024u, 200u };
static constexpr size_t REC_MAX[]  = { 1024u * 1024u, 600u };

static constexpr uint32_t SEEN_MAX = 4096;

typedef struct {
    uint64_t ts_ns;
    uint64_t end_offset;
    uint64_t safe_end;
    uint64_t digest;
    uint32_t msg_len;
    uint32_t line_count;
    uint8_t  stream;
    bool     truncated;
    bool     reassembled;
    bool     joined;
    bool     malformed;
} seen;

typedef struct {
    seen     e[SEEN_MAX];
    uint32_t n;
    uint32_t total;
    uint32_t accepted;
    uint32_t refusals;
    uint32_t refused;
} capture;

static uint64_t digest_of(const char *p, size_t n)
{
    uint64_t h = 1469598103934665603u;
    for (size_t i = 0; i < n; i++) {
        h ^= (unsigned char)p[i];
        h *= 1099511628211u;
    }
    return h;
}

static bool collect(void *ud, const entry *e)
{
    capture *c   = ud;
    uint32_t bit = 1u << (c->accepted & 31u);

    if ((c->refusals & bit) && !(c->refused & bit)) {
        c->refused |= bit;
        return false;
    }

    if (c->n < SEEN_MAX) {
        seen *s        = &c->e[c->n++];
        s->ts_ns       = e->ts_ns;
        s->end_offset  = e->end_offset;
        s->safe_end    = e->safe_end;
        s->digest      = digest_of(e->msg, e->msg_len);
        s->msg_len     = (uint32_t)e->msg_len;
        s->line_count  = e->line_count;
        s->stream      = (uint8_t)e->stream;
        s->truncated   = e->truncated;
        s->reassembled = e->reassembled;
        s->joined      = e->joined;
        s->malformed   = e->malformed;
    }
    c->total++;
    c->accepted++;
    return true;
}

static const multiline_rule *rule_ret(void *ud, source *src)
{
    (void)src;
    return ud;
}

static uint64_t next_rand(uint64_t *s)
{
    uint64_t z = (*s += 0x9e3779b97f4a7c15u);
    z          = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9u;
    z          = (z ^ (z >> 27)) * 0x94d049bb133111ebu;
    return z ^ (z >> 31);
}

static void run(tailer *t, capture *out, const uint8_t *data, size_t len, size_t budget,
                uint64_t seed, bool vary)
{
    int fd = memfd_create("logagent-fuzz-tailer", MFD_CLOEXEC);
    if (fd < 0)
        abort();
    if (len && write(fd, data, len) != (ssize_t)len)
        abort();
    if (lseek(fd, 0, SEEK_SET) != 0)
        abort();

    source *src = source_new(POD_PATH, 1, 2, 64);
    if (!src)
        abort();
    src->fd = fd;

    t->emit_ud = out;

    for (unsigned guard = 0; guard < 200000u; guard++) {
        size_t want = budget;
        if (vary)
            want = (size_t)(next_rand(&seed) % 24u) + 1u;

        bool   blocked = false;
        size_t got     = tailer_pump(t, src, want, &blocked);
        if (got == 0 && !blocked)
            break;
    }

    src->retired = true;
    for (unsigned guard = 0; guard < 64u; guard++)
        if (tailer_flush(t, src))
            break;

    source_release(src);
    close(fd);
}

static void run_growing(tailer *t, capture *out, const uint8_t *data, size_t len, uint64_t seed)
{
    int fd = memfd_create("logagent-fuzz-tailer-grow", MFD_CLOEXEC);
    if (fd < 0)
        abort();

    source *src = source_new(POD_PATH, 1, 2, 64);
    if (!src)
        abort();
    src->fd    = fd;
    t->emit_ud = out;

    for (size_t at = 0; at <= len;) {
        size_t take = (size_t)(next_rand(&seed) % 48u) + 1u;
        if (take > len - at)
            take = len - at;
        if (take && pwrite(fd, data + at, take, (off_t)at) != (ssize_t)take)
            abort();
        at += take;

        src->maybe_more = true;
        src->eof        = false;

        for (unsigned guard = 0; guard < 100000u; guard++) {
            bool   blocked = false;
            size_t got     = tailer_pump(t, src, 64u, &blocked);
            if (got == 0 && !blocked)
                break;
        }
        if (at == len)
            break;
    }

    src->retired = true;
    for (unsigned guard = 0; guard < 64u; guard++)
        if (tailer_flush(t, src))
            break;

    source_release(src);
    close(fd);
}

static void compare(const capture *a, const capture *b, bool grouping)
{
    FUZZ_ASSERT(a->total == b->total,
                "the two readings produced a different number of entries");
    FUZZ_ASSERT(a->n == b->n, "the two readings recorded a different number of entries");
    for (uint32_t i = 0; i < a->n; i++) {
        const seen *x = &a->e[i], *y = &b->e[i];
        FUZZ_ASSERT(x->msg_len == y->msg_len, "an entry came out a different length");
        FUZZ_ASSERT(x->digest == y->digest, "an entry came out with different bytes");
        FUZZ_ASSERT(x->end_offset == y->end_offset,
                    "an entry would checkpoint at a different offset");
        FUZZ_ASSERT(x->safe_end == y->safe_end,
                    "an entry would let the checkpoint settle at a different offset");
        if (!grouping && !x->malformed)
            FUZZ_ASSERT(x->ts_ns == y->ts_ns, "an entry came out with a different timestamp");
        FUZZ_ASSERT(x->stream == y->stream, "an entry came out on a different stream");
        FUZZ_ASSERT(x->line_count == y->line_count, "an entry counted its lines differently");
        FUZZ_ASSERT(x->truncated == y->truncated, "an entry disagreed about being cut");
        FUZZ_ASSERT(x->reassembled == y->reassembled,
                    "an entry disagreed about being rebuilt from fragments");
        FUZZ_ASSERT(x->joined == y->joined, "an entry disagreed about being joined");
        FUZZ_ASSERT(x->malformed == y->malformed, "an entry disagreed about parsing");
    }
}

static void check_offsets(const capture *c, size_t len)
{
    static uint8_t ended[INPUT_MAX / 8u + 1u];
    memset(ended, 0, sizeof(ended));
    uint64_t last_safe = 0;
    for (uint32_t i = 0; i < c->n; i++) {
        uint64_t end = c->e[i].end_offset;
        FUZZ_ASSERT(end <= len, "an entry ends past the end of its file");
        FUZZ_ASSERT(!(ended[end / 8u] >> (end % 8u) & 1u), "two entries share an identity");
        ended[end / 8u] |= (uint8_t)(1u << (end % 8u));
        FUZZ_ASSERT(c->e[i].safe_end <= end, "an entry would settle the checkpoint past its own end");
        FUZZ_ASSERT(c->e[i].safe_end >= last_safe,
                    "an entry would settle the checkpoint behind the one before it");
        last_safe = c->e[i].safe_end;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static tailer  tailers[2];
    static bool    ready;
    static capture whole, split, growing;

    if (size < 2)
        return 0;

    if (!ready) {
        for (size_t i = 0; i < _Countof(tailers); i++)
            if (!tailer_init(&tailers[i], READ_CHUNK, LINE_MAX[i], REC_MAX[i], collect, nullptr))
                abort();
        ready = true;
    }
    tailer *t = &tailers[data[0] >> 2 & 1];

    static const multiline_mode MODES[] = { ML_NONE, ML_TIMESTAMP, ML_INDENTED, ML_AUTO };
    multiline_rule              rule    = {
                        .mode             = MODES[data[0] % _Countof(MODES)],
                        .flush_timeout_ms = 60000,
                        .max_lines        = 16,
                        .max_bytes        = 8192,
    };
    tailer_set_multiline(t, rule.mode == ML_NONE ? nullptr : rule_ret, &rule);

    uint64_t       seed = data[1];
    const uint8_t *body = data + 2;
    size_t         len  = size - 2;
    if (len > INPUT_MAX)
        len = INPUT_MAX;

    uint32_t refusals = (uint32_t)next_rand(&seed);

    memset(&whole, 0, sizeof(whole));
    memset(&split, 0, sizeof(split));
    memset(&growing, 0, sizeof(growing));
    whole.refusals = split.refusals = growing.refusals = refusals;

    run(t, &whole, body, len, len + READ_CHUNK, seed, false);
    run(t, &split, body, len, 0, seed | 1u, true);
    run_growing(t, &growing, body, len, seed | 3u);

    bool grouping = rule.mode != ML_NONE;
    compare(&whole, &split, grouping);
    compare(&whole, &growing, grouping);
    check_offsets(&whole, len);

    sink_u64(whole.total);
    sink_bytes(whole.e, whole.n * sizeof(whole.e[0]));
    return 0;
}
