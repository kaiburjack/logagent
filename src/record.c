#include "record.h"

#include "util.h"
#include "workload.h"

const char *const WORKLOAD_KEYS[WL_COUNT] = { "app", "instance",
                                              "component" };
const size_t WORKLOAD_KEY_LENS[WL_COUNT] = { sizeof("app") - 1, sizeof("instance") - 1,
                                             sizeof("component") - 1 };

#include <stdlib.h>
#include <string.h>

#if defined(__SANITIZE_ADDRESS__)
#define RECORD_ASAN 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define RECORD_ASAN 1
#endif
#endif
#if defined(RECORD_ASAN)
#include <sanitizer/asan_interface.h>
#endif

static uint64_t g_live_bytes;
static uint64_t g_live_count;

/* Released records are kept for the records that follow, rather than handed
 * back to malloc at once -- where malloc is musl's, which the shipping image
 * links.
 *
 * A record is the one allocation a line costs, and records are released in
 * waves: each push a sink completes drops the last reference to all of its
 * batch at once. musl's allocator unmaps a group of slots as soon as all of
 * them are free while another group of their size has room, so each wave
 * handed its pages back to the kernel and the lines after it mapped and
 * faulted them in again. Kept here by size, a released record's block is the
 * block of the next record of about its length.
 *
 * glibc keeps freed chunks of this size in its own bins and hands them out
 * again as fast as this would, so beside it a cache only holds memory those
 * bins could have reused for anything else: under glibc it is off.
 *
 * What is kept is bounded twice. Kept and live together stay under the most
 * live records held in this checkpoint interval and the one before, so the
 * cache never takes the records past what they took lately, and once nothing
 * has been held for two intervals nothing is kept. And kept alone stay under
 * CACHE_KEEP: on a node of 110 containers, three of them writing 3,000 lines
 * a second to Cloud Logging, a wave is about a quarter of a megabyte, and
 * keeping that much is what takes the page faults from 186 a second to 36 and
 * the agent's processor time down by a quarter, for 6% more memory at its
 * peak. Keeping as much as the first bound allows -- every wave whole --
 * saves little more processor time for twice the memory; keeping a quarter
 * of it saves a twentieth (tools/perf/drills/abprod.sh). */

/* The sizes kept are musl's own size classes, so that a block rounded up to
 * its class is the slot malloc would give that record anyway, and keeping one
 * costs nothing a live record of the class does not. musl's classes are units
 * of sixteen bytes, holding the block and a four-byte header; up to four
 * kilobytes, these. */
static const uint16_t CLASS_UNITS[] = { 1,  2,  3,  4,  5,  6,  7,  8,   9,   10,  12,  15,  18,  20,
                                        25, 31, 36, 42, 50, 63, 72, 84, 102, 127, 146, 170, 204, 255 };
static constexpr size_t   CACHE_CLASSES = sizeof(CLASS_UNITS) / sizeof(CLASS_UNITS[0]);
static constexpr size_t   CACHE_MAX     = 16u * 255u - 4u;
static constexpr uint64_t CACHE_KEEP    = 256u * 1024u;

typedef struct {
    void    *head; /* each block's first bytes hold the next one */
    uint32_t count;
} cache_class;

static cache_class g_cache[CACHE_CLASSES];
static uint64_t    g_cached;  /* the bytes of the blocks kept */
static uint64_t    g_held;    /* the bytes of the blocks live records hold */
static uint64_t    g_most[2]; /* the most held, this interval and the last */
static size_t      g_drop_at; /* where the next search for a block to let go starts */
#if defined(__GLIBC__)
static bool g_cache_on = false;
#else
static bool g_cache_on = true;
#endif

static size_t class_size(size_t cls)
{
    return 16u * CLASS_UNITS[cls] - 4u;
}

/* The class of an n-byte block, n at most CACHE_MAX, reckoned as musl's
 * allocator reckons it. */
static size_t class_of(size_t n)
{
    size_t units = (n + 3) >> 4;
    if (units < 10)
        return units;
    units++;
    size_t cls = (size_t)(28 - __builtin_clz((unsigned)units)) * 4 + 8;
    if (units > CLASS_UNITS[cls + 1])
        cls += 2;
    if (units > CLASS_UNITS[cls])
        cls++;
    return cls;
}

/* What may be kept on top of what live records hold now. */
static uint64_t cache_room(void)
{
    uint64_t most = g_most[0] > g_most[1] ? g_most[0] : g_most[1];
    uint64_t room = most > g_held ? most - g_held : 0;
    return room < CACHE_KEEP ? room : CACHE_KEEP;
}

/* Pops one block of a class, which must have one. */
static void *class_pop(size_t cls)
{
    cache_class *c = &g_cache[cls];
    void        *p = c->head;
#if defined(RECORD_ASAN)
    ASAN_UNPOISON_MEMORY_REGION(p, class_size(cls));
#endif
    memcpy(&c->head, p, sizeof(c->head));
    c->count--;
    g_cached -= class_size(cls);
    return p;
}

/* Lets kept blocks go, round the classes, until what is kept fits `room`. */
static void cache_fit(uint64_t room)
{
    for (size_t tried = 0; g_cached > room && tried < CACHE_CLASSES;) {
        size_t cls = g_drop_at;
        if (g_cache[cls].count) {
            free(class_pop(cls));
            tried = 0;
        } else {
            tried++;
        }
        g_drop_at = (cls + 1) % CACHE_CLASSES;
    }
}

/* A block for a record of n bytes: a kept one of its class if there is one,
 * else malloc's, of the class's size so that it can be kept in turn. */
static void *block_take(size_t n)
{
    bool   kept = g_cache_on && n <= CACHE_MAX;
    size_t cls  = kept ? class_of(n) : 0;
    size_t size = kept ? class_size(cls) : n;
    void  *p    = kept && g_cache[cls].count ? class_pop(cls) : malloc(size);
    if (!p)
        return nullptr;
    g_held += size;
    if (g_held > g_most[0])
        g_most[0] = g_held;
    /* A block from malloc raised what is held, and the kept ones may now be
     * more than what the records took lately leaves room for. */
    cache_fit(cache_room());
    return p;
}

static void block_give(void *p, size_t n)
{
    bool   kept = g_cache_on && n <= CACHE_MAX;
    size_t cls  = kept ? class_of(n) : 0;
    size_t size = kept ? class_size(cls) : n;
    g_held -= size;
    if (!kept || g_cached + size > cache_room()) {
        free(p);
        return;
    }
    cache_class *c = &g_cache[cls];
    memcpy(p, &c->head, sizeof(c->head));
    c->head = p;
    c->count++;
    g_cached += size;
#if defined(RECORD_ASAN)
    /* A record used after its release reads or writes a block nothing owns,
     * and the sanitizer says so as it would for freed memory. */
    ASAN_POISON_MEMORY_REGION(p, size);
#endif
}

void record_cache_trim(void)
{
    g_most[1] = g_most[0];
    g_most[0] = g_held;
    cache_fit(cache_room());
}

uint64_t record_cache_bytes(void)
{
    return g_cached;
}

bool record_cache_use(bool on)
{
    if (g_live_count)
        return false;
    g_most[0] = g_most[1] = 0;
    cache_fit(0);
    g_held     = 0;
    g_cache_on = on;
    return true;
}

/* Two lengths, then the two strings. Written and read with memcpy so the blob
 * needs no alignment of its own. */
static constexpr size_t FIELD_HEADER = 2 * sizeof(uint32_t);

size_t record_footprint(const record *r)
{
    return sizeof(*r) + r->msg_len + r->blob_len;
}

record *record_new(const record_spec *spec)
{
    size_t blob = 0;
    for (uint32_t i = 0; i < spec->field_count; i++)
        blob += FIELD_HEADER + spec->fields[i].key_len + spec->fields[i].val_len;

    record *r = block_take(sizeof(*r) + spec->msg_len + blob);
    if (!r)
        return nullptr;

    r->refs        = 1;
    r->msg_len     = (uint32_t)spec->msg_len;
    r->blob_len    = (uint32_t)blob;
    r->line_count  = spec->line_count ? spec->line_count : 1;
    r->ts_ns       = spec->ts_ns;
    r->seq         = spec->seq;
    r->end_offset  = spec->end_offset;
    r->stamp       = record_stamp(spec->stamp_ns ? spec->stamp_ns : spec->ts_ns);
    r->src         = spec->src;
    r->stream      = spec->stream;
    r->severity    = spec->severity;
    r->field_count = (uint16_t)spec->field_count;
    r->truncated   = spec->truncated;
    r->reassembled = spec->reassembled;
    r->joined      = spec->joined;
    r->msg_parsed  = spec->msg_parsed;
    r->read_ms     = spec->read_ms;
    r->lift_incomplete = spec->lift_incomplete;
    r->keys_plain      = spec->keys_plain;

    if (spec->msg_len)
        memcpy(r->msg, spec->msg, spec->msg_len);

    char *p = r->msg + spec->msg_len;
    for (uint32_t i = 0; i < spec->field_count; i++) {
        const log_field *f = &spec->fields[i];
        memcpy(p, &f->key_len, sizeof(f->key_len));
        memcpy(p + sizeof(f->key_len), &f->val_len, sizeof(f->val_len));
        p += FIELD_HEADER;
        mem_copy(p, f->key, f->key_len);
        p += f->key_len;
        mem_copy(p, f->val, f->val_len);
        p += f->val_len;
    }

    source_ref(spec->src);
    g_live_bytes += record_footprint(r);
    g_live_count++;
    return r;
}

void record_ref(record *r)
{
    if (r)
        r->refs++;
}

static void record_drop(record *r, bool settle)
{
    if (settle)
        source_ack(r->src, r->seq);
    source_release(r->src);

    size_t footprint = record_footprint(r);
    g_live_bytes -= footprint;
    g_live_count--;
    block_give(r, footprint);
}

void record_release(record *r)
{
    if (!r || --r->refs > 0)
        return;

    /* The last reference is the acknowledgement: whether the record was
     * delivered, dropped by a rule or discarded, the source may now count
     * those bytes as settled. */
    record_drop(r, true);
}

void record_abandon(record *r)
{
    if (!r || --r->refs > 0)
        return;

    /* Freed without settling: these bytes reached no destination and were not
     * decided about, so the position must not move past them. A restart reads
     * them again, which is the direction this agent errs in -- settling them
     * would checkpoint as delivered what was counted as dropped, which is the
     * one outcome the whole ring exists to prevent. */
    record_drop(r, false);
}

void record_fields_begin(const record *r, record_field_iter *it)
{
    it->p   = r->msg + r->msg_len;
    it->end = it->p + r->blob_len;
}

bool record_field_next(record_field_iter *it, log_field *out)
{
    if (it->p + FIELD_HEADER > it->end)
        return false;

    uint32_t key_len, val_len;
    memcpy(&key_len, it->p, sizeof(key_len));
    memcpy(&val_len, it->p + sizeof(key_len), sizeof(val_len));

    const char *k = it->p + FIELD_HEADER;
    out->key      = k;
    out->key_len  = key_len;
    out->val      = k + key_len;
    out->val_len  = val_len;
    it->p         = k + key_len + val_len;
    return true;
}

uint64_t record_live_bytes(void)
{
    return g_live_bytes;
}

uint64_t record_live_count(void)
{
    return g_live_count;
}

/* ------------------------------------------------------------- severity -- */

const char *log_severity_name(log_severity s)
{
    switch (s) {
    case LOG_SEV_TRACE: return "TRACE";
    case LOG_SEV_DEBUG: return "DEBUG";
    case LOG_SEV_INFO: return "INFO";
    case LOG_SEV_NOTICE: return "NOTICE";
    case LOG_SEV_WARN: return "WARNING";
    case LOG_SEV_ERROR: return "ERROR";
    case LOG_SEV_FATAL: return "CRITICAL";
    case LOG_SEV_UNKNOWN: break;
    }
    return "DEFAULT";
}

/* Compares len bytes case-insensitively against want, whose length the caller
 * has already established. */
/* Whether s is `want` in any case. Every name it is asked about is lower case
 * letters only, and for those folding is setting one bit: a byte with bit 5
 * set is a lower-case letter exactly when the byte was that letter in either
 * case, and no other byte comes out as one. */
static bool ieq(const char *s, size_t len, const char *want)
{
    for (size_t i = 0; i < len; i++)
        if (((unsigned char)s[i] | 0x20u) != (unsigned char)want[i])
            return false;
    return true;
}

bool log_severity_parse(const char *s, size_t len, log_severity *out)
{
    /* Grouped by first letter, which is what SEV_BY_FIRST indexes. Every
     * severity field of every record comes through here, and a linear walk of
     * twenty-four entries -- each one a pointer chased to read its first
     * character, and a strlen to compare against -- was near the top of the
     * profile for what is one word of input. Order inside a run does not
     * matter: the length settles all but "error" and "emerg", and the compare
     * settles those. */
    static const struct {
        const char  *name; /* must be lower case */
        uint8_t      len;
        log_severity sev;
    } NAMES[] = {
        /* a */ { "alert", 5, LOG_SEV_FATAL },
        /* c */ { "critical", 8, LOG_SEV_FATAL },     { "crit", 4, LOG_SEV_FATAL },
        /* d */ { "debug", 5, LOG_SEV_DEBUG },        { "dbg", 3, LOG_SEV_DEBUG },
        /* e */ { "error", 5, LOG_SEV_ERROR },        { "err", 3, LOG_SEV_ERROR },
                { "eror", 4, LOG_SEV_ERROR },         { "emerg", 5, LOG_SEV_FATAL },
                { "emergency", 9, LOG_SEV_FATAL },
        /* f */ { "fatal", 5, LOG_SEV_FATAL },        { "fine", 4, LOG_SEV_DEBUG },
                { "finest", 6, LOG_SEV_TRACE },
        /* i */ { "info", 4, LOG_SEV_INFO },          { "information", 11, LOG_SEV_INFO },
                { "informational", 13, LOG_SEV_INFO },
        /* l */ { "log", 3, LOG_SEV_INFO },
        /* n */ { "notice", 6, LOG_SEV_NOTICE },
        /* p */ { "panic", 5, LOG_SEV_FATAL },
        /* s */ { "severe", 6, LOG_SEV_ERROR },
        /* t */ { "trace", 5, LOG_SEV_TRACE },
        /* v */ { "verbose", 7, LOG_SEV_TRACE },
        /* w */ { "warn", 4, LOG_SEV_WARN },          { "warning", 7, LOG_SEV_WARN },
    };

    /* First letter -> the run of NAMES that can match it. Only the lower case
     * half is filled because the letter is folded before the lookup; every
     * other byte lands on a zero-length run and matches nothing, which is the
     * answer for a value that is not a severity word at all.
     *
     * test_record.c walks NAMES and asserts this agrees with it, so the two
     * cannot drift apart unnoticed. */
    static const struct {
        uint8_t at, n;
    } SEV_BY_FIRST[256] = {
        ['a'] = { 0, 1 },  ['c'] = { 1, 2 },  ['d'] = { 3, 2 },  ['e'] = { 5, 5 },
        ['f'] = { 10, 3 }, ['i'] = { 13, 3 }, ['l'] = { 16, 1 }, ['n'] = { 17, 1 },
        ['p'] = { 18, 1 }, ['s'] = { 19, 1 }, ['t'] = { 20, 1 }, ['v'] = { 21, 1 },
        ['w'] = { 22, 2 },
    };

    while (len && (*s == ' ' || *s == '\t')) {
        s++;
        len--;
    }
    while (len && (s[len - 1] == ' ' || s[len - 1] == '\t'))
        len--;
    if (!len)
        return false;

    /* The table is lower case, so folding the first byte and indexing by it
     * narrows twenty-four candidates to at most five. */
    unsigned char c0 = (unsigned char)(*s | 0x20);
    for (size_t i = SEV_BY_FIRST[c0].at, e = i + SEV_BY_FIRST[c0].n; i < e; i++) {
        if (NAMES[i].len == len && ieq(s, len, NAMES[i].name)) {
            *out = NAMES[i].sev;
            return true;
        }
    }

    /* slog spells fine-grained levels DEBUG+3 and DEBUG-1: the word is the
     * level, the suffix relative verbosity. */
    for (size_t i = 1; i < len; i++) {
        if (s[i] != '+' && s[i] != '-')
            continue;
        for (size_t j = 0; j < _Countof(NAMES); j++) {
            if (NAMES[j].len == i && ieq(s, i, NAMES[j].name)) {
                *out = NAMES[j].sev;
                return true;
            }
        }
        break;
    }

    /* Numeric levels. Three conventions are common enough to be worth
     * handling, and their ranges happen not to overlap: syslog's 0-7 (where 0
     * is the *most* severe), bunyan/pino's 10-60, and Cloud Logging's
     * hundreds. */
    uint64_t n = 0;
    for (size_t i = 0; i < len; i++) {
        if (s[i] < '0' || s[i] > '9')
            return false;
        if (n > 100000)
            return false;
        n = n * 10 + (uint64_t)(s[i] - '0');
    }

    if (len <= 1 && n <= 7) {
        static const log_severity SYSLOG[8] = {
            LOG_SEV_FATAL, LOG_SEV_FATAL, LOG_SEV_FATAL, LOG_SEV_ERROR,
            LOG_SEV_WARN,  LOG_SEV_NOTICE, LOG_SEV_INFO, LOG_SEV_DEBUG,
        };
        *out = SYSLOG[n];
        return true;
    }
    if (n >= 10 && n <= 60) {
        static const log_severity BUNYAN[7] = {
            LOG_SEV_UNKNOWN, LOG_SEV_TRACE, LOG_SEV_DEBUG, LOG_SEV_INFO,
            LOG_SEV_WARN,    LOG_SEV_ERROR, LOG_SEV_FATAL,
        };
        *out = BUNYAN[n / 10];
        return true;
    }
    if (n >= 600) /* CRITICAL, ALERT and EMERGENCY are all fatal here */
        *out = LOG_SEV_FATAL;
    else if (n >= 500)
        *out = LOG_SEV_ERROR;
    else if (n >= 400)
        *out = LOG_SEV_WARN;
    else if (n >= 300)
        *out = LOG_SEV_NOTICE;
    else if (n >= 200)
        *out = LOG_SEV_INFO;
    else if (n >= 100)
        *out = LOG_SEV_DEBUG;
    else
        return false;
    return true;
}
