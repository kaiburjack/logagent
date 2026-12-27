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

static const uint16_t CLASS_UNITS[] = {
    1,  2,  3,  4,  5,  6,  7,  8,  9,   10,  12,  15,  18,  20,
    25, 31, 36, 42, 50, 63, 72, 84, 102, 127, 146, 170, 204, 255
};
static constexpr size_t   CACHE_CLASSES = sizeof(CLASS_UNITS) / sizeof(CLASS_UNITS[0]);
static constexpr size_t   CACHE_MAX     = 16u * 255u - 4u;
static constexpr uint64_t CACHE_KEEP    = 256u * 1024u;

static void    *g_cache[CACHE_CLASSES];
static uint64_t g_cached;
static uint64_t g_held;
static uint64_t g_most[2];
static size_t   g_drop_at;
#if defined(__GLIBC__)
static bool g_cache_on = false;
#else
static bool g_cache_on = true;
#endif

static size_t class_size(size_t cls)
{
    return 16u * CLASS_UNITS[cls] - 4u;
}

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

static void *class_pop(size_t cls)
{
    void *p = g_cache[cls];
#if defined(RECORD_ASAN)
    ASAN_UNPOISON_MEMORY_REGION(p, class_size(cls));
#endif
    memcpy(&g_cache[cls], p, sizeof(g_cache[cls]));
    g_cached -= class_size(cls);
    return p;
}

// Recycling moves bytes between held and cached without changing their
// sum. Only fresh allocations and a lower high-water mark can shrink
// the budget. The separate CACHE_KEEP limit applies on return.
static void cache_fit(void)
{
    uint64_t most = g_most[0] > g_most[1] ? g_most[0] : g_most[1];
    uint64_t room = most - g_held;
    for (size_t tried = 0; g_cached > room && tried < CACHE_CLASSES;) {
        size_t cls = g_drop_at;
        if (g_cache[cls]) {
            free(class_pop(cls));
            tried = 0;
        } else {
            tried++;
        }
        g_drop_at = (cls + 1) % CACHE_CLASSES;
    }
}

static void *block_take(size_t n)
{
    if (!g_cache_on)
        return malloc(n);
    bool   kept  = n <= CACHE_MAX;
    size_t cls   = kept ? class_of(n) : 0;
    size_t size  = kept ? class_size(cls) : n;
    bool   reuse = kept && g_cache[cls];
    void  *p     = reuse ? class_pop(cls) : malloc(size);
    if (!p)
        return nullptr;
    g_held += size;
    if (g_held > g_most[0])
        g_most[0] = g_held;
    if (!reuse)
        cache_fit();
    return p;
}

static void block_give(void *p, size_t n)
{
    if (!g_cache_on) {
        free(p);
        return;
    }
    bool   kept = n <= CACHE_MAX;
    size_t cls  = kept ? class_of(n) : 0;
    size_t size = kept ? class_size(cls) : n;
    g_held -= size;
    if (!kept || g_cached + size > CACHE_KEEP) {
        free(p);
        return;
    }
    memcpy(p, &g_cache[cls], sizeof(g_cache[cls]));
    g_cache[cls] = p;
    g_cached += size;
#if defined(RECORD_ASAN)
    ASAN_POISON_MEMORY_REGION(p, size);
#endif
}

// Pack small records from a busy source into the same
// block. Each record still owns a source reference. The last one out
// returns the block, regardless of send order, retries or sink changes.
typedef struct record_page {
    uint32_t live;
    uint32_t next;
} record_page;

static constexpr size_t SLOT_ALIGN = 8;
static constexpr size_t PAGE_BYTES = 16u * 102u - SLOT_ALIGN;
static constexpr size_t PAGE_LIMIT = 2u * 1024u * 1024u / PAGE_BYTES;
static constexpr size_t PAGE_SLACK = 64u * 1024u;
static constexpr size_t PAGE_RECORD_MAX = 240;
static_assert(sizeof(record_page) == SLOT_ALIGN && alignof(record) <= SLOT_ALIGN);
static_assert(PAGE_BYTES <= SLOT_ALIGN * (UINT8_MAX + 1u));
static_assert(sizeof(record_page) + PAGE_RECORD_MAX < PAGE_BYTES);
static size_t page_count;
static size_t page_slack;

// A paged record has one extra byte after its payload for the offset
// back to the page, measured in units of SLOT_ALIGN.
static size_t slot_bytes(size_t n)
{
    return (n + SLOT_ALIGN) & ~(SLOT_ALIGN - 1);
}

[[gnu::noinline]] static record_page *new_page(source *src)
{
    // A large acknowledgement ring survives a drained burst and
    // shrinks after a quiet one. Use it to start pooling earlier,
    // while still allocating isolated records individually.
    if (src->refs < 32 && (src->refs < 4 || src->ring_cap < 128))
        return nullptr;
    // Count only space outside live slots, including released slots
    // on pinned pages. Standalone records cannot offset this cost.
    if (page_count == PAGE_LIMIT ||
        (page_slack > PAGE_SLACK && page_slack > page_count * PAGE_BYTES / 8))
        return nullptr;
    record_page *p = block_take(PAGE_BYTES);
    if (!p)
        return nullptr;
    p->live = 0;
    p->next = sizeof(*p);
#if defined(RECORD_ASAN)
    ASAN_POISON_MEMORY_REGION((char *)p + sizeof(*p), PAGE_BYTES - sizeof(*p));
#endif
    page_count++;
    page_slack += PAGE_BYTES;
    src->record_page = p;
    return p;
}

[[gnu::always_inline]] static inline record *record_take(size_t n, source *src, bool *paged)
{
    *paged = false;
    if (src && n <= PAGE_RECORD_MAX) {
        record_page *p = src->record_page;
        if (!p || p->next + n >= PAGE_BYTES)
            p = new_page(src);
        if (p) {
            size_t   slot = slot_bytes(n);
            uint8_t *data = (uint8_t *)p + p->next;
#if defined(RECORD_ASAN)
            ASAN_UNPOISON_MEMORY_REGION(data, n + 1);
#endif
            *paged = true;
            data[n] = (uint8_t)(p->next / SLOT_ALIGN);
#if defined(RECORD_ASAN)
            ASAN_POISON_MEMORY_REGION(data + n, slot - n);
#endif
            p->next += (uint32_t)slot;
            p->live++;
            page_slack -= slot;
            return (record *)(void *)data;
        }
    }
    return block_take(n);
}

[[gnu::always_inline]] static inline void record_give(record *r, size_t n)
{
    if (!r->paged) {
        block_give(r, n);
        return;
    }
    uint8_t *data = (uint8_t *)r;
#if defined(RECORD_ASAN)
    ASAN_UNPOISON_MEMORY_REGION(data + n, 1);
#endif
    unsigned slot = data[n];
    source      *src = r->src;
    record_page *p   = (record_page *)(void *)(data - slot * SLOT_ALIGN);
#if defined(RECORD_ASAN)
    ASAN_POISON_MEMORY_REGION(data, slot_bytes(n));
#endif
    page_slack += slot_bytes(n);
    if (--p->live == 0) {
        if (p == src->record_page)
            src->record_page = nullptr;
        page_count--;
        page_slack -= PAGE_BYTES;
        block_give(p, PAGE_BYTES);
    }
}

void record_cache_trim(void)
{
    g_most[1] = g_most[0];
    g_most[0] = g_held;
    cache_fit();
}

uint64_t record_cache_bytes(void)
{
    return g_cached;
}

bool record_cache_use(bool on)
{
    if (g_live_count)
        return false;
    g_most[0] = g_most[1] = g_held = 0;
    cache_fit();
    g_cache_on = on;
    return true;
}

// A 96-byte slot holds a length and packed values. Short rows leave
// enough space at the end for a shared message prefix.
static constexpr size_t ROW_BYTES = RECORD_ROW_BYTES;
static constexpr size_t MIN_SHARED_TAIL = 16;
static constexpr size_t MIN_PREFIX = 16;
static constexpr size_t MIN_SHARED_COLUMNS = 64;
static_assert(RECORD_PREFIX <= ROW_BYTES && ROW_BYTES <= UINT8_MAX);

static_assert(RECORD_ROWS <= 32, "one bit per row in rows_used");

// A raw JSON object has no separate message. Keep the original bytes,
// including any whitespace and unlifted fields, in the same space as the
// usual row dictionary. Both tag lists are immutable once referenced.
static constexpr unsigned JSON_COLUMNS = 20;
typedef struct {
    uint32_t variable;
    uint16_t len, bytes;
    uint8_t  count;
    bool     short_pairs;
    uint16_t at[JSON_COLUMNS];
    char     fixed[JSON_COLUMNS], varying[JSON_COLUMNS];
    char     line[1024];
    record_value_row columns[JSON_COLUMNS];
} json_template;
static_assert(sizeof(json_template) <= RECORD_ROWS * sizeof(record_value_row));
static_assert(sizeof(((json_template *)0)->line) <= RECORD_LINE_CACHE_BYTES);
static_assert(JSON_COLUMNS <= 32 && ROW_BYTES < RECORD_VALUE_REF);

struct record_keys {
    uint32_t      sources;
    uint8_t       count;
    record_layout layout;
    uint16_t      bytes;
    bool          detached;
    uint8_t       tail_len;
    uint16_t      lengths;
    uint32_t      rows_used;
    uint8_t       prefix_len[RECORD_ROWS];
    uint8_t       row_misses;
    uint8_t       row_min;
    bool          sampled;
    uint8_t       alternates;
    uint32_t      columns;
    uint64_t      layout_id;
    uint32_t      logfmt_quotes;
    uint32_t      changed_columns;
    uint32_t      tag_rows;
    uint16_t      logfmt_bytes;
    uint8_t       column_tag;
    char          names[512];
    union {
        record_value_row rows[RECORD_ROWS];
        json_template    json;
    };
};

void record_keys_release(record_keys *keys)
{
    if (!keys)
        return;
    if (keys->sources)
        keys->detached = true;
    else
        free(keys);
}

static record_keys *learn_keys(record_keys **cache, const record_spec *spec)
{
    record_keys *keys = *cache;
    if (keys && keys->sources)
        return nullptr;
    size_t bytes = spec->field_count;
    for (uint32_t i = 0; i < spec->field_count; i++)
        bytes += spec->fields[i].key_len;
    if (bytes == spec->field_count || bytes > sizeof(keys->names))
        return nullptr;
    if (!keys) {
        keys = calloc(1, sizeof(*keys));
        if (!keys)
            return nullptr;
        *cache = keys;
    }
    keys->layout_id = spec->layout == RECORD_KEYS_JSON ? spec->layout_id : 0;
    keys->layout  = spec->layout;
    keys->count   = (uint8_t)spec->field_count;
    keys->bytes   = (uint16_t)(bytes - spec->field_count);
    keys->lengths = 0;
    char *p = keys->names;
    for (uint32_t i = 0; i < spec->field_count; i++) {
        const log_field *f = &spec->fields[i];
        keys->lengths |= record_key_length_bit(f->key_len);
        *p++ = (char)f->key_len;
        mem_copy(p, f->key, f->key_len);
        p += f->key_len;
    }
    return keys;
}

static record_keys *learn_json(record_keys **cache, const record_spec *spec)
{
    // Wait for a backlog to amortize the table for an otherwise standalone line.
    if (spec->src->refs < 32)
        return nullptr;
    uintptr_t end = 0;
    for (unsigned i = 0; i < spec->field_count; i++) {
        const log_field *f = &spec->fields[i];
        uintptr_t at = (uintptr_t)f->val - (uintptr_t)spec->msg;
        if (at < end || at > spec->msg_len || f->val_len > spec->msg_len - at ||
            f->val_len > ROW_BYTES || f->key_len > UINT8_MAX)
            return nullptr;
        end = at + f->val_len;
    }
    record_keys *keys = learn_keys(cache, spec);
    if (!keys)
        return nullptr;
    json_template *t = &keys->json;
    // No regular row layout can match this table while it is in use.
    t->count = keys->count;
    keys->count = 0;
    t->variable = 0;
    t->len = (uint16_t)spec->msg_len;
    t->bytes = 0;
    t->short_pairs = true;
    memcpy(t->line, spec->msg, t->len);
    for (unsigned i = 0; i < t->count; i++) {
        const log_field *f = &spec->fields[i];
        t->at[i] = (uint16_t)((uintptr_t)f->val - (uintptr_t)spec->msg);
        t->fixed[i] = (char)(RECORD_VALUE_REF | i);
        t->columns[i].len = (uint8_t)f->val_len;
        t->short_pairs &= f->key_len + f->val_len <= RECORD_SHORT_PAIR_MAX;
        t->bytes += t->columns[i].len;
        mem_copy(t->columns[i].data, f->val, f->val_len);
    }
    return keys;
}

// The parser verified field names, but JSON values can still change
// width or be decoded into a scratch buffer. Check their actual spans
// and every byte outside the varying values before sharing the line.
static bool match_json(record_keys *keys, const record_spec *spec, size_t *inline_bytes)
{
    json_template *t = &keys->json;
    if (t->len != spec->msg_len || keys->layout_id != spec->layout_id ||
        t->count != spec->field_count)
        return false;
    for (unsigned i = 0; i < t->count; i++) {
        const log_field *f = &spec->fields[i];
        if (f->val != spec->msg + t->at[i] || f->val_len != t->columns[i].len)
            return false;
    }
    uint32_t variable = t->variable;
    if (!variable) {
        if (mem_eq(t->line, spec->msg, t->len))
            return true;
        for (unsigned i = 0; i < t->count; i++) {
            const log_field *f = &spec->fields[i];
            if (!mem_eq(t->columns[i].data, f->val, f->val_len))
                variable |= 1u << i;
        }
    }
    size_t end = 0, bytes = 0;
    for (uint32_t bits = variable; bits; bits &= bits - 1) {
        unsigned i = (unsigned)__builtin_ctz(bits);
        if (!mem_eq(t->line + end, spec->msg + end, t->at[i] - end))
            return false;
        end = t->at[i] + t->columns[i].len;
        bytes += t->columns[i].len;
    }
    if (!mem_eq(t->line + end, spec->msg + end, t->len - end))
        return false;
    if (!t->variable) {
        for (unsigned i = 0; i < t->count; i++)
            t->varying[i] = (variable & (1u << i)) ? (char)t->columns[i].len : t->fixed[i];
        t->variable = variable;
    }
    *inline_bytes = bytes;
    return true;
}

// Records without a separate message keep the original line. Store
// offsets into its owned copy when all the fields are still part of it.
typedef struct {
    uint16_t key, key_len, val, val_len;
} message_field;

static size_t message_stride(record_width width)
{
    if (width == FIELD_IN_MESSAGE_DELTA)
        return 2;
    return width == FIELD_IN_MESSAGE_SHORT ? sizeof(uint32_t) : sizeof(message_field);
}

static bool tail_matches(const record_keys *keys, const log_field *last)
{
    return keys->tail_len && keys->tail_len == last->val_len &&
           mem_eq(keys->names + keys->bytes + keys->count, last->val, last->val_len);
}

static uint32_t message_field_bytes(const record_spec *spec, record_width *width,
                                    record_keys **cache)
{
    if (spec->msg_len > UINT16_MAX || !spec->msg)
        return 0;
    uint32_t bytes = 0, values = 0, lengths = 0, longest = 0;
    uintptr_t end = (uintptr_t)spec->msg, gaps = 0;
    for (uint32_t i = 0; i < spec->field_count; i++) {
        const log_field *f = &spec->fields[i];
        // Unescaping, truncation or redaction may have replaced either span.
        if (!log_field_in_message(f, spec->msg, spec->msg_len))
            return 0;
        // Unsigned subtraction also rules out overlapping or reordered spans.
        gaps |= (uintptr_t)f->key - end;
        gaps |= (uintptr_t)f->val - ((uintptr_t)f->key + f->key_len);
        end = (uintptr_t)f->val + f->val_len;
        uint32_t pair = f->key_len + f->val_len;
        lengths |= f->key_len | f->val_len;
        if (pair > longest)
            longest = pair;
        bytes += pair;
        values += 1 + f->val_len;
    }
    if (values <= ROW_BYTES)
        return 0;
    record_width form = FIELD_IN_MESSAGE;
    if (lengths <= RECORD_SHORT_LENGTH_MAX && longest <= RECORD_SHORT_PAIR_MAX) {
        if (gaps <= RECORD_GAP_MAX)
            form = FIELD_IN_MESSAGE_DELTA;
        else if (spec->msg_len <= RECORD_SHORT_OFFSET_MAX)
            form = FIELD_IN_MESSAGE_SHORT;
    }
    size_t offsets = sizeof(bytes) + spec->field_count * message_stride(form);
    if (values <= offsets)
        return 0;
    *width = form;
    if (spec->layout == RECORD_KEYS_LOGFMT &&
        values > sizeof(bytes) + spec->field_count * sizeof(message_field))
        return bytes;
    // Leave room for an indexed row when the final value can be shared.
    // Keep the offset format as a fallback if the names don't match.
    const log_field *last = &spec->fields[spec->field_count - 1];
    uint32_t rest = values - last->val_len;
    if (cache && spec->field_count >= 2 && lengths <= UINT8_MAX &&
        last->val_len >= MIN_SHARED_TAIL && (rest <= ROW_BYTES || rest <= offsets)) {
        const record_keys *keys = *cache;
        size_t names = bytes - (values - spec->field_count) + spec->field_count;
        if (names + last->val_len <= sizeof(keys->names) &&
            (!keys || !keys->sources ||
             (keys->count == spec->field_count && tail_matches(keys, last))))
            return 0;
    }
    return bytes;
}

static void store_message_fields(char *p, const record_spec *spec, uint32_t bytes, record_width width)
{
    memcpy(p, &bytes, sizeof(bytes));
    p += sizeof(bytes);
    if (width == FIELD_IN_MESSAGE_DELTA) {
        uintptr_t end = (uintptr_t)spec->msg;
        for (uint32_t i = 0; i < spec->field_count; i++) {
            const log_field *f = &spec->fields[i];
            uintptr_t key = (uintptr_t)f->key, val = (uintptr_t)f->val;
            *p++ = (char)(((key - end) << 6) | f->key_len);
            *p++ = (char)(((val - key - f->key_len) << 6) | f->val_len);
            end = val + f->val_len;
        }
        return;
    }
    if (width == FIELD_IN_MESSAGE_SHORT) {
        for (uint32_t i = 0; i < spec->field_count; i++) {
            const log_field *f = &spec->fields[i];
            uint32_t key  = (uint32_t)((uintptr_t)f->key - (uintptr_t)spec->msg);
            uint32_t val  = (uint32_t)((uintptr_t)f->val - (uintptr_t)spec->msg);
            uint32_t word = key | (f->key_len << 10) | (val << 16) | (f->val_len << 26);
            memcpy(p, &word, sizeof(word));
            p += sizeof(word);
        }
        return;
    }
    for (uint32_t i = 0; i < spec->field_count; i++) {
        const log_field *f = &spec->fields[i];
        message_field field = {
            (uint16_t)((uintptr_t)f->key - (uintptr_t)spec->msg), (uint16_t)f->key_len,
            (uint16_t)((uintptr_t)f->val - (uintptr_t)spec->msg), (uint16_t)f->val_len,
        };
        memcpy(p, &field, sizeof(field));
        p += sizeof(field);
    }
}

// Both the key/value bytes and the complete line (including '=', quotes
// and spaces) fit in one 16-bit length each.
static_assert(RECORD_LOGFMT_FIELDS <= 32 && RECORD_LINE_CACHE_BYTES <= UINT16_MAX);

// The line can be assembled at encode time by any destination.
// Check every byte outside the spans, including the final delimiter.
// Escapes, redaction, clipped fields and extra whitespace fall back.
static record_keys *logfmt_values(const record_spec *spec, record_keys **cache,
                                  uint32_t *quotes, size_t *blob)
{
    record_keys *keys = *cache;
    if (keys && keys->sources) {
        if (keys->count != spec->field_count)
            return nullptr;
        // The scanner rechecked the same names, quotes and boundaries.
        // Reuse only the sizes established by a successful full check.
        if (spec->layout_id && keys->layout == RECORD_KEYS_LOGFMT &&
            keys->layout_id == spec->layout_id) {
            *quotes = keys->logfmt_quotes;
            *blob = keys->logfmt_bytes;
            return keys;
        }
    }
    const char *names = keys && keys->sources ? keys->names : nullptr;
    const char *at = spec->msg, *end = at + spec->msg_len;
    size_t bytes = 0;
    uint32_t mask = 0;
    for (unsigned i = 0; i < spec->field_count; i++) {
        const log_field *f = &spec->fields[i];
        size_t pair = (size_t)f->key_len + f->val_len;
        if (f->key != at || !f->key_len || pair > RECORD_SHORT_PAIR_MAX ||
            pair >= (size_t)(end - at) || at[f->key_len] != '=')
            return nullptr;
        if (names) {
            if ((uint8_t)*names != f->key_len || !mem_eq(names + 1, at, f->key_len))
                return nullptr;
            names += 1 + f->key_len;
        }
        bytes += pair;
        at += f->key_len + 1;
        if (at == f->val) {
            at += f->val_len;
        } else {
            if ((size_t)(end - at) < f->val_len + 2 || f->val != at + 1 ||
                *at != '"' || at[f->val_len + 1] != '"')
                return nullptr;
            mask |= 1u << i;
            at += f->val_len + 2;
        }
        if (i + 1 < spec->field_count) {
            if (at == end || *at != ' ')
                return nullptr;
            at++;
        }
    }
    if (at != end)
        return nullptr;
    if (!names && !(keys = learn_keys(cache, spec)))
        return nullptr;
    if (spec->layout_id) {
        keys->layout = RECORD_KEYS_LOGFMT;
        keys->layout_id = spec->layout_id;
        keys->logfmt_quotes = mask;
        keys->logfmt_bytes = (uint16_t)bytes;
        keys->column_tag = 0;
    }
    *quotes = mask;
    *blob = bytes;
    return keys;
}

[[gnu::always_inline]] static inline record_keys *size_fields(const record_spec *spec,
                                                             record_keys **cache,
                                                             record_width *width, size_t *blob,
                                                             uint32_t *quotes)
{
    if (spec->layout == RECORD_KEYS_LOGFMT && cache && spec->msg &&
        spec->msg_len >= 128 && spec->msg_len <= RECORD_LINE_CACHE_BYTES &&
        spec->field_count >= 2 && spec->field_count <= RECORD_LOGFMT_FIELDS) {
        record_keys *compact = logfmt_values(spec, cache, quotes, blob);
        if (compact) {
            *width = FIELD_WIDTH_16;
            return compact;
        }
    }
    // A verified JSON layout already tells us when the values fit a row.
    // Otherwise check the actual spans, including on the first line.
    bool small_json = spec->layout == RECORD_KEYS_JSON && spec->layout_id &&
                      spec->json_value_bytes + spec->field_count <= ROW_BYTES;
    record_width fallback = FIELD_WIDTH_8;
    if (spec->layout == RECORD_KEYS_LOGFMT ||
        (!spec->msg_parsed && spec->msg_len > ROW_BYTES && !small_json)) {
        *blob = message_field_bytes(spec, &fallback, cache);
        if (*blob) {
            *width = fallback;
            return nullptr;
        }
    }
    record_keys *keys = cache ? *cache : nullptr;
    uint32_t i = 0;
    if (keys && keys->count == spec->field_count) {
        // The unedited four-field Spring parser always has the same names in order.
        if (spec->layout == RECORD_KEYS_SPRING && keys->layout == spec->layout &&
            spec->field_count == 4) {
            const log_field *f = spec->fields;
            if ((f[0].val_len | f[1].val_len | f[2].val_len | f[3].val_len) <= UINT8_MAX) {
                *blob = keys->bytes + f[0].val_len + f[1].val_len + f[2].val_len + f[3].val_len;
                return keys;
            }
        }
        // The JSON scanner checked all names and summed the current
        // one-byte value lengths. Never reuse lengths across lines.
        if (spec->layout == RECORD_KEYS_JSON && keys->layout == RECORD_KEYS_JSON &&
            spec->layout_id && keys->layout_id == spec->layout_id) {
            *blob = keys->bytes + spec->json_value_bytes;
            return keys;
        }
        const char *p = keys->names;
        for (; i < spec->field_count; i++) {
            const log_field *f = &spec->fields[i];
            if ((uint8_t)*p != f->key_len || f->val_len > UINT8_MAX ||
                !mem_eq(p + 1, f->key, f->key_len))
                break;
            p += 1 + f->key_len;
            *blob += f->key_len + f->val_len;
        }
        if (i == spec->field_count) {
            if (spec->layout == RECORD_KEYS_JSON && spec->layout_id) {
                keys->layout = RECORD_KEYS_JSON;
                keys->layout_id = spec->layout_id;
            }
            return keys;
        }
    }

    uint32_t lengths = 0;
    for (; i < spec->field_count; i++) {
        const log_field *f = &spec->fields[i];
        lengths |= f->key_len | f->val_len;
        *blob += (size_t)f->key_len + f->val_len;
    }
    if (lengths > UINT8_MAX) {
        *width = lengths <= UINT16_MAX ? FIELD_WIDTH_16 : FIELD_WIDTH_32;
        return nullptr;
    }
    keys = cache && spec->field_count >= 2 ? learn_keys(cache, spec) : nullptr;
    if (!keys)
        *width = fallback;
    return keys;
}

static bool share_tail(record_keys *keys, const log_field *last)
{
    size_t used = (size_t)keys->bytes + keys->count;
    char  *tail = keys->names + used;
    if (!keys->sources) {
        keys->rows_used  = 0;
        keys->row_misses = 0;
        keys->row_min    = 6;
        keys->sampled    = false;
        keys->columns    = 0;
        keys->tag_rows   = 0;
        keys->column_tag = 0;
        keys->alternates = 0;
        memset(keys->prefix_len, 0, sizeof(keys->prefix_len));
        if (last->val_len < MIN_SHARED_TAIL || last->val_len > sizeof(keys->names) - used) {
            keys->tail_len = 0;
            return false;
        }
        keys->tail_len = (uint8_t)last->val_len;
        mem_copy(tail, last->val, last->val_len);
        return true;
    }
    return tail_matches(keys, last);
}

static void store_fields(char *restrict p, const log_field *fields, uint32_t count,
                         record_width width, bool shared_keys, bool shared_tail)
{
    if (shared_keys) {
        for (uint32_t i = 0; i < count - shared_tail; i++) {
            const log_field *f = &fields[i];
            *p++ = (char)f->val_len;
            mem_copy(p, f->val, f->val_len);
            p += f->val_len;
        }
        if (shared_tail)
            *p = (char)fields[count - 1].val_len;
    } else {
        for (uint32_t i = 0; i < count; i++) {
            const log_field *f = &fields[i];
            if (width == FIELD_WIDTH_8) {
                p[0] = (char)f->key_len;
                p[1] = (char)f->val_len;
            } else if (width == FIELD_WIDTH_16) {
                uint16_t pair[] = { (uint16_t)f->key_len, (uint16_t)f->val_len };
                memcpy(p, pair, sizeof(pair));
            } else {
                uint32_t pair[] = { f->key_len, f->val_len };
                memcpy(p, pair, sizeof(pair));
            }
            p += 2u * width;
            mem_copy(p, f->key, f->key_len);
            p += f->key_len;
            mem_copy(p, f->val, f->val_len);
            p += f->val_len;
        }
    }
}

// A field like a request ID can make every combination unique. After
// eight misses, store the next 120 combinations directly in the records.
static bool try_row(record_keys *keys)
{
    if (keys->row_misses < 8)
        return true;
    if (++keys->row_misses == 128)
        keys->row_misses = 0;
    return false;
}

static bool row_matches(const record_value_row *row, const char *data, size_t len)
{
    return row->len == len && mem_eq(row->data, data, len);
}

// Compact logfmt can have a different request ID on every line but the
// same service names and addresses. Use free row slots for those values.
// An occasional exception (e.g. a 503) is stored inline. Stop comparing
// a column after two consecutive mismatches, keeping its bytes intact
// until all records drain.
static size_t share_columns(record_keys *keys, const record_spec *spec, uint32_t *matches)
{
    size_t saved = 0;
    if (!keys->sampled) {
        keys->sampled = true;
        unsigned count = spec->field_count - (keys->tail_len != 0);
        for (unsigned i = 0; i < count; i++) {
            const log_field *f = &spec->fields[i];
            uint32_t bit = 1u << i;
            if (!f->val_len || f->val_len > ROW_BYTES || (keys->rows_used & bit))
                continue;
            keys->columns |= bit;
            saved += f->val_len;
            keys->rows[i].len = (uint8_t)f->val_len;
            mem_copy(keys->rows[i].data, f->val, f->val_len);
        }
        *matches = keys->columns;
        keys->changed_columns = 0;
        if (saved >= MIN_SHARED_COLUMNS)
            keys->rows_used |= keys->columns;
    } else {
        uint32_t changed = 0;
        for (uint32_t bits = keys->columns; bits; bits &= bits - 1) {
            unsigned i = (unsigned)__builtin_ctz(bits);
            const log_field *f = &spec->fields[i];
            const record_value_row *v = &keys->rows[i];
            if (v->len != f->val_len || !mem_eq(v->data, f->val, v->len))
                changed |= 1u << i;
            else
                saved += v->len;
        }
        *matches = keys->columns & ~changed;
        uint32_t retire = changed & keys->changed_columns;
        if (retire) {
            keys->columns &= ~retire;
            keys->column_tag = 0;
        }
        keys->changed_columns = changed;
    }
    // A few short matches can cost more to check than to copy.
    if (saved < MIN_SHARED_COLUMNS) {
        *matches = 0;
        keys->column_tag = 0;
        keys->columns = 0;
        return 0;
    }
    return saved;
}

// The first byte is a literal length below 128, a two-byte count of
// omitted value bytes (10xxxxxx), or a row of shared tags (11xxxxxx).
static constexpr unsigned TAG_ROW = 0xc0;
static constexpr unsigned TAG_HEADER = 2 + sizeof(uint32_t);
static constexpr unsigned TAG_FULL = 1;
static_assert(RECORD_ROWS * ROW_BYTES < 16384 && TAG_ROW + RECORD_ROWS <= 256);
static_assert(32 + TAG_HEADER <= ROW_BYTES);

// For a verified layout with a stable set of columns, a free row can
// hold all length and column tags. Never change a row in use. A record
// referring to it can outlive a new scan, a reload or a sink handoff.
[[gnu::noinline]] static uint8_t find_tags(record_keys *keys, const record_spec *spec,
                                         uint32_t columns, size_t saved)
{
    // One byte in the record replaces all tags and shared values. Include
    // the quotes so that the row also identifies the exact wire layout.
    size_t omitted = saved + spec->field_count - 1;
    char data[TAG_HEADER + 32];
    data[0] = (char)(omitted >> 8);
    data[1] = (char)omitted;
    memcpy(data + 2, &keys->logfmt_quotes, sizeof(keys->logfmt_quotes));
    for (unsigned i = 0; i < spec->field_count; i++)
        data[TAG_HEADER + i] = (char)((columns & (1u << i)) ? RECORD_VALUE_REF | i
                                                            : spec->fields[i].val_len);

    // Widths often cycle. Reuse an identical row even after the scanner
    // has learned a different layout in between.
    size_t len = TAG_HEADER + spec->field_count;
    for (uint32_t bits = keys->tag_rows; bits; bits &= bits - 1) {
        unsigned i = (unsigned)__builtin_ctz(bits);
        if (row_matches(&keys->rows[i], data, len))
            return (uint8_t)(TAG_ROW | i);
    }
    if (keys->rows_used == UINT32_MAX)
        return TAG_FULL;
    unsigned slot = (unsigned)__builtin_ctz(~keys->rows_used);
    record_value_row *row = &keys->rows[slot];
    keys->rows_used |= 1u << slot;
    keys->tag_rows |= 1u << slot;
    row->len = (uint8_t)len;
    memcpy(row->data, data, len);
    return (uint8_t)(TAG_ROW | slot);
}

static void store_values(char *p, const record_spec *spec, uint32_t bits)
{
    for (; bits; bits &= bits - 1) {
        const log_field *f = &spec->fields[__builtin_ctz(bits)];
        mem_copy(p, f->val, f->val_len);
        p += f->val_len;
    }
}

static void store_columns(char *p, const record_spec *spec, uint32_t columns, size_t saved,
                          bool shared_tail)
{
    *p++ = (char)(RECORD_VALUE_REF | (saved >> 8));
    *p++ = (char)saved;
    for (unsigned i = 0; i < spec->field_count - shared_tail; i++) {
        const log_field *f = &spec->fields[i];
        if (columns & (1u << i)) {
            *p++ = (char)(RECORD_VALUE_REF | i);
        } else {
            *p++ = (char)f->val_len;
            mem_copy(p, f->val, f->val_len);
            p += f->val_len;
        }
    }
    if (shared_tail)
        *p = (char)spec->fields[spec->field_count - 1].val_len;
}

[[gnu::always_inline]] static inline int share_row(record_keys *keys, const char *data, size_t len)
{
    uint32_t hash = load_u32(data) ^ load_u32(data + len - 4);
    uint32_t idx  = ((hash ^ (hash >> 16)) * UINT32_C(0x9e3779b9)) >> (32 - RECORD_ROW_BITS);
    // Try the neighbor, then the opposite half to escape a cluster of
    // occupied slots. Live records may still refer to all three rows.
    for (unsigned probe = 0; probe < 3; probe++) {
        record_value_row *row = &keys->rows[idx];
        if (!(keys->rows_used & (1u << idx))) {
            keys->rows_used |= 1u << idx;
            // Short rows pay off when Loki can reuse their encoded fields.
            // Stop probing them once several different rows are in flight.
            if (__builtin_popcount(keys->rows_used) >= 4)
                keys->row_min = 16;
            row->len = (uint8_t)len;
            memcpy(row->data, data, len);
            return (int)idx;
        }
        if (row_matches(row, data, len))
            return (int)idx;
        idx = (idx + (probe ? RECORD_ROWS / 2 - 1 : 1)) & (RECORD_ROWS - 1);
    }
    return -1;
}

// Store additional full-length prefixes from the end of the names buffer.
// This leaves every value row available for distinct sets of fields.
static char *extra_prefix(record_keys *keys, size_t slot)
{
    return keys->names + sizeof(keys->names) - slot * RECORD_PREFIX;
}

// prefix_len starts as a byte count. For a full prefix, add the one-based
// slot of the second prefix. The high bit stops probes on further changes
// without invalidating the slot referenced by earlier records.
static constexpr unsigned PREFIX_NO_PROBE = 0x80;
static_assert(RECORD_PREFIX + sizeof(((record_keys *)0)->names) / RECORD_PREFIX < PREFIX_NO_PROBE);
static_assert(MIN_PREFIX == 16 && RECORD_PREFIX == 56);

static bool alternate_prefix(record_keys *keys, unsigned row, const char *msg, size_t saved)
{
    if (saved > RECORD_PREFIX) {
        const char *alt = extra_prefix(keys, saved - RECORD_PREFIX);
        if (!memcmp(alt, msg, RECORD_PREFIX))
            return true;
        keys->prefix_len[row] |= PREFIX_NO_PROBE;
    } else {
        size_t slot = (size_t)keys->alternates + 1;
        size_t used = (size_t)keys->bytes + keys->count + keys->tail_len;
        if (used + slot * RECORD_PREFIX <= sizeof(keys->names)) {
            memcpy(extra_prefix(keys, slot), msg, RECORD_PREFIX);
            keys->prefix_len[row] = (uint8_t)(RECORD_PREFIX + slot);
            keys->alternates = (uint8_t)slot;
        } else
            keys->prefix_len[row] |= PREFIX_NO_PROBE;
    }
    return false;
}

[[gnu::always_inline]] static inline unsigned share_prefix(record_keys *keys, unsigned row,
                                                           const char *msg, size_t len)
{
    record_value_row *values = &keys->rows[row];
    char             *prefix = values->data + values->len;
    size_t            saved  = keys->prefix_len[row];
    if (saved) {
        if (memcmp(prefix, msg, MIN_PREFIX) != 0)
            return 0;
        size_t cap = len < saved ? len : saved;
        if (cap > RECORD_PREFIX)
            cap = RECORD_PREFIX;
        size_t same = MIN_PREFIX;
        while (same + 8 <= cap && load_u64(prefix + same) == load_u64(msg + same))
            same += 8;
        if (same < RECORD_PREFIX && cap == RECORD_PREFIX && saved < PREFIX_NO_PROBE &&
            alternate_prefix(keys, row, msg, saved))
            return RECORD_ALT_PREFIX;
        return (unsigned)(same / 8);
    }
    size_t room = ROW_BYTES - values->len;
    // Keep room for the original 48-byte match when the first event is
    // short. Once learned, shorter messages can share a partial match.
    if (room >= 48 && len < 48)
        return 0;
    if (len > room)
        len = room;
    len = len > RECORD_PREFIX ? RECORD_PREFIX : len & ~(size_t)7;
    memcpy(prefix, msg, len);
    keys->prefix_len[row] = (uint8_t)len;
    return (unsigned)(len / 8);
}

record *record_new(const record_spec *spec)
{
    return record_new_cached(spec, nullptr);
}

// Plain lines often differ only by a counter or request ID. Wait for a
// backlog before probing the dictionary. It costs 2 KiB across all
// sources and is independent of their shared field layouts. A slot stays
// immutable until its last record drains, even across a sink replacement.
typedef struct {
    uint32_t refs;
    uint8_t  len;
    char     line[251];
} plain_slot;

static plain_slot plain_lines[8];
static_assert(sizeof(plain_lines) == 2048);

typedef struct {
    uint8_t index, prefix, suffix;
} plain_match;
static_assert(sizeof(plain_match) == PLAIN_HEADER);

static plain_match match_plain(const char *msg, size_t len)
{
    unsigned index = (load_u32(msg) * UINT32_C(0x9e3779b9)) >> 29;
    plain_slot *slot = &plain_lines[index];
    if (memcmp(msg, slot->line, 16) != 0) {
        // A second matching prefix earns a slot. An isolated sample
        // cannot displace a line referenced by another source.
        if (!slot->refs)
            memcpy(slot->line, msg, 16);
        return (plain_match){ 0 };
    }
    if (!slot->refs) {
        memcpy(slot->line, msg, len);
        slot->len = (uint8_t)len;
        return (plain_match){ (uint8_t)index, (uint8_t)len, 0 };
    }
    size_t limit = LA_MIN(len, slot->len);
    size_t prefix = 16, suffix = 0;
    while (prefix + 8 <= limit && load_u64(msg + prefix) == load_u64(slot->line + prefix))
        prefix += 8;
    if (prefix < limit && prefix + 8 > limit &&
        load_u64(msg + limit - 8) == load_u64(slot->line + limit - 8))
        prefix = limit;
    while (prefix + suffix + 8 <= limit &&
           load_u64(msg + len - suffix - 8) == load_u64(slot->line + slot->len - suffix - 8))
        suffix += 8;
    return (plain_match){ (uint8_t)index, (uint8_t)prefix, (uint8_t)suffix };
}

[[gnu::always_inline]] static inline record *build_record(const record_spec *spec,
                                                        record_keys **cache, uint32_t count,
                                                        record_keys *raw, size_t raw_len)
{
    source *src = spec->src;
    if (!src || count > UINT8_MAX || spec->msg_len > UINT32_MAX)
        return nullptr;
    if (cache && src->field_keys && src->field_keys != *cache)
        cache = nullptr;
    size_t       blob         = 0;
    record_width width        = raw ? FIELD_WIDTH_32 : FIELD_WIDTH_8;
    uint32_t     quotes       = 0;
    record_keys *keys         = raw;
    if (!raw && count)
        keys = size_fields(spec, cache, &width, &blob, &quotes);
    bool         compact      = keys && width == FIELD_WIDTH_16;
    size_t       field_bytes  = blob;
    bool         shared_tail  = keys && !raw && share_tail(keys, &spec->fields[count - 1]);
    uint32_t     bytes_in_msg = 0;
    if (keys && !raw) {
        blob = blob - keys->bytes + count;
        if (shared_tail)
            blob -= keys->tail_len;
    } else if (width == FIELD_IN_MESSAGE || width == FIELD_IN_MESSAGE_SHORT ||
               width == FIELD_IN_MESSAGE_DELTA) {
        bytes_in_msg = (uint32_t)blob;
        blob = sizeof(bytes_in_msg) + count * message_stride(width);
    } else if (!raw)
        blob += 2u * width * count;

    uint32_t columns = 0;
    uint8_t column_tag = 0;
    size_t saved = 0;
    if (compact) {
        if (keys->columns || !keys->sampled)
            saved = share_columns(keys, spec, &columns);
        // Even when every value changes, their lengths can be shared.
        if (spec->layout_id && !shared_tail && columns == keys->columns && keys->sources) {
            if (!keys->column_tag)
                keys->column_tag = find_tags(keys, spec, columns, saved);
            if (keys->column_tag != TAG_FULL)
                column_tag = keys->column_tag;
        }
        if (column_tag)
            blob = blob - saved - count + 1;
        else if (saved)
            blob = blob - saved + 2;
    }
    char   packed[ROW_BYTES] = { 0 };
    bool   pack   = keys && count >= 2 && !compact && !raw &&
                    blob >= keys->row_min && blob <= sizeof(packed);
    int    row    = -1;
    size_t prefix = 0;
    if (pack) {
        // Keep the common Spring layout independent of misses on other rows.
        if (shared_tail && count == 4 && blob <= 32) {
            store_fields(packed, spec->fields, 4, width, true, true);
            row = share_row(keys, packed, blob);
        } else if (try_row(keys)) {
            store_fields(packed, spec->fields, count, width, true, shared_tail);
            row = share_row(keys, packed, blob);
            keys->row_misses = row < 0 ? keys->row_misses + 1 : 0;
        } else
            pack = false;
        if (row >= 0) {
            width = FIELD_VALUES_INDEXED;
            if (blob <= ROW_BYTES - MIN_PREFIX && spec->allow_compact && spec->msg_len >= MIN_PREFIX) {
                unsigned tag = share_prefix(keys, (unsigned)row, spec->msg, spec->msg_len);
                if (tag != 0) {
                    row |= (int)(tag << RECORD_ROW_BITS);
                    prefix = record_prefix_bytes(tag);
                    width = FIELD_VALUES_PREFIXED;
                }
            }
            blob = 1;
        }
    }

    record_origin_kind origin = ORIGIN_NONE;
    if (spec->end_offset > UINT32_MAX || spec->line_count > 1)
        origin = ORIGIN_FULL;
    else if (spec->stamp_ns && spec->stamp_ns != spec->ts_ns)
        origin = ORIGIN_STAMPED;
    else if (spec->end_offset || spec->stamp_ns)
        origin = ORIGIN_OFFSET;
    uint64_t delta = spec->seq - src->seq_base;
    if (delta >= RECORD_WIDE_SEQ && !src->seq_users) {
        src->seq_base = spec->seq;
        delta = 0;
    }
    bool wide_seq = delta >= RECORD_WIDE_SEQ;
    size_t extra = blob + record_origin_bytes(origin) +
                   (wide_seq ? sizeof(uint64_t) : 0);
    if (extra >= UINT8_MAX)
        extra += sizeof(uint32_t);
    size_t inline_len = compact ? (column_tag ? 1u : 2u) * sizeof(uint32_t) : spec->msg_len - prefix;
    if (raw)
        inline_len = raw_len;
    plain_match plain = { 0 };
    if (!count && g_live_count >= 4096 && spec->allow_compact && inline_len >= 16 &&
        inline_len <= sizeof(plain_lines[0].line)) {
        plain = match_plain(spec->msg, inline_len);
        if (plain.prefix)
            inline_len = inline_len - plain.prefix - plain.suffix + sizeof(plain);
    }
    size_t footprint = sizeof(record) + inline_len + extra;
    if (footprint + prefix > UINT32_MAX)
        return nullptr;
    bool paged;
    record *r = record_take(footprint, (spec->allow_compact || compact) ? src : nullptr, &paged);
    if (!r)
        return nullptr;

    r->ts_ns           = spec->ts_ns;
    r->seq             = (wide_seq ? RECORD_WIDE_SEQ : (uint32_t)delta) & RECORD_WIDE_SEQ;
    r->extra           = extra >= UINT8_MAX ? UINT8_MAX : (uint8_t)extra;
    r->src             = src;
    r->read_ms         = spec->read_ms;
    r->msg_len         = (uint32_t)inline_len;
    r->origin          = origin;
    r->refs            = 1;
    r->paged           = paged;
    r->field_count     = (uint8_t)count;
    r->stream          = spec->stream;
    r->severity        = spec->severity;
    r->field_width     = width;
    r->truncated       = spec->truncated;
    r->reassembled     = spec->reassembled;
    r->joined          = spec->joined;
    r->msg_parsed      = spec->msg_parsed;
    r->lift_incomplete = spec->lift_incomplete;
    r->keys_plain      = spec->keys_plain;
    r->shared_keys     = keys != nullptr;
    r->shared_tail     = shared_tail || plain.prefix;

    if (keys && src->key_users++ == 0) {
        src->field_keys = keys;
        if (keys->sources++ == 0)
            g_live_bytes += sizeof(*keys);
    }

    if (plain.prefix) {
        if (!plain_lines[plain.index].refs++)
            g_live_bytes += sizeof(plain_slot);
        memcpy(r->msg, &plain, sizeof(plain));
        mem_copy(r->msg + sizeof(plain), spec->msg + plain.prefix, inline_len - sizeof(plain));
    } else if (raw) {
        store_values(r->msg, spec, keys->json.variable);
    } else if (compact) {
        uint32_t lengths = (uint32_t)spec->msg_len | ((uint32_t)field_bytes << 16);
        memcpy(r->msg, &lengths, sizeof(lengths));
        if (!column_tag)
            memcpy(r->msg + sizeof(lengths), &quotes, sizeof(quotes));
    } else {
        record_copy_message(r->msg, prefix ? spec->msg + prefix : spec->msg, r->msg_len);
    }
    char *fields = r->msg + r->msg_len;
    if (extra >= UINT8_MAX) {
        uint32_t bytes = (uint32_t)extra;
        memcpy(fields, &bytes, sizeof(bytes));
        fields += sizeof(bytes);
    }
    if (row >= 0)
        *fields = (char)row;
    else if (bytes_in_msg)
        store_message_fields(fields, spec, bytes_in_msg, width);
    else if (pack)
        memcpy(fields, packed, blob);
    else if (column_tag) {
        *fields = (char)column_tag;
        store_values(fields + 1, spec, ~columns & (UINT32_MAX >> (32 - count)));
    } else if (saved)
        store_columns(fields, spec, columns, saved, shared_tail);
    else if (count && !raw)
        store_fields(fields, spec->fields, count, width, keys != nullptr, shared_tail);
    if (origin == ORIGIN_OFFSET || origin == ORIGIN_STAMPED) {
        uint32_t end = (uint32_t)spec->end_offset;
        memcpy(fields + blob, &end, sizeof(end));
        if (origin == ORIGIN_STAMPED) {
            uint32_t stamp = record_stamp(spec->stamp_ns);
            memcpy(fields + blob + sizeof(end), &stamp, sizeof(stamp));
        }
    } else if (origin == ORIGIN_FULL) {
        record_origin data = {
            .end_offset = spec->end_offset,
            .stamp      = record_stamp(spec->stamp_ns ? spec->stamp_ns : spec->ts_ns),
            .line_count = spec->line_count ? spec->line_count : 1,
        };
        memcpy(fields + blob, &data, sizeof(data));
    }
    if (wide_seq)
        memcpy((char *)r + footprint - sizeof(spec->seq), &spec->seq, sizeof(spec->seq));
    else
        src->seq_users++;

    source_ref(src);
    g_live_bytes += footprint;
    g_live_count++;
    return r;
}

record *record_new_cached(const record_spec *spec, record_keys **cache)
{
    // A constant zero lets the compiler remove field packing for plain
    // records. Both paths use the same header, origin and sequence logic.
    if (!spec->field_count)
        return build_record(spec, nullptr, 0, nullptr, 0);
    return build_record(spec, cache, spec->field_count, nullptr, 0);
}

record *record_new_raw_json(const record_spec *spec, record_keys **cache)
{
    record_keys *keys = cache ? *cache : nullptr;
    size_t inline_bytes = 0;
    if ((spec->field_count && !spec->fields) || (spec->msg_len && !spec->msg))
        return nullptr;
    if (!cache || !spec->src || spec->layout != RECORD_KEYS_JSON || !spec->layout_id ||
        spec->msg_parsed || spec->msg_len < 128 ||
        spec->msg_len > sizeof(keys->json.line) || spec->field_count < 2 ||
        spec->field_count > JSON_COLUMNS ||
        (spec->src->field_keys && spec->src->field_keys != keys))
        return record_new(spec);
    if (!keys || !keys->sources) {
        keys = learn_json(cache, spec);
        if (!keys)
            return record_new(spec);
    } else if (keys->count || !match_json(keys, spec, &inline_bytes))
        return record_new(spec);
    return build_record(spec, nullptr, spec->field_count, keys, inline_bytes);
}

void record_ref(record *r)
{
    if (r)
        r->refs++;
}

static const record_value_row *record_row(const record *r)
{
    if (!record_indexed(r))
        return nullptr;
    return &r->src->field_keys->rows[record_value_index(r)];
}

// In packed logfmt the first tag distinguishes column references.
static bool uses_columns(const record *r, const char *fields)
{
    return record_compact_logfmt(r) && ((uint8_t)*fields & RECORD_VALUE_REF);
}

static inline void shared_begin(const record *r, record_field_iter *it)
{
    const record_keys       *keys = r->src->field_keys;
    if (record_compact_json(r)) {
        const json_template *t = &keys->json;
        it->keys = keys->names;
        it->p = r->msg_len ? t->varying : t->fixed;
        it->end = it->p + t->count;
        it->width = r->field_width;
        it->columns = t->columns;
        it->values = r->msg;
        return;
    }
    const record_value_row  *row  = record_row(r);
    it->p       = row ? row->data : record_blob(r);
    it->end     = it->p + (row ? row->len : record_blob_len(r));
    it->width   = r->field_width;
    it->keys    = keys->names;
    it->columns = nullptr;
    it->values  = nullptr;
    if (uses_columns(r, it->p)) {
        it->columns = keys->rows;
        unsigned tag = (uint8_t)*it->p;
        if (tag >= TAG_ROW) {
            const record_value_row *tags = &keys->rows[tag - TAG_ROW];
            it->values = it->p + 1;
            it->p = tags->data + TAG_HEADER;
            it->end = tags->data + tags->len;
        } else
            it->p += 2;
    }
}

static void write_logfmt(char *out, const record *r, record_field_iter it, record_line_cache *cache)
{
    uint32_t quotes = record_logfmt_quotes(r, &it);
    log_field f;
    while (record_shared_next(&it, &f)) {
        mem_copy(out, f.key, f.key_len);
        out += f.key_len;
        *out++ = '=';
        if (quotes & 1u)
            *out++ = '"';
        if (cache && f.val_len && (uint8_t)it.p[-1] < RECORD_VALUE_REF) {
            cache->values[cache->count].at = (uint16_t)(out - cache->line);
            cache->values[cache->count++].len = (uint16_t)f.val_len;
        }
        mem_copy(out, f.val, f.val_len);
        out += f.val_len;
        if (quotes & 1u)
            *out++ = '"';
        quotes >>= 1;
        if (it.p != it.end)
            *out++ = ' ';
    }
}

void record_restore_logfmt(const record *r, record_line_cache *cache)
{
    record_field_iter it;
    shared_begin(r, &it);
    // An immutable tag row fixes all names, delimiters, lengths and shared
    // values. Only the inline values can differ from the previous line.
    if (it.values && cache->layout == it.p) {
        for (unsigned i = 0; i < cache->count; i++) {
            size_t len = cache->values[i].len;
            mem_copy(cache->line + cache->values[i].at, it.values, len);
            it.values += len;
        }
        return;
    }
    cache->layout = it.values ? it.p : nullptr;
    cache->count = 0;
    write_logfmt(cache->line, r, it, it.values ? cache : nullptr);
}

size_t record_json_len(const record *r)
{
    return r->src->field_keys->json.len;
}

const uint16_t *record_json_short_offsets(const record *r)
{
    const json_template *t = &r->src->field_keys->json;
    return t->short_pairs ? t->at : nullptr;
}

[[gnu::noinline]] static void write_compact_message(char *out, const record *r)
{
    if (record_compact_plain(r)) {
        plain_match plain;
        memcpy(&plain, r->msg, sizeof(plain));
        const plain_slot *slot = &plain_lines[plain.index];
        size_t middle = r->msg_len - sizeof(plain);
        record_copy_message(out, slot->line, plain.prefix);
        if (middle)
            mem_copy(out + plain.prefix, r->msg + sizeof(plain), middle);
        if (plain.suffix)
            mem_copy(out + plain.prefix + middle, slot->line + slot->len - plain.suffix, plain.suffix);
        return;
    }
    if (record_compact_json(r)) {
        const json_template *t = &r->src->field_keys->json;
        memcpy(out, t->line, t->len);
        const char *p = r->msg;
        for (uint32_t bits = r->msg_len ? t->variable : 0; bits; bits &= bits - 1) {
            unsigned i = (unsigned)__builtin_ctz(bits);
            mem_copy(out + t->at[i], p, t->columns[i].len);
            p += t->columns[i].len;
        }
        return;
    }
    if (record_compact_logfmt(r)) {
        record_field_iter it;
        shared_begin(r, &it);
        write_logfmt(out, r, it, nullptr);
        return;
    }
    if (r->field_width == FIELD_VALUES_PREFIXED) {
        const record_value_row *row = record_row(r);
        unsigned tag = record_prefix_tag(r);
        size_t len = record_prefix_bytes(tag);
        const char *prefix = row->data + row->len;
        if (tag == RECORD_PREFIX / 8)
            memcpy(out, prefix, RECORD_PREFIX);
        else if (tag == RECORD_ALT_PREFIX) {
            record_keys *keys = r->src->field_keys;
            unsigned saved = keys->prefix_len[record_value_index(r)];
            size_t slot = (saved & ~PREFIX_NO_PROBE) - RECORD_PREFIX;
            memcpy(out, extra_prefix(keys, slot), RECORD_PREFIX);
        } else {
            // A partial primary prefix is 16, 24, 32, 40 or 48 bytes.
            memcpy(out, prefix, 16);
            if (len > 32)
                memcpy(out + 16, prefix + 16, 16);
            memcpy(out + len - 16, prefix + len - 16, 16);
        }
        out += len;
    }
    record_copy_message(out, r->msg, r->msg_len);
}

void record_write_message(char *out, const record *r)
{
    if (record_needs_restore(r)) {
        write_compact_message(out, r);
        return;
    }
    record_copy_message(out, r->msg, r->msg_len);
}

record *record_for_handoff(record *r)
{
    if (r->field_width != FIELD_VALUES_PREFIXED || record_message_len(r) <= RECORD_LINE_CACHE_BYTES)
        return r;
    if (r->refs != 1)
        return nullptr;
    size_t  bytes = record_footprint(r);
    size_t  len   = record_message_len(r);
    size_t  extra = len - r->msg_len;
    record *full  = block_take(bytes + extra);
    if (!full)
        return nullptr;
    *full = *r;
    full->paged = false;
    full->msg_len = (uint32_t)len;
    record_write_message(full->msg, r);
    memcpy(full->msg + len, r->msg + r->msg_len, record_extra(r));
    full->field_width = FIELD_VALUES_INDEXED;
    full->msg[full->msg_len] = (char)record_value_index(r);
    g_live_bytes += extra;
    record_give(r, bytes);
    return full;
}

size_t record_shared_bytes(const record *r)
{
    if (!r->shared_keys)
        return 0;
    const record_keys *keys = r->src->field_keys;
    if (record_compact_json(r))
        return (size_t)keys->bytes + keys->json.bytes + keys->json.count;
    const record_value_row *row = record_row(r);
    size_t bytes = keys->bytes + (r->shared_tail ? keys->tail_len : 0u);
    if (row)
        return bytes + row->len - 1u;
    const char *p = record_blob(r);
    if (uses_columns(r, p)) {
        unsigned tag = (uint8_t)*p;
        if (tag >= TAG_ROW) {
            const char *meta = keys->rows[tag - TAG_ROW].data;
            return bytes + ((size_t)(uint8_t)meta[0] << 8) + (uint8_t)meta[1];
        }
        size_t saved = ((size_t)((uint8_t)p[0] & (RECORD_VALUE_REF - 1)) << 8) | (uint8_t)p[1];
        bytes += saved - 2;
    }
    return bytes;
}

uint16_t record_key_lengths(const record *r)
{
    return r->shared_keys ? r->src->field_keys->lengths : UINT16_MAX;
}

static uint64_t record_sequence(const record *r)
{
    if (r->seq != RECORD_WIDE_SEQ)
        return r->src->seq_base + r->seq;
    return load_u64((const char *)r + record_footprint(r) - sizeof(uint64_t));
}

size_t record_write_id_suffix(char *out, const record *r)
{
    record_origin origin = record_origin_of(r);
    size_t n;
    if (origin.end_offset) {
        n = hex64_put(out, origin.stamp);
        out[n++] = '-';
        return n + u64_decimal(out + n, origin.end_offset);
    }

    static uint64_t handoff_epoch;
    if (!handoff_epoch)
        handoff_epoch = now_real_ns();
    out[0] = 'q';
    n = 1 + hex64_put(out + 1, handoff_epoch ^ r->read_ms);
    out[n++] = '-';
    return n + u64_decimal(out + n, record_sequence(r));
}

static void record_drop(record *r, bool settle)
{
    size_t footprint = record_footprint(r);
    if (settle)
        source_ack(r->src, record_sequence(r));
    if (r->seq != RECORD_WIDE_SEQ)
        r->src->seq_users--;
    if (record_compact_plain(r)) {
        if (!--plain_lines[(uint8_t)r->msg[0]].refs)
            g_live_bytes -= sizeof(plain_slot);
    } else if (r->shared_keys && --r->src->key_users == 0) {
        record_keys *keys = r->src->field_keys;
        r->src->field_keys = nullptr;
        if (--keys->sources == 0) {
            g_live_bytes -= sizeof(*keys);
            if (keys->detached)
                free(keys);
        }
    }
    source *src = r->src;
    g_live_bytes -= footprint;
    g_live_count--;
    record_give(r, footprint);
    source_release(src);
}

void record_release(record *r)
{
    if (!r || --r->refs > 0)
        return;

    record_drop(r, true);
}

void record_abandon(record *r)
{
    if (!r || --r->refs > 0)
        return;

    record_drop(r, false);
}

void record_fields_begin(const record *r, record_field_iter *it)
{
    if (r->shared_keys) {
        shared_begin(r, it);
        return;
    }
    it->p       = record_blob(r);
    it->end     = it->p + record_blob_len(r);
    it->width   = r->field_width;
    it->keys    = nullptr;
    it->columns = nullptr;
    it->values  = nullptr;
    if (record_fields_in_message(r)) {
        it->keys = r->msg;
        it->p += sizeof(uint32_t);
    }
}

bool record_field_next(record_field_iter *it, log_field *out)
{
    if (it->p == it->end)
        return false;

    if (it->keys) {
        if (it->width == FIELD_IN_MESSAGE_DELTA) {
            *out = record_delta_field(&it->keys, it->p);
            it->p += 2;
            return true;
        }
        if (it->width == FIELD_IN_MESSAGE_SHORT) {
            *out = record_short_field(it->keys, it->p);
            it->p += sizeof(uint32_t);
            return true;
        }
        if (it->width == FIELD_IN_MESSAGE) {
            message_field field;
            memcpy(&field, it->p, sizeof(field));
            it->p += sizeof(field);
            out->key     = it->keys + field.key;
            out->key_len = field.key_len;
            out->val     = it->keys + field.val;
            out->val_len = field.val_len;
            return true;
        }
        return record_shared_next(it, out);
    }
    if (it->width == FIELD_WIDTH_8) {
        out->key_len = (uint8_t)it->p[0];
        out->val_len = (uint8_t)it->p[1];
    } else if (it->width == FIELD_WIDTH_16) {
        uint16_t pair[2];
        memcpy(pair, it->p, sizeof(pair));
        out->key_len = pair[0];
        out->val_len = pair[1];
    } else {
        uint32_t pair[2];
        memcpy(pair, it->p, sizeof(pair));
        out->key_len = pair[0];
        out->val_len = pair[1];
    }
    out->key = it->p + 2u * it->width;
    out->val = out->key + out->key_len;
    it->p    = out->val + out->val_len;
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

static bool ieq(const char *s, size_t len, const char *want)
{
    for (size_t i = 0; i < len; i++)
        if (((unsigned char)s[i] | 0x20u) != (unsigned char)want[i])
            return false;
    return true;
}

bool log_severity_parse(const char *s, size_t len, log_severity *out)
{
    if (len == 4) {
        uint32_t word = load_u32(s) | UINT32_C(0x20202020);
        if (word == load_u32("info") || word == load_u32("warn")) {
            *out = word == load_u32("info") ? LOG_SEV_INFO : LOG_SEV_WARN;
            return true;
        }
    }

    static const struct {
        const char  *name;
        uint8_t      len;
        log_severity sev;
    } NAMES[] = {
        { "alert", 5, LOG_SEV_FATAL },
        { "critical", 8, LOG_SEV_FATAL },     { "crit", 4, LOG_SEV_FATAL },
        { "debug", 5, LOG_SEV_DEBUG },        { "dbg", 3, LOG_SEV_DEBUG },
        { "error", 5, LOG_SEV_ERROR },        { "err", 3, LOG_SEV_ERROR },
                { "eror", 4, LOG_SEV_ERROR },         { "emerg", 5, LOG_SEV_FATAL },
                { "emergency", 9, LOG_SEV_FATAL },
        { "fatal", 5, LOG_SEV_FATAL },        { "fine", 4, LOG_SEV_DEBUG },
                { "finest", 6, LOG_SEV_TRACE },
        { "info", 4, LOG_SEV_INFO },          { "information", 11, LOG_SEV_INFO },
                { "informational", 13, LOG_SEV_INFO },
        { "log", 3, LOG_SEV_INFO },
        { "notice", 6, LOG_SEV_NOTICE },
        { "panic", 5, LOG_SEV_FATAL },
        { "severe", 6, LOG_SEV_ERROR },
        { "trace", 5, LOG_SEV_TRACE },
        { "verbose", 7, LOG_SEV_TRACE },
        { "warn", 4, LOG_SEV_WARN },          { "warning", 7, LOG_SEV_WARN },
    };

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

    unsigned char c0 = (unsigned char)(*s | 0x20);
    for (size_t i = SEV_BY_FIRST[c0].at, e = i + SEV_BY_FIRST[c0].n; i < e; i++) {
        if (NAMES[i].len == len && ieq(s, len, NAMES[i].name)) {
            *out = NAMES[i].sev;
            return true;
        }
    }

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
    if (n >= 600)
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
