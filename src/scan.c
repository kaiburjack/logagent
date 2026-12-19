#include "pattern.h"

#include <stdio.h>
#include <string.h>

#include "json.h"
#include "text.h"

// A timestamp layout is compiled to checked components. Assemble an ISO spelling
// only for a complete, zoned clock so all conversions share the agent's range,
// leap second and fractional-scale checks.
typedef enum {
    TS_BYTE, TS_YEAR, TS_MONTH, TS_DAY, TS_HOUR, TS_MINUTE, TS_SECOND,
    TS_NAMED_MONTH, TS_FRACTION, TS_ZONE, TS_UTC,
} clock_part;

typedef struct {
    uint8_t kind;
    char    byte;
} clock_item;

typedef struct {
    uint16_t count;
    clock_item items[];
} clock_layout;

static bool digit(char c)
{
    return c >= '0' && c <= '9';
}

static bool two_digits(const char *s, unsigned limit)
{
    return digit(s[0]) && digit(s[1]) &&
           (unsigned)((s[0] - '0') * 10 + s[1] - '0') <= limit;
}

static size_t zone_width(const char *s, size_t n)
{
    if (n && (*s == 'Z' || *s == 'z'))
        return 1;
    if (n < 5 || (*s != '+' && *s != '-') || !two_digits(s + 1, 23))
        return 0;
    size_t min = s[3] == ':' ? 4 : 3;
    return n >= min + 2 && two_digits(s + min, 59) ? min + 2 : 0;
}

static bool iso_clock(const char *s, size_t n, size_t *end, uint64_t *ns)
{
    if (n < 20)
        return false;
    size_t i = 19;
    if (s[i] == '.') {
        i++;
        while (i < n && digit(s[i]))
            i++;
    }
    size_t z = zone_width(s + i, n - i);
    if (!z || !rfc3339_parse(s, i + z, ns))
        return false;
    *end = i + z;
    return true;
}

static bool read_clock(const clock_layout *layout, const char *s, size_t n,
                       size_t *end, bool *zoned, uint64_t *ns)
{
    if (!layout) {
        *zoned = true;
        return iso_clock(s, n, end, ns);
    }
    // A yearless calendar may include February 29.
    char iso[40] = "2000-01-01T00:00:00";
    bool year = false, month = false, day = false, time = false;
    size_t at = 0, frac = 0, zone = 0;
    for (unsigned k = 0; k < layout->count; k++) {
        const clock_item *p = layout->items + k;
        if (at == n)
            return false;
        const char *a = s + at;
        static const uint8_t pos[] = { 0, 0, 5, 8, 11, 14, 17 };
        switch ((clock_part)p->kind) {
        case TS_BYTE:
            if (s[at++] != p->byte)
                return false;
            break;
        case TS_YEAR:
            if (n - at < 4 || !two_digits(a, 99) || !two_digits(a + 2, 99))
                return false;
            year = true;
            memcpy(iso, a, 4);
            at += 4;
            break;
        case TS_MONTH: case TS_DAY: case TS_HOUR: case TS_MINUTE: case TS_SECOND:
            if (n - at < 2 || !two_digits(a, 99))
                return false;
            month |= p->kind == TS_MONTH;
            day |= p->kind == TS_DAY;
            time |= p->kind == TS_HOUR;
            memcpy(iso + pos[p->kind], a, 2);
            at += 2;
            break;
        case TS_NAMED_MONTH: {
            int m = n - at < 3 ? 0 : text_month(a);
            if (!m)
                return false;
            iso[5] = (char)('0' + m / 10);
            iso[6] = (char)('0' + m % 10);
            month = true;
            at += 3;
            break;
        }
        case TS_FRACTION:
            if (!digit(*a))
                return false;
            iso[19] = '.';
            while (at < n && digit(s[at])) {
                if (frac < 9)
                    iso[20 + frac++] = s[at];
                at++;
            }
            break;
        case TS_ZONE:
            zone = zone_width(a, n - at);
            if (!zone)
                return false;
            memcpy(iso + 30, a, zone);
            at += zone;
            break;
        case TS_UTC:
            if (n - at < 3 || (memcmp(a, "UTC", 3) != 0 && memcmp(a, "GMT", 3) != 0))
                return false;
            iso[30] = 'Z';
            zone = 1;
            at += 3;
            break;
        }
    }
    *end = at;
    *zoned = year && month && day && time && zone;
    if (*zoned) {
        size_t off = frac ? 20 + frac : 19;
        memmove(iso + off, iso + 30, zone);
        return rfc3339_parse(iso, off + zone, ns);
    }
    int y = ((iso[0] - '0') * 1000 + (iso[1] - '0') * 100 +
             (iso[2] - '0') * 10 + iso[3] - '0');
    int m = (iso[5] - '0') * 10 + iso[6] - '0';
    int d = (iso[8] - '0') * 10 + iso[9] - '0';
    return m >= 1 && m <= 12 && d >= 1 && d <= days_in_month(y, m) &&
           two_digits(iso + 11, 23) && two_digits(iso + 14, 59) && two_digits(iso + 17, 60);
}

bool scan_clock_kind(const char *layout, clock_type *out)
{
    static const char *const names[] = { "rfc3339", "auto", "unix", "unix_ms", "unix_us", "unix_ns" };
    for (unsigned i = 0; i < _Countof(names); i++) {
        if (!strcmp(layout, names[i])) {
            *out = (clock_type)i;
            return true;
        }
    }
    return false;
}

static bool epoch_ns(clock_type type, const char *s, size_t n, uint64_t *ts)
{
    if (!n)
        return false;
    if (type == CLOCK_AUTO)
        return parse_ts_from_text(s, n, ts);
    static const uint32_t units[] = { 1000000000, 1000000, 1000, 1 };
    uint64_t u = units[type - CLOCK_S];
    uint64_t t = 0;
    for (size_t i = 0; i < n; i++) {
        if (!digit(s[i]))
            return false;
        unsigned d = (unsigned)(s[i] - '0');
        if (t > (UINT64_MAX / u - d) / 10)
            return false;
        t = 10 * t + d;
    }
    *ts = t * u;
    return true;
}

bool scan_time(clock_type type, const char *s, size_t n, uint64_t *ts)
{
    return type == CLOCK_ISO ? rfc3339_parse(s, n, ts) : epoch_ns(type, s, n, ts);
}

bool scan_timestamp(const char *layout, const char *s, size_t n, uint64_t *ts)
{
    clock_type type = CLOCK_ISO;
    if (layout && !scan_clock_kind(layout, &type))
        return false;
    return scan_time(type, s, n, ts);
}

enum { MAX_CLOCK_ITEMS = 128 };
typedef struct {
    clock_item items[MAX_CLOCK_ITEMS];
    unsigned count;
    unsigned seen;
} clock_builder;

static bool add_clock_part(clock_builder *c, clock_part part, char ch)
{
    if (c->count == MAX_CLOCK_ITEMS)
        return false;
    if (part != TS_BYTE) {
        unsigned key = part == TS_NAMED_MONTH ? TS_MONTH : part == TS_UTC ? TS_ZONE : part;
        if (c->seen & (1u << key))
            return false;
        c->seen |= 1u << key;
    }
    c->items[c->count++] = (clock_item){ (uint8_t)part, ch };
    return true;
}

static bool clock_text(clock_builder *c, const char *s, bool literal)
{
    static const char codes[] = "_YmdHMSbfzZ";
    while (*s) {
        char ch = *s++;
        clock_part part = TS_BYTE;
        if (ch == '%' && !literal) {
            ch = *s++;
            if (ch != '%') {
                const char *at = ch ? strchr(codes + 1, ch) : nullptr;
                if (!at)
                    return false;
                part = (clock_part)(at - codes);
            }
        }
        if (!add_clock_part(c, part, ch))
            return false;
    }
    return true;
}

static bool clock_component(clock_builder *c, yaml_node *node)
{
    static const struct { const char *name; const char *code; } parts[] = {
        { "date", "%Y-%m-%d" }, { "clock", "%H:%M:%S" }, { "year", "%Y" },
        { "month", "%m" }, { "day", "%d" }, { "month_name", "%b" },
        { "fraction", "%f" }, { "offset", "%z" }, { "utc", "%Z" },
    };
    const char *s;
    if (node->kind == YAML_MAP && node->u.map.count == 1)
        return yaml_as_string(yaml_map_get(node, "literal"), &s) && clock_text(c, s, true);
    if (!yaml_as_string(node, &s))
        return false;
    for (unsigned i = 0; i < _Countof(parts); i++)
        if (!strcmp(s, parts[i].name))
            return clock_text(c, parts[i].code, false);
    return false;
}

typedef enum {
    OP_LITERAL, OP_CLASS, OP_WORD, OP_UNSIGNED, OP_SPACE, OP_TAKE, OP_UNTIL,
    OP_QUOTED, OP_REST, OP_TIMESTAMP, OP_PAIRS, OP_JSON, OP_TOKENS, OP_BLOCK,
    OP_REF, OP_CHOICE, OP_OPTIONAL, OP_REPEAT,
} scan_op;
typedef enum { ESC_NONE, ESC_SLASH, ESC_DOUBLE, ESC_JSON } escape_style;
typedef enum { DUP_KEEP, DUP_FIRST, DUP_LAST, DUP_REJECT } duplicate_style;
typedef enum { BAD_REJECT, BAD_STOP, BAD_SKIP } malformed_style;
typedef enum { ROLE_PLAIN, ROLE_TIME, ROLE_LEVEL } template_role;

typedef struct {
    uint8_t bytes[32];
} byte_set;

typedef struct {
    char quote;
    escape_style escape;
} quote_spec;

typedef struct {
    quote_spec quoted;
    char sep;
    char eq;
    bool leading;
    bool quoted_keys;
    bool alnum_key;
    bool logfmt;
    bool brackets;
    bool nulls;
    bool complete;
    duplicate_style duplicates;
    malformed_style malformed;
    byte_set keys;
    const char **keep;
    unsigned keep_count;
} map_spec;

typedef struct {
    const char *s;
    size_t len;
} bytes;

typedef struct step step;
struct step {
    scan_op op;
    int slot;
    unsigned min, max;
    template_role role;
    step *next;
    union {
        struct { bytes text; bool consume; bool unique; } delim;
        struct { bytes start, prefix, end; } block;
        quote_spec quote;
        byte_set set;
        struct { clock_type kind; const clock_layout *layout; } time;
        struct { const pattern *child; const uint8_t *slots; int source; bytes key; } ref;
        map_spec *map;
        struct { step **arms; unsigned count; } choice;
        step *body;
    } u;
};

typedef struct {
    step *first;
    size_t minimum;
    byte_set initial;
    bool check_first;
    bool trim_cr;
    bool ansi;
} scan_plan;

typedef struct {
    pat_builder *b;
    pattern *p;
    pat_slot slots[PAT_MAX_CAPTURES];
    bool used[PAT_MAX_CAPTURES];
} compiler;

static bool layout_of(pat_builder *b, yaml_node *n, step *s)
{
    if (!n)
        return true;
    clock_builder c = { 0 };
    if (n->kind == YAML_SCALAR && scan_clock_kind(n->u.scalar.s, &s->u.time.kind))
        return s->u.time.kind != CLOCK_AUTO ||
               pat_error(b, n, "timestamp scans need an explicit layout");
    if (n->kind == YAML_SEQ) {
        for (unsigned i = 0; i < n->u.seq.count; i++)
            if (!clock_component(&c, n->u.seq.items[i]))
                return pat_error(b, n->u.seq.items[i], "invalid or repeated timestamp component");
    } else if (n->kind != YAML_SCALAR ||
               !(strchr(n->u.scalar.s, '%') ? clock_text(&c, n->u.scalar.s, false) : clock_component(&c, n)))
        return pat_error(b, n, "invalid timestamp layout");
    if (!c.seen)
        return pat_error(b, n, "timestamp layout needs at least one component");
    unsigned clock_bits = (1u << TS_HOUR) | (1u << TS_MINUTE) | (1u << TS_SECOND);
    if ((c.seen & clock_bits) && (c.seen & clock_bits) != clock_bits)
        return pat_error(b, n, "clock needs hours, minutes and seconds");
    clock_layout *layout = pat_alloc(b, sizeof(*layout) + sizeof(clock_item) * c.count);
    if (!layout)
        return false;
    layout->count = (uint16_t)c.count;
    memcpy(layout->items, c.items, sizeof(clock_item) * c.count);
    s->u.time.layout = layout;
    return true;
}

static bool word_start(char ch)
{
    return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '_';
}

static int declare(compiler *c, const yaml_node *n, const char *name, bool map)
{
    if (!word_start(*name) || !strcmp(name, "_") || strlen(name) > PARSE_MAX_KEY_BYTES ||
        (c->p->name && pat_reserved(name)))
        goto invalid;
    for (const char *q = name + 1; *q; q++)
        if (!word_start(*q) && !digit(*q) && *q != '-')
            goto invalid;
    for (unsigned i = 0; i < c->p->count; i++) {
        if (strcmp(c->slots[i].name, name) != 0)
            continue;
        if (c->used[i] || c->slots[i].map != map) {
            pat_error(c->b, n, "repeated or inconsistent capture '%s'", name);
            return -1;
        }
        c->used[i] = true;
        return (int)i;
    }
    if (c->p->count == PAT_MAX_CAPTURES) {
        pat_error(c->b, n, "scan exceeds %d captures", PAT_MAX_CAPTURES);
        return -1;
    }
    unsigned i = c->p->count++;
    c->slots[i] = (pat_slot){ name, map };
    c->used[i] = true;
    return (int)i;
invalid:
    pat_error(c->b, n, "invalid capture name '%s'", name);
    return -1;
}

static bool number(pat_builder *b, const yaml_node *n, unsigned *out)
{
    if (!n)
        return true;
    uint64_t v;
    if (!yaml_as_u64(n, &v) || v > UINT32_MAX)
        return pat_error(b, n, "expected an unsigned 32-bit integer");
    *out = (unsigned)v;
    return true;
}

static bool flag(pat_builder *b, yaml_node *opts, const char *key, bool *out)
{
    yaml_node *n = yaml_map_get(opts, key);
    return !n || yaml_as_bool(n, out) || pat_error(b, n, "%s must be true or false", key);
}

static bool byte(pat_builder *b, yaml_node *opts, const char *key, char *out, bool empty)
{
    yaml_node *n = yaml_map_get(opts, key);
    if (!n)
        return true;
    if (n->kind != YAML_SCALAR || n->u.scalar.len > 1 || (!empty && !n->u.scalar.len))
        return pat_error(b, n, "%s must be one byte", key);
    *out = n->u.scalar.s[0];
    return true;
}

static bool text_bytes(pat_builder *b, yaml_node *n, bytes *out)
{
    if (!n || n->kind != YAML_SCALAR || !n->u.scalar.len)
        return pat_error(b, n, "expected a nonempty string");
    out->s = pat_string(b, n);
    out->len = n->u.scalar.len;
    return out->s != nullptr;
}

static bool class_of(pat_builder *b, const yaml_node *n, byte_set *set)
{
    const char *chars = "a-zA-Z0-9._:/-";
    if (n && (!yaml_as_string(n, &chars) || !*chars))
        return pat_error(b, n, "expected bytes or ranges such as 'a-z0-9'");
    const unsigned char *p = (const unsigned char *)chars;
    bool invert = *p == '^';
    if (invert)
        p++;
    if (!*p)
        return pat_error(b, n, "empty byte class");
    while (*p) {
        unsigned lo = *p++, hi = lo;
        if (*p == '-' && p[1]) {
            hi = p[1];
            p += 2;
            if (lo > hi)
                return pat_error(b, n, "descending byte range");
        }
        for (unsigned k = lo; k <= hi; k++)
            set->bytes[k / 8] |= (uint8_t)(1u << (k % 8));
    }
    if (invert)
        for (unsigned i = 0; i < sizeof(set->bytes); i++)
            set->bytes[i] ^= 0xff;
    return true;
}

static bool quote_of(pat_builder *b, yaml_node *n, quote_spec *q)
{
    q->quote = '"';
    q->escape = ESC_SLASH;
    if (!byte(b, n, "quote", &q->quote, true))
        return false;
    yaml_node *style = yaml_map_get(n, "escape");
    if (style) {
        const char *s;
        if (!yaml_as_string(style, &s))
            return pat_error(b, style, "expected an escape style");
        if (!strcmp(s, "none"))
            q->escape = ESC_NONE;
        else if (!strcmp(s, "double"))
            q->escape = ESC_DOUBLE;
        else if (!strcmp(s, "json"))
            q->escape = ESC_JSON;
        else if (strcmp(s, "backslash") != 0 && strcmp(s, "logfmt") != 0)
            return pat_error(b, style, "unknown escape style '%s'", s);
    }
    if (q->escape == ESC_JSON && q->quote != '"')
        return pat_error(b, n, "JSON escapes need double quotes");
    return true;
}

static bool map_of(pat_builder *b, yaml_node *n, step *s)
{
    map_spec *m = pat_alloc(b, sizeof(*m));
    if (!m)
        return false;
    s->u.map = m;
    const char *v;
    yaml_node *dup = yaml_map_get(n, "duplicates");
    if (dup) {
        if (!yaml_as_string(dup, &v))
            return pat_error(b, dup, "expected a duplicate policy");
        if (!strcmp(v, "first"))
            m->duplicates = DUP_FIRST;
        else if (!strcmp(v, "last"))
            m->duplicates = DUP_LAST;
        else if (!strcmp(v, "reject"))
            m->duplicates = DUP_REJECT;
        else if (strcmp(v, "keep") != 0)
            return pat_error(b, dup, "unknown duplicate policy '%s'", v);
    }
    if (s->op == OP_JSON) {
        yaml_node *keys = yaml_map_get(n, "keys");
        if (keys) {
            if (keys->kind != YAML_SEQ || !keys->u.seq.count || keys->u.seq.count > PARSE_MAX_FIELDS)
                return pat_error(b, keys, "expected a nonempty list of JSON keys");
            m->keep_count = keys->u.seq.count;
            m->keep = pat_alloc(b, m->keep_count * sizeof(*m->keep));
            if (!m->keep)
                return false;
            for (unsigned i = 0; i < m->keep_count; i++)
                if (!(m->keep[i] = pat_string(b, keys->u.seq.items[i])))
                    return false;
        }
        return flag(b, n, "nulls", &m->nulls);
    }
    m->sep = ' ';
    m->eq = '=';
    m->complete = true;
    if (!quote_of(b, n, &m->quoted) || !byte(b, n, "separator", &m->sep, false) ||
        !flag(b, n, "leading_space", &m->leading))
        return false;
    if (s->op == OP_TOKENS) {
        m->brackets = true;
        return flag(b, n, "brackets", &m->brackets);
    }
    yaml_node *syntax = yaml_map_get(n, "syntax");
    if (syntax && (!yaml_as_string(syntax, &v) || strcmp(v, "logfmt") != 0))
        return pat_error(b, syntax, "expected syntax: logfmt");
    if (!class_of(b, yaml_map_get(n, "key_chars"), &m->keys) ||
        !byte(b, n, "assign", &m->eq, false) ||
        !flag(b, n, "quoted_keys", &m->quoted_keys) ||
        !flag(b, n, "alnum_key", &m->alnum_key) ||
        !flag(b, n, "complete", &m->complete))
        return false;
    m->malformed = m->complete ? BAD_REJECT : BAD_STOP;
    yaml_node *bad = yaml_map_get(n, "malformed");
    if (bad) {
        if (!yaml_as_string(bad, &v))
            return pat_error(b, bad, "invalid malformed pair policy");
        if (!strcmp(v, "stop"))
            m->malformed = BAD_STOP;
        else if (!strcmp(v, "skip"))
            m->malformed = BAD_SKIP;
        else if (!strcmp(v, "reject"))
            m->malformed = BAD_REJECT;
        else
            return pat_error(b, bad, "unknown malformed pair policy '%s'", v);
    }
    if (m->eq == m->sep)
        return pat_error(b, n, "separator and assignment must be distinct");
    // The existing vectorized scanner accepts a subset of this grammar.
    // Its misses (including an oversized map) always get the general scan.
    m->logfmt = m->sep == ' ' && m->eq == '=' && m->quoted.quote == '"' &&
                m->quoted.escape == ESC_SLASH && m->duplicates == DUP_KEEP && m->complete;
    const char *standard = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-";
    for (const char *k = standard; *k && m->logfmt; k++) {
        unsigned ch = (unsigned char)*k;
        if (!(m->keys.bytes[ch / 8] & (1u << (ch % 8))))
            m->logfmt = false;
    }
    return true;
}

static bool charge(compiler *c, yaml_node *n, unsigned cost)
{
    if (cost > PAT_MAX_STEPS - c->p->steps)
        return pat_error(c->b, n, "expanded scan exceeds %d steps", PAT_MAX_STEPS);
    c->p->steps += cost;
    return true;
}

static step *new_step(compiler *c, yaml_node *n, scan_op op)
{
    if (!charge(c, n, 1))
        return nullptr;
    step *s = pat_alloc(c->b, sizeof(*s));
    if (s) {
        s->op = op;
        s->slot = -1;
        s->max = UINT32_MAX;
    }
    return s;
}

static bool bind_steps(compiler *c, yaml_node *seq, step **to, unsigned depth,
                       bool repeated, bool *advances);

static bool alternatives(compiler *c, yaml_node *n, step *s, unsigned depth,
                         bool repeated, bool *advances)
{
    if (!n || n->kind != YAML_SEQ || !n->u.seq.count || n->u.seq.count > PAT_MAX_STEPS)
        return pat_error(c->b, n, "choice needs a nonempty list of alternatives");
    unsigned count = s->u.choice.count = n->u.seq.count;
    step **arms = pat_alloc(c->b, count * sizeof(*arms));
    if (!arms)
        return false;
    s->u.choice.arms = arms;
    bool before[PAT_MAX_CAPTURES], after[PAT_MAX_CAPTURES] = { 0 };
    memcpy(before, c->used, sizeof(before));
    bool all = true;
    for (unsigned i = 0; i < count; i++) {
        memcpy(c->used, before, sizeof(before));
        bool branch = false;
        if (!bind_steps(c, n->u.seq.items[i], &arms[i], depth + 1, repeated, &branch))
            return false;
        if (!branch)
            all = false;
        for (unsigned k = 0; k < c->p->count; k++)
            after[k] |= c->used[k];
    }
    memcpy(c->used, after, sizeof(after));
    *advances = all;
    return true;
}

static bool reference(compiler *c, yaml_node *n, step *s)
{
    yaml_node *name = n->kind == YAML_SCALAR ? n : yaml_map_get(n, "pattern");
    if (!name)
        return pat_error(c->b, n, "ref needs a pattern name");
    s->u.ref.source = -1;
    yaml_node *from = yaml_map_get(n, "from");
    if (from) {
        const char *key = pat_string(c->b, from);
        if (!key)
            return false;
        size_t base = strcspn(key, ".[");
        for (unsigned i = 0; i < c->p->count; i++)
            if (c->used[i] && strlen(c->slots[i].name) == base &&
                memcmp(key, c->slots[i].name, base) == 0)
                s->u.ref.source = (int)i;
        if (s->u.ref.source < 0)
            return pat_error(c->b, from, "unknown source capture '%s'", key);
        if (key[base]) {
            if (!c->slots[s->u.ref.source].map ||
                !pat_key(key + base, &s->u.ref.key.s, &s->u.ref.key.len))
                return pat_error(c->b, from, "invalid source map reference '%s'", key);
        }
    }
    const pattern *child = pat_get(c->b, name);
    if (!child || !charge(c, n, child->steps))
        return false;
    c->p->hash = (c->p->hash ^ child->hash) * UINT64_C(1099511628211);
    s->u.ref.child = child;
    if (child->count) {
        uint8_t *slots = pat_alloc(c->b, child->count);
        if (!slots)
            return false;
        s->u.ref.slots = slots;
        for (unsigned i = 0; i < child->count; i++) {
            int k = declare(c, n, child->slots[i].name, child->slots[i].map);
            if (k < 0)
                return false;
            slots[i] = (uint8_t)k;
        }
    }
    return true;
}

static bool bind_step(compiler *c, yaml_node *node, step **to, unsigned depth,
                      bool repeated, bool *advances)
{
    static const char *const names[] = {
        "literal", "class", "word", "unsigned", "space", "take", "until",
        "quoted", "rest", "timestamp", "pairs", "json", "tokens", "block",
        "ref", "choice", "optional", "repeat",
    };
    pat_builder *b = c->b;
    if (!node || node->kind != YAML_MAP || node->u.map.count != 1)
        return pat_error(b, node, "each scan step needs exactly one operation");
    yaml_pair *pair = node->u.map.first;
    pair->used = true;
    yaml_node *n = pair->value;
    unsigned op = 0;
    while (op < _Countof(names) && strcmp(names[op], pair->key) != 0)
        op++;
    if (op == _Countof(names))
        return pat_error(b, node, "unknown scan operation '%s'", pair->key);
    step *s = new_step(c, node, (scan_op)op);
    if (!s)
        return false;
    *to = s;
    *advances = false;

    if (s->op == OP_LITERAL) {
        *advances = true;
        return text_bytes(b, n, &s->u.delim.text);
    }
    if (s->op == OP_CHOICE)
        return alternatives(c, n, s, depth, repeated, advances);
    if (s->op == OP_OPTIONAL) {
        bool inner = false;
        return bind_steps(c, n, &s->u.body, depth + 1, repeated, &inner);
    }
    if (s->op == OP_REPEAT) {
        if (!number(b, yaml_map_get(n, "min"), &s->min) ||
            !number(b, yaml_map_get(n, "max"), &s->max))
            return false;
        if (!s->max || s->max > PAT_MAX_STEPS || s->min > s->max)
            return pat_error(b, n, "repeat needs a positive max and min <= max");
        unsigned before = c->p->steps;
        bool inner = false;
        if (!bind_steps(c, yaml_map_get(n, "scan"), &s->u.body, depth + 1, true, &inner))
            return false;
        if (!inner)
            return pat_error(b, n, "repeat body must advance on every match");
        *advances = s->min != 0;
        return charge(c, n, (s->max - 1) * (c->p->steps - before)) && pat_done(b, n);
    }
    if (s->op == OP_REF) {
        if (repeated)
            return pat_error(b, n, "ref in repeat can rescan an unbounded span");
        return reference(c, n, s) && (n->kind == YAML_SCALAR || pat_done(b, n));
    }
    bool scalar = n->kind == YAML_SCALAR;
    if (n->kind != YAML_MAP &&
        !(scalar && (s->op == OP_TAKE || s->op == OP_UNTIL || s->op == OP_TIMESTAMP ||
                     s->op == OP_CLASS)))
        return pat_error(b, n, "%s requires an options map", pair->key);
    bool is_map = s->op == OP_PAIRS || s->op == OP_JSON || s->op == OP_TOKENS;
    yaml_node *as = yaml_map_get(n, "as");
    if (as) {
        const char *name = pat_string(b, as);
        if (!name || (s->slot = declare(c, as, name, is_map)) < 0)
            return false;
    }
    if (s->op == OP_UNTIL || s->op == OP_REST) {
        yaml_node *check = yaml_map_get(n, "validate");
        if (check) {
            const char *role;
            if (!yaml_as_string(check, &role))
                return pat_error(b, check, "expected level or time");
            if (!strcmp(role, "level"))
                s->role = ROLE_LEVEL;
            else if (!strcmp(role, "time"))
                s->role = ROLE_TIME;
            else
                return pat_error(b, check, "unknown validation '%s'", role);
        }
    }
    if (s->op == OP_CLASS || s->op == OP_WORD || s->op == OP_UNSIGNED ||
        s->op == OP_SPACE || s->op == OP_PAIRS || s->op == OP_TOKENS)
        s->min = 1;
    if (is_map)
        s->max = s->op == OP_TOKENS ? PARSE_MAX_FIELDS - 1 : PARSE_MAX_FIELDS;
    if (s->op == OP_BLOCK)
        s->max = PAT_MAX_STEPS;
    if (s->op != OP_TAKE && s->op != OP_TIMESTAMP) {
        if (!number(b, yaml_map_get(n, "min"), &s->min) ||
            !number(b, yaml_map_get(n, "max"), &s->max))
            return false;
        if (s->min > s->max)
            return pat_error(b, n, "scan min exceeds max");
    }
    *advances = s->min != 0;
    switch (s->op) {
    case OP_CLASS: {
        yaml_node *chars = scalar ? n : yaml_map_get(n, "chars");
        if (!chars)
            return pat_error(b, n, "class requires chars");
        if (!class_of(b, chars, &s->u.set))
            return false;
        break;
    }
    case OP_TAKE: {
        yaml_node *width = scalar ? n : yaml_map_get(n, "bytes");
        if (!number(b, width, &s->min))
            return false;
        if (!s->min)
            return pat_error(b, n, "take requires positive bytes");
        s->max = s->min;
        *advances = true;
        break;
    }
    case OP_UNTIL: {
        yaml_node *delim = scalar ? n : yaml_map_get(n, "delimiter");
        if (!delim)
            return pat_error(b, n, "until requires a delimiter");
        s->u.delim.consume = true;
        if (!text_bytes(b, delim, &s->u.delim.text) ||
            !flag(b, n, "consume", &s->u.delim.consume) ||
            !flag(b, n, "unique", &s->u.delim.unique))
            return false;
        *advances = s->min > 0 || s->u.delim.consume;
        break;
    }
    case OP_QUOTED:
        if (!quote_of(b, n, &s->u.quote))
            return false;
        if (!s->u.quote.quote)
            return pat_error(b, n, "quoted requires a delimiter");
        *advances = true;
        break;
    case OP_TIMESTAMP:
        if (!layout_of(b, scalar ? n : yaml_map_get(n, "layout"), s))
            return false;
        *advances = true;
        break;
    case OP_JSON: case OP_PAIRS: case OP_TOKENS:
        if (s->max > PARSE_MAX_FIELDS || (s->op == OP_TOKENS && s->max == PARSE_MAX_FIELDS))
            return pat_error(b, n, "at most 128 map entries or 127 indexed tokens");
        if (!map_of(b, n, s))
            return false;
        c->p->uses_json |= s->op == OP_JSON;
        c->p->uses_logfmt |= s->op == OP_PAIRS && s->u.map->logfmt;
        *advances = s->op == OP_JSON || s->min > 0;
        break;
    case OP_BLOCK: {
        yaml_node *start = yaml_map_get(n, "start");
        yaml_node *end = yaml_map_get(n, "end");
        yaml_node *prefix = yaml_map_get(n, "prefix");
        if (!start || !end)
            return pat_error(b, n, "block needs start and end markers");
        if (!text_bytes(b, start, &s->u.block.start) ||
            !text_bytes(b, end, &s->u.block.end) ||
            (prefix && !text_bytes(b, prefix, &s->u.block.prefix)))
            return false;
        *advances = true;
        break;
    }
    default:
        break;
    }
    if (repeated && (is_map || s->op == OP_BLOCK || s->op == OP_TIMESTAMP ||
        s->op == OP_REST || s->op == OP_QUOTED ||
        (s->op == OP_UNTIL && (s->max > PAT_MAX_STEPS || s->u.delim.unique))))
        return pat_error(b, n, "unbounded search in repeat");
    return scalar || pat_done(b, n);
}

static bool bind_steps(compiler *c, yaml_node *seq, step **to, unsigned depth,
                       bool repeated, bool *advances)
{
    if (depth > PAT_MAX_DEPTH)
        return pat_error(c->b, seq, "scan nesting exceeds %d levels", PAT_MAX_DEPTH);
    if (seq && seq->kind == YAML_MAP)
        return bind_step(c, seq, to, depth, repeated, advances);
    if (!seq || seq->kind != YAML_SEQ || !seq->u.seq.count)
        return pat_error(c->b, seq, "expected a nonempty scan");
    for (unsigned i = 0; i < seq->u.seq.count; i++) {
        bool progress = false;
        if (!bind_step(c, seq->u.seq.items[i], to, depth, repeated, &progress))
            return false;
        *advances |= progress;
        to = &(*to)->next;
    }
    return true;
}

// Conservative lower bounds only. Assertions on already-captured spans,
// optional scans and non-consuming delimiters cannot add input bytes.
static size_t minimum_length(const step *first)
{
    size_t n = 0;
    for (const step *s = first; s; s = s->next) {
        switch (s->op) {
        case OP_LITERAL: n += s->u.delim.text.len; break;
        case OP_QUOTED: n += 2 + (size_t)s->min; break;
        case OP_UNTIL:
            n += s->min + (s->u.delim.consume ? s->u.delim.text.len : 0);
            break;
        case OP_TIMESTAMP:
            n += s->u.time.layout ? s->u.time.layout->count :
                 s->u.time.kind == CLOCK_ISO ? 20u : 1u;
            break;
        case OP_JSON: n += 2; break;
        case OP_PAIRS: case OP_TOKENS:
            if (s->min)
                n += s->min * (s->op == OP_PAIRS ? 3u : 2u) - 1u;
            break;
        case OP_BLOCK: n += s->u.block.start.len + s->u.block.end.len + 1; break;
        case OP_CHOICE: {
            size_t fewest = SIZE_MAX;
            for (unsigned i = 0; i < s->u.choice.count; i++) {
                size_t arm = minimum_length(s->u.choice.arms[i]);
                fewest = LA_MIN(fewest, arm);
            }
            n += fewest;
            break;
        }
        case OP_REPEAT: n += s->min * minimum_length(s->u.body); break;
        default: n += s->min; break;
        }
    }
    return n;
}

static void allow_byte(byte_set *set, char c)
{
    unsigned v = (unsigned char)c;
    set->bytes[v / 8] |= (uint8_t)(1u << (v % 8));
}

static bool first_bytes(byte_set *set, const step *s)
{
    switch (s->op) {
    case OP_LITERAL: allow_byte(set, *s->u.delim.text.s); break;
    case OP_QUOTED: allow_byte(set, s->u.quote.quote); break;
    case OP_BLOCK: allow_byte(set, *s->u.block.start.s); break;
    case OP_CLASS:
        if (!s->min)
            return false;
        *set = s->u.set;
        break;
    case OP_TIMESTAMP: case OP_UNSIGNED:
        if (s->op == OP_TIMESTAMP ? s->u.time.layout != nullptr : !s->min)
            return false;
        for (int c = '0'; c <= '9'; c++)
            allow_byte(set, (char)c);
        break;
    case OP_WORD:
        if (!s->min)
            return false;
        for (int c = 'a'; c <= 'z'; c++)
            allow_byte(set, (char)c);
        for (int c = 'A'; c <= 'Z'; c++)
            allow_byte(set, (char)c);
        break;
    case OP_JSON: case OP_SPACE:
        if (s->op == OP_JSON)
            allow_byte(set, '{');
        else if (!s->min)
            return false;
        allow_byte(set, ' ');
        allow_byte(set, '\t');
        break;
    case OP_PAIRS: {
        const map_spec *m = s->u.map;
        if (!s->min || m->malformed == BAD_SKIP)
            return false;
        *set = m->keys;
        if (m->leading)
            allow_byte(set, m->sep);
        if (m->quoted_keys)
            allow_byte(set, m->quoted.quote);
        break;
    }
    default: return false;
    }
    return true;
}

static bool finish_scan(compiler *c, scan_plan *plan)
{
    pattern *p = c->p;
    plan->minimum = minimum_length(plan->first);
    plan->check_first = first_bytes(&plan->initial, plan->first);
    if (p->count) {
        size_t size = p->count * sizeof(pat_slot);
        pat_slot *slots = pat_alloc(c->b, size);
        if (!slots)
            return false;
        memcpy(slots, c->slots, size);
        p->slots = slots;
    }
    p->scan = plan;
    return true;
}

bool scan_compile(pat_builder *b, pattern *p, yaml_node *def)
{
    scan_plan *plan = pat_alloc(b, sizeof(*plan));
    if (!plan)
        return false;
    plan->trim_cr = true;
    yaml_node *view = yaml_map_get(def, "view");
    if (view) {
        const char *v;
        if (yaml_as_string(view, &v)) {
            if (!strcmp(v, "raw") || !strcmp(v, "original"))
                plan->trim_cr = false;
            else if (!strcmp(v, "ansi"))
                plan->ansi = true;
            else if (strcmp(v, "trim_cr") != 0)
                return pat_error(b, view, "unknown scan view '%s'", v);
        } else if (view->kind != YAML_MAP)
            return pat_error(b, view, "expected a view name or map");
        else if (!flag(b, view, "trim_cr", &plan->trim_cr) ||
                 !flag(b, view, "strip_ansi", &plan->ansi) || !pat_done(b, view))
            return false;
    }
    yaml_node *ops = yaml_map_get(def, "scan");
    if (!ops)
        return pat_error(b, def, "pattern requires scan");
    p->count = p->steps = 0;
    p->hash = pat_hash(def);
    compiler c = { .b = b, .p = p };
    bool advances = false;
    return bind_steps(&c, ops, &plan->first, 1, false, &advances) && finish_scan(&c, plan);
}

bool scan_template(pat_builder *b, pattern *p, const yaml_node *format)
{
    const char *s;
    if (!yaml_as_string(format, &s) || !*s)
        return pat_error(b, format, "format must be a nonempty string");
    scan_plan *plan = pat_alloc(b, sizeof(*plan));
    char *lit = pat_alloc(b, strlen(s) + 1);
    if (!plan || !lit)
        return false;
    plan->trim_cr = true;
    p->count = p->steps = 0;
    p->hash = pat_hash(format);
    compiler c = { .b = b, .p = p };
    step **to = &plan->first, *pending = nullptr;
    while (*s) {
        char *start = lit;
        while (*s) {
            if (*s == '{' || *s == '}') {
                if (*s != s[1])
                    break;
                s++;
            }
            *lit++ = *s++;
        }
        if (lit != start) {
            step *part = pending;
            if (part)
                part->op = OP_UNTIL;
            else {
                part = new_step(&c, nullptr, OP_LITERAL);
                if (!part)
                    return false;
                *to = part;
                to = &part->next;
            }
            part->u.delim.text = (bytes){ start, (size_t)(lit - start) };
            part->u.delim.consume = true;
            pending = nullptr;
        }
        if (!*s)
            break;
        if (*s == '}' || pending)
            return pat_error(b, format, "unpaired brace or adjacent format placeholders");
        const char *end = strchr(++s, '}');
        if (!end || end == s)
            return pat_error(b, format, "invalid format placeholder");
        size_t len = (size_t)(end - s);
        char *name = pat_alloc(b, len + 1);
        if (!name)
            return false;
        memcpy(name, s, len);
        pending = new_step(&c, nullptr, OP_REST);
        if (!pending)
            return false;
        if (strcmp(name, "_") != 0 && (pending->slot = declare(&c, format, name, false)) < 0)
            return false;
        pending->min = strcmp(name, "message") != 0 ? 1u : 0u;
        pending->role = !strcmp(name, "time") ? ROLE_TIME :
                        !strcmp(name, "level") ? ROLE_LEVEL : ROLE_PLAIN;
        *to = pending;
        to = &pending->next;
        s = end + 1;
    }
    return finish_scan(&c, plan);
}

// Runtime. All positions are relative to the selected view. Decoded strings
// and projected maps borrow the caller's scratch arena, just like parsed_line.
typedef struct {
    const char *s;
    size_t n, pos;
    const pat_context *ctx;
    pat_value *slots;
    unsigned count;
} cursor;

static bool in_class(const byte_set *set, char c)
{
    unsigned v = (unsigned char)c;
    return (set->bytes[v / 8] & (1u << (v % 8))) != 0;
}

static bool quoted_value(cursor *r, const quote_spec *q, bytes *v)
{
    const char *s = r->s;
    size_t n = r->n, start = r->pos;
    if (!q->quote || start >= n || s[start] != q->quote)
        return false;
    bool escaped = false;
    size_t i = start + 1;
    for (; i < n; i++) {
        if (s[i] == q->quote) {
            if (q->escape != ESC_DOUBLE || i + 1 >= n || s[i + 1] != q->quote)
                break;
            escaped = true;
            i++;
        } else if (s[i] == '\\' && (q->escape == ESC_SLASH || q->escape == ESC_JSON)) {
            escaped = true;
            i++;
        }
    }
    if (i >= n)
        return false;
    r->pos = i + 1;
    if (q->escape == ESC_JSON) {
        const json_value *j = json_parse(r->ctx->scratch, s + start, i - start + 1);
        if (!j || j->kind != JSON_STRING)
            return false;
        *v = (bytes){ j->u.str.s, j->u.str.len };
        return true;
    }
    start++;
    if (!escaped) {
        *v = (bytes){ s + start, i - start };
        return true;
    }
    char *data = arena_alloc(r->ctx->scratch, i - start);
    if (!data)
        return false;
    size_t len = 0;
    for (size_t j = start; j < i; j++) {
        char ch = s[j];
        if (q->escape == ESC_DOUBLE && ch == q->quote)
            j++;
        if (q->escape == ESC_SLASH && ch == '\\') {
            ch = s[++j];
            if (ch == 'n') ch = '\n';
            else if (ch == 't') ch = '\t';
            else if (ch == 'r') ch = '\r';
            else if (ch != '\\' && ch != q->quote)
                data[len++] = '\\';
        }
        data[len++] = ch;
    }
    *v = (bytes){ data, len };
    return true;
}

static bool next_token(cursor *r, const map_spec *m, bool indexed, bytes *v)
{
    size_t start = r->pos;
    if (start < r->n && m->quoted.quote && r->s[start] == m->quoted.quote)
        return quoted_value(r, &m->quoted, v);
    bool brackets = indexed && m->brackets && start < r->n && r->s[start] == '[';
    if (brackets)
        start++;
    const char *end = mem_find(r->s + start, brackets ? ']' : m->sep, r->n - start);
    if (!end && brackets)
        return false;
    r->pos = end ? (size_t)(end - r->s) : r->n;
    *v = (bytes){ r->s + start, r->pos - start };
    if (brackets)
        r->pos++;
    return true;
}

static bool pair_key(cursor *r, const map_spec *m, bytes *key)
{
    size_t start = r->pos;
    if (m->quoted_keys && m->quoted.quote && r->s[start] == m->quoted.quote) {
        if (!quoted_value(r, &m->quoted, key))
            return false;
    } else {
        while (r->pos < r->n && r->s[r->pos] != m->eq && r->s[r->pos] != m->sep &&
               in_class(&m->keys, r->s[r->pos]))
            r->pos++;
        *key = (bytes){ r->s + start, r->pos - start };
    }
    if (!key->len || r->pos == r->n || r->s[r->pos] != m->eq)
        return false;
    if (m->alnum_key) {
        size_t k = 0;
        while (k < key->len && !digit(key->s[k]) &&
               (!word_start(key->s[k]) || key->s[k] == '_'))
            k++;
        if (k == key->len)
            return false;
    }
    r->pos++;
    return true;
}

typedef struct {
    log_field fields[PARSE_MAX_FIELDS];
    unsigned count;
    bool incomplete;
} entries;

static bool keep_pair(entries *e, const map_spec *m, bytes k, bytes v)
{
    if (k.len > UINT32_MAX || v.len > UINT32_MAX)
        return false;
    log_field f = { k.s, (uint32_t)k.len, v.s, (uint32_t)v.len };
    if (m->duplicates != DUP_KEEP) {
        for (unsigned i = 0; i < e->count; i++) {
            if (e->fields[i].key_len != k.len || memcmp(e->fields[i].key, k.s, k.len) != 0)
                continue;
            if (m->duplicates == DUP_REJECT)
                return false;
            if (m->duplicates == DUP_LAST)
                e->fields[i] = f;
            e->incomplete = true;
            return true;
        }
    }
    if (e->count == PARSE_MAX_FIELDS)
        return false;
    e->fields[e->count++] = f;
    return true;
}

static bytes index_text(arena *a, unsigned n)
{
    char *key = arena_alloc(a, 3);
    if (!key)
        return (bytes){ 0 };
    size_t len = n >= 100 ? 3 : n >= 10 ? 2 : 1;
    for (size_t i = len; i > 0; i--) {
        key[i - 1] = (char)('0' + n % 10);
        n /= 10;
    }
    return (bytes){ key, len };
}

static bool collect_pairs(cursor *r, const step *s, entries *e)
{
    const map_spec *m = s->u.map;
    bool indexed = s->op == OP_TOKENS;
    unsigned count = 0;
    if (!m->leading && r->pos < r->n && r->s[r->pos] == m->sep)
        return false;
    while (r->pos < r->n) {
        size_t before = r->pos;
        while (r->pos < r->n && r->s[r->pos] == m->sep)
            r->pos++;
        if (r->pos == r->n)
            break;
        if (count == s->max) {
            if (m->complete)
                return false;
            r->pos = before;
            break;
        }
        bytes key = { 0 }, val;
        if ((!indexed && !pair_key(r, m, &key)) || !next_token(r, m, indexed, &val) ||
            (r->pos < r->n && r->s[r->pos] != m->sep)) {
            if (m->malformed == BAD_REJECT)
                return false;
            if (m->malformed == BAD_STOP) {
                r->pos = before;
                break;
            }
            e->incomplete = true;
            while (r->pos < r->n && r->s[r->pos] != m->sep)
                r->pos++;
            continue;
        }
        if (indexed) {
            key = index_text(r->ctx->scratch, count);
            if (!key.s)
                return false;
        }
        if (!keep_pair(e, m, key, val))
            return false;
        count++;
    }
    if (count < s->min)
        return false;
    if (indexed) {
        bytes total = index_text(r->ctx->scratch, count);
        if (!total.s || !keep_pair(e, m, (bytes){ "count", 5 }, total))
            return false;
    }
    return true;
}

// The decoder has already validated this member. Locate the start of a
// container value to preserve its original spelling, including whitespace.
static bytes nested_value(const char *s, size_t i, size_t end)
{
    while (i < end && s[i] != '"')
        i++;
    if (i < end)
        i++;
    while (i < end && s[i] != '"') {
        if (s[i] == '\\' && i + 1 < end)
            i++;
        i++;
    }
    while (i < end && s[i] != '[' && s[i] != '{')
        i++;
    return (bytes){ s + i, end - i };
}

static bool collect_json(cursor *r, const step *s, entries *e)
{
    if (r->ctx->json && !r->ctx->json->enabled)
        return false;
    const map_spec *m = s->u.map;
    json_scan sc;
    if (!json_scan_begin(&sc, r->ctx->scratch, r->s + r->pos, r->n - r->pos))
        return false;
    unsigned count = 0;
    for (;;) {
        bytes key;
        json_scalar val;
        size_t start = sc.i;
        int rc = json_scan_next(&sc, &key.s, &key.len, &val);
        if (rc < 0)
            return false;
        if (!rc)
            break;
        if (++count > s->max)
            return false;
        if (val.kind == JSON_NULL && !m->nulls)
            continue;
        if (m->keep_count) {
            unsigned k = 0;
            while (k < m->keep_count &&
                   (strlen(m->keep[k]) != key.len || memcmp(m->keep[k], key.s, key.len) != 0))
                k++;
            if (k == m->keep_count) {
                e->incomplete = true;
                continue;
            }
        }
        bytes value = val.nested ? nested_value(sc.s, start, sc.i) : (bytes){ val.s, val.len };
        if (!keep_pair(e, m, key, value))
            return false;
    }
    r->pos = r->n;
    return count >= s->min;
}

// Most unescaped logfmt lines fit in one small array. Keep their slices
// available for synchronous emission without building a second token array.
static bool fast_logfmt(cursor *r, const step *s, pat_value *v)
{
    const char *line = r->s + r->pos;
    size_t n = r->n - r->pos;
    if (!n || (!s->u.map->leading && *line == ' '))
        return false;
    unsigned cap = LA_MIN(s->max, pat_pair_limit(n));
    if (cap < s->min || !cap)
        return false;
    pat_pairs *storage = r->ctx->pairs;
    if (!storage || storage->line != line || storage->len != n) {
        storage = arena_alloc(r->ctx->scratch, sizeof(*storage) + cap * sizeof(log_field));
        if (!storage)
            return false;
        storage->count = 0;
    }
    // Only successful full scans are reusable. A larger cap can succeed
    // after a miss, and every rule still enforces its own bounds.
    if (!storage->count)
        storage->count = text_scan_fields(line, n, storage->fields, cap, &storage->summary);
    unsigned count = storage->count;
    if (!count || count < s->min || count > cap)
        return false;
    v->fields = storage->fields;
    v->keys_plain = storage->summary.plain;
    if (storage->summary.unique_bloom)
        v->logfmt = &storage->summary;
    v->count = (uint16_t)count;
    v->len = n;
    r->pos = r->n;
    return true;
}

[[gnu::noinline]] static bool read_map(cursor *r, const step *s, pat_value *v)
{
    if (s->u.map->logfmt && fast_logfmt(r, s, v))
        return true;
    entries e;
    e.count = 0;
    e.incomplete = false;
    size_t start = r->pos;
    if (!(s->op == OP_JSON ? collect_json(r, s, &e) : collect_pairs(r, s, &e)))
        return false;
    v->s = r->s + start;
    v->len = r->pos - start;
    v->incomplete = e.incomplete;
    v->count = (uint16_t)e.count;
    if (e.count && s->slot >= 0) {
        size_t total = e.count * sizeof(log_field);
        log_field *items = arena_alloc(r->ctx->scratch, total);
        if (!items)
            return false;
        memcpy(items, e.fields, total);
        v->fields = items;
    }
    return true;
}

static bool read_block(cursor *r, const step *s, pat_value *v)
{
    const bytes start = s->u.block.start, end = s->u.block.end, prefix = s->u.block.prefix;
    const char *data = r->s;
    if (start.len > r->n - r->pos || memcmp(data + r->pos, start.s, start.len) != 0)
        return false;
    size_t begin = r->pos + start.len;
    if (begin < r->n && data[begin] == '\r')
        begin++;
    if (begin == r->n || data[begin] != '\n')
        return false;
    begin++;
    size_t pos = begin;
    unsigned lines = 0;
    for (;;) {
        const char *nl = mem_find(data + pos, '\n', r->n - pos);
        size_t tail = nl ? (size_t)(nl - data) : r->n;
        size_t len = tail - pos;
        if (len && data[tail - 1] == '\r')
            len--;
        if (len == end.len && !memcmp(data + pos, end.s, len))
            break;
        if (!nl || ++lines > s->max || len < prefix.len ||
            (prefix.len && memcmp(data + pos, prefix.s, prefix.len) != 0))
            return false;
        pos = tail + 1;
    }
    if (lines < s->min)
        return false;
    r->pos = pos + end.len;
    size_t tail = lines ? pos - 1 : pos;
    if (tail > begin && data[tail - 1] == '\r')
        tail--;
    if (!prefix.len || !lines) {
        v->s = data + begin;
        v->len = tail - begin;
        return true;
    }
    char *dst = arena_alloc(r->ctx->scratch, tail - begin);
    if (!dst)
        return false;
    size_t used = 0;
    while (begin < tail) {
        begin += prefix.len;
        const char *nl = mem_find(data + begin, '\n', tail - begin);
        size_t next = nl ? (size_t)(nl - data) + 1 : tail;
        memcpy(dst + used, data + begin, next - begin);
        used += next - begin;
        begin = next;
    }
    v->s = dst;
    v->len = used;
    return true;
}

static bool run_steps(cursor *r, const step *first);

[[gnu::noinline]] static bool run_ref(cursor *r, const step *s)
{
    pat_context child = *r->ctx;
    int k = s->u.ref.source;
    if (k >= 0) {
        const pat_value *v = r->slots + k;
        if (!v->s)
            return false;
        child.raw = v->s;
        child.len = v->len;
        bytes key = s->u.ref.key;
        if (key.len) {
            unsigned i = 0;
            while (i < v->count && (v->fields[i].key_len != key.len ||
                                    memcmp(v->fields[i].key, key.s, key.len) != 0))
                i++;
            if (i == v->count)
                return false;
            child.raw = v->fields[i].val;
            child.len = v->fields[i].val_len;
        }
    } else {
        child.raw = r->s + r->pos;
        child.len = r->n - r->pos;
    }
    pat_match match;
    if (!pat_run(s->u.ref.child, &child, &match))
        return false;
    for (unsigned i = 0; i < s->u.ref.child->count; i++)
        r->slots[s->u.ref.slots[i]] = match.values[i];
    if (k < 0)
        r->pos = r->n;
    return true;
}

// Trial branches commit only the cursor and capture slots. A later operation
// failing cannot reopen an earlier choice.
[[gnu::noinline]] static bool trial(cursor *r, const step *body)
{
    pat_value values[PAT_MAX_CAPTURES];
    size_t bytes_used = r->count * sizeof(*values);
    memcpy(values, r->slots, bytes_used);
    cursor child = *r;
    child.slots = values;
    arena_mark mark = arena_save(r->ctx->scratch);
    if (!run_steps(&child, body)) {
        arena_rewind(r->ctx->scratch, mark);
        return false;
    }
    memcpy(r->slots, values, bytes_used);
    r->pos = child.pos;
    return true;
}

static bool byte_matches(const step *s, char ch)
{
    if (s->op == OP_WORD)
        return word_start(ch) && ch != '_';
    if (s->op == OP_UNSIGNED)
        return digit(ch);
    if (s->op == OP_SPACE)
        return ch == ' ' || ch == '\t';
    return in_class(&s->u.set, ch);
}

static bool run_steps(cursor *r, const step *first)
{
    for (const step *s = first; s; s = s->next) {
        const char *input = r->s + r->pos;
        size_t remain = r->n - r->pos;
        pat_value v = { .s = input };
        switch (s->op) {
        case OP_LITERAL: {
            bytes lit = s->u.delim.text;
            if (lit.len > remain || memcmp(input, lit.s, lit.len) != 0)
                return false;
            r->pos += lit.len;
            continue;
        }
        case OP_WORD: case OP_CLASS: case OP_SPACE: case OP_UNSIGNED:
            while (v.len < remain && v.len < s->max && byte_matches(s, input[v.len]))
                v.len++;
            if (v.len < s->min)
                return false;
            r->pos += v.len;
            break;
        case OP_TAKE:
            if (remain < s->min)
                return false;
            v.len = s->min;
            r->pos += v.len;
            break;
        case OP_UNTIL: {
            bytes d = s->u.delim.text;
            size_t limit = LA_MIN(remain, (size_t)s->max + d.len);
            const char *found = memmem(input, limit, d.s, d.len);
            if (!found)
                return false;
            v.len = (size_t)(found - input);
            if (v.len < s->min)
                return false;
            if (s->u.delim.unique && memmem(found + d.len, remain - v.len - d.len, d.s, d.len))
                return false;
            r->pos += v.len + (s->u.delim.consume ? d.len : 0);
            break;
        }
        case OP_QUOTED: {
            bytes q;
            if (!quoted_value(r, &s->u.quote, &q) || q.len < s->min || q.len > s->max)
                return false;
            v.s = q.s;
            v.len = q.len;
            break;
        }
        case OP_REST:
            if (remain < s->min || remain > s->max)
                return false;
            v.len = remain;
            r->pos = r->n;
            break;
        case OP_TIMESTAMP:
            if (s->u.time.kind == CLOCK_ISO) {
                if (!read_clock(s->u.time.layout, input, remain, &v.len, &v.has_ts, &v.ts_ns))
                    return false;
                v.partial_clock = !v.has_ts;
            } else {
                while (v.len < remain && digit(input[v.len]))
                    v.len++;
                if (!epoch_ns(s->u.time.kind, input, v.len, &v.ts_ns))
                    return false;
                v.has_ts = true;
            }
            r->pos += v.len;
            break;
        case OP_PAIRS: case OP_TOKENS: case OP_JSON:
            v.map = true;
            v.logfmt = nullptr;
            if (!read_map(r, s, &v))
                return false;
            break;
        case OP_BLOCK:
            if (!read_block(r, s, &v))
                return false;
            break;
        case OP_REF:
            if (!run_ref(r, s))
                return false;
            continue;
        case OP_OPTIONAL:
            (void)trial(r, s->u.body);
            continue;
        case OP_CHOICE: {
            unsigned i = 0;
            while (i < s->u.choice.count && !trial(r, s->u.choice.arms[i]))
                i++;
            if (i == s->u.choice.count)
                return false;
            continue;
        }
        case OP_REPEAT: {
            unsigned times = 0;
            while (times < s->max && trial(r, s->u.body))
                times++;
            if (times < s->min)
                return false;
            continue;
        }
        }
        if (s->role == ROLE_TIME) {
            if (!rfc3339_parse(v.s, v.len, &v.ts_ns))
                return false;
            v.has_ts = true;
        } else if (s->role == ROLE_LEVEL) {
            log_severity severity;
            if (!log_severity_parse(v.s, v.len, &severity))
                return false;
        }
        if (s->slot >= 0)
            r->slots[s->slot] = v;
    }
    return true;
}

static bool ansi_view(cursor *r)
{
    const char *esc = mem_find(r->s, 0x1b, r->n);
    if (!esc)
        return true;
    char *data = arena_alloc(r->ctx->scratch, r->n);
    if (!data)
        return false;
    size_t used = (size_t)(esc - r->s);
    memcpy(data, r->s, used);
    for (size_t i = used; i < r->n;) {
        if (r->s[i] == 0x1b && i + 1 < r->n && r->s[i + 1] == '[') {
            i += 2;
            while (i < r->n && r->s[i] >= 0x20 && r->s[i] <= 0x3f)
                i++;
            if (i < r->n && r->s[i] >= 0x40 && r->s[i] <= 0x7e)
                i++;
        } else
            data[used++] = r->s[i++];
    }
    r->s = data;
    r->n = used;
    return true;
}

bool scan_match(const pattern *p, const pat_context *ctx, pat_match *out)
{
    const scan_plan *plan = p->scan;
    if (!plan || (!ctx->raw && ctx->len))
        return false;
    size_t slots = p->count * sizeof(pat_value);
    memset(out->values, 0, slots);
    cursor r = { .s = ctx->raw ? ctx->raw : "", .n = ctx->len, .ctx = ctx,
                 .slots = out->values, .count = p->count };
    if (plan->trim_cr && r.n && r.s[r.n - 1] == '\r')
        r.n--;
    if (r.n < plan->minimum)
        return false;
    if (plan->ansi && !ansi_view(&r))
        return false;
    if (plan->check_first && (!r.n || !in_class(&plan->initial, *r.s)))
        return false;
    if (run_steps(&r, plan->first) && r.pos == r.n)
        return true;
    memset(out->values, 0, slots);
    return false;
}

static void print_literal(FILE *out, bytes text)
{
    fputc('"', out);
    for (size_t i = 0; i < text.len; i++) {
        char ch = text.s[i];
        switch (ch) {
        case '\\': fputs("\\\\", out); break;
        case '"':  fputs("\\\"", out); break;
        case '\n': fputs("\\n", out); break;
        case '\t': fputs("\\t", out); break;
        case '\r': fputs("\\r", out); break;
        case '\b': fputs("\\b", out); break;
        case '\f': fputs("\\f", out); break;
        default: fputc((unsigned char)ch, out); break;
        }
    }
    fputc('"', out);
}

// Templates lower to a sequence of literal, until and rest. Print a named
// pattern as a reference instead of dropping options from a complex scanner.
void scan_explain(const pattern *p, FILE *out)
{
    const scan_plan *plan = p->scan;
    fputs("scan:\n", out);
    if (p->name) {
        fputs("  - ref: ", out);
        print_literal(out, (bytes){ p->name, strlen(p->name) });
        fputc('\n', out);
        return;
    }
    for (const step *s = plan->first; s; s = s->next) {
        if (s->op == OP_LITERAL) {
            fputs("  - literal: ", out);
            print_literal(out, s->u.delim.text);
            fputc('\n', out);
            continue;
        }
        if (s->op == OP_UNTIL) {
            fputs("  - until: {delimiter: ", out);
            print_literal(out, s->u.delim.text);
            fputs(", consume: true, ", out);
        } else
            fputs("  - rest: {", out);
        fprintf(out, "min: %u", s->min);
        if (s->slot >= 0)
            fprintf(out, ", as: %s", p->slots[s->slot].name);
        if (s->role != ROLE_PLAIN)
            fprintf(out, ", validate: %s", s->role == ROLE_TIME ? "time" : "level");
        fputs("}\n", out);
    }
}
