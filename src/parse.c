#include "parse.h"

#include <string.h>

#include "json.h"
#include "positions.h"

void parse_config_defaults(json_parse_config *cfg)
{
    memset(cfg, 0, sizeof(*cfg));
    cfg->enabled = true;

    static const char *const SEV[]  = { "level",     "severity", "lvl",   "log.level",
                                        "levelname", "@l",       "Level", "LogLevel" };
    static const char *const TIME[] = { "time", "ts", "timestamp", "@timestamp",
                                        "t",    "@t", "Timestamp" };
    static const char *const MSG[]  = { "msg", "message", "log" };

    for (size_t i = 0; i < _Countof(SEV); i++)
        cfg->severity_keys[cfg->severity_key_count++] = SEV[i];
    for (size_t i = 0; i < _Countof(TIME); i++)
        cfg->time_keys[cfg->time_key_count++] = TIME[i];
    for (size_t i = 0; i < _Countof(MSG); i++)
        cfg->message_keys[cfg->message_key_count++] = MSG[i];

    cfg->lift_fields     = true;
    cfg->lift_nulls      = false;
    cfg->max_fields      = 32;
    cfg->max_field_bytes = 1024;
    cfg->max_line_bytes  = 64u * 1024u;
}

static uint64_t epoch_unit(uint64_t whole, uint8_t *digits)
{
    if (whole < 100000000000ULL) {
        *digits = 0;
        return 1000000000;
    }
    if (whole < 100000000000000ULL) {
        *digits = 3;
        return 1000000;
    }
    if (whole < 100000000000000000ULL) {
        *digits = 6;
        return 1000;
    }
    *digits = 9;
    return 1;
}

static bool ts_from_decimal(const char *s, size_t n, uint64_t *out_ns, uint8_t *digits)
{
    size_t   k     = 0;
    uint64_t whole = 0;
    while (k < n && k < 19 && (unsigned)(s[k] - '0') < 10)
        whole = whole * 10 + (unsigned)(s[k++] - '0');
    if (!k || k + 1 >= n || s[k] != '.')
        return false;
    uint64_t unit = epoch_unit(whole, digits), rest = 0;
    for (uint64_t step = unit / 10; ++k < n; step /= 10) {
        unsigned d = (unsigned)(s[k] - '0');
        if (d > 9)
            return false;
        rest += d * step;
        if (step)
            ++*digits;
    }
    if (whole > (UINT64_MAX - rest) / unit)
        return false;
    *out_ns = whole * unit + rest;
    return true;
}

static bool ts_from_number(const json_scalar *v, uint64_t *out_ns, uint8_t *digits)
{
    if (v->is_int) {
        if (v->i <= 0)
            return false;
        uint64_t u = (uint64_t)v->i, unit = epoch_unit(u, digits);
        if (u > UINT64_MAX / unit)
            return false;
        *out_ns = u * unit;
        return true;
    }
    if (ts_from_decimal(v->s, v->len, out_ns, digits))
        return true;

    double d = json_number_text_double(v->s, v->len);
    if (!(d > 0) || !(d < 18446744073709551616.0))
        return false;
    double ns = d * (double)epoch_unit((uint64_t)d, digits);
    if (!(ns < 18446744073709551616.0))
        return false;
    *out_ns = (uint64_t)ns;
    *digits = 9;
    return true;
}

bool parse_ts_from_text(const char *s, size_t len, uint64_t *out_ns, uint8_t *digits)
{
    if (rfc3339_parse(s, len, out_ns)) {
        *digits = rfc3339_digits(s, len);
        return true;
    }
    if (len == 0 || len > 20)
        return false;
    uint64_t u = 0;
    for (size_t i = 0; i < len; i++) {
        if (s[i] < '0' || s[i] > '9')
            return false;
        if (u > (UINT64_MAX - (uint64_t)(s[i] - '0')) / 10)
            return false;
        u = u * 10 + (uint64_t)(s[i] - '0');
    }
    if (u == 0 || u > (uint64_t)INT64_MAX)
        return false;
    json_scalar v = { .kind = JSON_NUMBER, .s = s, .len = len, .is_int = true, .i = (int64_t)u };
    return ts_from_number(&v, out_ns, digits);
}

[[gnu::noinline]] static bool ts_from_scalar(const json_scalar *v, uint64_t *out_ns,
                                             uint8_t *digits)
{
    switch (v->kind) {
    case JSON_STRING:
        return parse_ts_from_text(v->s, v->len, out_ns, digits);
    case JSON_NUMBER:
        return ts_from_number(v, out_ns, digits);
    default:
        return false;
    }
}

static bool sev_from_scalar(const json_scalar *v, log_severity *out)
{
    switch (v->kind) {
    case JSON_STRING:
    case JSON_NUMBER:
        return log_severity_parse(v->s, v->len, out);
    default:
        return false;
    }
}

static bool level_word(const char *key, size_t len)
{
    return len == 10 && mem_eq("level_name", key, 10);
}

static bool level_number(const char *level)
{
    return (unsigned)(*level - '0') < 10;
}

static bool only_words(const char *key, size_t len)
{
    return (len == 2 && mem_eq("@l", key, 2)) || (len == 5 && mem_eq("Level", key, 5)) ||
           (len == 8 && mem_eq("LogLevel", key, 8));
}

bool parse_level(const char *key, size_t key_len, const char *s, size_t len, log_severity *out)
{
    return !(len && level_number(s) && only_words(key, key_len)) && log_severity_parse(s, len, out);
}

static inline bool may_have_level_word(const parsed_line *out)
{
    return (out->key_bloom & key_name_bit("level_name")) != 0;
}

[[gnu::noinline]] static void prefer_level_word(parsed_line *out, const char *level)
{
    if (!level_number(level))
        return;
    for (uint32_t i = 0; i < out->field_count; i++) {
        const log_field *f = &out->fields[i];
        if (level_word(f->key, f->key_len))
            (void)log_severity_parse(f->val, f->val_len, &out->severity);
    }
}

uint32_t parse_key_rank(const char *const *keys, uint32_t count, const char *key, size_t key_len)
{
    for (uint32_t i = 0; i < count; i++) {
        const char *k = keys[i];
        if (k[0] != key[0] || k[0] == '\0' || (key_len > 1 && k[1] != key[1]))
            continue;
        size_t j = 1;
        while (j < key_len && k[j] != '\0' && k[j] == key[j])
            j++;
        if (j == key_len && k[j] == '\0')
            return i;
    }
    return UINT32_MAX;
}

static uint32_t first_bytes(const char *const *keys, uint32_t count)
{
    uint32_t mask = 0;
    for (uint32_t i = 0; i < count; i++)
        mask |= 1u << ((uint8_t)keys[i][0] & 31u);
    return mask;
}

static unsigned role_slot_of(const char *key, size_t key_len)
{
    return (unsigned)__builtin_ctzll(key_bloom_bit(key, key_len));
}

static void file_roles(json_parse_config *cfg, const char *const *keys, uint32_t count,
                       uint8_t role)
{
    for (uint32_t i = 0; i < count; i++) {
        size_t n = strlen(keys[i]);
        if (n == 0 || parse_key_rank(keys, i, keys[i], n) != UINT32_MAX)
            continue;
        parse_note_key_shape(cfg->role_shapes, keys[i][0], n);
        unsigned         h    = role_slot_of(keys[i], n);
        parse_role_slot *slot = &cfg->role_slot[h];
        if (slot->count == PARSE_SLOT_WALK)
            continue;
        if (slot->count == 2 || n > UINT8_MAX || i > UINT8_MAX) {
            slot->count = PARSE_SLOT_WALK;
            continue;
        }
        slot->name[slot->count] = keys[i];
        slot->len[slot->count]  = (uint8_t)n;
        slot->role[slot->count] = role;
        slot->rank[slot->count] = (uint8_t)i;
        slot->count++;
    }
}

void parse_config_index(json_parse_config *cfg)
{
    cfg->severity_first = first_bytes(cfg->severity_keys, cfg->severity_key_count);
    cfg->time_first     = first_bytes(cfg->time_keys, cfg->time_key_count);
    cfg->message_first  = first_bytes(cfg->message_keys, cfg->message_key_count);
    memset(cfg->role_slot, 0, sizeof(cfg->role_slot));
    memset(cfg->role_shapes, 0, sizeof(cfg->role_shapes));
    file_roles(cfg, cfg->message_keys, cfg->message_key_count, PARSE_ROLE_MESSAGE);
    file_roles(cfg, cfg->time_keys, cfg->time_key_count, PARSE_ROLE_TIME);
    file_roles(cfg, cfg->severity_keys, cfg->severity_key_count, PARSE_ROLE_SEVERITY);
    cfg->indexed = true;
}

typedef struct {
    uint32_t field;
    size_t   off;
} copied_ref;

static constexpr uint32_t SCAN_BATCH = JSON_KEY_COLUMNS + 1;
static constexpr uint8_t LAYOUT_RETRY_LINES = 66;
static constexpr uint8_t LAYOUT_SPARE_LINES = 6;
static constexpr uint8_t POSITIONS_RUN = 16;
static constexpr uint8_t UNKNOWN_LINES = 16;

[[gnu::noinline]] static bool render_value(buf *rendered, const json_scalar *v, size_t cap,
                                           parsed_line *out, log_field *f, copied_ref *ref)
{
    size_t off = rendered->len;
    if (v->s) {
        if (buf_append(rendered, v->s, v->len) != 0)
            return false;
    } else if (json_write(rendered, v->nested) != 0) {
        return false;
    }

    size_t n = rendered->len - off;
    if (n > cap) {
        bool   mark = cap > CUT_MARKER_LEN;
        size_t keep = mark ? cap - CUT_MARKER_LEN : cap;
        n             = utf8_cut(rendered->p + off, n, keep);
        rendered->len = off + n;
        out->lift_incomplete = true;
        if (mark) {
            if (buf_append(rendered, CUT_MARKER, CUT_MARKER_LEN) != 0)
                return false;
            n += CUT_MARKER_LEN;
        }
    }

    ref->field = out->field_count;
    ref->off   = off;
    f->val     = nullptr;
    f->val_len = (uint32_t)n;
    return true;
}

typedef struct {
    parsed_line *out;
    buf         *rendered;
    size_t       cap;
    uint32_t     max, ref_count;
    bool         on, nulls;
    log_severity word;
    copied_ref   refs[PARSE_MAX_FIELDS];
} lift_state;

[[gnu::always_inline]] static inline void lift_member(lift_state *ls, const json_scan_member *m,
                                                      uint64_t bit)
{
    if (level_word(m->key, m->key_len))
        (void)sev_from_scalar(&m->val, &ls->word);
    if (!ls->on)
        return;
    parsed_line       *out  = ls->out;
    const json_scalar *v    = &m->val;
    bool               null = v->kind == JSON_NULL && !ls->nulls;
    if (out->field_count >= ls->max || m->key_len == 0 || m->key_len > PARSE_MAX_KEY_BYTES) {
        out->lift_incomplete |= !null;
        return;
    }
    if (null)
        return;

    if (parsed_line_has_key(out, m->key, m->key_len, bit)) {
        out->lift_incomplete = true;
        return;
    }
    out->key_bloom |= bit;

    log_field *f = &out->fields[out->field_count];
    f->key       = m->key;
    f->key_len   = (uint32_t)m->key_len;
    if (v->s && v->len <= ls->cap) {
        f->val     = v->s;
        f->val_len = (uint32_t)v->len;
    } else if (render_value(ls->rendered, v, ls->cap, out, f, &ls->refs[ls->ref_count])) {
        ls->ref_count++;
    } else {
        ls->on               = false;
        out->lift_incomplete = true;
        return;
    }
    out->field_count++;
}

[[gnu::noinline]] static void lift_left_over(lift_state *ls, const json_scan_member *m)
{
    lift_member(ls, m, key_bloom_bit(m->key, m->key_len));
}

enum { ROLES = PARSE_ROLE_SEVERITY + 1 };

typedef struct {
    uint32_t         rank[ROLES], unfit[ROLES];
    uint32_t         at[ROLES], turn[ROLES];
    uint32_t         turns;
    json_scan_member held[ROLES];
} role_state;

static bool fill_role(parsed_line *out, unsigned role, const json_scan_member *m)
{
    const json_scalar *v = &m->val;
    if (role == PARSE_ROLE_MESSAGE)
        return v->kind == JSON_STRING;
    if (role == PARSE_ROLE_SEVERITY) {
        log_severity sev;
        if (!sev_from_scalar(v, &sev) || (level_number(v->s) && only_words(m->key, m->key_len)))
            return false;
        out->severity = sev;
        return true;
    }

    uint64_t ns;
    uint8_t  digits;
    if (!ts_from_scalar(v, &ns, &digits) || ns == 0)
        return false;
    out->ts_ns      = ns;
    out->ts_digits  = digits;
    out->has_ts     = true;
    out->ts_key     = m->key;
    out->ts_key_len = (uint32_t)m->key_len;
    out->ts_val     = v->s;
    out->ts_val_len = (uint32_t)v->len;
    return true;
}

[[gnu::noinline]] static void lift_replaced(role_state *rs, lift_state *ls, unsigned role)
{
    const json_scan_member *m = &rs->held[role];
    for (unsigned r = PARSE_ROLE_MESSAGE; r < ROLES; r++)
        if (r != role && rs->rank[r] != UINT32_MAX && rs->held[r].key == m->key)
            return;

    log_field *fields = ls->out->fields;
    uint32_t   at = rs->at[role], last = ls->out->field_count;
    lift_left_over(ls, m);
    if (ls->out->field_count == last)
        return;
    log_field f = fields[last];
    memmove(&fields[at + 1], &fields[at], (last - at) * sizeof(f));
    fields[at] = f;
    for (uint32_t i = 0; i < ls->ref_count; i++) {
        uint32_t *field = &ls->refs[i].field;
        *field          = *field == last ? at : *field + (*field >= at);
    }
    for (unsigned r = PARSE_ROLE_MESSAGE; r < ROLES; r++)
        rs->at[r] += rs->rank[r] != UINT32_MAX && rs->turn[r] > rs->turn[role];
}

[[gnu::noinline]] static void take_role(role_state *rs, lift_state *ls, const json_scan_member *m,
                                        const uint32_t rank[static ROLES])
{
    bool taken = false;
    rs->turns++;
    for (unsigned role = PARSE_ROLE_MESSAGE; role < ROLES; role++) {
        if (rank[role] >= rs->rank[role])
            continue;
        if (!fill_role(ls->out, role, m)) {
            if (rank[role] < rs->unfit[role])
                rs->unfit[role] = rank[role];
            continue;
        }
        if (rs->rank[role] != UINT32_MAX)
            lift_replaced(rs, ls, role);
        rs->rank[role] = rank[role];
        rs->held[role] = *m;
        rs->at[role]   = ls->out->field_count;
        rs->turn[role] = rs->turns;
        taken          = true;
    }
    if (!taken)
        lift_left_over(ls, m);
}

static bool columns_with_roles(const role_state *rs, const json_scan_member *batch, uint32_t n,
                               bool nulls, uint64_t *roles)
{
    *roles = 0;
    for (unsigned role = PARSE_ROLE_MESSAGE; role < ROLES; role++) {
        if (rs->rank[role] == UINT32_MAX && rs->unfit[role] == UINT32_MAX)
            continue;
        if (rs->unfit[role] <= rs->rank[role])
            return false;
        uint32_t column = 0;
        for (uint32_t i = 0; i < n && batch[i].key != rs->held[role].key; i++)
            column += batch[i].val.kind != JSON_NULL || nulls;
        if (*roles >> 2 * column & 3)
            return false;
        *roles |= (uint64_t)role << 2 * column;
    }
    return true;
}

static bool column_role(const json_parse_config *cfg, const json_scan_member *m, uint8_t *role)
{
    const parse_role_slot *slot = &cfg->role_slot[role_slot_of(m->key, m->key_len)];
    if (slot->count == PARSE_SLOT_WALK)
        return false;
    *role = PARSE_ROLE_FIELD;
    for (uint8_t r = 0; r < slot->count; r++) {
        if (slot->len[r] != m->key_len || !mem_eq(slot->name[r], m->key, m->key_len))
            continue;
        if (*role != PARSE_ROLE_FIELD)
            return false;
        *role = slot->role[r];
    }
    return true;
}

static bool level_name(const char *s, size_t n)
{
    return (n == 5 && memcmp(s, "level", 5) == 0) ||
           (n == 8 && memcmp(s, "severity", 8) == 0);
}

static bool status_name(const char *s, size_t n)
{
    return (n == 6 && memcmp(s, "status", 6) == 0) ||
           (n == 13 && memcmp(s, "response_code", 13) == 0);
}

void parse_note_severity(severity_range *range, const char *key, size_t len)
{
    uint8_t field = range->count++;
    if (level_name(key, len) || status_name(key, len)) {
        if (!range->end)
            range->first = field;
        range->end = range->count;
    }
}

static unsigned column_role_at(const known_layout *layout, uint32_t column)
{
    return (unsigned)(layout->roles >> 2 * column) & 3u;
}

static bool draft_layout(const json_parse_config *cfg, arena *scratch, const char *line, size_t len,
                         uint64_t roles, json_key_draft *draft, known_layout *layout)
{
    json_scan sc;
    if (!json_scan_begin(&sc, scratch, line, len))
        return false;
    sc.nested_as_text = true;
    size_t   from = sc.i - 1;
    uint64_t seen = 0;
    layout->plain = true;
    layout->roles = roles;
    for (;;) {
        json_scan_member m;
        uint32_t         n;
        int              more = json_scan_batch(&sc, &m, 1, &n);
        if (!n)
            return more == 0 && json_draft_end(draft, line + from, len - from);
        if (more < 0 || !m.val.s || m.key < line || m.key >= line + len)
            return false;
        size_t at = (size_t)(m.key - line) + m.key_len + 1;
        while (line[at] != ':')
            at++;
        do
            at++;
        while ((unsigned char)line[at] <= ' ');
        if (m.val.kind == JSON_NULL && !cfg->lift_nulls) {
            draft->skips_null = true;
            continue;
        }
        if (!m.key_len ||
            !json_draft_column(draft, line + from, at - from, (size_t)(m.key - line) - from, m.key_len))
            return false;
        unsigned role = column_role_at(layout, draft->count - 1u);
        if (role == PARSE_ROLE_SEVERITY)
            layout->only_words = only_words(m.key, m.key_len);
        if (role == PARSE_ROLE_FIELD) {
            layout->plain &= record_name_is_plain(m.key, m.key_len);
            parse_note_severity(&layout->infer, m.key, m.key_len);
            seen |= key_bloom_bit(m.key, m.key_len);
        }
        layout->key_bloom = seen;
        from              = sc.i;
    }
}

static unsigned oldest_layout(const parse_layout *layouts)
{
    unsigned oldest = JSON_KEY_SETS;
    uint32_t age    = 0;
    for (unsigned i = 0; i < JSON_KEY_SETS; i++) {
        uint32_t idle = layouts->clock - layouts->known[i].used;
        if (layouts->keys.set[i].count && (oldest == JSON_KEY_SETS || idle > age)) {
            oldest = i;
            age    = idle;
        }
    }
    return oldest;
}

static void forget_layout(parse_layout *layouts, unsigned slot)
{
    layouts->known[slot].id = 0;
    json_keys_drop(&layouts->keys, slot);
}

[[gnu::noinline]] static void remember_layout(parse_layout *layouts, const json_parse_config *cfg,
                                              arena *scratch, const char *line, size_t len,
                                              uint64_t roles)
{
    if (layouts->wait) {
        layouts->wait--;
        return;
    }
    layouts->wait = LAYOUT_RETRY_LINES;
    json_key_draft draft;
    draft.bytes      = 0;
    draft.count      = 0;
    draft.skips_null = false;
    known_layout next = { 0 };
    if (!draft_layout(cfg, scratch, line, len, roles, &draft, &next))
        return;

    int slot = json_keys_put(&layouts->keys, &draft);
    if (slot >= 0)
        layouts->wait = LAYOUT_SPARE_LINES;
    while (slot < 0) {
        forget_layout(layouts, oldest_layout(layouts));
        slot = json_keys_put(&layouts->keys, &draft);
    }
    if (layouts->known[slot].id) {
        layouts->unknown = 0;
    } else {
        static uint64_t serial;
        next.id              = ++serial * JSON_KEY_SETS + (unsigned)slot;
        layouts->known[slot] = next;
    }
    layouts->known[slot].used = ++layouts->clock;
    layouts->start            = (uint8_t)slot;
    layouts->last             = (uint8_t)slot;
    layouts->run              = 0;
}

static void note_unknown(parse_layout *layouts)
{
    if (++layouts->unknown == 2 * UNKNOWN_LINES)
        layouts->unknown = UNKNOWN_LINES;
}

static void note_layout(parse_layout *layouts, uint8_t slot)
{
    layouts->start   = slot;
    layouts->unknown = 0;
    if (slot == layouts->last) {
        if (layouts->run < POSITIONS_RUN)
            layouts->run++;
        return;
    }
    layouts->last             = slot;
    layouts->run              = 0;
    layouts->known[slot].used = ++layouts->clock;
}

[[gnu::noinline]] static bool check_remaining_keys(const known_layout *layout, const char *column,
                                                   const json_scan_member *batch, uint32_t n,
                                                   const json_parse_config *cfg, uint32_t verified,
                                                   parsed_line *out, bool *exact)
{
    uint64_t bloom   = 0;
    bool     changed = false, repeated = false;
    for (uint32_t i = 0; i < n; i++, column = json_column_next(column)) {
        const json_scan_member *m     = &batch[i];
        bool                    field = column_role_at(layout, i) == PARSE_ROLE_FIELD;
        if (!m->key_len)
            return false;
        if (field) {
            uint64_t bit = key_bloom_bit(m->key, m->key_len);
            repeated |= (bloom & bit) != 0;
            bloom |= bit;
        }
        size_t      known_len;
        const char *known = json_column_key(column, &known_len);
        if (i < verified || (m->key_len == known_len && mem_eq(known, m->key, known_len)))
            continue;
        uint8_t role;
        if (!field || m->key_len > PARSE_MAX_KEY_BYTES)
            return false;
        unsigned shape = parse_key_shape(m->key[0], m->key_len);
        if (((cfg->role_shapes[shape >> 6] >> (shape & 63u)) & 1u) &&
            (!column_role(cfg, m, &role) || role != PARSE_ROLE_FIELD))
            return false;
        out->keys_plain &= record_name_is_plain(m->key, m->key_len);
        changed = true;
    }
    if (changed) {
        if (repeated)
            return false;
        out->key_bloom = bloom;
    }
    *exact = !changed;
    return true;
}

static inline void set_verified_layout(parsed_line *out, const known_layout *layout,
                                       uint16_t bytes, uint8_t longest)
{
    out->layout           = RECORD_KEYS_JSON;
    out->layout_id        = layout->id;
    out->json_value_bytes = bytes;
    out->json_longest     = longest;
    out->infer            = layout->infer;
}

[[gnu::noinline]] static void prefer_word_in_layout(parsed_line *out, uint64_t roles,
                                                    const json_scan_member *batch)
{
    for (; roles; roles >>= 2, batch++)
        if ((roles & 3) == PARSE_ROLE_SEVERITY)
            prefer_level_word(out, batch->val.s);
}

static bool apply_layout(const parse_layout *layouts, uint8_t slot, const json_scan_member *batch,
                         uint32_t n, const json_parse_config *cfg, size_t cap, parsed_line *out,
                         uint32_t verified)
{
    const known_layout *layout = &layouts->known[slot];
    out->key_bloom  = layout->key_bloom;
    out->keys_plain = layout->plain;
    bool exact = verified == n;
    if (!verified ||
        (!exact && !check_remaining_keys(layout, layouts->keys.text + layouts->keys.set[slot].at,
                                         batch, n, cfg, verified, out, &exact)))
        return false;
    static_assert(JSON_KEY_COLUMNS * UINT8_MAX <= UINT16_MAX);
    uint32_t field = 0, bytes = 0, longest = 0;
    uint64_t roles = layout->roles;
    for (uint32_t i = 0; i < n; i++, roles >>= 2) {
        const json_scan_member *m = &batch[i];
        const json_scalar      *v = &m->val;
        switch (roles & 3) {
        case PARSE_ROLE_FIELD:
            if (!v->s || v->len > cap || (v->kind == JSON_NULL && !cfg->lift_nulls))
                return false;
            bytes += (uint32_t)v->len;
            if (v->len > longest)
                longest = (uint32_t)v->len;
            out->fields[field++] =
                (log_field){ m->key, (uint32_t)m->key_len, v->s, (uint32_t)v->len };
            break;
        case PARSE_ROLE_MESSAGE:
            if (v->kind != JSON_STRING)
                return false;
            out->msg     = v->s;
            out->msg_len = v->len;
            break;
        case PARSE_ROLE_SEVERITY:
            if (!sev_from_scalar(v, &out->severity) || (layout->only_words && level_number(v->s)))
                return false;
            break;
        case PARSE_ROLE_TIME:
            if (!ts_from_scalar(v, &out->ts_ns, &out->ts_digits) || !out->ts_ns)
                return false;
            out->has_ts     = true;
            out->ts_key     = m->key;
            out->ts_key_len = (uint32_t)m->key_len;
            out->ts_val     = v->s;
            out->ts_val_len = (uint32_t)v->len;
            break;
        default:
            return false;
        }
    }
    // A changed suffix can keep the same roles. Only a complete key
    // match permits reuse of a key table or a decision about masking.
    if (exact && longest <= UINT8_MAX)
        set_verified_layout(out, layout, (uint16_t)bytes, (uint8_t)longest);
    out->field_count = field;
    if (may_have_level_word(out))
        prefer_word_in_layout(out, layout->roles, batch);
    return true;
}

// Only objects with a fully verified key layout can supply positions.
// Bind them to that layout's unique ID, including across reloads.
typedef struct {
    uint64_t       id;
    uint16_t       bytes;
    uint8_t        slot;
    uint8_t        longest;
    bool           has_null, lift_nulls;
    field_position msg, sev, ts;
    field_position fields[JSON_KEY_COLUMNS];
    field_pattern  pattern;
} json_positions;

// A duration or counter often alternates between adjacent digit counts.
// Keep even and odd lengths separate without trying two patterns per line.
static json_positions g_positions[2];

// Keep the sign, decimal point and exponent punctuation of a valid number.
// The first digit of a multi-digit integer part must remain nonzero.
static void pattern_number(field_pattern *p, const char *s, size_t i, size_t end)
{
    size_t first = i + (s[i] == '-');
    for (; i < end; i++) {
        if ((unsigned)(s[i] - '0') < 10) {
            bool nonzero = i == first && i + 1 < end && (unsigned)(s[i + 1] - '0') < 10;
            p->low[i]  = (unsigned char)('0' + nonzero);
            p->span[i] = (unsigned char)(9 - nonzero);
        } else {
            p->low[i] = (unsigned char)s[i];
        }
    }
}

[[gnu::noinline]] static void remember_positions(json_positions *pos, const parse_layout *layouts,
                                                 uint8_t slot, const json_scan_member *batch,
                                                 const char *s, size_t len, const parsed_line *out)
{
    const known_layout *layout = &layouts->known[slot];
    pos->id = layout->id;
    pos->slot = slot;
    pos->msg.val = pos->sev.val = pos->ts.val = 0;
    pos->has_null   = layouts->keys.set[slot].skips_null;
    pos->lift_nulls = false;
    unsigned char *low = pos->pattern.low;
    uint8_t n = 0;
    size_t i = 0;
    for (unsigned j = 0; j < layouts->keys.set[slot].count; j++) {
        const json_scan_member *m = &batch[j];
        const json_scalar *v = &m->val;
        // The scanner already checked the syntax. Preserve it verbatim,
        // including whitespace. Decoded escapes have no direct span.
        log_field f = { m->key, (uint32_t)m->key_len, v->s, (uint32_t)v->len };
        if (!log_field_in_message(&f, s, len))
            return;
        field_position p = { (uint16_t)(m->key - s), (uint16_t)m->key_len,
                             (uint16_t)(v->s - s), (uint16_t)v->len };
        memcpy(low + i, s + i, p.val - i);
        i = p.val;
        if (v->kind == JSON_STRING) {
            pattern_string(&pos->pattern, i, v->len, true);
        } else if (v->kind == JSON_NUMBER) {
            if (column_role_at(layout, j) == PARSE_ROLE_TIME && !v->is_int)
                return;
            pattern_number(&pos->pattern, s, i, i + v->len);
        } else {
            memcpy(low + i, v->s, v->len);
            if (v->kind == JSON_NULL)
                pos->has_null = pos->lift_nulls = true;
        }
        i += v->len;
        switch (column_role_at(layout, j)) {
        case PARSE_ROLE_FIELD:    pos->fields[n++] = p; break;
        case PARSE_ROLE_MESSAGE:  pos->msg = p; break;
        case PARSE_ROLE_SEVERITY: pos->sev = p; break;
        case PARSE_ROLE_TIME:     pos->ts = p; break;
        default: return;
        }
    }
    memcpy(low + i, s + i, len - i);
    pos->bytes       = out->json_value_bytes;
    pos->longest     = out->json_longest;
    pos->pattern.len = (uint16_t)len;
}

[[gnu::always_inline]] static inline bool apply_positions(json_positions *pos,
                                                          const known_layout *layout,
                                                          const char *s, size_t len,
                                                          parsed_line *out)
{
    if (!pattern_matches(&pos->pattern, s, len))
        return false;
    // Values still come from this line. Invalid levels and timestamps
    // require ordinary role selection, so leave out untouched on failure.
    field_position level = pos->sev, ts = pos->ts, msg = pos->msg;
    log_severity severity = LOG_SEV_UNKNOWN;
    if (level.val && (!log_severity_parse(s + level.val, level.val_len, &severity) ||
                      (layout->only_words && level_number(s + level.val))))
        return false;
    if (ts.val) {
        uint64_t stamp;
        uint8_t  digits;
        if (!parse_ts_from_text(s + ts.val, ts.val_len, &stamp, &digits) || !stamp)
            return false;
        out->ts_key     = s + ts.key;
        out->ts_key_len = ts.key_len;
        out->ts_val     = s + ts.val;
        out->ts_val_len = ts.val_len;
        out->ts_ns      = stamp;
        out->ts_digits  = digits;
        out->has_ts     = true;
    }
    out->severity = severity;
    out->msg      = s + msg.val;
    out->msg_len  = msg.val ? msg.val_len : len;
    out->json_in_message = !msg.val;
    for (unsigned j = 0; j < layout->infer.count; j++)
        out->fields[j] = position_field(s, pos->fields[j]);
    out->field_count = layout->infer.count;
    out->key_bloom   = layout->key_bloom;
    out->keys_plain  = layout->plain;
    if (may_have_level_word(out) && pos->sev.val)
        prefer_level_word(out, s + pos->sev.val);
    set_verified_layout(out, layout, pos->bytes, pos->longest);
    out->matched = true;
    return true;
}

bool parse_line_cached(arena *scratch, buf *rendered, const json_parse_config *cfg,
                       const char *line, size_t len, parsed_line *out, parse_layout *layouts)
{
    parsed_line_reset(out);

    arena_reset(scratch);
    buf_reset(rendered);

    if (!cfg->enabled || len == 0 || len > cfg->max_line_bytes)
        return false;

    // Both shortcuts project every field in the layout. A tighter limit
    // needs ordinary projection, even if the key names are unchanged.
    json_positions *pos = &g_positions[len % _Countof(g_positions)];
    if (layouts && len == pos->pattern.len && cfg->lift_fields && cfg->indexed) {
        const known_layout *layout = &layouts->known[pos->slot];
        if (layout->id == pos->id && layout->infer.count <= cfg->max_fields &&
            (!cfg->max_field_bytes || cfg->max_field_bytes >= pos->longest) &&
            (!pos->has_null || pos->lift_nulls == cfg->lift_nulls) &&
            apply_positions(pos, layout, line, len, out)) {
            layouts->known[pos->slot].used = layouts->clock;
            layouts->unknown               = 0;
            return true;
        }
    }

    json_scan sc;
    if (!json_scan_begin(&sc, scratch, line, len))
        return false;
    sc.nested_as_text = true;

    role_state rs;
    rs.turns = 0;
    for (unsigned role = 0; role < ROLES; role++)
        rs.rank[role] = rs.unfit[role] = UINT32_MAX;

    lift_state ls;
    ls.out       = out;
    ls.rendered  = rendered;
    ls.cap       = cfg->max_field_bytes ? cfg->max_field_bytes : 1024;
    ls.max       = cfg->max_fields < PARSE_MAX_FIELDS ? cfg->max_fields : PARSE_MAX_FIELDS;
    ls.ref_count = 0;
    ls.on        = cfg->lift_fields && cfg->max_fields != 0;
    ls.nulls     = cfg->lift_nulls;
    ls.word      = LOG_SEV_UNKNOWN;

    bool     walk  = !cfg->indexed;
    uint32_t mmask = cfg->message_first, tmask = cfg->time_first, smask = cfg->severity_first;
    if (walk) {
        mmask = first_bytes(cfg->message_keys, cfg->message_key_count);
        tmask = first_bytes(cfg->time_keys, cfg->time_key_count);
        smask = first_bytes(cfg->severity_keys, cfg->severity_key_count);
    }

    if (!ls.on || walk)
        layouts = nullptr;
    json_scan_member batch[SCAN_BATCH];
    uint32_t         n     = 0;
    bool             learn = false;
    for (int more = 1; more > 0;) {
        json_known known = { .nulls = cfg->lift_nulls };
        if (layouts) {
            known.slot   = layouts->start;
            known.search = layouts->unknown <= UNKNOWN_LINES;
            more = json_scan_known(&sc, batch, SCAN_BATCH, &n, &layouts->keys, &known);
        } else {
            more = json_scan_batch(&sc, batch, SCAN_BATCH, &n);
        }
        if (layouts && more)
            note_unknown(layouts);
        if (more < 0) {
            parsed_line_reset(out);
            return false;
        }

        if (more)
            layouts = nullptr;
        if (layouts && n) {
            uint8_t set  = known.slot;
            bool    same = layouts->keys.set[set].count == n;
            learn        = !same || known.matched < n;
            if (learn)
                note_unknown(layouts);
            if (same && layouts->known[set].infer.count <= cfg->max_fields &&
                apply_layout(layouts, set, batch, n, cfg, ls.cap, out, known.matched)) {
                if (learn) {
                    remember_layout(layouts, cfg, scratch, line, len, layouts->known[set].roles);
                } else {
                    note_layout(layouts, set);
                    if (pos->id != layouts->known[set].id && layouts->run == POSITIONS_RUN)
                        pos->pattern.retry = 0;
                    if (out->layout_id && pattern_prepare(&pos->pattern, len))
                        remember_positions(pos, layouts, set, batch, line, len, out);
                }
                if (!out->msg) {
                    out->msg     = line;
                    out->msg_len = len;
                }
                out->matched = true;
                return true;
            }
            parsed_line_reset(out);
        }
        for (uint32_t b = 0; b < n; b++) {
            const char *key     = batch[b].key;
            size_t      key_len = batch[b].key_len;

            uint64_t bit = 0;
            if (key_len) {
                bit                         = key_bloom_bit(key, key_len);
                const parse_role_slot *slot = &cfg->role_slot[__builtin_ctzll(bit)];
                bool                   slow = walk || slot->count == PARSE_SLOT_WALK;
                if (slot->count || slow) {
                    uint32_t rank[ROLES] = { UINT32_MAX, UINT32_MAX, UINT32_MAX, UINT32_MAX };
                    if (slow) {
                        uint32_t kbit = 1u << ((uint8_t)key[0] & 31u);
                        if (mmask & kbit)
                            rank[PARSE_ROLE_MESSAGE] = parse_key_rank(
                                cfg->message_keys, cfg->message_key_count, key, key_len);
                        if (tmask & kbit)
                            rank[PARSE_ROLE_TIME] =
                                parse_key_rank(cfg->time_keys, cfg->time_key_count, key, key_len);
                        if (smask & kbit)
                            rank[PARSE_ROLE_SEVERITY] = parse_key_rank(
                                cfg->severity_keys, cfg->severity_key_count, key, key_len);
                    } else {
                        for (uint8_t r = 0; r < slot->count; r++)
                            if (slot->len[r] == key_len && mem_eq(slot->name[r], key, key_len))
                                rank[slot->role[r]] = slot->rank[r];
                    }
                    if ((rank[PARSE_ROLE_MESSAGE] & rank[PARSE_ROLE_TIME] &
                         rank[PARSE_ROLE_SEVERITY]) != UINT32_MAX) {
                        take_role(&rs, &ls, &batch[b], rank);
                        continue;
                    }
                }
            }
            lift_member(&ls, &batch[b], bit);
        }
    }

    const json_scalar *msg = &rs.held[PARSE_ROLE_MESSAGE].val;
    bool               own = rs.rank[PARSE_ROLE_MESSAGE] != UINT32_MAX;
    out->matched           = true;
    out->msg               = own ? msg->s : line;
    out->msg_len           = own ? msg->len : len;
    if (ls.word != LOG_SEV_UNKNOWN && rs.rank[PARSE_ROLE_SEVERITY] != UINT32_MAX &&
        level_number(rs.held[PARSE_ROLE_SEVERITY].val.s))
        out->severity = ls.word;

    for (uint32_t i = 0; i < ls.ref_count; i++)
        out->fields[ls.refs[i].field].val = rendered->p + ls.refs[i].off;

    uint64_t roles;
    if (learn && !out->lift_incomplete && !ls.ref_count &&
        columns_with_roles(&rs, batch, n, cfg->lift_nulls, &roles))
        remember_layout(layouts, cfg, scratch, line, len, roles);

    return true;
}

bool parse_line(arena *scratch, buf *rendered, const json_parse_config *cfg, const char *line,
                size_t len, parsed_line *out)
{
    return parse_line_cached(scratch, rendered, cfg, line, len, out, nullptr);
}

bool parse_severity_from_fields(const log_field *fields, uint32_t count, log_severity *out)
{
    log_severity status = LOG_SEV_UNKNOWN;

    for (uint32_t i = 0; i < count; i++) {
        const log_field *f = &fields[i];

        if (level_name(f->key, f->key_len)) {
            log_severity sev;
            if (log_severity_parse(f->val, f->val_len, &sev)) {
                *out = sev;
                return true;
            }
            continue;
        }

        if (status == LOG_SEV_UNKNOWN &&
            status_name(f->key, f->key_len) &&
            f->val_len == 3 && f->val[0] >= '1' && f->val[0] <= '5' &&
            f->val[1] >= '0' && f->val[1] <= '9' && f->val[2] >= '0' && f->val[2] <= '9')
            status = http_status_severity(f->val[0]);
    }

    if (status == LOG_SEV_UNKNOWN)
        return false;
    *out = status;
    return true;
}
