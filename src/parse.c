#include "parse.h"

#include <float.h>
#include <string.h>

#include "json.h"
#include "positions.h"

void parse_config_defaults(json_parse_config *cfg)
{
    memset(cfg, 0, sizeof(*cfg));
    cfg->enabled = true;

    static const char *const SEV[]  = { "level", "severity", "lvl" };
    static const char *const TIME[] = { "time", "ts", "timestamp", "@timestamp", "t" };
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

// Fractional Unix timestamps commonly carry up to nine decimal places.
// Preserve the original conversion to double before applying the unit
// multiplier. Rounding the decimal directly to nanoseconds would change
// timestamps near a binary rounding boundary.
static double short_decimal(const char *s, size_t n)
{
#if FLT_RADIX == 2 && DBL_MANT_DIG == 53
    // At most 19 digits and a point. Both the combined magnitude and
    // the power of ten then fit exactly in their integer types.
    if (n < 3 || n > 20)
        goto slow;
    size_t   k = 0;
    uint64_t whole = 0;
    while (k + 1 < n && (unsigned)(s[k] - '0') < 10) {
        whole = whole * 10 + (unsigned)(s[k] - '0');
        k++;
    }
    if (!k || k + 1 >= n || s[k] != '.' || n - k - 1 > 9)
        goto slow;

    uint32_t fraction = 0, scale = 1;
    while (++k < n) {
        unsigned d = (unsigned)(s[k] - '0');
        if (d > 9)
            goto slow;
        fraction = fraction * 10 + d;
        scale *= 10;
    }
    uint64_t value = whole * scale + fraction;
    if (value <= (UINT64_C(1) << 53))
        return (double)value / (double)scale;

    // Scale to a 53-bit significand and round the fractional part once,
    // to nearest with ties to even. Limit the shift so the intermediate
    // product fits even for a nine-digit fraction.
    if (whole && whole < (UINT64_C(1) << 52)) {
        unsigned shift = (unsigned)__builtin_clzll(whole) - 11;
        if (shift <= 33) {
            uint64_t num   = (uint64_t)fraction << shift;
            uint64_t sig   = (whole << shift) + num / scale;
            uint64_t twice = (num % scale) * 2;
            if (twice > scale || (twice == scale && (sig & 1)))
                sig++;
            return (double)sig / (double)(UINT64_C(1) << shift);
        }
    }
slow:
#endif
    return json_number_text_double(s, n);
}

static bool ts_from_number(const json_scalar *v, uint64_t *out_ns)
{
    if (v->is_int) {
        if (v->i <= 0)
            return false;
        uint64_t u = (uint64_t)v->i;
        if (u < 100000000000ULL) {
            if (u > UINT64_MAX / 1000000000ULL)
                return false;
            *out_ns = u * 1000000000ULL;
        } else if (u < 100000000000000ULL) {
            if (u > UINT64_MAX / 1000000ULL)
                return false;
            *out_ns = u * 1000000ULL;
        } else if (u < 100000000000000000ULL) {
            if (u > UINT64_MAX / 1000ULL)
                return false;
            *out_ns = u * 1000ULL;
        } else {
            *out_ns = u;
        }
        return true;
    }

    double d = short_decimal(v->s, v->len);
    if (!(d > 0))
        return false;

    double ns;
    if (d < 1e11)
        ns = d * 1e9;
    else if (d < 1e14)
        ns = d * 1e6;
    else if (d < 1e17)
        ns = d * 1e3;
    else
        ns = d;

    if (!(ns < 18446744073709551616.0))
        return false;

    *out_ns = (uint64_t)ns;
    return true;
}

bool parse_ts_from_text(const char *s, size_t len, uint64_t *out_ns)
{
    if (rfc3339_parse(s, len, out_ns))
        return true;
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
    return ts_from_number(&v, out_ns);
}

[[gnu::noinline]] static bool ts_from_scalar(const json_scalar *v, uint64_t *out_ns)
{
    switch (v->kind) {
    case JSON_STRING:
        return parse_ts_from_text(v->s, v->len, out_ns);
    case JSON_NUMBER:
        return ts_from_number(v, out_ns);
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

static constexpr uint32_t SCAN_BATCH = PARSE_LAYOUT_MAX;
static constexpr uint8_t LAYOUT_RETRY_LINES = 64;

typedef struct {
    const char *msg;
    size_t      msg_len;
    uint32_t    msg_rank, ts_rank, sev_rank;
    uint32_t    members;
} role_state;

[[gnu::noinline]] static void take_role(role_state *rs, parsed_line *out, const char *key,
                                        size_t key_len, const json_scalar *v, uint32_t mr,
                                        uint32_t tr, uint32_t sr)
{
    if (mr < rs->msg_rank && v->kind == JSON_STRING) {
        rs->msg      = v->s;
        rs->msg_len  = v->len;
        rs->msg_rank = mr;
    }

    if (tr < rs->ts_rank) {
        uint64_t ns;
        if (ts_from_scalar(v, &ns) && ns != 0) {
            rs->ts_rank     = tr;
            out->ts_ns      = ns;
            out->has_ts     = true;
            out->ts_key     = key;
            out->ts_key_len = (uint32_t)key_len;
            out->ts_val     = v->s;
            out->ts_val_len = (uint32_t)v->len;
        }
    }

    if (sr < rs->sev_rank) {
        log_severity sev;
        if (sev_from_scalar(v, &sev)) {
            rs->sev_rank  = sr;
            out->severity = sev;
        }
    }
    rs->members++;
}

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

[[gnu::noinline]] static void remember_layout(parse_layout *layout, const json_parse_config *cfg,
                                              const json_scan_member *batch, uint32_t n,
                                              const parsed_line *out)
{
    bool plain = true;
    layout->infer       = (severity_range){ 0 };
    layout->before_last = 0;
    for (uint32_t i = 0; i < n; i++) {
        const json_scan_member *m = &batch[i];
        if (!m->val.s || !json_key_prefix_init(&layout->columns[i], m->key, m->key_len, i == 0))
            return;
        if (!column_role(cfg, m, &layout->roles[i]))
            return;
        if (layout->roles[i] == PARSE_ROLE_FIELD) {
            // Skipped nulls still have to match by name and value, but
            // don't contribute a bit or a position to the lifted fields.
            if (m->val.kind == JSON_NULL && !cfg->lift_nulls) {
                layout->roles[i] = PARSE_ROLE_SKIPPED_NULL;
                continue;
            }
            plain &= record_name_is_plain(m->key, m->key_len);
            parse_note_severity(&layout->infer, m->key, m->key_len);
            if (i + 1 < n)
                layout->before_last |= key_bloom_bit(m->key, m->key_len);
        }
    }
    // A replacement or reload must never give queued keys a new meaning.
    // Zero disables reuse if the process ever exhausts the counter.
    static uint64_t serial;
    layout->id           = serial < UINT64_MAX ? ++serial : 0;
    layout->key_bloom    = out->key_bloom;
    layout->plain        = plain;
    layout->count        = n;
    layout->prefix_count = (uint8_t)n;
    layout->skip         = 0;
}

[[gnu::noinline]] static bool check_remaining_keys(const parse_layout *layout,
                                                    const json_scan_member *batch,
                                                    const json_parse_config *cfg, uint32_t verified,
                                                    parsed_line *out, bool *exact)
{
    bool changed = false;
    for (uint32_t i = verified; i < layout->count; i++) {
        const json_key_prefix  *col = &layout->columns[i];
        const json_scan_member *m   = &batch[i];
        if (m->key_len == col->len && mem_eq(col->text + 2, m->key, m->key_len))
            continue;
        uint8_t role;
        if (!verified || layout->roles[i] != PARSE_ROLE_FIELD ||
            !m->key_len || m->key_len > PARSE_MAX_KEY_BYTES)
            return false;
        unsigned shape = parse_key_shape(m->key[0], m->key_len);
        if (((cfg->role_shapes[shape >> 6] >> (shape & 63u)) & 1u) &&
            (!column_role(cfg, m, &role) || role != PARSE_ROLE_FIELD))
            return false;
        out->keys_plain &= record_name_is_plain(m->key, m->key_len);
        changed = true;
    }
    // A varying final field only needs a duplicate check against the
    // verified prefix. Both the name and value come from this line.
    if (changed && layout->count == verified + 1) {
        uint64_t bit = key_bloom_bit(batch[verified].key, batch[verified].key_len);
        if (layout->before_last & bit)
            return false;
        out->key_bloom = layout->before_last | bit;
    } else if (changed) {
        uint64_t bloom = 0;
        for (uint32_t i = 0; i < layout->count; i++) {
            if (layout->roles[i] != PARSE_ROLE_FIELD)
                continue;
            uint64_t bit = key_bloom_bit(batch[i].key, batch[i].key_len);
            if (bloom & bit)
                return false;
            bloom |= bit;
        }
        out->key_bloom = bloom;
    }
    *exact = !changed;
    return true;
}

static inline void set_verified_layout(parsed_line *out, const parse_layout *layout,
                                       uint16_t bytes, uint8_t longest)
{
    out->layout           = RECORD_KEYS_JSON;
    out->layout_id        = layout->id;
    out->json_value_bytes = bytes;
    out->json_longest     = longest;
    out->infer            = layout->infer;
}

static bool apply_layout(const parse_layout *layout, const json_scan_member *batch,
                         const json_parse_config *cfg, size_t cap, parsed_line *out,
                         uint32_t verified)
{
    out->key_bloom  = layout->key_bloom;
    out->keys_plain = layout->plain;
    bool exact = verified == layout->count;
    if (!exact && !check_remaining_keys(layout, batch, cfg, verified, out, &exact))
        return false;
    static_assert(PARSE_LAYOUT_MAX * UINT8_MAX <= UINT16_MAX);
    uint32_t field = 0, bytes = 0, longest = 0;
    for (uint32_t i = 0; i < layout->count; i++) {
        const json_key_prefix  *col = &layout->columns[i];
        const json_scan_member *m   = &batch[i];
        const json_scalar      *v   = &m->val;
        switch (layout->roles[i]) {
        case PARSE_ROLE_SKIPPED_NULL:
            if (v->kind != JSON_NULL || cfg->lift_nulls)
                return false;
            break;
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
            if (!sev_from_scalar(v, &out->severity))
                return false;
            break;
        case PARSE_ROLE_TIME:
            if (!ts_from_scalar(v, &out->ts_ns) || !out->ts_ns)
                return false;
            out->has_ts     = true;
            out->ts_key     = m->key;
            out->ts_key_len = col->len;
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
    return true;
}

// Only objects with a fully verified key layout can supply positions.
// Bind them to that layout's unique ID, including across reloads.
typedef struct {
    uint64_t       id;
    uint16_t       bytes;
    uint8_t        longest;
    bool           has_null, lift_nulls;
    field_position msg, sev, ts;
    field_position fields[PARSE_LAYOUT_MAX];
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

[[gnu::noinline]] static void remember_positions(json_positions *pos, const parse_layout *layout,
                                                const json_scan_member *batch,
                                                const char *s, size_t len, const parsed_line *out)
{
    pos->id = layout->id;
    pos->msg.val = pos->sev.val = pos->ts.val = 0;
    pos->has_null = false;
    unsigned char *low = pos->pattern.low;
    uint8_t n = 0;
    size_t i = 0;
    for (unsigned j = 0; j < layout->count; j++) {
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
            if (layout->roles[j] == PARSE_ROLE_TIME && !v->is_int)
                return;
            pattern_number(&pos->pattern, s, i, i + v->len);
        } else {
            memcpy(low + i, v->s, v->len);
            if (v->kind == JSON_NULL) {
                pos->has_null   = true;
                pos->lift_nulls = layout->roles[j] != PARSE_ROLE_SKIPPED_NULL;
            }
        }
        i += v->len;
        switch (layout->roles[j]) {
        case PARSE_ROLE_SKIPPED_NULL: break;
        case PARSE_ROLE_FIELD:        pos->fields[n++] = p; break;
        case PARSE_ROLE_MESSAGE:      pos->msg = p; break;
        case PARSE_ROLE_SEVERITY:     pos->sev = p; break;
        case PARSE_ROLE_TIME:         pos->ts = p; break;
        default: return;
        }
    }
    memcpy(low + i, s + i, len - i);
    pos->bytes       = out->json_value_bytes;
    pos->longest     = out->json_longest;
    pos->pattern.len = (uint16_t)len;
}

[[gnu::always_inline]] static inline bool apply_positions(json_positions *pos,
                                                          const parse_layout *layout,
                                                          const char *s, size_t len,
                                                          parsed_line *out)
{
    if (!pattern_matches(&pos->pattern, s, len))
        return false;
    // Values still come from this line. Invalid levels and timestamps
    // require ordinary role selection, so leave out untouched on failure.
    field_position level = pos->sev, ts = pos->ts, msg = pos->msg;
    log_severity severity = LOG_SEV_UNKNOWN;
    if (level.val && !log_severity_parse(s + level.val, level.val_len, &severity))
        return false;
    if (ts.val) {
        uint64_t stamp;
        if (!parse_ts_from_text(s + ts.val, ts.val_len, &stamp) || !stamp)
            return false;
        out->ts_key     = s + ts.key;
        out->ts_key_len = ts.key_len;
        out->ts_val     = s + ts.val;
        out->ts_val_len = ts.val_len;
        out->ts_ns      = stamp;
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
    set_verified_layout(out, layout, pos->bytes, pos->longest);
    out->matched = true;
    return true;
}

bool parse_line_cached(arena *scratch, buf *rendered, const json_parse_config *cfg,
                       const char *line, size_t len, parsed_line *out, parse_layout *layout)
{
    parsed_line_reset(out);

    arena_reset(scratch);
    buf_reset(rendered);

    if (!cfg->enabled || len == 0 || len > cfg->max_line_bytes)
        return false;

    // Both shortcuts project every field in the layout. A tighter limit
    // needs ordinary projection, even if the key names are unchanged.
    if (layout && layout->count && layout->infer.count > cfg->max_fields)
        layout = nullptr;
    json_positions *pos = &g_positions[len % _Countof(g_positions)];
    if (layout && layout->count && len == pos->pattern.len && layout->id == pos->id &&
        cfg->lift_fields && cfg->indexed &&
        (!cfg->max_field_bytes || cfg->max_field_bytes >= pos->longest) &&
        (!pos->has_null || pos->lift_nulls == cfg->lift_nulls) &&
        apply_positions(pos, layout, line, len, out))
        return true;

    json_scan sc;
    if (!json_scan_begin(&sc, scratch, line, len))
        return false;
    sc.nested_as_text = true;

    role_state rs = { .msg_rank = UINT32_MAX, .ts_rank = UINT32_MAX, .sev_rank = UINT32_MAX };

    bool       lifting = cfg->lift_fields && cfg->max_fields != 0;
    uint32_t   max     = cfg->max_fields < PARSE_MAX_FIELDS ? cfg->max_fields : PARSE_MAX_FIELDS;
    size_t     cap     = cfg->max_field_bytes ? cfg->max_field_bytes : 1024;
    copied_ref refs[PARSE_MAX_FIELDS];
    uint32_t   ref_count = 0;

    bool     walk  = !cfg->indexed;
    uint32_t mmask = cfg->message_first, tmask = cfg->time_first, smask = cfg->severity_first;
    if (walk) {
        mmask = first_bytes(cfg->message_keys, cfg->message_key_count);
        tmask = first_bytes(cfg->time_keys, cfg->time_key_count);
        smask = first_bytes(cfg->severity_keys, cfg->severity_key_count);
    }

    json_scan_member batch[SCAN_BATCH];
    uint32_t         columns = 0;
    for (int more = 1; more > 0;) {
        uint32_t n;
        uint32_t verified = 0;
        if (layout && layout->prefix_count && lifting && !walk)
            more = json_scan_prefixed(&sc, batch, SCAN_BATCH, &n, layout->columns,
                                      layout->prefix_count, &verified);
        else
            more = json_scan_batch(&sc, batch, SCAN_BATCH, &n);
        if (more < 0) {
            parsed_line_reset(out);
            return false;
        }

        if (more)
            layout = nullptr;
        if (layout && n && lifting && !walk) {
            if (layout->skip) {
                layout->skip--;
                layout->prefix_count = (uint8_t)verified;
            } else if (layout->count == n &&
                       apply_layout(layout, batch, cfg, cap, out, verified)) {
                if (out->layout_id) {
                    if (pos->id != layout->id)
                        pos->pattern.retry = 0;
                    if (pattern_prepare(&pos->pattern, len))
                        remember_positions(pos, layout, batch, line, len, out);
                }
                if (!out->msg) {
                    out->msg     = line;
                    out->msg_len = len;
                }
                out->matched = true;
                return true;
            } else {
                layout->skip = LAYOUT_RETRY_LINES;
                if (layout->count) {
                    layout->count        = 0;
                    layout->prefix_count = (uint8_t)verified;
                    parsed_line_reset(out);
                } else {
                    layout->prefix_count = 0;
                    columns              = n;
                }
            }
        }
        for (uint32_t b = 0; b < n; b++) {
            const char        *key     = batch[b].key;
            size_t             key_len = batch[b].key_len;
            const json_scalar *v       = &batch[b].val;

            uint64_t bit = 0;
            if (key_len) {
                bit                         = key_bloom_bit(key, key_len);
                const parse_role_slot *slot = &cfg->role_slot[__builtin_ctzll(bit)];
                bool                   slow = walk || slot->count == PARSE_SLOT_WALK;
                if (slot->count || slow) {
                    uint32_t mr = UINT32_MAX, tr = UINT32_MAX, sr = UINT32_MAX;
                    if (slow) {
                        uint32_t kbit = 1u << ((uint8_t)key[0] & 31u);
                        if (mmask & kbit)
                            mr = parse_key_rank(cfg->message_keys, cfg->message_key_count, key,
                                                key_len);
                        if (tmask & kbit)
                            tr = parse_key_rank(cfg->time_keys, cfg->time_key_count, key, key_len);
                        if (smask & kbit)
                            sr = parse_key_rank(cfg->severity_keys, cfg->severity_key_count, key,
                                                key_len);
                    } else {
                        for (uint8_t r = 0; r < slot->count; r++) {
                            if (slot->len[r] != key_len || !mem_eq(slot->name[r], key, key_len))
                                continue;
                            if (slot->role[r] == PARSE_ROLE_MESSAGE)
                                mr = slot->rank[r];
                            else if (slot->role[r] == PARSE_ROLE_TIME)
                                tr = slot->rank[r];
                            else
                                sr = slot->rank[r];
                        }
                    }
                    if ((mr & tr & sr) != UINT32_MAX) {
                        take_role(&rs, out, key, key_len, v, mr, tr, sr);
                        continue;
                    }
                }
            }

            if (!lifting)
                continue;
            bool null = v->kind == JSON_NULL;
            if (out->field_count >= max || key_len == 0 || key_len > PARSE_MAX_KEY_BYTES) {
                out->lift_incomplete |= !(null && !cfg->lift_nulls);
                continue;
            }
            if (null && !cfg->lift_nulls)
                continue;

            if (parsed_line_has_key(out, key, key_len, bit)) {
                out->lift_incomplete = true;
                continue;
            }
            out->key_bloom |= bit;

            log_field *f = &out->fields[out->field_count];
            f->key       = key;
            f->key_len   = (uint32_t)key_len;
            if (v->s && v->len <= cap) {
                f->val     = v->s;
                f->val_len = (uint32_t)v->len;
            } else if (render_value(rendered, v, cap, out, f, &refs[ref_count])) {
                ref_count++;
            } else {
                lifting              = false;
                out->lift_incomplete = true;
                continue;
            }
            out->field_count++;
        }
    }

    out->lift_incomplete |= rs.members > (uint32_t)(rs.msg_rank != UINT32_MAX) +
                                             (uint32_t)(rs.ts_rank != UINT32_MAX) +
                                             (uint32_t)(rs.sev_rank != UINT32_MAX);

    out->matched = true;
    out->msg     = rs.msg ? rs.msg : line;
    out->msg_len = rs.msg ? rs.msg_len : len;

    for (uint32_t i = 0; i < ref_count; i++)
        out->fields[refs[i].field].val = rendered->p + refs[i].off;

    if (columns && !out->lift_incomplete && !ref_count)
        remember_layout(layout, cfg, batch, columns, out);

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
