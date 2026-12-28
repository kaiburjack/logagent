#include "text.h"

#include <string.h>

#include "positions.h"
#include "record.h"
#include "util.h"

typedef text_token token;

[[gnu::always_inline]] static inline bool is_digit(char c)
{
    return c >= '0' && c <= '9';
}

[[gnu::always_inline]] static inline bool is_alpha(char c)
{
    return (unsigned char)((c | 0x20) - 'a') <= 'z' - 'a';
}

[[gnu::always_inline]] static inline bool is_dash(const char *s, size_t n)
{
    return n == 1 && s[0] == '-';
}

[[gnu::always_inline]] static inline size_t skip_byte(const char *s, size_t i, size_t len,
                                                      char c)
{
    while (i < len && s[i] == c)
        i++;
    return i;
}

[[gnu::always_inline]] static inline size_t find_byte(const char *s, size_t i, size_t len,
                                                      char c)
{
    while (i < len && s[i] != c)
        i++;
    return i;
}

[[gnu::always_inline]] static inline size_t skip_digits(const char *s, size_t i, size_t len)
{
    while (i < len && is_digit(s[i]))
        i++;
    return i;
}

[[gnu::always_inline]] static inline int two(const char *s)
{
    return (s[0] - '0') * 10 + (s[1] - '0');
}

[[gnu::always_inline]] static inline bool clock_ok(const char *s)
{
    return two(s) <= 23 && two(s + 3) <= 59 && two(s + 6) <= 60;
}

[[gnu::always_inline]] static inline bool two_digits(const char *s, int *out)
{
    if (!is_digit(s[0]) || !is_digit(s[1]))
        return false;
    *out = two(s);
    return true;
}

[[gnu::always_inline]] static inline bool shape_fits(const char *s, const char *shape, size_t n)
{
    for (size_t k = 0; k < n; k++)
        if (shape[k] == 'N' ? !is_digit(s[k]) : shape[k] != 'M' && s[k] != shape[k])
            return false;
    return true;
}

#define shaped(s, shape) shape_fits((s), "" shape, sizeof(shape) - 1)

static const char MONTHS[] = "JanFebMarAprMayJunJulAugSepOctNovDec";

[[gnu::always_inline]] inline int text_month(const char *s)
{
    for (int m = 0; m < 12; m++)
        if (memcmp(s, MONTHS + 3 * m, 3) == 0)
            return m + 1;
    return 0;
}

typedef struct {
    const char  *name;
    uint8_t      len;
    log_severity sev;
} level_word;

#define LW(s, sev) { s, sizeof(s) - 1, sev }

[[gnu::always_inline]] static inline const level_word *level_in(const level_word *t, size_t n,
                                                                const char *s, size_t len,
                                                                char end)
{
    for (size_t k = 0; k < n; k++) {
        size_t w = t[k].len;
        if ((end ? w < len && s[w] == end : w == len) && memcmp(s, t[k].name, w) == 0)
            return &t[k];
    }
    return nullptr;
}

#define LEVEL_IN(table, s, len, end) level_in(table, _Countof(table), s, len, end)

[[gnu::always_inline]] static inline bool accept(parsed_line *out, log_severity sev,
                                                 const char *msg, size_t n)
{
    out->severity = sev;
    out->msg      = msg;
    out->msg_len  = n;
    out->matched  = true;
    return true;
}

[[gnu::always_inline]] static inline bool request_parts(const char *s, size_t n, token *method,
                                                        token *path, token *proto)
{
    const char *sp1 = mem_find(s, ' ', n);
    if (!sp1)
        return false;
    *method         = (token){ s, (size_t)(sp1 - s) };
    const char *p   = sp1 + 1;
    size_t      pn  = n - method->len - 1;
    const char *sp2 = mem_find(p, ' ', pn);
    *path           = (token){ p, sp2 ? (size_t)(sp2 - p) : pn };
    *proto          = sp2 ? (token){ sp2 + 1, pn - path->len - 1 } : (token){ nullptr, 0 };
    return true;
}

static void put_field(parsed_line *out, const char *key, size_t key_len, bool plain,
                      const char *val, size_t val_len, uint64_t bit)
{
    out->fields[out->field_count].key     = key;
    out->fields[out->field_count].key_len = (uint32_t)key_len;
    out->keys_plain &= plain;
    out->fields[out->field_count].val     = val;
    out->fields[out->field_count].val_len = (uint32_t)val_len;
    out->field_count++;
    out->key_bloom |= bit;
}

[[gnu::noinline]] static bool add_field_rest(arena *scratch, parsed_line *out,
                                             const json_parse_config *cfg, const char *key,
                                             size_t key_len, bool plain, const char *val,
                                             size_t val_len, uint64_t bit)
{
    if (parsed_line_has_key(out, key, key_len, bit)) {
        out->lift_incomplete = true;
        return false;
    }

    if (val_len > cfg->max_field_bytes) {
        size_t cap  = cfg->max_field_bytes;
        size_t keep = cap > CUT_MARKER_LEN ? cap - CUT_MARKER_LEN : 0;
        size_t n    = utf8_cut(val, val_len, keep);
        char  *cut  = arena_calloc(scratch, n + CUT_MARKER_LEN);
        out->lift_incomplete = true;
        if (!cut)
            return false;
        memcpy(cut, val, n);
        memcpy(cut + n, CUT_MARKER, CUT_MARKER_LEN);
        val     = cut;
        val_len = n + CUT_MARKER_LEN;
    }

    put_field(out, key, key_len, plain, val, val_len, bit);
    return true;
}

[[gnu::always_inline]] static inline bool lift_field(arena *scratch, parsed_line *out,
                                                     const json_parse_config *cfg, const char *key,
                                                     size_t key_len, bool plain, const char *val,
                                                     size_t val_len, uint64_t bit)
{
    if (out->field_count >= PARSE_MAX_FIELDS || out->field_count >= cfg->max_fields ||
        !cfg->lift_fields || key_len == 0) {
        out->lift_incomplete = true;
        return false;
    }

    if (out->field_count == 0) {
        out->key_bloom  = 0;
        out->keys_plain = true;
    }
    if ((out->key_bloom & bit) || val_len > cfg->max_field_bytes)
        return add_field_rest(scratch, out, cfg, key, key_len, plain, val, val_len, bit);
    put_field(out, key, key_len, plain, val, val_len, bit);
    return true;
}

[[gnu::noinline]] static bool add_field_bit(arena *scratch, parsed_line *out,
                                            const json_parse_config *cfg, const char *key,
                                            size_t key_len, bool plain, const char *val,
                                            size_t val_len, uint64_t bit)
{
    return lift_field(scratch, out, cfg, key, key_len, plain, val, val_len, bit);
}

[[gnu::always_inline]] static inline bool add_field(arena *scratch, parsed_line *out,
                                                    const json_parse_config *cfg, const char *key,
                                                    size_t key_len, const char *val,
                                                    size_t val_len)
{
    return add_field_bit(scratch, out, cfg, key, key_len, false, val, val_len,
                         key_len ? key_bloom_bit(key, key_len) : 0);
}

#define add_named(scratch, out, cfg, name, val, val_len)                                     \
    add_field_bit((scratch), (out), (cfg), "" name, sizeof(name) - 1,                        \
                  record_name_is_plain("" name, sizeof(name) - 1), (val), (val_len),         \
                  key_name_bit(name))

enum { KEY_ALNUM = 1, KEY_NONPLAIN = 2, KEY_UNDERSCORE = 4 };

static uint8_t g_keyclass[256];
static bool    g_keyclass_ready;

static void keyclass_init(void)
{
    for (unsigned c = 0; c < 256; c++) {
        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'))
            g_keyclass[c] = KEY_ALNUM;
        else if (c >= 'A' && c <= 'Z')
            g_keyclass[c] = KEY_ALNUM | KEY_NONPLAIN;
        else if (c == '.' || c == '-')
            g_keyclass[c] = KEY_NONPLAIN;
        else if (c == '_')
            g_keyclass[c] = KEY_UNDERSCORE;
    }
    g_keyclass_ready = true;
}

static bool key_char(char c)
{
    return g_keyclass[(unsigned char)c];
}

static const char *logfmt_unescape(arena *scratch, const char *s, size_t *len)
{
    char *dst = arena_alloc(scratch, *len);
    if (!dst)
        return nullptr;
    size_t o = 0;
    for (size_t i = 0; i < *len;) {
        if (s[i] != '\\' || i + 1 >= *len) {
            dst[o++] = s[i++];
            continue;
        }
        switch (s[i + 1]) {
        case '"':  dst[o++] = '"';  i += 2; break;
        case '\\': dst[o++] = '\\'; i += 2; break;
        case 'n':  dst[o++] = '\n'; i += 2; break;
        case 't':  dst[o++] = '\t'; i += 2; break;
        case 'r':  dst[o++] = '\r'; i += 2; break;
        default:   dst[o++] = s[i++]; break;
        }
    }
    *len = o;
    return dst;
}

[[gnu::always_inline]] static inline size_t pair_stop(const char *s, size_t i, size_t len,
                                                      char a, char b)
{
    while (len - i >= sizeof(uint64_t)) {
        uint64_t word = load_u64(s + i);
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
        // Borrow can mark a later byte too, but the first match is exact.
        uint64_t stop = swar_has_byte(word, (unsigned char)a) | swar_has_byte(word, (unsigned char)b);
#else
        uint64_t stop = swar_is_byte(word, (unsigned char)a) | swar_is_byte(word, (unsigned char)b);
#endif
        if (stop)
            return i + swar_first(stop);
        i += sizeof(uint64_t);
    }
    while (i < len && s[i] != a && s[i] != b)
        i++;
    return i;
}

[[gnu::always_inline]] static inline size_t pair_value(const char *s, size_t i, size_t len,
                                                       bool tab, token *v, bool *esc)
{
    *esc = false;
    if (i < len && s[i] == '"') {
        size_t vs = ++i;
        i = pair_stop(s, i, len, '"', '\\');
        while (i < len && s[i] == '\\') {
            if (i + 1 == len) {
                i++;
                break;
            }
            *esc = true;
            i = pair_stop(s, i + 2, len, '"', '\\');
        }
        *v = (token){ s + vs, i - vs };
        return i < len ? i + 1 : i;
    }
    size_t vs = i;
    i = pair_stop(s, i, len, ' ', tab ? '\t' : ' ');
    *v = (token){ s + vs, i - vs };
    return i;
}

static bool plain_key(char first, size_t len, uint8_t classes)
{
    return !(classes & KEY_NONPLAIN) && len <= RECORD_PLAIN_MAX && first >= 'a' && first <= 'z';
}

static inline size_t scan_pair_key(const char *s, size_t i, size_t stop, uint8_t *classes)
{
    uint8_t flags = g_keyclass[(unsigned char)s[i]];
    if (flags) {
        i++;
        // Once the key has a letter or digit, a run of plain label bytes
        // cannot change either the name or plain-name test.
        if (flags == KEY_ALNUM) {
            while (stop - i >= sizeof(uint64_t) && swar_all_label_bytes(load_u64(s + i), false))
                i += sizeof(uint64_t);
        }
        while (i < stop && key_char(s[i]))
            flags |= g_keyclass[(unsigned char)s[i++]];
    }
    *classes = flags;
    return i;
}

static void unescape_pair(arena *scratch, logfmt_pair *pair)
{
    if (pair->esc) {
        const char *u = logfmt_unescape(scratch, pair->val.s, &pair->val.len);
        if (u)
            pair->val.s = u;
    }
}

[[gnu::always_inline]] static inline bool next_pair(const char *s, size_t len, size_t *at,
                                                    logfmt_pair *pair, bool *skipped, bool *text)
{
    for (size_t i = *at; i < len;) {
        size_t  ks = i;
        uint8_t classes;
        i = scan_pair_key(s, i, len, &classes);
        if (!classes) {
            if (skipped && s[i] != ' ' && s[i] != '\t')
                *skipped = true;
            if (text && (s[i] & 0x80))
                *text = true;
            i++;
            continue;
        }
        if (i >= len || s[i] != '=' || !(classes & KEY_ALNUM)) {
            if (skipped)
                *skipped = true;
            if (text)
                *text = true;
            while (i < len && s[i] != ' ' && s[i] != '\t')
                i++;
            continue;
        }
        pair->key   = (token){ s + ks, i - ks };
        pair->plain = plain_key(s[ks], i - ks, classes);
        *at         = pair_value(s, i + 1, len, true, &pair->val, &pair->esc);
        if (skipped && pair->val.s[-1] == '"' &&
            (pair->val.s + pair->val.len == s + len ||
             (*at < len && s[*at] != ' ' && s[*at] != '\t')))
            *skipped = true;
        return true;
    }
    return false;
}

static inline void lift_logfmt_pairs(arena *scratch, parsed_line *out, const json_parse_config *cfg,
                                     const char *s, size_t len, bool *skipped, bool *text)
{
    logfmt_pair pair;
    for (size_t i = 0; next_pair(s, len, &i, &pair, skipped, text);) {
        unescape_pair(scratch, &pair);
        add_field_bit(scratch, out, cfg, pair.key.s, pair.key.len, pair.plain,
                      pair.val.s, pair.val.len, key_bloom_bit(pair.key.s, pair.key.len));
    }
}

static void lift_logfmt(arena *scratch, parsed_line *out, const json_parse_config *cfg,
                        const char *s, size_t len)
{
    lift_logfmt_pairs(scratch, out, cfg, s, len, nullptr, nullptr);
}

static bool lift_only_pairs(arena *scratch, parsed_line *out, const json_parse_config *cfg,
                            const char *s, size_t len)
{
    bool text = false;
    lift_logfmt_pairs(scratch, out, cfg, s, len, nullptr, &text);
    return !text;
}

[[gnu::noinline]] static bool text_outside(const char *s, size_t len)
{
    bool        text = false;
    bool        more = true;
    logfmt_pair pair;
    for (size_t i = 0; more && !text;)
        more = next_pair(s, len, &i, &pair, nullptr, &text);
    return text;
}

static size_t without_cr(const char *line, size_t len)
{
    return len && line[len - 1] == '\r' ? len - 1 : len;
}

static size_t first_line(const char *line, size_t len)
{
    const char *nl = mem_find(line, '\n', len);
    return nl ? without_cr(line, (size_t)(nl - line)) : len;
}

// Only the first line supplies fields. Keep the rest verbatim, borrowing the
// original bytes when the parsed message runs right up to the line ending.
static void append_detail(arena *scratch, parsed_line *out, const char *line, size_t head, size_t len)
{
    size_t n = len - head;
    out->lift_incomplete = true;
    if (out->msg + out->msg_len == line + head) {
        out->msg_len += n;
        return;
    }
    char *msg = arena_alloc(scratch, out->msg_len + n);
    if (!msg) {
        out->msg     = line;
        out->msg_len = len;
        return;
    }
    memcpy(msg, out->msg, out->msg_len);
    memcpy(msg + out->msg_len, line + head, n);
    out->msg      = msg;
    out->msg_len += n;
}

[[gnu::noinline]] static void lift_replaced(arena *scratch, parsed_line *out,
                                            const json_parse_config *cfg, token key, token val)
{
    add_field_bit(scratch, out, cfg, key.s, key.len, record_name_is_plain(key.s, key.len), val.s,
                  val.len, key_bloom_bit(key.s, key.len));
}

// Specialize the same streaming role assignment for both the native scanner
// and maps already decoded by a pattern. No second scan or pair array.
[[gnu::always_inline]] static inline bool project_pairs(
    arena *scratch, const json_parse_config *cfg, const char *line, size_t len, parsed_line *out,
    const logfmt_pair *scanned, const log_field *fields, bool plain, size_t count)
{
    size_t pairs = 0;
    size_t end   = scanned || fields ? len : without_cr(line, len);

    const char *msg     = nullptr;
    size_t      msg_len = 0;
    token    msg_key  = { 0 };
    token    sev_key  = { 0 }, sev_val = { 0 };
    uint32_t ts_rank  = UINT32_MAX;
    uint32_t sev_rank = UINT32_MAX;
    uint32_t msg_rank = UINT32_MAX;

    bool skipped = false;
    for (size_t i = 0;;) {
        logfmt_pair pair;
        if (fields) {
            if (pairs == count)
                break;
            const log_field *f = &fields[pairs];
            if (!f->key_len || f->key_len > PARSE_MAX_KEY_BYTES) {
                skipped = true;
                pairs++;
                continue;
            }
            pair = (logfmt_pair){
                .key = { f->key, f->key_len },
                .val = { f->val, f->val_len },
                .plain = plain || record_name_is_plain(f->key, f->key_len)
            };
        } else if (scanned) {
            if (pairs == count)
                break;
            pair = scanned[pairs];
        } else if (!next_pair(line, end, &i, &pair, &skipped, nullptr))
            break;
        unescape_pair(scratch, &pair);
        token k = pair.key, v = pair.val;
        pairs++;
        uint64_t bit = key_bloom_bit(k.s, k.len);
        // Most proxy fields have no role. Even a Bloom hit often has the
        // wrong length (e.g. response_code and severity share a slot).
        const parse_role_slot *slot = &cfg->role_slot[__builtin_ctzll(bit)];
        uint32_t rank[] = { UINT32_MAX, UINT32_MAX, UINT32_MAX, UINT32_MAX };
        if (cfg->indexed && slot->count != PARSE_SLOT_WALK) {
            for (uint8_t r = 0; r < slot->count; r++)
                if (slot->len[r] == k.len && mem_eq(slot->name[r], k.s, k.len))
                    rank[slot->role[r]] = slot->rank[r];
        } else {
            rank[PARSE_ROLE_TIME] =
                parse_key_rank(cfg->time_keys, cfg->time_key_count, k.s, k.len);
            rank[PARSE_ROLE_SEVERITY] =
                parse_key_rank(cfg->severity_keys, cfg->severity_key_count, k.s, k.len);
            rank[PARSE_ROLE_MESSAGE] =
                parse_key_rank(cfg->message_keys, cfg->message_key_count, k.s, k.len);
        }

        if ((rank[PARSE_ROLE_MESSAGE] & rank[PARSE_ROLE_TIME] & rank[PARSE_ROLE_SEVERITY]) ==
            UINT32_MAX)
            goto lift;
        uint32_t tr = rank[PARSE_ROLE_TIME];
        if (tr < ts_rank) {
            uint64_t ns;
            uint8_t  digits;
            if (parse_ts_from_text(v.s, v.len, &ns, &digits) && ns != 0) {
                if (ts_rank != UINT32_MAX)
                    lift_replaced(scratch, out, cfg, (token){ out->ts_key, out->ts_key_len },
                                  (token){ out->ts_val, out->ts_val_len });
                ts_rank         = tr;
                out->ts_ns      = ns;
                out->ts_digits  = digits;
                out->has_ts     = true;
                out->ts_key     = k.s;
                out->ts_key_len = (uint32_t)k.len;
                out->ts_val     = v.s;
                out->ts_val_len = (uint32_t)v.len;
                continue;
            }
        }
        uint32_t sr = rank[PARSE_ROLE_SEVERITY];
        if (sr < sev_rank) {
            log_severity sev;
            if (parse_level(k.s, k.len, v.s, v.len, &sev)) {
                if (sev_rank != UINT32_MAX)
                    lift_replaced(scratch, out, cfg, sev_key, sev_val);
                sev_rank      = sr;
                sev_key       = k;
                sev_val       = v;
                out->severity = sev;
                continue;
            }
        }
        uint32_t mr = rank[PARSE_ROLE_MESSAGE];
        if (mr < msg_rank) {
            if (msg_rank != UINT32_MAX)
                lift_replaced(scratch, out, cfg, msg_key, (token){ msg, msg_len });
            msg_rank = mr;
            msg_key  = k;
            msg      = v.s;
            msg_len  = v.len;
            continue;
        }

    lift:
        // Native logfmt has always exposed long keys. Retain the raw body
        // too, since destinations with a shorter name limit may clip them.
        skipped |= k.len > PARSE_MAX_KEY_BYTES;
        lift_field(scratch, out, cfg, k.s, k.len, pair.plain, v.s, v.len, bit);
    }

    if (pairs == 0)
        return false;

    out->lift_incomplete |= skipped;
    if (skipped && (fields || text_outside(line, len)))
        msg = nullptr;
    if (!msg)
        out->layout = RECORD_KEYS_LOGFMT;
    return accept(out, out->severity, msg ? msg : line, msg ? msg_len : len);
}

static bool parse_pairs(arena *scratch, const json_parse_config *cfg, const char *line,
                        size_t len, parsed_line *out, const logfmt_pair *scanned, size_t count)
{
    return project_pairs(scratch, cfg, line, len, out, scanned, nullptr, false, count);
}

bool text_project_logfmt(arena *scratch, const json_parse_config *cfg, const char *line,
                         size_t head, size_t len, parsed_line *out, const log_field *fields,
                         bool plain, size_t count)
{
    if (!count || !project_pairs(scratch, cfg, line, head, out, nullptr, fields, plain, count))
        return false;
    // An unquoted message in the original view can already include the CR
    // that precedes the first continuation. Append only the remaining LF.
    if (head < len && line[head] == '\r' && out->msg + out->msg_len == line + head + 1)
        head++;
    if (head < len)
        append_detail(scratch, out, line, head, len);
    return true;
}

static bool logfmt_event(arena *scratch, const json_parse_config *cfg, const char *line,
                         size_t len, parsed_line *out, bool probe)
{
    // Both scanners consume one trailing CR themselves. Pass the same
    // physical line as the single-line path, even for a joined record.
    const char *nl = mem_find(line, '\n', len);
    size_t head = nl ? (size_t)(nl - line) : len;
    bool ok = probe ? text_probe_logfmt_single(scratch, cfg, line, head, out)
                    : parse_pairs(scratch, cfg, line, head, out, nullptr, 0);
    if (!ok)
        return false;
    if (nl) {
        // The raw fallback already includes the CR. A selected message
        // needs the complete original separator appended to it.
        if (out->msg + out->msg_len != nl)
            head = without_cr(line, head);
        out->layout_id = 0; // The scan covered only the header.
        append_detail(scratch, out, line, head, len);
    }
    return true;
}

static bool parse_logfmt_line(arena *scratch, const json_parse_config *cfg, const char *line,
                              size_t len, parsed_line *out)
{
    return logfmt_event(scratch, cfg, line, len, out, false);
}

static bool looks_like_pairs(const char *s, size_t len, bool *multiword)
{
    bool        seen = false, skipped = false;
    logfmt_pair pair;
    for (size_t i = 0; next_pair(s, len, &i, &pair, &skipped, nullptr);) {
        if (skipped || (i < len && s[i] != ' '))
            return false;
        if (pair.val.s[-1] == '"' && mem_find(pair.val.s, ' ', pair.val.len))
            *multiword = true;
        seen = true;
    }
    return seen && !skipped;
}

static inline void own_time(parsed_line *out, const char *s, size_t len, uint64_t ns)
{
    out->ts_ns     = ns;
    out->ts_digits = rfc3339_digits(s, len);
    out->has_ts    = true;
}

static bool parse_istio_line(arena *scratch, const json_parse_config *cfg, const char *line,
                             size_t len, parsed_line *out)
{
    if (len == 0 || !is_digit(line[0]))
        return false;
    const char *t1 = mem_find(line, '\t', len < 40 ? len : 40);
    if (!t1)
        return false;

    size_t   ts_len = (size_t)(t1 - line);
    uint64_t ts_ns  = 0;
    if (!rfc3339_parse(line, ts_len, &ts_ns))
        return false;

    const char *rest     = t1 + 1;
    size_t      rest_len = first_line(rest, len - ts_len - 1);
    size_t      head     = ts_len + 1 + rest_len;
    bool final_cr = head == len && rest_len && rest[rest_len - 1] == '\r';
    if (final_cr)
        rest_len--;

    const char *t2 = mem_find(rest, '\t', rest_len);
    if (!t2)
        return false;

    own_time(out, line, ts_len, ts_ns);

    size_t       lvl_len = (size_t)(t2 - rest);
    log_severity sev;
    if (log_severity_parse(rest, lvl_len, &sev))
        out->severity = sev;

    const char *body     = t2 + 1;
    size_t      body_len = rest_len - lvl_len - 1;

    if (body_len && body[body_len - 1] == '\t')
        body_len--;
    const char *end   = body + body_len;
    const char *first = mem_find(body, '\t', body_len);
    if (first) {
        const char *last = first;
        for (;;) {
            const char *next = mem_find(last + 1, '\t', (size_t)(end - (last + 1)));
            if (!next)
                break;
            last = next;
        }
        size_t tag_len = (size_t)(end - (last + 1));
        bool multiword = false;
        bool tags = looks_like_pairs(last + 1, tag_len, &multiword);
        if (tags) {
            // Explicit tags precede the implicit scope for duplicates and limits.
            lift_logfmt(scratch, out, cfg, last + 1, tag_len);
            // A quoted phrase may also be part of the message. Keep it
            // intact when the tags could not be represented in full.
            if (!multiword || !out->lift_incomplete)
                end = last;
        }
        if (!tags || first < last) {
            add_named(scratch, out, cfg, "scope", body, (size_t)(first - body));
            body = first + 1;
        }
    }
    out->msg     = body;
    out->msg_len = (size_t)(end - body);
    if (head < len)
        append_detail(scratch, out, line, head, len);
    else if (final_cr && out->msg + out->msg_len == rest + rest_len)
        out->msg_len++;
    out->matched = true;
    return true;
}

static bool go_std_clock(const char *s, size_t n)
{
    return (n == 8 || (n >= 10 && n <= 15 && s[8] == '.' && skip_digits(s, 9, n) == n)) &&
           shaped(s, "NN:NN:NN");
}

static bool go_std_caller(arena *scratch, parsed_line *out, const json_parse_config *cfg,
                          const char *line, size_t at, size_t end)
{
    const char *s = line + at;
    size_t      n = end - at;
    if (n > 1 && s[n - 1] == ':')
        n--;
    if (n < 6)
        return false;
    size_t i = n;
    while (i > 0 && is_digit(s[i - 1]))
        i--;
    if (i == n || i < 5 || s[i - 1] != ':' || memcmp(s + i - 4, ".go:", 4) != 0)
        return false;
    add_named(scratch, out, cfg, "caller", s, n);
    return true;
}

static bool go_std_level(const char *s, size_t n, log_severity *sev)
{
    if (n == 0 || !is_alpha(s[0]))
        return false;
    bool colon = s[n - 1] == ':';
    if (colon)
        n--;
    if (!colon)
        for (size_t i = 0; i < n; i++)
            if (s[i] >= 'a' && s[i] <= 'z')
                return false;
    return n > 0 && log_severity_parse(s, n, sev);
}

static bool parse_go_std_line(arena *scratch, const json_parse_config *cfg, const char *line,
                              size_t len, parsed_line *out)
{
    size_t d = skip_byte(line, 0, len, ' ');
    if (len - d < 11 || !is_digit(line[d]) || line[d + 4] != '/')
        return false;
    size_t de = find_byte(line, d, len, ' ');
    size_t c  = skip_byte(line, de, len, ' ');
    size_t ce = find_byte(line, c, len, ' ');
    if (de - d != 10 || !shaped(line + d, "NNNN/NN/NN") || !go_std_clock(line + c, ce - c))
        return false;

    size_t at = skip_byte(line, ce, len, ' ');
    if (at < len && line[at] == '[')
        return false;

    size_t full = len;
    len = at + first_line(line + at, len - at);
    if (len == full)
        len = at + without_cr(line + at, len - at);
    size_t end = find_byte(line, at, len, ' ');
    if (go_std_caller(scratch, out, cfg, line, at, end)) {
        at  = skip_byte(line, end, len, ' ');
        end = find_byte(line, at, len, ' ');
    }
    log_severity sev;
    if (go_std_level(line + at, end - at, &sev)) {
        out->severity = sev;
        at            = skip_byte(line, end, len, ' ');
        end = find_byte(line, at, len, ' ');
        if (go_std_caller(scratch, out, cfg, line, at, end))
            at = skip_byte(line, end, len, ' ');
    }

    lift_logfmt(scratch, out, cfg, line + at, len - at);
    return accept(out, out->severity, line + at, full - at);
}

static constexpr int ENVOY_MAX_TOKENS = 32;

// Some access logs escape quotes, others write raw strings. Prefer the
// escaped interpretation if it ends on a field boundary. Otherwise a final
// backslash can be literal, just before the delimiter of the next field.
static size_t access_quoted(const char *line, size_t i, size_t len, token *out)
{
    bool esc;
    size_t next = pair_value(line, i, len, false, out, &esc);
    if (esc && (out->s + out->len == line + len || (next < len && line[next] != ' '))) {
        size_t close = find_byte(line, i + 1, len, '"');
        if (close < len && (close + 1 == len || line[close + 1] == ' ')) {
            out->len = close - i - 1;
            return close + 1;
        }
    }
    return next;
}

typedef struct {
    const char *name;
    uint8_t     len;
} envoy_field;

#define EF(s) { s, sizeof(s) - 1 }
#define EF_SKIP { nullptr, 0 }

static const envoy_field ENVOY_REQUEST_FIELDS[] = { EF("method"), EF("path"), EF("protocol") };

static const envoy_field ENVOY_FIELDS_VANILLA[] = {
    EF_SKIP,
    EF_SKIP,
    EF("response_code"),  EF("response_flags"),
    EF("bytes_received"), EF("bytes_sent"), EF("duration"),
    EF_SKIP,
    EF_SKIP,
    EF("user_agent"),
    EF_SKIP,
    EF("authority"),      EF("upstream_host"),
};

static const envoy_field ENVOY_FIELDS[] = {
    EF_SKIP,
    EF_SKIP,
    EF("response_code"),  EF("response_flags"), EF("response_code_details"),
    EF_SKIP,
    EF_SKIP,
    EF("bytes_received"), EF("bytes_sent"),    EF("duration"),
    EF_SKIP,
    EF_SKIP,
    EF("user_agent"),
    EF_SKIP,
    EF("authority"),      EF("upstream_host"), EF("upstream_cluster"),
};

#undef EF
#undef EF_SKIP

static_assert(_Countof(ENVOY_FIELDS_VANILLA) <= _Countof(ENVOY_FIELDS));
// Exclude the timestamp and request, which occupy the first two slots.
static constexpr size_t ENVOY_FIELD_LIMIT =
    _Countof(ENVOY_REQUEST_FIELDS) + _Countof(ENVOY_FIELDS) - 2;
static_assert(ENVOY_FIELD_LIMIT <= PARSE_MAX_FIELDS);

static uint32_t tokenize(const char *line, size_t len, token *out, uint32_t cap, bool *unfinished)
{
    *unfinished = false;
    uint32_t n = 0;
    for (size_t i = 0; i < len && n < cap;) {
        while (i < len && line[i] == ' ')
            i++;
        if (i >= len)
            break;

        if (line[i] == '"') {
            i = access_quoted(line, i, len, &out[n]);
            if (out[n].s + out[n].len == line + len) {
                *unfinished = true;
                break;
            }
            n++;
            continue;
        }
        if (line[i] == '[') {
            size_t start = ++i;
            const char *q = mem_find(line + i, ']', len - i);
            if (!q) {
                *unfinished = true;
                break;
            }
            i = (size_t)(q - line);
            out[n++] = (token){ line + start, i - start };
            i++;
            continue;
        }

        // Past the last named field a non-placeholder only marks
        // the projection incomplete. Keep the entire raw message.
        if (n >= _Countof(ENVOY_FIELDS) && line[i] != '-') {
            *unfinished = true;
            break;
        }
        size_t start = i;
        i = pair_stop(line, i, len, ' ', ' ');
        out[n].s   = line + start;
        out[n].len = i - start;
        n++;
    }
    return n;
}

static inline void add_envoy_field(arena *scratch, parsed_line *out, const json_parse_config *cfg,
                                   envoy_field field, token value, bool direct)
{
    uint64_t bit = key_bloom_bit(field.name, field.len);
    if (direct)
        put_field(out, field.name, field.len, true, value.s, value.len, bit);
    else
        add_field_bit(scratch, out, cfg, field.name, field.len, true, value.s, value.len, bit);
}

static const char *past_bracket(token t, const char *end)
{
    const char *m = t.s + t.len;
    if (m < end && *m == ']')
        m++;
    if (m < end && *m == ' ')
        m++;
    return m;
}

static bool envoy_request_head(const token *tok, uint32_t n)
{
    return n >= 3 && tok[1].s[-1] == '"' && tok[2].len &&
           skip_digits(tok[2].s, 0, tok[2].len) == tok[2].len;
}

bool text_envoy_access(const char *line, size_t len)
{
    // Keep the cheap gate in sync with rfc3339_parse's date separators.
    if (len < 27 || line[0] != '[' || ((line[11] | 0x20) != 't' && line[11] != ' '))
        return false;
    token    tok[3];
    uint32_t n = tokenize(line, without_cr(line, len), tok, _Countof(tok), &(bool){0});
    uint64_t ts;
    return envoy_request_head(tok, n) && rfc3339_parse(tok[0].s, tok[0].len, &ts);
}

static bool parse_envoy_line(arena *scratch, const json_parse_config *cfg, const char *line,
                             size_t len, parsed_line *out)
{
    if (len == 0 || line[0] != '[')
        return false;

    // The token count selects the vanilla or Istio access layout. A joined
    // frame belongs to the message and must not change that choice.
    token    tok[ENVOY_MAX_TOKENS];
    size_t   head = first_line(line, len);
    // first_line already removes the CR of a CRLF before joined details.
    size_t   end_head = head < len ? head : without_cr(line, head);
    bool     unfinished;
    uint32_t n = tokenize(line, end_head, tok, ENVOY_MAX_TOKENS, &unfinished);
    if (n == 0 || (n < 2 && !unfinished && head == len))
        return false;

    const char *end = line + len;

    uint64_t ts_ns  = 0;
    bool     has_ts = rfc3339_parse(tok[0].s, tok[0].len, &ts_ns);

    log_severity sev;
    if (n >= 4 && tok[1].s[-1] == '[' && tok[2].s[-1] == '[' && tok[3].s[-1] == '[' &&
        tok[1].len && skip_digits(tok[1].s, 0, tok[1].len) == tok[1].len &&
        log_severity_parse(tok[2].s, tok[2].len, &sev)) {
        const char *m = past_bracket(tok[3], end);
        add_named(scratch, out, cfg, "component", tok[3].s, tok[3].len);
        if (has_ts)
            own_time(out, tok[0].s, tok[0].len, ts_ns);
        return accept(out, sev, m, (size_t)(end - m));
    }

    if (!has_ts) {
        if (tok[0].len == 0 || !is_alpha(tok[0].s[0]) ||
            !log_severity_parse(tok[0].s, tok[0].len, &sev))
            return false;
        const char *m = past_bracket(tok[0], end);
        return accept(out, sev, m, (size_t)(end - m));
    }

    if (!envoy_request_head(tok, n))
        return false;
    own_time(out, tok[0].s, tok[0].len, ts_ns);

    // Both tables contain only distinct plain names. When the entire
    // header fits, no value needs clipping or duplicate checks.
    bool direct = !out->field_count && cfg->lift_fields && cfg->max_field_bytes >= end_head &&
                  cfg->max_fields >= ENVOY_FIELD_LIMIT;
    if (direct) {
        out->keys_plain = true;
        out->key_bloom = 0;
    }
    const envoy_field *rf = ENVOY_REQUEST_FIELDS;
    token              m, path, proto;
    if (request_parts(tok[1].s, tok[1].len, &m, &path, &proto)) {
        if (!is_dash(m.s, m.len))
            add_envoy_field(scratch, out, cfg, rf[0], m, direct);
        if (!is_dash(path.s, path.len))
            add_envoy_field(scratch, out, cfg, rf[1], path, direct);
        if (proto.s && !is_dash(proto.s, proto.len))
            add_envoy_field(scratch, out, cfg, rf[2], proto, direct);
    } else if (tok[1].len && !is_dash(tok[1].s, tok[1].len)) {
        out->lift_incomplete = true;
    }

    bool istio = n + unfinished >= 16;
    const envoy_field *table = istio ? ENVOY_FIELDS : ENVOY_FIELDS_VANILLA;
    uint32_t table_len = istio ? (uint32_t)_Countof(ENVOY_FIELDS)
                               : (uint32_t)_Countof(ENVOY_FIELDS_VANILLA);
    out->lift_incomplete |= unfinished || n == ENVOY_MAX_TOKENS || head < len;
    for (uint32_t i = 2; i < n; i++) {
        if (!tok[i].len || is_dash(tok[i].s, tok[i].len))
            continue;
        if (i >= table_len || !table[i].name) {
            out->lift_incomplete = true;
            continue;
        }
        add_envoy_field(scratch, out, cfg, table[i], tok[i], direct);
    }

    sev = tok[2].len == 3 ? http_status_severity(tok[2].s[0]) : LOG_SEV_UNKNOWN;
    return accept(out, sev ? sev : out->severity, line, len);
}

static int64_t ngx_days_from_civil(int y, int m, int d)
{
    y -= m <= 2;
    int      era = (y >= 0 ? y : y - 399) / 400;
    unsigned yoe = (unsigned)(y - era * 400);
    unsigned doy = (unsigned)((153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1);
    unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return (int64_t)era * 146097 + (int64_t)doe - 719468;
}

static bool ngx_access_time(const char *s, size_t len, uint64_t *out_ns)
{
    if (len != 26 || !shaped(s, "NN/MMM/NNNN:NN:NN:NN MNNNN") || (s[21] != '+' && s[21] != '-'))
        return false;
    int day = two(s), mon = text_month(s + 3), year = two(s + 7) * 100 + two(s + 9);
    int oh = two(s + 22), om = two(s + 24);
    if (!mon || day < 1 || day > days_in_month(year, mon) || !clock_ok(s + 12) || oh > 23 ||
        om > 59)
        return false;
    int ss = two(s + 18);
    if (ss == 60)
        ss = 59;
    int64_t off = (int64_t)oh * 3600 + (int64_t)om * 60;
    if (s[21] == '-')
        off = -off;

    int64_t secs = ngx_days_from_civil(year, mon, day) * 86400 + two(s + 12) * 3600 +
                   two(s + 15) * 60 + ss - off;
    if (secs < 0 || (uint64_t)secs > UINT64_MAX / 1000000000ull)
        return false;
    *out_ns = (uint64_t)secs * 1000000000ull;
    return true;
}

static bool ngx_quoted(const char *line, size_t len, size_t *i, token *out)
{
    if (*i >= len || line[*i] != '"')
        return false;
    token value;
    size_t next = access_quoted(line, *i, len, &value);
    if (value.s + value.len == line + len || (next < len && line[next] != ' '))
        return false;
    *out = value;
    *i   = next;
    return true;
}

static bool parse_nginx_access(arena *scratch, const json_parse_config *cfg, const char *line,
                               size_t len, parsed_line *out)
{
    const char *sp = mem_find(line, ' ', len < 256 ? len : 256);
    if (!sp || sp == line)
        return false;
    size_t addr_len = (size_t)(sp - line);
    if (addr_len + 3 >= len || memcmp(sp, " - ", 3) != 0)
        return false;
    size_t full = len;
    size_t head = out ? first_line(line, len) : len;
    len = head < full ? head : without_cr(line, head);
    if (addr_len + 3 >= len)
        return false;
    size_t user = addr_len + 3;
    size_t i    = find_byte(line, user, len, ' ');
    if (i >= len || i == user)
        return false;
    size_t user_len = i - user;
    i++;

    if (i >= len || line[i] != '[')
        return false;
    const char *close = mem_find(line + i, ']', len - i);
    if (!close)
        return false;
    uint64_t ts_ns;
    if (!ngx_access_time(line + i + 1, (size_t)(close - (line + i + 1)), &ts_ns))
        return false;
    i = (size_t)(close - line) + 1;
    if (i >= len || line[i] != ' ')
        return false;
    i++;

    token req;
    if (!ngx_quoted(line, len, &i, &req) || i >= len || line[i] != ' ')
        return false;
    size_t st     = ++i;
    i             = skip_digits(line, i, len);
    size_t st_len = i - st;
    if (st_len != 3 || i >= len || line[i] != ' ')
        return false;
    size_t by = ++i;
    i = i < len && line[i] == '-' ? i + 1 : skip_digits(line, i, len);
    size_t by_len = i - by;
    if (!by_len || (i < len && line[i] != ' '))
        return false;
    if (!out)
        return true;

    token ref = { nullptr, 0 }, ua = { nullptr, 0 };
    if (i < len) {
        i++;
        if (ngx_quoted(line, len, &i, &ref) && i < len) {
            i++;
            (void)ngx_quoted(line, len, &i, &ua);
        }
    }

    if (i < len && ua.s) {
        size_t rc     = i + 1;
        size_t t      = skip_digits(line, rc, len);
        size_t rc_len = t - rc;
        token  router = { nullptr, 0 }, svc = { nullptr, 0 };
        bool   ok     = rc_len > 0 && t < len && line[t] == ' ';
        if (ok) {
            t++;
            ok = ngx_quoted(line, len, &t, &router);
        }
        if (ok && t < len && line[t] == ' ') {
            t++;
            if (t < len && line[t] == '"') {
                ok = ngx_quoted(line, len, &t, &svc);
            } else {
                svc.s   = line + t;
                t       = find_byte(line, t, len, ' ');
                svc.len = (size_t)(line + t - svc.s);
                ok      = svc.len != 0;
            }
        } else {
            ok = false;
        }
        size_t dur = 0, dur_len = 0;
        if (ok && t < len && line[t] == ' ') {
            dur     = t + 1;
            t       = skip_digits(line, dur, len);
            dur_len = t - dur;
            ok      = dur_len > 0 && t + 2 == len && line[t] == 'm' && line[t + 1] == 's';
        } else {
            ok = false;
        }
        if (ok) {
            add_named(scratch, out, cfg, "request_count", line + rc, rc_len);
            if (!is_dash(router.s, router.len))
                add_named(scratch, out, cfg, "router", router.s, router.len);
            if (!is_dash(svc.s, svc.len))
                add_named(scratch, out, cfg, "service_url", svc.s, svc.len);
            add_named(scratch, out, cfg, "duration_ms", line + dur, dur_len);
            i = len;
        }
    }

    out->lift_incomplete |= i < len || head < full;
    out->ts_ns  = ts_ns;
    out->has_ts = true;
    add_named(scratch, out, cfg, "remote_addr", line, addr_len);
    if (!is_dash(line + user, user_len))
        add_named(scratch, out, cfg, "user", line + user, user_len);

    token m, path, proto;
    if (request_parts(req.s, req.len, &m, &path, &proto)) {
        add_named(scratch, out, cfg, "method", m.s, m.len);
        if (proto.s)
            add_named(scratch, out, cfg, "protocol", proto.s, proto.len);
        add_named(scratch, out, cfg, "path", path.s, path.len);
    } else if (req.len && !is_dash(req.s, req.len))
        out->lift_incomplete = true;
    add_named(scratch, out, cfg, "response_code", line + st, st_len);
    if (!is_dash(line + by, by_len))
        add_named(scratch, out, cfg, "bytes", line + by, by_len);
    if (ref.len && !is_dash(ref.s, ref.len))
        add_named(scratch, out, cfg, "referer", ref.s, ref.len);
    if (ua.len && !is_dash(ua.s, ua.len))
        add_named(scratch, out, cfg, "user_agent", ua.s, ua.len);

    log_severity sev = http_status_severity(line[st]);
    return accept(out, sev ? sev : out->severity, line, full);
}

bool text_nginx_access(const char *line, size_t len)
{
    // Validate through the status and byte count without lifting any fields.
    return len >= 40 && line[0] != '\t' && line[0] != ' ' &&
           parse_nginx_access(nullptr, nullptr, line, len, nullptr);
}

static const char *ngx_client(const char *s, size_t len)
{
    static const char CLIENT[] = ", client: ";
    for (size_t i = 0; len - i >= sizeof(CLIENT) - 1; i++) {
        const char *comma = mem_find(s + i, ',', len - i - (sizeof(CLIENT) - 2));
        if (!comma || memcmp(comma, CLIENT, sizeof(CLIENT) - 1) == 0)
            return comma;
        i = (size_t)(comma - s);
    }
    return nullptr;
}

static bool parse_nginx_error(arena *scratch, const json_parse_config *cfg, const char *line,
                              size_t len, parsed_line *out)
{
    if (len < 22 || !shaped(line, "NNNN/NN/NN NN:NN:NN ["))
        return false;
    const char *close = mem_find(line + 20, ']', len - 20);
    if (!close)
        return false;

    static const level_word LEVELS[] = {
        LW("debug", LOG_SEV_DEBUG), LW("info", LOG_SEV_INFO),   LW("notice", LOG_SEV_NOTICE),
        LW("warn", LOG_SEV_WARN),   LW("error", LOG_SEV_ERROR), LW("crit", LOG_SEV_FATAL),
        LW("alert", LOG_SEV_FATAL), LW("emerg", LOG_SEV_FATAL),
    };
    const level_word *lvl = LEVEL_IN(LEVELS, line + 21, (size_t)(close - line) - 21, 0);
    if (!lvl)
        return false;

    size_t i = (size_t)(close - line) + 1;
    if (i >= len || line[i] != ' ')
        return false;
    size_t pid = ++i;
    while (i < len && line[i] != ':' && line[i] != ' ' && line[i] != '\n')
        i++;
    if (i == pid || i >= len || line[i] != ':' || !mem_find(line + pid, '#', i - pid))
        return false;
    i++;
    if (i < len && line[i] == ' ')
        i++;

    static const struct {
        const char *name;
        size_t      len;
    } TAIL[] = { { "client", 6 },   { "server", 6 }, { "request", 7 },
                 { "upstream", 8 }, { "host", 4 },   { "referrer", 8 } };
    const char *ctx  = ngx_client(line + i, len - i);
    size_t      full = len;
    if (ctx) {
        size_t head = i + first_line(line + i, len - i);
        len = head < full ? head : without_cr(line, head);
        if (ctx >= line + len || ngx_client(ctx + 1, (size_t)(line + len - ctx - 1)))
            ctx = nullptr;
    }
    size_t next = 0;
    for (size_t at = ctx ? (size_t)(ctx - line) : len; at + 3 < len; at++) {
        if (line[at] != ',' || line[at + 1] != ' ')
            continue;
        for (size_t k = next; k < _Countof(TAIL); k++) {
            size_t klen = TAIL[k].len;
            if (line[at + 2] != TAIL[k].name[0])
                continue;
            if (at + klen + 4 >= len || memcmp(line + at + 2, TAIL[k].name, klen) != 0 ||
                line[at + 2 + klen] != ':' || line[at + 3 + klen] != ' ')
                continue;
            size_t vs = at + 4 + klen;
            size_t ve = vs;
            if (line[vs] == '"') {
                // NGINX writes raw %V values into its error context. A
                // backslash can be the last byte before the closing quote.
                vs++;
                ve = find_byte(line, vs, len, '"');
                while (ve < len && ve + 1 != len &&
                       (len - ve < 3 || line[ve + 1] != ',' || line[ve + 2] != ' '))
                    ve = find_byte(line, ve + 1, len, '"');
                at = ve;
                if (ve == len) {
                    out->lift_incomplete = true;
                    break;
                }
            } else {
                ve = find_byte(line, ve, len, ',');
                at = ve - 1;
            }
            if (ve > vs)
                add_field(scratch, out, cfg, TAIL[k].name, klen, line + vs, ve - vs);
            next = k + 1;
            break;
        }
    }
    return accept(out, lvl->sev, line + i, full - i);
}

static bool parse_nginx_line(arena *scratch, const json_parse_config *cfg, const char *line,
                             size_t len, parsed_line *out)
{
    if (len > 4 && line[4] == '/')
        return parse_nginx_error(scratch, cfg, line, len, out);
    return parse_nginx_access(scratch, cfg, line, len, out);
}

// Compare cached timestamps and keys. Two overlapping words cover the
// common widths without a loop or a call to memcmp.
[[gnu::always_inline]] static inline bool cached_equal(const char *a, const char *b, size_t n)
{
    if (n >= 8 && n <= 16)
        return load_u64(a) == load_u64(b) && load_u64(a + n - 8) == load_u64(b + n - 8);
    if (n > 16 && n <= 32)
        return memcmp(a, b, 16) == 0 && memcmp(a + n - 16, b + n - 16, 16) == 0;
    return mem_eq(a, b, n);
}

static size_t spring_timestamp(const char *line, size_t len, uint64_t *ts_ns, bool *zoned)
{
    static char     last[48];
    static size_t   width;
    static uint64_t ns;
    if (width && len > width && line[width] == ' ' && cached_equal(line, last, width)) {
        *ts_ns = ns;
        return width;
    }
    const char *sp = mem_find(line, ' ', LA_MIN(len, sizeof(last)));
    if (!sp)
        return 0;
    size_t ts_len = (size_t)(sp - line);
    if (rfc3339_parse(line, ts_len, ts_ns)) {
        memcpy(last, line, ts_len);
        width = ts_len;
        ns    = *ts_ns;
        return width;
    }
    if (ts_len != 10)
        return 0;
    const char *sp2 = mem_find(sp + 1, ' ', len - ts_len - 1);
    if (!sp2)
        return 0;
    size_t full = (size_t)(sp2 - line);
    char   stamp[sizeof(last)];
    if (full + 1 >= sizeof(stamp))
        return 0;
    memcpy(stamp, line, full);
    stamp[full] = 'Z';
    uint64_t ignored;
    *zoned = false;
    return rfc3339_parse(stamp, full + 1, &ignored) ? full : 0;
}

static bool parse_spring_line(arena *scratch, const json_parse_config *cfg, const char *line,
                              size_t len, parsed_line *out)
{
    if (len == 0 || !is_digit(line[0]))
        return false;
    bool     zoned  = true;
    uint64_t ts_ns  = 0;
    size_t   ts_len = spring_timestamp(line, len, &ts_ns, &zoned);
    if (!ts_len)
        return false;
    // spring_timestamp verifies the first space. Match the usual
    // right-aligned level and its delimiter together when possible.
    size_t i = ts_len + 1;
    log_severity sev;
    if (len - i >= 6 && !memcmp(line + i, " INFO ", 6)) {
        sev = LOG_SEV_INFO;
        i += 6;
    } else if (len - i >= 6 && !memcmp(line + i, " WARN ", 6)) {
        sev = LOG_SEV_WARN;
        i += 6;
    } else if (len - i >= 6 && !memcmp(line + i, "ERROR ", 6)) {
        sev = LOG_SEV_ERROR;
        i += 6;
    } else {
        size_t lvl = skip_byte(line, i, len, ' ');
        i = lvl;
        while (i < len && line[i] >= 'A' && line[i] <= 'Z')
            i++;
        if (i == lvl || i == len || line[i] != ' ' ||
            !log_severity_parse(line + lvl, i - lvl, &sev))
            return false;
    }
    static struct {
        char    text[32];
        uint8_t len, pid_len, app, app_len, misses;
    } prefix;
    token braced[2];
    uint32_t nb = 0;
    i = skip_byte(line, i, len, ' ');
    size_t pid = i, pid_end;
    bool cached = prefix.len && len - i >= prefix.len &&
                  cached_equal(line + i, prefix.text, prefix.len);
    if (cached) {
        pid_end = pid + prefix.pid_len;
        braced[nb++] = (token){ line + pid + prefix.app, prefix.app_len };
        i += prefix.len;
    } else if (len - i >= 5 && is_digit(line[i]) && !memcmp(line + i + 1, " ---", 4)) {
        pid_end = i + 1;
        i += 5;
    } else {
        pid_end = skip_digits(line, i, len);
        if (pid_end == pid || pid_end == len || line[pid_end] != ' ')
            return false;
        i = skip_byte(line, pid_end + 1, len, ' ');
        if (len - i < 3 || memcmp(line + i, "---", 3) != 0)
            return false;
        i += 3;
    }

    while (nb < 2) {
        size_t at = skip_byte(line, i, len, ' ');
        if (at >= len || line[at] != '[')
            break;
        size_t close_at = pair_stop(line, at + 1, len, ']', '\n');
        if (close_at == len || line[close_at] != ']')
            return false;
        const char *close = line + close_at;
        const char *b     = line + at + 1;
        size_t      n = (size_t)(close - b);
        while (n && *b == ' ') {
            b++;
            n--;
        }
        while (n && b[n - 1] == ' ')
            n--;
        braced[nb].s   = b;
        braced[nb].len = n;
        nb++;
        i = (size_t)(close - line) + 1;
        if (nb == 1 && i - pid <= sizeof(prefix.text) &&
            (!prefix.len || ++prefix.misses == 16)) {
            prefix.misses = 0;
            prefix.len = (uint8_t)(i - pid);
            prefix.pid_len = (uint8_t)(pid_end - pid);
            prefix.app = (uint8_t)(b - (line + pid));
            prefix.app_len = (uint8_t)n;
            mem_copy(prefix.text, line + pid, prefix.len);
        }
    }
    if (nb == 0)
        return false;

    static struct {
        char    text[64];
        uint8_t len, start, width, misses;
    } column;
    size_t logger, logger_end;
    if (cached && column.len && len - i >= column.len &&
        !memcmp(line + i, column.text, 32) &&
        !memcmp(line + i + column.len - 32, column.text + column.len - 32, 32)) {
        logger = i + column.start;
        logger_end = logger + column.width;
        i += column.len;
    } else {
        size_t start = i;
        logger = skip_byte(line, i, len, ' ');
        i = pair_stop(line, logger, len, ' ', '\n');
        if (i == logger || i == len || line[i] != ' ')
            return false;
        logger_end = i;
        i = swar_skip_byte(line, i, len, ' ');
        if (i >= len || line[i] != ':')
            return false;
        i++;
        if (cached && i - start >= 32 && i - start <= sizeof(column.text) &&
            (!column.len || ++column.misses == 16)) {
            column.misses = 0;
            column.len = (uint8_t)(i - start);
            column.start = (uint8_t)(logger - start);
            column.width = (uint8_t)(logger_end - logger);
            memcpy(column.text, line + start, column.len);
        }
    }
    if (i < len && line[i] == ' ')
        i++;

    const log_field fields[] = {
        { "pid", 3, line + pid, (uint32_t)(pid_end - pid) },
        { "application", 11, braced[0].s, (uint32_t)braced[0].len },
        { "thread", 6, braced[nb - 1].s, (uint32_t)braced[nb - 1].len },
        { "logger", 6, line + logger, (uint32_t)(logger_end - logger) },
    };
    if (!cfg->lift_fields) {
        out->lift_incomplete = true;
    } else if (nb == 2 && !out->field_count && cfg->max_fields >= _Countof(fields) &&
               fields[0].val_len <= cfg->max_field_bytes && fields[1].val_len <= cfg->max_field_bytes &&
               fields[2].val_len <= cfg->max_field_bytes && fields[3].val_len <= cfg->max_field_bytes) {
        memcpy(out->fields, fields, sizeof(fields));
        out->layout = RECORD_KEYS_SPRING;
        out->field_count = _Countof(fields);
        out->keys_plain = true;
        out->key_bloom = 0;
        for (size_t j = 0; j < _Countof(fields); j++)
            out->key_bloom |= key_bloom_bit(fields[j].key, fields[j].key_len);
    } else {
        for (size_t j = 0; j < _Countof(fields); j++) {
            if (j == 1 && nb == 1)
                continue;
            const log_field *f = &fields[j];
            add_field_bit(scratch, out, cfg, f->key, f->key_len, true, f->val, f->val_len,
                          key_bloom_bit(f->key, f->key_len));
        }
    }
    if (zoned)
        own_time(out, line, ts_len, ts_ns);
    return accept(out, sev, line + i, len - i);
}

static const level_word VARNISH_LEVELS[] = {
    LW("Debug", LOG_SEV_DEBUG), LW("Info", LOG_SEV_INFO),     LW("Warning", LOG_SEV_WARN),
    LW("Error", LOG_SEV_ERROR), LW("Security", LOG_SEV_WARN), LW("Cli", LOG_SEV_INFO),
};

static bool varnish_level(const char *s, size_t len, log_severity *sev, size_t *skip)
{
    const level_word *w = LEVEL_IN(VARNISH_LEVELS, s, len, ':');
    if (!w || (len > w->len + 1u && s[w->len + 1] != ' '))
        return false;
    *sev  = w->sev;
    *skip = len > w->len + 1u ? w->len + 2u : w->len + 1u;
    return true;
}

static bool parse_varnish_line(arena *scratch, const json_parse_config *cfg, const char *line,
                               size_t len, parsed_line *out)
{
    (void)scratch;
    (void)cfg;

    log_severity sev;
    size_t       skip;
    if (!varnish_level(line, len, &sev, &skip))
        return false;

    const char *msg     = line + skip;
    size_t      msg_len = len - skip;

    if (msg_len > 7 && memcmp(msg, "Child (", 7) == 0) {
        for (size_t i = 7; i + 7 < msg_len; i++) {
            log_severity inner;
            size_t       inner_skip;
            if (memcmp(msg + i, ") said ", 7) == 0) {
                if (varnish_level(msg + i + 7, msg_len - i - 7, &inner, &inner_skip))
                    sev = inner;
                break;
            }
        }
    }
    return accept(out, sev, msg, msg_len);
}

static const level_word NEXT_GLYPHS[] = {
    LW("\xe2\x9c\x93", LOG_SEV_INFO),
    LW("\xe2\x96\xb2", LOG_SEV_INFO),
    LW("\xe2\x9a\xa0", LOG_SEV_WARN),
    LW("\xe2\xa8\xaf", LOG_SEV_ERROR),
    LW("\xe2\x9c\x97", LOG_SEV_ERROR),
    LW("\xe2\x97\x8b", LOG_SEV_DEBUG),
};

static bool parse_nextjs_line(arena *scratch, const json_parse_config *cfg, const char *line,
                              size_t len, parsed_line *out)
{
    (void)scratch;
    (void)cfg;

    size_t i = skip_byte(line, 0, len, ' ');
    for (size_t k = 0; k < _Countof(NEXT_GLYPHS); k++) {
        size_t gl = NEXT_GLYPHS[k].len;
        if (i + gl >= len || memcmp(line + i, NEXT_GLYPHS[k].name, gl) != 0)
            continue;
        size_t m = i + gl;
        if (m + 3 <= len && memcmp(line + m, "\xef\xb8\x8f", 3) == 0)
            m += 3;
        if (m >= len || line[m] != ' ')
            return false;
        return accept(out, NEXT_GLYPHS[k].sev, line + m + 1, len - m - 1);
    }
    return line_error_led(line, len) && accept(out, LOG_SEV_ERROR, line, len);
}

static bool caller_shaped(const char *s, size_t n)
{
    const char *colon = nullptr;
    for (size_t k = 0; k < n; k++)
        if (s[k] == ':')
            colon = s + k;
    if (!colon || colon == s || colon == s + n - 1)
        return false;
    if (!mem_find(s, '/', (size_t)(colon - s)) && !mem_find(s, '.', (size_t)(colon - s)))
        return false;
    return skip_digits(s, (size_t)(colon - s) + 1, n) == n;
}

static const char *strip_from_escape(arena *scratch, const char *s, size_t *len, const char *esc)
{
    char *dst = arena_alloc(scratch, *len);
    if (!dst)
        return nullptr;
    size_t o = (size_t)(esc - s);
    memcpy(dst, s, o);
    for (size_t i = o; i < *len;) {
        // Copy uninterrupted runs without testing each byte again.
        if (*len - i >= 8 && !swar_has_byte(load_u64(s + i), 0x1b)) {
            const char *next = mem_find(s + i + 8, 0x1b, *len - i - 8);
            size_t n = next ? (size_t)(next - (s + i)) : *len - i;
            mem_copy(dst + o, s + i, n);
            o += n;
            i += n;
            continue;
        }
        // Consume neighbouring escapes in one pass. A sequence may
        // finish beyond this block, but never beyond the input.
        size_t stop = i + LA_MIN(*len - i, 16u);
        do {
            if (s[i] == 0x1b && i + 1 < *len && s[i + 1] == '[') {
                i += 2;
                // A truncated colour sequence must not eat the next line.
                while (i < *len && s[i] >= 0x20 && s[i] <= 0x3f)
                    i++;
                if (i < *len && s[i] >= 0x40 && s[i] <= 0x7e)
                    i++;
                continue;
            }
            dst[o++] = s[i++];
        } while (i < stop);
    }
    *len = o;
    return dst;
}

const char *text_strip_ansi(arena *scratch, const char *s, size_t *len)
{
    const char *esc = mem_find(s, 0x1b, *len);
    return esc ? strip_from_escape(scratch, s, len, esc) : s;
}

static bool parse_zerolog_line(arena *scratch, const json_parse_config *cfg, const char *line,
                               size_t len, parsed_line *out)
{
    if (len == 0 || (line[0] != 0x1b && !is_digit(line[0])))
        return false;
    // Strip colours from the entire record, but lift only header fields.
    line = text_strip_ansi(scratch, line, &len);
    if (!line)
        return false;
    size_t head = first_line(line, len);
    size_t full = len;
    // Keep a standalone CR in the message, outside any trailing field value.
    len = head == full ? without_cr(line, head) : head;

    const char *sp = mem_find(line, ' ', len < 48 ? len : 48);
    if (!sp)
        return false;
    uint64_t ts_ns;
    if (!rfc3339_parse(line, (size_t)(sp - line), &ts_ns))
        return false;

    size_t i = (size_t)(sp - line) + 1;
    if (i + 3 > len)
        return false;
    static const level_word LVL[] = {
        LW("TRC", LOG_SEV_TRACE), LW("DBG", LOG_SEV_DEBUG), LW("INF", LOG_SEV_INFO),
        LW("WRN", LOG_SEV_WARN),  LW("ERR", LOG_SEV_ERROR), LW("FTL", LOG_SEV_FATAL),
        LW("PNC", LOG_SEV_FATAL),
    };
    const level_word *lvl = LEVEL_IN(LVL, line + i, 3, 0);
    if (!lvl || (i + 3 < len && line[i + 3] != ' '))
        return false;
    i = skip_byte(line, i + 3, len, ' ');

    size_t tok = find_byte(line, i, len, ' ');
    if (tok + 2 < len && line[tok + 1] == '>' && line[tok + 2] == ' ' &&
        caller_shaped(line + i, tok - i)) {
        add_named(scratch, out, cfg, "caller", line + i, tok - i);
        i = tok + 3;
    }

    size_t run = len;
    for (size_t at = skip_byte(line, i, len, ' '); at < len; at = skip_byte(line, at, len, ' ')) {
        size_t key = at;
        while (at < len && key_char(line[at]))
            at++;
        if (at > key && at < len && line[at] == '=') {
            token v;
            bool  esc;
            at = pair_value(line, at + 1, len, false, &v, &esc);
            if (run == len)
                run = key;
        } else {
            at  = find_byte(line, at, len, ' ');
            run = len;
        }
    }

    size_t msg_end = head;
    if (run < len && lift_only_pairs(scratch, out, cfg, line + run, len - run))
        msg_end = run;
    while (msg_end > i && line[msg_end - 1] == ' ')
        msg_end--;

    own_time(out, line, (size_t)(sp - line), ts_ns);
    accept(out, lvl->sev, line + i, msg_end - i);
    if (head < full)
        append_detail(scratch, out, line, head, full);
    return true;
}

static bool node_nest(arena *scratch, const json_parse_config *cfg, const char *line, size_t len,
                      parsed_line *out)
{
    static const level_word LEVELS[] = {
        LW("LOG", LOG_SEV_INFO),    LW("ERROR", LOG_SEV_ERROR),   LW("WARN", LOG_SEV_WARN),
        LW("DEBUG", LOG_SEV_DEBUG), LW("VERBOSE", LOG_SEV_TRACE), LW("FATAL", LOG_SEV_FATAL),
    };
    if (len < 24 || memcmp(line, "[Nest] ", 7) != 0)
        return false;
    size_t i = skip_digits(line, 7, len);
    if (i == 7)
        return false;
    i = skip_byte(line, i, len, ' ');
    if (i + 1 >= len || line[i] != '-' || line[i + 1] != ' ')
        return false;
    i += 2;
    for (int part = 0; part < 2; part++) {
        size_t d = i;
        i        = skip_digits(line, i, len);
        if (i == d || i - d > 2 || i >= len || (line[i] != '/' && line[i] != '.'))
            return false;
        i++;
    }
    size_t y = i;
    i        = skip_digits(line, i, len);
    if (i - y != 4 || i + 2 >= len || line[i] != ',' || line[i + 1] != ' ')
        return false;
    i += 2;
    for (int part = 0; part < 3; part++) {
        size_t d = i;
        i        = skip_digits(line, i, len);
        if (i == d || i - d > 2 || i >= len || (part < 2 && line[i] != ':'))
            return false;
        if (part < 2)
            i++;
    }
    if (i + 3 < len && line[i] == '\xe2' && line[i + 1] == '\x80' && line[i + 2] == '\xaf')
        i += 3;
    if (i + 2 < len && (line[i + 1] == 'A' || line[i + 1] == 'P') && line[i + 2] == 'M' &&
        line[i] == ' ')
        i += 3;
    else if (i + 2 < len && (line[i] == 'A' || line[i] == 'P') && line[i + 1] == 'M')
        i += 2;
    if (i >= len || line[i] != ' ')
        return false;
    i = skip_byte(line, i, len, ' ');

    const level_word *lvl = LEVEL_IN(LEVELS, line + i, len - i, ' ');
    if (!lvl)
        lvl = LEVEL_IN(LEVELS, line + i, len - i, 0);
    if (!lvl)
        return false;
    i = skip_byte(line, i + lvl->len, len, ' ');

    if (i < len && line[i] == '[') {
        const char *close = mem_find(line + i, ']', len - i);
        if (close) {
            add_named(scratch, out, cfg, "context", line + i + 1,
                      (size_t)(close - (line + i + 1)));
            i = (size_t)(close - line) + 1;
            if (i < len && line[i] == ' ')
                i++;
        }
    }

    size_t end = len;
    if (end > i + 4 && line[end - 2] == 'm' && line[end - 1] == 's') {
        size_t d = end - 2;
        while (d > i && is_digit(line[d - 1]))
            d--;
        if (d > i + 1 && d < end - 2 && line[d - 1] == '+' && line[d - 2] == ' ') {
            add_named(scratch, out, cfg, "diff_ms", line + d, end - 2 - d);
            end = d - 2;
        }
    }
    return accept(out, lvl->sev, line + i, end - i);
}

static bool node_pino_pretty(arena *scratch, const json_parse_config *cfg, const char *line,
                             size_t len, parsed_line *out)
{
    if (len < 20 || line[0] != '[')
        return false;
    const char *close = mem_find(line + 1, ']', len < 40 ? len - 1 : 39);
    if (!close)
        return false;
    size_t clen   = (size_t)(close - (line + 1));
    size_t digits = 0;
    for (size_t k = 0; k < clen; k++) {
        char c = line[1 + k];
        if (is_digit(c))
            digits++;
        else if (c != ':' && c != '.' && c != '-' && c != '+' && c != ' ')
            return false;
    }
    if (digits < 9 || clen < 10)
        return false;
    size_t i = (size_t)(close - line) + 1;
    if (i >= len || line[i] != ' ')
        return false;
    i++;

    static const level_word LEVELS[] = {
        LW("TRACE", LOG_SEV_TRACE), LW("DEBUG", LOG_SEV_DEBUG), LW("INFO", LOG_SEV_INFO),
        LW("WARN", LOG_SEV_WARN),   LW("ERROR", LOG_SEV_ERROR), LW("FATAL", LOG_SEV_FATAL),
    };
    const level_word *lvl = LEVEL_IN(LEVELS, line + i, len - i, ' ');
    if (!lvl)
        return false;
    i += lvl->len + 1u;

    const char *proc     = nullptr;
    size_t      proc_len = 0;
    if (i < len && line[i] == '(') {
        const char *rparen = mem_find(line + i, ')', len - i);
        if (!rparen)
            return false;
        proc     = line + i + 1;
        proc_len = (size_t)(rparen - (line + i + 1));
        i        = (size_t)(rparen - line) + 1;
    }
    if (i + 1 < len && line[i] == ':' && line[i + 1] == ' ')
        i += 2;
    else if (i < len && line[i] == ':')
        i++;
    else
        return false;
    if (proc)
        add_named(scratch, out, cfg, "process", proc, proc_len);
    return accept(out, lvl->sev, line + i, len - i);
}

static bool node_morgan_dev(arena *scratch, const json_parse_config *cfg, const char *line,
                            size_t len, parsed_line *out)
{
    static const char *const METHODS[] = { "GET",    "HEAD",    "POST",  "PUT",   "DELETE",
                                           "PATCH",  "OPTIONS", "TRACE", "CONNECT" };
    if (len < 5 || line[1] < 'A' || line[1] > 'Z')
        return false;
    size_t i = 0, m = 0;
    bool   found = false;
    for (size_t t = 0; t < _Countof(METHODS) && !found; t++) {
        size_t ml = strlen(METHODS[t]);
        if (len > ml + 1 && memcmp(line, METHODS[t], ml) == 0 && line[ml] == ' ') {
            m     = ml;
            i     = ml + 1;
            found = true;
        }
    }
    if (!found)
        return false;

    size_t url     = i;
    i              = find_byte(line, i, len, ' ');
    size_t url_len = i - url;
    if (url_len == 0 || i >= len)
        return false;
    size_t st     = ++i;
    i             = skip_digits(line, i, len);
    size_t st_len = i - st;
    bool   no_status = false;
    if (st_len == 0 && i < len && line[i] == '-') {
        no_status = true;
        i++;
    } else if (st_len != 3) {
        return false;
    }
    if (i >= len || line[i] != ' ')
        return false;
    i++;
    size_t tm = i;
    while (i < len && (is_digit(line[i]) || line[i] == '.'))
        i++;
    size_t tm_len = i - tm;
    if (tm_len == 0 || i + 6 > len || memcmp(line + i, " ms - ", 6) != 0)
        return false;
    i += 6;
    if (i >= len)
        return false;
    size_t by = i;
    while (i < len && line[i] != ' ' && line[i] != '\n')
        i++;
    if (i != len && line[i] != '\n')
        return false;
    size_t bytes = without_cr(line + by, i - by);
    if (!bytes)
        return false;

    add_named(scratch, out, cfg, "method", line, m);
    add_named(scratch, out, cfg, "path", line + url, url_len);
    if (!no_status)
        add_named(scratch, out, cfg, "response_code", line + st, st_len);
    add_named(scratch, out, cfg, "duration_ms", line + tm, tm_len);
    if (!is_dash(line + by, bytes))
        add_named(scratch, out, cfg, "bytes", line + by, bytes);
    char c = line[st];
    return accept(out,
                  no_status || c < '4' ? LOG_SEV_INFO
                  : c == '4'           ? LOG_SEV_WARN
                                       : LOG_SEV_ERROR,
                  line, len);
}

static bool node_probe_plain(arena *scratch, const json_parse_config *cfg, const char *line,
                             size_t len, parsed_line *out)
{
    if (len == 0)
        return false;
    if (line[0] == '[')
        return node_nest(scratch, cfg, line, len, out) ||
               node_pino_pretty(scratch, cfg, line, len, out);
    if (line[0] >= 'A' && line[0] <= 'Z')
        return node_morgan_dev(scratch, cfg, line, len, out);
    return false;
}

static const char *node_plain(arena *scratch, const char *line, size_t *len)
{
    const char *esc = mem_find(line, 0x1b, LA_MIN(*len, 8u));
    if (!esc)
        return line;
    const char *plain = strip_from_escape(scratch, line, len, esc);
    return plain ? plain : line;
}

static bool parse_node_probe(arena *scratch, const json_parse_config *cfg, const char *line,
                             size_t len, parsed_line *out)
{
    line = node_plain(scratch, line, &len);
    return node_probe_plain(scratch, cfg, line, len, out);
}

static bool parse_node_line(arena *scratch, const json_parse_config *cfg, const char *line,
                            size_t len, parsed_line *out)
{
    line = node_plain(scratch, line, &len);
    if (node_probe_plain(scratch, cfg, line, len, out))
        return true;
    if (len == 0)
        return false;

    if (line[0] >= 'a' && line[0] <= 'z') {
        size_t i = 0;
        while (i < len && line[i] >= 'a' && line[i] <= 'z' && i < 8)
            i++;
        log_severity sev = LOG_SEV_INFO;
        bool         ok  = false;
        if (i + 1 < len && line[i] == ':' && line[i + 1] == ' ') {
            if (log_severity_parse(line, i, &sev)) {
                ok = true;
            } else if (i == 4 && memcmp(line, "http", 4) == 0) {
                sev = LOG_SEV_DEBUG;
                ok  = true;
            } else if (i == 5 && memcmp(line, "silly", 5) == 0) {
                sev = LOG_SEV_TRACE;
                ok  = true;
            }
        }
        if (ok) {
            i = skip_byte(line, i + 2, len, ' ');
            return accept(out, sev, line + i, len - i);
        }
    }
    if (is_digit(line[0])) {
        const char *sp = mem_find(line, ' ', len < 40 ? len : 40);
        uint64_t    ts_ns;
        if (sp && rfc3339_parse(line, (size_t)(sp - line), &ts_ns)) {
            size_t ns = (size_t)(sp - line) + 1;
            size_t i  = find_byte(line, ns, len, ' ');
            if (i > ns && i < len && mem_find(line + ns, ':', i - ns)) {
                add_named(scratch, out, cfg, "namespace", line + ns, i - ns);
                own_time(out, line, (size_t)(sp - line), ts_ns);
                return accept(out, LOG_SEV_DEBUG, line + i + 1, len - i - 1);
            }
        }
    }

    if (len > 8 && memcmp(line, "(node:", 6) == 0)
        return accept(out, LOG_SEV_WARN, line, len);
    return line_error_led(line, len) && accept(out, LOG_SEV_ERROR, line, len);
}

static bool haproxy_diag(arena *scratch, const json_parse_config *cfg, const char *line,
                         size_t len, parsed_line *out)
{
    (void)scratch;
    (void)cfg;
    static const level_word LABELS[] = {
        LW("ALERT", LOG_SEV_FATAL),
        LW("WARNING", LOG_SEV_WARN),
        LW("NOTICE", LOG_SEV_NOTICE),
        LW("DIAG", LOG_SEV_DEBUG),
    };
    if (len < 8 || line[0] != '[')
        return false;
    const level_word *lvl = LEVEL_IN(LABELS, line + 1, len - 1, ']');
    if (!lvl)
        return false;
    size_t i = skip_byte(line, lvl->len + 2u, len, ' ');
    if (i + 10 < len && is_digit(line[i])) {
        size_t d = skip_digits(line, i, len);
        if (d - i != 3 || d >= len || line[d] != '/')
            return false;
        size_t h = d + 1;
        d        = skip_digits(line, h, len);
        if (d - h != 6 || d >= len || line[d] != ' ')
            return false;
        i = d + 1;
    }
    if (i >= len || line[i] != '(')
        return false;
    size_t pid = ++i;
    i          = skip_digits(line, i, len);
    if (i == pid || i + 2 >= len || line[i] != ')')
        return false;
    i = skip_byte(line, i + 1, len, ' ');
    if (i >= len || line[i] != ':')
        return false;
    i++;
    if (i < len && line[i] == ' ')
        i++;
    return accept(out, lvl->sev, line + i, len - i);
}

static bool haproxy_clock(const char *s, size_t n)
{
    if (n != 24 || !shaped(s, "NN/MMM/NNNN:NN:NN:NN.NNN") || !clock_ok(s + 12))
        return false;
    int day = two(s), mon = text_month(s + 3), year = two(s + 7) * 100 + two(s + 9);
    return mon && day && day <= days_in_month(year, mon);
}

static bool haproxy_traffic(arena *scratch, const json_parse_config *cfg, const char *line,
                            size_t len, parsed_line *out)
{
    size_t i = 0;
    if (len > 10 && memcmp(line, "haproxy[", 8) == 0) {
        const char *close = mem_find(line + 8, ']', len - 8);
        if (!close || (size_t)(close - line) + 2 >= len || close[1] != ':' || close[2] != ' ')
            return false;
        i = (size_t)(close - line) + 3;
    }

    size_t client     = i;
    size_t cstop      = len - i > 64 ? i + 64 : len;
    i                 = find_byte(line, i, cstop, ' ');
    size_t client_len = i - client;
    if (client_len < 4 || len - i < 2 || line[i] != ' ' || line[i + 1] != '[' ||
        !mem_find(line + client, ':', client_len))
        return false;
    i++;
    const char *close = mem_find(line + i, ']', len - i);
    if (!close || !haproxy_clock(line + i + 1, (size_t)(close - (line + i + 1))))
        return false;
    size_t full = len;
    size_t head = out ? first_line(line, len) : len;
    len = head < full ? head : without_cr(line, head);
    i = (size_t)(close - line) + 1;
    if (i >= len || line[i] != ' ')
        return false;
    i++;

    size_t fe     = i;
    i             = find_byte(line, i, len, ' ');
    size_t fe_len = i - fe;
    if (fe_len == 0 || i >= len)
        return false;
    size_t be          = ++i;
    i                  = find_byte(line, i, len, ' ');
    size_t      be_len = i - be;
    const char *slash  = be_len ? mem_find(line + be, '/', be_len) : nullptr;
    if (!slash || i >= len)
        return false;
    i++;

    unsigned timers = 0;
    for (;;) {
        if (i < len && (line[i] == '-' || line[i] == '+'))
            i++;
        size_t start = i;
        i = skip_digits(line, i, len);
        if (i == start || i == len || ++timers > 5)
            return false;
        if (line[i] == ' ')
            break;
        if (line[i++] != '/')
            return false;
    }
    if (timers != 5 && timers != 3)
        return false;
    bool http = timers == 5;

    size_t st = 0;
    if (http) {
        st = ++i;
        if (i < len && line[i] == '-')
            i++;
        size_t start = i;
        i = skip_digits(line, i, len);
        if (i == start || i - st > 4 || i >= len || line[i] != ' ')
            return false;
    }

    // Validate the same prefix for joining and extraction. With logasap,
    // both the final timer and the byte count can carry a leading plus.
    size_t by = i + 1;
    size_t digits = by + (by < len && line[by] == '+');
    size_t end = skip_digits(line, digits, len);
    if (end == digits || (end < len && line[end] != ' '))
        return false;
    if (!out)
        return true;

    log_severity sev = LOG_SEV_INFO;
    if (http) {
        long status = line[st] == '-' ? -1 : 0;
        if (status == 0)
            for (size_t k = st; k < i; k++)
                status = status * 10 + (line[k] - '0');
        sev = status < 0 || status >= 500 ? LOG_SEV_ERROR
              : status >= 400            ? LOG_SEV_WARN
                                         : LOG_SEV_INFO;
        add_named(scratch, out, cfg, "response_code", line + st, i - st);
        i = end;
        add_named(scratch, out, cfg, "bytes", line + by, i - by);

        if (i + 2 < len && line[len - 1] == '"') {
            size_t open = 0;
            for (size_t q = i + 1; q + 1 < len; q++) {
                if (line[q] == '"' && line[q - 1] == ' ') {
                    open = q + 1;
                    break;
                }
            }
            token m, path, proto;
            if (open > i && open < len - 1 &&
                request_parts(line + open, len - 1 - open, &m, &path, &proto)) {
                bool methodish = m.len > 0 && m.len <= 16;
                for (size_t c = 0; methodish && c < m.len; c++)
                    methodish = m.s[c] >= 'A' && m.s[c] <= 'Z';
                if (methodish) {
                    add_named(scratch, out, cfg, "path", path.s, path.len);
                    if (proto.s)
                        add_named(scratch, out, cfg, "protocol", proto.s, proto.len);
                    add_named(scratch, out, cfg, "method", m.s, m.len);
                }
            }
        }
    }

    add_named(scratch, out, cfg, "frontend", line + fe, fe_len);
    add_named(scratch, out, cfg, "backend", line + be, (size_t)(slash - (line + be)));
    size_t sv     = (size_t)(slash - line) + 1;
    size_t sv_len = be + be_len - sv;
    if (sv_len)
        add_named(scratch, out, cfg, "server", line + sv, sv_len);
    // The client address, local clock and timers are only in the message.
    out->lift_incomplete = true;
    return accept(out, sev, line + client, full - client);
}

static inline bool haproxy_lead(const char *line, size_t len)
{
    if (is_digit(line[0]) || line[0] == 'h')
        return true;
    // An unprefixed IPv6 client can begin with :: or a hex letter.
    if (line[0] == ':')
        return len > 1 && line[1] == ':';
    for (size_t i = 0; i < len && i <= 4; i++) {
        if (line[i] == ':')
            return true;
        if (!is_digit(line[i]) && (unsigned)((line[i] | 0x20) - 'a') > 5)
            break;
    }
    return false;
}

bool text_haproxy_access(const char *line, size_t len)
{
    return len >= 40 && haproxy_lead(line, len) &&
           haproxy_traffic(nullptr, nullptr, line, len, nullptr);
}

static bool haproxy_controller(arena *scratch, const json_parse_config *cfg, const char *line,
                               size_t len, parsed_line *out)
{
    if (len < 26 || !shaped(line, "NNNN/NN/NN NN:NN:NN "))
        return false;
    static const level_word LEVELS[] = {
        LW("TRACE", LOG_SEV_TRACE),  LW("DEBUG", LOG_SEV_DEBUG), LW("INFO", LOG_SEV_INFO),
        LW("WARNING", LOG_SEV_WARN), LW("ERROR", LOG_SEV_ERROR), LW("PANIC", LOG_SEV_FATAL),
    };
    const level_word *lvl = LEVEL_IN(LEVELS, line + 20, len - 20, ' ');
    if (!lvl)
        return false;
    size_t i = skip_byte(line, 20u + lvl->len, len, ' ');

    size_t tok = pair_stop(line, i, len, ' ', '\n');
    if (tok > i && tok < len && line[tok] == ' ' && caller_shaped(line + i, tok - i)) {
        add_named(scratch, out, cfg, "caller", line + i, tok - i);
        i = skip_byte(line, tok, len, ' ');
    }
    return accept(out, lvl->sev, line + i, len - i);
}

static bool parse_haproxy_line(arena *scratch, const json_parse_config *cfg, const char *line,
                               size_t len, parsed_line *out)
{
    if (len == 0)
        return false;
    if (line[0] == '[')
        return haproxy_diag(scratch, cfg, line, len, out);
    if (is_digit(line[0]) && haproxy_controller(scratch, cfg, line, len, out))
        return true;
    return haproxy_lead(line, len) && haproxy_traffic(scratch, cfg, line, len, out);
}

static bool parse_nats_line(arena *scratch, const json_parse_config *cfg, const char *line,
                            size_t len, parsed_line *out)
{
    (void)scratch;
    (void)cfg;
    if (len < 16 || line[0] != '[')
        return false;
    size_t i = skip_digits(line, 1, len);
    if (i == 1 || i + 1 >= len || line[i] != ']' || line[i + 1] != ' ')
        return false;
    i += 2;

    if (i + 26 > len || !shaped(line + i, "NNNN/NN/NN NN:NN:NN.NNNNNN"))
        return false;
    int mon = two(line + i + 5), day = two(line + i + 8);
    if (mon < 1 || mon > 12 || day < 1 || day > 31 || !clock_ok(line + i + 11))
        return false;
    i += 26;

    if (i + 6 > len || line[i] != ' ' || line[i + 1] != '[' || line[i + 5] != ']')
        return false;
    static const level_word TAGS[] = {
        LW("TRC", LOG_SEV_TRACE), LW("DBG", LOG_SEV_DEBUG), LW("INF", LOG_SEV_INFO),
        LW("WRN", LOG_SEV_WARN),  LW("ERR", LOG_SEV_ERROR), LW("FTL", LOG_SEV_FATAL),
    };
    const level_word *lvl = LEVEL_IN(TAGS, line + i + 2, 3, 0);
    if (!lvl)
        return false;
    i += 6;
    if (i < len && line[i] == ' ')
        i++;
    return accept(out, lvl->sev, line + i, len - i);
}

static bool parse_redis_line(arena *scratch, const json_parse_config *cfg, const char *line,
                             size_t len, parsed_line *out)
{
    (void)scratch;
    (void)cfg;
    size_t i = skip_digits(line, 0, len);
    if (i == 0 || i > 12 || i + 2 >= len || line[i] != ':')
        return false;
    char role = line[i + 1];
    if ((role != 'M' && role != 'S' && role != 'C' && role != 'X') || line[i + 2] != ' ')
        return false;
    i += 3;

    size_t d = i;
    i        = skip_digits(line, i, len);
    if (i == d || i - d > 2 || i >= len || line[i] != ' ')
        return false;
    int day = i - d == 2 ? two(line + d) : line[d] - '0';
    if (day < 1 || day > 31)
        return false;
    i++;
    if (i + 4 > len || !text_month(line + i) || line[i + 3] != ' ')
        return false;
    i += 4;

    if (i + 20 > len || !shaped(line + i, "NNNN NN:NN:NN.NNN ") || !clock_ok(line + i + 5))
        return false;
    i += 18;

    log_severity sev;
    switch (line[i]) {
    case '.':
    case '-': sev = LOG_SEV_DEBUG; break;
    case '*': sev = LOG_SEV_NOTICE; break;
    case '#': sev = LOG_SEV_WARN; break;
    default: return false;
    }
    i++;
    if (i >= len || line[i] != ' ')
        return false;
    i++;
    return accept(out, sev, line + i, len - i);
}

static bool klog_header(const char *line, size_t len, log_severity *sev, token *caller,
                        size_t *payload)
{
    if (len < 30)
        return false;
    switch (line[0]) {
    case 'I': *sev = LOG_SEV_INFO; break;
    case 'W': *sev = LOG_SEV_WARN; break;
    case 'E': *sev = LOG_SEV_ERROR; break;
    case 'F': *sev = LOG_SEV_FATAL; break;
    default: return false;
    }
    if (!shaped(line + 1, "NNNN NN:NN:NN.NNNNNN "))
        return false;
    int mon = two(line + 1), day = two(line + 3);
    if (mon < 1 || mon > 12 || day < 1 || day > 31 || !clock_ok(line + 6))
        return false;

    size_t i   = skip_byte(line, 21, len, ' ');
    size_t pid_end = skip_digits(line, i, len);
    bool has_pid = pid_end > i && pid_end < len && line[pid_end] == ' ';
    if (has_pid)
        i = pid_end + 1;
    size_t file  = i;
    size_t colon = file;
    while (i < len && line[i] != ']' && line[i] != ' ' && line[i] != '\n') {
        if (line[i] == ':')
            colon = i;
        i++;
    }
    if (colon == file || i >= len || line[i] != ']')
        return false;
    // Some writers omit the PID. Require a file and line number in its place.
    if (!has_pid && (colon + 1 == i || skip_digits(line, colon + 1, i) != i ||
                     !mem_find(line + file, '.', colon - file)))
        return false;
    *caller = (token){ line + file, i - file };
    i++;
    if (i < len && line[i] == ' ')
        i++;
    *payload = i;
    return true;
}

bool text_klog_header(const char *line, size_t len)
{
    log_severity sev;
    token        caller;
    size_t       at;
    return klog_header(line, len, &sev, &caller, &at);
}

static void keep_payload(parsed_line *out, const char *p, size_t n)
{
    out->lift_incomplete = true;
    out->msg     = p;
    out->msg_len = n;
}

static bool klog_quoted_pairs(arena *scratch, parsed_line *out, const json_parse_config *cfg,
                              const char *s, size_t at, size_t n)
{
    const char *msg     = nullptr;
    size_t      msg_len = 0;

    for (size_t i = at; i < n && s[i] == '"'; i = skip_byte(s, at, n, ' ')) {
        size_t ks   = i + 1;
        i           = find_byte(s, ks, n, '"');
        size_t klen = i - ks;
        if (i + 1 >= n || klen == 0 || s[i + 1] != '=')
            break;
        token v;
        bool  esc;
        at = pair_value(s, i + 2, n, false, &v, &esc);
        if (esc) {
            const char *u = logfmt_unescape(scratch, v.s, &v.len);
            if (u)
                v.s = u;
        }
        if (klen == 3 && memcmp(s + ks, "msg", 3) == 0 && !msg) {
            msg     = v.s;
            msg_len = v.len;
        } else {
            add_field(scratch, out, cfg, s + ks, klen, v.s, v.len);
        }
    }

    out->msg     = msg ? msg : s;
    out->msg_len = msg ? msg_len : n;
    if (!lift_only_pairs(scratch, out, cfg, s + at, n - at))
        keep_payload(out, s, n);
    return msg != nullptr;
}

// A klog value written as < followed by tabbed lines ends at a space and >.
// Only consume the block when the field can carry the whole value.
static bool klog_block(arena *scratch, parsed_line *out, const json_parse_config *cfg,
                       const char *p, size_t head, size_t start, size_t len, size_t *tail)
{
    if (!out->field_count)
        return false;
    log_field *f = &out->fields[out->field_count - 1];
    if (f->val != p + head - 1 || f->val_len != 1)
        return false;

    size_t i = start, n = 0, lines = 0;
    while (i < len && p[i] == '\t') {
        size_t e = find_byte(p, i, len, '\n');
        if (e == len)
            return false;
        // Each line loses its leading tab and keeps a newline except the last.
        n += without_cr(p, e) - i;
        lines++;
        i = e + 1;
    }
    if (i == start || i + 2 > len || p[i] != ' ' || p[i + 1] != '>' ||
        (i + 2 < len && p[i + 2] != ' ' && p[i + 2] != '\r' && p[i + 2] != '\n') ||
        n - 1 > cfg->max_field_bytes)
        return false;

    if (lines == 1) {
        f->val = p + start + 1;
    } else {
        char *value = arena_alloc(scratch, n);
        if (!value)
            return false;
        size_t used = 0;
        for (size_t j = start; j < i;) {
            size_t e = find_byte(p, j, i, '\n');
            size_t k = without_cr(p, e) - (j + 1);
            if (j != start)
                value[used++] = '\n';
            memcpy(value + used, p + j + 1, k);
            used += k;
            j = e + 1;
        }
        f->val = value;
    }
    f->val_len = (uint32_t)(n - 1);
    *tail = i + 2;
    return true;
}

static bool klog_opener(const char *p, size_t n)
{
    return n >= 2 && p[n - 2] == '=' && p[n - 1] == '<';
}

static void klog_detail(arena *scratch, parsed_line *out, const json_parse_config *cfg,
                        const char *p, size_t head, size_t start, size_t len)
{
    if (!klog_opener(p, head)) {
        append_detail(scratch, out, p, head, len);
        return;
    }

    // Each closing line may continue with ordinary fields and another opener.
    size_t end = without_cr(p, len);
    for (;;) {
        size_t tail;
        if (!klog_block(scratch, out, cfg, p, head, start, end, &tail)) {
            // Avoid reporting the opening delimiter alone as the field's value.
            if (out->field_count && out->fields[out->field_count - 1].val == p + head - 1)
                out->field_count--;
            break;
        }
        size_t e = find_byte(p, tail, end, '\n');
        head = without_cr(p, e);
        if (tail < head)
            lift_logfmt_pairs(scratch, out, cfg, p + tail, head - tail, &out->lift_incomplete,
                              nullptr);
        if (!klog_opener(p, head)) {
            if (e == end && !out->lift_incomplete)
                return;
            break;
        }
        start = e + 1;
    }

    // Keep the entire payload if a limit, malformed block or unparsed tail
    // prevented the fields from representing all of it.
    keep_payload(out, p, len);
}

static bool parse_klog_line(arena *scratch, const json_parse_config *cfg, const char *line,
                            size_t len, parsed_line *out)
{
    log_severity sev;
    token        caller;
    size_t       at;
    if (!klog_header(line, len, &sev, &caller, &at))
        return false;

    const char *p  = line + at;
    const char *nl = mem_find(p, '\n', len - at);
    size_t      n  = without_cr(p, nl ? (size_t)(nl - p) : len - at);

    if (n && p[0] == '"') {
        token  q;
        bool   esc;
        size_t e      = pair_value(p, 0, n, false, &q, &esc);
        bool   closed = q.len + 1 < n;
        if (closed && e < n && p[e] == '=') {
            klog_quoted_pairs(scratch, out, cfg, p, 0, n);
        } else if (closed) {
            if (esc) {
                const char *u = logfmt_unescape(scratch, q.s, &q.len);
                if (u)
                    q.s = u;
            }
            out->msg     = q.s;
            out->msg_len = q.len;
            if (!lift_only_pairs(scratch, out, cfg, p + e, n - e))
                keep_payload(out, p, n);
        } else {
            out->msg     = p;
            out->msg_len = n;
        }
    } else {
        size_t pre = find_byte(p, 0, n, ' ');
        if (pre && pre + 2 < n && p[pre + 1] == '"' && !mem_find(p, '=', pre)) {
            add_named(scratch, out, cfg, "logger", p, pre);
            if (!klog_quoted_pairs(scratch, out, cfg, p, pre + 1, n))
                out->field_count = 0;
        } else {
            out->msg     = p;
            out->msg_len = n;
        }
    }

    if (nl || klog_opener(p, n))
        klog_detail(scratch, out, cfg, p, n, nl ? (size_t)(nl - p) + 1 : n, len - at);
    else if (out->msg == p)
        out->msg_len = len - at; // Preserve a trailing CR in the raw payload.
    add_named(scratch, out, cfg, "caller", caller.s, caller.len);
    out->severity = sev;
    out->matched  = true;
    return true;
}

static const level_word PG_TAGS[] = {
    LW("LOG", LOG_SEV_INFO),         LW("ERROR", LOG_SEV_ERROR),
    LW("DETAIL", LOG_SEV_UNKNOWN),   LW("STATEMENT", LOG_SEV_UNKNOWN),
    LW("FATAL", LOG_SEV_FATAL),      LW("WARNING", LOG_SEV_WARN),
    LW("HINT", LOG_SEV_UNKNOWN),     LW("CONTEXT", LOG_SEV_UNKNOWN),
    LW("DEBUG", LOG_SEV_DEBUG),      LW("NOTICE", LOG_SEV_NOTICE),
    LW("INFO", LOG_SEV_INFO),        LW("PANIC", LOG_SEV_FATAL),
    LW("QUERY", LOG_SEV_UNKNOWN),    LW("LOCATION", LOG_SEV_UNKNOWN),
    LW("BACKTRACE", LOG_SEV_UNKNOWN),
};

typedef struct {
    size_t       prefix;
    size_t       tag;
    size_t       tag_len;
    size_t       msg;
    log_severity sev;
    bool         has_ts;
    uint8_t      ts_digits;
    uint64_t     ts_ns;
} pg_head;

static constexpr size_t PG_PREFIX_MAX = 384;
static constexpr size_t PG_CLOCK_END  = sizeof("NNNN-NN-NN NN:NN:NN") - 1;
static constexpr size_t PG_HEAD_MIN   = 26;
static constexpr size_t PG_STAMP_MAX  = PG_CLOCK_END + sizeof(".123456789 +01:00") - 1;
static constexpr size_t PG_HEAD_MAX   = PG_STAMP_MAX + PG_PREFIX_MAX + 12;

static bool pg_stamp(const char *line, size_t len, size_t *end, pg_head *h)
{
    if (len < PG_HEAD_MIN || line[10] != ' ' || !shaped(line, "NNNN-NN-NN NN:NN:NN"))
        return false;
    int year = two(line) * 100 + two(line + 2), mon = two(line + 5), day = two(line + 8);
    if (mon < 1 || mon > 12 || day < 1 || day > days_in_month(year, mon) || !clock_ok(line + 11))
        return false;
    int hh = two(line + 11), mi = two(line + 14), ss = two(line + 17);
    if (ss == 60)
        ss = 59;

    size_t   i    = PG_CLOCK_END;
    uint32_t frac = 0;
    h->ts_digits  = 0;
    if (line[i] == '.') {
        static const uint32_t SCALE[9] = { 100000000u, 10000000u, 1000000u, 100000u, 10000u,
                                           1000u,      100u,      10u,      1u };
        size_t d = ++i;
        while (i < len && i - d < 9 && is_digit(line[i])) {
            frac += (uint32_t)(line[i] - '0') * SCALE[i - d];
            i++;
        }
        if (i == d)
            return false;
        h->ts_digits = (uint8_t)(i - d);
    }
    size_t clock_end = i;

    int     offset   = 0;
    bool    believed = false;
    size_t  zone_end = clock_end;
    if (i + 1 < len && line[i] == ' ') {
        size_t j = i + 1;
        if (line[j] == '+' || line[j] == '-') {
            int    oh = 0, om = 0;
            size_t d  = j + 1;
            if (d + 2 <= len && two_digits(line + d, &oh)) {
                d += 2;
                size_t with = d;
                if (d + 3 <= len && line[d] == ':' && two_digits(line + d + 1, &om))
                    with = d + 3;
                else if (d + 2 <= len && two_digits(line + d, &om))
                    with = d + 2;
                if (with != d && om <= 59 &&
                    (with == len || line[with] == ' ' || line[with] == ':'))
                    d = with;
                else
                    om = 0;
                if (oh <= 23) {
                    zone_end = d;
                    offset   = (line[j] == '-' ? -1 : 1) * (oh * 3600 + om * 60);
                    believed = true;
                }
            }
        } else {
            size_t d = j;
            while (d < len && d - j < 6 && line[d] >= 'A' && line[d] <= 'Z')
                d++;
            if (d > j) {
                zone_end = d;
                size_t n = d - j;
                believed = (n == 3 && (memcmp(line + j, "UTC", 3) == 0 ||
                                       memcmp(line + j, "GMT", 3) == 0)) ||
                           (n == 1 && line[j] == 'Z');
            }
        }
        if (zone_end != clock_end && zone_end < len && line[zone_end] != ' ' &&
            line[zone_end] != ':') {
            zone_end = clock_end;
            believed = false;
        }
    }

    if (believed) {
        int64_t wall =
            ngx_days_from_civil(year, mon, day) * 86400 + hh * 3600 + mi * 60 + ss - offset;
        if (wall < 0 || wall > 18446744073LL || (wall == 18446744073LL && frac > 709551615u))
            return false;
        h->ts_ns = (uint64_t)wall * 1000000000ull + frac;
    } else {
        h->ts_ns = 0;
    }
    h->has_ts = believed;
    *end      = zone_end;
    return true;
}

static size_t pg_tag_end(const char *line, size_t i, size_t stop)
{
    for (; i < stop; i++) {
        const char *colon = mem_find(line + i, ':', stop - i);
        if (!colon)
            return stop;
        i = (size_t)(colon - line);
        if (colon[1] == ' ' && colon[2] == ' ')
            return i;
    }
    return stop;
}

static bool pg_head_parse(const char *line, size_t len, pg_head *h)
{
    if (len < PG_HEAD_MIN || line[4] != '-' || line[10] != ' ')
        return false;
    size_t stop = len - 2 < PG_HEAD_MAX ? len - 2 : PG_HEAD_MAX;
    size_t at   = pg_tag_end(line, PG_CLOCK_END, stop);
    size_t from;
    if (at == stop || !pg_stamp(line, len, &from, h))
        return false;
    h->prefix = from;

    if (stop > from + PG_PREFIX_MAX + 12)
        stop = from + PG_PREFIX_MAX + 12;
    for (; at < stop; at = pg_tag_end(line, at + 1, stop)) {
        size_t w = at;
        while (w > from && line[w - 1] >= 'A' && line[w - 1] <= 'Z')
            w--;
        const level_word *t = LEVEL_IN(PG_TAGS, line + w, at - w, 0);
        if (t) {
            h->tag     = w;
            h->tag_len = at - w;
            h->msg     = at + 3;
            h->sev     = t->sev;
            return !mem_find(line + from, '\n', at - from);
        }
    }
    return false;
}

bool text_postgres_head(const char *line, size_t len, bool *part)
{
    pg_head h;
    if (len == 0 || !is_digit(line[0]) || !pg_head_parse(line, len, &h))
        return false;
    *part = h.sev == LOG_SEV_UNKNOWN;
    return true;
}

static bool pg_all_digits(const char *s, size_t n)
{
    return n > 0 && n <= 12 && skip_digits(s, 0, n) == n;
}

static token pg_prefix_word(const char *line, size_t end, size_t *at)
{
    size_t s = *at;
    while (s < end && (line[s] == ' ' || line[s] == ':'))
        s++;
    size_t word = find_byte(line, s, end, ' ');
    *at         = mem_find(line + s, '=', word - s) ? word : find_byte(line, s, word, ':');
    size_t e = *at;
    while (e > s && line[e - 1] == ':')
        e--;
    return (token){ line + s, e - s };
}

static token pg_prefix_pid(const char *line, const pg_head *h, bool *pool)
{
    bool expect = false;
    for (size_t p = h->prefix; p < h->tag;) {
        token w = pg_prefix_word(line, h->tag, &p);
        if (expect && pg_all_digits(w.s, w.len)) {
            *pool = true;
            return w;
        }
        expect = w.len == 3 && memcmp(w.s, "pid", 3) == 0;
        if (w.len > 2 && w.s[0] == '[' && w.s[w.len - 1] == ']' &&
            pg_all_digits(w.s + 1, w.len - 2))
            return (token){ w.s + 1, w.len - 2 };
        for (size_t i = 0; i + 4 < w.len; i = find_byte(w.s, i, w.len, ',') + 1) {
            if (memcmp(w.s + i, "pid=", 4) == 0) {
                size_t n = find_byte(w.s, i + 4, w.len, ',') - (i + 4);
                if (pg_all_digits(w.s + i + 4, n))
                    return (token){ w.s + i + 4, n };
            }
        }
    }
    return (token){ 0 };
}

bool text_postgres_continuation(const char *first, size_t first_len, const char *line, size_t len)
{
    pg_head part, head;
    if (!pg_head_parse(line, len, &part) || part.sev != LOG_SEV_UNKNOWN ||
        !pg_head_parse(first, first_len, &head))
        return false;
    // Keep the existing fallback when the prefixes lack comparable PIDs.
    bool  part_pool = false, head_pool = false;
    token b         = pg_prefix_pid(line, &part, &part_pool);
    if (!b.s)
        return true;
    token a = pg_prefix_pid(first, &head, &head_pool);
    return !a.s || head_pool != part_pool || (a.len == b.len && memcmp(a.s, b.s, a.len) == 0);
}

static bool pg_known(const char *s, size_t n)
{
    return n > 0 && !(n == 9 && memcmp(s, "[unknown]", 9) == 0);
}

static const char *pg_strip_parts(arena *scratch, const char *m, size_t *mn)
{
    size_t      n     = *mn;
    const char *first = mem_find(m, '\n', n);
    if (!first)
        return m;

    size_t head  = (size_t)(first - m) + 1;
    size_t total = head;
    bool   any   = false;
    for (size_t i = head; i < n;) {
        const char *nl = mem_find(m + i, '\n', n - i);
        size_t      e  = nl ? (size_t)(nl - m) : n;
        size_t      drop = 0;
        pg_head     h;
        if (is_digit(m[i]) && pg_head_parse(m + i, e - i, &h) &&
            h.sev == LOG_SEV_UNKNOWN) {
            drop = h.tag;
            any  = true;
        }
        total += e - i - drop + (nl ? 1 : 0);
        i = e + 1;
    }
    if (!any)
        return m;

    char *out = arena_calloc(scratch, total);
    if (!out)
        return m;
    memcpy(out, m, head);
    size_t o = head;
    for (size_t i = head; i < n;) {
        const char *nl = mem_find(m + i, '\n', n - i);
        size_t      e  = nl ? (size_t)(nl - m) : n;
        size_t      s  = i;
        pg_head     h;
        if (is_digit(m[i]) && pg_head_parse(m + i, e - i, &h) &&
            h.sev == LOG_SEV_UNKNOWN)
            s = i + h.tag;
        memcpy(out + o, m + s, e - s);
        o += e - s;
        if (nl)
            out[o++] = '\n';
        i = e + 1;
    }
    *mn = o;
    return out;
}

static bool parse_postgres_line(arena *scratch, const json_parse_config *cfg, const char *line,
                                size_t len, parsed_line *out)
{
    pg_head h;
    if (len == 0 || !is_digit(line[0]) || !pg_head_parse(line, len, &h))
        return false;

    token    bare[16];
    uint32_t nbare      = 0;
    token    pid        = { 0 };
    token    process    = { 0 };
    bool     expect_pid = false;
    bool     last_bare  = false;
    size_t   pe         = h.tag;
    for (size_t p = h.prefix; p < pe;) {
        token       word = pg_prefix_word(line, pe, &p);
        const char *t    = word.s;
        size_t      n    = word.len;
        if (n == 0)
            continue;

        if (expect_pid && pg_all_digits(t, n)) {
            pid.s      = t;
            pid.len    = n;
            expect_pid = false;
            if (last_bare && nbare > 0)
                process = bare[--nbare];
            last_bare = false;
            continue;
        }
        expect_pid = false;
        if (n == 3 && memcmp(t, "pid", 3) == 0) {
            expect_pid = true;
            continue;
        }
        last_bare = false;
        if (t[0] == '[' && t[n - 1] == ']' && n > 2 && is_digit(t[1])) {
            if (pg_all_digits(t + 1, n - 2)) {
                if (!pid.s) {
                    pid.s   = t + 1;
                    pid.len = n - 2;
                }
            }
            continue;
        }
        if (mem_find(t, '=', n)) {
            for (size_t i = 0; i < n;) {
                size_t ks = i;
                while (i < n && key_char(t[i]))
                    i++;
                if (i == ks || i >= n || t[i] != '=') {
                    i = find_byte(t, i, n, ',') + 1;
                    continue;
                }
                size_t klen = i - ks;
                size_t vs   = ++i;
                i           = find_byte(t, i, n, ',');
                if (pg_known(t + vs, i - vs))
                    add_field(scratch, out, cfg, t + ks, klen, t + vs, i - vs);
                i++;
            }
            continue;
        }
        const char *at = mem_find(t, '@', n);
        if (at && !mem_find(at + 1, '@', n - (size_t)(at - t) - 1)) {
            size_t ul = (size_t)(at - t);
            if (pg_known(t, ul))
                add_named(scratch, out, cfg, "user", t, ul);
            if (pg_known(at + 1, n - ul - 1))
                add_named(scratch, out, cfg, "db", at + 1, n - ul - 1);
            continue;
        }
        if (nbare < _Countof(bare)) {
            bare[nbare].s   = t;
            bare[nbare].len = n;
            nbare++;
        }
        last_bare = true;
    }
    if (pid.s)
        add_named(scratch, out, cfg, "pid", pid.s, pid.len);
    if (process.s)
        add_named(scratch, out, cfg, "process", process.s, process.len);
    if (nbare)
        add_named(scratch, out, cfg, "prefix", bare[0].s,
                  (size_t)(bare[nbare - 1].s + bare[nbare - 1].len - bare[0].s));

    const char *m  = line + (h.sev == LOG_SEV_UNKNOWN ? h.tag : h.msg);
    size_t      mn = len - (size_t)(m - line);

    if (mn > 10 && memcmp(m, "duration: ", 10) == 0) {
        size_t i = 10, ds = 10;
        while (i < mn && (is_digit(m[i]) || m[i] == '.'))
            i++;
        if (i > ds && i + 3 <= mn && memcmp(m + i, " ms", 3) == 0)
            add_named(scratch, out, cfg, "duration", m + ds, i - ds);
    }

    if (mem_find(m, '\n', mn))
        m = pg_strip_parts(scratch, m, &mn);

    out->ts_ns     = h.ts_ns;
    out->ts_digits = h.ts_digits;
    out->has_ts    = h.has_ts;
    return accept(out, h.sev, m, mn);
}

static constexpr unsigned PAIR_LAYOUT_MIN = 6;
static constexpr unsigned PAIR_LAYOUT_RETRY = 16;

typedef struct {
    uint64_t       unique_bloom;
    uint64_t       tail_bloom;
    uint64_t       tail_shapes[2];
    uint16_t       min_len;
    uint8_t        first_shape;
    uint8_t        count;
    uint8_t        misses;
    uint8_t        skip;
    severity_range infer;
    uint8_t        widths[LOGFMT_SCAN_CAP];
    char           names[512];
} pair_layout;

static_assert(LOGFMT_SCAN_CAP <= PARSE_MAX_FIELDS);

static pair_layout g_pairs;

// Keep one set of verified positions for the current logfmt keys.
static struct {
    uint64_t       serial;
    uint16_t       longest;
    bool           skip_first;
    field_position fields[_Countof(g_pairs.widths)];
    field_pattern  pattern;
} g_positions;

// Only called after a complete match, with a single space between pairs
// and at most one trailing space. Never keep pointers into the input.
[[gnu::noinline]] static void remember_positions(const char *s, size_t len, const logfmt_pair *pairs,
                                               const log_field *fields, bool skip_first)
{
    unsigned char *pattern = g_positions.pattern.low;
    size_t longest = 0;
    for (unsigned j = 0; j < g_pairs.count - (unsigned)skip_first; j++) {
        if (pairs && pairs[j].esc)
            return;
        const char *key = pairs ? pairs[j].key.s : fields[j].key;
        const char *val = pairs ? pairs[j].val.s : fields[j].val;
        size_t n = pairs ? pairs[j].val.len : fields[j].val_len;
        size_t width = g_pairs.widths[j + skip_first];
        bool quoted = val != key + width;
        size_t k = (size_t)(key - s), v = (size_t)(val - s);
        g_positions.fields[j] = (field_position){ (uint16_t)k, (uint16_t)(width - 1),
                                                 (uint16_t)v, (uint16_t)n };
        memcpy(pattern + k, key, width + quoted);
        pattern_string(&g_positions.pattern, v, n, quoted);
        if (quoted)
            pattern[v + n] = '"';
        if (v + n + quoted < len)
            pattern[v + n + quoted] = ' ';
        if (n > longest)
            longest = n;
    }
    // Older maps can still be in use when a new one is learned. Never
    // recycle their IDs, even if the new names and lengths look identical.
    if (g_positions.serial == UINT64_MAX)
        return;
    g_positions.serial++;
    g_positions.skip_first  = skip_first;
    g_positions.longest     = (uint16_t)longest;
    g_positions.pattern.len = (uint16_t)len;
}

static void pair_miss(void)
{
    if (++g_pairs.misses == 2) {
        g_pairs.count = 0;
        g_pairs.misses = 0;
        g_pairs.skip = PAIR_LAYOUT_RETRY;
    }
}

static void remember_pairs(const logfmt_pair *pairs, const log_field *fields, unsigned n)
{
    if (g_pairs.skip) {
        g_pairs.skip--;
        return;
    }
    size_t off = 0;
    uint64_t bloom = 0;
    g_positions.pattern.len = 0;
    g_positions.pattern.retry = 0;
    g_pairs.tail_bloom = 0;
    g_pairs.infer = (severity_range){ 0 };
    memset(g_pairs.tail_shapes, 0, sizeof(g_pairs.tail_shapes));
    for (unsigned j = 0; j < n; j++) {
        const char *key = pairs ? pairs[j].key.s : fields[j].key;
        size_t len = pairs ? pairs[j].key.len : fields[j].key_len;
        if ((pairs && !pairs[j].plain) || len + 1 > sizeof(g_pairs.names) - off) {
            g_pairs.skip = PAIR_LAYOUT_RETRY;
            return;
        }
        uint64_t bit = key_bloom_bit(key, len);
        if (bloom & bit) {
            size_t pos = 0;
            for (unsigned k = 0; k < j; k++) {
                if (g_pairs.widths[k] == len + 1 && mem_eq(g_pairs.names + pos, key, len)) {
                    g_pairs.skip = PAIR_LAYOUT_RETRY;
                    return;
                }
                pos += g_pairs.widths[k];
            }
        }
        bloom |= bit;
        if (j) {
            g_pairs.tail_bloom |= bit;
            parse_note_key_shape(g_pairs.tail_shapes, key[0], len);
        } else
            g_pairs.first_shape = (uint8_t)parse_key_shape(key[0], len);
        parse_note_severity(&g_pairs.infer, key, len);
        g_pairs.widths[j] = (uint8_t)(len + 1);
        mem_copy(g_pairs.names + off, key, len + 1);
        off += len + 1;
    }
    g_pairs.unique_bloom = bloom;
    g_pairs.min_len = (uint16_t)(off + n - 1);
    g_pairs.count = (uint8_t)n;
}

[[gnu::always_inline]] static inline bool match_pairs(const char *s, size_t len,
                                                      logfmt_pair *pairs, log_field *fields,
                                                      const json_parse_config *direct,
                                                      bool skip_first, logfmt_summary *summary)
{
    size_t i = 0, off = skip_first ? g_pairs.widths[0] : 0;
    size_t longest = 0;
    log_field *initial = fields;
    uint64_t id = 0;
    if (skip_first == g_positions.skip_first &&
        (!direct || g_positions.longest <= direct->max_field_bytes) &&
        pattern_matches(&g_positions.pattern, s, len)) {
        for (unsigned j = 0; j < g_pairs.count - (unsigned)skip_first; j++) {
            field_position p = g_positions.fields[j];
            if (pairs)
                pairs[j] = (logfmt_pair){ { s + p.key, p.key_len }, { s + p.val, p.val_len },
                                         true, false };
            else
                fields[j] = position_field(s, p);
        }
        longest = g_positions.longest;
        id = g_positions.serial;
        goto accepted;
    }
    for (unsigned j = skip_first; j < g_pairs.count; j++) {
        size_t width = g_pairs.widths[j];
        const char *key = s + i;
        if (len - i < width || !cached_equal(key, g_pairs.names + off, width))
            return false;
        i += width;
        off += width;
        token value;
        bool esc;
        bool quoted = i < len && s[i] == '"';
        i = pair_value(s, i, len, pairs || direct, &value, &esc);
        if ((quoted && (value.s + value.len == s + len || (!pairs && esc))) ||
            (direct && value.len > direct->max_field_bytes))
            return false;
        if (summary && value.len > longest)
            longest = value.len;
        if (pairs)
            pairs[j] = (logfmt_pair){ { key, width - 1 }, value, true, esc };
        else
            *fields++ = (log_field){ key, (uint32_t)(width - 1), value.s, (uint32_t)value.len };
        if (i < len) {
            if (s[i] != ' ')
                return false;
            i++;
        }
    }
    if (i != len)
        return false;
    if (pattern_prepare(&g_positions.pattern, len))
        remember_positions(s, len, pairs, initial, skip_first);
accepted:
    if (summary) {
        summary->logfmt_layout_id = id;
        summary->infer = g_pairs.infer;
        summary->unique_bloom = g_pairs.unique_bloom;
        summary->tail_bloom = g_pairs.tail_bloom;
        summary->longest = longest;
        summary->tail_shapes[0] = g_pairs.tail_shapes[0];
        summary->tail_shapes[1] = g_pairs.tail_shapes[1];
        summary->first_shape = g_pairs.first_shape;
    }
    g_pairs.misses = 0;
    return true;
}

// Require at least two complete pairs before committing any fields.
static bool scan_logfmt(const char *s, size_t len, logfmt_scan *scan, bool standalone)
{
    len = without_cr(s, len);
    if (g_pairs.count) {
        logfmt_summary summary;
        if (len >= g_pairs.min_len &&
            match_pairs(s, len, scan->pairs, nullptr, nullptr, false, &summary)) {
            scan->count = g_pairs.count;
            scan->layout_id = summary.logfmt_layout_id;
            return true;
        }
        pair_miss();
    }
    size_t pairs = 0;
    bool   reuse = true;
    for (size_t i = skip_byte(s, 0, len, ' '); i < len; i = skip_byte(s, i, len, ' ')) {
        size_t  key = i;
        uint8_t classes;
        i = scan_pair_key(s, i, len, &classes);
        if (i == key || i >= len || s[i] != '=')
            return false;
        logfmt_pair pair;
        pair.key    = (token){ s + key, i - key };
        pair.plain  = plain_key(s[key], i - key, classes);
        bool quoted = i + 1 < len && s[i + 1] == '"';
        i = pair_value(s, i + 1, len, true, &pair.val, &pair.esc);
        if (quoted && (pair.val.s + pair.val.len == s + len || (i < len && s[i] != ' ')))
            return false;
        if (standalone && (!(classes & KEY_ALNUM) || (i < len && s[i] != ' ')))
            return false;
        // The probe splits unquoted values only on spaces. The permissive
        // parser also splits on tabs and skips punctuation-only names.
        if (!quoted && i < len && s[i] == '\t') {
            reuse = false;
            i = find_byte(s, i, len, ' ');
        }
        if (pairs >= _Countof(scan->pairs) || !(classes & KEY_ALNUM))
            reuse = false;
        if (reuse)
            scan->pairs[pairs] = pair;
        pairs++;
    }
    scan->count = reuse ? pairs : 0;
    scan->layout_id = 0;
    if (scan->count >= PAIR_LAYOUT_MIN && !g_pairs.count)
        remember_pairs(scan->pairs, nullptr, (unsigned)scan->count);
    return pairs >= 2;
}

bool text_scan_logfmt(const char *line, size_t len, logfmt_scan *scan)
{
    if (!g_keyclass_ready)
        keyclass_init();
    return scan_logfmt(line, len, scan, true);
}

// For a complete pairs operation, write the borrowed slices directly in
// their final map layout. Leave escapes and extended keys to the configured
// scanner. The caller has already selected the view and leading-space policy.
unsigned text_scan_fields(const char *s, size_t len, log_field *fields, unsigned cap,
                          logfmt_summary *summary)
{
    if (!g_keyclass_ready)
        keyclass_init();
    if (g_pairs.count) {
        if (g_pairs.count <= cap && len >= g_pairs.min_len &&
            match_pairs(s, len, nullptr, fields, nullptr, false, summary)) {
            summary->plain = true;
            return g_pairs.count;
        }
        pair_miss();
    }
    unsigned n = 0;
    bool simple = true;
    for (size_t i = skip_byte(s, 0, len, ' '); i < len; i = skip_byte(s, i, len, ' ')) {
        size_t key = i;
        uint8_t classes;
        i = scan_pair_key(s, i, len, &classes);
        if (!(classes & KEY_ALNUM) || i == len || s[i] != '=' || n == cap)
            return 0;
        size_t width = i - key;
        simple &= plain_key(s[key], width, classes);
        i++;
        bool quoted = i < len && s[i] == '"';
        bool esc;
        token value;
        i = pair_value(s, i, len, false, &value, &esc);
        if (quoted && (esc || value.s + value.len == s + len || (i < len && s[i] != ' ')))
            return 0;
        fields[n++] = (log_field){ s + key, (uint32_t)width, value.s, (uint32_t)value.len };
    }
    if (simple && n >= PAIR_LAYOUT_MIN && n <= _Countof(g_pairs.widths) && !g_pairs.count)
        remember_pairs(nullptr, fields, n);
    summary->plain = simple;
    summary->unique_bloom = 0;
    summary->logfmt_layout_id = 0;
    summary->infer = (severity_range){ 0 };
    return n;
}

// A distinct set of plain fields, optionally preceded by a message, can
// be decoded straight into the result. Check roles against the current
// configuration even on the first record after a reload.
static bool direct_logfmt(const json_parse_config *cfg, const char *line, size_t len,
                          parsed_line *out, const logfmt_scan *scan)
{
    if (!g_pairs.count || !cfg->indexed || !cfg->lift_fields || out->field_count ||
        (g_pairs.tail_shapes[0] & cfg->role_shapes[0]) ||
        (g_pairs.tail_shapes[1] & cfg->role_shapes[1]))
        return false;
    size_t n = without_cr(line, len);
    if (n < g_pairs.min_len)
        return false;
    unsigned bit = g_pairs.first_shape;
    bool message = (cfg->role_shapes[bit >> 6] >> (bit & 63u)) & 1u;
    unsigned count = g_pairs.count - (unsigned)message;
    if (count > cfg->max_fields)
        return false;
    token msg = { line, len };
    uint64_t id;
    if (scan) {
        // A multiline probe may already have verified this whole line.
        // Flushing the preceding group can replace the cached layout.
        if (!scan->layout_id || scan->layout_id != g_positions.serial ||
            n != g_positions.pattern.len || scan->count != g_pairs.count ||
            scan->pairs[0].key.s != line || g_positions.longest > cfg->max_field_bytes)
            return false;
        if (message) {
            if (!text_message_only(cfg, line, scan->pairs[0].key.len))
                return false;
            msg = scan->pairs[0].val;
        }
        for (unsigned j = 0; j < count; j++)
            out->fields[j] = position_field(line, g_positions.fields[j + message]);
        id = scan->layout_id;
    } else {
        size_t start = 0;
        if (message) {
            size_t k = g_pairs.widths[0] - 1u;
            if (!mem_eq(line, g_pairs.names, k + 1) || !text_message_only(cfg, line, k))
                return false;
            bool esc;
            start = pair_value(line, k + 1, n, true, &msg, &esc);
            if (esc || start == n || line[start] != ' ')
                return false;
            start++;
        }
        logfmt_summary summary;
        if (!match_pairs(line + start, n - start, nullptr, out->fields, cfg, message, &summary))
            return false;
        id = summary.logfmt_layout_id;
    }
    out->field_count = count;
    out->key_bloom = message ? g_pairs.tail_bloom : g_pairs.unique_bloom;
    out->keys_plain = true;
    if (!message) {
        out->infer = g_pairs.infer;
        out->layout = RECORD_KEYS_LOGFMT;
        if (n == len)
            out->layout_id = id;
    }
    return accept(out, out->severity, msg.s, msg.len);
}

bool text_parse_logfmt_scan(arena *scratch, const json_parse_config *cfg, const char *line,
                            size_t len, parsed_line *out, const logfmt_scan *scan)
{
    if (!g_keyclass_ready)
        keyclass_init();
    if (direct_logfmt(cfg, line, len, out, scan))
        return true;
    if (scan)
        return parse_pairs(scratch, cfg, line, len, out, scan->count ? scan->pairs : nullptr,
                           scan->count);
    if (g_pairs.count)
        pair_miss();
    bool learn = !g_pairs.count && !out->field_count && cfg->indexed;
    bool ok = parse_pairs(scratch, cfg, line, len, out, nullptr, 0);
    if (learn && ok && out->layout == RECORD_KEYS_LOGFMT && out->keys_plain &&
        !out->lift_incomplete && out->field_count >= PAIR_LAYOUT_MIN &&
        out->field_count <= _Countof(g_pairs.widths))
        remember_pairs(nullptr, out->fields, out->field_count);
    return ok;
}

bool text_probe_logfmt_single(arena *scratch, const json_parse_config *cfg, const char *line,
                              size_t len, parsed_line *out)
{
    if (!g_keyclass_ready)
        keyclass_init();
    if (direct_logfmt(cfg, line, len, out, nullptr))
        return true;
    logfmt_scan scan;
    // Direct projection already declined this line. Consume the scanned
    // pairs once, falling back to the full parser when they didn't fit.
    return scan_logfmt(line, len, &scan, false) &&
           parse_pairs(scratch, cfg, line, len, out, scan.count ? scan.pairs : nullptr, scan.count);
}

static bool probe_logfmt(arena *scratch, const json_parse_config *cfg, const char *s,
                         size_t len, parsed_line *out)
{
    return logfmt_event(scratch, cfg, s, len, out, true);
}

static bool parse_istio_mode(arena *scratch, const json_parse_config *cfg, const char *line,
                             size_t len, parsed_line *out)
{
    if (line[0] == '[')
        return parse_envoy_line(scratch, cfg, line, len, out);
    return parse_istio_line(scratch, cfg, line, len, out) ||
           parse_go_std_line(scratch, cfg, line, len, out) ||
           probe_logfmt(scratch, cfg, line, len, out);
}

static bool parse_go_mode(arena *scratch, const json_parse_config *cfg, const char *line,
                          size_t len, parsed_line *out)
{
    return parse_go_std_line(scratch, cfg, line, len, out) ||
           probe_logfmt(scratch, cfg, line, len, out);
}

static bool parse_traefik_mode(arena *scratch, const json_parse_config *cfg, const char *line,
                               size_t len, parsed_line *out)
{
    return parse_zerolog_line(scratch, cfg, line, len, out) ||
           parse_nginx_line(scratch, cfg, line, len, out);
}

typedef bool text_parser(arena *scratch, const json_parse_config *cfg, const char *line,
                         size_t len, parsed_line *out);

static const struct {
    const char  *name;
    text_parser *parse;
} MODES[] = {
    [TEXT_NONE] = { "none", nullptr },
    [TEXT_LOGFMT] = { "logfmt", parse_logfmt_line },
    [TEXT_ISTIO] = { "istio", parse_istio_mode },
    [TEXT_ENVOY] = { "envoy", parse_envoy_line },
    [TEXT_SPRING] = { "spring", parse_spring_line },
    [TEXT_NGINX] = { "nginx", parse_nginx_line },
    [TEXT_NEXTJS] = { "nextjs", parse_nextjs_line },
    [TEXT_VARNISH] = { "varnish", parse_varnish_line },
    [TEXT_KLOG] = { "klog", parse_klog_line },
    [TEXT_NATS] = { "nats", parse_nats_line },
    [TEXT_REDIS] = { "redis", parse_redis_line },
    [TEXT_ZEROLOG] = { "zerolog", parse_traefik_mode },
    [TEXT_HAPROXY] = { "haproxy", parse_haproxy_line },
    [TEXT_NODE] = { "node", parse_node_line },
    [TEXT_GO] = { "go", parse_go_mode },
    [TEXT_POSTGRES] = { "postgres", parse_postgres_line },
    [TEXT_AUTO] = { "auto", nullptr },
};

bool text_mode_from_name(const char *name, text_mode *out)
{
    for (size_t i = 0; i < _Countof(MODES); i++) {
        if (strcmp(name, MODES[i].name) == 0) {
            *out = (text_mode)i;
            return true;
        }
    }
    return false;
}

bool text_parse(text_mode mode, arena *scratch, const json_parse_config *cfg, const char *line,
                size_t len, parsed_line *out)
{
    if (!g_keyclass_ready)
        keyclass_init();
    if ((size_t)mode >= _Countof(MODES) || !MODES[mode].parse || len == 0)
        return false;
    return MODES[mode].parse(scratch, cfg, line, len, out);
}

static inline bool retry_hint(arena *scratch, const json_parse_config *cfg, const char *line,
                              size_t len, parsed_line *out, text_mode hint)
{
    return hint == TEXT_LOGFMT ? probe_logfmt(scratch, cfg, line, len, out)
           : hint == TEXT_NODE ? parse_node_probe(scratch, cfg, line, len, out)
                               : text_parse(hint, scratch, cfg, line, len, out);
}

bool text_probe(text_mode mode, bool retry, arena *scratch, const json_parse_config *cfg,
                const char *line, size_t len, parsed_line *out)
{
    if (!g_keyclass_ready)
        keyclass_init();
    if (!len)
        return false;
    if (retry)
        return retry_hint(scratch, cfg, line, len, out, mode);
    // Detection can be narrower than the mode selected for following lines.
    switch (mode) {
    case TEXT_LOGFMT: return probe_logfmt(scratch, cfg, line, len, out);
    case TEXT_NODE: return parse_node_probe(scratch, cfg, line, len, out);
    case TEXT_GO: return parse_go_std_line(scratch, cfg, line, len, out);
    case TEXT_ISTIO: return parse_istio_line(scratch, cfg, line, len, out);
    case TEXT_ZEROLOG: return parse_zerolog_line(scratch, cfg, line, len, out);
    case TEXT_ENVOY: return line[0] == '[' && parse_envoy_line(scratch, cfg, line, len, out);
    default: return text_parse(mode, scratch, cfg, line, len, out);
    }
}

// Letter-led probes need a colon (diagnostics, timestamps, HAProxy), a
// hyphen (access logs) or an equals sign (logfmt). Check short prose once
// before trying each parser. Hinted modes have a broader grammar.
static inline bool plain_prose(const char *line, size_t len)
{
    if (len < sizeof(lanes16) || len > 256 || (unsigned)((line[0] | 32) - 'a') > 'z' - 'a')
        return false;
    block16 hit = { 0 };
    size_t  last = len - sizeof(lanes16);
    for (size_t i = 0;; i = LA_MIN(i + sizeof(lanes16), last)) {
        lanes16 v;
        memcpy(&v, line + i, sizeof(v));
        hit.v |= (lanes16)(v == ':') | (lanes16)(v == '-') | (lanes16)(v == '=');
        if (i == last)
            break;
    }
    return !(hit.w[0] | hit.w[1]);
}

text_mode text_detect(arena *scratch, const json_parse_config *cfg, const char *line, size_t len,
                      parsed_line *out, text_mode hint)
{
    if (!g_keyclass_ready)
        keyclass_init();
    if (len == 0)
        return TEXT_NONE;

    if (hint != TEXT_NONE && hint != TEXT_AUTO && retry_hint(scratch, cfg, line, len, out, hint))
        return hint;
    if (plain_prose(line, len))
        return TEXT_NONE;

    char c0     = line[0];
    bool digit0 = is_digit(c0);

    if (digit0 && parse_spring_line(scratch, cfg, line, len, out))
        return TEXT_SPRING;
    if (digit0 && len > 4 && line[4] == '-' && parse_postgres_line(scratch, cfg, line, len, out))
        return TEXT_POSTGRES;
    if ((c0 == 'I' || c0 == 'W' || c0 == 'E' || c0 == 'F') &&
        parse_klog_line(scratch, cfg, line, len, out))
        return TEXT_KLOG;
    if (c0 == '[' && parse_nats_line(scratch, cfg, line, len, out))
        return TEXT_NATS;
    if (digit0 && parse_go_std_line(scratch, cfg, line, len, out))
        return TEXT_GO;
    if (parse_haproxy_line(scratch, cfg, line, len, out))
        return TEXT_HAPROXY;
    if ((c0 == '[' || c0 == 0x1b || (c0 >= 'A' && c0 <= 'Z')) &&
        parse_node_probe(scratch, cfg, line, len, out))
        return TEXT_NODE;
    if (c0 == '[' && parse_envoy_line(scratch, cfg, line, len, out))
        return TEXT_ISTIO;
    if (parse_nginx_line(scratch, cfg, line, len, out)) {
        for (uint32_t f = 0; f < out->field_count; f++)
            if (out->fields[f].key_len == 6 && memcmp(out->fields[f].key, "router", 6) == 0)
                return TEXT_ZEROLOG;
        return TEXT_NGINX;
    }
    if (digit0 && parse_redis_line(scratch, cfg, line, len, out))
        return TEXT_REDIS;
    if ((c0 == 'D' || c0 == 'I' || c0 == 'S' || c0 == 'C' ||
         (c0 == 'E' && len > 14 && memcmp(line, "Error: Child (", 14) == 0) ||
         (c0 == 'W' && len > 16 && memcmp(line, "Warning: Child (", 16) == 0)) &&
        parse_varnish_line(scratch, cfg, line, len, out))
        return TEXT_VARNISH;
    if (parse_nextjs_line(scratch, cfg, line, len, out))
        return TEXT_NEXTJS;
    if (digit0 && parse_istio_line(scratch, cfg, line, len, out))
        return TEXT_ISTIO;
    if ((digit0 || c0 == 0x1b) && parse_zerolog_line(scratch, cfg, line, len, out))
        return TEXT_ZEROLOG;
    if (probe_logfmt(scratch, cfg, line, len, out))
        return TEXT_LOGFMT;
    return TEXT_NONE;
}
