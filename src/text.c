/* text.c -- see text.h. */
#include "text.h"

#include <string.h>

#include "record.h"
#include "util.h"

/* ------------------------------------------------------------- helpers -- */

/* A slice of the line being parsed. */
typedef struct {
    const char *s;
    size_t      len;
} token;

[[gnu::always_inline]] static inline bool is_digit(char c)
{
    return c >= '0' && c <= '9';
}

[[gnu::always_inline]] static inline bool is_alpha(char c)
{
    return (unsigned char)((c | 0x20) - 'a') <= 'z' - 'a';
}

/* Returns whether the n bytes at s are "-". Envoy, nginx and morgan write "-"
 * for a missing value. */
[[gnu::always_inline]] static inline bool is_dash(const char *s, size_t n)
{
    return n == 1 && s[0] == '-';
}

/* Returns the index after the run of byte c that starts at s[i]. */
[[gnu::always_inline]] static inline size_t skip_byte(const char *s, size_t i, size_t len,
                                                      char c)
{
    while (i < len && s[i] == c)
        i++;
    return i;
}

/* Returns the index of the first byte c at or after s[i], or len if there is
 * none. */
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

/* Returns the two digits at s as a number. The caller checks that they are
 * digits. */
[[gnu::always_inline]] static inline int two(const char *s)
{
    return (s[0] - '0') * 10 + (s[1] - '0');
}

/* Returns whether HH:MM:SS at s is a valid time of day. A leap second (60)
 * is allowed. The caller checks that the six bytes are digits. */
[[gnu::always_inline]] static inline bool clock_ok(const char *s)
{
    return two(s) <= 23 && two(s + 3) <= 59 && two(s + 6) <= 60;
}

/* Reads the two digits at s into *out. Returns false if either byte is not a
 * digit. */
[[gnu::always_inline]] static inline bool two_digits(const char *s, int *out)
{
    if (!is_digit(s[0]) || !is_digit(s[1]))
        return false;
    *out = two(s);
    return true;
}

/* Returns whether the n bytes at s match the shape. In the shape, 'N' matches
 * a digit, 'M' matches any byte, and any other byte matches itself. The
 * caller checks that s has n bytes. Call it through shaped() with a string
 * literal, so that the compiler unrolls the loop. */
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

/* A level name and its severity. */
typedef struct {
    const char  *name;
    uint8_t      len;
    log_severity sev;
} level_word;

#define LW(s, sev) { s, sizeof(s) - 1, sev }

/* Returns the entry of table t that matches the len bytes at s, or nullptr.
 * If end is 0, the bytes must equal the name. Otherwise they must start with
 * the name, followed by the byte end. No name in a table is a prefix of
 * another, so at most one entry matches. */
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

/* Marks the line as parsed, with severity sev and the n bytes at msg as the
 * message. Returns true. */
[[gnu::always_inline]] static inline bool accept(parsed_line *out, log_severity sev,
                                                 const char *msg, size_t n)
{
    out->severity = sev;
    out->msg      = msg;
    out->msg_len  = n;
    out->matched  = true;
    return true;
}

/* Splits a request such as "GET /path HTTP/1.1" at its spaces. Returns false
 * if there is no space. Sets proto->s to nullptr if there is no second
 * space. */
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

/* A skipped field or a cut value marks the lift incomplete (parsed_line). */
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

/* Slow path: a name possibly seen already, or a value too long. */
[[gnu::noinline]] static bool add_field_rest(arena *scratch, parsed_line *out,
                                             const json_parse_config *cfg, const char *key,
                                             size_t key_len, bool plain, const char *val,
                                             size_t val_len, uint64_t bit)
{
    if (out->key_bloom & bit)
        for (uint32_t i = 0; i < out->field_count; i++)
            if (out->fields[i].key_len == key_len &&
                memcmp(out->fields[i].key, key, key_len) == 0) {
                out->lift_incomplete = true;
                return false;
            }

    if (val_len > cfg->max_field_bytes) {
        /* Cut on a code-point boundary and mark it, as the JSON path does. */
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

/* Fast path: a new name with a value that fits. `bit` is the name's bloom
 * bit, computed by the compiler for literal names (add_named). */
[[gnu::noinline]] static bool add_field_bit(arena *scratch, parsed_line *out,
                                            const json_parse_config *cfg, const char *key,
                                            size_t key_len, bool plain, const char *val,
                                            size_t val_len, uint64_t bit)
{
    if (out->field_count >= PARSE_MAX_FIELDS || out->field_count >= cfg->max_fields ||
        key_len == 0) {
        out->lift_incomplete = true;
        return false;
    }

    /* One field per name, the first wins (as in parse.c): text lines repeat
     * keys (`--source=a --source=b`) and Cloud Logging rejects a batch with
     * a repeated key. The bloom bit skips the costly duplicate scan. */
    if (out->field_count == 0) {
        out->key_bloom  = 0;
        out->keys_plain = true;
    }
    if ((out->key_bloom & bit) || val_len > cfg->max_field_bytes)
        return add_field_rest(scratch, out, cfg, key, key_len, plain, val, val_len, bit);
    put_field(out, key, key_len, plain, val, val_len, bit);
    return true;
}

[[gnu::always_inline]] static inline bool add_field(arena *scratch, parsed_line *out,
                                                    const json_parse_config *cfg, const char *key,
                                                    size_t key_len, const char *val,
                                                    size_t val_len)
{
    return add_field_bit(scratch, out, cfg, key, key_len, false, val, val_len,
                         key_len ? key_bloom_bit(key, key_len) : 0);
}

/* A field under a string-literal name ("" name enforces it); the compiler
 * computes the bloom bit and whether the name is plain. */
#define add_named(scratch, out, cfg, name, val, val_len)                                     \
    add_field_bit((scratch), (out), (cfg), "" name, sizeof(name) - 1,                        \
                  record_name_is_plain("" name, sizeof(name) - 1), (val), (val_len),         \
                  key_bloom_bit("" name, sizeof(name) - 1))

/* Key characters, as a table: the pair walkers test nearly every byte of
 * every logfmt line. Filled once from the entry points; single-threaded. */
static uint8_t g_keyclass[256];
static bool    g_keyclass_ready;

static void keyclass_init(void)
{
    for (unsigned c = 0; c < 256; c++)
        g_keyclass[c] = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-';
    g_keyclass_ready = true;
}

static bool key_char(char c)
{
    return g_keyclass[(unsigned char)c];
}

/* A key needs a letter or digit, so code like "bytes -= n" or "x.=y" is not
 * lifted as a field. */
static bool key_is_a_name(const char *k, size_t len)
{
    for (size_t i = 0; i < len; i++)
        if (k[i] != '_' && k[i] != '.' && k[i] != '-')
            return true;
    return false;
}

/* Decodes the escapes Go writes in a quoted value into the scratch arena;
 * others keep their backslash. nullptr when out of memory. */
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

/* Reads the value of a pair at s[i]. A quoted value can contain Go's escaped
 * quotes. A bare value ends at the next space, or also at a tab if tab is
 * set. Sets *v to the value and *esc to whether it contains a backslash.
 * Returns the index after the value, past the closing quote if there is
 * one. */
[[gnu::always_inline]] static inline size_t pair_value(const char *s, size_t i, size_t len,
                                                       bool tab, token *v, bool *esc)
{
    *esc = false;
    if (i < len && s[i] == '"') {
        size_t vs = ++i;
        while (i < len && s[i] != '"') {
            /* Go escapes quotes in a value, so err="a \"b\" c" does not end at b. */
            if (s[i] == '\\' && i + 1 < len) {
                *esc = true;
                i++;
            }
            i++;
        }
        *v = (token){ s + vs, i - vs };
        return i < len ? i + 1 : i;
    }
    size_t vs = i;
    while (i < len && s[i] != ' ' && !(tab && s[i] == '\t'))
        i++;
    *v = (token){ s + vs, i - vs };
    return i;
}

/* Finds the next key=value or key="value" pair at or after s[*at], with the
 * value's escapes resolved. Returns false if there is none. Anything that is
 * not a pair is skipped, because a logfmt line is often a sentence with some
 * pairs at the end. */
[[gnu::always_inline]] static inline bool next_pair(arena *scratch, const char *s, size_t len,
                                                    size_t *at, token *key, token *val)
{
    for (size_t i = *at; i < len;) {
        if (!key_char(s[i])) {
            i++;
            continue;
        }
        size_t ks = i;
        while (i < len && key_char(s[i]))
            i++;
        if (i >= len || s[i] != '=' || !key_is_a_name(s + ks, i - ks)) {
            /* Not a pair: skip the rest of the word. */
            while (i < len && s[i] != ' ' && s[i] != '\t')
                i++;
            continue;
        }
        *key = (token){ s + ks, i - ks };
        bool esc;
        *at = pair_value(s, i + 1, len, true, val, &esc);
        if (esc) {
            const char *u = logfmt_unescape(scratch, val->s, &val->len);
            if (u)
                val->s = u;
        }
        return true;
    }
    return false;
}

static void lift_logfmt(arena *scratch, parsed_line *out, const json_parse_config *cfg,
                        const char *s, size_t len)
{
    token k, v;
    for (size_t i = 0; next_pair(scratch, s, len, &i, &k, &v);)
        add_field(scratch, out, cfg, k.s, k.len, v.s, v.len);
}

/* A logfmt line (Grafana, Loki, many Go programs):
 *
 *   logger=cleanup t=2026-08-22T13:30:12Z level=info msg="Completed cleanup jobs" duration=1.8ms
 *
 * The JSON key lists pick time, severity and message; the rest are fields. */
static bool parse_logfmt_line(arena *scratch, const json_parse_config *cfg, const char *line,
                              size_t len, parsed_line *out)
{
    uint32_t pairs = 0;

    /* Local, so nothing an earlier parser left in out->msg is used. */
    const char *msg     = nullptr;
    size_t      msg_len = 0;
    /* Best rank so far: the configured key order wins, as in parse.c. */
    uint32_t ts_rank  = UINT32_MAX;
    uint32_t sev_rank = UINT32_MAX;
    uint32_t msg_rank = UINT32_MAX;

    token k, v;
    for (size_t i = 0; next_pair(scratch, line, len, &i, &k, &v);) {
        pairs++;

        uint32_t tr = parse_key_rank(cfg->time_keys, cfg->time_key_count, k.s, k.len);
        if (tr < ts_rank) {
            uint64_t ns;
            /* Zero means unset, as in parse.c. */
            if (parse_ts_from_text(v.s, v.len, &ns) && ns != 0) {
                out->lift_incomplete |= ts_rank != UINT32_MAX; /* the one it displaces */
                ts_rank         = tr;
                out->ts_ns      = ns;
                out->has_ts     = true;
                out->ts_key     = k.s;
                out->ts_key_len = (uint32_t)k.len;
                out->ts_val     = v.s;
                out->ts_val_len = (uint32_t)v.len;
                continue;
            }
        }
        uint32_t sr = parse_key_rank(cfg->severity_keys, cfg->severity_key_count, k.s, k.len);
        if (sr < sev_rank) {
            log_severity sev;
            if (log_severity_parse(v.s, v.len, &sev)) {
                out->lift_incomplete |= sev_rank != UINT32_MAX;
                sev_rank      = sr;
                out->severity = sev;
                continue;
            }
        }
        uint32_t mr = parse_key_rank(cfg->message_keys, cfg->message_key_count, k.s, k.len);
        if (mr < msg_rank) {
            out->lift_incomplete |= msg_rank != UINT32_MAX;
            msg_rank = mr;
            msg      = v.s;
            msg_len  = v.len;
            continue;
        }

        if (cfg->lift_fields)
            add_field(scratch, out, cfg, k.s, k.len, v.s, v.len);
    }

    if (pairs == 0)
        return false;

    /* No message key: the whole line is the message. */
    return accept(out, out->severity, msg ? msg : line, msg ? msg_len : len);
}

/* --------------------------------------------------------------- istio -- */

/* Whether every space-separated token in a chunk has an '='. Istio puts
 * context pairs in a last tab-separated chunk, which is not message. */
static bool looks_like_pairs(const char *s, size_t len)
{
    if (len == 0)
        return false;
    for (size_t i = skip_byte(s, 0, len, ' '); i < len; i = skip_byte(s, i, len, ' ')) {
        size_t start = i;
        i            = find_byte(s, i, len, ' ');
        /* A tab inside the token means message text glued to a pair. */
        if (!mem_find(s + start, '=', i - start) || mem_find(s + start, '\t', i - start))
            return false;
    }
    return true;
}

/* The sidecar's own lines:
 *
 *   2026-08-22T13:10:33.737257Z\terror\tcontrollers\tmessage\tkey=value
 *
 * Scope and pairs are optional; the message may contain tabs. */
static bool parse_istio_line(arena *scratch, const json_parse_config *cfg, const char *line,
                             size_t len, parsed_line *out)
{
    /* An RFC3339 stamp starts with a digit and is at most 35 bytes, so the
     * tab search stops at 40; this keeps the AUTO probe cheap on long lines. */
    if (len == 0 || !is_digit(line[0]))
        return false;
    const char *t1 = mem_find(line, '\t', len < 40 ? len : 40);
    if (!t1)
        return false;

    /* Both tabs must exist before `out` is touched (see text_detect). */
    size_t   ts_len = (size_t)(t1 - line);
    uint64_t ts_ns  = 0;
    if (!rfc3339_parse(line, ts_len, &ts_ns))
        return false;

    const char *rest     = t1 + 1;
    size_t      rest_len = len - ts_len - 1;

    const char *t2 = mem_find(rest, '\t', rest_len);
    if (!t2)
        return false;

    out->ts_ns  = ts_ns;
    out->has_ts = true;

    size_t       lvl_len = (size_t)(t2 - rest);
    log_severity sev;
    if (log_severity_parse(rest, lvl_len, &sev))
        out->severity = sev;

    const char *body     = t2 + 1;
    size_t      body_len = rest_len - lvl_len - 1;

    token chunk[4];
    uint32_t n = 0;
    for (size_t i = 0; i <= body_len && n < _Countof(chunk);) {
        /* The last slot takes the rest of the line, tabs included. */
        bool        last = n + 1 == _Countof(chunk);
        const char *tab  = last ? nullptr : mem_find(body + i, '\t', body_len - i);
        size_t      end  = tab ? (size_t)(tab - body) : body_len;
        chunk[n++]       = (token){ body + i, end - i };
        if (!tab)
            break;
        i = end + 1;
    }
    /* Drop the empty chunk a trailing tab leaves. */
    if (n > 1 && chunk[n - 1].len == 0)
        n--;

    /* A trailing chunk of pairs is context, not part of the message. */
    if (n > 1 && looks_like_pairs(chunk[n - 1].s, chunk[n - 1].len)) {
        lift_logfmt(scratch, out, cfg, chunk[n - 1].s, chunk[n - 1].len);
        n--;
    }

    /* With two or more chunks, the first is the scope. */
    uint32_t first = 0;
    if (n >= 2) {
        add_named(scratch, out, cfg, "scope", chunk[0].s, chunk[0].len);
        first = 1;
    }
    return accept(out, out->severity, chunk[first].s,
                  (size_t)((chunk[n - 1].s + chunk[n - 1].len) - chunk[first].s));
}

/* ------------------------------------------------------- go std logger -- */

/* "13:20:12", or "13:20:12.123456" under the Lmicroseconds flag. */
static bool go_std_clock(const char *s, size_t n)
{
    return (n == 8 || (n >= 10 && n <= 15 && s[8] == '.' && skip_digits(s, 9, n) == n)) &&
           shaped(s, "NN:NN:NN");
}

/* Lifts line[at, end) as the "caller" field if it is a Go caller, and returns
 * whether it was. The Lshortfile flag writes "server.go:42:" before the
 * message. The haproxy ingress controller writes "pkg/file.go:118" after the
 * level. Llongfile writes a full path, so only the end is checked: ".go:",
 * digits, and an optional colon. A URL with a port does not end that way. */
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

/* A level, not the first word of a sentence: upper case when bare ("INFO",
 * slog's "DEBUG+3"), any case with a colon ("error: ..."). Must start with a
 * letter: a number here is a count or status, not a syslog level. */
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

/* Go's standard logger, also in the istio sidecar: "2026/08/22 13:20:12
 * INFO message key=value". The clock has no zone, so the CRI timestamp is
 * used. The level and the Lshortfile file:line ("caller") are optional. */
static bool parse_go_std_line(arena *scratch, const json_parse_config *cfg, const char *line,
                              size_t len, parsed_line *out)
{
    /* Date and clock; the rest is payload. */
    size_t d  = skip_byte(line, 0, len, ' ');
    size_t de = find_byte(line, d, len, ' ');
    size_t c  = skip_byte(line, de, len, ' ');
    size_t ce = find_byte(line, c, len, ' ');
    if (de - d != 10 || !shaped(line + d, "NNNN/NN/NN") || !go_std_clock(line + c, ce - c))
        return false;

    size_t at = skip_byte(line, ce, len, ' ');
    /* A bracket here is nginx's error log, not Go. */
    if (at < len && line[at] == '[')
        return false;

    /* Committed: the optional tokens below write `out` only when they match. */
    size_t end = find_byte(line, at, len, ' ');
    if (go_std_caller(scratch, out, cfg, line, at, end)) {
        at  = skip_byte(line, end, len, ' ');
        end = find_byte(line, at, len, ' ');
    }
    log_severity sev;
    if (go_std_level(line + at, end - at, &sev)) {
        out->severity = sev;
        at            = skip_byte(line, end, len, ' ');
        /* The haproxy ingress controller writes the level first. */
        end = find_byte(line, at, len, ' ');
        if (go_std_caller(scratch, out, cfg, line, at, end))
            at = skip_byte(line, end, len, ' ');
    }

    lift_logfmt(scratch, out, cfg, line + at, len - at);
    return accept(out, out->severity, line + at, len - at);
}

/* --------------------------------------------------------------- envoy -- */

/* Envoy's default access log line is positional, with three kinds of token:
 * [bracketed], "quoted" and bare. */

static constexpr int ENVOY_MAX_TOKENS = 32;

static uint32_t tokenize(const char *line, size_t len, token *out, uint32_t cap)
{
    uint32_t n = 0;
    for (size_t i = 0; i < len && n < cap;) {
        while (i < len && line[i] == ' ')
            i++;
        if (i >= len)
            break;

        char close = 0;
        if (line[i] == '[')
            close = ']';
        else if (line[i] == '"')
            close = '"';

        if (close) {
            i++;
            size_t start = i;
            /* Delimited spans are long, so memchr pays off here. */
            const char *q = mem_find(line + i, close, len - i);
            i             = q ? (size_t)(q - line) : len;
            out[n].s      = line + start;
            out[n].len    = i - start;
            n++;
            if (i < len)
                i++;
            continue;
        }

        size_t start = i;
        while (i < len && line[i] != ' ')
            i++;
        out[n].s   = line + start;
        out[n].len = i - start;
        n++;
    }
    return n;
}

/* A field name with its length, so no strlen per line. */
typedef struct {
    const char *name;
    uint8_t     len;
} envoy_field;

#define EF(s) { s, sizeof(s) - 1 }
#define EF_SKIP { nullptr, 0 }

/* The three fields split out of the request line, which is one token. */
static const envoy_field ENVOY_REQUEST_FIELDS[] = { EF("method"), EF("path"), EF("protocol") };

/* Plain Envoy's default format: thirteen tokens, Istio's has twenty-plus. */
static const envoy_field ENVOY_FIELDS_VANILLA[] = {
    EF_SKIP,             /* [start_time] */
    EF_SKIP,             /* "METHOD PATH PROTOCOL" */
    EF("response_code"),  EF("response_flags"),
    EF("bytes_received"), EF("bytes_sent"), EF("duration"),
    EF_SKIP, /* upstream service time */
    EF_SKIP, /* x-forwarded-for */
    EF("user_agent"),
    EF_SKIP, /* request id */
    EF("authority"),      EF("upstream_host"),
};

/* The field at each position in Istio's default format. A null name is not
 * lifted: addresses and request ids are noise that costs bytes per line. */
static const envoy_field ENVOY_FIELDS[] = {
    EF_SKIP,             /* [start_time], handled as the timestamp */
    EF_SKIP,             /* "METHOD PATH PROTOCOL", split below */
    EF("response_code"),  EF("response_flags"), EF("response_code_details"),
    EF_SKIP,                                   /* termination details */
    EF_SKIP,                                   /* transport failure */
    EF("bytes_received"), EF("bytes_sent"),    EF("duration"),
    EF_SKIP, /* upstream service time */
    EF_SKIP, /* x-forwarded-for */
    EF("user_agent"),
    EF_SKIP, /* request id */
    EF("authority"),      EF("upstream_host"), EF("upstream_cluster"),
};

#undef EF
#undef EF_SKIP

/* Returns where the message starts after a bracketed token: past its ']' and
 * one space. */
static const char *past_bracket(token t, const char *end)
{
    const char *m = t.s + t.len;
    if (m < end && *m == ']')
        m++;
    if (m < end && *m == ' ')
        m++;
    return m;
}

static bool parse_envoy_line(arena *scratch, const json_parse_config *cfg, const char *line,
                             size_t len, parsed_line *out)
{
    if (len == 0 || line[0] != '[')
        return false;

    token tok[ENVOY_MAX_TOKENS];
    uint32_t n = tokenize(line, len, tok, ENVOY_MAX_TOKENS);
    if (n < 2)
        return false;

    const char *end = line + len;

    /* [start_time]: an access line always opens with the clock. */
    uint64_t ts_ns  = 0;
    bool     has_ts = rfc3339_parse(tok[0].s, tok[0].len, &ts_ns);

    /* [ts][pid][level][component]: the proxy's own log, not an access line.
     * The shape is enough to match; a clock without a zone is not used. */
    log_severity sev;
    if (n >= 4 && tok[1].len > 0 && tok[1].s[-1] == '[' && tok[2].s[-1] == '[' &&
        tok[3].s[-1] == '[' && skip_digits(tok[1].s, 0, tok[1].len) == tok[1].len &&
        log_severity_parse(tok[2].s, tok[2].len, &sev)) {
        const char *m = past_bracket(tok[3], end);
        add_named(scratch, out, cfg, "component", tok[3].s, tok[3].len);
        if (has_ts) {
            out->ts_ns  = ts_ns;
            out->has_ts = true;
        }
        return accept(out, sev, m, (size_t)(end - m));
    }

    if (!has_ts) {
        /* "[INFO] plugin/reload: ..." (CoreDNS and others): a level word in
         * brackets, then prose. A word only: "[7]" is a nats pid. */
        if (tok[0].len == 0 || !is_alpha(tok[0].s[0]) ||
            !log_severity_parse(tok[0].s, tok[0].len, &sev))
            return false;
        const char *m = past_bracket(tok[0], end);
        return accept(out, sev, m, (size_t)(end - m));
    }

    if (n < 3)
        return false;
    /* Require a quoted request line and a numeric status, so a plain
     * "[<clock>] message" line is not read as an access log. */
    if (tok[1].s == line || tok[1].s[-1] != '"' || tok[2].len == 0 ||
        skip_digits(tok[2].s, 0, tok[2].len) != tok[2].len)
        return false;
    out->ts_ns  = ts_ns;
    out->has_ts = true;

    /* "GET /ok HTTP/1.1". "-" means no value, and a TCP line writes "- - -"
     * here. */
    const envoy_field *rf = ENVOY_REQUEST_FIELDS;
    token              m, path, proto;
    if (request_parts(tok[1].s, tok[1].len, &m, &path, &proto)) {
        if (!is_dash(m.s, m.len))
            add_field(scratch, out, cfg, rf[0].name, rf[0].len, m.s, m.len);
        if (!is_dash(path.s, path.len))
            add_field(scratch, out, cfg, rf[1].name, rf[1].len, path.s, path.len);
        if (proto.s && !is_dash(proto.s, proto.len))
            add_field(scratch, out, cfg, rf[2].name, rf[2].len, proto.s, proto.len);
    }

    const envoy_field *table = n >= 16 ? ENVOY_FIELDS : ENVOY_FIELDS_VANILLA;
    uint32_t table_len = n >= 16 ? (uint32_t)_Countof(ENVOY_FIELDS)
                                 : (uint32_t)_Countof(ENVOY_FIELDS_VANILLA);
    for (uint32_t i = 2; i < n && i < table_len; i++)
        /* Envoy writes "-" for a field it has no value for. */
        if (table[i].name && tok[i].len && !is_dash(tok[i].s, tok[i].len))
            add_field(scratch, out, cfg, table[i].name, table[i].len, tok[i].s, tok[i].len);

    /* Severity from the status, mapped as in parse_severity_from_fields. */
    sev = http_status_severity(tok[2].s[0]);
    return accept(out, sev ? sev : out->severity, line, len);
}

/* -------------------------------------------------------------- nginx -- */

/* The access log ("combined", stdout) and the error log (stderr), told apart
 * by their first bytes:
 *
 *   10.244.0.1 - - [24/Aug/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 615 "-" "curl/8.0"
 *   2026/08/24 10:00:00 [error] 29#29: *1 open() "..." failed (2: ...), client: 10.244.0.1, ...
 */

/* Days since the epoch for a civil date (Howard Hinnant's algorithm). */
static int64_t ngx_days_from_civil(int y, int m, int d)
{
    y -= m <= 2;
    int      era = (y >= 0 ? y : y - 399) / 400;
    unsigned yoe = (unsigned)(y - era * 400);
    unsigned doy = (unsigned)((153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1);
    unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return (int64_t)era * 146097 + (int64_t)doe - 719468;
}

/* [24/Aug/2026:10:00:00 +0000], with a zone, so used; `s` is after '['. */
static bool ngx_access_time(const char *s, size_t len, uint64_t *out_ns)
{
    /* Refuse an impossible date (the day arithmetic would roll it into the
     * next month) and trailing bytes, as rfc3339_parse does. */
    if (len != 26 || !shaped(s, "NN/MMM/NNNN:NN:NN:NN MNNNN") || (s[21] != '+' && s[21] != '-'))
        return false;
    int day = two(s), mon = text_month(s + 3), year = two(s + 7) * 100 + two(s + 9);
    int oh = two(s + 22), om = two(s + 24);
    if (!mon || day < 1 || day > days_in_month(year, mon) || !clock_ok(s + 12) || oh > 23 ||
        om > 59)
        return false;
    int ss = two(s + 18);
    if (ss == 60)
        ss = 59; /* a leap second, clamped as rfc3339_parse clamps it */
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

/* A quoted access-log token; `*i` past the closing quote on success. */
static bool ngx_quoted(const char *line, size_t len, size_t *i, token *out)
{
    if (*i >= len || line[*i] != '"')
        return false;
    size_t start = *i + 1;
    const char *close = mem_find(line + start, '"', len - start);
    if (!close)
        return false;
    out->s   = line + start;
    out->len = (size_t)(close - (line + start));
    *i       = (size_t)(close - line) + 1;
    return true;
}

static bool parse_nginx_access(arena *scratch, const json_parse_config *cfg, const char *line,
                               size_t len, parsed_line *out)
{
    /* $remote_addr - $remote_user [time] "request" status bytes "ref" "ua" */
    const char *sp = mem_find(line, ' ', len < 256 ? len : 256); /* a hostname ends by 255 */
    if (!sp || sp == line)
        return false;
    size_t addr_len = (size_t)(sp - line);
    if (addr_len + 3 >= len || memcmp(sp, " - ", 3) != 0)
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
    /* Kept local: a declined line must leave `out` untouched. */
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
        return false; /* a status is three digits; "2000" is something else */
    size_t by = ++i;
    while (i < len && (is_digit(line[i]) || line[i] == '-'))
        i++;
    size_t by_len = i - by;
    if (by_len == 0)
        return false;

    token ref = { nullptr, 0 }, ua = { nullptr, 0 };
    if (i < len && line[i] == ' ') {
        i++;
        if (ngx_quoted(line, len, &i, &ref) && i < len && line[i] == ' ') {
            i++;
            (void)ngx_quoted(line, len, &i, &ua);
        }
    }

    /* Traefik adds a tail after nginx's fields:
     *   ... "-" "-" 6 "whoami@docker" "http://172.24.0.2:80" 1ms
     * request count, router, service URL (quoted or bare), duration. Lifted
     * only when the whole tail parses; otherwise it is ignored. */
    if (i < len && line[i] == ' ') {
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
            if (!ngx_quoted(line, len, &t, &svc)) {
                svc.s   = line + t;
                t       = find_byte(line, t, len, ' ');
                svc.len = (size_t)(line + t - svc.s);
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
        }
    }

    out->ts_ns  = ts_ns;
    out->has_ts = true;
    add_named(scratch, out, cfg, "remote_addr", line, addr_len);
    if (!is_dash(line + user, user_len))
        add_named(scratch, out, cfg, "user", line + user, user_len);

    /* "GET /path HTTP/1.1" */
    token m, path, proto;
    if (request_parts(req.s, req.len, &m, &path, &proto)) {
        add_named(scratch, out, cfg, "method", m.s, m.len);
        if (proto.s)
            add_named(scratch, out, cfg, "protocol", proto.s, proto.len);
        add_named(scratch, out, cfg, "path", path.s, path.len);
    }
    add_named(scratch, out, cfg, "response_code", line + st, st_len);
    if (!is_dash(line + by, by_len))
        add_named(scratch, out, cfg, "bytes", line + by, by_len);
    if (ref.len && !is_dash(ref.s, ref.len))
        add_named(scratch, out, cfg, "referer", ref.s, ref.len);
    if (ua.len && !is_dash(ua.s, ua.len))
        add_named(scratch, out, cfg, "user_agent", ua.s, ua.len);

    /* Derived from the status, as in the envoy parser. */
    log_severity sev = http_status_severity(line[st]);
    return accept(out, sev ? sev : out->severity, line, len);
}

static bool parse_nginx_error(arena *scratch, const json_parse_config *cfg, const char *line,
                              size_t len, parsed_line *out)
{
    /* YYYY/MM/DD HH:MM:SS [level] pid#tid: message, key: value, ...
     * The clock is local time without a zone. Only its shape is checked, and
     * the CRI timestamp is used. */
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

    /* Past "pid#tid: " to the message. */
    size_t i = (size_t)(close - line) + 1;
    if (i >= len || line[i] != ' ')
        return false;
    size_t pid = ++i;
    while (i < len && line[i] != ':' && line[i] != ' ')
        i++;
    if (i == pid || i >= len || line[i] != ':' || !mem_find(line + pid, '#', i - pid))
        return false;
    i++;
    if (i < len && line[i] == ' ')
        i++;

    /* Lift the context nginx appends (", client: 1.2.3.4, server: x,
     * request: "GET ...", host: "x"") as fields; the message stays whole.
     * The message and quoted headers are not escaped, so a client can forge
     * these words. nginx writes ", client: " once and the keys in TAIL's
     * order, so a line with two gets no fields, each key is taken once and
     * in order, and a quoted value is skipped whole. */
    static const struct {
        const char *name;
        size_t      len;
    } TAIL[] = { { "client", 6 },   { "server", 6 }, { "request", 7 },
                 { "upstream", 8 }, { "host", 4 },   { "referrer", 8 } };
    static const char CLIENT[] = ", client: ";
    const char       *ctx      = memmem(line + i, len - i, CLIENT, sizeof(CLIENT) - 1);
    if (ctx && memmem(ctx + 1, (size_t)(line + len - ctx - 1), CLIENT, sizeof(CLIENT) - 1))
        ctx = nullptr;
    size_t next = 0; /* TAIL's first key not yet taken or passed */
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
                vs++;
                const char *q = mem_find(line + vs, '"', len - vs);
                ve            = q ? (size_t)(q - line) : len;
                at            = ve; /* the byte after this is past the quote */
            } else {
                ve = find_byte(line, ve, len, ',');
                at = ve - 1; /* re-inspect the comma that ended the value */
            }
            if (ve > vs)
                add_field(scratch, out, cfg, TAIL[k].name, klen, line + vs, ve - vs);
            next = k + 1;
            break;
        }
    }
    return accept(out, lvl->sev, line + i, len - i);
}

static bool parse_nginx_line(arena *scratch, const json_parse_config *cfg, const char *line,
                             size_t len, parsed_line *out)
{
    if (len > 4 && line[4] == '/')
        return parse_nginx_error(scratch, cfg, line, len, out);
    return parse_nginx_access(scratch, cfg, line, len, out);
}

/* ------------------------------------------------------------- spring -- */

/* Spring Boot's default console line: timestamp, severity, PID, "---", the
 * application name (only if set), the thread, the logger, " : ", message.
 *
 *   2026-08-24T09:55:33.242Z  INFO 1 --- [logdemo] [  log-noise] d.l.LogNoise : order accepted
 */
static bool parse_spring_line(arena *scratch, const json_parse_config *cfg, const char *line,
                              size_t len, parsed_line *out)
{
    /* Boot 3 writes ISO-8601 with a zone, Boot 2 a local time without
     * one. Both match, but only a zoned one replaces the CRI timestamp. */
    if (len == 0 || !is_digit(line[0]))
        return false;
    bool        zoned = true;
    uint64_t    ts_ns = 0;
    /* The stamp is at most 35 bytes; the bound keeps the probe cheap. */
    const char *sp    = mem_find(line, ' ', len < 48 ? len : 48);
    if (!sp)
        return false;
    size_t ts_len = (size_t)(sp - line);
    if (!rfc3339_parse(line, ts_len, &ts_ns)) {
        if (ts_len != 10)
            return false;
        const char *sp2 = mem_find(sp + 1, ' ', len - ts_len - 1);
        if (!sp2)
            return false;
        size_t full = (size_t)(sp2 - line);
        char   stamp[48];
        if (full + 1 >= sizeof(stamp))
            return false;
        memcpy(stamp, line, full);
        stamp[full] = 'Z'; /* to satisfy the shape check only */
        uint64_t ignored;
        if (!rfc3339_parse(stamp, full + 1, &ignored))
            return false;
        zoned  = false;
        ts_len = full;
    }
    /* Padding is skipped a word at a time (swar_*), not byte by byte. */
    size_t i   = swar_skip_byte(line, ts_len, len, ' ');
    size_t lvl = i;
    while (i < len && line[i] >= 'A' && line[i] <= 'Z')
        i++;
    log_severity sev;
    if (i == lvl || !log_severity_parse(line + lvl, i - lvl, &sev))
        return false;

    i          = swar_skip_byte(line, i, len, ' ');
    size_t pid = i;
    i          = skip_digits(line, i, len);
    if (i == pid)
        return false;
    size_t pid_end = i;

    i = swar_skip_byte(line, i, len, ' ');
    if (i + 3 > len || memcmp(line + i, "---", 3) != 0)
        return false;
    i += 3;

    /* One or two bracketed tokens, padding trimmed; the last is the thread. */
    token braced[2];
    uint32_t nb = 0;
    while (nb < 2) {
        size_t at = swar_skip_byte(line, i, len, ' ');
        if (at >= len || line[at] != '[')
            break;
        size_t close_at = swar_find_byte(line, at + 1, len, ']');
        if (close_at == len)
            break;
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
    }
    if (nb == 0)
        return false;

    size_t logger = swar_skip_byte(line, i, len, ' ');
    i             = swar_find_byte(line, logger, len, ' ');
    if (i == logger)
        return false;
    size_t logger_end = i;

    /* The " : " between logger and message. */
    i = swar_skip_byte(line, i, len, ' ');
    if (i >= len || line[i] != ':')
        return false;
    i++;
    if (i < len && line[i] == ' ')
        i++;

    /* Matched: only now is `out` written. */
    add_named(scratch, out, cfg, "pid", line + pid, pid_end - pid);
    if (nb == 2)
        add_named(scratch, out, cfg, "application", braced[0].s, braced[0].len);
    add_named(scratch, out, cfg, "thread", braced[nb - 1].s, braced[nb - 1].len);
    add_named(scratch, out, cfg, "logger", line + logger, logger_end - logger);
    out->ts_ns  = ts_ns;
    out->has_ts = zoned;
    return accept(out, sev, line + i, len - i);
}

/* ------------------------------------------------------------- varnish -- */

/* varnishd's console (6.0 LTS through 9):
 *
 *   Debug: Version: varnish-6.0.18 revision 38d88c9e...
 *   Info: Child (27) said Warning: mlock() of VSM failed: Cannot allocate...
 *
 * Prefixes are Debug, Info, Error, Security and Cli; Warning appears only in
 * a relayed child line, whose inner level wins (the outer one is Error
 * during launch). Lines without a prefix ship as plain messages. The nginx
 * parser reads varnishncsa's access log. */
static const level_word VARNISH_LEVELS[] = {
    LW("Debug", LOG_SEV_DEBUG), LW("Info", LOG_SEV_INFO),     LW("Warning", LOG_SEV_WARN),
    LW("Error", LOG_SEV_ERROR), LW("Security", LOG_SEV_WARN), LW("Cli", LOG_SEV_INFO),
};

/* Parses a level such as "Info:" at the start of s. Sets *sev, and *skip to
 * the length of the level, its colon and one space. Returns false if s does
 * not start with a known level. */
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

    /* "Child (27) said Warning: ...": the relayed line's level wins. */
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

/* ------------------------------------------------------------- next.js -- */

/* `next start`: the framework's lines start with a glyph that gives the
 * severity ("  ✓ Ready in 143ms"); route-handler failures are a bare V8
 * stack on stderr, frames joined by ML_NODE:
 *
 *   Error: reservation failed for the current order
 *       at u (.next/server/app/api/boom/route.js:1:618)
 */
static const level_word NEXT_GLYPHS[] = {
    LW("\xe2\x9c\x93", LOG_SEV_INFO),  /* U+2713 check: Ready, Starting */
    LW("\xe2\x96\xb2", LOG_SEV_INFO),  /* U+25B2 triangle: the banner  */
    LW("\xe2\x9a\xa0", LOG_SEV_WARN),  /* U+26A0 warning sign          */
    LW("\xe2\xa8\xaf", LOG_SEV_ERROR), /* U+2A2F cross: next's errors  */
    LW("\xe2\x9c\x97", LOG_SEV_ERROR), /* U+2717 ballot x              */
    LW("\xe2\x97\x8b", LOG_SEV_DEBUG), /* U+25CB circle: dev compiles  */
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
        /* U+FE0F variation selector, when the warning sign carries one. */
        if (m + 3 <= len && memcmp(line + m, "\xef\xb8\x8f", 3) == 0)
            m += 3;
        if (m >= len || line[m] != ' ')
            return false;
        return accept(out, NEXT_GLYPHS[k].sev, line + m + 1, len - m - 1);
    }
    return line_error_led(line, len) && accept(out, LOG_SEV_ERROR, line, len);
}

/* ------------------------------------------------------------- callers -- */

/* A Go caller, path/file.go:NNN: a slash or dot before the last colon, and
 * only digits after it. */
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

/* -------------------------------------------------------------- zerolog -- */

/* zerolog's console encoding, Traefik v3's default:
 *
 *   2024-04-09T06:49:32Z INF Stats collection is enabled.
 *   2024-11-25T21:40:19+01:00 ERR pkg/server/router/tcp/router.go:407 > Error while peeking
 *
 * An RFC3339 clock with a zone (used), a three-letter level, an optional
 * caller and " > ", the message, then context pairs. Colors are on even
 * without a terminal, so escapes are stripped first. */
static const char *strip_ansi(arena *scratch, const char *s, size_t *len)
{
    char *dst = arena_alloc(scratch, *len);
    if (!dst)
        return nullptr;
    size_t o = 0;
    for (size_t i = 0; i < *len;) {
        if (s[i] == 0x1b && i + 1 < *len && s[i + 1] == '[') {
            i += 2;
            while (i < *len && (s[i] < 0x40 || s[i] > 0x7e))
                i++;
            if (i < *len)
                i++; /* the final byte, 'm' for a color */
            continue;
        }
        dst[o++] = s[i++];
    }
    *len = o;
    return dst;
}

static bool parse_zerolog_line(arena *scratch, const json_parse_config *cfg, const char *line,
                               size_t len, parsed_line *out)
{
    if (len == 0 || (line[0] != 0x1b && !is_digit(line[0])))
        return false;
    if (mem_find(line, 0x1b, len)) {
        size_t      plain_len = len;
        const char *plain     = strip_ansi(scratch, line, &plain_len);
        if (!plain)
            return false;
        line = plain;
        len  = plain_len;
    }

    const char *sp = mem_find(line, ' ', len < 48 ? len : 48); /* a stamp is <= 35 bytes */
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

    /* The caller, followed by " > ". It must look like path/file.go:NNN,
     * or a message's first word could be taken for it. */
    size_t tok = find_byte(line, i, len, ' ');
    if (tok + 2 < len && line[tok + 1] == '>' && line[tok + 2] == ' ' &&
        caller_shaped(line + i, tok - i)) {
        add_named(scratch, out, cfg, "caller", line + i, tok - i);
        i = tok + 3;
    }

    /* The message ends where the trailing run of pairs starts. */
    size_t run = len; /* start of the trailing pair run; len = none */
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

    size_t msg_end = run;
    while (msg_end > i && line[msg_end - 1] == ' ')
        msg_end--;
    if (run < len)
        lift_logfmt(scratch, out, cfg, line + run, len - run);

    out->ts_ns  = ts_ns;
    out->has_ts = true;
    return accept(out, lvl->sev, line + i, msg_end - i);
}

/* ----------------------------------------------------------------- node -- */

/* Node console formats, which can mix in one stream: NestJS, pino-pretty,
 * morgan's dev format, winston's simple format, and Error-led stacks.
 *
 *   [Nest] 1  - 08/24/2026, 3:49:28 PM     LOG [NoiseService] order 4 accepted
 *   [15:49:32.144] INFO (1): order accepted
 *   GET /missing 404 0.518 ms - 2
 *   info: shipment 4 scheduled
 *
 * Only the first three make AUTO pick this parser; prose can look like the
 * others. The clocks are local or partial, so the CRI timestamp is used. */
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
    /* Locale clock, shape only: "08/24/2026, 3:49:28 PM", or "24.08.2026,
     * 15:47:42" in German; ICU 72 puts U+202F before AM/PM. */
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
        if (i == d || i - d > 2 || i >= len || (part < 2 && line[i++] != ':'))
            return false;
    }
    if (i + 3 < len && line[i] == '\xe2' && line[i + 1] == '\x80' && line[i + 2] == '\xaf')
        i += 3; /* the narrow no-break space ICU 72 writes */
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
        lvl = LEVEL_IN(LEVELS, line + i, len - i, 0); /* a level that ends the line */
    if (!lvl)
        return false;
    i = skip_byte(line, i + lvl->len, len, ' ');

    /* Optional [Context]. */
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

    /* The trailing " +Nms" is the logger's time diff, not message text. */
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
    /* [HH:MM:ss.l], [epoch] or [yyyy-mm-dd HH:MM:ss.l +zzzz]; shape only. */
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
        return false; /* an epoch or a clock, not a word in brackets */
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

    /* (pid), (name/pid) or (pid on hostname) as one field, written only
     * once the colon matches. */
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
    /* METHOD /url status time ms - length */
    static const char *const METHODS[] = { "GET",    "HEAD",    "POST",  "PUT",   "DELETE",
                                           "PATCH",  "OPTIONS", "TRACE", "CONNECT" };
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
        return false; /* the length token is required */
    size_t by = i;
    while (i < len && line[i] != ' ' && line[i] != '\n')
        i++;
    if (by == i)
        return false;
    /* The length ends the first line; a multiline rule may have joined more
     * lines below it. */
    if (i != len && line[i] != '\n')
        return false;

    add_named(scratch, out, cfg, "method", line, m);
    add_named(scratch, out, cfg, "path", line + url, url_len);
    if (!no_status)
        add_named(scratch, out, cfg, "response_code", line + st, st_len);
    add_named(scratch, out, cfg, "duration_ms", line + tm, tm_len);
    /* morgan writes "-" for a response with no Content-Length. */
    if (!is_dash(line + by, i - by))
        add_named(scratch, out, cfg, "bytes", line + by, i - by);
    /* The status has three digits, so the first digit gives its class. */
    char c = line[st];
    return accept(out,
                  no_status || c < '4' ? LOG_SEV_INFO
                  : c == '4'           ? LOG_SEV_WARN
                                       : LOG_SEV_ERROR,
                  line, len);
}

/* The formats distinct enough for AUTO; escapes already stripped. */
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

/* NestJS, morgan and winston's cli format color even without a terminal, so
 * escapes are stripped first. nullptr when there were none. */
static const char *node_plain(arena *scratch, const char *line, size_t *len)
{
    if (!mem_find(line, 0x1b, *len < 8 ? *len : 8))
        return nullptr;
    return strip_ansi(scratch, line, len);
}

static bool parse_node_probe(arena *scratch, const json_parse_config *cfg, const char *line,
                             size_t len, parsed_line *out)
{
    size_t      plen  = len;
    const char *plain = node_plain(scratch, line, &plen);
    if (plain) {
        line = plain;
        len  = plen;
    }
    return node_probe_plain(scratch, cfg, line, len, out);
}

/* Once the stream is Node, also accept what prose can look like: winston's
 * "level: message" and Error-led stack heads. */
static bool parse_node_line(arena *scratch, const json_parse_config *cfg, const char *line,
                            size_t len, parsed_line *out)
{
    size_t      plen  = len;
    const char *plain = node_plain(scratch, line, &plen);
    if (plain) {
        line = plain;
        len  = plen;
    }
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
                sev = LOG_SEV_DEBUG; /* winston's request level */
                ok  = true;
            } else if (i == 5 && memcmp(line, "silly", 5) == 0) {
                sev = LOG_SEV_TRACE;
                ok  = true;
            }
        }
        if (ok) {
            i = skip_byte(line, i + 2, len, ' '); /* the cli format pads the level column */
            return accept(out, sev, line + i, len - i);
        }
    }
    /* The debug package without a terminal: an ISO clock with a zone (the
     * one Node clock that is used), the namespace, then prose. */
    if (is_digit(line[0])) {
        const char *sp = mem_find(line, ' ', len < 40 ? len : 40);
        uint64_t    ts_ns;
        if (sp && rfc3339_parse(line, (size_t)(sp - line), &ts_ns)) {
            size_t ns = (size_t)(sp - line) + 1;
            size_t i  = find_byte(line, ns, len, ' ');
            if (i > ns && i < len && mem_find(line + ns, ':', i - ns)) {
                add_named(scratch, out, cfg, "namespace", line + ns, i - ns);
                out->ts_ns  = ts_ns;
                out->has_ts = true;
                return accept(out, LOG_SEV_DEBUG, line + i + 1, len - i - 1);
            }
        }
    }

    /* "(node:1) [DEP0005] DeprecationWarning: ...": runtime warnings. */
    if (len > 8 && memcmp(line, "(node:", 6) == 0)
        return accept(out, LOG_SEV_WARN, line, len);
    return line_error_led(line, len) && accept(out, LOG_SEV_ERROR, line, len);
}

/* -------------------------------------------------------------- haproxy -- */

/* haproxy's formats, which mix in one stream: diagnostics, httplog and
 * tcplog lines from `log stdout format raw` (clock without a zone, not
 * used), and the kubernetes-ingress controller's Go log.
 *
 *   [NOTICE]   (1) : New worker (8) forked
 *   127.0.0.1:33318 [15/Oct/2003:08:31:57.130] px-http px-http/srv1 6559/0/7/147/6723 200 243
 *       - - ---- 5/3/3/1/0 0/0 "HEAD / HTTP/1.0"
 *   2024/07/26 20:23:24 INFO    controller/monitor.go:118  restart required
 */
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
    /* Releases before 2.4 put a day-of-year clock here: 283/143500. */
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

/* dd/Mon/yyyy:hh:mm:ss.mmm: the traffic lines' clock, shape only. */
static bool haproxy_clock(const char *s, size_t n)
{
    return n == 24 && shaped(s, "NN/MMM/NNNN:NN:NN:NN.NNN") && text_month(s + 3);
}

/* A timer token: digits, '-', '+' and '/'. Counts the slashes. */
static bool haproxy_timers(const char *s, size_t n, unsigned *slashes)
{
    *slashes = 0;
    if (n == 0)
        return false;
    for (size_t k = 0; k < n; k++) {
        char c = s[k];
        if (c == '/')
            (*slashes)++;
        else if (c != '-' && c != '+' && !is_digit(c))
            return false;
    }
    return true;
}

static bool haproxy_traffic(arena *scratch, const json_parse_config *cfg, const char *line,
                            size_t len, parsed_line *out)
{
    size_t i = 0;
    /* Optional syslog tag: "haproxy[674]: ". */
    if (len > 10 && memcmp(line, "haproxy[", 8) == 0) {
        const char *close = mem_find(line + 8, ']', len - 8);
        if (!close || (size_t)(close - line) + 2 >= len || close[1] != ':' || close[2] != ' ')
            return false;
        i = (size_t)(close - line) + 3;
    }

    size_t client     = i;
    size_t cstop      = len - i > 64 ? i + 64 : len; /* an address:port ends well before 64 */
    i                 = find_byte(line, i, cstop, ' ');
    size_t client_len = i - client;
    if (client_len < 4 || i >= len || line[i] != ' ' ||
        !mem_find(line + client, ':', client_len))
        return false;
    i++;
    if (i >= len || line[i] != '[')
        return false;
    const char *close = mem_find(line + i, ']', len - i);
    if (!close || !haproxy_clock(line + i + 1, (size_t)(close - (line + i + 1))))
        return false;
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

    size_t tm        = i;
    i                = find_byte(line, i, len, ' ');
    unsigned slashes = 0;
    if (!haproxy_timers(line + tm, i - tm, &slashes) || (slashes != 4 && slashes != 2))
        return false;
    bool http = slashes == 4;

    log_severity sev = LOG_SEV_INFO;
    if (http) {
        if (i >= len)
            return false;
        i++;
        size_t st = i;
        if (i < len && line[i] == '-')
            i++;
        i             = skip_digits(line, i, len);
        size_t st_len = i - st;
        /* %ST is three digits or -1; the bound also prevents overflow. */
        if (st_len == 0 || st_len > 4 || i >= len || line[i] != ' ')
            return false;
        long status = line[st] == '-' ? -1 : 0;
        if (status == 0)
            for (size_t k = st; k < st + st_len; k++)
                status = status * 10 + (line[k] - '0');
        sev = status < 0 || status >= 500 ? LOG_SEV_ERROR
              : status >= 400            ? LOG_SEV_WARN
                                         : LOG_SEV_INFO;
        add_named(scratch, out, cfg, "response_code", line + st, st_len);
        size_t by = ++i;
        i         = find_byte(line, i, len, ' ');
        add_named(scratch, out, cfg, "bytes", line + by, i - by);

        /* The request is the last quoted token. haproxy does not escape
         * quotes in it, so the opener is the first quote after a space,
         * scanning forward; scanning back would let a request choose it. */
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
    return accept(out, sev, line + client, len - client);
}

static bool haproxy_controller(arena *scratch, const json_parse_config *cfg, const char *line,
                               size_t len, parsed_line *out)
{
    /* 2024/07/26 20:23:24 INFO    controller/monitor.go:118  message */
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

    /* file.go:NNN, checked so a URL starting the message is not lifted. */
    size_t tok = find_byte(line, i, len, ' ');
    if (tok > i && tok < len && caller_shaped(line + i, tok - i)) {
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
    if (is_digit(line[0])) {
        if (haproxy_controller(scratch, cfg, line, len, out))
            return true;
        return haproxy_traffic(scratch, cfg, line, len, out);
    }
    if (line[0] == 'h')
        return haproxy_traffic(scratch, cfg, line, len, out);
    return false;
}

/* ----------------------------------------------------------------- nats -- */

/* nats-server's console: pid, a local clock (shape only), a level tag.
 *
 *   [7] 2025/02/05 23:24:52.677852 [INF] Starting nats-server
 */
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

/* ---------------------------------------------------------------- redis -- */

/* redis-server's console: pid:role, a local clock (shape only), then a
 * level character: . debug, - verbose, * notice, # warning.
 *
 *   1:M 06 Jan 2021 02:19:16.201 * Ready to accept connections
 */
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

    /* The day is printed unpadded: "6 Jan" and "06 Jan" both occur. */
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

/* ----------------------------------------------------------------- klog -- */

/* Kubernetes' klog text:
 *
 *   I0203 21:49:52.049002       1 util.go:96] "owning resource not found in cache" logger="..."
 *   I0824 12:00:00.000000       1 sync.go:123] trust/bundle "msg"="syncing bundle" "bundle"="b"
 *
 * The clock has no year or zone: shape only. The payload is a quoted message
 * with key="value" pairs, the older quoted-key form (optionally after a
 * logger name, as trust-manager before v0.11 writes), or plain text. */
static bool klog_header(const char *line, size_t len, log_severity *sev, size_t *payload)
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

    /* The pid is right-aligned in a seven-column field. */
    size_t i   = skip_byte(line, 21, len, ' ');
    size_t pid = i;
    i          = skip_digits(line, i, len);
    if (i == pid || i >= len || line[i] != ' ')
        return false;
    i++;
    /* file.go:123, with a directory under --add_dir_header. */
    size_t file  = i;
    bool   colon = false;
    while (i < len && line[i] != ']' && line[i] != ' ')
        colon |= line[i++] == ':';
    if (i == file || !colon || i >= len || line[i] != ']')
        return false;
    i++;
    if (i < len && line[i] == ' ')
        i++;
    *payload = i;
    return true;
}

/* The old klogr form: "msg"="..." "key"="value", keys quoted too. */
static void klog_quoted_pairs(arena *scratch, parsed_line *out, const json_parse_config *cfg,
                              const char *s, size_t n)
{
    const char *msg     = nullptr;
    size_t      msg_len = 0;

    for (size_t i = skip_byte(s, 0, n, ' '); i < n && s[i] == '"'; i = skip_byte(s, i, n, ' ')) {
        size_t ks   = i + 1;
        i           = find_byte(s, ks, n, '"');
        size_t klen = i - ks;
        if (i + 1 >= n || klen == 0 || s[i + 1] != '=')
            break;
        token v;
        bool  esc;
        i = pair_value(s, i + 2, n, false, &v, &esc);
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
}

static bool parse_klog_line(arena *scratch, const json_parse_config *cfg, const char *line,
                            size_t len, parsed_line *out)
{
    log_severity sev;
    size_t       at;
    if (!klog_header(line, len, &sev, &at))
        return false;

    const char *p = line + at;
    size_t      n = len - at;

    if (n && p[0] == '"') {
        /* The byte after the first quoted token shows which structured form
         * the line uses. */
        token  q;
        bool   esc;
        size_t e      = pair_value(p, 0, n, false, &q, &esc);
        bool   closed = q.len + 1 < n;
        if (closed && e < n && p[e] == '=') {
            /* "msg"="...": the quoted token was a key. */
            klog_quoted_pairs(scratch, out, cfg, p, n);
        } else if (closed) {
            /* "message" key="value" ... */
            if (esc) {
                const char *u = logfmt_unescape(scratch, q.s, &q.len);
                if (u)
                    q.s = u;
            }
            out->msg     = q.s;
            out->msg_len = q.len;
            if (e < n)
                lift_logfmt(scratch, out, cfg, p + e, n - e);
        } else {
            out->msg     = p;
            out->msg_len = n;
        }
    } else {
        /* A logger name, then the old quoted-key form; else plain text. */
        size_t pre = find_byte(p, 0, n, ' ');
        if (pre && pre + 2 < n && p[pre + 1] == '"' && !mem_find(p, '=', pre)) {
            add_named(scratch, out, cfg, "logger", p, pre);
            klog_quoted_pairs(scratch, out, cfg, p + pre + 1, n - pre - 1);
            if (out->msg == p + pre + 1) {
                /* No "msg" key after all: the whole payload is the message. */
                out->msg     = p;
                out->msg_len = n;
                out->field_count = 0;
            }
        } else {
            out->msg     = p;
            out->msg_len = n;
        }
    }

    out->severity = sev;
    out->matched  = true;
    return true;
}

/* ------------------------------------------------------------ postgres -- */

/* PostgreSQL's stderr log, and Pgpool-II's (same format, other prefix):
 *
 *   2026-09-07 11:03:56.166 UTC [81] postgres@postgres STATEMENT:  insert into users values (1)
 *   2026-09-07 13:03:56 CEST [81]: [5-1] user=postgres,db=postgres,app=psql,client=[local] ERROR:
 *   2026-09-07 11:03:56 UTC:10.0.0.5(52314):app@appdb:[81]:LOG:  connection authorized: ...
 *   2026-09-07 11:02:55: pid 249: ERROR:  failed to make persistent db connection
 *
 * The stamp, the operator's log_line_prefix, then a tag and ":  ". The tag
 * is a severity (LOG, ERROR, ...) or a part of the message above (DETAIL,
 * HINT, ...); it is searched for, not expected at a column.
 *
 * From the prefix, [%p] becomes pid, %u@%d user and db, key=value pairs keep
 * their names, pgpool's "%a pid %p" becomes process and pid, and the rest is
 * kept whole as `prefix`. [unknown] values are not lifted.
 *
 * The clock is used only with UTC, GMT or a numeric offset; CEST and the
 * like have no known offset. A part line has no severity and keeps its tag
 * in the message; joined behind its message, it loses the repeated prefix. */

/* Most frequent first. LOG_SEV_UNKNOWN marks a part, not a severity. */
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

/* Offsets of a line's parts. `sev` is LOG_SEV_UNKNOWN for a part tag. */
typedef struct {
    size_t       prefix; /* just past the stamp and its zone */
    size_t       tag;
    size_t       tag_len;
    size_t       msg;    /* past the colon and two spaces */
    log_severity sev;
    bool         has_ts;
    uint64_t     ts_ns;
} pg_head;

/* How far past the stamp the tag is searched for: well past real prefixes
 * (application name at most 63 bytes, host name 255), and a bound on what a
 * line without a tag costs the probe. */
static constexpr size_t PG_PREFIX_MAX = 384;

/* Parses the stamp and its zone, if any. Sets *end past both, and *has_ts
 * when the clock can be used. rfc3339_parse does not accept " UTC". */
static bool pg_stamp(const char *line, size_t len, size_t *end, bool *has_ts, uint64_t *ts_ns)
{
    /* 26 bytes: the stamp, the shortest tag and its colon. Byte 10 is checked
     * first because it rejects the ISO stamps with a 'T' at once. */
    if (len < 26 || line[10] != ' ' || !shaped(line, "NNNN-NN-NN NN:NN:NN"))
        return false;
    int year = two(line) * 100 + two(line + 2), mon = two(line + 5), day = two(line + 8);
    if (mon < 1 || mon > 12 || day < 1 || day > days_in_month(year, mon) || !clock_ok(line + 11))
        return false;
    int hh = two(line + 11), mi = two(line + 14), ss = two(line + 17);
    if (ss == 60) /* a leap second, clamped as rfc3339_parse clamps it */
        ss = 59;

    size_t   i    = 19;
    uint32_t frac = 0;
    if (line[i] == '.') { /* len covers it: the entry check reaches past here */
        static const uint32_t SCALE[9] = { 100000000u, 10000000u, 1000000u, 100000u, 10000u,
                                           1000u,      100u,      10u,      1u };
        size_t d = ++i;
        while (i < len && i - d < 9 && is_digit(line[i])) {
            frac += (uint32_t)(line[i] - '0') * SCALE[i - d];
            i++;
        }
        if (i == d)
            return false;
    }
    size_t clock_end = i;

    /* The zone: letters, or +HH, +HHMM or +HH:MM. It must end at a space,
     * a colon or the end of the line; otherwise it is the prefix. */
    int     offset   = 0; /* seconds; a day at most */
    bool    believed = false;
    size_t  zone_end = clock_end;
    if (i + 1 < len && line[i] == ' ') {
        size_t j = i + 1;
        if (line[j] == '+' || line[j] == '-') {
            int    oh = 0, om = 0;
            size_t d  = j + 1;
            if (d + 2 <= len && two_digits(line + d, &oh)) {
                d += 2;
                /* Minutes belong to the zone only if the zone ends after
                 * them: in "-03:10.0.0.5(52314):" the zone is -03 and a
                 * client address follows. */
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
        /* The bounds rfc3339_parse keeps: nanoseconds in a uint64 run out
         * in 2554, and an unrepresentable date is refused. */
        if (wall < 0 || wall > 18446744073LL || (wall == 18446744073LL && frac > 709551615u))
            return false;
        *ts_ns = (uint64_t)wall * 1000000000ull + frac;
    } else {
        *ts_ns = 0;
    }
    *has_ts = believed;
    *end    = zone_end;
    return true;
}

/* Parses the stamp and the tag, searching only the first line. */
static bool pg_head_parse(const char *line, size_t len, pg_head *h)
{
    size_t from;
    if (!pg_stamp(line, len, &from, &h->has_ts, &h->ts_ns))
        return false;
    h->prefix = from;

    size_t stop = len;
    if (len - from > PG_PREFIX_MAX + 12) /* the tag itself may straddle the bound */
        stop = from + PG_PREFIX_MAX + 12;
    const char *nl = mem_find(line + from, '\n', stop - from);
    if (nl)
        stop = (size_t)(nl - line);

    /* A known capital word, then ":  ". Only colons are examined, so a
     * line of another format costs a memchr or two. */
    for (size_t i = from; i < stop;) {
        const char *c = mem_find(line + i, ':', stop - i);
        if (!c)
            return false;
        size_t at = (size_t)(c - line);
        if (at + 3 <= len && line[at + 1] == ' ' && line[at + 2] == ' ') {
            size_t w = at;
            while (w > from && line[w - 1] >= 'A' && line[w - 1] <= 'Z')
                w--;
            const level_word *t = LEVEL_IN(PG_TAGS, line + w, at - w, 0);
            if (t) {
                h->tag     = w;
                h->tag_len = at - w;
                h->msg     = at + 3;
                h->sev     = t->sev;
                return true;
            }
        }
        i = at + 1;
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

/* PostgreSQL prints [unknown] for a value it does not know yet. */
static bool pg_known(const char *s, size_t n)
{
    return n > 0 && !(n == 9 && memcmp(s, "[unknown]", 9) == 0);
}

/* Strips the repeated stamp and prefix from each part line of a joined
 * record. Returns the input when unchanged, else a copy in the arena. */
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

    /* Tokens are split on spaces and colons ("%t:%r:%u@%d:[%p]:"), but a
     * word with '=' stays whole (client=2001:db8::1). Bare tokens wait: the
     * one before "pid" is pgpool's process name. `prefix` spans the first
     * to the last bare token, so a split address is whole again. */
    token    bare[16];
    uint32_t nbare      = 0;
    token    pid        = { 0 };
    token    process    = { 0 };
    bool     expect_pid = false;
    bool     last_bare  = false;
    size_t   pe         = h.tag;
    for (size_t p = h.prefix; p < pe;) {
        while (p < pe && (line[p] == ' ' || line[p] == ':'))
            p++;
        size_t s    = p;
        size_t word = find_byte(line, p, pe, ' ');
        p           = mem_find(line + s, '=', word - s) ? word : find_byte(line, p, word, ':');
        size_t e    = p;
        while (e > s && line[e - 1] == ':')
            e--;
        if (e == s)
            continue;
        const char *t = line + s;
        size_t      n = e - s;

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
            /* [81] is the pid; [5-1] is the %l line counter, skipped. */
            if (pg_all_digits(t + 1, n - 2)) {
                if (!pid.s) {
                    pid.s   = t + 1;
                    pid.len = n - 2;
                }
            }
            continue;
        }
        if (mem_find(t, '=', n)) {
            /* key=value, comma-separated: user=app,db=appdb,client=10.0.0.5 */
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

    /* A part keeps its tag in the message; a severity tag is dropped. */
    const char *m  = line + (h.sev == LOG_SEV_UNKNOWN ? h.tag : h.msg);
    size_t      mn = len - (size_t)(m - line);

    /* "duration: 202.081 ms  statement: ...": the number is a field. */
    if (mn > 10 && memcmp(m, "duration: ", 10) == 0) {
        size_t i = 10, ds = 10;
        while (i < mn && (is_digit(m[i]) || m[i] == '.'))
            i++;
        if (i > ds && i + 3 <= mn && memcmp(m + i, " ms", 3) == 0)
            add_named(scratch, out, cfg, "duration", m + ds, i - ds);
    }

    if (mem_find(m, '\n', mn))
        m = pg_strip_parts(scratch, m, &mn);

    out->ts_ns  = h.ts_ns;
    out->has_ts = h.has_ts;
    return accept(out, h.sev, m, mn);
}

static bool line_is_pairs(const char *s, size_t len);

/* Parses an istio-proxy stream. The sidecar writes its own lines and Envoy's
 * access log to the same stream, and the first byte tells them apart. Go's
 * standard logger and logfmt cover the rest. A logfmt line must be pairs
 * only, so that a line in another format is declined instead of being read
 * as stray key=value pairs. */
static bool parse_istio_mode(arena *scratch, const json_parse_config *cfg, const char *line,
                             size_t len, parsed_line *out)
{
    if (line[0] == '[')
        return parse_envoy_line(scratch, cfg, line, len, out);
    return parse_istio_line(scratch, cfg, line, len, out) ||
           parse_go_std_line(scratch, cfg, line, len, out) ||
           (line_is_pairs(line, len) && parse_logfmt_line(scratch, cfg, line, len, out));
}

/* Parses a Go program's stream: the standard logger first, then logfmt for
 * the lines its libraries write. A logfmt line must be pairs only. Otherwise,
 * under auto, a line in another format with a stray equals sign would be
 * claimed here, and the memo would not move to the right parser. */
static bool parse_go_mode(arena *scratch, const json_parse_config *cfg, const char *line,
                          size_t len, parsed_line *out)
{
    return parse_go_std_line(scratch, cfg, line, len, out) ||
           (line_is_pairs(line, len) && parse_logfmt_line(scratch, cfg, line, len, out));
}

/* Parses a Traefik stream. Traefik writes zerolog lines for itself and CLF
 * lines for its access log. */
static bool parse_traefik_mode(arena *scratch, const json_parse_config *cfg, const char *line,
                               size_t len, parsed_line *out)
{
    return parse_zerolog_line(scratch, cfg, line, len, out) ||
           parse_nginx_line(scratch, cfg, line, len, out);
}

typedef bool text_parser(arena *scratch, const json_parse_config *cfg, const char *line,
                         size_t len, parsed_line *out);

/* Each mode's config name and parser. TEXT_NONE has no parser, and text_detect
 * resolves TEXT_AUTO before any parsing. */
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

const char *text_mode_name(text_mode mode)
{
    return (size_t)mode < _Countof(MODES) ? MODES[mode].name : "none";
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

/* Whether the whole line is key=value pairs, at least two, quotes respected.
 * Unlike looks_like_pairs, it accepts quoted values with spaces. */
static bool line_is_pairs(const char *s, size_t len)
{
    unsigned pairs = 0;
    for (size_t i = skip_byte(s, 0, len, ' '); i < len; i = skip_byte(s, i, len, ' ')) {
        size_t key   = i;
        size_t kstop = len - i > 64 ? i + 64 : len; /* no logfmt key runs longer */
        while (i < kstop && key_char(s[i]))
            i++;
        if (i == key || i >= len || s[i] != '=')
            return false;
        token v;
        bool  esc;
        bool  quoted = i + 1 < len && s[i + 1] == '"';
        i            = pair_value(s, i + 1, len, false, &v, &esc);
        if (quoted && v.s + v.len == s + len)
            return false; /* the closing quote is missing */
        pairs++;
    }
    return pairs >= 2;
}

text_mode text_detect(arena *scratch, const json_parse_config *cfg, const char *line, size_t len,
                      parsed_line *out, text_mode hint)
{
    if (!g_keyclass_ready)
        keyclass_init();
    if (len == 0)
        return TEXT_NONE;

    /* The hint may only speed up the result, never change it, so logfmt
     * keeps its all-pairs gate and node accepts only what its chain probe
     * accepts. A declined hint falls through to the chain, so a container
     * that changes format is detected on the line that changed. */
    if (hint != TEXT_NONE && hint != TEXT_AUTO) {
        bool won = hint == TEXT_LOGFMT ? line_is_pairs(line, len) &&
                                             parse_logfmt_line(scratch, cfg, line, len, out)
                   : hint == TEXT_NODE ? parse_node_probe(scratch, cfg, line, len, out)
                                       : text_parse(hint, scratch, cfg, line, len, out);
        if (won)
            return hint;
    }

    /* Most specific first, so a spring line with pairs is named spring.
     * Each parser leaves `out` untouched when it declines. The first-byte
     * tests repeat each parser's first check to save the call. */
    char c0     = line[0];
    bool digit0 = is_digit(c0);

    if (digit0 && parse_spring_line(scratch, cfg, line, len, out))
        return TEXT_SPRING;
    /* The stamp (space between date and clock, no T) and the tag tell
     * postgres from the other date-led formats. */
    if (digit0 && len > 4 && line[4] == '-' && parse_postgres_line(scratch, cfg, line, len, out))
        return TEXT_POSTGRES;
    if ((c0 == 'I' || c0 == 'W' || c0 == 'E' || c0 == 'F') &&
        parse_klog_line(scratch, cfg, line, len, out))
        return TEXT_KLOG;
    if (c0 == '[' && parse_nats_line(scratch, cfg, line, len, out))
        return TEXT_NATS;
    /* Before haproxy, whose ingress controller also writes Go's standard
     * log: such a line must be named go, or an istio sidecar starting with
     * one would be remembered as haproxy. */
    if (digit0 && parse_go_std_line(scratch, cfg, line, len, out))
        return TEXT_GO;
    /* Before envoy, which would also accept haproxy's diagnostics. */
    if ((c0 == '[' || digit0 || c0 == 'h') &&
        parse_haproxy_line(scratch, cfg, line, len, out))
        return TEXT_HAPROXY;
    /* Before envoy, which would accept pino-pretty's clock. Only the
     * distinct Node formats count here; winston's "info: ..." does not. */
    if ((c0 == '[' || c0 == 0x1b || (c0 >= 'A' && c0 <= 'Z')) &&
        parse_node_probe(scratch, cfg, line, len, out))
        return TEXT_NODE;
    /* An envoy line yields TEXT_ISTIO: only that mode also reads the
     * sidecar's own lines, and for plain Envoy it parses the same. */
    if (c0 == '[' && parse_envoy_line(scratch, cfg, line, len, out))
        return TEXT_ISTIO;
    if (parse_nginx_line(scratch, cfg, line, len, out)) {
        /* A Traefik tail: TEXT_ZEROLOG reads both of Traefik's formats. */
        for (uint32_t f = 0; f < out->field_count; f++)
            if (out->fields[f].key_len == 6 && memcmp(out->fields[f].key, "router", 6) == 0)
                return TEXT_ZEROLOG;
        return TEXT_NGINX;
    }
    if (digit0 && parse_redis_line(scratch, cfg, line, len, out))
        return TEXT_REDIS;
    /* Not on a bare "Error:" line, which also starts a Node stack; E and W
     * only as a child relay. varnishd starts with a "Debug:" line anyway. */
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
    /* logfmt last, only for a line made wholly of pairs. */
    if (line_is_pairs(line, len) && parse_logfmt_line(scratch, cfg, line, len, out))
        return TEXT_LOGFMT;
    return TEXT_NONE;
}
