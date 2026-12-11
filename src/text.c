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

/* Every way of not adding the field, and of adding less than the value, marks
 * the line's lift incomplete: see parsed_line. */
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

/* A field whose name may have been seen on this line already, or whose value
 * is too long to keep whole. */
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
        /* Cut on a code-point boundary, then say it was cut -- the same two
         * things the JSON path does. Clamping the length alone severs a
         * multi-byte character, and the value reaches a sink as invalid UTF-8
         * for something downstream to replace with U+FFFD: corrupted at the
         * end, and with nothing to show it was ever longer.
         *
         * The result does not fit in the line being parsed, so it goes in the
         * scratch arena, which lives as long as the parse. */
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

/* Nearly every field is a name not seen before with a value that fits: four
 * stores. `bit` is the name's fingerprint, worked out where the name is
 * known -- for a parser's literal names, by the compiler (add_field below). */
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

    /* One field per name, and the first one is what it keeps -- the same rule
     * the JSON lifter applies (parse.c), for the same reason and with the same
     * answer.
     *
     * Text formats produce repeats where JSON documents rarely do. A logged
     * command line is the ordinary case: `--source=a --source=b` is two
     * perfectly good logfmt pairs with one key. Cloud Logging's payload is a
     * protobuf Struct, whose fields are a map, and the parser in front of it
     * refuses a repeated key outright -- 400 "Repeated map key", which fails
     * the whole request rather than the entry that caused it, and is not
     * retried. One command line in a batch takes every other entry with it;
     * seen at 264 records for a single line.
     *
     * Gated on a fingerprint rather than scanning every time. Walking what has
     * been collected so far costs an envoy line -- twenty-odd fields -- about a
     * fifth of its parse, and a repeat is rare; the bloom turns the ordinary
     * line into one hash and one bit test. */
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

/* A field under one of the parser's own names, which must be a string literal
 * ("" name does not compile with anything else). The compiler works out both
 * the fingerprint and whether the name is plain, which is then known without a
 * byte of it being looked at again, here or in any sink. */
#define add_named(scratch, out, cfg, name, val, val_len)                                     \
    add_field_bit((scratch), (out), (cfg), "" name, sizeof(name) - 1,                        \
                  record_name_is_plain("" name, sizeof(name) - 1), (val), (val_len),         \
                  key_bloom_bit("" name, sizeof(name) - 1))

/* What a key is made of, looked up rather than range-compared: the pair
 * walkers run this on nearly every byte of every logfmt line the fleet
 * writes. Filled once, from the entry points; single-threaded, per util.h. */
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

/* Whether a run of key characters is a key: it has a letter or a digit in
 * it. "-", "." and "_" are key characters and are not names, and a line of
 * code in a program's output is where they turn up in front of an equals
 * sign -- "bytes -= n", "x.=y" -- to be lifted as a field no destination
 * can name. Nearly every key begins with a letter, which settles it. */
static bool key_is_a_name(const char *k, size_t len)
{
    for (size_t i = 0; i < len; i++)
        if (k[i] != '_' && k[i] != '.' && k[i] != '-')
            return true;
    return false;
}

/* key=value, key="value with spaces". Anything that is not a pair is skipped
 * rather than treated as an error: a logfmt line is usually a sentence with
 * some pairs at the end. */
/* A quoted Go value with its escapes resolved, in the scratch arena, which
 * lives as long as the parse. nullptr on allocation failure, in which case the
 * caller keeps the raw bytes: escaped is still readable. Only the escapes
 * Go's quoting writes are decoded; anything else keeps its backslash. */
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

static uint32_t lift_logfmt(arena *scratch, parsed_line *out, const json_parse_config *cfg,
                            const char *s,
                            size_t len)
{
    uint32_t added = 0;

    for (size_t i = 0; i < len;) {
        if (!key_char(s[i])) {
            i++;
            continue;
        }
        size_t key_start = i;
        while (i < len && key_char(s[i]))
            i++;
        if (i >= len || s[i] != '=' || i == key_start ||
            !key_is_a_name(s + key_start, i - key_start)) {
            /* Not a pair; skip to the next separator so a word containing no
             * '=' is not rescanned character by character. */
            while (i < len && s[i] != ' ' && s[i] != '\t')
                i++;
            continue;
        }

        size_t key_len = i - key_start;
        i++; /* the '=' */

        size_t val_start;
        size_t val_len;
        bool   escaped = false;
        if (i < len && s[i] == '"') {
            i++;
            val_start = i;
            while (i < len && s[i] != '"') {
                /* Go quotes its quotes: err="a \"b\" c" must not end at b. */
                if (s[i] == '\\' && i + 1 < len) {
                    escaped = true;
                    i++;
                }
                i++;
            }
            val_len = i - val_start;
            if (i < len)
                i++; /* the closing quote */
        } else {
            val_start = i;
            while (i < len && s[i] != ' ' && s[i] != '\t')
                i++;
            val_len = i - val_start;
        }

        const char *val = s + val_start;
        if (escaped) {
            const char *u = logfmt_unescape(scratch, val, &val_len);
            if (u)
                val = u;
        }
        if (add_field(scratch, out, cfg, s + key_start, key_len, val, val_len))
            added++;
    }
    return added;
}

/* logfmt as a first-class format rather than as a bag of pairs.
 *
 * Grafana, Loki and most of the Go ecosystem write
 *
 *   logger=cleanup t=2026-08-22T13:30:12Z level=info msg="Completed cleanup jobs" duration=1.8ms
 *
 * which carries everything a record needs: a timestamp, a severity and a
 * message, plus context. Treating those three as ordinary fields would leave
 * the record with no level, no time of its own, and the whole line as its
 * message -- which is exactly how such logs look in a viewer that does not
 * know the format. So the same key lists the JSON path uses decide which pairs
 * are the record itself and which are context. */
static bool parse_logfmt_line(arena *scratch, const json_parse_config *cfg, const char *line,
                              size_t len, parsed_line *out)
{
    uint32_t pairs = 0;

    /* Tracked locally rather than through out->msg, so that this does not
     * depend on what a parser that ran earlier left behind. */
    const char *msg     = nullptr;
    size_t      msg_len = 0;
    /* The best rank seen for each, so that the configured order decides
     * which key wins rather than the order the line was written in. */
    uint32_t ts_rank  = UINT32_MAX;
    uint32_t sev_rank = UINT32_MAX;
    uint32_t msg_rank = UINT32_MAX;

    for (size_t i = 0; i < len;) {
        if (!key_char(line[i])) {
            i++;
            continue;
        }
        size_t key_start = i;
        while (i < len && key_char(line[i]))
            i++;
        if (i >= len || line[i] != '=' || i == key_start ||
            !key_is_a_name(line + key_start, i - key_start)) {
            while (i < len && line[i] != ' ' && line[i] != '\t')
                i++;
            continue;
        }

        const char *key     = line + key_start;
        size_t      key_len = i - key_start;
        i++;

        size_t val_start, val_len;
        bool   escaped = false;
        if (i < len && line[i] == '"') {
            i++;
            val_start = i;
            while (i < len && line[i] != '"') {
                if (line[i] == '\\' && i + 1 < len) {
                    escaped = true;
                    i++;
                }
                i++;
            }
            val_len = i - val_start;
            if (i < len)
                i++;
        } else {
            val_start = i;
            while (i < len && line[i] != ' ' && line[i] != '\t')
                i++;
            val_len = i - val_start;
        }

        const char *val = line + val_start;
        if (escaped) {
            const char *u = logfmt_unescape(scratch, val, &val_len);
            if (u)
                val = u;
        }
        pairs++;

        /* By the configured order, not by which key the line happened to
         * write first: parse.c ranks these lists and a line carrying both
         * `timestamp` and `time` must not be stamped from one of them here
         * and the other there. */
        uint32_t tr = parse_key_rank(cfg->time_keys, cfg->time_key_count, key, key_len);
        if (tr < ts_rank) {
            uint64_t ns;
            /* Zero is an unset field, not the first instant of 1970 -- the
             * same reading parse.c gives it. */
            if (parse_ts_from_text(val, val_len, &ns) && ns != 0) {
                out->lift_incomplete |= ts_rank != UINT32_MAX; /* the one it displaces */
                ts_rank         = tr;
                out->ts_ns      = ns;
                out->has_ts     = true;
                out->ts_key     = key;
                out->ts_key_len = (uint32_t)key_len;
                out->ts_val     = val;
                out->ts_val_len = (uint32_t)val_len;
                continue;
            }
        }
        uint32_t sr = parse_key_rank(cfg->severity_keys, cfg->severity_key_count, key, key_len);
        if (sr < sev_rank) {
            log_severity sev;
            if (log_severity_parse(val, val_len, &sev)) {
                out->lift_incomplete |= sev_rank != UINT32_MAX;
                sev_rank      = sr;
                out->severity = sev;
                continue;
            }
        }
        uint32_t mr = parse_key_rank(cfg->message_keys, cfg->message_key_count, key, key_len);
        if (mr < msg_rank) {
            out->lift_incomplete |= msg_rank != UINT32_MAX;
            msg_rank = mr;
            msg      = val;
            msg_len  = val_len;
            continue;
        }

        if (cfg->lift_fields)
            add_field(scratch, out, cfg, key, key_len, val, val_len);
    }

    if (pairs == 0)
        return false;

    /* No message key: the line itself is the message. Better than an empty
     * record, and it is what the line means. */
    out->msg     = msg ? msg : line;
    out->msg_len = msg ? msg_len : len;
    out->matched = true;
    return true;
}

/* --------------------------------------------------------------- istio -- */

/* The sidecar's own lines:
 *
 *   2026-08-22T13:10:33.737257Z\terror\tcontrollers\tmessage\tkey=value
 *
 * The scope is optional -- some components leave it out -- so the message is
 * "everything after the level, minus a leading scope if there is more than one
 * field left".
 */
/* Whether a chunk is a run of key=value pairs rather than prose: every
 * whitespace-separated token in it carries an '='. Istio puts its structured
 * context in a tab-separated chunk of its own at the end of the line, and
 * telling that chunk from the message is the difference between
 *
 *   msg="connected to ... svc:15012\tid=2"  with id=2 also in the metadata
 *
 * and the message actually being the message. */
static bool looks_like_pairs(const char *s, size_t len)
{
    if (len == 0)
        return false;

    size_t i = 0;
    while (i < len) {
        while (i < len && s[i] == ' ')
            i++;
        if (i >= len)
            break;
        size_t start = i;
        while (i < len && s[i] != ' ')
            i++;
        /* A tab inside the token means the chunk holds message text glued to
         * a pair; judging it all-pairs would drop the text from the record. */
        if (!mem_find(s + start, '=', i - start) || mem_find(s + start, '\t', i - start))
            return false;
    }
    return true;
}

/* The sidecar's own lines:
 *
 *   2026-08-22T13:10:33.737257Z\terror\tcontrollers\tmessage\tkey=value
 *
 * Both the scope and the trailing pairs are optional, and the message may
 * contain anything including tabs-worth of punctuation -- so the body is split
 * on tabs and the pieces identified by shape rather than by position alone.
 */
static bool parse_istio_line(arena *scratch, const json_parse_config *cfg, const char *line,
                             size_t len, parsed_line *out)
{
    /* The line opens with an RFC3339 stamp, which starts with a digit and is
     * at most 35 bytes, so a first tab past 40 cannot open an istio line --
     * and bounding the search is what keeps the AUTO probe's cost flat for
     * prose of any length. */
    if (len == 0 || line[0] < '0' || line[0] > '9')
        return false;
    const char *t1 = mem_find(line, '\t', len < 40 ? len : 40);
    if (!t1)
        return false;

    /* Into a local first: both tabs have to exist before anything touches
     * `out`, or a declined line leaves a timestamp behind for the cascade
     * after this parser to trust. */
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

    /* What is left, split on tabs. */
    const char *body     = t2 + 1;
    size_t      body_len = rest_len - lvl_len - 1;

    token chunk[4];
    uint32_t n = 0;
    for (size_t i = 0; i <= body_len && n < _Countof(chunk);) {
        /* The last slot takes everything that is left. Splitting into it as
         * usual and then stopping would drop the remainder of the line from
         * the message entirely -- which is what happens to any istio line
         * whose message contains a tab of its own. */
        bool        last = n + 1 == _Countof(chunk);
        const char *tab  = last ? nullptr : mem_find(body + i, '\t', body_len - i);
        size_t      end  = tab ? (size_t)(tab - body) : body_len;
        chunk[n].s      = body + i;
        chunk[n].len    = end - i;
        n++;
        if (!tab)
            break;
        i = end + 1;
    }
    if (n == 0)
        return false;
    /* A tab that ends the line leaves an empty last chunk, which is not a
     * message: without this the real message is filed as the scope. */
    if (n > 1 && chunk[n - 1].len == 0)
        n--;

    /* A trailing chunk of pairs is context, not part of the message. */
    if (n > 1 && looks_like_pairs(chunk[n - 1].s, chunk[n - 1].len)) {
        lift_logfmt(scratch, out, cfg, chunk[n - 1].s, chunk[n - 1].len);
        n--;
    }

    /* With two or more chunks left, the first is the scope: it is a short
     * identifier and the message is everything after it. With one, there is no
     * scope -- keeping the content as the message beats guessing. */
    uint32_t first = 0;
    if (n >= 2) {
        add_named(scratch, out, cfg, "scope", chunk[0].s, chunk[0].len);
        first = 1;
    }

    out->msg     = chunk[first].s;
    out->msg_len = (size_t)((chunk[n - 1].s + chunk[n - 1].len) - chunk[first].s);
    out->matched = true;
    (void)scratch;
    return true;
}

/* ------------------------------------------------------- go std logger -- */

/* "2026/08/22" -- the date Go's standard logger leads with. */
static bool go_std_date(const char *s, size_t n)
{
    if (n != 10 || s[4] != '/' || s[7] != '/')
        return false;
    for (size_t i = 0; i < n; i++)
        if (i != 4 && i != 7 && (s[i] < '0' || s[i] > '9'))
            return false;
    return true;
}

/* "13:20:12", or "13:20:12.123456" under the Lmicroseconds flag. */
static bool go_std_clock(const char *s, size_t n)
{
    if (n != 8 && (n < 10 || n > 15 || s[8] != '.'))
        return false;
    if (s[2] != ':' || s[5] != ':')
        return false;
    for (size_t i = 0; i < n; i++) {
        if (i == 2 || i == 5 || i == 8)
            continue;
        if (s[i] < '0' || s[i] > '9')
            return false;
    }
    return true;
}

/* "server.go:42:" as the Lshortfile flag writes it before the message, or
 * "pkg/file.go:118" bare, which is where the haproxy ingress controller puts
 * it after the level -- ".go:<digits>" with an optional trailing colon, a
 * tail a URL's port never wears. Llongfile makes the front a full path, so
 * only the tail is shape. */
static bool go_std_caller(const char *s, size_t n)
{
    if (n > 1 && s[n - 1] == ':')
        n--;
    if (n < 6)
        return false;
    size_t i = n;
    while (i > 0 && s[i - 1] >= '0' && s[i - 1] <= '9')
        i--;
    if (i == n || i < 5 || s[i - 1] != ':')
        return false;
    return memcmp(s + i - 4, ".go:", 4) == 0;
}

/* A token that is a level and not the first word of a sentence: bare only in
 * upper case ("INFO", slog's "DEBUG+3"), any case with the colon somebody who
 * writes log.Printf("error: ...") meant as one. Without that line, every
 * message that happens to open with the word "error" would lose its first
 * word and gain a severity it never claimed. And a word either way: the
 * numbers log_severity_parse also reads -- syslog's, bunyan's -- are what a
 * printf'd message opens with, a count or a status. */
static bool go_std_level(const char *s, size_t n, log_severity *sev)
{
    if (n == 0 || (unsigned char)((s[0] | 0x20) - 'a') > 'z' - 'a')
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

/* Go's standard logger: "2026/08/22 13:20:12 INFO message key=value". What a
 * Go binary writes when nobody chose a logging library, and one of the istio
 * sidecar's three voices. The clock is local and zoneless, so the CRI
 * timestamp is believed instead. Everything after it is optional: a level
 * (log itself never writes one -- slog's default handler and printf
 * conventions do), and the file:line the Lshortfile flag inserts, which is
 * lifted as a field rather than left to open every message differently. */
static bool parse_go_std_line(arena *scratch, const json_parse_config *cfg, const char *line,
                              size_t len,
                              parsed_line *out)
{
    /* date, clock -- two exactly-shaped tokens; whatever follows is payload. */
    size_t at = 0, tokens = 0, starts[2] = { 0 }, lens[2] = { 0 };
    while (at < len && tokens < 2) {
        while (at < len && line[at] == ' ')
            at++;
        starts[tokens] = at;
        while (at < len && line[at] != ' ')
            at++;
        lens[tokens] = at - starts[tokens];
        tokens++;
    }
    if (tokens < 2 || !go_std_date(line + starts[0], lens[0]) ||
        !go_std_clock(line + starts[1], lens[1]))
        return false;

    while (at < len && line[at] == ' ')
        at++;
    /* A bracket here is a different voice wearing the same clock -- nginx's
     * error log puts its [level] there -- and is not claimed. */
    if (at < len && line[at] == '[')
        return false;

    /* Committed from here: the optional tokens below leave `out` alone when
     * they decline, so the walk writes as it goes. */
    size_t tok = at, tlen = 0;
    while (at + tlen < len && line[at + tlen] != ' ')
        tlen++;
    if (go_std_caller(line + tok, tlen)) {
        add_named(scratch, out, cfg, "caller", line + tok,
                  line[tok + tlen - 1] == ':' ? tlen - 1 : tlen);
        at = tok + tlen;
        while (at < len && line[at] == ' ')
            at++;
        tok  = at;
        tlen = 0;
        while (at + tlen < len && line[at + tlen] != ' ')
            tlen++;
    }

    log_severity sev;
    if (go_std_level(line + tok, tlen, &sev)) {
        out->severity = sev;
        at            = tok + tlen;
        while (at < len && line[at] == ' ')
            at++;
        /* The haproxy ingress controller orders it the other way round --
         * level first, then the file:line. */
        tok  = at;
        tlen = 0;
        while (at + tlen < len && line[at + tlen] != ' ')
            tlen++;
        if (go_std_caller(line + tok, tlen)) {
            add_named(scratch, out, cfg, "caller", line + tok,
                      line[tok + tlen - 1] == ':' ? tlen - 1 : tlen);
            at = tok + tlen;
            while (at < len && line[at] == ' ')
                at++;
        }
    }

    lift_logfmt(scratch, out, cfg, line + at, len - at);

    out->msg     = line + at;
    out->msg_len = len - at;
    out->matched = true;
    return true;
}

/* --------------------------------------------------------------- envoy -- */

/* Envoy's default access log line is positional, with three kinds of token:
 * [bracketed], "quoted", and bare. Splitting on that alone gets every field
 * without knowing what any of them mean. */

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
            /* Delimited spans are the long ones -- a request id is 36 bytes,
             * a route name longer -- which is where memchr earns its setup;
             * the bare words below are short and keep the plain walk. */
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

/* The field at each position, in Istio's default access log format. nullptr means
 * "present but not worth lifting" -- the addresses and the request id are
 * mostly noise, and every lifted field costs bytes on every line. */
/* The three lifted out of the request line, which is one token rather than
 * three and so cannot be described by position above. Named here so that the
 * parser and the list it can be asked for are the same strings. */
/* Name and length together, so a constant is never measured with strlen on
 * every line of every access log. */
typedef struct {
    const char *name;
    uint8_t     len;
} envoy_field;

#define EF(s) { s, sizeof(s) - 1 }
#define EF_SKIP { nullptr, 0 }

static const envoy_field ENVOY_REQUEST_FIELDS[] = { EF("method"), EF("path"), EF("protocol") };

/* Vanilla Envoy's default format has no details/termination/transport
 * columns; thirteen tokens against Istio's twenty-plus. */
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

uint32_t text_access_log_fields(const char **out, uint32_t cap)
{
    uint32_t n = 0;
    for (size_t i = 0; i < _Countof(ENVOY_REQUEST_FIELDS) && n < cap; i++)
        out[n++] = ENVOY_REQUEST_FIELDS[i].name;
    for (size_t i = 0; i < _Countof(ENVOY_FIELDS) && n < cap; i++) {
        if (ENVOY_FIELDS[i].name)
            out[n++] = ENVOY_FIELDS[i].name;
    }
    return n;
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

    /* [start_time] -- an access line always opens with the clock. */
    uint64_t ts_ns  = 0;
    bool     has_ts = rfc3339_parse(tok[0].s, tok[0].len, &ts_ns);

    /* [ts][pid][level][component] -- the proxy's own log rather than an
     * access line. Its clock is the access log's when Envoy writes it, but
     * the shape alone is claim enough; a zoneless clock is not believed. */
    if (n >= 4 && tok[1].len > 0 && tok[1].s[-1] == '[' && tok[2].s[-1] == '[' &&
        tok[3].s[-1] == '[') {
        bool digits = true;
        for (size_t k = 0; k < tok[1].len; k++)
            if (tok[1].s[k] < '0' || tok[1].s[k] > '9')
                digits = false;
        log_severity own;
        if (digits && log_severity_parse(tok[2].s, tok[2].len, &own)) {
            const char *m = tok[3].s + tok[3].len;
            if (m < end && *m == ']')
                m++;
            if (m < end && *m == ' ')
                m++;
            add_named(scratch, out, cfg, "component", tok[3].s, tok[3].len);
            if (has_ts) {
                out->ts_ns  = ts_ns;
                out->has_ts = true;
            }
            out->severity = own;
            out->msg      = m;
            out->msg_len  = (size_t)(end - m);
            out->matched  = true;
            return true;
        }
    }

    if (!has_ts) {
        /* [INFO] plugin/reload: ... -- CoreDNS, and whoever else leads with
         * a bare severity word in brackets. The level and the prose are
         * real; access fields invented from prose (response_code="Running")
         * are not, which is what falling through here used to do. A worded
         * level only: "[7]" is nats's pid, not syslog's seventh severity. */
        log_severity bare;
        if (tok[0].len == 0 || !((tok[0].s[0] >= 'A' && tok[0].s[0] <= 'Z') ||
                                 (tok[0].s[0] >= 'a' && tok[0].s[0] <= 'z')) ||
            !log_severity_parse(tok[0].s, tok[0].len, &bare))
            return false;
        const char *m = tok[0].s + tok[0].len;
        if (m < end && *m == ']')
            m++;
        if (m < end && *m == ' ')
            m++;
        out->severity = bare;
        out->msg      = m;
        out->msg_len  = (size_t)(end - m);
        out->matched  = true;
        return true;
    }

    if (n < 3)
        return false;
    /* Envoy's shape or nothing: a quoted request line and a numeric status.
     * A hand-rolled "[<clock>] message" prefix is common, and read as an
     * access log its words become response codes and byte counts. */
    if (tok[1].s == line || tok[1].s[-1] != '"' || tok[2].len == 0)
        return false;
    for (size_t k = 0; k < tok[2].len; k++)
        if (tok[2].s[k] < '0' || tok[2].s[k] > '9')
            return false;
    out->ts_ns  = ts_ns;
    out->has_ts = true;

    /* "GET /ok HTTP/1.1" */
    const char *req      = tok[1].s;
    size_t      req_len  = tok[1].len;
    const char *sp1      = mem_find(req, ' ', req_len);
    if (sp1) {
        size_t      method_len = (size_t)(sp1 - req);
        const char *after      = sp1 + 1;
        size_t      after_len  = req_len - method_len - 1;
        const char *sp2        = mem_find(after, ' ', after_len);
        const envoy_field *rf = ENVOY_REQUEST_FIELDS;
        /* "-" is Envoy's placeholder here as everywhere else: a TCP line
         * writes "- - -" for the request it never saw. */
        if (!(method_len == 1 && req[0] == '-'))
            add_field(scratch, out, cfg, rf[0].name, rf[0].len, req, method_len);
        if (sp2) {
            size_t path_len = (size_t)(sp2 - after);
            size_t proto_len = after_len - path_len - 1;
            if (!(path_len == 1 && after[0] == '-'))
                add_field(scratch, out, cfg, rf[1].name, rf[1].len, after, path_len);
            if (!(proto_len == 1 && sp2[1] == '-'))
                add_field(scratch, out, cfg, rf[2].name, rf[2].len, sp2 + 1, proto_len);
        } else if (!(after_len == 1 && after[0] == '-')) {
            add_field(scratch, out, cfg, rf[1].name, rf[1].len, after, after_len);
        }
    }

    const envoy_field *table = n >= 16 ? ENVOY_FIELDS : ENVOY_FIELDS_VANILLA;
    uint32_t table_len = n >= 16 ? (uint32_t)_Countof(ENVOY_FIELDS)
                                 : (uint32_t)_Countof(ENVOY_FIELDS_VANILLA);
    for (uint32_t i = 2; i < n && i < table_len; i++) {
        if (!table[i].name || tok[i].len == 0)
            continue;
        /* Envoy writes "-" for a field it has no value for. */
        if (tok[i].len == 1 && tok[i].s[0] == '-')
            continue;
        add_field(scratch, out, cfg, table[i].name, table[i].len, tok[i].s, tok[i].len);
    }

    /* The status code is the one thing here that everybody wants to filter on,
     * and an access log with no severity of its own is hard to look at. This
     * is derived rather than reported -- 5xx is an error, 4xx is a warning --
     * trusted from the position alone because this parser knows the format;
     * the pipeline applies the same map to a lifted status or response_code
     * field when no parser read a level (parse_severity_from_fields). */
    char c = tok[2].s[0];
    if (c == '5')
        out->severity = LOG_SEV_ERROR;
    else if (c == '4')
        out->severity = LOG_SEV_WARN;
    else if (c == '2' || c == '3')
        out->severity = LOG_SEV_INFO;

    out->msg     = line;
    out->msg_len = len;
    out->matched = true;
    return true;
}

/* -------------------------------------------------------------- nginx -- */

/* One container, two formats, told apart by their first bytes: the access
 * log (stdout, "combined") opens with the client address, the error log
 * (stderr) with a slash-dated local timestamp.
 *
 *   10.244.0.1 - - [24/Aug/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 615 "-" "curl/8.0"
 *   2026/08/24 10:00:00 [error] 29#29: *1 open() "..." failed (2: ...), client: 10.244.0.1, ...
 *
 * The docker entrypoint's own chatter matches neither and ships as plain
 * messages, per the nothing-is-dropped rule. */

static const char NGX_MONTHS[] = "JanFebMarAprMayJunJulAugSepOctNovDec";

/* Days since the epoch for a civil date -- Howard Hinnant's algorithm, the
 * same arithmetic rfc3339_parse uses internally but out of reach there. */
static int64_t ngx_days_from_civil(int y, int m, int d)
{
    y -= m <= 2;
    int      era = (y >= 0 ? y : y - 399) / 400;
    unsigned yoe = (unsigned)(y - era * 400);
    unsigned doy = (unsigned)((153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1);
    unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return (int64_t)era * 146097 + (int64_t)doe - 719468;
}

static bool ngx_two(const char *s, int *out)
{
    if (s[0] < '0' || s[0] > '9' || s[1] < '0' || s[1] > '9')
        return false;
    *out = (s[0] - '0') * 10 + (s[1] - '0');
    return true;
}

/* [24/Aug/2026:10:00:00 +0000] -- the access log's clock, zone included, so
 * unlike the error log's it is believed. `s` points after the '['. */
static bool ngx_access_time(const char *s, size_t len, uint64_t *out_ns)
{
    int day, hh, mm, ss;
    if (len < 26 || !ngx_two(s, &day) || s[2] != '/')
        return false;
    int mon = 0;
    for (const char *m = NGX_MONTHS; *m; m += 3) {
        mon++;
        if (memcmp(s + 3, m, 3) == 0)
            break;
        if (mon == 12)
            return false;
    }
    if (s[6] != '/')
        return false;
    int year = 0;
    for (int i = 7; i < 11; i++) {
        if (s[i] < '0' || s[i] > '9')
            return false;
        year = year * 10 + (s[i] - '0');
    }
    if (s[11] != ':' || !ngx_two(s + 12, &hh) || s[14] != ':' || !ngx_two(s + 15, &mm) ||
        s[17] != ':' || !ngx_two(s + 18, &ss) || s[20] != ' ')
        return false;
    if (s[21] != '+' && s[21] != '-')
        return false;
    int oh, om;
    if (!ngx_two(s + 22, &oh) || !ngx_two(s + 24, &om))
        return false;
    /* Two digits is not yet a clock, and log lines are arbitrary bytes. The
     * same discipline as rfc3339_parse: a date that cannot be represented is
     * refused, never folded into a plausible-looking one -- which is what
     * `day > 31` alone did, since the civil-day arithmetic below carries a
     * February the 31st forward into March. And the span has to be spent:
     * accepting a tail after the zone would read "junk" as a timestamp's
     * business. */
    if (len != 26 || day < 1 || day > days_in_month(year, mon) || hh > 23 || mm > 59 || ss > 60 ||
        oh > 23 || om > 59)
        return false;
    if (ss == 60)
        ss = 59; /* a leap second, clamped as rfc3339_parse clamps it */
    int64_t off = (int64_t)oh * 3600 + (int64_t)om * 60;
    if (s[21] == '-')
        off = -off;

    int64_t secs = ngx_days_from_civil(year, mon, day) * 86400 + hh * 3600 + mm * 60 + ss - off;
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
    size_t i        = addr_len;
    if (i + 3 >= len || memcmp(line + i, " - ", 3) != 0)
        return false;
    i += 3;
    size_t user = i;
    while (i < len && line[i] != ' ')
        i++;
    if (i >= len || i == user)
        return false;
    size_t user_len = i - user;
    i++;

    if (i >= len || line[i] != '[')
        return false;
    const char *close = mem_find(line + i, ']', len - i);
    if (!close)
        return false;
    /* Held locally until the request settles the line: five decline points
     * follow, and a declined line must leave `out` untouched. */
    uint64_t ts_ns;
    if (!ngx_access_time(line + i + 1, (size_t)(close - (line + i + 1)), &ts_ns))
        return false;
    i = (size_t)(close - line) + 1;
    if (i >= len || line[i] != ' ')
        return false;
    i++;

    token req;
    if (!ngx_quoted(line, len, &i, &req))
        return false;
    if (i >= len || line[i] != ' ')
        return false;
    i++;

    size_t st = i;
    while (i < len && line[i] >= '0' && line[i] <= '9')
        i++;
    size_t st_len = i - st;
    if (st_len != 3 || i >= len || line[i] != ' ')
        return false; /* a status is three digits; "2000" is something else */
    i++;
    size_t by = i;
    while (i < len && ((line[i] >= '0' && line[i] <= '9') || line[i] == '-'))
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

    /* Traefik's CLF keeps going where nginx stops:
     *   ... "-" "-" 6 "whoami@docker" "http://172.24.0.2:80" 1ms
     * request count, router, service URL (quoted or bare), duration. Lifted
     * only when the whole tail parses; anything else stays ignored, which is
     * what it was before Traefik came along. */
    if (i < len && line[i] == ' ') {
        size_t save = i;
        i++;
        size_t rc = i;
        while (i < len && line[i] >= '0' && line[i] <= '9')
            i++;
        size_t rc_len = i - rc;
        token  router = { nullptr, 0 }, svc = { nullptr, 0 };
        bool   ok     = rc_len > 0 && i < len && line[i] == ' ';
        if (ok) {
            i++;
            ok = ngx_quoted(line, len, &i, &router);
        }
        if (ok && i < len && line[i] == ' ') {
            i++;
            if (!ngx_quoted(line, len, &i, &svc)) {
                svc.s = line + i;
                while (i < len && line[i] != ' ')
                    i++;
                svc.len = (size_t)(line + i - svc.s);
            }
        } else {
            ok = false;
        }
        size_t dur = 0, dur_len = 0;
        if (ok && i < len && line[i] == ' ') {
            i++;
            dur = i;
            while (i < len && line[i] >= '0' && line[i] <= '9')
                i++;
            dur_len = i - dur;
            ok      = dur_len > 0 && i + 2 == len && line[i] == 'm' && line[i + 1] == 's';
        } else {
            ok = false;
        }
        if (ok) {
            add_named(scratch, out, cfg, "request_count", line + rc, rc_len);
            if (!(router.len == 1 && router.s[0] == '-'))
                add_named(scratch, out, cfg, "router", router.s, router.len);
            if (!(svc.len == 1 && svc.s[0] == '-'))
                add_named(scratch, out, cfg, "service_url", svc.s, svc.len);
            add_named(scratch, out, cfg, "duration_ms", line + dur, dur_len);
            i = len;
        } else {
            i = save;
        }
    }

    out->ts_ns  = ts_ns;
    out->has_ts = true;
    add_named(scratch, out, cfg, "remote_addr", line, addr_len);
    if (!(user_len == 1 && line[user] == '-'))
        add_named(scratch, out, cfg, "user", line + user, user_len);

    /* "GET /path HTTP/1.1" split into what people route on. */
    const char *m1 = mem_find(req.s, ' ', req.len);
    if (m1) {
        add_named(scratch, out, cfg, "method", req.s, (size_t)(m1 - req.s));
        const char *path     = m1 + 1;
        size_t      path_len = req.len - (size_t)(path - req.s);
        const char *m2       = mem_find(path, ' ', path_len);
        if (m2) {
            add_named(scratch, out, cfg, "protocol", m2 + 1,
                      path_len - (size_t)(m2 + 1 - path));
            path_len = (size_t)(m2 - path);
        }
        add_named(scratch, out, cfg, "path", path, path_len);
    }
    add_named(scratch, out, cfg, "response_code", line + st, st_len);
    if (!(by_len == 1 && line[by] == '-'))
        add_named(scratch, out, cfg, "bytes", line + by, by_len);
    if (ref.len && !(ref.len == 1 && ref.s[0] == '-'))
        add_named(scratch, out, cfg, "referer", ref.s, ref.len);
    if (ua.len && !(ua.len == 1 && ua.s[0] == '-'))
        add_named(scratch, out, cfg, "user_agent", ua.s, ua.len);

    /* Derived, exactly as the envoy parser derives it and for the same
     * reason: an access log reports no severity of its own. */
    switch (line[st]) {
    case '5': out->severity = LOG_SEV_ERROR; break;
    case '4': out->severity = LOG_SEV_WARN; break;
    case '2':
    case '3': out->severity = LOG_SEV_INFO; break;
    default: break;
    }

    out->msg     = line;
    out->msg_len = len;
    out->matched = true;
    return true;
}

static bool parse_nginx_error(arena *scratch, const json_parse_config *cfg, const char *line,
                              size_t len, parsed_line *out)
{
    /* YYYY/MM/DD HH:MM:SS [level] pid#tid: message, key: value, ... */
    int mo, dd, hh, mi, ss;
    if (len < 22)
        return false;
    for (int i = 0; i < 4; i++)
        if (line[i] < '0' || line[i] > '9')
            return false;
    if (line[4] != '/' || !ngx_two(line + 5, &mo) || line[7] != '/' || !ngx_two(line + 8, &dd) ||
        line[10] != ' ' || !ngx_two(line + 11, &hh) || line[13] != ':' ||
        !ngx_two(line + 14, &mi) || line[16] != ':' || !ngx_two(line + 17, &ss) ||
        line[19] != ' ' || line[20] != '[')
        return false;
    /* Local wall clock with no zone: the shape is checked, the CRI timestamp
     * is believed -- the Boot 2 rule, for the Boot 2 reason. */

    const char *close = mem_find(line + 20, ']', len - 20);
    if (!close)
        return false;
    size_t lvl     = 21;
    size_t lvl_len = (size_t)(close - line) - lvl;

    static const struct {
        const char  *name;
        size_t       len;
        log_severity sev;
    } LEVELS[] = {
        { "debug", 5, LOG_SEV_DEBUG }, { "info", 4, LOG_SEV_INFO },   { "notice", 6, LOG_SEV_NOTICE },
        { "warn", 4, LOG_SEV_WARN },   { "error", 5, LOG_SEV_ERROR }, { "crit", 4, LOG_SEV_FATAL },
        { "alert", 5, LOG_SEV_FATAL }, { "emerg", 5, LOG_SEV_FATAL },
    };
    log_severity sev   = LOG_SEV_UNKNOWN;
    for (size_t k = 0; k < _Countof(LEVELS); k++) {
        if (lvl_len == LEVELS[k].len &&
            memcmp(line + lvl, LEVELS[k].name, lvl_len) == 0) {
            sev = LEVELS[k].sev;
            break;
        }
    }
    if (sev == LOG_SEV_UNKNOWN)
        return false;

    /* Past "pid#tid: " to the message. */
    size_t i = (size_t)(close - line) + 1;
    if (i >= len || line[i] != ' ')
        return false;
    i++;
    size_t pid = i;
    while (i < len && line[i] != ':' && line[i] != ' ')
        i++;
    if (i == pid || i >= len || line[i] != ':' || !mem_find(line + pid, '#', i - pid))
        return false;
    i++;
    if (i < len && line[i] == ' ')
        i++;

    /* The context nginx appends -- ", client: 1.2.3.4, server: x, request:
     * "GET ...", host: "x"" -- lifted so a rule can route on it, with the
     * message kept whole the way the access parsers keep theirs.
     *
     * nginx writes the client first and once, and the rest after it in one
     * order, TAIL's. Nothing in the line vouches for either: the message in
     * front can spell the same words -- open() quotes the path a request
     * asked for, decoded -- and so can the headers quoted behind, none of it
     * escaped. So the context is read from the one ", client: " the line
     * holds, and from a line that holds two not at all: no client is an
     * answer, the request's own a forgery. From there each key is claimed
     * once and only after those nginx writes before it, and a claimed
     * quoted value is stepped over: a key spelled inside one, or after the
     * order has passed it, is a header's text and not lifted. One pass, the
     * commas found once, where a sweep of the line per key was most of what
     * this parser cost; fields land in line order. */
    static const struct {
        const char *name;
        size_t      len;
    } TAIL[] = { { "client", 6 },   { "server", 6 }, { "request", 7 },
                 { "upstream", 8 }, { "host", 4 },   { "referrer", 8 } };
    static const char CLIENT[] = ", client: ";
    const char       *ctx      = memmem(line + i, len - i, CLIENT, sizeof(CLIENT) - 1);
    if (ctx && memmem(ctx + 1, (size_t)(line + len - ctx - 1), CLIENT, sizeof(CLIENT) - 1))
        ctx = nullptr;
    size_t next = 0; /* TAIL's first key not yet claimed or passed */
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
                while (ve < len && line[ve] != ',')
                    ve++;
                at = ve - 1; /* re-inspect the comma that ended the value */
            }
            if (ve > vs)
                add_field(scratch, out, cfg, TAIL[k].name, klen, line + vs, ve - vs);
            next = k + 1;
            break;
        }
    }

    out->severity = sev;
    out->msg      = line + i;
    out->msg_len  = len - i;
    out->matched  = true;
    return true;
}

static bool parse_nginx_line(arena *scratch, const json_parse_config *cfg, const char *line,
                             size_t len, parsed_line *out)
{
    if (len > 4 && line[4] == '/')
        return parse_nginx_error(scratch, cfg, line, len, out);
    return parse_nginx_access(scratch, cfg, line, len, out);
}

/* ------------------------------------------------------------- spring -- */

/* Spring Boot's default console line:
 *
 *   2026-08-24T09:55:33.242Z  INFO 1 --- [logdemo] [  log-noise] d.l.LogNoise : order accepted
 *
 * timestamp, right-padded severity, the PID, a literal "---", one or two
 * bracketed tokens (the application name arrived in Boot 3.4 and only when
 * spring.application.name is set; the thread was always there), the logger
 * padded to forty columns, " : ", and the message. The joined lines of a
 * stack trace ride behind the message, which is exactly where the multiline
 * joiner put them.
 *
 * Anything that deviates -- an actuator banner, a line from a different
 * logger layout -- fails the parse and ships as a plain message, per the
 * nothing-is-dropped rule. */
static bool parse_spring_line(arena *scratch, const json_parse_config *cfg, const char *line,
                              size_t len, parsed_line *out)
{
    size_t i = 0;

    /* Boot 3.0 onward writes ISO-8601 with a zone; Boot 2 writes local
     * wall-clock, date and time split by a space and no zone anywhere. Both
     * shapes are accepted, but only the zoned one is believed as the
     * record's timestamp: the CRI timestamp beside every line is exact, and
     * replacing it with a zoneless guess would move records by whatever the
     * container's TZ happened to be. */
    /* Spring's clock leads the line, so anything not digit-led is settled
     * one byte in -- the AUTO probe runs this on every undecided line. */
    if (len == 0 || line[0] < '0' || line[0] > '9')
        return false;
    bool        zoned = true;
    uint64_t    ts_ns = 0;
    /* The stamp is at most 35 bytes, so a later space cannot open a spring
     * line -- and bounding the search keeps the probe flat on a line-long
     * token. */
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
    /* The columns Spring pads -- the level, the pid, the logger -- are skipped
     * a word at a time, and the tokens between them found the same way: the
     * sixteen spaces after a short logger name are two words, on every line,
     * not sixteen byte tests. */
    i          = swar_skip_byte(line, ts_len, len, ' ');
    size_t lvl = i;
    while (i < len && line[i] >= 'A' && line[i] <= 'Z')
        i++;
    log_severity sev;
    if (i == lvl || !log_severity_parse(line + lvl, i - lvl, &sev))
        return false;

    i          = swar_skip_byte(line, i, len, ' ');
    size_t pid = i;
    while (i < len && line[i] >= '0' && line[i] <= '9')
        i++;
    if (i == pid)
        return false;
    size_t pid_end = i;

    i = swar_skip_byte(line, i, len, ' ');
    if (i + 3 > len || memcmp(line + i, "---", 3) != 0)
        return false;
    i += 3;

    /* One or two bracketed tokens, inner padding trimmed. With two, the
     * first is the application name; alone, it is the thread. */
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

    /* The " : " between logger and message, with the logger's padding
     * already consumed above and any further padding here. */
    i = swar_skip_byte(line, i, len, ' ');
    if (i >= len || line[i] != ':')
        return false;
    i++;
    if (i < len && line[i] == ' ')
        i++;

    /* Everything is decided; only now may `out` be touched, or a declined
     * line would leave fields behind for whatever parses it next. */
    add_named(scratch, out, cfg, "pid", line + pid, pid_end - pid);
    if (nb == 2)
        add_named(scratch, out, cfg, "application", braced[0].s, braced[0].len);
    add_named(scratch, out, cfg, "thread", braced[nb - 1].s, braced[nb - 1].len);
    add_named(scratch, out, cfg, "logger", line + logger, logger_end - logger);
    out->ts_ns    = ts_ns;
    out->severity = sev;
    out->has_ts   = zoned;
    out->msg      = line + i;
    out->msg_len  = len - i;
    out->matched  = true;
    return true;
}

/* ------------------------------------------------------------- varnish -- */

/* varnishd's own console, identical from the 6.0 LTS through 9 in the pods
 * this was copied from:
 *
 *   Debug: Version: varnish-6.0.18 revision 38d88c9e...
 *   Info: Child (27) said Child starts
 *   Info: Child (27) said Warning: mlock() of VSM failed: Cannot allocate...
 *   Child launched OK
 *
 * The manager's full prefix set (bin/varnishd/mgt in the varnish-cache
 * sources) is Debug/Info/Error plus Security (CLI authentication failures)
 * and Cli (CLI command traffic); Warning only ever arrives inside a relayed
 * child line. The line's own level leads it -- except in the relay, where
 * the inner level is the honest one: the relay severity is Error during
 * launch and Info after, so a benign "Error: Child (27) said Info: ..." is
 * an info line whoever carried it. A child panic is one complaint with
 * embedded newlines -- an Error-led head ("Error: Child (27) Panic at:
 * ...") whose backtrace body arrives as bare lines and ships as prose, like
 * "Child launched OK" and "VCL compiled." do. The access log is
 * varnishncsa's NCSA output, which the nginx parser already reads. */
static const struct {
    const char  *name;
    size_t       len;
    log_severity sev;
} VARNISH_LEVELS[] = {
    { "Debug", 5, LOG_SEV_DEBUG },   { "Info", 4, LOG_SEV_INFO },
    { "Warning", 7, LOG_SEV_WARN },  { "Error", 5, LOG_SEV_ERROR },
    { "Security", 8, LOG_SEV_WARN }, { "Cli", 3, LOG_SEV_INFO },
};

static bool varnish_level(const char *s, size_t len, log_severity *sev, size_t *skip)
{
    for (size_t k = 0; k < _Countof(VARNISH_LEVELS); k++) {
        size_t n = VARNISH_LEVELS[k].len;
        if (len < n + 1 || memcmp(s, VARNISH_LEVELS[k].name, n) != 0 || s[n] != ':')
            continue;
        if (len > n + 1 && s[n + 1] != ' ')
            return false;
        *sev  = VARNISH_LEVELS[k].sev;
        *skip = len > n + 1 ? n + 2 : n + 1;
        return true;
    }
    return false;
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

    /* "Child (27) said Warning: ..." -- the relayed line's own level wins. */
    if (msg_len > 7 && memcmp(msg, "Child (", 7) == 0) {
        const char *said = nullptr;
        for (size_t i = 7; i + 7 < msg_len; i++) {
            if (memcmp(msg + i, ") said ", 7) == 0) {
                said = msg + i + 7;
                break;
            }
        }
        if (said) {
            log_severity inner;
            size_t       inner_skip;
            if (varnish_level(said, msg_len - (size_t)(said - msg), &inner, &inner_skip))
                sev = inner;
        }
    }

    out->severity = sev;
    out->msg      = msg;
    out->msg_len  = msg_len;
    out->matched  = true;
    return true;
}

/* ------------------------------------------------------------- next.js -- */

/* What a production `next start` actually prints, from the pod in the
 * development cluster: the framework's own lines led by a glyph --
 *
 *      ▲ Next.js 15.5.23
 *    ✓ Ready in 143ms
 *
 * -- and route-handler failures as a bare V8 stack on stderr, no glyph:
 *
 *   Error: reservation failed for the current order
 *       at u (.next/server/app/api/boom/route.js:1:618)
 *
 * The glyph carries the severity Next meant; an Error-led line is an error
 * by its own admission, and by the time it reaches this parser the ML_NODE
 * joiner has put its frames behind it in the same record. The application's
 * own console output is plain prose and ships as such. */
static const struct {
    const char  *bytes;
    size_t       len;
    log_severity sev;
} NEXT_GLYPHS[] = {
    { "\xe2\x9c\x93", 3, LOG_SEV_INFO },  /* U+2713 check: Ready, Starting */
    { "\xe2\x96\xb2", 3, LOG_SEV_INFO },  /* U+25B2 triangle: the banner  */
    { "\xe2\x9a\xa0", 3, LOG_SEV_WARN },  /* U+26A0 warning sign          */
    { "\xe2\xa8\xaf", 3, LOG_SEV_ERROR }, /* U+2A2F cross: next's errors  */
    { "\xe2\x9c\x97", 3, LOG_SEV_ERROR }, /* U+2717 ballot x              */
    { "\xe2\x97\x8b", 3, LOG_SEV_DEBUG }, /* U+25CB circle: dev compiles  */
};

static bool parse_nextjs_line(arena *scratch, const json_parse_config *cfg, const char *line,
                              size_t len, parsed_line *out)
{
    (void)scratch;
    (void)cfg;

    size_t i = 0;
    while (i < len && line[i] == ' ')
        i++;

    for (size_t k = 0; k < _Countof(NEXT_GLYPHS); k++) {
        size_t gl = NEXT_GLYPHS[k].len;
        if (i + gl >= len || memcmp(line + i, NEXT_GLYPHS[k].bytes, gl) != 0)
            continue;
        size_t m = i + gl;
        /* U+FE0F variation selector, when the warning sign carries one. */
        if (m + 3 <= len && memcmp(line + m, "\xef\xb8\x8f", 3) == 0)
            m += 3;
        if (m >= len || line[m] != ' ')
            return false;
        m++;
        out->severity = NEXT_GLYPHS[k].sev;
        out->msg      = line + m;
        out->msg_len  = len - m;
        out->matched  = true;
        return true;
    }

    if (line_error_led(line, len)) {
        out->severity = LOG_SEV_ERROR;
        out->msg      = line;
        out->msg_len  = len;
        out->matched  = true;
        return true;
    }
    return false;
}

/* ----------------------------------------------------------------- api -- */

/* Whether a token is shaped like a Go caller -- path/file.go:NNN: a slash
 * or dot before the last colon, and only digits after it. What the zerolog
 * and ingress-controller parsers demand before lifting one. */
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
    for (const char *c = colon + 1; c < s + n; c++)
        if (*c < '0' || *c > '9')
            return false;
    return true;
}

/* -------------------------------------------------------------- zerolog -- */

/* zerolog's console encoding, which Traefik v3 writes by default:
 *
 *   2024-04-09T06:49:32Z INF Stats collection is enabled.
 *   2024-05-09T14:49:01Z ERR error="service "x" error: port is missing" container=x providerName=swarm
 *   2024-11-25T21:40:19+01:00 ERR pkg/server/router/tcp/router.go:407 > Error while peeking error=EOF
 *
 * An RFC3339 clock with a zone -- believed -- a three-letter level, an
 * optional caller ending in " > " at debug level, then the message with the
 * context pairs, alphabetized, at its tail. The colors are on by default
 * even piped into a container, so escapes are stripped before parsing. */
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
    if (len == 0 || (line[0] != 0x1b && (line[0] < '0' || line[0] > '9')))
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
    static const struct {
        char         tag[4];
        log_severity sev;
    } LVL[] = {
        { "TRC", LOG_SEV_TRACE }, { "DBG", LOG_SEV_DEBUG }, { "INF", LOG_SEV_INFO },
        { "WRN", LOG_SEV_WARN },  { "ERR", LOG_SEV_ERROR }, { "FTL", LOG_SEV_FATAL },
        { "PNC", LOG_SEV_FATAL },
    };
    log_severity sev   = LOG_SEV_INFO;
    bool         found = false;
    for (size_t t = 0; t < _Countof(LVL) && !found; t++) {
        if (memcmp(line + i, LVL[t].tag, 3) == 0) {
            sev   = LVL[t].sev;
            found = true;
        }
    }
    if (!found || (i + 3 < len && line[i + 3] != ' '))
        return false;
    i += 3;
    while (i < len && line[i] == ' ')
        i++;

    /* The caller, when the level is debug: one token ending " > ". It has
     * to look like one -- path/file.go:NNN -- or a message opening with a
     * colon-carrying word would lose its head to a phantom caller. */
    if (i < len) {
        size_t tok = i;
        while (tok < len && line[tok] != ' ')
            tok++;
        if (tok + 2 < len && line[tok + 1] == '>' && line[tok + 2] == ' ' &&
            caller_shaped(line + i, tok - i)) {
            add_named(scratch, out, cfg, "caller", line + i, tok - i);
            i = tok + 3;
        }
    }

    /* The pairs sit at the message's tail, so the message is everything
     * before the longest suffix of key=value tokens -- the same judgement
     * istio's trailing chunk gets. */
    size_t run = len; /* start of the trailing pair run; len = none */
    size_t at  = i;
    while (at < len) {
        while (at < len && line[at] == ' ')
            at++;
        if (at >= len)
            break;
        size_t tok = at;
        size_t key = at;
        while (at < len && key_char(line[at]))
            at++;
        bool pair = at > key && at < len && line[at] == '=';
        if (pair) {
            at++;
            if (at < len && line[at] == '"') {
                at++;
                while (at < len && line[at] != '"') {
                    if (line[at] == '\\' && at + 1 < len)
                        at++;
                    at++;
                }
                if (at < len)
                    at++;
            } else {
                while (at < len && line[at] != ' ')
                    at++;
            }
            if (run == len)
                run = tok;
        } else {
            while (at < len && line[at] != ' ')
                at++;
            run = len;
        }
    }

    size_t msg_end = run;
    while (msg_end > i && line[msg_end - 1] == ' ')
        msg_end--;
    if (run < len)
        lift_logfmt(scratch, out, cfg, line + run, len - run);

    out->ts_ns    = ts_ns;
    out->has_ts   = true;
    out->severity = sev;
    out->msg      = line + i;
    out->msg_len  = msg_end - i;
    out->matched  = true;
    return true;
}

/* ----------------------------------------------------------------- node -- */

/* The Node ecosystem's console voices, which share a container's stream the
 * way haproxy's do:
 *
 *   [Nest] 1  - 08/24/2026, 3:49:28 PM     LOG [NoiseService] order 4 accepted
 *   [15:49:32.144] INFO (1): order accepted
 *   GET /missing 404 0.518 ms - 2
 *   info: shipment 4 scheduled
 *
 * NestJS's ConsoleLogger (which colors even piped -- stripped first), pino
 * through pino-pretty, morgan's dev access format, winston's simple format,
 * and the runtime's Error-led stacks. Only the first three may claim a file
 * in AUTO: "info: ..." is a shape prose can wear, the same reasoning that
 * keeps varnish off bare Error lines. Every clock here is local and partial,
 * so the CRI timestamp is always believed instead. */
static bool node_nest(arena *scratch, const json_parse_config *cfg, const char *line, size_t len,
                      parsed_line *out)
{
    static const struct {
        const char  *name;
        size_t       len;
        log_severity sev;
    } LEVELS[] = {
        { "LOG", 3, LOG_SEV_INFO },     { "ERROR", 5, LOG_SEV_ERROR },
        { "WARN", 4, LOG_SEV_WARN },    { "DEBUG", 5, LOG_SEV_DEBUG },
        { "VERBOSE", 7, LOG_SEV_TRACE }, { "FATAL", 5, LOG_SEV_FATAL },
    };
    if (len < 24 || memcmp(line, "[Nest] ", 7) != 0)
        return false;
    size_t i   = 7;
    size_t pid = i;
    while (i < len && line[i] >= '0' && line[i] <= '9')
        i++;
    if (i == pid)
        return false;
    while (i < len && line[i] == ' ')
        i++;
    if (i >= len || line[i] != '-')
        return false;
    i++;
    if (i >= len || line[i] != ' ')
        return false;
    i++;
    /* The locale clock: M/D/YYYY, h:MM:SS AM|PM -- shape only, never
     * believed. Digit groups first. */
    /* The locale clock: 08/24/2026, 3:49:28 PM in the usual bare container,
     * 24.08.2026, 15:47:42 with a German locale, and ICU 72 puts U+202F
     * before the AM/PM. Shape only, never believed. */
    int part = 0;
    for (; part < 2; part++) {
        size_t d = i;
        while (i < len && line[i] >= '0' && line[i] <= '9')
            i++;
        if (i == d || i - d > 2 || i >= len || (line[i] != '/' && line[i] != '.'))
            return false;
        i++;
    }
    size_t y = i;
    while (i < len && line[i] >= '0' && line[i] <= '9')
        i++;
    if (i - y != 4 || i + 2 >= len || line[i] != ',' || line[i + 1] != ' ')
        return false;
    i += 2;
    for (part = 0; part < 3; part++) {
        size_t d = i;
        while (i < len && line[i] >= '0' && line[i] <= '9')
            i++;
        if (i == d || i - d > 2 || i >= len)
            return false;
        if (part < 2) {
            if (line[i] != ':')
                return false;
            i++;
        }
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
    while (i < len && line[i] == ' ')
        i++;

    log_severity sev   = LOG_SEV_INFO;
    bool         found = false;
    for (size_t t = 0; t < _Countof(LEVELS) && !found; t++) {
        if (i + LEVELS[t].len <= len && memcmp(line + i, LEVELS[t].name, LEVELS[t].len) == 0 &&
            (i + LEVELS[t].len == len || line[i + LEVELS[t].len] == ' ')) {
            sev = LEVELS[t].sev;
            i += LEVELS[t].len;
            found = true;
        }
    }
    if (!found)
        return false;
    while (i < len && line[i] == ' ')
        i++;

    /* [Context], when the caller named one. */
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

    /* The trailing " +Nms" diff is the logger's, not the message's. */
    size_t end = len;
    if (end > i + 4 && line[end - 2] == 'm' && line[end - 1] == 's') {
        size_t d = end - 2;
        while (d > i && line[d - 1] >= '0' && line[d - 1] <= '9')
            d--;
        if (d > i + 1 && d < end - 2 && line[d - 1] == '+' && line[d - 2] == ' ') {
            add_named(scratch, out, cfg, "diff_ms", line + d, end - 2 - d);
            end = d - 2;
        }
    }

    out->severity = sev;
    out->msg      = line + i;
    out->msg_len  = end - i;
    out->matched  = true;
    return true;
}

static bool node_pino_pretty(arena *scratch, const json_parse_config *cfg, const char *line,
                             size_t len, parsed_line *out)
{
    /* [HH:MM:ss.l] since v9, [epoch] before it, [yyyy-mm-dd HH:MM:ss.l
     * +zzzz] under translateTime SYS -- the bracket's clock is either
     * partial or local, so it is shape-checked and never believed. */
    if (len < 20 || line[0] != '[')
        return false;
    const char *close = mem_find(line + 1, ']', len < 40 ? len - 1 : 39);
    if (!close)
        return false;
    size_t clen   = (size_t)(close - (line + 1));
    size_t digits = 0;
    for (size_t k = 0; k < clen; k++) {
        char c = line[1 + k];
        if (c >= '0' && c <= '9')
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

    static const struct {
        const char  *name;
        size_t       len;
        log_severity sev;
    } LEVELS[] = {
        { "TRACE", 5, LOG_SEV_TRACE }, { "DEBUG", 5, LOG_SEV_DEBUG },
        { "INFO", 4, LOG_SEV_INFO },   { "WARN", 4, LOG_SEV_WARN },
        { "ERROR", 5, LOG_SEV_ERROR }, { "FATAL", 5, LOG_SEV_FATAL },
    };
    log_severity sev   = LOG_SEV_INFO;
    bool         found = false;
    for (size_t t = 0; t < _Countof(LEVELS) && !found; t++) {
        if (i + LEVELS[t].len < len && memcmp(line + i, LEVELS[t].name, LEVELS[t].len) == 0 &&
            line[i + LEVELS[t].len] == ' ') {
            sev = LEVELS[t].sev;
            i += LEVELS[t].len + 1;
            found = true;
        }
    }
    if (!found)
        return false;

    /* (pid), (name/pid), (pid on hostname) -- kept whole as one field, and
     * held in locals until the colon settles the line: a decline must leave
     * `out` untouched, or the phantom field rides whatever parses it next. */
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

    out->severity = sev;
    out->msg      = line + i;
    out->msg_len  = len - i;
    out->matched  = true;
    return true;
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

    size_t url = i;
    while (i < len && line[i] != ' ')
        i++;
    size_t url_len = i - url;
    if (url_len == 0 || i >= len)
        return false;
    i++;
    size_t st = i;
    while (i < len && line[i] >= '0' && line[i] <= '9')
        i++;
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
    while (i < len && ((line[i] >= '0' && line[i] <= '9') || line[i] == '.'))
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
    /* The length ends its line: a multiline rule may have joined further
     * voices underneath, and the head line still names this record. */
    if (i != len && line[i] != '\n')
        return false;

    long status = 0;
    for (size_t k = st; k < st + st_len; k++)
        status = status * 10 + (line[k] - '0');
    out->severity = no_status          ? LOG_SEV_INFO
                    : status >= 500   ? LOG_SEV_ERROR
                    : status >= 400   ? LOG_SEV_WARN
                                      : LOG_SEV_INFO;
    add_named(scratch, out, cfg, "method", line, m);
    add_named(scratch, out, cfg, "path", line + url, url_len);
    if (!no_status)
        add_named(scratch, out, cfg, "response_code", line + st, st_len);
    add_named(scratch, out, cfg, "duration_ms", line + tm, tm_len);
    /* morgan writes "-" for a response with no Content-Length. */
    if (!(i - by == 1 && line[by] == '-'))
        add_named(scratch, out, cfg, "bytes", line + by, i - by);
    out->msg     = line;
    out->msg_len = len;
    out->matched = true;
    return true;
}

/* The shapes distinctive enough for AUTO to remember a stream by, expecting
 * escapes already stripped. */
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

/* NestJS, morgan and winston's cli format all color even piped; the escapes
 * go before anything else. nullptr when there were none to strip. */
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

/* The settled mode adds the voices prose can imitate: winston's simple
 * "level: message" lines and the runtime's Error-led stack heads. */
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
            i += 2;
            while (i < len && line[i] == ' ')
                i++; /* the cli format pads the level column */
            out->severity = sev;
            out->msg      = line + i;
            out->msg_len  = len - i;
            out->matched  = true;
            return true;
        }
    }
    /* The debug package's non-TTY voice: an ISO clock with a zone -- the
     * one Node clock that is believed -- then the namespace, then prose. */
    if (line[0] >= '0' && line[0] <= '9') {
        const char *sp = mem_find(line, ' ', len < 40 ? len : 40);
        uint64_t    ts_ns;
        if (sp && rfc3339_parse(line, (size_t)(sp - line), &ts_ns)) {
            size_t i  = (size_t)(sp - line) + 1;
            size_t ns = i;
            while (i < len && line[i] != ' ')
                i++;
            if (i > ns && i < len && mem_find(line + ns, ':', i - ns)) {
                add_named(scratch, out, cfg, "namespace", line + ns, i - ns);
                out->ts_ns    = ts_ns;
                out->has_ts   = true;
                out->severity = LOG_SEV_DEBUG;
                out->msg      = line + i + 1;
                out->msg_len  = len - i - 1;
                out->matched  = true;
                return true;
            }
        }
    }

    /* (node:1) [DEP0005] DeprecationWarning: ... -- the runtime's own
     * process warnings. */
    if (len > 8 && memcmp(line, "(node:", 6) == 0) {
        out->severity = LOG_SEV_WARN;
        out->msg      = line;
        out->msg_len  = len;
        out->matched  = true;
        return true;
    }

    if (line_error_led(line, len)) {
        out->severity = LOG_SEV_ERROR;
        out->msg      = line;
        out->msg_len  = len;
        out->matched  = true;
        return true;
    }
    return false;
}

/* -------------------------------------------------------------- haproxy -- */

/* haproxy's voices, all of which share a container's stream:
 *
 *   [NOTICE]   (1) : New worker (8) forked
 *   [ALERT]    (1) : config : parsing [/etc/haproxy.cfg:13] : ...
 *   127.0.0.1:33318 [15/Oct/2003:08:31:57.130] px-http px-http/srv1 6559/0/7/147/6723 200 243 - - ---- 5/3/3/1/0 0/0 "HEAD / HTTP/1.0"
 *   127.0.0.1:34550 [15/Oct/2003:15:24:28.312] px-tcp px-tcp/srv1 0/0/5007 0 cD 0/0/0/0/0 0/0
 *   2024/07/26 20:23:24 INFO    controller/monitor.go:118  restart required
 *
 * The bracketed diagnostics (stderr, label padded to ten columns, the old
 * releases with a day-of-year clock in between), the httplog and tcplog
 * traffic lines as `log stdout format raw` emits them -- their clock is
 * local and zoneless, so never believed -- and the kubernetes-ingress
 * controller's own Go log. An optional "haproxy[pid]: " tag is stripped. */
static bool haproxy_diag(arena *scratch, const json_parse_config *cfg, const char *line,
                         size_t len, parsed_line *out)
{
    (void)scratch;
    (void)cfg;
    static const struct {
        const char  *name;
        size_t       len;
        log_severity sev;
    } LABELS[] = {
        { "ALERT", 5, LOG_SEV_FATAL },
        { "WARNING", 7, LOG_SEV_WARN },
        { "NOTICE", 6, LOG_SEV_NOTICE },
        { "DIAG", 4, LOG_SEV_DEBUG },
    };
    if (len < 8 || line[0] != '[')
        return false;
    size_t       i   = 0;
    log_severity sev = LOG_SEV_INFO;
    bool         found = false;
    for (size_t t = 0; t < _Countof(LABELS) && !found; t++) {
        if (len > LABELS[t].len + 2 && memcmp(line + 1, LABELS[t].name, LABELS[t].len) == 0 &&
            line[1 + LABELS[t].len] == ']') {
            sev = LABELS[t].sev;
            i   = LABELS[t].len + 2;
            found = true;
        }
    }
    if (!found)
        return false;
    while (i < len && line[i] == ' ')
        i++;
    /* Releases before 2.4 put a day-of-year clock here: 283/143500. */
    if (i + 10 < len && line[i] >= '0' && line[i] <= '9') {
        size_t d = i;
        while (d < len && line[d] >= '0' && line[d] <= '9')
            d++;
        if (d - i == 3 && d < len && line[d] == '/') {
            d++;
            size_t h = d;
            while (d < len && line[d] >= '0' && line[d] <= '9')
                d++;
            if (d - h == 6 && d < len && line[d] == ' ') {
                i = d + 1;
            } else {
                return false;
            }
        } else {
            return false;
        }
    }
    if (i >= len || line[i] != '(')
        return false;
    i++;
    size_t pid = i;
    while (i < len && line[i] >= '0' && line[i] <= '9')
        i++;
    if (i == pid || i + 2 >= len || line[i] != ')')
        return false;
    i++;
    while (i < len && line[i] == ' ')
        i++;
    if (i >= len || line[i] != ':')
        return false;
    i++;
    if (i < len && line[i] == ' ')
        i++;

    out->severity = sev;
    out->msg      = line + i;
    out->msg_len  = len - i;
    out->matched  = true;
    return true;
}

/* dd/Mon/yyyy:hh:mm:ss.mmm -- the traffic lines' clock, shape only. */
static bool haproxy_clock(const char *s, size_t n)
{
    static const char SHAPE[] = "NN/MMM/NNNN:NN:NN:NN.NNN";
    if (n != sizeof(SHAPE) - 1)
        return false;
    for (size_t k = 0; SHAPE[k]; k++) {
        char c = s[k];
        if (SHAPE[k] == 'N' && (c < '0' || c > '9'))
            return false;
        if (SHAPE[k] != 'N' && SHAPE[k] != 'M' && c != SHAPE[k])
            return false;
    }
    int mon = 0;
    for (const char *m = NGX_MONTHS; *m; m += 3) {
        mon++;
        if (memcmp(s + 3, m, 3) == 0)
            break;
        if (mon == 12)
            return false;
    }
    return true;
}

/* A digits-or-minus token bounded by a separator. */
static bool haproxy_timers(const char *s, size_t n, unsigned *slashes)
{
    *slashes = 0;
    if (n == 0)
        return false;
    for (size_t k = 0; k < n; k++) {
        char c = s[k];
        if (c == '/')
            (*slashes)++;
        else if (c != '-' && c != '+' && (c < '0' || c > '9'))
            return false;
    }
    return true;
}

static bool haproxy_traffic(arena *scratch, const json_parse_config *cfg, const char *line,
                            size_t len, parsed_line *out)
{
    size_t i = 0;
    /* The syslog tag some formats keep: "haproxy[674]: ". */
    if (len > 10 && memcmp(line, "haproxy[", 8) == 0) {
        const char *close = mem_find(line + 8, ']', len - 8);
        if (!close || (size_t)(close - line) + 2 >= len || close[1] != ':' || close[2] != ' ')
            return false;
        i = (size_t)(close - line) + 3;
    }

    size_t client = i;
    size_t cstop  = len - i > 64 ? i + 64 : len; /* an address:port ends well before 64 */
    while (i < cstop && line[i] != ' ')
        i++;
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

    size_t fe = i;
    while (i < len && line[i] != ' ')
        i++;
    size_t fe_len = i - fe;
    if (fe_len == 0 || i >= len)
        return false;
    i++;
    size_t be = i;
    while (i < len && line[i] != ' ')
        i++;
    size_t      be_len = i - be;
    const char *slash  = be_len ? mem_find(line + be, '/', be_len) : nullptr;
    if (!slash || i >= len)
        return false;
    i++;

    size_t   tm = i;
    while (i < len && line[i] != ' ')
        i++;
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
        while (i < len && line[i] >= '0' && line[i] <= '9')
            i++;
        size_t st_len = i - st;
        /* %ST is three digits or -1; an endless digit run is not haproxy,
         * and unbounded it would overflow the accumulator below. */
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
        i++;
        size_t by = i;
        while (i < len && line[i] != ' ')
            i++;
        add_named(scratch, out, cfg, "bytes", line + by, i - by);

        /* The request is the final quoted token; everything between the
         * bytes and it -- cookies, termination state, queues, header
         * captures -- ships inside the message. The opener is the first
         * quote after a space, scanning forward: haproxy quotes the request
         * without escaping quotes inside it, so a backscan from the end
         * would hand a crafted request line its own choice of opener. */
        if (i + 2 < len && line[len - 1] == '"') {
            size_t open = 0;
            for (size_t q = i + 1; q + 1 < len; q++) {
                if (line[q] == '"' && line[q - 1] == ' ') {
                    open = q + 1;
                    break;
                }
            }
            if (open > i && open < len - 1) {
                const char *req  = line + open;
                size_t      rlen = len - 1 - open;
                const char *s1   = mem_find(req, ' ', rlen);
                bool        methodish = s1 && s1 > req && (size_t)(s1 - req) <= 16;
                for (const char *c = req; methodish && c < s1; c++)
                    methodish = *c >= 'A' && *c <= 'Z';
                if (methodish) {
                    const char *rest  = s1 + 1;
                    size_t      rrest = rlen - (size_t)(s1 - req) - 1;
                    const char *s2    = mem_find(rest, ' ', rrest);
                    if (s2) {
                        add_named(scratch, out, cfg, "path", rest, (size_t)(s2 - rest));
                        add_named(scratch, out, cfg, "protocol", s2 + 1,
                                  rrest - (size_t)(s2 - rest) - 1);
                    } else {
                        add_named(scratch, out, cfg, "path", rest, rrest);
                    }
                    add_named(scratch, out, cfg, "method", req, (size_t)(s1 - req));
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

    out->severity = sev;
    out->msg      = line + client;
    out->msg_len  = len - client;
    out->matched  = true;
    return true;
}

static bool haproxy_controller(arena *scratch, const json_parse_config *cfg, const char *line,
                               size_t len, parsed_line *out)
{
    /* 2024/07/26 20:23:24 INFO    controller/monitor.go:118  message */
    static const char SHAPE[] = "NNNN/NN/NN NN:NN:NN ";
    if (len < sizeof(SHAPE) - 1 + 6)
        return false;
    for (size_t k = 0; SHAPE[k]; k++) {
        char c = line[k];
        if (SHAPE[k] == 'N' ? (c < '0' || c > '9') : c != SHAPE[k])
            return false;
    }
    size_t i = sizeof(SHAPE) - 1;

    static const struct {
        const char  *name;
        size_t       len;
        log_severity sev;
    } LEVELS[] = {
        { "TRACE", 5, LOG_SEV_TRACE }, { "DEBUG", 5, LOG_SEV_DEBUG },
        { "INFO", 4, LOG_SEV_INFO },   { "WARNING", 7, LOG_SEV_WARN },
        { "ERROR", 5, LOG_SEV_ERROR }, { "PANIC", 5, LOG_SEV_FATAL },
    };
    log_severity sev   = LOG_SEV_INFO;
    bool         found = false;
    for (size_t t = 0; t < _Countof(LEVELS) && !found; t++) {
        if (i + LEVELS[t].len < len && memcmp(line + i, LEVELS[t].name, LEVELS[t].len) == 0 &&
            line[i + LEVELS[t].len] == ' ') {
            sev = LEVELS[t].sev;
            i += LEVELS[t].len;
            found = true;
        }
    }
    if (!found)
        return false;
    while (i < len && line[i] == ' ')
        i++;

    /* file.go:NNN, then the message -- and it has to look like one, or a
     * URL opening the message would be lifted as a phantom caller. */
    size_t tok = i;
    while (tok < len && line[tok] != ' ')
        tok++;
    if (tok > i && tok < len && caller_shaped(line + i, tok - i)) {
        add_named(scratch, out, cfg, "caller", line + i, tok - i);
        i = tok;
        while (i < len && line[i] == ' ')
            i++;
    }

    out->severity = sev;
    out->msg      = line + i;
    out->msg_len  = len - i;
    out->matched  = true;
    return true;
}

static bool parse_haproxy_line(arena *scratch, const json_parse_config *cfg, const char *line,
                               size_t len, parsed_line *out)
{
    if (len == 0)
        return false;
    if (line[0] == '[')
        return haproxy_diag(scratch, cfg, line, len, out);
    if (line[0] >= '0' && line[0] <= '9') {
        if (haproxy_controller(scratch, cfg, line, len, out))
            return true;
        return haproxy_traffic(scratch, cfg, line, len, out);
    }
    if (line[0] == 'h')
        return haproxy_traffic(scratch, cfg, line, len, out);
    return false;
}

/* ----------------------------------------------------------------- nats -- */

/* nats-server's console, which argo-events' eventbus pods run verbatim:
 *
 *   [7] 2025/02/05 23:24:52.677852 [INF] Starting nats-server
 *   [7] 2025/02/05 23:24:33.242146 [DBG] 10.1.2.3:6222 - rid:24 - Router Ping Timer
 *
 * The pid in brackets, a local yyyy/mm/dd clock with microseconds and no
 * zone -- shape-checked, never believed -- then a three-letter level tag.
 * Aligned continuation values ("  Version:  2.10.25") arrive as lines of
 * their own and stay prose. */
static bool parse_nats_line(arena *scratch, const json_parse_config *cfg, const char *line,
                            size_t len, parsed_line *out)
{
    (void)scratch;
    (void)cfg;
    if (len < 16 || line[0] != '[')
        return false;
    size_t i   = 1;
    size_t pid = i;
    while (i < len && line[i] >= '0' && line[i] <= '9')
        i++;
    if (i == pid || i + 1 >= len || line[i] != ']' || line[i + 1] != ' ')
        return false;
    i += 2;

    static const char SHAPE[] = "NNNN/NN/NN NN:NN:NN.NNNNNN";
    if (i + sizeof(SHAPE) - 1 > len)
        return false;
    for (size_t k = 0; SHAPE[k]; k++) {
        char c = line[i + k];
        if (SHAPE[k] == 'N' ? (c < '0' || c > '9') : c != SHAPE[k])
            return false;
    }
    int mon = (line[i + 5] - '0') * 10 + (line[i + 6] - '0');
    int day = (line[i + 8] - '0') * 10 + (line[i + 9] - '0');
    int hh  = (line[i + 11] - '0') * 10 + (line[i + 12] - '0');
    int mi  = (line[i + 14] - '0') * 10 + (line[i + 15] - '0');
    int ss  = (line[i + 17] - '0') * 10 + (line[i + 18] - '0');
    if (mon < 1 || mon > 12 || day < 1 || day > 31 || hh > 23 || mi > 59 || ss > 60)
        return false;
    i += sizeof(SHAPE) - 1;

    if (i + 6 > len || line[i] != ' ' || line[i + 1] != '[' || line[i + 5] != ']')
        return false;
    static const struct {
        const char  *tag;
        log_severity sev;
    } TAGS[] = {
        { "TRC", LOG_SEV_TRACE }, { "DBG", LOG_SEV_DEBUG }, { "INF", LOG_SEV_INFO },
        { "WRN", LOG_SEV_WARN },  { "ERR", LOG_SEV_ERROR }, { "FTL", LOG_SEV_FATAL },
    };
    log_severity sev   = LOG_SEV_INFO;
    bool         found = false;
    for (size_t t = 0; t < _Countof(TAGS) && !found; t++) {
        if (memcmp(line + i + 2, TAGS[t].tag, 3) == 0) {
            sev   = TAGS[t].sev;
            found = true;
        }
    }
    if (!found)
        return false;
    i += 6;
    if (i < len && line[i] == ' ')
        i++;

    out->severity = sev;
    out->msg      = line + i;
    out->msg_len  = len - i;
    out->matched  = true;
    return true;
}

/* ---------------------------------------------------------------- redis -- */

/* redis-server's console, running beside every Argo CD:
 *
 *   1:M 06 Jan 2021 02:19:16.201 * Ready to accept connections
 *   1:C 06 Jan 2021 02:19:16.025 # oO0OoO0OoO0Oo Redis is starting oO0OoO0OoO0Oo
 *
 * pid:role, a local clock with a spelled month and no zone -- shape-checked,
 * never believed -- then one character of level: . debug, - verbose,
 * * notice, # warning. */
static bool parse_redis_line(arena *scratch, const json_parse_config *cfg, const char *line,
                             size_t len, parsed_line *out)
{
    (void)scratch;
    (void)cfg;
    size_t i   = 0;
    size_t pid = i;
    while (i < len && line[i] >= '0' && line[i] <= '9')
        i++;
    if (i == pid || i - pid > 12 || i + 2 >= len || line[i] != ':')
        return false;
    i++;
    if (line[i] != 'M' && line[i] != 'S' && line[i] != 'C' && line[i] != 'X')
        return false;
    i++;
    if (line[i] != ' ')
        return false;
    i++;

    /* The day is printed unpadded: "6 Jan" and "06 Jan" both occur. */
    size_t d = i;
    while (i < len && line[i] >= '0' && line[i] <= '9')
        i++;
    if (i == d || i - d > 2 || i >= len || line[i] != ' ')
        return false;
    int day = (int)(line[d] - '0');
    if (i - d == 2)
        day = day * 10 + (line[d + 1] - '0');
    if (day < 1 || day > 31)
        return false;
    i++;
    if (i + 4 > len)
        return false;
    int mon = 0;
    for (const char *m = NGX_MONTHS; *m; m += 3) {
        mon++;
        if (memcmp(line + i, m, 3) == 0)
            break;
        if (mon == 12)
            return false;
    }
    i += 3;
    if (line[i] != ' ')
        return false;
    i++;

    static const char SHAPE[] = "NNNN NN:NN:NN.NNN";
    if (i + sizeof(SHAPE) - 1 + 3 > len)
        return false;
    for (size_t k = 0; SHAPE[k]; k++) {
        char c = line[i + k];
        if (SHAPE[k] == 'N' ? (c < '0' || c > '9') : c != SHAPE[k])
            return false;
    }
    int hh = (line[i + 5] - '0') * 10 + (line[i + 6] - '0');
    int mi = (line[i + 8] - '0') * 10 + (line[i + 9] - '0');
    int ss = (line[i + 11] - '0') * 10 + (line[i + 12] - '0');
    if (hh > 23 || mi > 59 || ss > 60)
        return false;
    i += sizeof(SHAPE) - 1;
    if (line[i] != ' ')
        return false;
    i++;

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

    out->severity = sev;
    out->msg      = line + i;
    out->msg_len  = len - i;
    out->matched  = true;
    return true;
}

/* ----------------------------------------------------------------- klog -- */

/* Kubernetes' klog text, spoken by cert-manager's binaries and most of the
 * ecosystem's controllers -- and by the client-go machinery inside them,
 * whose free-text lines share only the header:
 *
 *   I0203 21:49:52.049002       1 util.go:96] "owning resource not found in cache" logger="cert-manager..." resource_name="..."
 *   E0203 21:49:52.058394       1 controller.go:157] "re-queuing item due to error processing" err="ACME client ..."
 *   W0615 15:13:10.657792       1 reflector.go:533] k8s.io/client-go@v0.27.1/tools/cache/reflector.go:231: failed to list ...
 *   I0824 12:00:00.000000       1 sync.go:123] trust/bundle "msg"="syncing bundle" "bundle"="my-bundle"
 *
 * The header is Lmmdd hh:mm:ss.uuuuuu, a right-aligned pid, file:line and
 * "] ". Its clock has neither year nor zone, so it is shape-checked and
 * never believed -- the CRI timestamp beside the line is exact. The payload
 * is one of: a quoted message with key="value" context (klog v2's
 * structured form), the older form with quoted keys, optionally led by a
 * bare logger prefix (trust-manager before v0.11), or plain text from the
 * unstructured call sites every dependency still has. */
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
    for (size_t k = 1; k <= 4; k++)
        if (line[k] < '0' || line[k] > '9')
            return false;
    int mon = (line[1] - '0') * 10 + (line[2] - '0');
    int day = (line[3] - '0') * 10 + (line[4] - '0');
    if (mon < 1 || mon > 12 || day < 1 || day > 31 || line[5] != ' ')
        return false;
    static const char SHAPE[] = "NN:NN:NN.NNNNNN";
    for (size_t k = 0; SHAPE[k]; k++) {
        char c = line[6 + k];
        if (SHAPE[k] == 'N' ? (c < '0' || c > '9') : c != SHAPE[k])
            return false;
    }
    int hh = (line[6] - '0') * 10 + (line[7] - '0');
    int mi = (line[9] - '0') * 10 + (line[10] - '0');
    int ss = (line[12] - '0') * 10 + (line[13] - '0');
    if (hh > 23 || mi > 59 || ss > 60)
        return false;

    size_t i = 21;
    if (line[i] != ' ')
        return false;
    while (i < len && line[i] == ' ')
        i++; /* the pid is right-aligned in a seven-column field */
    size_t pid = i;
    while (i < len && line[i] >= '0' && line[i] <= '9')
        i++;
    if (i == pid || i >= len || line[i] != ' ')
        return false;
    i++;
    /* file.go:123 -- a directory prefix with --add_dir_header included. */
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

/* The old klogr serialisation: "msg"="..." "key"="value", keys quoted like
 * the values. */
static void klog_quoted_pairs(arena *scratch, parsed_line *out, const json_parse_config *cfg,
                              const char *s, size_t n)
{
    const char *msg     = nullptr;
    size_t      msg_len = 0;

    for (size_t i = 0; i < n;) {
        while (i < n && s[i] == ' ')
            i++;
        if (i >= n || s[i] != '"')
            break;
        i++;
        size_t ks = i;
        while (i < n && s[i] != '"')
            i++;
        size_t klen = i - ks;
        if (i >= n || klen == 0)
            break;
        i++;
        if (i >= n || s[i] != '=')
            break;
        i++;
        bool   esc = false;
        size_t vs, vlen;
        if (i < n && s[i] == '"') {
            i++;
            vs = i;
            while (i < n && s[i] != '"') {
                if (s[i] == '\\' && i + 1 < n) {
                    esc = true;
                    i++;
                }
                i++;
            }
            vlen = i - vs;
            if (i < n)
                i++;
        } else {
            vs = i;
            while (i < n && s[i] != ' ')
                i++;
            vlen = i - vs;
        }
        const char *v = s + vs;
        if (esc) {
            const char *u = logfmt_unescape(scratch, v, &vlen);
            if (u)
                v = u;
        }
        if (klen == 3 && memcmp(s + ks, "msg", 3) == 0 && !msg) {
            msg     = v;
            msg_len = vlen;
        } else {
            add_field(scratch, out, cfg, s + ks, klen, v, vlen);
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
        /* Find the end of the first quoted token; what follows it says
         * which structured form this is. */
        bool   esc = false;
        size_t i   = 1;
        while (i < n && p[i] != '"') {
            if (p[i] == '\\' && i + 1 < n) {
                esc = true;
                i++;
            }
            i++;
        }
        if (i < n && i + 1 < n && p[i + 1] == '=') {
            /* "msg"="..." -- the quoted token was a key. */
            klog_quoted_pairs(scratch, out, cfg, p, n);
        } else if (i < n) {
            /* "message" key="value" ... */
            size_t      mlen = i - 1;
            const char *m    = p + 1;
            if (esc) {
                const char *u = logfmt_unescape(scratch, m, &mlen);
                if (u)
                    m = u;
            }
            out->msg     = m;
            out->msg_len = mlen;
            if (i + 1 < n)
                lift_logfmt(scratch, out, cfg, p + i + 1, n - i - 1);
        } else {
            out->msg     = p;
            out->msg_len = n;
        }
    } else {
        /* A bare token, then the old quoted-key form, is the logger prefix
         * trust-manager wrote before v0.11; anything else is plain text. */
        size_t pre = 0;
        while (pre < n && p[pre] != ' ')
            pre++;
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

/* PostgreSQL's stderr log, and Pgpool-II's, whose elog is PostgreSQL's with
 * a different default prefix:
 *
 *   2026-09-07 11:03:55.845 UTC [81] ERROR:  duplicate key value violates unique constraint "users_pkey"
 *   2026-09-07 11:03:55.845 UTC [81] DETAIL:  Key (id)=(1) already exists.
 *   2026-09-07 11:03:56.166 UTC [81] postgres@postgres STATEMENT:  insert into users values (1)
 *   2026-09-07 13:03:56 CEST [81]: [5-1] user=postgres,db=postgres,app=psql,client=[local] ERROR:  ...
 *   2026-09-07 16:33:56 IST [81]: [5-1] 6a9e9a1c.51 744 postgres postgres psql [local] ERROR:  ...
 *   2026-09-07 11:03:56 UTC:10.0.0.5(52314):app@appdb:[81]:LOG:  connection authorized: ...
 *   2026-09-07 11:05:10.946: main pid 166: LOG:  memory cache initialized
 *   2026-09-07 11:02:55: pid 249: ERROR:  failed to make persistent db connection
 *
 * The stamp is fixed: date, clock, milliseconds under %m, and a zone that
 * PostgreSQL always prints and pgpool never does. What follows it is
 * log_line_prefix, which is whatever the operator wrote, and it ends where
 * the tag begins: a severity (LOG, ERROR, FATAL, ...) or the name of a part
 * that belongs to the message above it (DETAIL, HINT, STATEMENT, ...), in
 * either case followed by a colon and two spaces. Nothing else PostgreSQL
 * writes has that shape, so the tag is searched for rather than expected at
 * a column, and the prefix is whatever lies between.
 *
 * Out of the prefix come the shapes operators actually configure: [%p] as
 * pid, %u@%d as user and db, key=value pairs by the names they were given,
 * pgpool's "%a pid %p" as process and pid. Whatever else it carried -- a
 * Spilo-style run of bare %c %x %d %u %a %h -- is kept whole as `prefix`
 * rather than guessed at. A value PostgreSQL prints as [unknown] is the
 * source saying it does not know, and is not lifted, the way a JSON null
 * is not.
 *
 * The clock is believed only when its zone can be resolved: UTC, GMT, or a
 * numeric offset. An abbreviation like CEST names a zone without saying
 * its offset, and pgpool says nothing at all; those are shape-checked and
 * the CRI timestamp stands.
 *
 * A part line on its own -- DETAIL under a multiline mode that did not join
 * it -- keeps its tag as the head of its message and carries no severity,
 * because it has none: the severity was the line before. Joined behind its
 * message by the postgres joiner, each part loses the prefix it repeats and
 * keeps its tag, so the record reads as the event it is. */

typedef struct {
    const char  *name;
    uint8_t      len;
    log_severity sev; /* LOG_SEV_UNKNOWN names a part, not a severity */
} pg_tag;

/* In the order the lines arrive: LOG is nearly every line of a healthy
 * server, and the parts follow an ERROR. */
static const pg_tag PG_TAGS[] = {
    { "LOG", 3, LOG_SEV_INFO },          { "ERROR", 5, LOG_SEV_ERROR },
    { "DETAIL", 6, LOG_SEV_UNKNOWN },    { "STATEMENT", 9, LOG_SEV_UNKNOWN },
    { "FATAL", 5, LOG_SEV_FATAL },       { "WARNING", 7, LOG_SEV_WARN },
    { "HINT", 4, LOG_SEV_UNKNOWN },      { "CONTEXT", 7, LOG_SEV_UNKNOWN },
    { "DEBUG", 5, LOG_SEV_DEBUG },       { "NOTICE", 6, LOG_SEV_NOTICE },
    { "INFO", 4, LOG_SEV_INFO },         { "PANIC", 5, LOG_SEV_FATAL },
    { "QUERY", 5, LOG_SEV_UNKNOWN },     { "LOCATION", 8, LOG_SEV_UNKNOWN },
    { "BACKTRACE", 9, LOG_SEV_UNKNOWN },
};

/* Where a line's fixed parts are. Offsets into the line; `sev` is the tag's
 * severity, or LOG_SEV_UNKNOWN when the tag names a part. */
typedef struct {
    size_t       prefix; /* just past the stamp and its zone */
    size_t       tag;
    size_t       tag_len;
    size_t       msg;    /* past the colon and two spaces */
    log_severity sev;
    bool         has_ts;
    uint64_t     ts_ns;
} pg_head;

/* How far past the stamp a tag is looked for. log_line_prefix runs to a
 * few dozen bytes in every configuration seen; an application name is
 * capped at 63 and a host name at 255, so this is past what a line could
 * legitimately carry and still a bound on what a line without a tag costs
 * the probe. */
static constexpr size_t PG_PREFIX_MAX = 384;

static const pg_tag *pg_tag_lookup(const char *s, size_t n)
{
    for (size_t i = 0; i < _Countof(PG_TAGS); i++)
        if (PG_TAGS[i].len == n && memcmp(s, PG_TAGS[i].name, n) == 0)
            return &PG_TAGS[i];
    return nullptr;
}

/* The stamp, and its zone when it has one. Sets *end to the byte after both
 * and says whether the clock could be believed.
 *
 * Read once, the way the nginx access clock is: five punctuation bytes
 * settle every other date-led voice, the digits are taken as they are
 * checked, and the value is arithmetic on them. The shared RFC 3339 parser
 * wants its zone spelled the RFC's way, which PostgreSQL's " UTC" is not,
 * and going through it meant a copy and a second validation per line. */
static bool pg_stamp(const char *line, size_t len, size_t *end, bool *has_ts, uint64_t *ts_ns)
{
    if (len < 26 /* the stamp, the shortest tag and its colon */ || line[4] != '-' ||
        line[7] != '-' || line[10] != ' ' || line[13] != ':' || line[16] != ':')
        return false;
    int yh, yl, mon, day, hh, mi, ss;
    if (!ngx_two(line, &yh) || !ngx_two(line + 2, &yl) || !ngx_two(line + 5, &mon) ||
        !ngx_two(line + 8, &day) || !ngx_two(line + 11, &hh) || !ngx_two(line + 14, &mi) ||
        !ngx_two(line + 17, &ss))
        return false;
    if (mon < 1 || mon > 12 || day < 1 || day > days_in_month(yh * 100 + yl, mon) || hh > 23 ||
        mi > 59 || ss > 60)
        return false;
    if (ss == 60) /* a leap second, clamped as rfc3339_parse clamps it */
        ss = 59;

    size_t   i    = 19;
    uint32_t frac = 0;
    if (line[i] == '.') { /* len covers it: the entry check reaches past here */
        static const uint32_t SCALE[9] = { 100000000u, 10000000u, 1000000u, 100000u, 10000u,
                                           1000u,      100u,      10u,      1u };
        size_t d = ++i;
        while (i < len && i - d < 9 && line[i] >= '0' && line[i] <= '9') {
            frac += (uint32_t)(line[i] - '0') * SCALE[i - d];
            i++;
        }
        if (i == d)
            return false;
    }
    size_t clock_end = i;

    /* The zone: letters, or a numeric offset as +HH, +HHMM or +HH:MM --
     * the shapes tzdata abbreviations take. What ends it must be a space,
     * a colon or the line's end, or it was the prefix and not a zone at
     * all. */
    int     offset   = 0; /* seconds; a day at most */
    bool    believed = false;
    size_t  zone_end = clock_end;
    if (i + 1 < len && line[i] == ' ') {
        size_t j = i + 1;
        if (line[j] == '+' || line[j] == '-') {
            int    oh = 0, om = 0;
            size_t d  = j + 1;
            if (d + 2 <= len && ngx_two(line + d, &oh)) {
                d += 2;
                /* The minutes belong to the zone only when the zone ends
                 * behind them. A prefix joined on with a colon can open
                 * with two digits of its own -- "-03:10.0.0.5(52314):" is
                 * an offset of three hours and then a client address --
                 * and there the hours alone are the zone. */
                size_t with = d;
                if (d + 3 <= len && line[d] == ':' && ngx_two(line + d + 1, &om))
                    with = d + 3;
                else if (d + 2 <= len && ngx_two(line + d, &om))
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
        int64_t wall = ngx_days_from_civil(yh * 100 + yl, mon, day) * 86400 + hh * 3600 +
                       mi * 60 + ss - offset;
        /* The bounds rfc3339_parse keeps, for its reason: the year is four
         * digits of somebody's log line, nanoseconds in a uint64 run out
         * in 2554, and a date that cannot be represented is refused rather
         * than folded into one that can. */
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

/* Everything a line of the format fixes. Only the first line of a joined
 * record is read: the tag is looked for up to its newline. */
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

    /* A colon, two spaces, and the capital word before the colon. Only
     * colons are examined, which on a line the format did not write --
     * every undecided line the probe sees -- is a memchr or two. */
    for (size_t i = from; i < stop;) {
        const char *c = mem_find(line + i, ':', stop - i);
        if (!c)
            return false;
        size_t at = (size_t)(c - line);
        if (at + 3 <= len && line[at + 1] == ' ' && line[at + 2] == ' ') {
            size_t w = at;
            while (w > from && line[w - 1] >= 'A' && line[w - 1] <= 'Z')
                w--;
            const pg_tag *t = pg_tag_lookup(line + w, at - w);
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
    if (len == 0 || line[0] < '0' || line[0] > '9' || !pg_head_parse(line, len, &h))
        return false;
    *part = h.sev == LOG_SEV_UNKNOWN;
    return true;
}

static bool pg_all_digits(const char *s, size_t n)
{
    if (n == 0 || n > 12)
        return false;
    for (size_t i = 0; i < n; i++)
        if (s[i] < '0' || s[i] > '9')
            return false;
    return true;
}

/* [unknown] is PostgreSQL saying it does not know yet. */
static bool pg_known(const char *s, size_t n)
{
    return n > 0 && !(n == 9 && memcmp(s, "[unknown]", 9) == 0);
}

/* The parts of a joined record, each relieved of the prefix it repeats.
 * Returns the message to use: the input itself when no line needed it, or
 * a copy in the scratch arena. */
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
        if (m[i] >= '0' && m[i] <= '9' && pg_head_parse(m + i, e - i, &h) &&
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
        if (m[i] >= '0' && m[i] <= '9' && pg_head_parse(m + i, e - i, &h) &&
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
    if (len == 0 || line[0] < '0' || line[0] > '9')
        return false;
    pg_head h;
    if (!pg_head_parse(line, len, &h))
        return false;

    /* The prefix, a token at a time. Spaces separate, and so do colons:
     * pgpool puts them around its tokens, PostgreSQL's [%p]: carries one,
     * and "%t:%r:%u@%d:[%p]:" -- the prefix managed services ship -- joins
     * every escape with one and no space at all. A word of pairs is the
     * exception and stays one token, because a value may hold colons of
     * its own: client=2001:db8::1. Bare tokens are held back until the
     * end, since the one before "pid" is pgpool's process name and not a
     * leftover; held as the span from the first to the last, an address
     * the colons split is whole again in `prefix`. */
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
        size_t word = p;
        while (word < pe && line[word] != ' ')
            word++;
        if (mem_find(line + s, '=', word - s))
            p = word;
        else
            while (p < word && line[p] != ':')
                p++;
        size_t e = p;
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
        if (t[0] == '[' && t[n - 1] == ']' && n > 2 && t[1] >= '0' && t[1] <= '9') {
            /* [81] is the pid; [5-1] is the per-process line counter that
             * the %l-1 idiom prints, which nobody routes on. */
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
                    while (i < n && t[i] != ',')
                        i++;
                    i++;
                    continue;
                }
                size_t klen = i - ks;
                size_t vs   = ++i;
                while (i < n && t[i] != ',')
                    i++;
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

    /* A part keeps its name; a message stands alone. */
    const char *m  = line + (h.sev == LOG_SEV_UNKNOWN ? h.tag : h.msg);
    size_t      mn = len - (size_t)(m - line);

    /* log_min_duration_statement's line -- "duration: 202.081 ms  statement:
     * select ..." -- is the one PostgreSQL writes for a reader who will
     * filter on the number, so the number is a field. */
    if (mn > 10 && memcmp(m, "duration: ", 10) == 0) {
        size_t i = 10, ds = 10;
        while (i < mn && ((m[i] >= '0' && m[i] <= '9') || m[i] == '.'))
            i++;
        if (i > ds && i + 3 <= mn && memcmp(m + i, " ms", 3) == 0)
            add_named(scratch, out, cfg, "duration", m + ds, i - ds);
    }

    if (mem_find(m, '\n', mn))
        m = pg_strip_parts(scratch, m, &mn);

    out->ts_ns    = h.ts_ns;
    out->has_ts   = h.has_ts;
    out->severity = h.sev;
    out->msg      = m;
    out->msg_len  = mn;
    out->matched  = true;
    return true;
}

bool text_mode_from_name(const char *name, text_mode *out)
{
    static const struct {
        const char *name;
        text_mode   mode;
    } NAMES[] = {
        { "none", TEXT_NONE },
        { "logfmt", TEXT_LOGFMT },
        { "istio", TEXT_ISTIO },
        { "envoy", TEXT_ENVOY },
        { "spring", TEXT_SPRING },
        { "nginx", TEXT_NGINX },
        { "nextjs", TEXT_NEXTJS },
        { "varnish", TEXT_VARNISH },
        { "klog", TEXT_KLOG },
        { "nats", TEXT_NATS },
        { "redis", TEXT_REDIS },
        { "zerolog", TEXT_ZEROLOG },
        { "haproxy", TEXT_HAPROXY },
        { "node", TEXT_NODE },
        { "go", TEXT_GO },
        { "postgres", TEXT_POSTGRES },
        { "auto", TEXT_AUTO },
    };
    for (size_t i = 0; i < _Countof(NAMES); i++) {
        if (strcmp(name, NAMES[i].name) == 0) {
            *out = NAMES[i].mode;
            return true;
        }
    }
    return false;
}

const char *text_mode_name(text_mode mode)
{
    switch (mode) {
    case TEXT_LOGFMT: return "logfmt";
    case TEXT_ISTIO:  return "istio";
    case TEXT_ENVOY:  return "envoy";
    case TEXT_SPRING: return "spring";
    case TEXT_NGINX:  return "nginx";
    case TEXT_NEXTJS: return "nextjs";
    case TEXT_VARNISH: return "varnish";
    case TEXT_KLOG:   return "klog";
    case TEXT_NATS:   return "nats";
    case TEXT_REDIS:  return "redis";
    case TEXT_ZEROLOG: return "zerolog";
    case TEXT_HAPROXY: return "haproxy";
    case TEXT_NODE:   return "node";
    case TEXT_GO:     return "go";
    case TEXT_POSTGRES: return "postgres";
    case TEXT_AUTO:   return "auto";
    case TEXT_NONE:   break;
    }
    return "none";
}

static bool line_is_pairs(const char *s, size_t len);

bool text_parse(text_mode mode, arena *scratch, const json_parse_config *cfg, const char *line,
                size_t len, parsed_line *out)
{
    if (!g_keyclass_ready)
        keyclass_init();
    if (mode == TEXT_NONE || len == 0)
        return false;

    switch (mode) {
    case TEXT_ENVOY:
        return parse_envoy_line(scratch, cfg, line, len, out);

    case TEXT_ISTIO:
        /* One container, two formats: the sidecar writes its own operational
         * lines and Envoy's access log to the same stream, and which one a
         * line is can be told from its first character. */
        if (line[0] == '[')
            return parse_envoy_line(scratch, cfg, line, len, out);
        if (parse_istio_line(scratch, cfg, line, len, out))
            return true;
        if (parse_go_std_line(scratch, cfg, line, len, out))
            return true;
        /* logfmt for the rest of what the Go ecosystem writes -- but only a
         * line that is pairs through and through, so a foreign voice landing
         * in this stream declines cleanly instead of being read as a bag of
         * stray equals signs. */
        if (line_is_pairs(line, len))
            return parse_logfmt_line(scratch, cfg, line, len, out);
        return false;

    case TEXT_LOGFMT:
        return parse_logfmt_line(scratch, cfg, line, len, out);

    case TEXT_GO:
        /* The standard logger first, then logfmt for what the binary's
         * libraries write -- but only a line that is pairs through and
         * through. The forgiving tail the istio cascade ends on is right
         * for a sidecar's closed world; here it would claim any foreign
         * voice with a stray equals sign, and under auto that claim keeps
         * the memo from moving to the parser the line asked for. */
        if (parse_go_std_line(scratch, cfg, line, len, out))
            return true;
        if (line_is_pairs(line, len))
            return parse_logfmt_line(scratch, cfg, line, len, out);
        return false;

    case TEXT_SPRING:
        return parse_spring_line(scratch, cfg, line, len, out);

    case TEXT_NGINX:
        return parse_nginx_line(scratch, cfg, line, len, out);

    case TEXT_NEXTJS:
        return parse_nextjs_line(scratch, cfg, line, len, out);

    case TEXT_VARNISH:
        return parse_varnish_line(scratch, cfg, line, len, out);

    case TEXT_KLOG:
        return parse_klog_line(scratch, cfg, line, len, out);

    case TEXT_NATS:
        return parse_nats_line(scratch, cfg, line, len, out);

    case TEXT_REDIS:
        return parse_redis_line(scratch, cfg, line, len, out);

    case TEXT_ZEROLOG:
        /* Traefik keeps two voices in one stream -- zerolog for itself, CLF
         * for the access log -- so the mode is a cascade, the same answer
         * TEXT_ISTIO settled on. */
        if (parse_zerolog_line(scratch, cfg, line, len, out))
            return true;
        return parse_nginx_line(scratch, cfg, line, len, out);

    case TEXT_HAPROXY:
        return parse_haproxy_line(scratch, cfg, line, len, out);

    case TEXT_NODE:
        return parse_node_line(scratch, cfg, line, len, out);

    case TEXT_POSTGRES:
        return parse_postgres_line(scratch, cfg, line, len, out);

    case TEXT_AUTO: /* resolved by text_detect before parsing gets here */
    case TEXT_NONE:
        break;
    }
    return false;
}

/* Whether a whole line is key=value pairs, quotes respected. Stricter than
 * looks_like_pairs -- which splits on spaces first and so rejects any quoted
 * value containing one, i.e. most real logfmt messages -- and demanding at
 * least two pairs, because prose with one stray equals sign is not a format. */
static bool line_is_pairs(const char *s, size_t len)
{
    size_t   i     = 0;
    unsigned pairs = 0;
    while (i < len) {
        while (i < len && s[i] == ' ')
            i++;
        if (i >= len)
            break;
        size_t key = i;
        size_t kstop = len - i > 64 ? i + 64 : len; /* no logfmt key runs longer */
        while (i < kstop && key_char(s[i]))
            i++;
        if (i == key || i >= len || s[i] != '=')
            return false;
        i++;
        if (i < len && s[i] == '"') {
            i++;
            while (i < len && s[i] != '"') {
                if (s[i] == '\\' && i + 1 < len)
                    i++;
                i++;
            }
            if (i >= len)
                return false;
            i++;
        } else {
            while (i < len && s[i] != ' ')
                i++;
        }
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

    /* The stream's remembered voice goes first -- one probe, the price a
     * permanent lock paid -- but a hint may only accelerate, never distort:
     * a claim it makes must be the same answer the chain would have reached.
     * logfmt, the one shape-forgiving parser, therefore keeps its pairs-
     * through-and-through gate even as a hint, or the first prose line with
     * a stray equals sign would hold the memo forever; node claims only what
     * its probe in the chain does, and not the voices its settled mode adds,
     * which prose can imitate and which a restart, a rotation or a new
     * container's file would then read otherwise; every other mode's
     * parser only claims its own shapes (the cascades -- istio, zerolog,
     * go -- claim their closed set of companion voices, each read as
     * itself). A declined hint falls through to the full chain, which is
     * how a container that changes its voice is re-detected on the very
     * line that changed. */
    if (hint != TEXT_NONE && hint != TEXT_AUTO) {
        bool won = hint == TEXT_LOGFMT ? line_is_pairs(line, len) &&
                                             parse_logfmt_line(scratch, cfg, line, len, out)
                   : hint == TEXT_NODE ? parse_node_probe(scratch, cfg, line, len, out)
                                       : text_parse(hint, scratch, cfg, line, len, out);
        if (won)
            return hint;
    }

    /* Most specific first, so a format that happens to contain another --
     * a spring message carrying key=value pairs, say -- is named for what
     * the whole line is rather than for what its tail resembles. Each
     * parser leaves `out` untouched when it declines, which is the same
     * contract the per-line cascade in TEXT_ISTIO relies on.
     *
     * The first-byte gates repeat what each parser's own first check
     * demands -- they change no answer, they only spare the call: this
     * chain runs on every line the stream's remembered parser declined,
     * which is every line of a stream nothing has recognised yet. */
    char c0     = line[0];
    bool digit0 = c0 >= '0' && c0 <= '9';

    if (digit0 && parse_spring_line(scratch, cfg, line, len, out))
        return TEXT_SPRING;
    /* Next among the date-led voices: the stamp's own shape -- a space
     * between date and clock, no T -- turns away go's slashes, istio's
     * and zerolog's T at the first differing byte, and the tag it then
     * demands is one no other format writes. The dash at byte four is
     * repeated here from the parser's own gate to spare the call. */
    if (digit0 && len > 4 && line[4] == '-' && parse_postgres_line(scratch, cfg, line, len, out))
        return TEXT_POSTGRES;
    if ((c0 == 'I' || c0 == 'W' || c0 == 'E' || c0 == 'F') &&
        parse_klog_line(scratch, cfg, line, len, out))
        return TEXT_KLOG;
    if (c0 == '[' && parse_nats_line(scratch, cfg, line, len, out))
        return TEXT_NATS;
    /* Before haproxy: the ingress controller's log IS Go's standard logger,
     * and the shared shape must win as the voice it is everywhere -- an
     * istio sidecar's fresh file opens with one Go-standard line on stderr,
     * and haproxy claiming that line is how six minutes of a sidecar's
     * access logs once shipped without a severity. The '[' guard inside the
     * parser keeps nginx's slash-dated error voice, which brackets its
     * [level], out of this claim. */
    if (digit0 && parse_go_std_line(scratch, cfg, line, len, out))
        return TEXT_GO;
    /* Before envoy: its probe is lenient enough to claim haproxy's bracketed
     * diagnostics, where this one takes only haproxy's exact shapes. */
    if ((c0 == '[' || digit0 || c0 == 'h') &&
        parse_haproxy_line(scratch, cfg, line, len, out))
        return TEXT_HAPROXY;
    /* Before envoy for the same reason haproxy is: envoy's lenient bracket
     * shape would claim pino-pretty's clock. Only the distinctive Node
     * voices claim here; winston's "info: ..." waits for the memo. */
    if ((c0 == '[' || c0 == 0x1b || (c0 >= 'A' && c0 <= 'Z')) &&
        parse_node_probe(scratch, cfg, line, len, out))
        return TEXT_NODE;
    /* An envoy win answers TEXT_ISTIO, not TEXT_ENVOY: the sidecar writes
     * access lines and its own tab-separated lines to one stream, and only
     * the istio mode reads both. For a pure-Envoy container the two are the
     * same answer, per line. */
    if (c0 == '[' && parse_envoy_line(scratch, cfg, line, len, out))
        return TEXT_ISTIO;
    if (parse_nginx_line(scratch, cfg, line, len, out)) {
        /* The Traefik tail (router, service, duration) proves whose CLF
         * this is, and that container's other voice is zerolog -- the mode
         * that reads both. */
        for (uint32_t f = 0; f < out->field_count; f++)
            if (out->fields[f].key_len == 6 && memcmp(out->fields[f].key, "router", 6) == 0)
                return TEXT_ZEROLOG;
        return TEXT_NGINX;
    }
    if (digit0 && parse_redis_line(scratch, cfg, line, len, out))
        return TEXT_REDIS;
    /* Claimed on its Debug/Info/Security/Cli openers, never on a bare
     * Error line: that is also how a Node stack begins, and "Error" is the
     * only opener an E-led token could be -- leaving 'E' out of the gate is
     * the old line_error_led guard with the token walk saved. The one
     * exception is the manager's relay -- "Error: Child (27) said Info:
     * ..." -- whose exact prefix no stack head wears, and whose inner level
     * is the honest one. varnishd announces itself with a Debug: version
     * line first, so detection loses nothing else. */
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
    /* logfmt last, and only for a line that is pairs through and through:
     * the parser itself is forgiving enough to lift a stray equals sign out
     * of prose, and remembering a stream as logfmt on that evidence would
     * misread its prose until a stricter voice won it back. */
    if (line_is_pairs(line, len) && parse_logfmt_line(scratch, cfg, line, len, out))
        return TEXT_LOGFMT;
    return TEXT_NONE;
}
