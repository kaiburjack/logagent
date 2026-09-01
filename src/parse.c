#include "parse.h"

#include <string.h>

#include "json.h"

/* Applied to keys as well as values: a key long enough to matter is not a key,
 * it is a payload someone put in the wrong place. */
static constexpr int MAX_KEY_BYTES = 128;
/* Appended to a value that had to be cut, so a reader can tell. */

void parse_config_defaults(json_parse_config *cfg)
{
    memset(cfg, 0, sizeof(*cfg));
    cfg->enabled = true;

    static const char *const SEV[]  = { "level", "severity", "lvl" };
        /* "t" is Grafana's and go-kit's spelling, which is worth knowing about
     * because those logs are logfmt and carry nothing else to date them by. */
static const char *const TIME[] = { "time", "ts", "timestamp", "@timestamp", "t" };
    static const char *const MSG[]  = { "msg", "message", "log" };

    for (size_t i = 0; i < LA_ARRAY_LEN(SEV); i++)
        cfg->severity_keys[cfg->severity_key_count++] = SEV[i];
    for (size_t i = 0; i < LA_ARRAY_LEN(TIME); i++)
        cfg->time_keys[cfg->time_key_count++] = TIME[i];
    for (size_t i = 0; i < LA_ARRAY_LEN(MSG); i++)
        cfg->message_keys[cfg->message_key_count++] = MSG[i];

    cfg->lift_fields     = true;
    cfg->lift_nulls      = false;
    cfg->max_fields      = 32;
    cfg->max_field_bytes = 1024;
    cfg->max_line_bytes  = 64u * 1024u;
}

/* ------------------------------------------------------------ conversion -- */

/* Epoch numbers arrive in whatever unit the library felt like. The magnitudes
 * do not overlap for any date this side of the year 5138, so the unit can be
 * recovered from the value. */
static bool ts_from_number(const json_value *v, uint64_t *out_ns)
{
    if (v->u.num.is_int) {
        if (v->u.num.i <= 0)
            return false;
        uint64_t u = (uint64_t)v->u.num.i;
        /* Each of these multiplies can carry the value past what a uint64 of
         * nanoseconds holds -- the year 2554 -- and unsigned overflow wraps
         * silently to a date in 1970 rather than failing. The unit brackets
         * below make that unreachable for a plausible epoch, but the number
         * comes from a log line and does not have to be plausible: a JSON
         * integer is bounded only by what json.c will parse. Refused the same
         * way the floating-point path just below refuses it, which leaves
         * has_ts false so the CRI stamp is used instead. */
        if (u < 100000000000ULL) { /* seconds */
            if (u > UINT64_MAX / 1000000000ULL)
                return false;
            *out_ns = u * 1000000000ULL;
        } else if (u < 100000000000000ULL) { /* milliseconds */
            if (u > UINT64_MAX / 1000000ULL)
                return false;
            *out_ns = u * 1000000ULL;
        } else if (u < 100000000000000000ULL) { /* microseconds */
            if (u > UINT64_MAX / 1000ULL)
                return false;
            *out_ns = u * 1000ULL;
        } else {
            *out_ns = u; /* nanoseconds */
        }
        return true;
    }

    double d = json_number_double(v);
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

    /* Converting a double that does not fit into the integer type is
     * undefined, not merely lossy, and a container is free to log any number
     * it likes: "@timestamp": 6.6e86 is a legal JSON line and somebody's
     * logging library will eventually emit one. Anything beyond what a
     * uint64 of nanoseconds can hold -- some time in the year 2554 -- is not
     * a date, so it is refused rather than converted into an arbitrary one.
     *
     * Written as !(ns < limit) so that a NaN, which loses every comparison,
     * is refused too. Found by fuzzing. */
    if (!(ns < 18446744073709551616.0))
        return false;

    *out_ns = (uint64_t)ns;
    return true;
}

static bool ts_from_value(const json_value *v, uint64_t *out_ns)
{
    switch (v->kind) {
    case JSON_STRING:
        return rfc3339_parse(v->u.str.s, v->u.str.len, out_ns);
    case JSON_NUMBER:
        return ts_from_number(v, out_ns);
    default:
        return false;
    }
}

static bool sev_from_value(const json_value *v, log_severity *out)
{
    switch (v->kind) {
    case JSON_STRING:
        return log_severity_parse(v->u.str.s, v->u.str.len, out);
    case JSON_NUMBER:
        return log_severity_parse(v->u.num.raw, v->u.num.raw_len, out);
    default:
        return false;
    }
}

/* Position of a key in a candidate list, or UINT32_MAX. The position is the
 * priority: "the first configured key that is present wins", regardless of the
 * order the application happened to serialise its object in. */
static uint32_t key_rank(const char *const *keys, uint32_t count, const char *key, size_t key_len)
{
    for (uint32_t i = 0; i < count; i++) {
        /* Compared in place rather than measured first. strlen on a candidate
         * walks the whole constant even when the very first byte rules it out,
         * and this runs six times per member -- three here, three again in the
         * lift loop -- against eleven candidates by default. For an
         * eight-field line that was 176 strlen calls on eleven strings whose
         * lengths never change, and it was the single largest entry in the
         * profile at 16% of all instructions retired.
         *
         * The bounds hold: the loop stops at the candidate's NUL, so on the
         * j == key_len exit the candidate has at least key_len non-NUL bytes
         * and k[key_len] is its terminator at worst. */
        const char *k = keys[i];
        /* Hoisted out of the loop below: for a key that is not one of these --
         * which is nearly every key of nearly every line -- the first byte
         * settles it, and paying the loop's setup to learn that was most of
         * what this function cost. A zero-length key matches nothing, and
         * reads the terminator of a string the arena always terminates. */
        if (k[0] != key[0])
            continue;
        size_t j = 1;
        while (j < key_len && k[j] != '\0' && k[j] == key[j])
            j++;
        if (j == key_len && k[j] == '\0')
            return i;
    }
    return UINT32_MAX;
}

/* ------------------------------------------------------------------ lift -- */

/* Where a copied value ended up in the shared buffer. That buffer may
 * reallocate while later fields are rendered, so offsets are recorded during
 * the walk and turned into pointers once it is over. */
typedef struct {
    uint32_t field;
    size_t   off;
} copied_ref;

static const char *scalar_text(const json_value *v, size_t *out_len)
{
    switch (v->kind) {
    case JSON_STRING:
        *out_len = v->u.str.len;
        return v->u.str.s;
    case JSON_NUMBER:
        *out_len = v->u.num.raw_len;
        return v->u.num.raw;
    case JSON_BOOL:
        *out_len = v->u.b ? 4u : 5u;
        return v->u.b ? "true" : "false";
    case JSON_NULL:
        *out_len = 4;
        return "null";
    default:
        return nullptr; /* objects and arrays have to be rendered */
    }
}

bool parse_line(arena *scratch, buf *rendered, const json_parse_config *cfg, const char *line,
                size_t len, parsed_line *out)
{
    parsed_line_reset(out);

    /* Reset before the early return, not after it: the text parsers and the
     * redactor allocate from the same arena on every line whether or not
     * this one was JSON, and this is the one reset on the emit path. A stream
     * that declined here on every line -- JSON parsing disabled, or entries
     * over max_line_bytes -- otherwise grows the arena for the life of the
     * process. */
    arena_reset(scratch);
    buf_reset(rendered);

    if (!cfg->enabled || len == 0 || len > cfg->max_line_bytes)
        return false;

    json_value *obj = json_parse_object(scratch, line, len);
    if (!obj)
        return false;
    out->matched = true;

    /* From here on the line *is* a JSON object, so a message key that turns up
     * later replaces this. Set now so that an object with no message key at
     * all still has one. */
    out->msg     = line;
    out->msg_len = len;

    const json_member *msg_member = nullptr;
    uint32_t           msg_rank = UINT32_MAX, ts_rank = UINT32_MAX, sev_rank = UINT32_MAX;

    /* One walk, not two. The roles and the lifted fields were resolved in
     * separate loops over the same members, so every key was measured against
     * every candidate twice -- six list walks per member, and with the default
     * lists that made this the largest single entry in the profile after the
     * event loop was fixed. The answers are the same either way: a member's
     * role does not depend on what any later member turned out to be. */
    const bool lift  = cfg->lift_fields && cfg->max_fields != 0;
    uint32_t   max   = cfg->max_fields < PARSE_MAX_FIELDS ? cfg->max_fields : PARSE_MAX_FIELDS;
    size_t     cap   = cfg->max_field_bytes ? cfg->max_field_bytes : 1024;
    copied_ref refs[PARSE_MAX_FIELDS];
    uint32_t   ref_count = 0;

    /* The first bytes of each candidate list, as bits: most members of most
     * objects are ordinary fields, and one AND per list spares its walk. */
    uint32_t mmask = 0, tmask = 0, smask = 0;
    for (uint32_t i = 0; i < cfg->message_key_count; i++)
        mmask |= 1u << ((uint8_t)cfg->message_keys[i][0] & 31u);
    for (uint32_t i = 0; i < cfg->time_key_count; i++)
        tmask |= 1u << ((uint8_t)cfg->time_keys[i][0] & 31u);
    for (uint32_t i = 0; i < cfg->severity_key_count; i++)
        smask |= 1u << ((uint8_t)cfg->severity_keys[i][0] & 31u);

    for (const json_member *m = obj->u.obj.first; m; m = m->next) {
        uint32_t mr = UINT32_MAX, tr = UINT32_MAX, sr = UINT32_MAX;
        if (m->key_len) {
            uint32_t kbit = 1u << ((uint8_t)m->key[0] & 31u);
            if (mmask & kbit)
                mr = key_rank(cfg->message_keys, cfg->message_key_count, m->key, m->key_len);
            if (tmask & kbit)
                tr = key_rank(cfg->time_keys, cfg->time_key_count, m->key, m->key_len);
            if (smask & kbit)
                sr = key_rank(cfg->severity_keys, cfg->severity_key_count, m->key, m->key_len);
        }

        if (mr < msg_rank && m->value->kind == JSON_STRING) {
            msg_member = m;
            msg_rank   = mr;
        }

        if (tr < ts_rank) {
            uint64_t ns;
            /* Zero is an unset field, not the first instant of 1970: the
             * runtime's own stamp is the one the destination will accept. */
            if (ts_from_value(m->value, &ns) && ns != 0) {
                ts_rank     = tr;
                out->ts_ns  = ns;
                out->has_ts = true;
            }
        }

        if (sr < sev_rank) {
            log_severity sev;
            if (sev_from_value(m->value, &sev)) {
                sev_rank      = sr;
                out->severity = sev;
            }
        }

        if (!lift || out->field_count >= max)
            continue;
        if (m->key_len == 0 || m->key_len > MAX_KEY_BYTES)
            continue;
        /* A null is the line saying it has nothing here, and by default that
         * is not worth a field. Decided here rather than in the sinks because
         * this is the one place the *type* is still known: further down a null
         * and the string "null" are the same four bytes, and a sink guessing
         * between them has to guess wrong for one of the two. */
        if (m->value->kind == JSON_NULL && !cfg->lift_nulls)
            continue;
        /* Any key that is a candidate for one of the three roles is consumed,
         * even when it was not usable (wrong type, unparseable value), so a
         * malformed "time" does not quietly reappear as a field. */
        if (mr != UINT32_MAX || tr != UINT32_MAX || sr != UINT32_MAX)
            continue;

        /* One field per name. Routing already reads the first, and a sink
         * that maps fields onto a keyed namespace would have a whole batch
         * refused over a repeat.
         *
         * Gated on the same fingerprint bloom the text parsers use, and for
         * the same reason: a repeated key is rare, so the scan behind it is
         * nearly always wasted, and a document with many keys pays it once per
         * key it adds. */
        const uint64_t bit = key_bloom_bit(m->key, m->key_len);
        if (out->key_bloom & bit) {
            bool repeat = false;
            for (uint32_t d = 0; d < out->field_count && !repeat; d++)
                repeat = out->fields[d].key_len == m->key_len &&
                         memcmp(out->fields[d].key, m->key, m->key_len) == 0;
            if (repeat)
                continue;
        }
        out->key_bloom |= bit;

        log_field *f = &out->fields[out->field_count];
        f->key       = m->key;
        f->key_len   = (uint32_t)m->key_len;

        size_t      vlen = 0;
        const char *v    = scalar_text(m->value, &vlen);

        if (v && vlen <= cap) {
            /* The common case: the value is already a contiguous run of bytes
             * -- borrowed from the line itself, or in the scratch arena if it
             * had escapes to decode -- so the record can copy straight from
             * it. Either way it lives until the record is built, which is the
             * same rule the text parsers beside this one have always relied
             * on: they have never copied a field value either. */
            f->val     = v;
            f->val_len = (uint32_t)vlen;
        } else {
            size_t off = rendered->len;
            if (v) {
                if (buf_append(rendered, v, vlen) != 0)
                    break;
            } else if (json_write(rendered, m->value) != 0) {
                break; /* out of memory: keep the fields already collected */
            }

            size_t n = rendered->len - off;
            if (n > cap) {
                size_t keep = cap > CUT_MARKER_LEN ? cap - CUT_MARKER_LEN : 0;
                n             = utf8_cut(rendered->p + off, n, keep);
                rendered->len = off + n;
                if (buf_append(rendered, CUT_MARKER, CUT_MARKER_LEN) != 0)
                    break;
                n += CUT_MARKER_LEN;
            }

            refs[ref_count].field = out->field_count;
            refs[ref_count].off   = off;
            ref_count++;
            f->val     = nullptr; /* patched below, once the buffer stops moving */
            f->val_len = (uint32_t)n;
        }
        out->field_count++;
    }

    if (msg_member) {
        out->msg     = msg_member->value->u.str.s;
        out->msg_len = msg_member->value->u.str.len;
    }

    for (uint32_t i = 0; i < ref_count; i++)
        out->fields[refs[i].field].val = rendered->p + refs[i].off;

    return true;
}

/* The last chance at a severity, from the fields a parser lifted. A JSON
 * access log carries response_code and no level; a custom format may spell
 * its level under a key the parser had no rule for. The words win over the
 * number: an application that wrote level=warn beside status=200 meant the
 * warning. A status must be exactly three digits, so a duration ("5000") or
 * a gRPC code ("0") can never pass as one, and the digit map is the access
 * parsers' own: 5xx an error, 4xx a warning, 2xx and 3xx routine. */
bool parse_severity_from_fields(const log_field *fields, uint32_t count, log_severity *out)
{
    log_severity status = LOG_SEV_UNKNOWN;

    for (uint32_t i = 0; i < count; i++) {
        const log_field *f = &fields[i];

        if ((f->key_len == 5 && memcmp(f->key, "level", 5) == 0) ||
            (f->key_len == 8 && memcmp(f->key, "severity", 8) == 0)) {
            log_severity sev;
            if (log_severity_parse(f->val, f->val_len, &sev)) {
                *out = sev;
                return true;
            }
            continue;
        }

        if (status == LOG_SEV_UNKNOWN &&
            ((f->key_len == 6 && memcmp(f->key, "status", 6) == 0) ||
             (f->key_len == 13 && memcmp(f->key, "response_code", 13) == 0)) &&
            f->val_len == 3 && f->val[0] >= '1' && f->val[0] <= '5' &&
            f->val[1] >= '0' && f->val[1] <= '9' && f->val[2] >= '0' && f->val[2] <= '9') {
            if (f->val[0] == '5')
                status = LOG_SEV_ERROR;
            else if (f->val[0] == '4')
                status = LOG_SEV_WARN;
            else if (f->val[0] == '2' || f->val[0] == '3')
                status = LOG_SEV_INFO;
        }
    }

    if (status == LOG_SEV_UNKNOWN)
        return false;
    *out = status;
    return true;
}
