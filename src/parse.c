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

    for (size_t i = 0; i < _Countof(SEV); i++)
        cfg->severity_keys[cfg->severity_key_count++] = SEV[i];
    for (size_t i = 0; i < _Countof(TIME); i++)
        cfg->time_keys[cfg->time_key_count++] = TIME[i];
    for (size_t i = 0; i < _Countof(MSG); i++)
        cfg->message_keys[cfg->message_key_count++] = MSG[i];
    /* Not indexed: a caller that takes the defaults and then edits a list
     * would be left with the bits of the list it replaced. */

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
static bool ts_from_number(const json_scalar *v, uint64_t *out_ns)
{
    if (v->is_int) {
        if (v->i <= 0)
            return false;
        uint64_t u = (uint64_t)v->i;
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

    double d = json_number_text_double(v->s, v->len);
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

/* A timestamp written as text: RFC 3339, or an epoch number in whatever unit
 * its magnitude implies. What a JSON time key accepts, exported so that a
 * logfmt time key accepts the same thing -- `ts=1756000000` used to be a
 * timestamp in one encoding and nothing in the other. */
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

/* Out of line: the floating point an epoch number can need is the only
 * floating point on the lifting path, and inlined it had every line save the
 * registers and load the constants for it whether a time key came or not. */
[[gnu::noinline]] static bool ts_from_scalar(const json_scalar *v, uint64_t *out_ns)
{
    switch (v->kind) {
    case JSON_STRING:
        /* Through the shared helper, not rfc3339_parse alone: an epoch number
         * written as a string is a timestamp here as it is unquoted and as it
         * is in a logfmt value, which is what that helper is for. Three
         * spellings of one stamp had two answers between them. */
        return parse_ts_from_text(v->s, v->len, out_ns);
    case JSON_NUMBER:
        return ts_from_number(v, out_ns);
    default:
        return false;
    }
}

/* A string, or a number as it was written: pino's 30 is a level too. */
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

/* Position of a key in a candidate list, or UINT32_MAX. The position is the
 * priority: "the first configured key that is present wins", regardless of the
 * order the application happened to serialise its object in.
 *
 * Shared with the text parsers, which read the same configured lists off the
 * same lines: one of them ranking and the other taking whichever key came
 * first meant the same record in two encodings could be stamped from
 * different keys. */
uint32_t parse_key_rank(const char *const *keys, uint32_t count, const char *key, size_t key_len)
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
         * what this function cost. The second settles most of what shares a
         * first: "level" against "lvl", "msg" against "message". A byte
         * always follows the key -- a key borrowed from the line is followed
         * by its closing quote, a decoded one by the arena's terminator -- so
         * a zero-length key reads that byte, matches nothing, and a one-byte
         * key is compared on its one byte and the candidate's end. An empty
         * candidate matches nothing either, and is never read past its
         * terminator: a key that starts with a decoded NUL would otherwise
         * match its first byte and send the second compare beyond it. */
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

/* Which first bytes a list's names begin with, folded to five bits each. */
static uint32_t first_bytes(const char *const *keys, uint32_t count)
{
    uint32_t mask = 0;
    for (uint32_t i = 0; i < count; i++)
        mask |= 1u << ((uint8_t)keys[i][0] & 31u);
    return mask;
}

/* The slot a key's fingerprint files it under: the bit key_bloom_bit() picks. */
static unsigned role_slot_of(const char *key, size_t key_len)
{
    return (unsigned)__builtin_ctzll(key_bloom_bit(key, key_len));
}

/* Files a list's names in the role slots. An empty name is left out -- an
 * empty key is never ranked, so it can match none -- and a name repeated in
 * its list is filed at its first place only, which is the rank a walk would
 * have found. */
static void file_roles(json_parse_config *cfg, const char *const *keys, uint32_t count,
                       uint8_t role)
{
    for (uint32_t i = 0; i < count; i++) {
        size_t n = strlen(keys[i]);
        if (n == 0 || parse_key_rank(keys, i, keys[i], n) != UINT32_MAX)
            continue;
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
    file_roles(cfg, cfg->message_keys, cfg->message_key_count, PARSE_ROLE_MESSAGE);
    file_roles(cfg, cfg->time_keys, cfg->time_key_count, PARSE_ROLE_TIME);
    file_roles(cfg, cfg->severity_keys, cfg->severity_key_count, PARSE_ROLE_SEVERITY);
    cfg->indexed = true;
}

/* ------------------------------------------------------------------ lift -- */

/* Where a copied value ended up in the shared buffer. That buffer may
 * reallocate while later fields are rendered, so offsets are recorded during
 * the walk and turned into pointers once it is over. */
typedef struct {
    uint32_t field;
    size_t   off;
} copied_ref;

/* Members taken off the scanner at once: every member of nearly every line. */
static constexpr uint32_t SCAN_BATCH = 32;

/* What the three roles have taken on a line so far. */
typedef struct {
    const char *msg;
    size_t      msg_len;
    uint32_t    msg_rank, ts_rank, sev_rank;
    uint32_t    members; /* members that were a candidate for one of the three */
} role_state;

/* A member that is a candidate for at least one role, ranked mr, tr and sr in
 * the three lists: it takes each role it ranks better in than what holds it,
 * and is consumed whether it takes one or not, so a malformed "time" does not
 * quietly reappear as a field. Out of line: a couple of members a line are
 * this, and its locals would otherwise be the whole loop's. */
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
        /* Zero is an unset field, not the first instant of 1970: the runtime's
         * own stamp is the one the destination will accept. */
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

/* A value that is not a short run of bytes already -- too long for the cap,
 * or nested -- rendered into the shared buffer and cut to the cap there. Its
 * place is recorded for after the walk. False when the buffer could not
 * grow; whatever was collected before stays. */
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
        /* A cap smaller than the marker cannot carry one: appending it anyway
         * made the value longer than the cap it was being held to. Under
         * that, the value is cut and says nothing. */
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
    f->val     = nullptr; /* patched below, once the buffer stops moving */
    f->val_len = (uint32_t)n;
    return true;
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

    json_scan sc;
    if (!json_scan_begin(&sc, scratch, line, len))
        return false;

    /* One pass. The members come off the scanner in document order, a batch
     * at a time, and each is ranked for the three roles and lifted in that
     * order -- a member's role does not depend on what any later member turns
     * out to be. A malformed line is found where it is met, after members may
     * have been lifted, so they are cleared on the way out and matched is set
     * only once the scan has reached the closing brace and found nothing
     * after it. */
    role_state rs = { .msg_rank = UINT32_MAX, .ts_rank = UINT32_MAX, .sev_rank = UINT32_MAX };

    bool       lifting = cfg->lift_fields && cfg->max_fields != 0;
    uint32_t   max     = cfg->max_fields < PARSE_MAX_FIELDS ? cfg->max_fields : PARSE_MAX_FIELDS;
    size_t     cap     = cfg->max_field_bytes ? cfg->max_field_bytes : 1024;
    copied_ref refs[PARSE_MAX_FIELDS];
    uint32_t   ref_count = 0;

    /* The first bytes of each candidate list, as bits, for a key whose role
     * the slots cannot settle: one AND per list spares its walk. Without an
     * index every key is one of those. */
    bool     walk  = !cfg->indexed;
    uint32_t mmask = cfg->message_first, tmask = cfg->time_first, smask = cfg->severity_first;
    if (walk) {
        mmask = first_bytes(cfg->message_keys, cfg->message_key_count);
        tmask = first_bytes(cfg->time_keys, cfg->time_key_count);
        smask = first_bytes(cfg->severity_keys, cfg->severity_key_count);
    }

    json_scan_member batch[SCAN_BATCH];
    for (int more = 1; more > 0;) {
        uint32_t n;
        more = json_scan_batch(&sc, batch, SCAN_BATCH, &n);
        if (more < 0) {
            parsed_line_reset(out);
            return false;
        }

        for (uint32_t b = 0; b < n; b++) {
            const char        *key     = batch[b].key;
            size_t             key_len = batch[b].key_len;
            const json_scalar *v       = &batch[b].val;

            /* A role first: its slot says whether the key can be one, and
             * nearly every key's slot is empty. A role member is consumed
             * whatever it takes, and is never a field. */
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
                            if (slot->len[r] != key_len ||
                                memcmp(slot->name[r], key, key_len) != 0)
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
            if (out->field_count >= max || key_len == 0 || key_len > MAX_KEY_BYTES) {
                /* Left out, and the record says so -- unless it is a null,
                 * which would not have been a field anyway: see below. */
                out->lift_incomplete |= !(null && !cfg->lift_nulls);
                continue;
            }
            /* A null is the line saying it has nothing here, and by default
             * that is not worth a field. Decided here rather than in the sinks
             * because this is the one place the *type* is still known: further
             * down a null and the string "null" are the same four bytes, and a
             * sink guessing between them has to guess wrong for one of the
             * two. */
            if (null && !cfg->lift_nulls)
                continue;

            /* One field per name. Routing already reads the first, and a sink
             * that maps fields onto a keyed namespace would have a whole batch
             * refused over a repeat.
             *
             * Gated on the same fingerprint bloom the text parsers use, and
             * for the same reason: a repeated key is rare, so the scan behind
             * it is nearly always wasted, and a document with many keys pays
             * it once per key it adds. */
            if (out->key_bloom & bit) {
                bool repeat = false;
                for (uint32_t d = 0; d < out->field_count && !repeat; d++)
                    repeat = out->fields[d].key_len == key_len &&
                             memcmp(out->fields[d].key, key, key_len) == 0;
                if (repeat) {
                    out->lift_incomplete = true;
                    continue;
                }
            }
            out->key_bloom |= bit;

            log_field *f = &out->fields[out->field_count];
            f->key       = key;
            f->key_len   = (uint32_t)key_len;
            if (v->s && v->len <= cap) {
                /* The common case: the value is already a contiguous run of
                 * bytes -- borrowed from the line itself, or in the scratch
                 * arena if it had escapes to decode -- so the record can copy
                 * straight from it. Either way it lives until the record is
                 * built, which is the same rule the text parsers beside this
                 * one have always relied on: they have never copied a field
                 * value either. */
                f->val     = v->s;
                f->val_len = (uint32_t)v->len;
            } else if (render_value(rendered, v, cap, out, f, &refs[ref_count])) {
                ref_count++;
            } else {
                lifting              = false; /* out of memory: keep the fields already collected */
                out->lift_incomplete = true;
                continue;
            }
            out->field_count++;
        }
    }

    /* A candidate for a role that is not the one that took it -- a second
     * "msg", a "time" nothing could read -- is consumed, and is in neither the
     * fields nor the role. */
    out->lift_incomplete |= rs.members > (uint32_t)(rs.msg_rank != UINT32_MAX) +
                                             (uint32_t)(rs.ts_rank != UINT32_MAX) +
                                             (uint32_t)(rs.sev_rank != UINT32_MAX);

    out->matched = true;
    /* The line is the message until a message key said otherwise. */
    out->msg     = rs.msg ? rs.msg : line;
    out->msg_len = rs.msg ? rs.msg_len : len;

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
