#include "record.h"

#include "workload.h"

const char *const WORKLOAD_KEYS[WL_COUNT] = { "app", "instance",
                                              "component" };
const size_t WORKLOAD_KEY_LENS[WL_COUNT] = { sizeof("app") - 1, sizeof("instance") - 1,
                                             sizeof("component") - 1 };

#include <stdlib.h>
#include <string.h>

static uint64_t g_live_bytes;
static uint64_t g_live_count;

/* Two lengths, then the two strings. Written and read with memcpy so the blob
 * needs no alignment of its own. */
#define FIELD_HEADER (2 * sizeof(uint32_t))

size_t record_footprint(const record *r)
{
    return sizeof(*r) + r->msg_len + r->blob_len;
}

record *record_new(const record_spec *spec)
{
    size_t blob = 0;
    for (uint32_t i = 0; i < spec->field_count; i++)
        blob += FIELD_HEADER + spec->fields[i].key_len + spec->fields[i].val_len;

    record *r = malloc(sizeof(*r) + spec->msg_len + blob);
    if (!r)
        return NULL;

    r->refs        = 1;
    r->msg_len     = (uint32_t)spec->msg_len;
    r->blob_len    = (uint32_t)blob;
    r->line_count  = spec->line_count ? spec->line_count : 1;
    r->ts_ns       = spec->ts_ns;
    r->seq         = spec->seq;
    r->end_offset  = spec->end_offset;
    r->seek_gen    = spec->src->seek_gen;
    r->src         = spec->src;
    r->stream      = spec->stream;
    r->severity    = spec->severity;
    r->field_count = (uint16_t)spec->field_count;
    r->truncated   = spec->truncated;
    r->reassembled = spec->reassembled;
    r->joined      = spec->joined;

    if (spec->msg_len)
        memcpy(r->msg, spec->msg, spec->msg_len);

    char *p = r->msg + spec->msg_len;
    for (uint32_t i = 0; i < spec->field_count; i++) {
        const log_field *f = &spec->fields[i];
        memcpy(p, &f->key_len, sizeof(f->key_len));
        memcpy(p + sizeof(f->key_len), &f->val_len, sizeof(f->val_len));
        p += FIELD_HEADER;
        memcpy(p, f->key, f->key_len);
        p += f->key_len;
        memcpy(p, f->val, f->val_len);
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

void record_release(record *r)
{
    if (!r || --r->refs > 0)
        return;

    /* The last reference is the acknowledgement: whether the record was
     * delivered, dropped by a rule or discarded, the source may now count
     * those bytes as settled. */
    source_ack(r->src, r->seq);
    source_release(r->src);

    g_live_bytes -= record_footprint(r);
    g_live_count--;
    free(r);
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

static bool ieq(const char *s, size_t len, const char *want)
{
    size_t n = strlen(want);
    if (len != n)
        return false;
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (c >= 'A' && c <= 'Z')
            c = (char)(c - 'A' + 'a');
        if (c != want[i])
            return false;
    }
    return true;
}

bool log_severity_parse(const char *s, size_t len, log_severity *out)
{
    static const struct {
        const char  *name; /* must be lower case */
        log_severity sev;
    } NAMES[] = {
        { "trace", LOG_SEV_TRACE },     { "finest", LOG_SEV_TRACE },
        { "verbose", LOG_SEV_TRACE },   { "debug", LOG_SEV_DEBUG },
        { "fine", LOG_SEV_DEBUG },      { "dbg", LOG_SEV_DEBUG },
        { "info", LOG_SEV_INFO },       { "information", LOG_SEV_INFO },
        { "log", LOG_SEV_INFO },
        { "informational", LOG_SEV_INFO }, { "notice", LOG_SEV_NOTICE },
        { "warn", LOG_SEV_WARN },       { "warning", LOG_SEV_WARN },
        { "error", LOG_SEV_ERROR },     { "err", LOG_SEV_ERROR },
        { "eror", LOG_SEV_ERROR },      { "severe", LOG_SEV_ERROR },
        { "fatal", LOG_SEV_FATAL },     { "critical", LOG_SEV_FATAL },
        { "crit", LOG_SEV_FATAL },      { "alert", LOG_SEV_FATAL },
        { "emerg", LOG_SEV_FATAL },     { "emergency", LOG_SEV_FATAL },
        { "panic", LOG_SEV_FATAL },
    };

    while (len && (*s == ' ' || *s == '\t')) {
        s++;
        len--;
    }
    while (len && (s[len - 1] == ' ' || s[len - 1] == '\t'))
        len--;
    if (!len)
        return false;

    /* The table is lower case, so one compare gates the scan. */
    char c0 = (char)(*s | 0x20);
    for (size_t i = 0; i < LA_ARRAY_LEN(NAMES); i++) {
        if (NAMES[i].name[0] == c0 && ieq(s, len, NAMES[i].name)) {
            *out = NAMES[i].sev;
            return true;
        }
    }

    /* slog spells fine-grained levels DEBUG+3 and DEBUG-1: the word is the
     * level, the suffix relative verbosity. */
    for (size_t i = 1; i < len; i++) {
        if (s[i] != '+' && s[i] != '-')
            continue;
        for (size_t j = 0; j < LA_ARRAY_LEN(NAMES); j++) {
            if (ieq(s, i, NAMES[j].name)) {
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
    if (n >= 800)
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
