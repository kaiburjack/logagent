#include "httplog.h"

#include <string.h>

#include "util.h"

/* Cloud Logging models an HTTP request natively: the log viewer renders it as
 * a request rather than as prose, and `httpRequest.status >= 500` is a query.
 * The access-log parsers already lift every part of it, so the only work here
 * is saying which lifted name means which field.
 *
 * The values arrive as text with no type and no unit, so each one is checked
 * before it is believed, and the whole mapping is gated on a method or a
 * status being present. That gate is what keeps an application's `duration=`
 * out of a latency it never meant: a logfmt line with neither is not an
 * access log, whatever else it happens to carry. */
static const struct {
    const char *name;
    uint8_t     len;
    uint8_t     slot;
} HTTP_FIELDS[] = {
    { "method", 6, HTTPLOG_METHOD },          { "path", 4, HTTPLOG_URL },
    { "protocol", 8, HTTPLOG_PROTOCOL },      { "response_code", 13, HTTPLOG_STATUS },
    { "status", 6, HTTPLOG_STATUS },          { "bytes_received", 14, HTTPLOG_REQ_SIZE },
    { "bytes_sent", 10, HTTPLOG_RESP_SIZE },  { "bytes", 5, HTTPLOG_RESP_SIZE },
    /* Both spellings are milliseconds where our parsers produce them: envoy
     * writes the request duration bare, haproxy names its unit. A value that
     * is not a whole number of them -- "31.2ms" out of a logfmt line -- fails
     * the digit check below and stays an ordinary field. */
    { "duration", 8, HTTPLOG_LATENCY_MS },    { "duration_ms", 11, HTTPLOG_LATENCY_MS },
    { "user_agent", 10, HTTPLOG_UA },         { "remote_addr", 11, HTTPLOG_REMOTE_IP },
    { "referer", 7, HTTPLOG_REFERER },
};

/* Which HTTP_FIELDS entries a key could possibly be, indexed by its first
 * byte. Thirteen name comparisons per field per record is most of what
 * httplog_slots() costs, and almost all of them are answered by one byte: a log
 * line's fields are mostly `level`, `msg`, `caller`, `tenant`, none of which
 * can begin any of these names.
 *
 * Built from the table rather than written out beside it, because a hand-kept
 * copy of a table's first letters is a thing that goes stale the first time
 * somebody adds a row. */
static uint16_t HF_FIRST[256];

/* Built on first use rather than from a constructor: two sinks want this now,
 * and a table one of them forgot to ask for is a table of zeroes -- which
 * looks exactly like a node whose logs are not access logs. */
static void http_fields_index(void)
{
    static bool ready;
    if (ready)
        return;
    for (size_t k = 0; k < _Countof(HTTP_FIELDS); k++)
        HF_FIRST[(unsigned char)HTTP_FIELDS[k].name[0]] |= (uint16_t)(1u << k);
    ready = true;
}

static bool all_digits(const char *s, uint32_t n)
{
    /* Eighteen digits: every such number fits the int64 the sinks write
     * these into, where a nineteenth can put it past INT64_MAX and have the
     * whole record refused for one field. Beyond that it is text. */
    if (n == 0 || n > 18)
        return false;
    for (uint32_t i = 0; i < n; i++)
        if (s[i] < '0' || s[i] > '9')
            return false;
    return true;
}

/* An HTTP method as the access logs write it: a short run of capitals. */
static bool looks_like_method(const char *s, uint32_t n)
{
    if (n < 3 || n > 10)
        return false;
    for (uint32_t i = 0; i < n; i++)
        if (s[i] < 'A' || s[i] > 'Z')
            return false;
    return true;
}

/* Fills the slots from the record's fields and returns a mask of the field
 * indices it took, so the payload below can leave them out rather than say
 * everything twice. Zero means this is not an HTTP record and nothing was
 * taken. */
field_mask httplog_slots(const record *r, httplog_val *slot)
{
    record_field_iter it;
    log_field         f;
    field_mask        consumed = { { 0 } };
    unsigned          idx      = 0;

    http_fields_index();

    for (record_fields_begin(r, &it); record_field_next(&it, &f); idx++) {
        if (idx >= PARSE_MAX_FIELDS)
            break; /* the mask cannot describe it, so it stays a field */

        /* One lookup rejects a key that cannot be any of them, and narrows the
         * rest to the entries that share its first letter. */
        uint16_t candidates = f.key_len ? HF_FIRST[(unsigned char)f.key[0]] : 0;
        while (candidates) {
            size_t k = (size_t)__builtin_ctz(candidates);
            candidates &= (uint16_t)(candidates - 1);
            if (f.key_len != HTTP_FIELDS[k].len ||
                memcmp(f.key, HTTP_FIELDS[k].name, f.key_len) != 0)
                continue;
            unsigned s = HTTP_FIELDS[k].slot;
            if (slot[s].v || f.val_len == 0)
                break; /* first spelling wins; an empty value says nothing */


            bool ok = true;
            switch (s) {
            case HTTPLOG_METHOD:   ok = looks_like_method(f.val, f.val_len); break;
            case HTTPLOG_STATUS:   ok = f.val_len == 3 && all_digits(f.val, 3) &&
                                   f.val[0] >= '1' && f.val[0] <= '5';
                              break;
            case HTTPLOG_REQ_SIZE:
            case HTTPLOG_RESP_SIZE: ok = all_digits(f.val, f.val_len); break;
            /* A latency travels as a Duration, and a Duration ends at ten
             * thousand years: 315,576,000,000 seconds, fifteen digits of
             * milliseconds. Fourteen digits are inside it whatever they are,
             * and past it a receiver refuses the request the value arrived
             * in, with every other entry in it. Longer than that it is not
             * a latency anybody measured, and stays the field it was. */
            case HTTPLOG_LATENCY_MS: ok = f.val_len <= 14 && all_digits(f.val, f.val_len); break;
            default: break; /* the string fields are whatever they are */
            }
            if (!ok)
                break;

            slot[s].v   = f.val;
            slot[s].len = f.val_len;
            field_mask_set(&consumed, idx);
            break;
        }
    }

    /* Neither a method nor a status: not a request, whatever else matched.
     *
     * The slots go back with the verdict. A line carrying `path` and nothing
     * else fills the URL slot on the way through, and leaving it filled makes
     * "nothing was taken" untrue of the only thing a caller would read: every
     * caller here checks the mask first, so this is what keeps the next one
     * from having to know that it must. */
    if (!slot[HTTPLOG_METHOD].v && !slot[HTTPLOG_STATUS].v) {
        memset(slot, 0, HTTPLOG_COUNT * sizeof(*slot));
        return (field_mask){ { 0 } };
    }
    return consumed;
}

uint64_t httplog_number(const httplog_val *v)
{
    uint64_t n = 0;
    for (uint32_t i = 0; v->v && i < v->len; i++)
        n = n * 10 + (uint64_t)(v->v[i] - '0');
    return n;
}
