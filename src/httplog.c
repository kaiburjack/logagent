#include "httplog.h"

#include <string.h>

#include "util.h"

/* Which lifted field name fills which slot. */
static const struct {
    const char *name;
    uint8_t     len;
    uint8_t     slot;
} HTTP_FIELDS[] = {
    { "method", 6, HTTPLOG_METHOD },          { "path", 4, HTTPLOG_URL },
    { "protocol", 8, HTTPLOG_PROTOCOL },      { "response_code", 13, HTTPLOG_STATUS },
    { "status", 6, HTTPLOG_STATUS },          { "bytes_received", 14, HTTPLOG_REQ_SIZE },
    { "bytes_sent", 10, HTTPLOG_RESP_SIZE },  { "bytes", 5, HTTPLOG_RESP_SIZE },
    /* Both are milliseconds from our parsers: envoy writes the duration bare,
     * haproxy names the unit. A value like "31.2ms" fails the digit check and
     * stays an ordinary field. */
    { "duration", 8, HTTPLOG_LATENCY_MS },    { "duration_ms", 11, HTTPLOG_LATENCY_MS },
    { "user_agent", 10, HTTPLOG_UA },         { "remote_addr", 11, HTTPLOG_REMOTE_IP },
    { "referer", 7, HTTPLOG_REFERER },
};

/* The HTTP_FIELDS entries a key could be, by its first byte: most keys
 * (`level`, `msg`, `caller`) are rejected by one lookup instead of thirteen
 * name comparisons. Built from the table so it cannot go stale. */
static uint16_t HF_FIRST[256];

/* Built on first use, not by an init each user must remember: an unbuilt
 * table is all zeroes, which looks just like logs that are not access logs. */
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
    /* At most 18 digits, so it fits the int64 the sinks write; a 19th could
     * pass INT64_MAX and get the whole record refused. */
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

        /* Only the entries sharing the key's first letter. */
        uint16_t candidates = f.key_len ? HF_FIRST[(unsigned char)f.key[0]] : 0;
        while (candidates) {
            size_t k = (size_t)__builtin_ctz(candidates);
            candidates &= (uint16_t)(candidates - 1);
            if (f.key_len != HTTP_FIELDS[k].len || !mem_eq(f.key, HTTP_FIELDS[k].name, f.key_len))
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
            /* A latency is sent as a Duration, which ends at ten thousand
             * years (15 digits of ms). 14 digits always fit; a value past the
             * end gets the whole request refused, so it stays a field. */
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

    /* Neither a method nor a status: not a request. Clear the slots too (a
     * lone `path` fills the URL slot), so "nothing was taken" holds even for
     * a caller that does not check the mask first. */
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
