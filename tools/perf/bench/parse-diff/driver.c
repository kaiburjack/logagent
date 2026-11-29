/* parse_line of a reference revision against the tree's, on every field of the
 * parsed line, by content. The configuration comes from the first five bytes:
 * lifting, nulls, indexing, field limits, and lists of role names from a small
 * pool, so that names collide in their fingerprints, repeat in a list, stand in
 * two lists, or are empty. The line is the rest, in a buffer of its own so that
 * ASan sees any read past it. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"
static const char *const POOL[] = { "level", "lvl", "severity", "time", "ts", "timestamp",
    "@timestamp", "t", "msg", "message", "log", "a", "b", "ab", "ba", "aa", "bb", "aaa", "x",
    "lev", "levels", "tim", "m", "", "status", "duration", "response_code", "aab", "abb", "bab",
    "c" };
static void die(const char *what, size_t n)
{
    fprintf(stderr, "MISMATCH: %s on %zu bytes\n", what, n);
    abort();
}
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 6)
        return 0;
    dcfg c;
    memset(&c, 0, sizeof(c));
    uint8_t f        = data[0];
    c.lift_fields    = !(f & 1);
    c.lift_nulls     = f & 2;
    c.index          = !(f & 4);
    c.max_fields     = (f & 8) ? (data[1] % 6) : 128;
    c.max_field_bytes = (f & 16) ? (data[2] % 40) : 1024;
    c.max_line_bytes = 64 * 1024;
    size_t pool      = sizeof(POOL) / sizeof(*POOL);
    if (f & 32) {
        uint8_t g = data[3];
        c.nsev    = g % 7;
        c.ntime   = (g >> 3) % 6;
        c.nmsg    = data[4] % 7;
        size_t p  = 5;
        for (uint32_t i = 0; i < c.nsev; i++)
            c.sev[i] = POOL[data[(p++) % size] % pool];
        for (uint32_t i = 0; i < c.ntime; i++)
            c.time[i] = POOL[data[(p++) % size] % pool];
        for (uint32_t i = 0; i < c.nmsg; i++)
            c.msg[i] = POOL[data[(p++) % size] % pool];
    } else {
        const char *sev[] = { "level", "severity", "lvl" };
        const char *tim[] = { "time", "ts", "timestamp", "@timestamp", "t" };
        const char *msg[] = { "msg", "message", "log" };
        for (int i = 0; i < 3; i++)
            c.sev[c.nsev++] = sev[i];
        for (int i = 0; i < 5; i++)
            c.time[c.ntime++] = tim[i];
        for (int i = 0; i < 3; i++)
            c.msg[c.nmsg++] = msg[i];
    }
    size_t len  = size - 5;
    char  *copy = malloc(len ? len : 1);
    memcpy(copy, data + 5, len);
    static dres a, b;
    old_run(&c, copy, len, &a);
    new_run(&c, copy, len, &b);
    free(copy);
    if (a.ok != b.ok)
        die("ok", size);
    if (!a.ok)
        return 0;
    if (a.matched != b.matched || a.has_ts != b.has_ts || a.lift_incomplete != b.lift_incomplete)
        die("flags", size);
    if (a.ts_ns != b.ts_ns || a.key_bloom != b.key_bloom || a.severity != b.severity)
        die("values", size);
    if (a.msg_is_line != b.msg_is_line || a.msg_len != b.msg_len || memcmp(a.msg, b.msg, a.msg_len))
        die("msg", size);
    if (a.tsk_null != b.tsk_null || a.tsv_null != b.tsv_null || a.tsk_len != b.tsk_len ||
        a.tsv_len != b.tsv_len || memcmp(a.tsk, b.tsk, a.tsk_len) || memcmp(a.tsv, b.tsv, a.tsv_len))
        die("time member", size);
    if (a.nf != b.nf)
        die("field count", size);
    for (uint32_t i = 0; i < a.nf && i < 128; i++)
        if (a.f[i].kl != b.f[i].kl || a.f[i].vl != b.f[i].vl ||
            memcmp(a.f[i].k, b.f[i].k, a.f[i].kl < 300 ? a.f[i].kl : 300) ||
            memcmp(a.f[i].v, b.f[i].v, a.f[i].vl < 2048 ? a.f[i].vl : 2048))
            die("field", size);
    return 0;
}
