#include <stdlib.h>
#include <string.h>
#include "common.h"
#include "parse.h"
static void cp(char *dst, size_t cap, const char *s, size_t n, size_t *out)
{
    if (n > cap)
        n = cap;
    if (n)
        memcpy(dst, s, n);
    *out = n;
}
void RUN(const dcfg *c, const char *line, size_t len, dres *r)
{
    static json_parse_config cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.enabled = true;
    for (uint32_t i = 0; i < c->nsev; i++)
        cfg.severity_keys[i] = c->sev[i];
    for (uint32_t i = 0; i < c->ntime; i++)
        cfg.time_keys[i] = c->time[i];
    for (uint32_t i = 0; i < c->nmsg; i++)
        cfg.message_keys[i] = c->msg[i];
    cfg.severity_key_count = c->nsev;
    cfg.time_key_count     = c->ntime;
    cfg.message_key_count  = c->nmsg;
    cfg.lift_fields        = c->lift_fields;
    cfg.lift_nulls         = c->lift_nulls;
    cfg.max_fields         = c->max_fields;
    cfg.max_field_bytes    = c->max_field_bytes;
    cfg.max_line_bytes     = c->max_line_bytes;
    if (c->index)
        parse_config_index(&cfg);
    static arena a;
    static bool  init;
    if (!init) {
        arena_init(&a, 4096);
        init = true;
    }
    static buf         rendered;
    static parsed_line pl;
    memset(r, 0, sizeof(*r));
#ifdef CACHED
    parse_layout layout = { 0 };
    parse_line_cached(&a, &rendered, &cfg, line, len, &pl, &layout);
    if (layout.keys.count && pl.field_count > 1 && (len & 1)) {
        const char *key = pl.fields[pl.field_count - 1].key;
        if ((uintptr_t)key >= (uintptr_t)line && (uintptr_t)key - (uintptr_t)line < len) {
            char *warm = malloc(len);
            if (!warm)
                abort();
            memcpy(warm, line, len);
            warm[key - line] = key[0] == 'x' ? 'z' : 'x';
            layout = (parse_layout){ 0 };
            parse_line_cached(&a, &rendered, &cfg, warm, len, &pl, &layout);
            free(warm);
        }
    }
    if (!layout.keys.count) {
        static const char seed[] = "{\"level\":\"info\",\"msg\":\"ok\",\"a\":1}";
        layout = (parse_layout){ 0 };
        parse_line_cached(&a, &rendered, &cfg, seed, sizeof(seed) - 1, &pl, &layout);
    }
    // The second successful parse teaches positions. Exercise them on the
    // comparison pass as well as testing the key-only and fallback paths.
    if (len & 2)
        parse_line_cached(&a, &rendered, &cfg, line, len, &pl, &layout);
    r->ok = parse_line_cached(&a, &rendered, &cfg, line, len, &pl, &layout);
#else
    r->ok = parse_line(&a, &rendered, &cfg, line, len, &pl);
#endif
    r->matched         = pl.matched;
    r->has_ts          = pl.has_ts;
    r->lift_incomplete = pl.lift_incomplete;
    r->ts_ns           = pl.ts_ns;
    r->key_bloom       = pl.key_bloom;
    r->severity        = (int)pl.severity;
    r->msg_is_line     = pl.msg == line;
    if (pl.msg)
        cp(r->msg, sizeof(r->msg), pl.msg, pl.msg_len, &r->msg_len);
    r->tsk_null = !pl.ts_key;
    r->tsv_null = !pl.ts_val;
    if (pl.ts_key)
        cp(r->tsk, sizeof(r->tsk), pl.ts_key, pl.ts_key_len, &r->tsk_len);
    if (pl.ts_val)
        cp(r->tsv, sizeof(r->tsv), pl.ts_val, pl.ts_val_len, &r->tsv_len);
    r->nf = pl.field_count;
    for (uint32_t i = 0; i < pl.field_count && i < 128; i++) {
        size_t n;
        cp(r->f[i].k, sizeof(r->f[i].k), pl.fields[i].key, pl.fields[i].key_len, &n);
        r->f[i].kl = pl.fields[i].key_len;
        cp(r->f[i].v, sizeof(r->f[i].v), pl.fields[i].val, pl.fields[i].val_len, &n);
        r->f[i].vl = pl.fields[i].val_len;
    }
}
