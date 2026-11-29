/* A configuration and a result both sides fill in without sharing a layout:
 * the reference revision's json_parse_config and parsed_line need not be the
 * tree's. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
typedef struct {
    const char *sev[16], *time[16], *msg[16];
    uint32_t    nsev, ntime, nmsg;
    bool        lift_fields, lift_nulls, index;
    uint32_t    max_fields;
    size_t      max_field_bytes, max_line_bytes;
} dcfg;
typedef struct {
    bool     ok, matched, has_ts, lift_incomplete, msg_is_line;
    uint64_t ts_ns, key_bloom;
    int      severity;
    char     msg[70000];
    size_t   msg_len;
    char     tsk[300], tsv[70000];
    size_t   tsk_len, tsv_len;
    bool     tsk_null, tsv_null;
    uint32_t nf;
    struct {
        char     k[300];
        char     v[2048];
        uint32_t kl, vl;
    } f[128];
} dres;
void old_run(const dcfg *c, const char *line, size_t len, dres *r);
void new_run(const dcfg *c, const char *line, size_t len, dres *r);
