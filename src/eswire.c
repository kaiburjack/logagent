#include "eswire.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "json.h"

#include "util.h"

/* What may appear in an index name: 1 anywhere, 2 anywhere but first, 0 never.
 *
 * Elasticsearch refuses \ / * ? " < > | , # : and space outright, refuses a
 * name that begins with -, _ or +, and requires the whole of it to be
 * lowercase. A leading '.' is legal but marks a hidden index, which is not
 * what anybody meant by it, so it joins the not-first group.
 *
 * Everything above 7-bit ASCII is refused too. An index name has to be
 * lowercase, and what "lowercase" means for a byte that is half a UTF-8
 * sequence is a question with no answer worth shipping. */
static const unsigned char NAME_BYTE[256] = {
    ['a'] = 1, ['b'] = 1, ['c'] = 1, ['d'] = 1, ['e'] = 1, ['f'] = 1, ['g'] = 1,
    ['h'] = 1, ['i'] = 1, ['j'] = 1, ['k'] = 1, ['l'] = 1, ['m'] = 1, ['n'] = 1,
    ['o'] = 1, ['p'] = 1, ['q'] = 1, ['r'] = 1, ['s'] = 1, ['t'] = 1, ['u'] = 1,
    ['v'] = 1, ['w'] = 1, ['x'] = 1, ['y'] = 1, ['z'] = 1, ['0'] = 1, ['1'] = 1,
    ['2'] = 1, ['3'] = 1, ['4'] = 1, ['5'] = 1, ['6'] = 1, ['7'] = 1, ['8'] = 1,
    ['9'] = 1, ['-'] = 2, ['_'] = 2, ['+'] = 2, ['.'] = 2,
};

/* The value slot a SINK_LABEL_* bit addresses: its position, so that adding a
 * label to the vocabulary in config.h adds it here with no edit at all. */
static uint32_t slot_of(uint32_t bit)
{
    for (uint32_t i = 0; i < ES_INDEX_VALUES; i++)
        if (bit == 1u << i)
            return i;
    return ES_INDEX_VALUES;
}

static bool bad_byte(char *err, size_t errcap, unsigned char c)
{
    if (c >= 0x20 && c < 0x7f)
        snprintf(err, errcap,
                 "an index name cannot contain '%c'; it must be lowercase and free of "
                 "backslash / * ? \" < > | , # : and spaces",
                 (char)c);
    else
        snprintf(err, errcap,
                 "an index name cannot contain the byte 0x%02x; it must be lowercase ASCII",
                 (unsigned)c);
    return false;
}

bool es_index_compile(es_index *ix, const char *tmpl, char *err, size_t errcap)
{
    memset(ix, 0, sizeof(*ix));
    if (!tmpl || !*tmpl) {
        snprintf(err, errcap, "an index name is required");
        return false;
    }
    ix->text = strdup(tmpl);
    if (!ix->text) {
        snprintf(err, errcap, "out of memory");
        return false;
    }

    const char *p   = ix->text;
    const char *lit = p;
    while (*p) {
        if (*p != '%') {
            p++;
            continue;
        }
        /* A per cent introduces a placeholder and nothing else. A literal one
         * has no business in an index name -- it would have to be
         * percent-encoded in every URL the name ever appears in -- so this is
         * a mistake worth naming rather than a byte to pass through. */
        if (p[1] != '{') {
            snprintf(err, errcap, "a per cent must begin a placeholder, as in %%{namespace}");
            goto fail;
        }
        const char *close = strchr(p + 2, '}');
        if (!close) {
            snprintf(err, errcap, "a placeholder is never closed; \"}\" is missing");
            goto fail;
        }
        char   name[32];
        size_t n = (size_t)(close - (p + 2));
        if (n == 0 || n >= sizeof(name)) {
            snprintf(err, errcap, "a placeholder names nothing, or names something far too long");
            goto fail;
        }
        memcpy(name, p + 2, n);
        name[n]      = '\0';
        uint32_t bit = sink_label_bit_named(name);
        if (!bit) {
            snprintf(err, errcap,
                     "\"%s\" is not a name the index can be built from; use namespace, pod, "
                     "container, node, stream, pod_uid, app, instance or component",
                     name);
            goto fail;
        }
        if (ix->count >= ES_INDEX_SEGMENTS) {
            snprintf(err, errcap, "at most %d placeholder(s) in one index name",
                     ES_INDEX_SEGMENTS);
            goto fail;
        }
        ix->seg[ix->count].lit     = lit;
        ix->seg[ix->count].lit_len = (uint32_t)(p - lit);
        ix->seg[ix->count].value   = slot_of(bit);
        ix->count++;
        p   = close + 1;
        lit = p;
    }
    /* Whatever follows the last placeholder -- or, when there was none, the
     * whole template. There is always exactly one of these. */
    ix->seg[ix->count].lit     = lit;
    ix->seg[ix->count].lit_len = (uint32_t)(p - lit);
    ix->seg[ix->count].value   = ES_INDEX_VALUES;
    ix->count++;

    /* Literals are the operator's own bytes and are never folded. A value
     * substituted from a pod label has to be made to fit, because nobody
     * chose it with an index name in mind; a name somebody typed does not,
     * and quietly correcting it would hide the typo rather than report it. */
    for (uint32_t i = 0; i < ix->count; i++) {
        for (uint32_t k = 0; k < ix->seg[i].lit_len; k++) {
            unsigned char c = (unsigned char)ix->seg[i].lit[k];
            if (NAME_BYTE[c] == 0) {
                bad_byte(err, errcap, c);
                goto fail;
            }
        }
    }
    if (ix->seg[0].lit_len && NAME_BYTE[(unsigned char)ix->seg[0].lit[0]] != 1) {
        snprintf(err, errcap, "an index name cannot begin with '%c'", ix->seg[0].lit[0]);
        goto fail;
    }

    /* The name is rendered into a fixed budget, and a literal is never
     * folded to fit -- so the operator's own text has to leave room for every
     * placeholder to contribute at least one byte. Without this a template
     * whose literals already fill the budget validates and then renders the
     * same name for every record, which is the placeholder silently doing
     * nothing: the one outcome this file exists to rule out. */
    size_t lits = 0;
    for (uint32_t i = 0; i < ix->count; i++)
        lits += ix->seg[i].lit_len;
    if (lits + (ix->count - 1) >= ES_INDEX_MAX) {
        snprintf(err, errcap, "an index name must be shorter than %d bytes", ES_INDEX_MAX);
        goto fail;
    }

    /* No placeholders: render it once here and hand back the same bytes for
     * every record, which is the common case. */
    if (ix->count == 1) {
        memcpy(ix->fixed, ix->seg[0].lit, ix->seg[0].lit_len);
        ix->fixed[ix->seg[0].lit_len] = '\0';
        ix->constant                  = true;
    }
    return true;

fail:
    es_index_free(ix);
    return false;
}

void es_index_free(es_index *ix)
{
    free(ix->text);
    ix->text  = nullptr;
    ix->count = 0;
}

size_t es_index_render(const es_index *ix, const char **values, char *dst, size_t cap)
{
    return es_index_render_cut(ix, values, dst, cap, nullptr);
}

size_t es_index_render_cut(const es_index *ix, const char **values, char *dst, size_t cap,
                           bool *cut)
{
    bool cut_here = false;
    if (!cut)
        cut = &cut_here;
    *cut = false;
    if (cap < ES_INDEX_MAX)
        return 0;
    if (ix->constant) {
        size_t n = strlen(ix->fixed);
        memcpy(dst, ix->fixed, n + 1);
        return n;
    }

    size_t out = 0;
    for (uint32_t i = 0; i < ix->count; i++) {
        const es_segment *sg = &ix->seg[i];

        size_t n = sg->lit_len;
        if (n > ES_INDEX_MAX - 1 - out) {
            n    = ES_INDEX_MAX - 1 - out;
            *cut = true;
        }
        memcpy(dst + out, sg->lit, n);
        out += n;

        if (sg->value >= ES_INDEX_VALUES)
            break;
        /* An absent value renders as a word rather than as nothing. A pod
         * without an `app` label is ordinary, and "logs-" is not a name --
         * the alternative is dropping the record, which is a great deal to
         * charge for a label somebody did not set. */
        const char *v = values[sg->value];
        if (!v || !*v)
            v = "unknown";
        for (; *v && out < ES_INDEX_MAX - 1; v++) {
            unsigned char c = (unsigned char)*v;
            if (c >= 'A' && c <= 'Z')
                c = (unsigned char)(c - 'A' + 'a');
            dst[out++] = NAME_BYTE[c] ? (char)c : '-';
        }
        if (*v)
            *cut = true;
    }
    dst[out] = '\0';

    /* A name may not begin with '-', '_' or '+', and a template that starts
     * with a placeholder can render one. Trimmed rather than refused: the
     * record exists, and this is the last chance to give it somewhere to go. */
    size_t lead = 0;
    while (lead < out && NAME_BYTE[(unsigned char)dst[lead]] != 1)
        lead++;
    if (lead) {
        memmove(dst, dst + lead, out - lead + 1);
        out -= lead;
    }
    if (out == 0) {
        memcpy(dst, "unknown", sizeof("unknown"));
        out = sizeof("unknown") - 1;
    }
    return out;
}

/* ---------------------------------------------------- the bulk response -- */

es_item es_item_verdict(int status, const char *type, size_t type_len)
{
    if (status >= 200 && status < 300)
        return ES_ITEM_ACCEPTED;
    /* create's answer to a document that is already there, which with an _id
     * made from the record's place in its file is a document sent before:
     * the request whose answer never arrived, the batch replayed after a
     * restart. That is the outcome create was asked for. Any other conflict
     * is not this document having arrived, and is not counted as if it
     * were. */
    if (status == 409) {
        static const char THERE[] = "version_conflict_engine_exception";
        return type && type_len == sizeof(THERE) - 1 && memcmp(type, THERE, type_len) == 0
                   ? ES_ITEM_ACCEPTED
                   : ES_ITEM_DROP;
    }
    /* The write queue is full, or a shard is moving. Neither will still be
     * true in a second, which is the whole reason a response is read document
     * by document: these are the ordinary weather of a busy cluster and not a
     * failure. */
    if (status == 429 || status == 502 || status == 503 || status == 504)
        return ES_ITEM_RETRY;
    /* Not allowed to write this document's index. The index a document lands
     * in comes from its namespace, so this arrives per document -- 200 for
     * the request, 403 for the ones the role does not cover. Whether that is
     * a role about to be granted or one that never will be is not something
     * one response says; see es_refusals_judge(). */
    if (status == 401 || status == 403)
        return ES_ITEM_FORBIDDEN;
    /* Any other 5xx is the cluster's own trouble far more often than the
     * document's -- a node that left with the request in its hands answers
     * 500 for the documents it held -- and the same status for the whole
     * request would be sent again. But not for ever; see the same place. */
    if (status >= 500 && status < 600)
        return ES_ITEM_FAULT;
    /* Anything else is a mapping conflict or a malformed document, and it will
     * be exactly as wrong next time. Retrying it forever would wedge a sink
     * behind one bad line. */
    return ES_ITEM_DROP;
}

bool es_refusals_judge(es_refusals *st, uint64_t now_ms, uint8_t *verdict, uint8_t *faults,
                       uint32_t n, es_bulk_result *out)
{

    bool drop_forbidden = false;
    if (out->forbidden) {
        if (!st->forbidden_since_ms ||
            now_ms - st->forbidden_last_ms >= ES_FORBIDDEN_FORGET_MS) {
            st->forbidden_since_ms = now_ms ? now_ms : 1;
            st->forbidden_mixed    = false;
            st->forbidden_given_up = false;
        }
        st->forbidden_last_ms = now_ms;
        if (out->accepted)
            st->forbidden_mixed = true;
        if (st->forbidden_mixed && now_ms - st->forbidden_since_ms >= ES_FORBIDDEN_HOLD_MS)
            st->forbidden_given_up = true;
        drop_forbidden = st->forbidden_given_up;
    }

    uint32_t faults_held = 0, faults_dropped = 0;
    for (uint32_t i = 0; i < n; i++) {
        if (verdict[i] == ES_ITEM_FORBIDDEN) {
            verdict[i] = drop_forbidden ? ES_ITEM_DROP : ES_ITEM_RETRY;
        } else if (verdict[i] == ES_ITEM_FAULT) {
            uint8_t tries = faults ? faults[i] : 0;
            if (tries < UINT8_MAX)
                tries++;
            if (faults)
                faults[i] = tries;
            bool drop  = tries > ES_FAULT_TRIES;
            verdict[i] = drop ? ES_ITEM_DROP : ES_ITEM_RETRY;
            *(drop ? &faults_dropped : &faults_held) += 1;
        }
    }
    uint32_t held_before = out->retried;
    *(drop_forbidden ? &out->dropped : &out->retried) += out->forbidden;
    out->dropped += faults_dropped;
    out->retried += faults_held;

    return !drop_forbidden && out->forbidden && held_before == 0 && faults_held == 0;
}

bool es_bulk_read(const char *body, size_t len, uint32_t expected, uint8_t *verdict,
                  es_bulk_result *out)
{
    memset(out, 0, sizeof(*out));

    arena a;
    arena_init(&a, 16 * 1024);
    bool ok = false;

    json_value *root = json_parse_object(&a, body, len);
    if (!root)
        goto done;

    const json_value *errors = json_object_get(root, "errors");
    if (errors && errors->kind == JSON_BOOL && !errors->u.b) {
        /* The overwhelmingly common answer, and the reason the request asks
         * for this field at all: nothing was refused, so the items array is
         * not walked and a thousand-document batch costs one comparison. */
        for (uint32_t i = 0; i < expected; i++)
            verdict[i] = ES_ITEM_ACCEPTED;
        out->accepted = expected;
        ok            = true;
        goto done;
    }

    const json_value *items = json_object_get(root, "items");
    if (!items || items->kind != JSON_ARRAY || items->u.arr.count != expected)
        goto done;

    for (uint32_t i = 0; i < expected; i++) {
        const json_value *item = items->u.arr.items[i];
        if (!item || item->kind != JSON_OBJECT || !item->u.obj.first)
            goto done;
        /* One member, named after the action. Read by position rather than by
         * name: the name is ours to choose and a proxy is free to rewrite it,
         * whereas the position is what the API guarantees -- item i answers
         * document i, which is the correspondence this all rests on. */
        const json_value *op = item->u.obj.first->value;
        if (!op || op->kind != JSON_OBJECT)
            goto done;
        const json_value *st = json_object_get(op, "status");
        if (!st || st->kind != JSON_NUMBER || !st->u.num.is_int)
            goto done;

        int     status = st->u.num.i > INT32_MAX || st->u.num.i < INT32_MIN
                             ? 0
                             : (int)st->u.num.i;
        const json_value *err  = status >= 200 && status < 300 ? nullptr
                                                               : json_object_get(op, "error");
        jstr              type = jstr_of(err ? json_object_get(err, "type") : nullptr);
        es_item           v    = es_item_verdict(status, type.s, type.len);
        verdict[i]             = (uint8_t)v;
        if (v == ES_ITEM_ACCEPTED) {
            out->accepted++;
            continue;
        }
        if (v == ES_ITEM_RETRY)
            out->retried++;
        else if (v == ES_ITEM_FAULT)
            out->faulted++;
        else if (v == ES_ITEM_FORBIDDEN)
            out->forbidden++;
        else
            out->dropped++;
        if (!out->first_status) {
            out->first_status = status;
            if (!jstr_copy(out->first_type, sizeof(out->first_type), type))
                str_copy(out->first_type, sizeof(out->first_type), "no type given");
        }
    }
    ok = true;

done:
    arena_free(&a);
    /* Nothing half-settled: a caller that gets false must treat every document
     * as unanswered, and the verdicts written so far say otherwise. */
    if (!ok)
        memset(out, 0, sizeof(*out));
    return ok;
}

bool es_field_reserved(const char *name)
{
    static const char *const RESERVED[] = {
        /* written at the top level, verbatim */
        "stream", "message",
        /* ECS parents the encoder writes children of */
        "log", "kubernetes", "container", "host", "service", "labels", "http", "url",
        "user_agent", "event", "client", "orchestrator", "fields",
    };
    /* Every name Elasticsearch keeps for itself begins this way: _id,
     * _index, _routing, _source and their kin, which a document may not
     * carry as fields. */
    if (name[0] == '_')
        return true;
    for (size_t i = 0; i < _Countof(RESERVED); i++)
        if (strcmp(name, RESERVED[i]) == 0)
            return true;
    return false;
}
