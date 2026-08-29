/* eswire.h -- the Elasticsearch protocol, as functions with no state.
 *
 * Two things: the index name a record goes to, and what a _bulk response says
 * about the documents that were sent. They are together because they are the
 * same kind of thing -- the parts of talking to Elasticsearch that are pure
 * enough to be tested and fuzzed on their own, leaving src/sink_es.c with
 * batching, retries and sockets.
 *
 * The index name is a template: a literal with placeholders drawn from the
 * same closed vocabulary `labels:` uses, so "logs-k8s-%{namespace}" writes a
 * namespace's logs to their own index. It lives out here because two things
 * need it at two different times -- the configuration binder compiles it to
 * find out whether it is valid, before any sink exists and possibly under
 * `-t` where none ever will, and the sink compiles it again and renders it
 * per record. A template that parsed differently in those two places would be
 * a configuration that validates and then does something else.
 *
 * The response reader is out here because it parses bytes that came off the
 * network, which is the kind of code that gets fuzzed, and because the rule
 * it enforces -- one verdict per document, in order, or no verdicts at all --
 * is worth stating somewhere a test can reach.
 */
#ifndef LOGAGENT_ESWIRE_H
#define LOGAGENT_ESWIRE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "config.h"

/* Elasticsearch refuses an index name longer than 255 bytes. */
#define ES_INDEX_MAX 256

/* Placeholders in one template. Eight is far past useful: every one of them
 * multiplies the number of indices, and the number of shards with it. */
#define ES_INDEX_SEGMENTS 8

/* One placeholder per bit of SINK_LABEL_*, addressed by the bit's position so
 * that the vocabulary is defined in exactly one place -- config.h -- and this
 * file cannot drift from it. */
#define ES_INDEX_VALUES 9

typedef struct {
    /* A literal run, and then the value that follows it. `value` indexes the
     * array handed to es_index_render, and is ES_INDEX_VALUES in the final
     * segment -- a literal tail with nothing after it. */
    const char *lit;
    uint32_t    lit_len;
    uint32_t    value;
} es_segment;

typedef struct {
    es_segment seg[ES_INDEX_SEGMENTS + 1];
    uint32_t   count;
    /* The template text, owned. The YAML arena it was parsed from is freed by
     * a reload, and a sink outlives reloads. */
    char *text;
    /* No placeholders: the name was rendered at compile time and every record
     * gets the same one, which is the common case and skips the walk. */
    bool constant;
    char fixed[ES_INDEX_MAX];
} es_index;

/* Parses `tmpl`, or writes a sentence into `err` saying why it will not do.
 * The error is phrased for a configuration file, because that is where it is
 * read. */
bool es_index_compile(es_index *ix, const char *tmpl, char *err, size_t errcap);

void es_index_free(es_index *ix);

/* Renders into `dst`, returning the length. `values` is indexed by a
 * SINK_LABEL_* bit's position and any entry may be NULL or empty.
 *
 * Substituted values are folded into what Elasticsearch accepts in an index
 * name -- lowercase, and anything outside [a-z0-9._-] becomes '-' -- because
 * they come from pod labels, which are not so constrained. A value that is
 * absent renders as "unknown" rather than nothing: an `app` label is routinely
 * missing, and a record is not worth dropping over it.
 *
 * Returns 0 only if `cap` is smaller than ES_INDEX_MAX. */
size_t es_index_render(const es_index *ix, const char **values, char *dst, size_t cap);

/* ---------------------------------------------------- the bulk response -- */

/* What the response said about one document. */
typedef enum {
    ES_ITEM_ACCEPTED = 0,
    ES_ITEM_RETRY,    /* refused for load or movement; true again later */
    ES_ITEM_DROP,     /* a mapping conflict or a malformed document */
} es_item;

typedef struct {
    uint32_t accepted, retried, dropped;
    /* The first thing that went wrong, for the log: everything after it is
     * usually the same thing again, and a line per document is not a log. */
    int  first_status;
    char first_type[64];
} es_bulk_result;

/* Reads a _bulk response and writes one verdict per document into `verdict`,
 * which must have room for `expected` of them.
 *
 * The whole thing rests on one guarantee the API makes: items come back in
 * request order, so item i answers document i. When the response does not
 * support that -- it will not parse, or it names a different number of items
 * than were sent -- this returns false and writes nothing, because a verdict
 * that might belong to another document is worse than no verdict at all.
 *
 * `errors: false` is answered without walking the array, which is the common
 * case and the reason the request asks for that field. */
bool es_bulk_read(const char *body, size_t len, uint32_t expected, uint8_t *verdict,
                  es_bulk_result *out);

/* What a per-item HTTP status means. Exposed for the tests, which is the only
 * way to state the table in one place and check every row of it. */
es_item es_item_verdict(int status);

#endif /* LOGAGENT_ESWIRE_H */
