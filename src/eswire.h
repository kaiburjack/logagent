/* eswire.h -- the stateless parts of the Elasticsearch protocol, tested and
 * fuzzed alone: the index name a record goes to, and what a _bulk response
 * says about each document. src/sink_es.c keeps batching, retries and sockets.
 *
 * The index name is a template with placeholders from the `labels:`
 * vocabulary, e.g. "logs-k8s-%{namespace}". The configuration binder and the
 * sink both compile it with this one parser, so they cannot disagree.
 *
 * The response reader gives one result per document, in order, or none.
 */
#ifndef LOGAGENT_ESWIRE_H
#define LOGAGENT_ESWIRE_H

#include <stddef.h>
#include <stdint.h>

#include "config.h"

/* Elasticsearch refuses an index name longer than 255 bytes. */
static constexpr int ES_INDEX_MAX = 256;

/* Placeholders in one template. Each multiplies the number of indices and
 * shards, so eight is plenty. */
static constexpr int ES_INDEX_SEGMENTS = 8;

/* One value slot per SINK_LABEL_* bit, indexed by the bit's position, so the
 * vocabulary is defined only in config.h. */
static constexpr int ES_INDEX_VALUES = 9;

typedef struct {
    /* A literal run, then the value after it: an index into es_index_render's
     * `values`, or ES_INDEX_VALUES in the final, literal-only segment. */
    const char *lit;
    uint32_t    lit_len;
    uint32_t    value;
} es_segment;

typedef struct {
    es_segment seg[ES_INDEX_SEGMENTS + 1];
    uint32_t   count;
    /* The template text, owned: a reload frees the YAML arena it came from,
     * and the sink outlives reloads. */
    char *text;
    /* No placeholders: `fixed` is the name, rendered at compile time. */
    bool constant;
    char fixed[ES_INDEX_MAX];
} es_index;

/* Parses `tmpl`, or writes into `err` a sentence, phrased for the
 * configuration file, saying why not. */
bool es_index_compile(es_index *ix, const char *tmpl, char *err, size_t errcap);

void es_index_free(es_index *ix);

/* Renders into `dst` and returns the length, 0 only if `cap` is smaller than
 * ES_INDEX_MAX. `values` is indexed by a SINK_LABEL_* bit's position; entries
 * may be nullptr or empty. Values are folded to what an index name allows
 * (lowercase; anything outside [a-z0-9._-] becomes '-'), and an absent one
 * renders as "unknown" rather than dropping the record. */
size_t es_index_render(const es_index *ix, const char **values, char *dst, size_t cap);
/* The same, saying in *cut whether the name was cut at ES_INDEX_MAX. */
size_t es_index_render_cut(const es_index *ix, const char **values, char *dst, size_t cap,
                           bool *cut);

/* ---------------------------------------------------- the bulk response -- */

/* What the response said about one document. */
typedef enum {
    ES_ITEM_ACCEPTED = 0,
    ES_ITEM_RETRY,     /* refused for load or a moving shard: transient */
    ES_ITEM_DROP,      /* a mapping conflict or a malformed document */
    /* A response alone cannot settle these two; es_refusals_judge() turns
     * each into RETRY or DROP. */
    ES_ITEM_FAULT,     /* a 5xx not about load: usually the cluster's trouble */
    ES_ITEM_FORBIDDEN, /* 401, 403: no permission to write this document's index */
} es_item;

typedef struct {
    uint32_t accepted, retried, dropped;
    /* Not in the three above until es_refusals_judge() adds them there. */
    uint32_t faulted, forbidden;
    /* The first failure, for the log; the rest are usually the same. */
    int  first_status;
    char first_type[64];
} es_bulk_result;

/* Reads a _bulk response and writes one verdict per document into `verdict`,
 * which must have room for `expected`. Items come in request order, so item
 * i is document i. If the body does not parse or lists a different number of
 * items, returns false with `out` zeroed, and `verdict` must be ignored: a
 * verdict that may be another document's is worse than none. `errors: false`
 * (requested for this) skips walking the items. */
bool es_bulk_read(const char *body, size_t len, uint32_t expected, uint8_t *verdict,
                  es_bulk_result *out);

/* What a per-item HTTP status means; exposed so the tests can check every
 * row. `type` is the error type, which tells one 409 from another; it need
 * not be terminated and may be nullptr. */
es_item es_item_verdict(int status, const char *type, size_t type_len);

/* What a sink remembers between responses about refusals that may pass.
 * Starts zeroed. */
typedef struct {
    uint64_t forbidden_since_ms; /* when refusals for lack of privilege began */
    uint64_t forbidden_last_ms;  /* when the last one came */
    bool     forbidden_mixed;    /* others were accepted meanwhile: the credential works */
    bool     forbidden_given_up; /* refused ones are being dropped */
} es_refusals;

/* A document refused for lack of privilege is retried this long, as a role
 * may be about to be granted, then dropped, but only if others were accepted
 * meanwhile (the credential works; this index is not covered). Otherwise the
 * credential is at fault and everything is held, as for a refused request. */
static constexpr uint64_t ES_FORBIDDEN_HOLD_MS = 5 * 60 * 1000;
/* After this long without such a refusal, the next one is held afresh. */
static constexpr uint64_t ES_FORBIDDEN_FORGET_MS = 60 * 60 * 1000;
/* A document refused with a fault is sent again this many times, counted per
 * document. A node that left mid-request fails it once or twice; a document
 * that breaks an ingest pipeline fails for ever and must not stall the sink. */
static constexpr uint32_t ES_FAULT_TRIES = 5;

/* Settles what es_bulk_read() left open: each ES_ITEM_FAULT and
 * ES_ITEM_FORBIDDEN among the `n` becomes RETRY or DROP, updating `out`'s
 * retried and dropped. `faults` counts each document's earlier fault refusals
 * and is updated; nullptr for documents never sent. Returns true when all
 * that is held is held only for lack of privilege, blocking nothing behind. */
bool es_refusals_judge(es_refusals *st, uint64_t now_ms, uint8_t *verdict, uint8_t *faults,
                       uint32_t n,
                       es_bulk_result *out);

/* ----------------------------------------------------- reserved fields -- */

/* Whether `name` is one the document encoder writes itself. `label_fields`
 * promotes lifted fields to the top level, and a duplicate field makes
 * Elasticsearch refuse (drop) the document, so `label_fields: [message]`
 * would lose every record. ECS parents count too: a top-level string `log`
 * conflicts with the object `log.level` implies. Here because the
 * configuration binder checks before a sink exists. Must match what
 * src/sink_es.c writes. */
bool es_field_reserved(const char *name);

#endif /* LOGAGENT_ESWIRE_H */
