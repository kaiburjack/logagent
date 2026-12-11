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

#include <stddef.h>
#include <stdint.h>

#include "config.h"

/* Elasticsearch refuses an index name longer than 255 bytes. */
static constexpr int ES_INDEX_MAX = 256;

/* Placeholders in one template. Eight is far past useful: every one of them
 * multiplies the number of indices, and the number of shards with it. */
static constexpr int ES_INDEX_SEGMENTS = 8;

/* One placeholder per bit of SINK_LABEL_*, addressed by the bit's position so
 * that the vocabulary is defined in exactly one place -- config.h -- and this
 * file cannot drift from it. */
static constexpr int ES_INDEX_VALUES = 9;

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
 * SINK_LABEL_* bit's position and any entry may be nullptr or empty.
 *
 * Substituted values are folded into what Elasticsearch accepts in an index
 * name -- lowercase, and anything outside [a-z0-9._-] becomes '-' -- because
 * they come from pod labels, which are not so constrained. A value that is
 * absent renders as "unknown" rather than nothing: an `app` label is routinely
 * missing, and a record is not worth dropping over it.
 *
 * Returns 0 only if `cap` is smaller than ES_INDEX_MAX. */
size_t es_index_render(const es_index *ix, const char **values, char *dst, size_t cap);
/* The same, saying in *cut whether the name was cut at ES_INDEX_MAX. */
size_t es_index_render_cut(const es_index *ix, const char **values, char *dst, size_t cap,
                           bool *cut);

/* ---------------------------------------------------- the bulk response -- */

/* What the response said about one document. */
typedef enum {
    ES_ITEM_ACCEPTED = 0,
    ES_ITEM_RETRY,     /* refused for load or movement: not for good */
    ES_ITEM_DROP,      /* a mapping conflict or a malformed document */
    /* The two a response alone cannot settle; es_refusals_judge() turns each
     * into one of the two above. */
    ES_ITEM_FAULT,     /* a 5xx that is not about load: the cluster's trouble, usually */
    ES_ITEM_FORBIDDEN, /* 401, 403: this document's index is not ours to write */
} es_item;

typedef struct {
    uint32_t accepted, retried, dropped;
    /* How many came back as a fault and how many as forbidden. Counted
     * here and in neither of the three above until they are judged. */
    uint32_t faulted, forbidden;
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
 * way to state the table in one place and check every row of it. `type` is
 * the error's type, which is what tells one 409 from another; it need not be
 * terminated and may be nullptr. */
es_item es_item_verdict(int status, const char *type, size_t type_len);

/* What a sink remembers between responses about refusals that may pass. All
 * zero to begin with. */
typedef struct {
    uint64_t forbidden_since_ms; /* when documents began to be refused for a privilege */
    uint64_t forbidden_last_ms;  /* and when one last was */
    bool     forbidden_mixed;    /* others were taken meanwhile: the credential works */
    bool     forbidden_given_up; /* refused ones are being dropped */
} es_refusals;

/* A document refused for a privilege is held while that may yet be a role
 * about to be granted, for this long, and dropped after -- once other
 * documents have been taken in the meantime, which is what says the
 * credential is good and it is this index that is not covered. With nothing
 * taken at all it is the credential, and everything is held, as it is when
 * the whole request is refused. */
static constexpr uint64_t ES_FORBIDDEN_HOLD_MS = 5 * 60 * 1000;
/* With no such refusal for this long, the next one is a new matter and is
 * held again. */
static constexpr uint64_t ES_FORBIDDEN_FORGET_MS = 60 * 60 * 1000;
/* A document refused with a fault is sent again this many times -- its own
 * tries, whatever the documents beside it are on. A node that left
 * mid-request answers so once or twice; a document that breaks an ingest
 * pipeline answers so for ever, and must not hold the sink for it. */
static constexpr uint32_t ES_FAULT_TRIES = 5;

/* Settles the verdicts es_bulk_read() left open: every ES_ITEM_FAULT and
 * ES_ITEM_FORBIDDEN among the `n` becomes ES_ITEM_RETRY or ES_ITEM_DROP, and
 * `out`'s retried and dropped are brought up to date. `faults` is how many
 * times each document was refused with a fault before this response, and is
 * brought up to date too; nullptr for documents never sent before. Returns
 * true when what is now held is held for a privilege and nothing else --
 * documents that need not keep others waiting behind them. */
bool es_refusals_judge(es_refusals *st, uint64_t now_ms, uint8_t *verdict, uint8_t *faults,
                       uint32_t n,
                       es_bulk_result *out);

/* ----------------------------------------------------- reserved fields -- */

/* Whether a name is one the document encoder writes itself.
 *
 * `label_fields` promotes a lifted field to the top level under its own name,
 * and the encoder writes names there too. A collision is not a cosmetic
 * problem: two fields of the same name is a document Elasticsearch refuses
 * whole, and a refusal for a reason that will be just as true next time is a
 * drop -- so `label_fields: [message]` would silently lose every record the
 * sink ever handled. The ECS parents are here for the same reason one step
 * removed: a top-level string called `log` conflicts with the object
 * `log.level` implies, which is a mapping error rather than a duplicate but
 * costs the document either way.
 *
 * Lifted fields that are *not* promoted cannot collide with any of this --
 * they live under `labels.` and a lifted key cannot contain a dot -- so this
 * is only about the promoted ones. Kept beside the wire format rather than in
 * the sink, because the configuration binder has to ask before a sink exists.
 * The list is the one src/sink_es.c writes; adding a field there means adding
 * it here. */
bool es_field_reserved(const char *name);

#endif /* LOGAGENT_ESWIRE_H */
