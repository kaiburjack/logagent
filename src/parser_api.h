#ifndef LOGAGENT_PARSER_API_H
#define LOGAGENT_PARSER_API_H

#include "pattern.h"

// All arguments are borrowed for one call. A missing capture fails before
// dispatch. Predicates return their truth value. Value functions return
// success and write a borrowed slice or a count into the caller's result.
typedef enum {
    PARSER_TEXT,         // One byte string
    PARSER_PAIR,         // Two byte strings (captures or literal second argument)
    PARSER_MAP,          // One captured map
    PARSER_MAP_KEY,      // Captured map plus a byte string
} parser_signature;

typedef struct {
    const char *name;
    parser_signature signature;
    bool (*test)(const pat_value *a, const pat_value *b);
    bool (*slice)(const pat_value *a, const pat_value *b, pat_value *out);
    uint64_t (*count)(const pat_value *a);
} parser_function;

// Resolve once while compiling configuration. No runtime name lookup.
const parser_function *parser_lookup(const char *name);
const parser_function *parser_log_lookup(const char *name);

#endif
