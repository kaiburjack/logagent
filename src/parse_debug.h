#ifndef LOGAGENT_PARSE_DEBUG_H
#define LOGAGENT_PARSE_DEBUG_H

#include <stdio.h>
#include "config.h"

bool parse_print_presets(FILE *out);
bool parse_trace(const config *cfg, const char *path, const char *identity, FILE *out);

#endif
