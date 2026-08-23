#include <stdio.h>

#include "suites.h"
#include "test.h"

int main(void)
{
    static const struct {
        const char *name;
        void (*fn)(void);
    } suites[] = {
        { "util", suite_util },     { "metrics", suite_metrics }, { "cri", suite_cri },
        { "source", suite_source }, { "queue", suite_queue },
        { "yaml", suite_yaml },     { "json", suite_json },
        { "multiline", suite_multiline },
        { "parse", suite_parse },   { "route", suite_route },
        { "config", suite_config },   { "proto", suite_proto },
        { "snappy", suite_snappy }, { "text", suite_text },
        { "podcache", suite_podcache },
        { "overlay", suite_overlay },
        { "expr", suite_expr },
        { "matching", suite_matching },
    };

    for (size_t i = 0; i < sizeof(suites) / sizeof(suites[0]); i++) {
        printf("%s\n", suites[i].name);
        suites[i].fn();
    }
    return test_report();
}
