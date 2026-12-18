#include "config.h"
#include "suites.h"
#include "test.h"

#define LIBRARY "parse:\n  library:\n    version: 1\n"
#define PATTERNS LIBRARY "    patterns:\n"

static void check_config(const char *doc, bool valid)
{
    char err[CONFIG_ERROR_MAX] = "";
    config *c = config_parse(doc, strlen(doc), err, sizeof(err));
    test_checks++;
    if ((c != nullptr) != valid || (!c && !err[0]))
        test_failf(__FILE__, __LINE__, "expected %s, got %s for %s",
                   valid ? "valid config" : "config error", c ? "acceptance" : err, doc);
    if (c)
        config_free(c);
}

#define STATE_PATTERNS PATTERNS \
    "      inner: {scan: [{rest: {as: value}}], require: 'state = pending'}\n" \
    "      wrapped: {scan: [{ref: inner}]}\n" \
    "      checked: {scan: [{rest: {as: part}}], require: 'matches(inner, part)'}\n" \
    "    joins:\n" \
    "      grouping:\n"

static void test_nested_state_scope(void)
{
    // Wrapping a scan or testing it in a guard must not turn a misspelled
    // state into a rule that silently fails on every line.
    check_config(STATE_PATTERNS
        "        rules: [{pattern: inner, action: append}]\n"
        "        fallback: single\n", false);
    check_config(STATE_PATTERNS
        "        rules: [{pattern: wrapped, action: append}]\n"
        "        fallback: single\n", false);
    check_config(STATE_PATTERNS
        "        rules: [{pattern: checked, action: append}]\n"
        "        fallback: single\n", false);
    check_config(STATE_PATTERNS
        "        rules: [{when: 'matches(wrapped, raw)', action: append}]\n"
        "        fallback: single\n", false);
    check_config(STATE_PATTERNS
        "        rules:\n"
        "          - {when: 'raw = begin', action: start, next: pending}\n"
        "          - {pattern: checked, action: append}\n"
        "          - {when: 'matches(wrapped, raw)', action: append}\n"
        "        fallback: single\n", true);
}

#define MODE_PATTERNS PATTERNS \
    "      inner: {scan: [{rest: {as: value}}], require: 'mode = verbose'}\n" \
    "      wrapped: {scan: [{ref: inner}]}\n" \
    "    joins:\n"

static void test_nested_mode_scope(void)
{
    check_config(MODE_PATTERNS
        "      grouping: {rules: [{when: 'matches(inner, raw)', action: start}], fallback: single}\n",
        false);
    check_config(MODE_PATTERNS
        "      grouping:\n"
        "        select: [{pattern: wrapped, remember: quiet}]\n"
        "        rules: []\n"
        "        fallback: single\n", false);
    // The same scan can be used in several programs. Each program owns
    // its symbol table, even when the first use was valid.
    check_config(MODE_PATTERNS
        "      first:\n"
        "        select: [{when: 'raw = begin', remember: verbose}]\n"
        "        rules: [{pattern: wrapped, action: append}]\n"
        "        fallback: single\n"
        "      second:\n"
        "        rules: [{pattern: wrapped, action: append}]\n"
        "        fallback: single\n", false);
    check_config(MODE_PATTERNS
        "      first:\n"
        "        select: [{when: 'raw = begin', remember: verbose}]\n"
        "        rules: [{pattern: wrapped, action: append}]\n"
        "        fallback: single\n", true);
}

static void test_flat_map_subscripts(void)
{
    check_config(PATTERNS
        "      p: {scan: [{json: {as: obj}}], require: 'obj.foo[\"bar\"]'}\n", false);
    check_config(PATTERNS
        "      p: {scan: [{json: {as: obj}}]}\n"
        "    formats:\n"
        "      f: {rules: [{pattern: p, emit: {message: 'obj.foo[\"bar\"]'}}], fallback: raw}\n",
        false);
    check_config(PATTERNS
        "      p: {scan: [{json: {as: obj}}], require: 'obj[\"foo.bar\"]'}\n"
        "    joins:\n"
        "      j: {rules: [{pattern: p, when: 'head.obj[\"foo.bar\"]', action: start}], fallback: single}\n",
        true);
    check_config(PATTERNS
        "      part: {scan: [{word: {as: item}}]}\n"
        "      p: {scan: [{json: {as: obj}}, {ref: {pattern: part, from: 'obj[\"foo.bar\"]'}}]}\n", true);
    check_config(PATTERNS
        "      part: {scan: [{word: {as: item}}]}\n"
        "      p: {scan: [{json: {as: obj}}, {ref: {pattern: part, from: 'obj.foo[\"bar\"]'}}]}\n", false);
    check_config(PATTERNS
        "      p: {scan: [{pairs: {as: m}}], require: 'm[\"k\"][\"a\"]'}\n", false);
    check_config(PATTERNS
        "      p: {scan: [{pairs: {as: m}}], require: 'm[0][1]'}\n", false);
    check_config(PATTERNS
        "      p: {scan: [{pairs: {as: m}}], require: 'm[\"k.a\"]'}\n", true);
    check_config(PATTERNS
        "      p: {scan: [{tokens: {as: t}}], require: 't[0] && t[1]'}\n", true);
    check_config(PATTERNS
        "      p: {scan: [{pairs: {as: m}}]}\n"
        "    formats:\n"
        "      f: {rules: [{pattern: p, emit: {message: 'm[\"k\"][\"a\"]'}}], fallback: raw}\n",
        false);
    check_config(PATTERNS
        "      p: {scan: [{tokens: {as: t}}]}\n"
        "    formats:\n"
        "      f: {rules: [{pattern: p, emit: {message: 't[0][1]'}}], fallback: raw}\n",
        false);
    check_config(PATTERNS
        "      p: {scan: [{pairs: {as: m}}]}\n"
        "    formats:\n"
        "      f: {rules: [{pattern: p, emit: {message: 'm[\"k.a\"]'}}], fallback: raw}\n",
        true);
}

static void test_reserved_fact_names(void)
{
    check_config(MODE_PATTERNS
        "      j: {rules: [{when: 'equals(mode, \"typo\")', action: append}], fallback: single}\n",
        false);
    check_config(MODE_PATTERNS
        "      j: {rules: [{when: 'equals(state, \"typo\")', action: append}], fallback: single}\n",
        false);
    check_config(MODE_PATTERNS
        "      j: {rules: [{when: 'equals(state, \"initial\")', action: append}], fallback: single}\n",
        true);
    check_config(PATTERNS
        "      p: {scan: [{rest: {as: x}}], require: 'severity_at_least(x, \"warng\")'}\n",
        false);
    static const char *const facts[] = {
        "raw", "head", "previous", "last", "event", "stream", "open",
        "indented", "malformed", "state", "mode", "joined", "result"
    };
    for (unsigned i = 0; i < _Countof(facts); i++) {
        char doc[384];
        snprintf(doc, sizeof(doc), PATTERNS
                 "      p: {scan: [{literal: 'prefix '}, {rest: {as: %s}}]}\n", facts[i]);
        check_config(doc, false);
        // Inline templates have no guard scope. A field named "stream" or
        // "event" in a template is therefore unambiguous.
        snprintf(doc, sizeof(doc), "parse: {text: {format: 'app {%s}: {message}'}}\n", facts[i]);
        check_config(doc, true);
    }
    check_config(PATTERNS
        "      p: {scan: [{word: {as: level}}, {literal: ' '}, {rest: {as: message}}]}\n",
        true);
    check_config(PATTERNS
        "      p: {scan: [{pairs: {as: result}}]}\n", false);
}

#define FORMAT LIBRARY "    formats:\n      f:\n        fallback: raw\n"

static void test_format_guard_scope(void)
{
    // Formatting receives an event, not the group state that led to it.
    static const char *const invalid[] = {
        "rules: [{when: 'state = initial', emit: {}}]",
        "rules: [{when: '!mode', emit: {}}]",
        "rules: [{when: 'matches(builtin.istio, state)', emit: {}}]",
        "rules: [{when: 'same(raw, mode)', emit: {}}]",
        "rules: [{retry_when: 'state', emit: {}}]",
        "rules: [{id: entry, remember: {when: 'mode = debug', rule: entry}, emit: {}}]",
        "rules: [{emit: {detail: [{when: 'mode', message: raw}]}}]",
        "rules: []\n        infer: [{when: 'state', severity: info}]",
        "rules: [{when: 'same(raw, result.message)', emit: {}}]",
        "rules: [{retry_when: 'len(result.fields.status) = 3', emit: {}}]",
        "rules: [{emit: {detail: [{when: 'result.level = warn', message: raw}]}}]",
    };
    for (unsigned i = 0; i < _Countof(invalid); i++) {
        char doc[512];
        snprintf(doc, sizeof(doc), FORMAT "        %s\n", invalid[i]);
        check_config(doc, false);
    }
    check_config(PATTERNS
        "      p: {scan: [{rest: {as: msg}}], require: 'state = pending'}\n"
        "    formats:\n"
        "      f: {rules: [{pattern: p, emit: {message: msg}}], fallback: raw}\n", false);
    check_config(PATTERNS
        "      p: {scan: [{rest: {as: msg}}], require: 'mode = verbose'}\n"
        "    formats:\n"
        "      f: {rules: [{when: 'matches(p, raw)', emit: {}}], fallback: raw}\n", false);
    check_config(FORMAT
        "        prefer: last_match\n"
        "        rules: [{id: entry, remember: {when: result.message, rule: entry}, emit: {}}]\n"
        "        infer: [{when: 'result.fields.status = 503', severity: error}]\n", true);
}

static void test_early_result_guard(void)
{
    check_config(PATTERNS
        "      p: {scan: [{word: {as: name}}], require: 'same(name, result.message)'}\n",
        false);
    check_config(LIBRARY
        "    joins:\n"
        "      j: {rules: [{when: 'len(result.fields.code) = 3', action: append}], fallback: single}\n",
        false);
    check_config(LIBRARY
        "    joins:\n"
        "      j:\n"
        "        select: [{when: 'result.level = info', remember: quiet}]\n"
        "        rules: []\n"
        "        fallback: single\n", false);
}

static void test_ordered_level_guard(void)
{
    // Unknown spellings must not turn a severity comparison into a
    // lexicographic one. Other string fields still allow ordered comparisons.
    check_config(FORMAT
        "        rules: []\n"
        "        infer: [{when: 'result.level >= warng', severity: fatal}]\n", false);
    check_config(FORMAT
        "        rules: []\n"
        "        infer: [{when: 'result.severity < broken', severity: error}]\n", false);
    check_config(FORMAT
        "        rules: []\n"
        "        infer: [{when: 'result.level >= warn && result.severity < fatal', severity: fatal}]\n",
        true);
    check_config(FORMAT
        "        rules: []\n"
        "        infer: [{when: 'result.fields.level >= custom', severity: info}]\n", true);
}

void suite_guard_regressions(void)
{
    test_run("guard-regressions/nested-state-scope", test_nested_state_scope);
    test_run("guard-regressions/nested-mode-scope", test_nested_mode_scope);
    test_run("guard-regressions/flat-map-subscripts", test_flat_map_subscripts);
    test_run("guard-regressions/reserved-fact-names", test_reserved_fact_names);
    test_run("guard-regressions/format-guard-scope", test_format_guard_scope);
    test_run("guard-regressions/early-result-guard", test_early_result_guard);
    test_run("guard-regressions/ordered-level-guard", test_ordered_level_guard);
}
