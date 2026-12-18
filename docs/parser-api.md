# Parser functions

A guard calls a fixed set of C functions on captured values, log fields or
line and group attributes. Functions can be used in a pattern's `require`,
in `when` conditions, in format retry and inference conditions and in
multiline selection. They do not change the message. A format can also
use [slice functions in a projection](format.md#select-part-of-a-value).

## Match a proxy request

This example requires a complete map and a usable HTTP status. It keeps
the request path without the query string as the message and exports the
status and method. The message sources form a ranked list. If the
path has no question mark, the second source supplies the original path.

```yaml
parse:
  library:
    version: 1
    patterns:
      http:
        scan: [{pairs: {as: kv, min: 3}}]
        require: 'is_http_status(kv.status) && starts_with(kv.path, "/") && has_key(kv, "method")'
    formats:
      http:
        rules:
          - pattern: http
            emit:
              message: {from: [{call: before, from: kv.path, arg: '?'}, kv.path]}
              fields: {status: kv.status, method: kv.method}
        fallback: raw
  text: {use: http}
```

## Calling conventions

- The first argument is an operand, such as `raw`, `previous`, `kv`,
  `kv.status` or `head.pid`. For a two-argument function, the second
  argument is another operand or a quoted literal. For example,
  `starts_with(raw, head.prefix)` uses a captured prefix and
  `contains(raw, "*")` looks for a literal asterisk.
- Predicates are true or false. Combine them using `!`, `&&` and `||`.
  A slice needs a comparison, such as `trim(body) = "WARN*"`. The
  comparison uses the [ordinary guard rules](scan.md#conditions).
  Counts compare with unsigned decimal integer constants using `=`, `!=`,
  `<`, `<=`, `>` or `>=`. A missing operand or failed slice makes the
  whole comparison false, including `!=`. An empty present value is valid.
- Arguments do not nest. Use a named scan and `ref` to break a record
  into smaller pieces. The original `same(a, b)`, `len(a)` and
  `matches(pattern, a)` have [their own syntax](scan.md#conditions).
- Calls use byte spans. A final CR belongs to the input of byte functions.
  ASCII whitespace includes spaces, tabs, LF, CR, vertical tab and form
  feed. Case folding is ASCII only. Separators and keys match literally.

## Predicates and counts

| Call | Test or result |
|---|---|
| `starts_with(s, t)`, `ends_with(s, t)`, `contains(s, t)`, `equals(s, t)` | Exact prefix, suffix, substring or equality |
| `equals_ignore_case(s, t)`, `starts_with_ignore_case(s, t)`, `ends_with_ignore_case(s, t)` | Case-insensitive equality, prefix or suffix |
| `is_empty(s)`, `is_blank(s)` | Zero bytes, or zero or more ASCII whitespace bytes |
| `is_ascii(s)`, `is_utf8(s)` | Only ASCII bytes, or valid UTF-8 |
| `is_digits(s)`, `is_integer(s)`, `is_hex(s)` | Nonempty decimal digits, optionally signed decimal digits, or hexadecimal digits without a prefix |
| `is_number(s)` | Finite decimal or exponent form accepted by the expression engine |
| `is_uuid(s)` | Hexadecimal UUID spelling with hyphens at 8-4-4-4-12 boundaries |
| `is_ipv4(s)`, `is_ipv6(s)` | Address accepted by `inet_pton`, without brackets, port or interface suffix |
| `is_identifier(s)` | ASCII letter or underscore followed by letters, digits or underscores |
| `is_quoted(s)` | Matching outer single or double quotes. Use a `quoted` scan to validate inner escaping. |
| `has_key(m, key)`, `incomplete(m)` | A map contains that key, or the scanner marked it incomplete |
| `count(m)` | Number of captured map entries, including any token count field |
| `lines(s)` | Zero for empty input, otherwise one plus the number of LF bytes |
| `indent(s)` | Leading spaces and tabs, each counted as one byte |

The [log classifier reference](parser-log.md) covers severity, timestamps,
HTTP, access logs, language stack frames, database records and CRI headers.

## Slice functions

| Call | Result |
|---|---|
| `trim(s)`, `ltrim(s)`, `rtrim(s)` | Remove surrounding, leading or trailing ASCII whitespace |
| `strip_prefix(s, t)`, `strip_suffix(s, t)` | Remove one required prefix or suffix |
| `before(s, t)`, `after(s, t)` | Bytes before or after the first complete separator |
| `before_last(s, t)`, `after_last(s, t)` | As above for the last non-overlapping occurrence, scanning from the left |
| `basename(s)`, `dirname(s)` | Final component or parent of a slash-separated path. A trailing slash yields an empty basename. The parent of `/x` is `/`. |
| `unquote(s)` | Remove matching single or double quotes without decoding escapes |
| `get(m, key)` | First captured map entry for that key. The scanner controls duplicate handling. |
| `syslog_severity(pri)` | Level name from a decimal syslog priority |

A missing or empty separator, unmatched quote, absent map key, missing
required prefix or suffix, or a `dirname` input without a slash produces
no value. Splitting at either end can produce a present empty value.

## Extending the C implementation

[parser_api.h](../src/parser_api.h) defines a typed function descriptor.
Register a static entry in [parser_api.c](../src/parser_api.c) or
[parser_log.c](../src/parser_log.c) with a name, argument signature and
exactly one implementation of `test`, `slice` or `count`. The binder resolves
the name and validates the argument types, availability, arity and comparison
when loading the configuration. Execution uses a direct pointer to the chosen
implementation. Scope checks on header captures run after the compiler knows
which rules can start a group.

Inputs belong to the current record. Respect each explicit byte length,
including embedded NULs. Return a slice of the input or static storage.
Never retain a capture or allocate an unbounded result. Configuration cannot
load shared libraries or resolve arbitrary symbols. Add cases to the
[API tests](../tests/unit/test_parser_api.c) or
[classifier tests](../tests/unit/test_parser_log.c), including missing
arguments and short input.
