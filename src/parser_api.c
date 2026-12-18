#include "parser_api.h"

#include <arpa/inet.h>
#include <string.h>

#include "cond.h"

static bool space(char c)
{
    return c == ' ' || (c >= '\t' && c <= '\r');
}

static bool digit(char c)
{
    return (unsigned)(c - '0') <= 9;
}

static char fold(char c)
{
    return (char)(c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c);
}

static bool hex_digit(char c)
{
    return digit(c) || (unsigned)(fold(c) - 'a') < 6;
}

static bool ascii_equal(const char *s, const char *t, size_t n)
{
    for (size_t i = 0; i < n; i++)
        if (fold(s[i]) != fold(t[i]))
            return false;
    return true;
}

static bool starts(const pat_value *a, const pat_value *b)
{
    return a->len >= b->len && !memcmp(a->s, b->s, b->len);
}

static bool ends(const pat_value *a, const pat_value *b)
{
    return a->len >= b->len && !memcmp(a->s + (a->len - b->len), b->s, b->len);
}

static bool contains(const pat_value *a, const pat_value *b)
{
    return memmem(a->s, a->len, b->s, b->len) != nullptr;
}

static bool equals(const pat_value *a, const pat_value *b)
{
    return a->len == b->len && !memcmp(a->s, b->s, b->len);
}

static bool starts_fold(const pat_value *a, const pat_value *b)
{
    return a->len >= b->len && ascii_equal(a->s, b->s, b->len);
}

static bool ends_fold(const pat_value *a, const pat_value *b)
{
    return a->len >= b->len && ascii_equal(a->s + (a->len - b->len), b->s, b->len);
}

static bool equals_fold(const pat_value *a, const pat_value *b)
{
    return a->len == b->len && ascii_equal(a->s, b->s, b->len);
}

static bool empty(const pat_value *a, const pat_value *)
{
    return !a->len;
}

static bool blank(const pat_value *a, const pat_value *)
{
    for (size_t i = 0; i < a->len; i++)
        if (!space(a->s[i]))
            return false;
    return true;
}

static bool ascii(const pat_value *a, const pat_value *)
{
    return text_ascii(a->s, a->len);
}

static bool utf8(const pat_value *a, const pat_value *)
{
    return utf8_valid(a->s, a->len);
}

static bool decimal(const char *s, size_t len)
{
    for (size_t i = 0; i < len; i++)
        if (!digit(s[i]))
            return false;
    return len != 0;
}

static bool digits(const pat_value *a, const pat_value *)
{
    return decimal(a->s, a->len);
}

static bool integer(const pat_value *a, const pat_value *)
{
    size_t i = a->len && (*a->s == '-' || *a->s == '+');
    return decimal(a->s + i, a->len - i);
}

static bool hex(const pat_value *a, const pat_value *)
{
    for (size_t i = 0; i < a->len; i++)
        if (!hex_digit(a->s[i]))
            return false;
    return a->len != 0;
}

static bool number(const pat_value *a, const pat_value *)
{
    double n;
    return cond_number(a->s, a->len, &n);
}

static bool uuid(const pat_value *a, const pat_value *)
{
    if (a->len != 36)
        return false;
    for (size_t i = 0; i < 36; i++) {
        bool dash = i == 8 || i == 13 || i == 18 || i == 23;
        if (dash ? a->s[i] != '-' : !hex_digit(a->s[i]))
            return false;
    }
    return true;
}

static bool ip_address(const pat_value *a, int family)
{
    char text[INET6_ADDRSTRLEN];
    struct in6_addr ip;
    if (!a->len || a->len >= sizeof(text) || mem_find(a->s, '\0', a->len))
        return false;
    memcpy(text, a->s, a->len);
    text[a->len] = '\0';
    return inet_pton(family, text, &ip) == 1;
}

static bool ipv4(const pat_value *a, const pat_value *)
{
    return ip_address(a, AF_INET);
}

static bool ipv6(const pat_value *a, const pat_value *)
{
    return ip_address(a, AF_INET6);
}

static bool identifier(const pat_value *a, const pat_value *)
{
    for (size_t i = 0; i < a->len; i++) {
        char c = a->s[i];
        if (c != '_' && (unsigned)(fold(c) - 'a') >= 26 && !(i && digit(c)))
            return false;
    }
    return a->len != 0;
}

static bool quoted(const pat_value *a, const pat_value *)
{
    return a->len >= 2 && (*a->s == '"' || *a->s == '\'') && *a->s == a->s[a->len - 1];
}

static bool get(const pat_value *a, const pat_value *b, pat_value *out)
{
    for (uint32_t i = 0; i < a->count; i++) {
        const log_field *f = &a->fields[i];
        if (f->key_len == b->len && !memcmp(f->key, b->s, b->len)) {
            if (out)
                *out = (pat_value){ .s = f->val, .len = f->val_len };
            return true;
        }
    }
    return false;
}

static bool has_key(const pat_value *a, const pat_value *b)
{
    return get(a, b, nullptr);
}

static bool incomplete(const pat_value *a, const pat_value *)
{
    return a->incomplete;
}

static uint64_t count(const pat_value *a)
{
    return a->count;
}

static uint64_t lines(const pat_value *a)
{
    size_t n = a->len != 0;
    for (size_t i = 0; i < a->len; i++)
        n += a->s[i] == '\n';
    return n;
}

static uint64_t indent(const pat_value *a)
{
    size_t i = 0;
    while (i < a->len && (a->s[i] == ' ' || a->s[i] == '\t'))
        i++;
    return i;
}

static bool slice(pat_value *out, const char *s, size_t n)
{
    *out = (pat_value){ .s = s, .len = n };
    return true;
}

static bool ltrim(const pat_value *a, const pat_value *, pat_value *out)
{
    size_t i = 0;
    while (i < a->len && space(a->s[i]))
        i++;
    return slice(out, a->s + i, a->len - i);
}

static bool rtrim(const pat_value *a, const pat_value *, pat_value *out)
{
    size_t n = a->len;
    while (n && space(a->s[n - 1]))
        n--;
    return slice(out, a->s, n);
}

static bool trim(const pat_value *a, const pat_value *b, pat_value *out)
{
    pat_value part;
    return ltrim(a, b, &part) && rtrim(&part, b, out);
}

static bool unquote(const pat_value *a, const pat_value *b, pat_value *out)
{
    return quoted(a, b) && slice(out, a->s + 1, a->len - 2);
}

static bool strip_prefix(const pat_value *a, const pat_value *b, pat_value *out)
{
    return starts(a, b) && slice(out, a->s + b->len, a->len - b->len);
}

static bool strip_suffix(const pat_value *a, const pat_value *b, pat_value *out)
{
    return ends(a, b) && slice(out, a->s, a->len - b->len);
}

static bool split(const pat_value *a, const pat_value *b, bool last, bool right, pat_value *out)
{
    if (!b->len || b->len > a->len)
        return false;
    const char *p;
    if (b->len == 1) {
        p = last ? memrchr(a->s, *b->s, a->len) : mem_find(a->s, *b->s, a->len);
    } else {
        p = memmem(a->s, a->len, b->s, b->len);
        // Advance over each complete separator. Overlapping matches
        // would re-read arbitrary-length capture text at every position.
        while (last && p) {
            const char *start = p + b->len;
            size_t left = a->len - (size_t)(start - a->s);
            const char *next = memmem(start, left, b->s, b->len);
            if (!next)
                break;
            p = next;
        }
    }
    if (!p)
        return false;
    size_t i = (size_t)(p - a->s);
    return right ? slice(out, p + b->len, a->len - i - b->len) : slice(out, a->s, i);
}

static bool before(const pat_value *a, const pat_value *b, pat_value *out)
{
    return split(a, b, false, false, out);
}

static bool after(const pat_value *a, const pat_value *b, pat_value *out)
{
    return split(a, b, false, true, out);
}

static bool before_last(const pat_value *a, const pat_value *b, pat_value *out)
{
    return split(a, b, true, false, out);
}

static bool after_last(const pat_value *a, const pat_value *b, pat_value *out)
{
    return split(a, b, true, true, out);
}

static bool path_base(const pat_value *a, const pat_value *, pat_value *out)
{
    const char *p = memrchr(a->s, '/', a->len);
    size_t start = p ? (size_t)(p - a->s) + 1 : 0;
    return slice(out, a->s + start, a->len - start);
}

static bool path_dir(const pat_value *a, const pat_value *, pat_value *out)
{
    const char *p = memrchr(a->s, '/', a->len);
    return p && slice(out, a->s, p == a->s ? 1 : (size_t)(p - a->s));
}

const parser_function *parser_lookup(const char *name)
{
    static const parser_function functions[] = {
        { "starts_with", PARSER_PAIR, .test = starts },
        { "ends_with", PARSER_PAIR, .test = ends },
        { "contains", PARSER_PAIR, .test = contains },
        { "equals", PARSER_PAIR, .test = equals },
        { "equals_ignore_case", PARSER_PAIR, .test = equals_fold },
        { "starts_with_ignore_case", PARSER_PAIR, .test = starts_fold },
        { "ends_with_ignore_case", PARSER_PAIR, .test = ends_fold },
        { "is_empty", PARSER_TEXT, .test = empty },
        { "is_blank", PARSER_TEXT, .test = blank },
        { "is_ascii", PARSER_TEXT, .test = ascii },
        { "is_utf8", PARSER_TEXT, .test = utf8 },
        { "is_digits", PARSER_TEXT, .test = digits },
        { "is_integer", PARSER_TEXT, .test = integer },
        { "is_hex", PARSER_TEXT, .test = hex },
        { "is_number", PARSER_TEXT, .test = number },
        { "is_uuid", PARSER_TEXT, .test = uuid },
        { "is_ipv4", PARSER_TEXT, .test = ipv4 },
        { "is_ipv6", PARSER_TEXT, .test = ipv6 },
        { "is_identifier", PARSER_TEXT, .test = identifier },
        { "is_quoted", PARSER_TEXT, .test = quoted },
        { "has_key", PARSER_MAP_KEY, .test = has_key },
        { "incomplete", PARSER_MAP, .test = incomplete },
        { "count", PARSER_MAP, .count = count },
        { "lines", PARSER_TEXT, .count = lines },
        { "indent", PARSER_TEXT, .count = indent },
        { "trim", PARSER_TEXT, .slice = trim },
        { "ltrim", PARSER_TEXT, .slice = ltrim },
        { "rtrim", PARSER_TEXT, .slice = rtrim },
        { "unquote", PARSER_TEXT, .slice = unquote },
        { "strip_prefix", PARSER_PAIR, .slice = strip_prefix },
        { "strip_suffix", PARSER_PAIR, .slice = strip_suffix },
        { "before", PARSER_PAIR, .slice = before },
        { "after", PARSER_PAIR, .slice = after },
        { "before_last", PARSER_PAIR, .slice = before_last },
        { "after_last", PARSER_PAIR, .slice = after_last },
        { "basename", PARSER_TEXT, .slice = path_base },
        { "dirname", PARSER_TEXT, .slice = path_dir },
        { "get", PARSER_MAP_KEY, .slice = get },
    };
    for (size_t i = 0; i < _Countof(functions); i++)
        if (!strcmp(name, functions[i].name))
            return &functions[i];
    return parser_log_lookup(name);
}
