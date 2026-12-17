/* An Elasticsearch index-name template, and the values substituted into it.
 *
 * Two untrusted things meet here. The template is a configuration string,
 * which is only as trustworthy as whoever edited the ConfigMap; the values are
 * pod labels, which anybody who can create a pod chooses. The output is a
 * name that goes into a URL and into a JSON document, so a rendering that let
 * a quote or a slash through would be an injection rather than a typo.
 *
 * The input is split at the first NUL: the template, then one value used for
 * every placeholder.
 */
#include "eswire.h"
#include "fuzz.h"

/* What Elasticsearch will take, which is what a rendered name must never
 * exceed: lowercase, digits, and -_+. -- with the last four barred from the
 * front. Written out here rather than shared with the implementation on
 * purpose: a table the code and its check both read is a table neither of
 * them proves. */
static bool name_byte_ok(unsigned char c, bool first)
{
    if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'))
        return true;
    if (first)
        return false;
    return c == '-' || c == '_' || c == '+' || c == '.';
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const uint8_t *t, *v;
    size_t         tlen, vlen;
    fuzz_split(data, size, &t, &tlen, &v, &vlen);

    /* Both halves have to be C strings; the fuzzer gives bytes. */
    char tmpl[512], value[512];
    if (tlen >= sizeof(tmpl) || vlen >= sizeof(value))
        return 0;
    memcpy(tmpl, t, tlen);
    tmpl[tlen] = '\0';
    memcpy(value, v, vlen);
    value[vlen] = '\0';

    es_index ix;
    char     err[256];
    memset(err, 0, sizeof(err));
    if (!es_index_compile(&ix, tmpl, err, sizeof(err))) {
        /* A refusal always says why: this string is printed into a
         * configuration error and read by a person. */
        FUZZ_ASSERT(err[0] != '\0', "a template was refused without a reason");
        FUZZ_ASSERT(memchr(err, 0, sizeof(err)) != nullptr, "the reason was not terminated");
        sink_bytes(err, sizeof(err));
        return 0;
    }

    const char *values[ES_INDEX_VALUES];
    for (size_t i = 0; i < ES_INDEX_VALUES; i++)
        values[i] = value;

    char   out[ES_INDEX_MAX];
    size_t n = es_index_render(&ix, values, out, sizeof(out), nullptr);
    sink_bytes(out, n);

    /* Whatever went in, what comes out is a name Elasticsearch accepts. */
    FUZZ_ASSERT(n > 0, "a compiled template rendered nothing");
    FUZZ_ASSERT(n < ES_INDEX_MAX, "a rendered name is longer than the buffer");
    FUZZ_ASSERT(out[n] == '\0', "a rendered name was not terminated");
    FUZZ_ASSERT(strlen(out) == n, "the length and the terminator disagree");
    for (size_t i = 0; i < n; i++)
        FUZZ_ASSERT(name_byte_ok((unsigned char)out[i], i == 0),
                    "a rendered name carries a byte Elasticsearch refuses");

    /* And rendering is a function: the same template and values twice is the
     * same name twice, so a document cannot land in a different index on a
     * retry than it was going to on the first attempt. */
    char again[ES_INDEX_MAX];
    FUZZ_ASSERT(es_index_render(&ix, values, again, sizeof(again), nullptr) == n &&
                    memcmp(again, out, n) == 0,
                "rendering the same template twice gave two names");

    es_index_free(&ix);
    return 0;
}
