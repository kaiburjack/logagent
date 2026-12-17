#include "fuzz.h"

#include "http.c" /* NOLINT */

#include "log.h"
#include "loop.h"

static constexpr size_t RESP_CAP = 4u * 1024u * 1024u;

static constexpr size_t SMALL_CAP = 512u;

static constexpr size_t RESP_MAX = 16u * 1024u;

static size_t g_cap = RESP_CAP;

typedef struct {
    bool     called;
    bool     ok;
    int      status;
    uint64_t retry_after_ms;
    char     location[256];
    char     err[192];
    buf      body;
    bool     streaming;
} outcome;

static bool on_chunk_cb(void *ud, const char *data, size_t len)
{
    outcome *o = ud;
    if (buf_append(&o->body, data, len) != 0)
        abort();
    return true;
}

static void on_done_cb(void *ud, const http_response *r)
{
    outcome *o = ud;

    FUZZ_ASSERT(!o->called, "the same response was completed twice");
    o->called         = true;
    o->ok             = r->ok;
    o->status         = r->status;
    o->retry_after_ms = r->retry_after_ms;
    str_copy(o->location, sizeof(o->location), r->location ? r->location : "");

    if (!r->ok) {
        FUZZ_ASSERT(r->error && r->error[0], "a failed response carries no reason");
        str_copy(o->err, sizeof(o->err), r->error);
        return;
    }
    FUZZ_ASSERT(r->body_len <= g_cap, "a delivered body is over the cap");
    if (!o->streaming && r->body_len && buf_append(&o->body, r->body, r->body_len) != 0)
        abort();
}

static void begin(http_client *hc, outcome *o, bool streaming)
{
    buf_reset(&hc->in);
    buf_reset(&hc->out_body);
    hc->head_end       = 0;
    hc->scan_pos       = 0;
    hc->status         = 0;
    hc->framing        = BODY_NONE;
    hc->content_length = 0;
    hc->close_after    = false;
    hc->retry_after_ms = 0;
    hc->location[0]    = '\0';
    hc->chunk_pos      = 0;
    hc->streamed       = 0;
    hc->err[0]         = '\0';

    o->err[0]    = '\0';
    o->called    = false;
    o->streaming = streaming;
    hc->done     = on_done_cb;
    hc->on_chunk = streaming ? on_chunk_cb : nullptr;
    hc->ud       = o;
    hc->seq++;
    hc->phase = HP_RECEIVING;
}

static void feed(http_client *hc, const char *p, size_t n)
{
    if (hc->phase != HP_RECEIVING)
        return;
    if (buf_append(&hc->in, p, n) != 0)
        abort();
    (void)process_buffered(hc, hc->seq);
}

static void feed_eof(http_client *hc)
{
    if (hc->phase != HP_RECEIVING)
        return;
    if (hc->head_end)
        try_complete(hc, true);
    else
        finish_error(hc, NET_FAIL_CONNECTION, "connection closed before any response arrived");
}

static void read_whole(http_client *hc, outcome *o, bool streaming, const char *p, size_t n)
{
    begin(hc, o, streaming);
    feed(hc, p, n);
    feed_eof(hc);
}

static uint64_t next_rand(uint64_t *s)
{
    uint64_t z = (*s += 0x9e3779b97f4a7c15u);
    z          = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9u;
    z          = (z ^ (z >> 27)) * 0x94d049bb133111ebu;
    return z ^ (z >> 31);
}

static void read_split(http_client *hc, outcome *o, bool streaming, const char *p, size_t n,
                       uint64_t seed)
{
    begin(hc, o, streaming);
    for (size_t at = 0; at < n;) {
        size_t take = (size_t)(next_rand(&seed) % 16u) + 1u;
        if (take > n - at)
            take = n - at;
        feed(hc, p + at, take);
        at += take;
        if (hc->phase != HP_RECEIVING)
            break;
    }
    feed_eof(hc);
}

static void put(buf *b, const char *s, size_t n)
{
    if (buf_append(b, s, n) != 0)
        abort();
}

static void put_lit(buf *b, const char *s)
{
    put(b, s, strlen(s));
}

static void put_hex(buf *b, size_t v, unsigned pad, bool upper)
{
    char     tmp[32];
    unsigned n = 0;
    do {
        unsigned d = (unsigned)(v & 0xf);
        tmp[n++]   = (char)(d < 10 ? '0' + d : (upper ? 'A' : 'a') + (int)d - 10);
        v >>= 4;
    } while (v);
    while (pad-- && n < sizeof(tmp))
        tmp[n++] = '0';
    while (n)
        put(b, &tmp[--n], 1);
}

static void build(buf *out, const uint8_t *payload, size_t plen, uint64_t seed, bool *chunked,
                  int *status, size_t *want_body)
{
    static const int WITH_BODY[] = { 200, 201, 400, 404, 429, 500, 503 };

    unsigned opts = (unsigned)(next_rand(&seed) & 0xffffu);
    *chunked      = (opts & 1u) != 0;

    unsigned interim = (unsigned)(next_rand(&seed) % 3u);
    for (unsigned i = 0; i < interim; i++) {
        put_lit(out, (opts & 0x100u) ? "HTTP/1.1 100 Continue\r\n" : "HTTP/1.1 103 Early Hints\r\n");
        if (opts & 0x200u)
            put_lit(out, "Location: /not-the-answer\r\nRetry-After: 7\r\n");
        put_lit(out, "\r\n");
    }

    bool bodyless = (opts & 0x400u) != 0;
    *status       = bodyless ? ((opts & 0x800u) ? 304 : 204)
                             : WITH_BODY[(next_rand(&seed) % _Countof(WITH_BODY))];
    *want_body    = bodyless ? 0 : plen;

    char line[64];
    snprintf(line, sizeof(line), "HTTP/1.1 %d Something\r\n", *status);
    put_lit(out, line);
    if (opts & 2u)
        put_lit(out, "Server: something\r\n");
    if (opts & 0x1000u)
        put_lit(out, "Retry-After: 12\r\n");
    if (opts & 0x2000u)
        put_lit(out, "Location: https://elsewhere.example/x\r\n");

    if (bodyless) {
        put_lit(out, "\r\n");
        return;
    }

    if (*chunked) {
        put_lit(out, "Transfer-Encoding: chunked\r\n");
        if (opts & 4u)
            put_lit(out, "Content-Length: 999999\r\n");
        put_lit(out, "\r\n");

        for (size_t at = 0; at < plen;) {
            size_t take = (size_t)(next_rand(&seed) % 64u) + 1u;
            if (take > plen - at)
                take = plen - at;
            put_hex(out, take, (unsigned)(next_rand(&seed) % 3u), (opts & 8u) != 0);
            if (opts & 16u)
                put_lit(out, ";ext=1");
            put_lit(out, "\r\n");
            put(out, (const char *)payload + at, take);
            put_lit(out, "\r\n");
            at += take;
        }

        put_hex(out, 0, (unsigned)(next_rand(&seed) % 3u), (opts & 8u) != 0);
        put_lit(out, "\r\n");
        if (opts & 32u)
            put_lit(out, "X-Trailer: 1\r\n");
        put_lit(out, "\r\n");
    } else if (opts & 64u) {
        put_lit(out, "Connection: close\r\n\r\n");
        put(out, (const char *)payload, plen);
    } else {
        char len[64];
        snprintf(len, sizeof(len), "Content-Length: %zu\r\n\r\n", plen);
        put_lit(out, len);
        put(out, (const char *)payload, plen);
    }
}

static void compare(const outcome *a, const outcome *b)
{
    FUZZ_ASSERT(a->called && b->called, "a response stream never reached a verdict");
    FUZZ_ASSERT(a->ok == b->ok, "the two readings disagree about whether the request succeeded");
    FUZZ_ASSERT(strcmp(a->err, b->err) == 0, "the two readings failed for different reasons");
    if (!a->ok)
        return;
    FUZZ_ASSERT(a->status == b->status, "the two readings disagree about the status");
    FUZZ_ASSERT(a->retry_after_ms == b->retry_after_ms,
                "the two readings disagree about Retry-After");
    FUZZ_ASSERT(strcmp(a->location, b->location) == 0,
                "the two readings disagree about Location");
    FUZZ_ASSERT(a->body.len == b->body.len, "the two readings disagree about the body's length");
    FUZZ_ASSERT(a->body.len == 0 || memcmp(a->body.p, b->body.p, a->body.len) == 0,
                "the two readings disagree about the body's bytes");
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static http_client *hc;
    static outcome      whole, split;
    static buf          built;

    if (size < 2)
        return 0;

    if (!hc) {
        log_set_level(LOG_ERROR);
        evloop *l = loop_new();
        if (!l)
            abort();
        http_config cfg = {
            .host               = "peer",
            .port               = 80,
            .request_timeout_ms = 30000,
            .max_response_bytes = RESP_CAP,
        };
        hc = http_new(l, &cfg);
        if (!hc)
            abort();
    }

    bool     streaming = (data[0] & 1u) != 0;
    bool     construct = (data[0] & 2u) != 0;
    uint64_t seed      = data[1];

    const uint8_t *rest = data + 2;
    size_t         rlen = size - 2;
    if (rlen > RESP_MAX)
        rlen = RESP_MAX;

    const char *bytes;
    size_t      n;
    bool        chunked   = false;
    int         want_st   = 0;
    size_t      want_body = 0;
    if (construct) {
        buf_reset(&built);
        build(&built, rest, rlen, seed, &chunked, &want_st, &want_body);
        bytes = built.p;
        n     = built.len;
    } else {
        bytes = (const char *)rest;
        n     = rlen;
    }

    buf_reset(&whole.body);
    buf_reset(&split.body);
    whole.called = split.called = false;

    read_whole(hc, &whole, streaming, bytes, n);
    read_split(hc, &split, streaming, bytes, n, seed | 1u);

    compare(&whole, &split);

    if (construct) {
        FUZZ_ASSERT(whole.ok, "a well-formed response was refused");
        FUZZ_ASSERT(whole.status == want_st, "a well-formed status was read as another one");
        FUZZ_ASSERT(whole.body.len == want_body,
                    "the body came back a different length than it went in");
        FUZZ_ASSERT(want_body == 0 || memcmp(whole.body.p, rest, want_body) == 0,
                    "the body came back with different bytes than it went in");
    }

    g_cap                  = SMALL_CAP;
    hc->max_response_bytes = SMALL_CAP;
    buf_reset(&whole.body);
    read_whole(hc, &whole, streaming, bytes, n);
    FUZZ_ASSERT(whole.called, "a capped response never reached a verdict");
    buf_reset(&whole.body);
    read_split(hc, &whole, streaming, bytes, n, seed | 3u);
    FUZZ_ASSERT(whole.called, "a capped response never reached a verdict when split");
    g_cap                  = RESP_CAP;
    hc->max_response_bytes = RESP_CAP;

    sink_bool(whole.ok);
    sink_bool(chunked);
    sink_u64((uint64_t)whole.status);
    sink_bytes(whole.body.p, whole.body.len);
    return 0;
}
