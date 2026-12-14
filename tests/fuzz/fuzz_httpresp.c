/* The response framing every sink's verdict comes through.
 *
 * A push either succeeded or it did not, and the only thing that says so is
 * whatever the peer wrote on the socket: a status line, a set of headers that
 * decide where the body ends, and the body itself. Everything downstream --
 * a retry, a drop, a watch event, a checkpoint save -- rests on reading that
 * correctly, and it arrives in whatever pieces the network chose to deliver.
 *
 * Which is the property this target is built around. The receive path is an
 * incremental parser: it is handed a prefix, keeps what it needs, and is
 * called again. So the same bytes are driven through it twice -- once whole,
 * once a few bytes at a time -- and the two readings have to agree about the
 * verdict, the status and every byte of the body. A resumed scan that skips a
 * terminator on a boundary, an offset measured from the wrong base, a chunk
 * whose remainder is forgotten when it does not all arrive at once: none of
 * those show up on a response that arrives in one read, and all of them are
 * what a real socket does.
 *
 * On top of that, half the inputs are built rather than taken raw: a
 * well-formed response carrying a known body, with the interim answers a
 * server may send before it, a status that may or may not be defined to carry
 * a body at all, and chunk boundaries, extensions and trailers where a
 * compliant server may put them -- so that "the body came out intact" is a
 * question the harness can ask. Raw inputs answer whether a hostile peer can
 * make the parser misbehave; built ones answer whether a correct peer is
 * understood.
 *
 * Then every input goes through once more against a cap small enough to be
 * reached, for the arithmetic on the way to a refusal. That pass claims less:
 * a cap measures every prefix as it arrives and only the end when everything
 * arrives together, so the two readings may legitimately differ about a body
 * near the limit and only "it answered, and it handed over no more than it
 * said it would" is asserted.
 *
 * http.c is included rather than linked because the framing is static, and
 * deliberately so: it has no callers outside the client. The Makefile leaves
 * http.o out of this one target's link for that reason.
 */
#include "fuzz.h"

#include "http.c" /* NOLINT: the framing under test is file-static */

#include "log.h"
#include "loop.h"

/* Larger than anything this target feeds, so the size cap never fires and the
 * two readings cannot disagree about it. A response held at the cap is a
 * separate question from whether it was read correctly, and mixing them would
 * make every near-cap input a false report: the split reading measures every
 * prefix, the whole reading measures only the end. */
static constexpr size_t RESP_CAP = 4u * 1024u * 1024u;

/* The cap for that third pass. */
static constexpr size_t SMALL_CAP = 512u;

/* What of the input becomes response bytes. The split reading calls the
 * parser once per few bytes, and a streaming chunked body moves its tail
 * down on every call, so an unbounded input turns one iteration quadratic. */
static constexpr size_t RESP_MAX = 16u * 1024u;

/* What the client was told the cap is, for the callback to check against. */
static size_t g_cap = RESP_CAP;

/* --------------------------------------------------------------- outcome -- */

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
        abort(); /* the harness ran out of memory, which is not a finding */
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

/* ---------------------------------------------------------------- driving -- */

/* The state http_request() would leave behind, without a socket to send on. */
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

/* try_recv()'s body, given bytes instead of a socket to read them from. */
static void feed(http_client *hc, const char *p, size_t n)
{
    if (hc->phase != HP_RECEIVING)
        return;
    if (buf_append(&hc->in, p, n) != 0)
        abort();
    (void)process_buffered(hc, hc->seq);
}

/* And its CONN_EOF arm. */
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

/* A splitmix step, for split points that are reproducible from the input. */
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
            break; /* the verdict came before the bytes ran out */
    }
    feed_eof(hc);
}

/* ------------------------------------------------------------ built input -- */

static void put(buf *b, const char *s, size_t n)
{
    if (buf_append(b, s, n) != 0)
        abort();
}

static void put_lit(buf *b, const char *s)
{
    put(b, s, strlen(s));
}

/* size, in the shapes a server is allowed to write it: any case, and with as
 * many leading zeroes as the mutator asks for. */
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

/* Builds a response carrying `payload` as its body, and says what the reader
 * should see. Everything varied here is something a compliant server may do:
 * the interim answers before the real one, the status, the framing, the chunk
 * boundaries, the extensions, the trailers, and a Content-Length that chunked
 * framing is required to win over.
 *
 * *want_body is what the caller is owed -- the payload, except on a status
 * that is defined to carry no body, where it is nothing at all. */
static void build(buf *out, const uint8_t *payload, size_t plen, uint64_t seed, bool *chunked,
                  int *status, size_t *want_body)
{
    static const int WITH_BODY[] = { 200, 201, 400, 404, 429, 500, 503 };

    unsigned opts = (unsigned)(next_rand(&seed) & 0xffffu);
    *chunked      = (opts & 1u) != 0;

    /* An interim answer, which the reader must skip and forget: 100 for a
     * body it was going to send anyway, 103 carrying headers of its own that
     * must not be read as the real response's. */
    unsigned interim = (unsigned)(next_rand(&seed) % 3u);
    for (unsigned i = 0; i < interim; i++) {
        put_lit(out, (opts & 0x100u) ? "HTTP/1.1 100 Continue\r\n" : "HTTP/1.1 103 Early Hints\r\n");
        if (opts & 0x200u)
            put_lit(out, "Location: /not-the-answer\r\nRetry-After: 7\r\n");
        put_lit(out, "\r\n");
    }

    /* A body-less status carries no body, whatever the payload was. */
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
        /* A body framed both ways is framed by the chunks: RFC 9112 says the
         * length is to be ignored, and a proxy that got this wrong is how
         * request smuggling works. */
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
        /* No framing at all: the close delimits it. */
        put_lit(out, "Connection: close\r\n\r\n");
        put(out, (const char *)payload, plen);
    } else {
        char len[64];
        snprintf(len, sizeof(len), "Content-Length: %zu\r\n\r\n", plen);
        put_lit(out, len);
        put(out, (const char *)payload, plen);
    }
}

/* ----------------------------------------------------------------- entry -- */

static void compare(const outcome *a, const outcome *b)
{
    FUZZ_ASSERT(a->called && b->called, "a response stream never reached a verdict");
    FUZZ_ASSERT(a->ok == b->ok, "the two readings disagree about whether the request succeeded");
    /* The reason as well as the verdict. A response the reader never found a
     * head in and one whose head it read and refused both fail, and telling
     * them apart is the whole of what a boundary bug in the head scan looks
     * like from out here. */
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

    /* A response this harness built is one a server is allowed to send, so
     * the reader owes it the body it was given -- not a prefix of it, and not
     * the chunk framing along with it. */
    if (construct) {
        FUZZ_ASSERT(whole.ok, "a well-formed response was refused");
        FUZZ_ASSERT(whole.status == want_st, "a well-formed status was read as another one");
        FUZZ_ASSERT(whole.body.len == want_body,
                    "the body came back a different length than it went in");
        FUZZ_ASSERT(want_body == 0 || memcmp(whole.body.p, rest, want_body) == 0,
                    "the body came back with different bytes than it went in");
    }

    /* The cap paths, where the only claims that survive a split are that the
     * reader answers and that it hands over no more than it said it would.
     * Not the verdict: a cap measures every prefix on the way in and only the
     * end when everything arrives together, so a chunked body just under it
     * can be refused for framing that is still in flight and taken once that
     * framing has been decoded away. */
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
