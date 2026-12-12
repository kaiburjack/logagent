/* inflate.c -- see inflate.h.
 *
 * A DEFLATE decoder after RFC 1951 and the shape of Mark Adler's puff: codes
 * are canonical, so a table of how many codes have each length and the
 * symbols in code order is the whole of a Huffman code. Decoding one bit at a
 * time from those is what puff does; here the next FASTBITS bits look a code
 * of up to that length up at once, which is nearly every code in a log, and
 * the bit-at-a-time walk is kept for the rest and for a code the input ends
 * inside of.
 */
#include "inflate.h"

#include <stdlib.h>
#include <string.h>

#include "deflate.h" /* gzip_crc32_more */

enum {
    WSIZE     = 32768,     /* the farthest back a distance reaches */
    WIN       = 2 * WSIZE, /* the window: that much history, and as much room */
    FASTBITS  = 10,
    MAXBITS   = 15,
    MAXLCODES = 286,
    MAXDCODES = 30,
    FIXLCODES = 288,
};

typedef struct {
    /* By the next FASTBITS bits of input: (length << 9) | symbol for a code
     * of at most FASTBITS bits that they start with; 0 when they start a
     * longer code, or none. */
    uint16_t fast[1u << FASTBITS];
    uint16_t count[MAXBITS + 1]; /* how many codes have each length */
    uint16_t symbol[FIXLCODES];  /* the symbols, in code order */
} huff;

typedef struct {
    const unsigned char *in;
    size_t               n;
    size_t               pos;
    uint64_t             bitbuf; /* the next bitcnt bits of input, low bit first */
    unsigned             bitcnt;
    bool                 short_input; /* a read went past the end */

    unsigned char *win;
    size_t         wpos;    /* where the next byte of output goes */
    size_t         flushed; /* win[flushed, wpos) has not been handed over */
    gunzip_out    *out;
    void          *ud;
    bool           stopped;
    uint32_t       crc;    /* of the member's output handed over so far */
    uint64_t       member; /* the member's output so far */
    uint64_t       produced;

    huff lit;
    huff dist;
} inf;

/* ------------------------------------------------------------- input -- */

static void refill(inf *s)
{
    while (s->bitcnt <= 56 && s->pos < s->n) {
        s->bitbuf |= (uint64_t)s->in[s->pos++] << s->bitcnt;
        s->bitcnt += 8;
    }
}

/* The next `k` bits, at most 16, as a number whose low bit came first.
 * Fewer left: 0, and short_input set. */
static unsigned bits(inf *s, unsigned k)
{
    if (s->bitcnt < k) {
        refill(s);
        if (s->bitcnt < k) {
            s->short_input = true;
            return 0;
        }
    }
    unsigned v = (unsigned)(s->bitbuf & ((1ull << k) - 1));
    s->bitbuf >>= k;
    s->bitcnt -= k;
    return v;
}

static uint32_t rd32(const unsigned char *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

/* ------------------------------------------------------------ output -- */

static bool flush(inf *s)
{
    if (s->stopped)
        return false;
    size_t n = s->wpos - s->flushed;
    if (n == 0)
        return true;
    const unsigned char *p = s->win + s->flushed;
    s->crc                 = gzip_crc32_more(s->crc, p, n);
    s->produced += n;
    s->flushed = s->wpos;
    if (!s->out(s->ud, p, n)) {
        s->stopped = true;
        return false;
    }
    return true;
}

/* Room for at least one more byte: a full window is handed over, and its
 * last WSIZE bytes kept as the history the next distances reach into. */
static bool room(inf *s)
{
    if (s->wpos < WIN)
        return true;
    if (!flush(s))
        return false;
    memmove(s->win, s->win + WIN - WSIZE, WSIZE);
    s->wpos = s->flushed = WSIZE;
    return true;
}

/* `len` bytes from `dist` back, which the caller has checked is no farther
 * than the member's output so far. Until the first slide wpos is all the
 * output there has been, and after one it is never under WSIZE: either way
 * at least `dist`. */
static bool copy(inf *s, unsigned dist, unsigned len)
{
    while (len) {
        if (!room(s))
            return false;
        size_t chunk = WIN - s->wpos;
        if (chunk > len)
            chunk = len;
        unsigned char       *to   = s->win + s->wpos;
        const unsigned char *from = to - dist;
        if (dist >= chunk) {
            memcpy(to, from, chunk);
        } else {
            for (size_t i = 0; i < chunk; i++)
                to[i] = from[i]; /* overlapping: a run repeating itself */
        }
        s->wpos += chunk;
        s->member += chunk;
        len -= (unsigned)chunk;
    }
    return true;
}

/* ----------------------------------------------------- Huffman codes -- */

static unsigned reverse(unsigned code, unsigned len)
{
    unsigned r = 0;
    for (unsigned i = 0; i < len; i++, code >>= 1)
        r = (r << 1) | (code & 1u);
    return r;
}

/* Builds `h` from the code lengths of `n` symbols. 0 for a complete code;
 * more for one that leaves codes unused -- which only a code of a single
 * symbol may do, for the caller to check; less for one with more codes than
 * there is room for. */
static int build(huff *h, const unsigned char *length, unsigned n)
{
    memset(h->count, 0, sizeof(h->count));
    for (unsigned sym = 0; sym < n; sym++)
        h->count[length[sym]]++;
    memset(h->fast, 0, sizeof(h->fast));
    if (h->count[0] == n)
        return 0; /* no codes at all: complete, and nothing decodes */

    int left = 1;
    for (unsigned len = 1; len <= MAXBITS; len++) {
        left <<= 1;
        left -= h->count[len];
        if (left < 0)
            return left;
    }

    uint16_t offs[MAXBITS + 1];
    offs[1] = 0;
    for (unsigned len = 1; len < MAXBITS; len++)
        offs[len + 1] = (uint16_t)(offs[len] + h->count[len]);
    for (unsigned sym = 0; sym < n; sym++)
        if (length[sym])
            h->symbol[offs[length[sym]]++] = (uint16_t)sym;

    /* Canonical codes: each length's codes follow on from the last code of
     * the length before, doubled, in symbol order. The input holds a code
     * high bit first, so its table index is the code reversed. */
    unsigned code = 0, index = 0;
    for (unsigned len = 1; len <= FASTBITS; len++) {
        for (unsigned i = 0; i < h->count[len]; i++, index++, code++) {
            uint16_t e = (uint16_t)(len << 9 | h->symbol[index]);
            for (unsigned at = reverse(code, len); at < (1u << FASTBITS); at += 1u << len)
                h->fast[at] = e;
        }
        code <<= 1;
    }
    return left;
}

enum { SHORT = -1, BAD = -2 };

/* Bit by bit, puff's way: what the table does not hold. */
static int decode_slow(inf *s, const huff *h)
{
    if (s->bitcnt < MAXBITS)
        refill(s);
    int code = 0, first = 0, index = 0;
    for (unsigned len = 1; len <= MAXBITS; len++) {
        if (len > s->bitcnt) {
            s->short_input = true;
            return SHORT;
        }
        code |= (int)((s->bitbuf >> (len - 1)) & 1u);
        int count = h->count[len];
        if (code - count < first) {
            s->bitbuf >>= len;
            s->bitcnt -= len;
            return h->symbol[index + (code - first)];
        }
        index += count;
        first += count;
        first <<= 1;
        code <<= 1;
    }
    return BAD; /* a code the stream does not have */
}

static int decode(inf *s, const huff *h)
{
    if (s->bitcnt < FASTBITS)
        refill(s);
    unsigned e   = h->fast[s->bitbuf & ((1u << FASTBITS) - 1)];
    unsigned len = e >> 9;
    if (len != 0 && len <= s->bitcnt) {
        s->bitbuf >>= len;
        s->bitcnt -= len;
        return (int)(e & 511u);
    }
    return decode_slow(s, h);
}

/* ------------------------------------------------------------ blocks -- */

static const uint16_t LBASE[29] = { 3,  4,  5,  6,  7,  8,  9,  10, 11,  13,  15,  17,  19,  23, 27,
                                    31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258 };
static const uint8_t  LEXT[29]  = { 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2,
                                    2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0 };
static const uint16_t DBASE[30] = { 1,    2,    3,    4,    5,    7,     9,     13,    17,  25,
                                    33,   49,   65,   97,   129,  193,   257,   385,   513, 769,
                                    1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577 };
static const uint8_t  DEXT[30]  = { 0, 0, 0, 0, 1, 1, 2, 2,  3,  3,  4,  4,  5,  5,  6,
                                    6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13 };

static gunzip_status fault(int sym)
{
    return sym == SHORT ? GUNZIP_TRUNCATED : GUNZIP_CORRUPT;
}

static gunzip_status codes(inf *s)
{
    for (;;) {
        int sym = decode(s, &s->lit);
        if (sym < 0)
            return fault(sym);
        if (sym < 256) {
            if (!room(s))
                return GUNZIP_STOPPED;
            s->win[s->wpos++] = (unsigned char)sym;
            s->member++;
            continue;
        }
        if (sym == 256)
            return GUNZIP_OK;
        sym -= 257;
        if (sym >= 29)
            return GUNZIP_CORRUPT; /* 286 and 287: in the fixed code, never sent */
        unsigned len = LBASE[sym] + bits(s, LEXT[sym]);
        int      d   = decode(s, &s->dist);
        if (d < 0)
            return fault(d);
        if (d >= 30)
            return GUNZIP_CORRUPT;
        unsigned dist = DBASE[d] + bits(s, DEXT[d]);
        if (s->short_input)
            return GUNZIP_TRUNCATED;
        if (dist > s->member)
            return GUNZIP_CORRUPT; /* before the member began */
        if (!copy(s, dist, len))
            return GUNZIP_STOPPED;
    }
}

static gunzip_status stored(inf *s)
{
    bits(s, s->bitcnt & 7u); /* to the byte boundary */
    unsigned len  = bits(s, 16);
    unsigned nlen = bits(s, 16);
    if (s->short_input)
        return GUNZIP_TRUNCATED;
    if (len != (~nlen & 0xffffu))
        return GUNZIP_CORRUPT;
    /* The bytes the bit reader already took, then the input itself. */
    while (len && s->bitcnt >= 8) {
        if (!room(s))
            return GUNZIP_STOPPED;
        s->win[s->wpos++] = (unsigned char)bits(s, 8);
        s->member++;
        len--;
    }
    while (len) {
        if (s->pos >= s->n)
            return GUNZIP_TRUNCATED;
        if (!room(s))
            return GUNZIP_STOPPED;
        size_t chunk = len;
        if (chunk > s->n - s->pos)
            chunk = s->n - s->pos;
        if (chunk > WIN - s->wpos)
            chunk = WIN - s->wpos;
        memcpy(s->win + s->wpos, s->in + s->pos, chunk);
        s->pos += chunk;
        s->wpos += chunk;
        s->member += chunk;
        len -= (unsigned)chunk;
    }
    return GUNZIP_OK;
}

static gunzip_status fixed(inf *s)
{
    unsigned char lengths[FIXLCODES];
    unsigned      sym = 0;
    for (; sym < 144; sym++)
        lengths[sym] = 8;
    for (; sym < 256; sym++)
        lengths[sym] = 9;
    for (; sym < 280; sym++)
        lengths[sym] = 7;
    for (; sym < FIXLCODES; sym++)
        lengths[sym] = 8;
    build(&s->lit, lengths, FIXLCODES);
    for (sym = 0; sym < MAXDCODES; sym++)
        lengths[sym] = 5;
    build(&s->dist, lengths, MAXDCODES);
    return codes(s);
}

static const uint8_t ORDER[19] = { 16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15 };

static gunzip_status dynamic(inf *s)
{
    unsigned nlen  = bits(s, 5) + 257;
    unsigned ndist = bits(s, 5) + 1;
    unsigned ncode = bits(s, 4) + 4;
    if (s->short_input)
        return GUNZIP_TRUNCATED;
    if (nlen > MAXLCODES || ndist > MAXDCODES)
        return GUNZIP_CORRUPT;

    unsigned char lengths[MAXLCODES + MAXDCODES];
    unsigned      index = 0;
    for (; index < ncode; index++)
        lengths[ORDER[index]] = (unsigned char)bits(s, 3);
    for (; index < 19; index++)
        lengths[ORDER[index]] = 0;
    if (s->short_input)
        return GUNZIP_TRUNCATED;
    if (build(&s->lit, lengths, 19) != 0)
        return GUNZIP_CORRUPT; /* the code lengths' own code is complete */

    index = 0;
    while (index < nlen + ndist) {
        int sym = decode(s, &s->lit);
        if (sym < 0)
            return fault(sym);
        if (sym < 16) {
            lengths[index++] = (unsigned char)sym;
            continue;
        }
        unsigned char len = 0;
        unsigned      rep;
        if (sym == 16) {
            if (index == 0)
                return GUNZIP_CORRUPT; /* a repeat of nothing */
            len = lengths[index - 1];
            rep = 3 + bits(s, 2);
        } else if (sym == 17) {
            rep = 3 + bits(s, 3);
        } else {
            rep = 11 + bits(s, 7);
        }
        if (s->short_input)
            return GUNZIP_TRUNCATED;
        if (index + rep > nlen + ndist)
            return GUNZIP_CORRUPT;
        while (rep--)
            lengths[index++] = len;
    }
    if (lengths[256] == 0)
        return GUNZIP_CORRUPT; /* no way to end the block */

    /* Incomplete only as a code of one symbol: one length of 1. */
    int err = build(&s->lit, lengths, nlen);
    if (err < 0 || (err > 0 && nlen != s->lit.count[0] + s->lit.count[1]))
        return GUNZIP_CORRUPT;
    err = build(&s->dist, lengths + nlen, ndist);
    if (err < 0 || (err > 0 && ndist != s->dist.count[0] + s->dist.count[1]))
        return GUNZIP_CORRUPT;
    return codes(s);
}

/* ----------------------------------------------------------- members -- */

static gunzip_status header(inf *s)
{
    const unsigned char *p    = s->in + s->pos;
    size_t               left = s->n - s->pos;
    if (left < 10)
        return GUNZIP_TRUNCATED;
    if (p[0] != 0x1f || p[1] != 0x8b || p[2] != 8)
        return GUNZIP_CORRUPT;
    unsigned flg = p[3];
    if (flg & 0xe0u)
        return GUNZIP_CORRUPT; /* reserved */
    size_t at = 10;
    if (flg & 4u) { /* FEXTRA */
        if (left - at < 2)
            return GUNZIP_TRUNCATED;
        size_t xlen = (size_t)p[at] | (size_t)p[at + 1] << 8;
        at += 2;
        if (left - at < xlen)
            return GUNZIP_TRUNCATED;
        at += xlen;
    }
    for (unsigned f = 8; f <= 16; f <<= 1) { /* FNAME, then FCOMMENT */
        if (!(flg & f))
            continue;
        const unsigned char *z = memchr(p + at, 0, left - at);
        if (!z)
            return GUNZIP_TRUNCATED;
        at = (size_t)(z - p) + 1;
    }
    if (flg & 2u) { /* FHCRC */
        if (left - at < 2)
            return GUNZIP_TRUNCATED;
        at += 2;
    }
    s->pos += at;
    return GUNZIP_OK;
}

static gunzip_status body(inf *s)
{
    unsigned last;
    do {
        last          = bits(s, 1);
        unsigned type = bits(s, 2);
        if (s->short_input)
            return GUNZIP_TRUNCATED;
        gunzip_status st = type == 0   ? stored(s)
                           : type == 1 ? fixed(s)
                           : type == 2 ? dynamic(s)
                                       : GUNZIP_CORRUPT;
        if (st != GUNZIP_OK)
            return st;
    } while (!last);
    return GUNZIP_OK;
}

static gunzip_status trailer(inf *s)
{
    /* To the byte boundary, and the whole bytes the bit reader took back
     * into the input. */
    bits(s, s->bitcnt & 7u);
    s->pos -= s->bitcnt / 8;
    s->bitbuf = 0;
    s->bitcnt = 0;
    if (s->n - s->pos < 8)
        return GUNZIP_TRUNCATED;
    uint32_t crc   = rd32(s->in + s->pos);
    uint32_t isize = rd32(s->in + s->pos + 4);
    s->pos += 8;
    if (!flush(s))
        return GUNZIP_STOPPED;
    if (crc != s->crc || isize != (uint32_t)s->member)
        return GUNZIP_CORRUPT;
    return GUNZIP_OK;
}

gunzip_status gunzip(const void *in, size_t n, gunzip_out *out, void *ud, uint64_t *produced)
{
    if (produced)
        *produced = 0;
    inf           *s   = calloc(1, sizeof(*s));
    unsigned char *win = malloc(WIN);
    if (!s || !win) {
        free(s);
        free(win);
        return GUNZIP_NOMEM;
    }
    s->in  = in;
    s->n   = n;
    s->win = win;
    s->out = out;
    s->ud  = ud;

    gunzip_status st = GUNZIP_TRUNCATED; /* nothing at all */
    for (bool first = true; s->pos < s->n; first = false) {
        /* After a whole member, anything that does not start another is
         * not a member, and is ignored. */
        if (!first && !(s->n - s->pos >= 2 && s->in[s->pos] == 0x1f && s->in[s->pos + 1] == 0x8b))
            break;
        s->crc    = 0;
        s->member = 0;
        st        = header(s);
        if (st == GUNZIP_OK)
            st = body(s);
        if (st == GUNZIP_OK)
            st = trailer(s);
        if (st != GUNZIP_OK)
            break;
    }
    /* What came before a fault is the file's for as far as it was whole. */
    if (st == GUNZIP_TRUNCATED || st == GUNZIP_CORRUPT)
        flush(s);
    if (produced)
        *produced = s->produced;
    free(win);
    free(s);
    return st;
}

const char *gunzip_status_name(gunzip_status s)
{
    switch (s) {
    case GUNZIP_OK:
        return "ok";
    case GUNZIP_STOPPED:
        return "stopped";
    case GUNZIP_TRUNCATED:
        return "truncated";
    case GUNZIP_CORRUPT:
        return "corrupt";
    case GUNZIP_NOMEM:
        return "out of memory";
    }
    return "?";
}
