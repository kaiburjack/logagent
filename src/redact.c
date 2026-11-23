/* redact.c -- the scanners behind redact.h.
 *
 * One pass, index always moving forward. Every detector sits behind a
 * first-byte gate and a word boundary, so the common line -- one with no
 * secrets on it -- costs a walk and nothing else: no allocation, no copy,
 * no touched output buffer. Only a hit pays for a rebuild.
 *
 * The walk stops where something can begin and nowhere else. A pair can only
 * begin where a key token does. A shape can only begin at a gate byte with no
 * word byte in front of it, which is a token's first byte or the one behind a
 * separator inside it. Everything between those places is stepped over a
 * class lookup at a time (token_next, and the skip at the foot of
 * scan_masked), and every such place is visited: there is no length of token
 * past which the scanner stops looking inside it.
 *
 * And it is linear in the line, whatever the line says. A detector that
 * gives up after reading a long run either cannot be asked again about the
 * same run (scan_jwt) or never reads further than its own fixed length
 * (everything else): a container that writes a quarter of a megabyte of
 * near-misses costs a walk too.
 */
#include <string.h>

#include "redact.h"

/* Every character class the scanner asks about, as bits in one table, so the
 * hot loops classify a byte with one load instead of a chain of range
 * compares -- this runs on every byte of every line the fleet writes. Filled
 * once; the agent is single-threaded by design (util.h). */
enum {
    C_KEY  = 1u << 0, /* [A-Za-z0-9_.-]: what a key token is made of (text.c's key_char) */
    C_WORD = 1u << 1, /* [A-Za-z0-9]: the boundary class shapes respect */
    C_B64  = 1u << 2, /* base64url */
    C_BEAR = 1u << 3, /* RFC 6750 token68. '[' is deliberately absent, which is
                       * what makes "Bearer [REDACTED]" scan to nothing on a
                       * second pass. */
    C_VEND = 1u << 4, /* ends an unquoted value. ']' is not here on purpose:
                       * the mask ends in one, and cutting "[REDACTED]" short
                       * would make the idempotence check miss it. */
    C_SEG  = 1u << 5, /* '.', '-', '_': a sub-boundary inside a key token */
    C_GATE = 1u << 6, /* a shape detector's first byte */
    C_QK   = 1u << 7, /* '"': may open a quoted key */
};

static uint8_t g_class[256];
static bool    g_class_ready;

static void class_init(void)
{
    for (unsigned c = 0; c < 256; c++) {
        uint8_t v = 0;
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))
            v |= C_WORD | C_KEY | C_B64 | C_BEAR;
        if (c == '_')
            v |= C_KEY | C_B64 | C_BEAR | C_SEG;
        if (c == '-')
            v |= C_KEY | C_B64 | C_BEAR | C_SEG | C_GATE; /* PEM armor */
        if (c == '.')
            v |= C_KEY | C_BEAR | C_SEG;
        if (c == '~' || c == '+' || c == '/' || c == '=')
            v |= C_BEAR;
        if (c == ' ' || c == '\t' || c == ',' || c == ';' || c == '&' || c == '"' ||
            c == '\'' || c == '}' || c == ')')
            v |= C_VEND;
        if (c == 'B' || c == 'b' || c == 'e' || c == 'A' || c == 'y' || c == 'G')
            v |= C_GATE; /* bearer/basic, eyJ, AKIA/AIza, ya29., GOOG1 */
        if (c == '"')
            v |= C_QK;
        g_class[c] = v;
    }
    g_class_ready = true;
}

static inline uint8_t class_of(char c)
{
    return g_class[(unsigned char)c];
}

static bool key_char(char c)
{
    return class_of(c) & C_KEY;
}

static bool word_char(char c)
{
    return class_of(c) & C_WORD;
}

static bool b64url_char(char c)
{
    return class_of(c) & C_B64;
}

static bool bearer_char(char c)
{
    return class_of(c) & C_BEAR;
}

static bool val_end_char(char c)
{
    return class_of(c) & C_VEND;
}

/* One byte of a key, canonicalised: case folded, and '-' folded onto '_' so
 * that a configured "api_key" covers X-Api-Key -- the header spelling and
 * the logfmt spelling are the same name in different dialects. Exact over
 * the key alphabet: no two distinct bytes of [A-Za-z0-9_.] land together. */
static char key_fold(char c)
{
    return (char)((c == '-' ? '_' : c) | 0x20);
}

/* Whether tok[p..] equals `key`, folded, in place -- the key_rank()
 * discipline from parse.c: no strlen on the candidate, the first byte
 * settles nearly every comparison. */
static bool tail_is(const char *tok, size_t p, size_t tok_len, const char *key)
{
    if (key_fold(tok[p]) != key_fold(key[0]))
        return false;
    size_t j = 1;
    while (p + j < tok_len && key[j] != '\0' && key_fold(tok[p + j]) == key_fold(key[j]))
        j++;
    return p + j == tok_len && key[j] == '\0';
}

/* The configured keys by the byte they open with, and how long each is, so
 * that a place a key could begin is settled by one lookup when no key opens
 * with that letter, and by a comparison with only the keys that do -- and of
 * those, only the ones as long as what is left of the token. */
void redact_plan_init(redact_plan *plan, const redact_rule *r)
{
    if (!g_class_ready)
        class_init();

    plan->rule = r;
    memset(plan->by_first, 0, sizeof(plan->by_first));
    memset(plan->key_len, 0, sizeof(plan->key_len));
    for (uint32_t k = 0; k < r->key_count && k < REDACT_MAX_KEYS; k++) {
        size_t n = strlen(r->keys[k]);
        plan->key_len[k] = n > REDACT_MAX_KEY_LEN ? 255 : (uint8_t)n;
        plan->by_first[(uint8_t)key_fold(r->keys[k][0]) & 31u] |= (uint16_t)(1u << k);
    }
}

/* Whether a key token names a secret: the whole token, or its tail after a
 * '-', '_' or '.'. The separator rule is what lets "password" cover
 * DB_PASSWORD, X-Api-Key's "key", and user.password without a pattern
 * language -- a separator is a word boundary the application chose, where
 * "oauth" containing "auth" is just spelling. */
static bool key_names_secret(const redact_plan *pl, const char *tok, size_t tok_len)
{
    if (tok_len == 0 || tok_len > REDACT_MAX_KEY_LEN)
        return false;
    for (size_t p = 0; p < tok_len; p++) {
        if (p != 0 && !(class_of(tok[p - 1]) & C_SEG))
            continue;
        size_t tail = tok_len - p;
        for (unsigned ks = pl->by_first[(uint8_t)key_fold(tok[p]) & 31u]; ks; ks &= ks - 1) {
            unsigned k = (unsigned)__builtin_ctz(ks);
            if (pl->key_len[k] == tail && tail_is(tok, p, tok_len, pl->rule->keys[k]))
                return true;
        }
    }
    return false;
}

static bool is_mask(const char *s, size_t len)
{
    return len == REDACT_MASK_LEN && memcmp(s, REDACT_MASK, REDACT_MASK_LEN) == 0;
}

/* ---------------------------------------------------------------- shapes -- */

/* Case-insensitive literal, in place. `lit` must be lower case. */
static bool lit_ci(const char *s, size_t len, size_t i, const char *lit, size_t lit_len)
{
    if (len - i < lit_len)
        return false;
    for (size_t j = 0; j < lit_len; j++)
        if ((char)(s[i + j] | 0x20) != lit[j])
            return false;
    return true;
}

/* "Bearer <token>" / "Basic <token>". The scheme word survives -- it is how a
 * reader knows what was masked -- only the token span is returned. A token
 * shorter than 16 bytes declines: prose writes "Basic auth failed" and
 * "Bearer of bad news", and no credential either scheme carries is that
 * short (base64 of the shortest real user:pass is already 16). A pair whose
 * *key* names a secret is masked by the key detector regardless of length,
 * where the context is evidence enough. */
static constexpr int BEARER_MIN_TOKEN = 16;

static bool scan_bearer(const char *s, size_t len, size_t i, size_t *tok_start, size_t *end)
{
    size_t wlen;
    if (lit_ci(s, len, i, "bearer ", 7))
        wlen = 7;
    else if (lit_ci(s, len, i, "basic ", 6))
        wlen = 6;
    else
        return false;
    size_t t0 = i + wlen;
    size_t j  = t0;
    while (j < len && bearer_char(s[j]))
        j++;
    if (j - t0 < BEARER_MIN_TOKEN)
        return false;
    *tok_start = t0;
    *end       = j;
    return true;
}

/* A JWT in compact serialisation: eyJ + base64url, '.', eyJ + base64url,
 * optionally '.' + signature. Requiring *both* leading segments to open with
 * eyJ -- the base64 of '{"' -- and to carry at least eight payload bytes is
 * what keeps ordinary base64 from matching; a token cut after two segments
 * (a truncated line) still does, which is the failing-closed direction.
 *
 * *none_before is moved up when a first segment was read and came to nothing.
 * That segment is a whole run of base64url, so a token beginning anywhere
 * further along the same run ends where this one did, is no longer than this
 * one, and meets the same dot and the same second segment: it comes to
 * nothing too, and the caller need not ask. Without it, a line of "eyJ"s
 * strung on dashes is read to its end once for each of them. */
static bool scan_jwt(const char *s, size_t len, size_t i, size_t *end, size_t *none_before)
{
    if (len - i < 11 + 1 + 11) /* two minimum segments and their dot */
        return false;
    if (memcmp(s + i, "eyJ", 3) != 0)
        return false;
    size_t j = i + 3;
    while (j < len && b64url_char(s[j]))
        j++;
    *none_before = j; /* taken back below, if this one is a token after all */
    if (j - i < 11 || j >= len || s[j] != '.')
        return false;
    size_t seg2 = j + 1;
    if (len - seg2 < 11 || memcmp(s + seg2, "eyJ", 3) != 0)
        return false;
    j = seg2 + 3;
    while (j < len && b64url_char(s[j]))
        j++;
    if (j - seg2 < 11)
        return false;
    *none_before = 0;
    if (j < len && s[j] == '.') {
        j++;
        while (j < len && b64url_char(s[j]))
            j++;
    }
    *end = j;
    return true;
}

/* An AWS access key ID: AKIA then exactly sixteen of [A-Z0-9], with a
 * non-alphanumeric byte (or the end) on both flanks. Fifteen or seventeen is
 * some other token that happens to start the same way. */
static bool scan_aws(const char *s, size_t len, size_t i, size_t *end)
{
    if (len - i < 20)
        return false;
    if (memcmp(s + i, "AKIA", 4) != 0)
        return false;
    for (size_t j = i + 4; j < i + 20; j++)
        if (!((s[j] >= 'A' && s[j] <= 'Z') || (s[j] >= '0' && s[j] <= '9')))
            return false;
    if (i + 20 < len && word_char(s[i + 20]))
        return false;
    *end = i + 20;
    return true;
}

/* GCP-issued credentials that carry their own prefix: an API key ("AIza" +
 * exactly 35 of base64url), an OAuth access token ("ya29." + a long run),
 * and a GCS HMAC access ID for the S3-interoperable API ("GOOG1" + 20 or
 * more of [A-Z0-9]). A service account's JSON key needs no shape of its own:
 * its private_key value is a PEM block, which the pem shape masks wherever
 * it appears -- and the matching HMAC *secret* is 40 bytes of unmarked
 * base64, which only a key name can identify. */
static bool scan_gcp(const char *s, size_t len, size_t i, size_t *end)
{
    size_t j;
    switch (s[i]) {
    case 'A': /* AIza + 35, exact: longer is some other token */
        if (len - i < 39 || memcmp(s + i, "AIza", 4) != 0)
            return false;
        /* Thirty-five and then a look at the thirty-sixth, not a walk to
         * wherever the run ends: a key that is too long is known to be at
         * its fortieth byte, however much longer it goes on. */
        for (j = i + 4; j < i + 39; j++)
            if (!b64url_char(s[j]))
                return false;
        if (j < len && b64url_char(s[j]))
            return false;
        break;
    case 'y': /* ya29. + a long opaque run, dots included */
        if (len - i < 5 + 20 || memcmp(s + i, "ya29.", 5) != 0)
            return false;
        j = i + 5;
        while (j < len && (b64url_char(s[j]) || s[j] == '.'))
            j++;
        if (j - (i + 5) < 20)
            return false;
        break;
    case 'G': /* GOOG1 + 20 or more of [A-Z0-9], word-bounded */
        if (len - i < 5 + 20 || memcmp(s + i, "GOOG1", 5) != 0)
            return false;
        j = i + 5;
        while (j < len && ((s[j] >= 'A' && s[j] <= 'Z') || (s[j] >= '0' && s[j] <= '9')))
            j++;
        if (j - (i + 5) < 20 || (j < len && word_char(s[j])))
            return false;
        break;
    default:
        return false;
    }
    *end = j;
    return true;
}

/* Finds `lit` in s[from..stop), a forward search behind a first-byte gate.
 * Returns the index just past the match, or 0 for none. */
static size_t find_past(const char *s, size_t from, size_t stop, const char *lit, size_t lit_len)
{
    if (stop < lit_len)
        return 0;
    for (size_t j = from; j + lit_len <= stop; j++)
        if (s[j] == lit[0] && memcmp(s + j, lit, lit_len) == 0)
            return j + lit_len;
    return 0;
}

/* A PEM private-key block: "-----BEGIN <label> PRIVATE KEY-----" through the
 * matching END armor. The label search is capped at 48 bytes past BEGIN,
 * which covers the labels openssl and openssh write (RSA, EC, DSA,
 * ENCRYPTED, OPENSSH, or nothing). No END armor -- a block cut by a size
 * limit -- masks through to the end of the text. A certificate's armor never
 * says PRIVATE KEY and is left alone: certificates are handed out, not
 * leaked. Newlines are just bytes here, which is what lets one detector
 * cover a block the joiner reassembled into a single record. */
static bool scan_pem(const char *s, size_t len, size_t i, size_t *end)
{
    static const char BEGIN[] = "-----BEGIN ";
    static const char PK[]    = "PRIVATE KEY-----";
    static const char END[]   = "-----END ";

    if (len - i < sizeof(BEGIN) - 1)
        return false;
    if (memcmp(s + i, BEGIN, sizeof(BEGIN) - 1) != 0)
        return false;
    size_t lab     = i + sizeof(BEGIN) - 1;
    size_t hdr_end = find_past(s, lab, LA_MIN(len, lab + 48 + sizeof(PK) - 1), PK, sizeof(PK) - 1);
    if (!hdr_end)
        return false;

    /* The search for the END armor stops where the next block begins. A PEM
     * body is base64 and never holds "-----BEGIN ", so anything past that
     * point belongs to another block -- and the terminator this is looking
     * for, "PRIVATE KEY-----", is exactly what that block's own header ends
     * with. Without the stop, an END that never completes takes the next
     * header's dashes as its own, swallows the "-----BEGIN " that would have
     * been recognised on its own, and leaves the key underneath it in the
     * clear. "-----END CERTIFICATE-----" in front of a private key is enough
     * to do it. A block with no armor of its own before the next one starts
     * is a truncated block, and masks through to the end as one. */
    size_t next_begin = find_past(s, hdr_end, len, BEGIN, sizeof(BEGIN) - 1);
    size_t stop_at    = next_begin ? next_begin - (sizeof(BEGIN) - 1) : len;

    size_t at = hdr_end;
    for (;;) {
        size_t end_word = find_past(s, at, stop_at, END, sizeof(END) - 1);
        if (!end_word) {
            *end = len; /* truncated block: mask what there is */
            return true;
        }
        size_t armor_end = find_past(s, end_word, LA_MIN(stop_at, end_word + 48 + sizeof(PK) - 1),
                                     PK, sizeof(PK) - 1);
        if (armor_end) {
            *end = armor_end;
            return true;
        }
        at = end_word; /* an END of something else inside the body; keep looking */
    }
}

/* ------------------------------------------------------------- key pairs -- */

/* How many backslashes a quote wears when the text around it is a string
 * that was serialised: one round of JSON escaping writes \", a second
 * \\\", a third seven of them. A document logged inside a document is
 * the ordinary case -- a request body as a member of a JSON line, a line
 * that is itself the message of another -- and its pairs are still pairs.
 * Zero for any other count: a bare quote, or one behind literal backslashes
 * that say nothing about nesting. */
static size_t quote_depth(size_t backslashes)
{
    return backslashes == 1 || backslashes == 3 || backslashes == 7 ? backslashes : 0;
}

/* The backslashes straight before s[i], counted no further than a quote's
 * escaping can reach. */
static size_t backslashes_before(const char *s, size_t i)
{
    size_t run = 0;
    while (run < i && run < 8 && s[i - 1 - run] == '\\')
        run++;
    return run;
}

/* From i, which is inside a key token -- the byte before it is one of the
 * token's -- to the next place in s[..stop) where anything can begin: the
 * first byte that is not the token's, or, when shapes are being looked for,
 * a gate byte behind one of the token's own separators. A pair cannot begin
 * inside a token, and a shape begins only where no word byte precedes it, so
 * nothing in between is of interest to anybody. */
static size_t token_next(const char *s, size_t stop, size_t i, bool gates)
{
    while (i < stop) {
        uint8_t c = class_of(s[i]);
        if (!(c & C_KEY))
            break;
        if (gates && (c & C_GATE) && !(class_of(s[i - 1]) & C_WORD))
            break;
        i++;
        /* That was a letter or a digit, and nothing begins at the letters
         * and digits that follow one: on to the end of the run. */
        if (c & C_WORD)
            while (i < stop && (class_of(s[i]) & C_WORD))
                i++;
    }
    return i;
}

/* Attempts to read a `key=value`, `key: value` or `"key":"value"` pair whose
 * key token starts at i -- the last also in its serialised spelling,
 * `\"key\":\"value\"`, at any depth quote_depth() knows. True only for a
 * configured key with a non-empty value that is not already the mask; *v0
 * and *v1 then bound the value bytes; *resume is where scanning continues.
 * On false, *resume never reaches past anything unscanned that could hide a
 * credential: a quoted key that came to nothing resumes just inside its
 * quote, and a token that came to nothing resumes at the first place inside
 * it a shape could begin -- a gate byte behind a '.', '-' or '_' -- so a
 * credential glued on after a separator is still seen at its own boundary,
 * wherever in the token that is. */
static bool match_pair(const redact_plan *pl, const char *s, size_t len, size_t i, size_t *v0,
                       size_t *v1, size_t *resume)
{
    const redact_rule *r = pl->rule;
    size_t k0  = i + (s[i] == '"' ? 1 : 0);
    bool   quoted_key = s[i] == '"';
    /* The escaping the key's own quote wears, which its closing quote has
     * to wear too. */
    size_t esc = quoted_key ? quote_depth(backslashes_before(s, i)) : 0;

    /* The token, read once. `gate` is the first place inside it a shape
     * could begin, which is where the caller goes next if the token turns
     * out to be nobody's key; with no shapes configured there is no such
     * place and a skipped token is skipped whole.
     *
     * The walk is capped at one byte more than a key may be. A token that
     * is still going there is a payload, not a key, and how far it goes is
     * the caller's to find out as it steps through it. */
    size_t stop = LA_MIN(len, k0 + REDACT_MAX_KEY_LEN + 1);
    size_t j    = k0;
    size_t gate = 0;
    if (j < stop && (class_of(s[j]) & C_KEY)) {
        j = token_next(s, stop, k0 + 1, r->shapes != 0);
        if (j < stop && (class_of(s[j]) & C_KEY)) {
            gate = j; /* stopped at a gate, with the token still going */
            do
                j++;
            while (j < stop && (class_of(s[j]) & C_KEY));
        }
    }
    size_t klen = j - k0;

    if (quoted_key) {
        *resume = i + 1;
        if (klen == 0 || len - j <= esc || s[j + esc] != '"')
            return false; /* not a quoted key; rescan the interior */
        for (size_t b = 0; b < esc; b++)
            if (s[j + b] != '\\')
                return false;
        j += esc + 1; /* the closing quote, escaping and all */
    } else {
        *resume = gate ? gate : j;
        if (j < len && key_char(s[j]))
            return false; /* over-long: a payload, not a key */
    }

    if (j >= len || (s[j] != '=' && s[j] != ':'))
        return false;
    bool colon = s[j] == ':';
    j++;
    if (colon)
        while (j < len && (s[j] == ' ' || s[j] == '\t'))
            j++;

    if (!key_names_secret(pl, s + k0, klen))
        return false;
    if (j >= len)
        return false;

    /* A value quoted under escaping, whatever the key wore: a logfmt pair
     * inside a serialised string writes password=\"...\" with a bare key. */
    size_t vrun = 0;
    while (vrun < 8 && j + vrun < len && s[j + vrun] == '\\')
        vrun++;
    size_t vesc = j + vrun < len && s[j + vrun] == '"' ? quote_depth(vrun) : 0;

    size_t res;
    if (vesc) {
        /* The value ends at the next quote wearing exactly this escaping.
         * Each round of serialisation doubles the backslashes in front of
         * a quote and adds one, so a quote that belongs to the value -- one
         * the string itself contains -- wears more, and a count's low bits
         * tell the two apart: at one backslash the closing quote has 1, 5,
         * 9, and a quote inside the value 3, 7, 11. */
        size_t low = 2 * vesc + 1, run = 0;
        j += vesc + 1;
        *v0 = j;
        while (j < len) {
            if (s[j] == '\\') {
                run++;
            } else {
                if (s[j] == '"' && (run & low) == vesc)
                    break;
                run = 0;
            }
            j++;
        }
        /* The closing quote's own backslashes are its, not the value's.
         * Unterminated: through to the end -- fail closed. */
        *v1 = j < len ? j - vesc : j;
        res = j < len ? j + 1 : j;
    } else if (s[j] == '"' || s[j] == '\'') {
        char q = s[j];
        j++;
        *v0 = j;
        while (j < len && s[j] != q) {
            if (s[j] == '\\' && j + 1 < len)
                j++; /* err="a \"b\" c" must not end at b */
            j++;
        }
        *v1 = j; /* unterminated: through to the end -- fail closed */
        res  = j < len ? j + 1 : j;
    } else {
        *v0 = j;
        /* Under an escaped key a backslash ends the value too: what follows
         * a bare number or word there is the next escaped quote. */
        while (j < len && !val_end_char(s[j]) && !(esc && s[j] == '\\'))
            j++;
        *v1 = j;
        /* An unquoted value spelled Bearer or Basic is a scheme, not a
         * secret; the secret is the token after it. Here the key is the
         * evidence, so unlike the standalone shape there is no length floor.
         *
         * Repeated, because a client that prepends a scheme to a value that
         * already carries one writes "Bearer Bearer <token>" -- and taking
         * only the first token after the scheme would mask the two words and
         * leave the credential, with `resume` then past the second scheme
         * word so the standalone shape never sees it either. The standalone
         * shape does get this right on the same bytes, which is the shape of
         * the mistake: the path with more evidence masking less. */
        size_t tok = *v0;
        while (((*v1 - tok == 6 && lit_ci(s, len, tok, "bearer", 6)) ||
                (*v1 - tok == 5 && lit_ci(s, len, tok, "basic", 5))) &&
               *v1 < len && s[*v1] == ' ') {
            size_t t = *v1 + 1;
            while (t < len && bearer_char(s[t]))
                t++;
            if (t == *v1 + 1)
                break; /* a space and then nothing that could be a token */
            tok = *v1 + 1;
            *v1 = t;
        }

        /* A value that opens a PEM block runs to its END armor, which is
         * several spaces and newlines past where the token walk above
         * stopped -- inside the header line -- so `resume` would be past the
         * "-----BEGIN " that the standalone detector has to see to recognise
         * the block at all, and what got masked is the marker rather than the
         * key under it. The key already said this value is a secret; the
         * block is what says where it ends.
         *
         * Looked for at `tok` and not at *v0, because the scheme walk above
         * may have moved on: in "api_key: Basic -----BEGIN ..." the value is
         * the scheme and the marker is the token after it. Every other shape
         * is a single token and needs nothing here. Not gated on the PEM
         * shape being configured, for the same reason the scheme walk is not:
         * this is how far a value a configured key named reaches, not a
         * detector the operator declined. */
        size_t pem_end;
        if (scan_pem(s, len, tok, &pem_end) && pem_end > *v1)
            *v1 = pem_end;

        res = *v1;
    }

    if (*v1 == *v0)
        return false; /* "password=" carries nothing to hide */
    if (is_mask(s + *v0, *v1 - *v0))
        return false; /* already masked; counting it again would lie */
    *resume = res;
    return true;
}

/* ------------------------------------------------------------------ scan -- */

/* False means the table overflowed: the last span now runs to the end and
 * the caller stops scanning. Whatever the unscanned tail held, it is masked. */
static bool push_span(redact_span *spans, uint32_t cap, uint32_t *n, size_t start, size_t end,
                      size_t len)
{
    if (*n >= cap) {
        if (cap)
            spans[cap - 1].end = (uint32_t)len;
        return false;
    }
    spans[*n].start = (uint32_t)start;
    spans[*n].end   = (uint32_t)end;
    (*n)++;
    return true;
}

static uint32_t scan_masked(const redact_plan *pl, const char *s, size_t len, redact_span *spans,
                            uint32_t cap)
{
    const redact_rule *r = pl->rule;
    uint32_t n = 0;
    size_t   i = 0;
    /* No JWT begins before this: see scan_jwt. */
    size_t   jwt_from = 0;

    while (i < len) {
        char    c     = s[i];
        uint8_t c_cls = class_of(c);
        uint8_t p_cls = i ? class_of(s[i - 1]) : 0;

        /* A detector fires only at a boundary: half a token is nobody's key
         * and nobody's credential. Bytes >= 0x80 are in no class at all, so
         * a span can neither open nor close inside a UTF-8 sequence. */
        if (r->shapes && (c_cls & C_GATE) && !(p_cls & C_WORD)) {
            size_t sp0 = i, sp1 = 0;
            bool   hit = false;
            if ((c == 'B' || c == 'b') && (r->shapes & REDACT_SHAPE_BEARER))
                hit = scan_bearer(s, len, i, &sp0, &sp1);
            else if (c == 'e' && (r->shapes & REDACT_SHAPE_JWT))
                hit = i >= jwt_from && scan_jwt(s, len, i, &sp1, &jwt_from);
            else if (c == 'A' && (r->shapes & REDACT_SHAPE_AWS_KEY))
                hit = scan_aws(s, len, i, &sp1);
            else if (c == '-' && (r->shapes & REDACT_SHAPE_PEM))
                hit = scan_pem(s, len, i, &sp1);
            /* 'A' opens both AKIA and AIza, so the GCP scanner is a second
             * chance rather than an else-if branch of its own. */
            if (!hit && (c == 'A' || c == 'y' || c == 'G') && (r->shapes & REDACT_SHAPE_GCP_KEY))
                hit = scan_gcp(s, len, i, &sp1);
            if (hit) {
                if (!push_span(spans, cap, &n, sp0, sp1, len))
                    return n;
                i = sp1;
                continue;
            }
        }

        if (r->key_count && (c_cls & (C_KEY | C_QK)) && !(p_cls & C_KEY)) {
            /* Most of every line is plain words: letters and digits, and
             * then a byte that neither continues the token nor is the '='
             * or ':' of a pair. Such a word is nobody's key, and has no
             * separator for a shape to hide behind, so it is stepped over
             * here without being read as a pair that it cannot be. */
            if (c_cls & C_WORD) {
                size_t j = i + 1;
                while (j < len && (class_of(s[j]) & C_WORD))
                    j++;
                if (j == len || (!(class_of(s[j]) & C_KEY) && s[j] != '=' && s[j] != ':')) {
                    i = j;
                    continue;
                }
            }

            size_t v0 = 0, v1 = 0, resume = i;
            if (match_pair(pl, s, len, i, &v0, &v1, &resume)) {
                if (!push_span(spans, cap, &n, v0, v1, len))
                    return n;
                i = resume > v1 ? resume : v1;
                continue;
            }
            i = resume > i ? resume : i + 1;
            continue;
        }

        /* Nothing began here. On to the next place something can: inside a
         * token that is its next gate or its end, and between tokens it is
         * the next byte a token or a quoted key could open with. Every gate
         * byte is a token byte, so no shape begins in what is skipped. */
        i++;
        if (c_cls & C_KEY)
            i = token_next(s, len, i, r->shapes != 0);
        else
            while (i < len && !(class_of(s[i]) & (C_KEY | C_QK)))
                i++;
    }
    return n;
}

uint32_t redact_scan(const redact_rule *r, const char *s, size_t len, redact_span *spans,
                     uint32_t cap)
{
    redact_plan plan;
    redact_plan_init(&plan, r);
    return scan_masked(&plan, s, len, spans, cap);
}

/* ----------------------------------------------------------------- apply -- */

static int rebuild_buf(buf *out, const char *s, size_t len, const redact_span *sp, uint32_t n)
{
    buf_reset(out);
    size_t at = 0;
    for (uint32_t i = 0; i < n; i++) {
        if (buf_append(out, s + at, sp[i].start - at) != 0)
            return -1;
        if (buf_puts_lit(out, REDACT_MASK) != 0)
            return -1;
        at = sp[i].end;
    }
    return buf_append(out, s + at, len - at);
}

static const char *rebuild_arena(arena *a, const char *s, size_t len, const redact_span *sp,
                                 uint32_t n, size_t *out_len)
{
    size_t need = len;
    for (uint32_t i = 0; i < n; i++)
        need = need - (sp[i].end - sp[i].start) + REDACT_MASK_LEN;
    char *dst = arena_alloc(a, need);
    if (!dst)
        return nullptr;
    size_t o = 0, at = 0;
    for (uint32_t i = 0; i < n; i++) {
        memcpy(dst + o, s + at, sp[i].start - at);
        o += sp[i].start - at;
        memcpy(dst + o, REDACT_MASK, REDACT_MASK_LEN);
        o += REDACT_MASK_LEN;
        at = sp[i].end;
    }
    memcpy(dst + o, s + at, len - at);
    *out_len = need;
    return dst;
}

uint32_t redact_apply(const redact_rule *r, arena *scratch, buf *out, const char **msg,
                      size_t *msg_len, log_field *fields, uint32_t field_count)
{
    redact_plan plan;
    redact_plan_init(&plan, r);
    return redact_apply_plan(&plan, scratch, out, msg, msg_len, fields, field_count);
}

uint32_t redact_apply_plan(const redact_plan *plan, arena *scratch, buf *out, const char **msg,
                           size_t *msg_len, log_field *fields, uint32_t field_count)
{
    redact_span spans[REDACT_MAX_SPANS];
    uint32_t    total = 0;

    if (*msg && *msg_len) {
        uint32_t n = scan_masked(plan, *msg, *msg_len, spans, REDACT_MAX_SPANS);
        if (n) {
            if (rebuild_buf(out, *msg, *msg_len, spans, n) == 0) {
                *msg     = out->p;
                *msg_len = out->len;
            } else {
                *msg     = REDACT_MASK; /* over-mask, never leak */
                *msg_len = REDACT_MASK_LEN;
            }
            total += n;
        }
    }

    for (uint32_t f = 0; f < field_count; f++) {
        log_field *fld = &fields[f];
        if (fld->val_len == 0)
            continue;
        if (key_names_secret(plan, fld->key, fld->key_len)) {
            if (is_mask(fld->val, fld->val_len))
                continue;
            fld->val     = REDACT_MASK;
            fld->val_len = REDACT_MASK_LEN;
            total++;
            continue;
        }
        uint32_t n = scan_masked(plan, fld->val, fld->val_len, spans, REDACT_MAX_SPANS);
        if (!n)
            continue;
        size_t      rlen = 0;
        const char *re   = rebuild_arena(scratch, fld->val, fld->val_len, spans, n, &rlen);
        if (re) {
            fld->val     = re;
            fld->val_len = (uint32_t)rlen;
        } else {
            fld->val     = REDACT_MASK; /* over-mask, never leak */
            fld->val_len = REDACT_MASK_LEN;
        }
        total += n;
    }
    return total;
}
