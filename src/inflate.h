/* inflate.h -- reading back a file the kubelet compressed.
 *
 * The kubelet gzips each rotated log ("0.log.<timestamp>.gz") and deletes the
 * plain file, so lines not yet delivered may exist only in the .gz. This
 * decodes such a file held in memory: any number of gzip members (RFC 1952),
 * each a DEFLATE stream (RFC 1951) checked against its CRC-32 and length.
 *
 * The input is untrusted: it is container output, and a power cut can leave
 * it short or zero-filled. Every code, length and distance is checked before
 * use; a broken stream ends decoding, with the output before it handed over.
 */
#ifndef LOGAGENT_INFLATE_H
#define LOGAGENT_INFLATE_H

#include <stddef.h>
#include <stdint.h>

typedef enum {
    GUNZIP_OK,        /* every member decoded, and its CRC-32 and length match */
    GUNZIP_STOPPED,   /* the caller's function asked to stop */
    GUNZIP_TRUNCATED, /* the input ends inside a member, or is empty */
    GUNZIP_CORRUPT,   /* not gzip, a code or distance the stream cannot have, or
                       * a member whose CRC-32 or length does not match */
    GUNZIP_NOMEM,
} gunzip_status;

/* Takes the output in order, in pieces of at most 64 KB. False stops the
 * decoding: gunzip() then returns GUNZIP_STOPPED. */
typedef bool gunzip_out(void *ud, const unsigned char *p, size_t n);

/* Decodes `n` bytes at `in`, handing all output to `out`. Trailing bytes that
 * do not start a member (e.g. zeros a filesystem appended) are ignored, as
 * gzip(1) does. Output is handed over before the member's checks: on
 * GUNZIP_TRUNCATED or GUNZIP_CORRUPT, `out` has the stream's bytes up to the
 * fault. `produced`, if not null, gets their count. Allocates about 70 KB for
 * the call. */
gunzip_status gunzip(const void *in, size_t n, gunzip_out *out, void *ud, uint64_t *produced);

/* "ok", "stopped", "truncated", "corrupt", "out of memory". */
const char *gunzip_status_name(gunzip_status s);

#endif
