/* What the length prefix costs.
 *
 * pb_begin() reserves one byte for a child's length and pb_end() shifts the
 * whole child forward when it turns out to need two. That is the right trade
 * for the Loki push request, whose inner messages are a label pair and a
 * timestamp -- both comfortably under 128 bytes. A Cloud Logging entry is not:
 * it is a few hundred bytes, and so is the Struct inside it, so both pay a
 * memmove of their own body every time.
 *
 * This measures that against the alternative -- reserving two bytes up front
 * and never shifting -- on a message shaped like the one the sink actually
 * writes. Nothing is changed on the strength of an argument; the number
 * decides.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "proto.h"
#include "util.h"

#define ITER 200000

static volatile uint32_t g_sink;

static uint64_t now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec;
}

/* The fields a lifted JSON line leaves behind, and the message it came from:
 * enough of them, and long enough, that an entry lands where a real one does. */
static const char *const KEYS[] = { "method",   "path",   "response_code", "duration",
                                    "user_id",  "region", "upstream",      "retries" };
static const char *const VALS[] = { "GET",
                                    "/api/v1/items/1930f2c8-4d1b-11ee-be56-0242ac120002",
                                    "200",
                                    "37",
                                    "u-8812774",
                                    "europe-west3",
                                    "items.prod.svc.cluster.local:8080",
                                    "0" };

static const char MSG[] =
    "handled request for /api/v1/items in 37ms upstream items.prod.svc.cluster.local";

/* One entry, the way sink_gcp.c writes it: a Struct payload inside an entry,
 * both of them past the one-byte length. */
static int entry_one_byte(buf *b)
{
    size_t e;
    if (pb_begin(b, 4, &e) != 0)
        return -1;
    if (pb_string(b, 12, "projects/a-project/logs/stdout") != 0)
        return -1;
    if (pb_bytes(b, 4, "node-148437036-1-3125310", 24) != 0)
        return -1;
    if (pb_int32(b, 10, 200) != 0)
        return -1;

    size_t p;
    if (pb_begin(b, 6, &p) != 0)
        return -1;
    for (size_t i = 0; i < sizeof(KEYS) / sizeof(KEYS[0]); i++) {
        size_t f;
        if (pb_begin(b, 1, &f) != 0)
            return -1;
        if (pb_string(b, 1, KEYS[i]) != 0)
            return -1;
        size_t v;
        if (pb_begin(b, 2, &v) != 0)
            return -1;
        if (pb_string(b, 3, VALS[i]) != 0)
            return -1;
        if (pb_end(b, v) != 0 || pb_end(b, f) != 0)
            return -1;
    }
    size_t f;
    if (pb_begin(b, 1, &f) != 0)
        return -1;
    if (pb_string(b, 1, "message") != 0)
        return -1;
    size_t v;
    if (pb_begin(b, 2, &v) != 0)
        return -1;
    if (pb_bytes(b, 3, MSG, sizeof(MSG) - 1) != 0)
        return -1;
    if (pb_end(b, v) != 0 || pb_end(b, f) != 0)
        return -1;

    if (pb_end(b, p) != 0)
        return -1;
    return pb_end(b, e);
}

/* The same message, with the two children that are always large opened with
 * the sized pair. */
static int entry_two_byte(buf *b)
{
    size_t e;
    if (pb_begin_big(b, 4, &e) != 0)
        return -1;
    if (pb_string(b, 12, "projects/a-project/logs/stdout") != 0)
        return -1;
    if (pb_bytes(b, 4, "node-148437036-1-3125310", 24) != 0)
        return -1;
    if (pb_int32(b, 10, 200) != 0)
        return -1;

    size_t p;
    if (pb_begin_big(b, 6, &p) != 0)
        return -1;
    for (size_t i = 0; i < sizeof(KEYS) / sizeof(KEYS[0]); i++) {
        size_t f;
        if (pb_begin(b, 1, &f) != 0)
            return -1;
        if (pb_string(b, 1, KEYS[i]) != 0)
            return -1;
        size_t v;
        if (pb_begin(b, 2, &v) != 0)
            return -1;
        if (pb_string(b, 3, VALS[i]) != 0)
            return -1;
        if (pb_end(b, v) != 0 || pb_end(b, f) != 0)
            return -1;
    }
    size_t f;
    if (pb_begin(b, 1, &f) != 0)
        return -1;
    if (pb_string(b, 1, "message") != 0)
        return -1;
    size_t v;
    if (pb_begin(b, 2, &v) != 0)
        return -1;
    if (pb_bytes(b, 3, MSG, sizeof(MSG) - 1) != 0)
        return -1;
    if (pb_end(b, v) != 0 || pb_end(b, f) != 0)
        return -1;

    if (pb_end_big(b, p) != 0)
        return -1;
    return pb_end_big(b, e);
}

static void run(const char *name, int (*fn)(buf *), size_t *size_out)
{
    buf b = BUF_INIT;

    /* Once for the size and to warm the allocation. */
    if (fn(&b) != 0) {
        fprintf(stderr, "bench: encode failed\n");
        exit(1);
    }
    size_t entry_size = b.len;
    if (size_out)
        *size_out = entry_size;

    uint64_t start = now_ns();
    for (int i = 0; i < ITER; i++) {
        buf_reset(&b);
        if (fn(&b) != 0)
            exit(1);
        g_sink = (uint32_t)(g_sink ^ b.p[b.len - 1]);
    }
    uint64_t elapsed = now_ns() - start;

    printf("%-12s %zu bytes/entry  %6.1f ns/entry  %6.2f M entries/s\n", name, entry_size,
           (double)elapsed / ITER, (double)ITER * 1000.0 / (double)elapsed);
    buf_free(&b);
}

int main(void)
{
    size_t one = 0, two = 0;
    run("one-byte", entry_one_byte, &one);
    run("two-byte", entry_two_byte, &two);
    if (one != two)
        printf("note: the two encodings differ in size (%zu vs %zu)\n", one, two);
    return g_sink == 0xdeadbeef ? 1 : 0;
}
