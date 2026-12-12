/* loggen: log lines on standard output at a set rate, for as little
 * processor time as lines can be had for.
 *
 * It is what to load an agent with when the agent is what is being looked
 * at. An application made to log -- the gateway of deploy/dev/springapp,
 * driven by deploy/dev/loadgen -- spends a processor and more on answering
 * requests to write a few thousand lines a second, and a node busy with
 * that says little about the agent on it. This writes the same lines and
 * answers nothing.
 *
 * How it stays cheap: every line it will ever write is made once, at the
 * start, but for its time and its number. A line is then a copy, three
 * digits of milliseconds and a counter kept as text; the lines of ten
 * milliseconds go out in one write(); and between writes it sleeps. Five
 * thousand lines a second cost it two thousandths of a processor, a hundred
 * thousand eight.
 * What the container runtime spends on reading them from the pipe and
 * writing them to the log file is the runtime's, and the same for any
 * container that writes as much.
 *
 * Settings, from the environment:
 *
 *   RATE        lines a second (1000); 1 to 10000000
 *   FORMAT      spring (the default), json or logfmt
 *   LINE_BYTES  pad each line's message to make the line this long; 0, the
 *               default, leaves the lines as they are: 170 bytes as spring,
 *               190 as logfmt, 216 as json
 *   TICK_MS     how often it writes (10); 1 to 1000
 *   STATS_SECS  a line about itself this often (60); 0 for none
 *   SECS        stop after this long; 0, the default, runs until SIGTERM
 *
 * FORMAT=spring writes what Spring Boot's default console pattern does, in
 * local time: the lines of the gateway. json and logfmt write the same
 * events with the keys an application would use, in UTC. Every line ends in
 * its number, seq, counted from 1 by each process: what arrived can be held
 * against what was written.
 *
 * A reader slower than the rate is not owed the difference. The write
 * blocks on the full pipe, and what was due more than a second ago is not
 * written at all; the line it writes about itself says how many were shed.
 */
#include <errno.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

enum { VARIANTS = 32, OUT_BYTES = 256 * 1024, LINE_BYTES_MAX = 16000, SEQ_DIGITS = 20 };

typedef enum { FMT_SPRING, FMT_JSON, FMT_LOGFMT } format;

/* One line as it is written, but for the sequence number, which follows
 * `text` and is followed by the format's `tail`. */
typedef struct {
    char  *text;
    size_t len;
    size_t stamp; /* where its date and time begin */
} variant;

static constexpr size_t STAMP_SECOND = 19; /* YYYY-MM-DDTHH:MM:SS */
static constexpr size_t STAMP_MILLIS = 20; /* the three digits after the point */
static constexpr size_t STAMP_ZONE   = 23; /* +HH:MM, in FMT_SPRING */

static volatile sig_atomic_t g_stop;

static void on_signal(int sig)
{
    (void)sig;
    g_stop = 1;
}

[[noreturn]] __attribute__((format(printf, 1, 2))) static void die(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    fputs("loggen: ", stderr);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
    exit(2);
}

static uint64_t setting(const char *name, uint64_t fallback, uint64_t min, uint64_t max)
{
    const char *v = getenv(name);
    if (!v || !*v)
        return fallback;
    char *end = nullptr;
    errno     = 0;
    unsigned long long n = strtoull(v, &end, 10);
    if (errno || *end || v[0] == '-' || n < min || n > max)
        die("%s=%s: a whole number from %llu to %llu", name, v, (unsigned long long)min,
            (unsigned long long)max);
    return n;
}

static void write_all(const char *buf, size_t len)
{
    while (len) {
        ssize_t n = write(STDOUT_FILENO, buf, len);
        if (n < 0) {
            /* A signal: the lines begun are finished all the same, so that
             * the last thing written is a whole line. */
            if (errno == EINTR)
                continue;
            exit(errno == EPIPE ? 0 : 1);
        }
        buf += n;
        len -= (size_t)n;
    }
}

static const char LOGGER[] = "dev.logagent.loggen.Generator";

/* What the events are: a service answering for an upstream, mostly well. */
static const struct {
    const char *level;
    const char *path;
    unsigned    status;
} EVENTS[] = {
    { "INFO", "/ok", 200 },       { "INFO", "/ok", 200 },       { "INFO", "/ok", 200 },
    { "INFO", "/ok", 200 },       { "INFO", "/ok", 200 },       { "INFO", "/ok", 200 },
    { "INFO", "/orders/7", 200 }, { "INFO", "/orders/7", 200 }, { "INFO", "/ok", 200 },
    { "INFO", "/ok", 200 },       { "INFO", "/ok", 200 },       { "INFO", "/ok", 200 },
    { "WARN", "/missing", 404 },  { "WARN", "/missing", 404 },  { "WARN", "/boom", 500 },
    { "ERROR", "/boom", 500 },
};

static const char *lower(const char *level)
{
    return level[0] == 'I' ? "info" : level[0] == 'W' ? "warn" : "error";
}

/* The line of one event, up to where its number goes. The time is a
 * placeholder of the right width: stamp_second() and the loop write it. */
static void make_variant(variant *v, format f, unsigned i, size_t line_bytes)
{
    const char *level  = EVENTS[i % (sizeof(EVENTS) / sizeof(EVENTS[0]))].level;
    const char *path   = EVENTS[i % (sizeof(EVENTS) / sizeof(EVENTS[0]))].path;
    unsigned    status = EVENTS[i % (sizeof(EVENTS) / sizeof(EVENTS[0]))].status;
    unsigned    took   = i * 5 % 13;
    /* Tomcat's worker threads, as Spring Boot prints them: the last
     * fifteen characters of http-nio-8080-exec-N. */
    unsigned worker = 1 + i * 7 % 24;
    char     thread[24];
    snprintf(thread, sizeof(thread), "%s-8080-exec-%u", worker < 10 ? "nio" : "io", worker);

    char msg[160];
    snprintf(msg, sizeof(msg), "upstream http://logdemo:8080%s answered %u in %ums", path, status,
             took);

    /* The longest head any format writes is well under this. */
    size_t cap = LINE_BYTES_MAX + 512;
    v->text    = malloc(cap);
    if (!v->text)
        die("out of memory");

    int head = 0;
    switch (f) {
    case FMT_SPRING:
        v->stamp = 0;
        head     = snprintf(v->text, cap,
                            "0000-00-00T00:00:00.000+00:00 %5s 1 --- [loggen] [%15s] %-40s : %s",
                            level, thread, LOGGER, msg);
        break;
    case FMT_JSON:
        v->stamp = strlen("{\"time\":\"");
        head     = snprintf(v->text, cap,
                            "{\"time\":\"0000-00-00T00:00:00.000Z\",\"level\":\"%s\","
                            "\"logger\":\"%s\",\"thread\":\"%s\",\"status\":%u,"
                            "\"duration_ms\":%u,\"msg\":\"%s",
                            lower(level), LOGGER, thread, status, took, msg);
        break;
    case FMT_LOGFMT:
        v->stamp = strlen("time=");
        head     = snprintf(v->text, cap,
                            "time=0000-00-00T00:00:00.000Z level=%s logger=%s thread=%s "
                            "status=%u duration_ms=%u msg=\"%s",
                            lower(level), LOGGER, thread, status, took, msg);
        break;
    }
    size_t len = (size_t)head;

    /* What follows the message, before the number: the padding goes ahead
     * of it, inside the message. */
    const char *before_seq = f == FMT_SPRING ? " seq=" : f == FMT_JSON ? "\",\"seq\":" : "\" seq=";
    size_t      fixed      = len + strlen(before_seq) + 1 /* a digit */ + (f == FMT_JSON ? 2 : 1);
    if (line_bytes > fixed + 1) {
        static const char FILL[] = "lorem ipsum dolor sit amet consectetur adipiscing elit ";
        size_t            pad    = line_bytes - fixed - 1;
        v->text[len++]           = ' ';
        for (size_t k = 0; k < pad; k++)
            v->text[len++] = FILL[k % (sizeof(FILL) - 1)];
    }
    memcpy(v->text + len, before_seq, strlen(before_seq));
    v->len = len + strlen(before_seq);
}

/* A note of the generator's own, in the format of the rest: what it was
 * started as, and what it has done. Seldom, so snprintf will do. */
__attribute__((format(printf, 2, 3))) static void note(format f, const char *fmt, ...)
{
    char    msg[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);

    struct timespec now;
    clock_gettime(CLOCK_REALTIME, &now);
    struct tm tm;
    char      when[40];
    long      ms = now.tv_nsec / 1000000;
    if (f == FMT_SPRING) {
        localtime_r(&now.tv_sec, &tm);
        long off = tm.tm_gmtoff;
        char sign = off < 0 ? '-' : '+';
        if (off < 0)
            off = -off;
        size_t n = strftime(when, sizeof(when), "%Y-%m-%dT%H:%M:%S", &tm);
        snprintf(when + n, sizeof(when) - n, ".%03ld%c%02ld:%02ld", ms, sign, off / 3600,
                 off / 60 % 60);
    } else {
        gmtime_r(&now.tv_sec, &tm);
        size_t n = strftime(when, sizeof(when), "%Y-%m-%dT%H:%M:%S", &tm);
        snprintf(when + n, sizeof(when) - n, ".%03ldZ", ms);
    }

    char line[512];
    int  n = 0;
    switch (f) {
    case FMT_SPRING:
        n = snprintf(line, sizeof(line), "%s  INFO 1 --- [loggen] [%15s] %-40s : %s\n", when,
                     "main", LOGGER, msg);
        break;
    case FMT_JSON:
        n = snprintf(line, sizeof(line),
                     "{\"time\":\"%s\",\"level\":\"info\",\"logger\":\"%s\","
                     "\"thread\":\"main\",\"msg\":\"%s\"}\n",
                     when, LOGGER, msg);
        break;
    case FMT_LOGFMT:
        n = snprintf(line, sizeof(line),
                     "time=%s level=info logger=%s thread=main msg=\"%s\"\n", when, LOGGER,
                     msg);
        break;
    }
    if (n > 0)
        write_all(line, (size_t)n < sizeof(line) ? (size_t)n : sizeof(line) - 1);
}

/* The date, the time to the second and the zone, into every line: once a
 * second, so that a line needs its milliseconds and nothing else. */
static void stamp_second(variant *v, format f, time_t second)
{
    struct tm tm;
    char      when[STAMP_SECOND + 1];
    char      zone[16] = "+00:00";
    if (f == FMT_SPRING) {
        localtime_r(&second, &tm);
        long off = tm.tm_gmtoff;
        char sign = off < 0 ? '-' : '+';
        if (off < 0)
            off = -off;
        snprintf(zone, sizeof(zone), "%c%02ld:%02ld", sign, off / 3600 % 100, off / 60 % 60);
    } else {
        gmtime_r(&second, &tm);
    }
    strftime(when, sizeof(when), "%Y-%m-%dT%H:%M:%S", &tm);
    for (unsigned i = 0; i < VARIANTS; i++) {
        memcpy(v[i].text + v[i].stamp, when, STAMP_SECOND);
        if (f == FMT_SPRING)
            memcpy(v[i].text + v[i].stamp + STAMP_ZONE, zone, 6);
    }
}

static uint64_t nanos(clockid_t clock)
{
    struct timespec t;
    clock_gettime(clock, &t);
    return (uint64_t)t.tv_sec * 1000000000u + (uint64_t)t.tv_nsec;
}

int main(void)
{
    uint64_t    rate       = setting("RATE", 1000, 1, 10000000);
    uint64_t    line_bytes = setting("LINE_BYTES", 0, 0, LINE_BYTES_MAX);
    uint64_t    tick_ns    = setting("TICK_MS", 10, 1, 1000) * 1000000u;
    uint64_t    stats_ns   = setting("STATS_SECS", 60, 0, 86400) * 1000000000u;
    uint64_t    run_ns     = setting("SECS", 0, 0, 31536000) * 1000000000u;
    const char *name       = getenv("FORMAT");
    format      f          = FMT_SPRING;
    if (name && *name) {
        if (strcmp(name, "json") == 0)
            f = FMT_JSON;
        else if (strcmp(name, "logfmt") == 0)
            f = FMT_LOGFMT;
        else if (strcmp(name, "spring") != 0)
            die("FORMAT=%s: spring, json or logfmt", name);
    }
    const char *tail     = f == FMT_JSON ? "}\n" : "\n";
    size_t      tail_len = strlen(tail);

    struct sigaction sa = { .sa_handler = on_signal };
    sigaction(SIGTERM, &sa, nullptr);
    sigaction(SIGINT, &sa, nullptr);
    signal(SIGPIPE, SIG_IGN);

    static variant v[VARIANTS];
    size_t         longest = 0;
    for (unsigned i = 0; i < VARIANTS; i++) {
        make_variant(&v[i], f, i, (size_t)line_bytes);
        if (v[i].len > longest)
            longest = v[i].len;
    }
    longest += SEQ_DIGITS + tail_len;

    static char out[OUT_BYTES];
    /* The number of the next line, as it is written: counted up in place. */
    char   seq[SEQ_DIGITS + 1] = "1";
    size_t seq_len             = 1;

    note(f, "loggen: %llu lines a second as %s, about %zu bytes each, written every %llu ms",
         (unsigned long long)rate, f == FMT_SPRING ? "spring" : f == FMT_JSON ? "json" : "logfmt",
         v[0].len + 1 + tail_len, (unsigned long long)(tick_ns / 1000000u));

    uint64_t start      = nanos(CLOCK_MONOTONIC);
    uint64_t next_tick  = start + tick_ns;
    uint64_t next_stats = stats_ns ? start + stats_ns : UINT64_MAX;
    uint64_t stats_from = start;
    uint64_t written = 0, shed = 0, at_stats = 0, cpu_at_stats = 0;
    time_t   second  = 0;
    uint32_t rnd     = 2463534242u;

    while (!g_stop) {
        struct timespec until = { .tv_sec  = (time_t)(next_tick / 1000000000u),
                                  .tv_nsec = (long)(next_tick % 1000000000u) };
        while (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &until, nullptr) == EINTR && !g_stop) {
        }
        if (g_stop)
            break;

        uint64_t mono    = nanos(CLOCK_MONOTONIC);
        uint64_t elapsed = mono - start;
        /* Lines due by now. The nanoseconds of the last second times the
         * rate stay far inside 64 bits. */
        uint64_t due = elapsed / 1000000000u * rate + elapsed % 1000000000u * rate / 1000000000u;
        uint64_t n   = due - (written + shed);
        if (n > rate) {
            /* More than a second behind: the reader was not reading. */
            shed += n - rate;
            n = rate;
        }

        struct timespec wall;
        clock_gettime(CLOCK_REALTIME, &wall);
        if (wall.tv_sec != second) {
            second = wall.tv_sec;
            stamp_second(v, f, second);
        }
        char millis[3] = { (char)('0' + wall.tv_nsec / 100000000),
                           (char)('0' + wall.tv_nsec / 10000000 % 10),
                           (char)('0' + wall.tv_nsec / 1000000 % 10) };

        size_t used = 0;
        for (uint64_t i = 0; i < n; i++) {
            if (used + longest > sizeof(out)) {
                write_all(out, used);
                used = 0;
            }
            rnd ^= rnd << 13;
            rnd ^= rnd >> 17;
            rnd ^= rnd << 5;
            const variant *line = &v[rnd % VARIANTS];
            char          *p    = out + used;
            memcpy(p, line->text, line->len);
            memcpy(p + line->stamp + STAMP_MILLIS, millis, sizeof(millis));
            memcpy(p + line->len, seq, seq_len);
            memcpy(p + line->len + seq_len, tail, tail_len);
            used += line->len + seq_len + tail_len;
            written++;

            /* The next number: add one to its text. */
            size_t d = seq_len;
            while (d > 0 && seq[d - 1] == '9')
                seq[--d] = '0';
            if (d > 0) {
                seq[d - 1]++;
            } else if (seq_len < SEQ_DIGITS) {
                memmove(seq + 1, seq, seq_len);
                seq[0] = '1';
                seq_len++;
            }
        }
        if (used)
            write_all(out, used);

        /* The write may have blocked past any number of ticks: the next
         * one is the first that has not begun. */
        mono      = nanos(CLOCK_MONOTONIC);
        next_tick = mono - (mono - start) % tick_ns + tick_ns;

        if (mono >= next_stats) {
            uint64_t cpu = nanos(CLOCK_PROCESS_CPUTIME_ID);
            note(f, "loggen: %llu lines in %llu ms, %llu shed so far, %llu ms of processor time",
                 (unsigned long long)(written - at_stats),
                 (unsigned long long)((mono - stats_from) / 1000000u), (unsigned long long)shed,
                 (unsigned long long)((cpu - cpu_at_stats) / 1000000u));
            at_stats     = written;
            cpu_at_stats = cpu;
            stats_from   = mono;
            next_stats   = mono + stats_ns;
        }
        if (run_ns && mono - start >= run_ns)
            break;
    }

    note(f, "loggen: stopping after %llu lines, %llu shed, %llu ms of processor time",
         (unsigned long long)written, (unsigned long long)shed,
         (unsigned long long)(nanos(CLOCK_PROCESS_CPUTIME_ID) / 1000000u));
    return 0;
}
