/* One control-plane survey -- the walk of the pod cache behind the page's
 * pickers -- over a cluster's worth of pods. See run.sh. The pods are shaped
 * like a large cluster's: more namespaces, workloads and container names than
 * a picker list holds, a handful of label and annotation keys. */
#include CPUI_C

#include <time.h>

static uint64_t ns_now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

int main(int argc, char **argv)
{
    uint32_t pods   = argc > 1 ? (uint32_t)strtoul(argv[1], nullptr, 10) : 32768;
    unsigned rounds = argc > 2 ? (unsigned)strtoul(argv[2], nullptr, 10) : 5;
    podcache_config cfg = { .max_labels_per_pod = 32,
                            .max_pods           = pods + 16,
                            .buckets            = 65536,
                            .track_node         = true,
                            .keep_annotation    = "logagent.io/sinks" };
    podcache       *pc  = podcache_new(&cfg);
    if (!pc)
        return 1;
    arena a;
    arena_init(&a, 1 << 16);
    static char text[4096];
    for (uint32_t i = 0; i < pods; i++) {
        unsigned app = i % 1500, ns = app % 400, node = i % 1000, team = app % 40;
        int      n   = snprintf(
            text, sizeof(text),
            "{\"metadata\":{\"uid\":\"%08x-0000-4000-8000-%012x\",\"namespace\":\"ns-%u\","
            "\"name\":\"app-%u-6d4b%04x-x%04x\",\"resourceVersion\":\"%u\",\"labels\":{"
            "\"app\":\"app-%u\",\"app.kubernetes.io/name\":\"app-%u\","
            "\"app.kubernetes.io/instance\":\"rel-%u\",\"app.kubernetes.io/version\":\"1.%u.0\","
            "\"team\":\"team-%u\",\"pod-template-hash\":\"6d4b%04x\",\"tier\":\"%s\","
            "\"env\":\"prod\"},\"annotations\":{\"prometheus.io/scrape\":\"true\","
            "\"prometheus.io/port\":\"9090\",\"kubectl.kubernetes.io/restartedAt\":"
            "\"2026-12-01T10:00:00Z\",\"checksum/config\":\"%08x\","
            "\"sidecar.istio.io/status\":\"{}\",\"logagent.io/sinks\":\"loki\"}},"
            "\"spec\":{\"nodeName\":\"node-%u\",\"containers\":[{\"name\":\"c-%u\"},"
            "{\"name\":\"istio-proxy\"}]},\"status\":{\"podIP\":\"10.%u.%u.%u\","
            "\"phase\":\"Running\"}}",
            i, i, ns, app, app, i & 0xffff, i + 1, app, app, app, app % 30, team, app,
            app % 3 ? "backend" : "frontend", app * 2654435761u, node, app, (i >> 16) & 255,
            (i >> 8) & 255, i & 255);
        json_value *v = json_parse_object(&a, text, (size_t)n);
        if (!v || !podcache_put(pc, v)) {
            fprintf(stderr, "pod %u was not taken\n", i);
            return 1;
        }
        arena_reset(&a);
    }
    uint64_t best = UINT64_MAX;
    survey   s;
    for (unsigned r = 0; r < rounds; r++) {
        memset(&s, 0, sizeof(s));
        uint64_t t0 = ns_now();
        podcache_walk(pc, survey_pod, &s);
        uint64_t t = ns_now() - t0;
        if (t < best)
            best = t;
        if (r + 1 < rounds)
            survey_free(&s);
    }
    printf("%u pods: %.2f ms a survey (best of %u); namespaces %u%s, prefixes %u%s, "
           "containers %u%s, label keys %u, annotation keys %u\n",
           podcache_count(pc), (double)best / 1e6, rounds, s.namespaces.count,
           s.namespaces.truncated ? "+" : "", s.pod_prefixes.count,
           s.pod_prefixes.truncated ? "+" : "", s.containers.count,
           s.containers.truncated ? "+" : "", s.label_keys.count, s.annotation_keys.count);
    survey_free(&s);
    podcache_free(pc);
    arena_free(&a);
    return 0;
}
