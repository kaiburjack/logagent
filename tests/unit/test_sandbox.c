/* The sandbox: the policy a configuration yields, the seccomp program as the
 * kernel would run it, and both layers in force -- in a child, since neither
 * can be undone.
 */
#include "sandbox.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <stdarg.h>
#include <stdlib.h>
#include <sys/inotify.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include "config.h"
#include "log.h"
#include "suites.h"
#include "test.h"

static int write_file(const char *path, const char *text)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0o644);
    if (fd < 0)
        return -1;
    size_t  len = strlen(text);
    ssize_t n   = write(fd, text, len);
    return close(fd) == 0 && n == (ssize_t)len ? 0 : -1;
}

/* ---------------------------------------------------------------- filter -- */

/* struct seccomp_data as the program sees it: int nr at 0, __u32 arch at 4,
 * __u64 instruction_pointer at 8, __u64 args[6] from 16, in native order. */
typedef struct {
    unsigned char b[64];
} seccomp_data;

static seccomp_data sdata(long nr, uint32_t arch, uint64_t arg2)
{
    seccomp_data d = { 0 };
    int32_t      n = (int32_t)nr;
    memcpy(d.b, &n, sizeof(n));
    memcpy(d.b + 4, &arch, sizeof(arch));
    memcpy(d.b + 16 + 2 * 8, &arg2, sizeof(arg2));
    return d;
}

static constexpr uint32_t RET_ALLOW = 0x7fff0000u;
static constexpr uint32_t RET_EPERM = 0x00050001u;
static constexpr uint32_t BAD       = 0xdeadu; /* the program did something unexpected */

/* The four instructions the program uses, run as the kernel's interpreter
 * runs them: every load in bounds and aligned, every jump forwards and inside
 * the program. */
static uint32_t run_filter(const sandbox_insn *prog, unsigned n, const seccomp_data *d)
{
    uint32_t a  = 0;
    unsigned pc = 0;
    while (pc < n) {
        const sandbox_insn in = prog[pc];
        switch (in.code) {
        case 0x20:
            if (in.k % 4 != 0 || in.k + 4 > sizeof(d->b))
                return BAD;
            memcpy(&a, d->b + in.k, 4);
            pc++;
            break;
        case 0x15:
            pc += 1u + (a == in.k ? in.jt : in.jf);
            break;
        case 0x45:
            pc += 1u + ((a & in.k) ? in.jt : in.jf);
            break;
        case 0x06:
            return in.k;
        default:
            return BAD;
        }
    }
    return BAD;
}

static uint32_t verdict(long nr, uint64_t arg2)
{
    sandbox_insn prog[SANDBOX_FILTER_MAX];
    unsigned     n = sandbox_filter(prog, SANDBOX_FILTER_MAX);
    seccomp_data d = sdata(nr, sandbox_audit_arch(), arg2);
    return run_filter(prog, n, &d);
}

static void test_filter_jumps_stay_inside(void)
{
    sandbox_insn prog[SANDBOX_FILTER_MAX];
    unsigned     n = sandbox_filter(prog, SANDBOX_FILTER_MAX);
    if (!sandbox_audit_arch()) {
        CHECK_U64(n, 0);
        return;
    }
    CHECK(n > 0);
    for (unsigned i = 0; i < n; i++) {
        if (prog[i].code == 0x15 || prog[i].code == 0x45) {
            CHECK(i + 1u + prog[i].jt < n);
            CHECK(i + 1u + prog[i].jf < n);
        }
    }
    /* Too small a buffer is no program, not half of one. */
    CHECK_U64(sandbox_filter(prog, n - 1), 0);
}

static void test_filter_verdicts(void)
{
    if (!sandbox_audit_arch())
        return;
    const uint32_t process = sandbox_relaxed() ? RET_ALLOW : RET_EPERM;

    /* What the agent does all day. */
    CHECK_U64(verdict(SYS_read, 0), RET_ALLOW);
    CHECK_U64(verdict(SYS_openat, 0), RET_ALLOW);
    CHECK_U64(verdict(SYS_epoll_pwait, 0), RET_ALLOW);
    CHECK_U64(verdict(SYS_connect, 0), RET_ALLOW);
    CHECK_U64(verdict(SYS_accept4, 0), RET_ALLOW);
    CHECK_U64(verdict(SYS_bind, 0), RET_ALLOW); /* musl's resolver binds its UDP socket */

    CHECK_U64(verdict(SYS_execve, 0), process);
    CHECK_U64(verdict(SYS_execveat, 0), process);
    CHECK_U64(verdict(SYS_clone, 0), process);
    CHECK_U64(verdict(SYS_ptrace, 0), process);
    CHECK_U64(verdict(SYS_listen, 0), RET_EPERM);
    CHECK_U64(verdict(SYS_unshare, 0), RET_EPERM);
    CHECK_U64(verdict(SYS_setns, 0), RET_EPERM);
    CHECK_U64(verdict(SYS_io_uring_setup, 0), RET_EPERM);
    CHECK_U64(verdict(SYS_bpf, 0), RET_EPERM);
    CHECK_U64(verdict(SYS_perf_event_open, 0), RET_EPERM);
    CHECK_U64(verdict(SYS_userfaultfd, 0), RET_EPERM);
    CHECK_U64(verdict(SYS_keyctl, 0), RET_EPERM);
    CHECK_U64(verdict(SYS_process_vm_readv, 0), RET_EPERM);

    /* socket(2): the protocol decides. The kernel reads an int, so only the
     * low half of the register counts. */
    CHECK_U64(verdict(SYS_socket, 0), RET_ALLOW);
    CHECK_U64(verdict(SYS_socket, IPPROTO_TCP), RET_ALLOW);
    CHECK_U64(verdict(SYS_socket, 262), RET_EPERM);
    CHECK_U64(verdict(SYS_socket, 0xffffffff00000106ull), RET_EPERM);
    CHECK_U64(verdict(SYS_socket, 0x0000010600000000ull), RET_ALLOW);
    CHECK_U64(verdict(SYS_socketpair, 262), RET_EPERM);
    CHECK_U64(verdict(SYS_socketpair, 0), RET_ALLOW);
}

static void test_filter_foreign_conventions(void)
{
    if (!sandbox_audit_arch())
        return;
    sandbox_insn prog[SANDBOX_FILTER_MAX];
    unsigned     n = sandbox_filter(prog, SANDBOX_FILTER_MAX);

    /* Another architecture's numbering, even for a harmless call. */
    seccomp_data d = sdata(SYS_read, 0x40000003u /* AUDIT_ARCH_I386 */, 0);
    CHECK_U64(run_filter(prog, n, &d), RET_EPERM);
    d = sdata(SYS_read, 0x40000028u /* AUDIT_ARCH_ARM */, 0);
    CHECK_U64(run_filter(prog, n, &d), RET_EPERM);
    /* And our own, for the same call, is allowed: the refusals above are
     * the arch's doing. */
    d = sdata(SYS_read, sandbox_audit_arch(), 0);
    CHECK_U64(run_filter(prog, n, &d), RET_ALLOW);

#if defined(__x86_64__)
    /* The x32 ABI shares the arch value and sets a bit in the number. */
    d = sdata(SYS_read | 0x40000000, sandbox_audit_arch(), 0);
    CHECK_U64(run_filter(prog, n, &d), RET_EPERM);
#endif
}

/* ---------------------------------------------------------------- policy -- */

/* The access of the rule for path, or -1 when there is none. */
static int rule_for(const sandbox_policy *p, const char *path)
{
    for (unsigned i = 0; i < p->count; i++)
        if (strcmp(p->rules[i].path, path) == 0)
            return (int)p->rules[i].access;
    return -1;
}

static unsigned writable_rules(const sandbox_policy *p)
{
    unsigned n = 0;
    for (unsigned i = 0; i < p->count; i++)
        n += (p->rules[i].access & SANDBOX_WRITE) != 0;
    return n;
}

/* The CA file is read whichever scheme the url has; a build without TLS
 * refuses an https one. */
#if LOGAGENT_HAVE_TLS
#define ES_URL "https://es:9200"
#else
#define ES_URL "http://es:9200"
#endif

static const char AGENT_YAML[] = "input:\n"
                                 "  pods_dir: /var/log/pods\n"
                                 "checkpoint:\n"
                                 "  path: /var/lib/logagent/positions\n"
                                 "enrich:\n"
                                 "  kubernetes:\n"
                                 "    enabled: true\n"
                                 "sinks:\n"
                                 "  - name: es\n"
                                 "    type: elasticsearch\n"
                                 "    url: " ES_URL "\n"
                                 "    index: logs\n"
                                 "    ca_file: /etc/es-ca/ca.crt\n"
                                 "    username: shipper\n"
                                 "    password_file: /etc/es-auth/password\n"
                                 "  - name: otlp\n"
                                 "    type: otlp\n"
                                 "    url: http://collector:4318\n"
                                 "    header_file: /etc/es-auth/headers\n"
                                 "routes:\n"
                                 "  - { match: {}, sinks: [es, otlp] }\n";

static void test_policy_agent(void)
{
    char    err[256] = { 0 };
    config *c        = config_parse(AGENT_YAML, sizeof(AGENT_YAML) - 1, err, sizeof(err));
    CHECK(c != nullptr);
    if (!c) {
        printf("    %s\n", err);
        return;
    }
    sandbox_policy p;
    sandbox_policy_from_config(&p, c, "/etc/logagent/config.yaml", false);

    CHECK(p.landlock);
    CHECK(p.seccomp);
    CHECK(!p.overflow);
    CHECK_U64((uint64_t)rule_for(&p, "/var/log/pods"), SANDBOX_READ | SANDBOX_LIST);
    CHECK_U64((uint64_t)rule_for(&p, "/var/lib/logagent"),
              SANDBOX_READ | SANDBOX_LIST | SANDBOX_WRITE);
    /* The one place written to. */
    CHECK_U64(writable_rules(&p), 1);
    CHECK_U64((uint64_t)rule_for(&p, "/etc/logagent"), SANDBOX_READ);
    CHECK_U64((uint64_t)rule_for(&p, "/etc/es-ca"), SANDBOX_READ);
    /* Two files in one directory are one rule. */
    CHECK_U64((uint64_t)rule_for(&p, "/etc/es-auth"), SANDBOX_READ);
    CHECK_U64((uint64_t)rule_for(&p, "/var/run/secrets/kubernetes.io/serviceaccount"),
              SANDBOX_READ);
    CHECK_U64((uint64_t)rule_for(&p, "/etc/resolv.conf"), SANDBOX_READ);
    CHECK_U64((uint64_t)rule_for(&p, "/etc/hosts"), SANDBOX_READ);
    /* Never the whole of a parent such as /etc or /. */
    CHECK(rule_for(&p, "/etc") < 0);
    CHECK(rule_for(&p, "/") < 0);
    for (unsigned i = 0; i < p.count; i++)
        CHECK(p.rules[i].required == (strcmp(p.rules[i].path, "/var/lib/logagent") == 0));

    sandbox_policy_free(&p);
    config_free(c);
}

static void test_policy_control_plane(void)
{
    static const char yaml[] = "enrich:\n"
                               "  kubernetes:\n"
                               "    ca_file: /etc/apiserver/ca.crt\n"
                               "    token_file: /etc/apiserver-token/token\n"
                               "control_plane:\n"
                               "  listen: 0.0.0.0:9551\n"
                               "  token_file: /etc/logagent-cp/token\n"
                               "security:\n"
                               "  seccomp: false\n";
    char    err[256] = { 0 };
    config *c        = config_parse(yaml, sizeof(yaml) - 1, err, sizeof(err));
    CHECK(c != nullptr);
    if (!c) {
        printf("    %s\n", err);
        return;
    }
    sandbox_policy p;
    sandbox_policy_from_config(&p, c, "/etc/logagent/config.yaml", true);

    CHECK(p.landlock);
    CHECK(!p.seccomp);
    /* Nothing written, no logs read. */
    CHECK_U64(writable_rules(&p), 0);
    CHECK(rule_for(&p, "/var/log/pods") < 0);
    CHECK_U64((uint64_t)rule_for(&p, "/etc/apiserver"), SANDBOX_READ);
    CHECK_U64((uint64_t)rule_for(&p, "/etc/apiserver-token"), SANDBOX_READ);
    CHECK(rule_for(&p, "/var/run/secrets/kubernetes.io/serviceaccount") < 0);
    /* The shared secret, read again for each subscription. */
    CHECK_U64((uint64_t)rule_for(&p, "/etc/logagent-cp"), SANDBOX_READ);

    sandbox_policy_free(&p);
    config_free(c);
}

/* An agent subscribed to a control plane reads the shared secret again
 * before each subscription, and asks the apiserver nothing. */
static void test_policy_agent_of_a_control_plane(void)
{
    static const char yaml[] = "enrich:\n"
                               "  kubernetes:\n"
                               "    enabled: true\n"
                               "    source: control_plane\n"
                               "    control_plane:\n"
                               "      endpoint: cp:9551\n"
                               "      token_file: /etc/logagent-cp/token\n";
    char    err[256] = { 0 };
    config *c        = config_parse(yaml, sizeof(yaml) - 1, err, sizeof(err));
    CHECK(c != nullptr);
    if (!c) {
        printf("    %s\n", err);
        return;
    }
    sandbox_policy p;
    sandbox_policy_from_config(&p, c, "/etc/logagent/config.yaml", false);
    CHECK_U64((uint64_t)rule_for(&p, "/etc/logagent-cp"), SANDBOX_READ);
    CHECK(rule_for(&p, "/var/run/secrets/kubernetes.io/serviceaccount") < 0);
    sandbox_policy_free(&p);
    config_free(c);
}

/* Both layers are fixed for the life of the process. */
static void test_security_needs_a_restart(void)
{
    static const char on[]  = "security: { landlock: true, seccomp: true }\n";
    static const char off[] = "security: { landlock: false, seccomp: true }\n";
    char              err[256] = { 0 };
    config           *a        = config_parse(on, sizeof(on) - 1, err, sizeof(err));
    config           *b        = config_parse(off, sizeof(off) - 1, err, sizeof(err));
    CHECK(a != nullptr && b != nullptr);
    if (a && b) {
        CHECK(a->security.landlock);
        CHECK(!b->security.landlock);
        CHECK(!config_reload_ok(a, b, err, sizeof(err)));
        CHECK(strstr(err, "security.landlock") != nullptr);
    }
    config_free(a);
    config_free(b);

    static const char bad[] = "security: { landlock: maybe }\n";
    config           *c     = config_parse(bad, sizeof(bad) - 1, err, sizeof(err));
    CHECK(c == nullptr);
    config_free(c);
}

static void test_policy_merges_and_resolves(void)
{
    sandbox_policy p = { 0 };
    sandbox_policy_add(&p, "/srv/x", SANDBOX_READ, false);
    sandbox_policy_add(&p, "/srv/x", SANDBOX_WRITE, true);
    CHECK_U64(p.count, 1);
    CHECK_U64(p.rules[0].access, SANDBOX_READ | SANDBOX_WRITE);
    CHECK(p.rules[0].required);

    /* A file at the root is a rule on the file, not on everything. */
    sandbox_policy_add_file(&p, "/ca.pem");
    CHECK_U64((uint64_t)rule_for(&p, "/ca.pem"), SANDBOX_READ);
    CHECK(rule_for(&p, "/") < 0);

    /* A relative name is the working directory's. */
    char cwd[PATH_MAX], want[PATH_MAX + 8];
    CHECK(getcwd(cwd, sizeof(cwd)) != nullptr);
    snprintf(want, sizeof(want), "%s/conf", cwd);
    sandbox_policy_add_file(&p, "conf/config.yaml");
    CHECK_U64((uint64_t)rule_for(&p, want), SANDBOX_READ);

    /* An empty or absent name is no rule. */
    unsigned before = p.count;
    sandbox_policy_add_file(&p, "");
    sandbox_policy_add_file(&p, nullptr);
    CHECK_U64(p.count, before);
    sandbox_policy_free(&p);
}

/* What a reload may add under the policy the agent started with: a file to
 * write in a directory it may write to, or beneath one; a file to read where
 * it may read. Anything else needs a restart, and a reload that needs one is
 * refused rather than left to fail at the first write. */
static void test_policy_covers(void)
{
    sandbox_policy p = { 0 };
    sandbox_policy_add(&p, "/srv/out", SANDBOX_WRITE, false);
    sandbox_policy_add(&p, "/srv/secrets", SANDBOX_READ, false);

    CHECK(sandbox_policy_covers(&p, "/srv/out/a.ndjson", SANDBOX_WRITE));
    CHECK(sandbox_policy_covers(&p, "/srv/out/deeper/a.ndjson", SANDBOX_WRITE));
    CHECK(!sandbox_policy_covers(&p, "/srv/elsewhere/a.ndjson", SANDBOX_WRITE));
    /* Beside the directory, not in it; and a name it merely starts with. */
    CHECK(!sandbox_policy_covers(&p, "/srv/out.ndjson", SANDBOX_WRITE));
    CHECK(!sandbox_policy_covers(&p, "/srv/outer/a.ndjson", SANDBOX_WRITE));

    CHECK(sandbox_policy_covers(&p, "/srv/secrets/token", SANDBOX_READ));
    CHECK(!sandbox_policy_covers(&p, "/srv/secrets/token", SANDBOX_WRITE));
    CHECK(!sandbox_policy_covers(&p, "/etc/token", SANDBOX_READ));

    /* No file is nothing to cover. */
    CHECK(sandbox_policy_covers(&p, "", SANDBOX_WRITE));
    CHECK(sandbox_policy_covers(&p, nullptr, SANDBOX_READ));
    sandbox_policy_free(&p);
}

/* What a mounted Secret looks like, and a symlink out of its directory. */
static void test_policy_follows_symlinks_out(void)
{
    char root[] = "/tmp/logagent-test-sandbox-XXXXXX";
    CHECK(mkdtemp(root) != nullptr);
    char path[PATH_MAX], target[PATH_MAX];

    snprintf(path, sizeof(path), "%s/mount", root);
    CHECK(mkdir(path, 0o755) == 0);
    snprintf(path, sizeof(path), "%s/mount/..2026_12_06", root);
    CHECK(mkdir(path, 0o755) == 0);
    snprintf(path, sizeof(path), "%s/mount/..2026_12_06/token", root);
    CHECK(write_file(path, "t\n") == 0);
    snprintf(path, sizeof(path), "%s/mount/..data", root);
    CHECK(symlink("..2026_12_06", path) == 0);
    snprintf(path, sizeof(path), "%s/mount/token", root);
    CHECK(symlink("..data/token", path) == 0);

    snprintf(path, sizeof(path), "%s/share", root);
    CHECK(mkdir(path, 0o755) == 0);
    snprintf(path, sizeof(path), "%s/share/bundle.pem", root);
    CHECK(write_file(path, "pem\n") == 0);
    snprintf(path, sizeof(path), "%s/mount/bundle.pem", root);
    CHECK(symlink("../share/bundle.pem", path) == 0);

    sandbox_policy p = { 0 };
    snprintf(path, sizeof(path), "%s/mount/token", root);
    sandbox_policy_add_file(&p, path);
    /* The swap stays beneath the mount: one rule. */
    CHECK_U64(p.count, 1);
    snprintf(target, sizeof(target), "%s/mount", root);
    CHECK_U64((uint64_t)rule_for(&p, target), SANDBOX_READ);

    /* The same, named through a link in a parent, as /var/run is /run. */
    snprintf(target, sizeof(target), "%s/alias", root);
    CHECK(symlink(".", target) == 0);
    snprintf(path, sizeof(path), "%s/alias/mount/token", root);
    sandbox_policy_add_file(&p, path);
    CHECK_U64(p.count, 2);
    snprintf(target, sizeof(target), "%s/alias/mount", root);
    CHECK_U64((uint64_t)rule_for(&p, target), SANDBOX_READ);

    snprintf(path, sizeof(path), "%s/mount/bundle.pem", root);
    sandbox_policy_add_file(&p, path);
    CHECK_U64(p.count, 3);
    char real_root[PATH_MAX];
    CHECK(realpath(root, real_root) != nullptr);
    snprintf(target, sizeof(target), "%s/share", real_root);
    CHECK_U64((uint64_t)rule_for(&p, target), SANDBOX_READ);
    sandbox_policy_free(&p);

    char cmd[PATH_MAX + 16];
    snprintf(cmd, sizeof(cmd), "rm -rf %s", root);
    CHECK(system(cmd) == 0);
}

/* A name outside a mounted Secret that is a symlink into it -- a CA bundle
 * where a TLS library looks, leading to the Secret's ca.crt. Where it leads
 * resolves into the writer's timestamped directory, and the rule was put on
 * that: the next update removed it, and the file was refused from then on,
 * TLS to the sink with it, until a restart. The rule is on the mount; and a
 * reload asking whether the file is covered still hears yes after the
 * update. */
static void test_policy_follows_symlinks_into_a_mount(void)
{
    char root[] = "/tmp/logagent-test-sandbox-XXXXXX";
    CHECK(mkdtemp(root) != nullptr);
    char real_root[PATH_MAX];
    CHECK(realpath(root, real_root) != nullptr);
    char path[PATH_MAX], target[PATH_MAX], link[PATH_MAX];

    snprintf(path, sizeof(path), "mkdir -p %s/mount/..v1 %s/certs", root, root);
    CHECK(system(path) == 0);
    snprintf(path, sizeof(path), "%s/mount/..v1/ca.crt", root);
    CHECK(write_file(path, "one\n") == 0);
    snprintf(path, sizeof(path), "%s/mount/..data", root);
    CHECK(symlink("..v1", path) == 0);
    snprintf(path, sizeof(path), "%s/mount/ca.crt", root);
    CHECK(symlink("..data/ca.crt", path) == 0);
    snprintf(link, sizeof(link), "%s/certs/es-ca.pem", root);
    snprintf(target, sizeof(target), "%s/mount/ca.crt", real_root);
    CHECK(symlink(target, link) == 0);

    sandbox_policy p = { 0 };
    sandbox_policy_add_file(&p, link);
    snprintf(target, sizeof(target), "%s/mount", real_root);
    CHECK_U64((uint64_t)rule_for(&p, target), SANDBOX_READ);
    snprintf(target, sizeof(target), "%s/mount/..v1", real_root);
    CHECK(rule_for(&p, target) < 0);

    /* The update: a new directory, the link swapped, the old one gone. */
    snprintf(path, sizeof(path), "mkdir -p %s/mount/..v2", root);
    CHECK(system(path) == 0);
    snprintf(path, sizeof(path), "%s/mount/..v2/ca.crt", root);
    CHECK(write_file(path, "two\n") == 0);
    snprintf(path, sizeof(path), "%s/mount/..data", root);
    CHECK(unlink(path) == 0);
    CHECK(symlink("..v2", path) == 0);
    snprintf(path, sizeof(path), "rm -rf %s/mount/..v1", root);
    CHECK(system(path) == 0);
    CHECK(sandbox_policy_covers(&p, link, SANDBOX_READ));
    sandbox_policy_free(&p);

    /* A name at the root that leads elsewhere: a rule where it leads, as
     * well as on the name. Made only where the root can be written to. */
    char at_root[64];
    snprintf(at_root, sizeof(at_root), "/logagent-test-sandbox-%d.pem", (int)getpid());
    snprintf(target, sizeof(target), "%s/mount/ca.crt", real_root);
    if (symlink(target, at_root) == 0) {
        sandbox_policy_add_file(&p, at_root);
        snprintf(target, sizeof(target), "%s/mount", real_root);
        CHECK_U64((uint64_t)rule_for(&p, target), SANDBOX_READ);
        CHECK_U64((uint64_t)rule_for(&p, at_root), SANDBOX_READ);
        CHECK(unlink(at_root) == 0);
        sandbox_policy_free(&p);
    }

    snprintf(path, sizeof(path), "rm -rf %s", root);
    CHECK(system(path) == 0);
}

/* An item with a path of its own in a Secret: kubelet names es/password
 * through es -> ..data/es, and every update replaces what that leads to. A
 * rule on es is a rule on the directory of the moment, gone at the next
 * update; the rule is on the mount. */
static void test_policy_on_the_mount_for_a_nested_item(void)
{
    char root[] = "/tmp/logagent-test-sandbox-XXXXXX";
    CHECK(mkdtemp(root) != nullptr);
    char path[PATH_MAX], target[PATH_MAX], got[PATH_MAX];

    snprintf(path, sizeof(path), "%s/mount/..2026_12_06/es/sub", root);
    char cmd[PATH_MAX + 16];
    snprintf(cmd, sizeof(cmd), "mkdir -p %s", path);
    CHECK(system(cmd) == 0);
    snprintf(path, sizeof(path), "%s/mount/..2026_12_06/es/password", root);
    CHECK(write_file(path, "p\n") == 0);
    snprintf(path, sizeof(path), "%s/mount/..2026_12_06/es/sub/key", root);
    CHECK(write_file(path, "k\n") == 0);
    snprintf(path, sizeof(path), "%s/mount/..data", root);
    CHECK(symlink("..2026_12_06", path) == 0);
    snprintf(path, sizeof(path), "%s/mount/es", root);
    CHECK(symlink("..data/es", path) == 0);

    snprintf(target, sizeof(target), "%s/mount", root);
    snprintf(path, sizeof(path), "%s/mount/es/password", root);
    CHECK(sandbox_lasting_dir(path, got));
    CHECK_STR(got, target);
    snprintf(path, sizeof(path), "%s/mount/es/sub/key", root);
    CHECK(sandbox_lasting_dir(path, got));
    CHECK_STR(got, target);

    sandbox_policy p = { 0 };
    snprintf(path, sizeof(path), "%s/mount/es/password", root);
    sandbox_policy_add_file(&p, path);
    snprintf(path, sizeof(path), "%s/mount/es/sub/key", root);
    sandbox_policy_add_file(&p, path);
    CHECK_U64(p.count, 1);
    CHECK_U64((uint64_t)rule_for(&p, target), SANDBOX_READ);
    CHECK(!p.overflow);
    sandbox_policy_free(&p);

    /* A file named in the mount itself, and links that are not the
     * writer's -- a way up, an alias -- are taken as they are. */
    snprintf(path, sizeof(path), "%s/mount/token", root);
    CHECK(sandbox_lasting_dir(path, got));
    CHECK_STR(got, target);
    snprintf(path, sizeof(path), "%s/alias", root);
    CHECK(symlink(".", path) == 0);
    snprintf(path, sizeof(path), "%s/alias/mount/es/password", root);
    snprintf(target, sizeof(target), "%s/alias/mount", root);
    CHECK(sandbox_lasting_dir(path, got));
    CHECK_STR(got, target);
    snprintf(path, sizeof(path), "%s/up", root);
    CHECK(symlink("..", path) == 0);
    const char *base = strrchr(root, '/') + 1;
    snprintf(path, sizeof(path), "%s/up/%s/mount/es/password", root, base);
    snprintf(target, sizeof(target), "%s/up/%s/mount", root, base);
    CHECK(sandbox_lasting_dir(path, got));
    CHECK_STR(got, target);

    snprintf(cmd, sizeof(cmd), "rm -rf %s", root);
    CHECK(system(cmd) == 0);
}

/* ---------------------------------------------------------------- in force -- */

/* What the child found wrong, one line each, read by the parent, and then
 * CHILD_DONE to say it got to the end. */
static int g_report = -1;

#define CHILD_DONE "-- done --"

[[gnu::format(printf, 1, 2)]] static void wrong(const char *fmt, ...)
{
    char    line[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(line, sizeof(line) - 1, fmt, ap);
    va_end(ap);
    if (n < 0)
        return;
    if ((size_t)n > sizeof(line) - 2)
        n = (int)sizeof(line) - 2;
    line[n++] = '\n';
    (void)!write(g_report, line, (size_t)n);
}

/* That a call failed, and with the errno a layer gives it. */
#define REFUSED(call, want)                                                                \
    do {                                                                                   \
        errno = 0;                                                                         \
        long rc_ = (long)(call);                                                           \
        if (rc_ >= 0)                                                                      \
            wrong("%s succeeded", #call);                                                  \
        else if (errno != (want))                                                          \
            wrong("%s: %s, want %s", #call, strerror(errno), strerror(want));              \
    } while (0)

#define ALLOWED(call)                                                                      \
    do {                                                                                   \
        errno    = 0;                                                                      \
        long rc_ = (long)(call);                                                           \
        if (rc_ < 0)                                                                       \
            wrong("%s: %s", #call, strerror(errno));                                       \
    } while (0)

/* ALLOWED for a call that returns a descriptor, which is closed again. */
#define ALLOWED_FD(call)                                                                   \
    do {                                                                                   \
        errno   = 0;                                                                       \
        int fd_ = (call);                                                                  \
        if (fd_ < 0)                                                                       \
            wrong("%s: %s", #call, strerror(errno));                                       \
        else                                                                               \
            close(fd_);                                                                    \
    } while (0)

static void in_child(const char *root, int held)
{
    char ro[PATH_MAX], rw[PATH_MAX], out[PATH_MAX], p[PATH_MAX + 32];
    snprintf(ro, sizeof(ro), "%s/ro", root);
    snprintf(rw, sizeof(rw), "%s/rw", root);
    snprintf(out, sizeof(out), "%s/out", root);

    sandbox_policy pol = { .landlock = true, .seccomp = true };
    sandbox_policy_add(&pol, ro, SANDBOX_READ | SANDBOX_LIST, true);
    sandbox_policy_add(&pol, rw, SANDBOX_READ | SANDBOX_LIST | SANDBOX_WRITE, true);
    snprintf(p, sizeof(p), "%s/missing", root);
    sandbox_policy_add(&pol, p, SANDBOX_READ, false); /* skipped, not fatal */

    sandbox_result r;
    char           err[256] = { 0 };
    if (!sandbox_apply(&pol, &r, err, sizeof(err))) {
        wrong("apply: %s", err);
        return;
    }
    /* What a reload is held to: the rule for the path that was missing was
     * never made, so a file there is not covered -- whatever the names say. */
    char missing_file[PATH_MAX + 48];
    snprintf(missing_file, sizeof(missing_file), "%s/missing/config.yaml", root);
    char ro_file[PATH_MAX + 48];
    snprintf(ro_file, sizeof(ro_file), "%s/ro/config.yaml", root);
    if (r.landlock_abi > 0 && sandbox_policy_covers(&pol, missing_file, SANDBOX_READ))
        wrong("a rule made for nothing covers %s", missing_file);
    if (!sandbox_policy_covers(&pol, ro_file, SANDBOX_READ))
        wrong("the rule for %s/ro does not cover a file in it", root);
    sandbox_policy_free(&pol);
    char what[48];
    sandbox_describe(&r, what, sizeof(what));
    printf("    in force: %s%s\n", what, sandbox_relaxed() ? " (relaxed: sanitizer build)" : "");
    fflush(stdout);

    /* Open before: still readable, whatever the rules say. */
    char b[8];
    ALLOWED(pread(held, b, sizeof(b), 0));

    if (r.landlock_abi > 0) {
        char q[PATH_MAX + 32];
        snprintf(p, sizeof(p), "%s/file", ro);
        ALLOWED_FD(open(p, O_RDONLY | O_CLOEXEC));
        ALLOWED_FD(open(ro, O_RDONLY | O_DIRECTORY | O_CLOEXEC));
        REFUSED(open(p, O_WRONLY | O_CLOEXEC), EACCES);
        snprintf(p, sizeof(p), "%s/new", ro);
        REFUSED(open(p, O_WRONLY | O_CREAT | O_CLOEXEC, 0o600), EACCES);

        /* The checkpoint's dance: a temporary, written, renamed over, and the
         * directory opened to be synced. */
        snprintf(p, sizeof(p), "%s/positions.tmp", rw);
        snprintf(q, sizeof(q), "%s/positions", rw);
        int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0o600);
        if (fd < 0)
            wrong("create %s: %s", p, strerror(errno));
        else if (write(fd, "x\n", 2) != 2 || close(fd) != 0)
            wrong("write %s: %s", p, strerror(errno));
        ALLOWED(rename(p, q));
        ALLOWED_FD(open(q, O_WRONLY | O_TRUNC | O_CLOEXEC));
        ALLOWED_FD(open(rw, O_RDONLY | O_DIRECTORY | O_CLOEXEC));
        ALLOWED(unlink(q));
        snprintf(p, sizeof(p), "%s/dir", rw);
        REFUSED(mkdir(p, 0o700), EACCES);
        snprintf(p, sizeof(p), "%s/link", rw);
        REFUSED(symlink("file", p), EACCES);

        /* The watcher: directories watched, and a file it holds watched by
         * way of its descriptor. */
        int ifd = inotify_init1(IN_CLOEXEC);
        ALLOWED(inotify_add_watch(ifd, ro, IN_CREATE));
        snprintf(p, sizeof(p), "%s/file", ro);
        int lfd = open(p, O_RDONLY | O_CLOEXEC);
        snprintf(q, sizeof(q), "/proc/self/fd/%d", lfd);
        ALLOWED(inotify_add_watch(ifd, q, IN_MODIFY));
        close(lfd);
        close(ifd);

        snprintf(p, sizeof(p), "%s/file", out);
        if (sandbox_relaxed())
            ALLOWED_FD(open(p, O_RDONLY | O_CLOEXEC));
        else
            REFUSED(open(p, O_RDONLY | O_CLOEXEC), EACCES);
        REFUSED(open(p, O_WRONLY | O_CLOEXEC), EACCES);
        if (!sandbox_relaxed())
            REFUSED(open("/proc/self/status", O_RDONLY | O_CLOEXEC), EACCES);
    }

    if (r.landlock_abi >= 4) {
        int                s  = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        struct sockaddr_in sa = { .sin_family = AF_INET, .sin_addr = { htonl(INADDR_LOOPBACK) } };
        REFUSED(bind(s, (struct sockaddr *)&sa, sizeof(sa)), EACCES);
        close(s);
    }

    if (r.seccomp) {
        int s = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (s < 0)
            wrong("an ordinary TCP socket: %s", strerror(errno));
        REFUSED(listen(s, 1), EPERM);
        close(s);
        REFUSED(socket(AF_INET, SOCK_STREAM, 262 /* IPPROTO_MPTCP */), EPERM);
        REFUSED(syscall(SYS_unshare, 0x10000000 /* CLONE_NEWUSER */), EPERM);
        REFUSED(syscall(SYS_io_uring_setup, 8, nullptr), EPERM);
        if (!sandbox_relaxed()) {
            char *const argv[] = { (char *)"true", nullptr };
            REFUSED(execve("/bin/true", argv, argv + 1), EPERM);
            pid_t pid = fork();
            if (pid == 0)
                _exit(0);
            if (pid > 0) {
                (void)waitpid(pid, nullptr, 0);
                wrong("fork() succeeded");
            } else if (errno != EPERM) {
                wrong("fork(): %s, want %s", strerror(errno), strerror(EPERM));
            }
        }
    }
}

static void test_in_force(void)
{
    char root[] = "/tmp/logagent-test-sandbox-XXXXXX";
    CHECK(mkdtemp(root) != nullptr);
    char p[PATH_MAX + 16];
    for (const char *d = "ro\0rw\0out\0"; *d; d += strlen(d) + 1) {
        snprintf(p, sizeof(p), "%s/%s", root, d);
        CHECK(mkdir(p, 0o755) == 0);
        snprintf(p, sizeof(p), "%s/%s/file", root, d);
        CHECK(write_file(p, "content\n") == 0);
    }
    snprintf(p, sizeof(p), "%s/out/file", root);
    int held = open(p, O_RDONLY | O_CLOEXEC);
    CHECK(held >= 0);

    int pipefd[2];
    CHECK(pipe(pipefd) == 0);
    fflush(stdout);
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        close(pipefd[0]);
        g_report = pipefd[1];
        log_set_level(LOG_ERROR);
        in_child(root, held);
        (void)!write(g_report, CHILD_DONE "\n", sizeof(CHILD_DONE));
        _exit(0);
    }
    close(pipefd[1]);
    close(held);

    char    said[8192];
    size_t  have = 0;
    ssize_t n;
    while (have < sizeof(said) - 1 &&
           (n = read(pipefd[0], said + have, sizeof(said) - 1 - have)) > 0)
        have += (size_t)n;
    said[have] = '\0';
    close(pipefd[0]);
    /* Whether the child got through is CHILD_DONE, not its exit status: a
     * tool it runs under may exit it with a status of its own -- valgrind
     * does, for the parent's heap and descriptors that it inherited and that
     * _exit leaves as they are. A signal is a crash whatever ran it. */
    int status = 0;
    CHECK(waitpid(pid, &status, 0) == pid);
    CHECK(WIFEXITED(status));

    bool done = false;
    for (char *line = said, *nl; *line; line = nl + 1) {
        nl = strchr(line, '\n');
        if (!nl)
            break;
        *nl = '\0';
        if (strcmp(line, CHILD_DONE) == 0)
            done = true;
        else
            test_failf(__FILE__, __LINE__, "in the sandbox: %s", line);
    }
    CHECK(done);

    snprintf(p, sizeof(p), "rm -rf %s", root);
    CHECK(system(p) == 0);
}

void suite_sandbox(void)
{
    test_run("filter_jumps_stay_inside", test_filter_jumps_stay_inside);
    test_run("filter_verdicts", test_filter_verdicts);
    test_run("filter_foreign_conventions", test_filter_foreign_conventions);
    test_run("policy_agent", test_policy_agent);
    test_run("policy_control_plane", test_policy_control_plane);
    test_run("policy_agent_of_a_control_plane", test_policy_agent_of_a_control_plane);
    test_run("security_needs_a_restart", test_security_needs_a_restart);
    test_run("policy_merges_and_resolves", test_policy_merges_and_resolves);
    test_run("policy_follows_symlinks_out", test_policy_follows_symlinks_out);
    test_run("policy_follows_symlinks_into_a_mount", test_policy_follows_symlinks_into_a_mount);
    test_run("policy_on_the_mount_for_a_nested_item", test_policy_on_the_mount_for_a_nested_item);
    test_run("policy_covers", test_policy_covers);
    test_run("in_force", test_in_force);
}
