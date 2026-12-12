#include "sandbox.h"

#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#if defined(__linux__)
#include <fcntl.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#endif

#include "log.h"
#include "util.h"

/* What the kubelet mounts into every pod that has a service account: the
 * apiserver clients fall back to it when the configuration names no file. */
#define SA_DIR "/var/run/secrets/kubernetes.io/serviceaccount"

/* A sanitizer's reports read /proc/self/maps and start llvm-symbolizer, which
 * inherits the Landlock domain and reads the binary; LeakSanitizer stops the
 * world with clone and ptrace. None of that is the agent's own doing, so a
 * sanitizer build keeps the write rules exact and leaves the rest open. */
#if defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(leak_sanitizer) || \
    __has_feature(thread_sanitizer) || __has_feature(memory_sanitizer)
#define SANDBOX_RELAXED 1
#endif
#endif
#if !defined(SANDBOX_RELAXED) && (defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__))
#define SANDBOX_RELAXED 1
#endif
#ifndef SANDBOX_RELAXED
#define SANDBOX_RELAXED 0
#endif

bool sandbox_relaxed(void)
{
    return SANDBOX_RELAXED;
}

/* ---------------------------------------------------------------- policy -- */

/* path made absolute against the working directory. False if it does not
 * fit. */
static bool absolute(const char *path, char out[PATH_MAX])
{
    if (path[0] == '/')
        return str_copy(out, PATH_MAX, path) < PATH_MAX;
    char cwd[PATH_MAX];
    if (!getcwd(cwd, sizeof(cwd)))
        return false;
    int n = snprintf(out, PATH_MAX, "%s/%s", strcmp(cwd, "/") == 0 ? "" : cwd, path);
    return n > 0 && n < PATH_MAX;
}

/* The directory an absolute path is named in: "/" for a name at the root. */
static void parent_of(const char *abs, char out[PATH_MAX])
{
    str_copy(out, PATH_MAX, abs);
    size_t n = strlen(out);
    while (n > 1 && out[n - 1] == '/')
        out[--n] = '\0';
    char *slash = strrchr(out, '/');
    if (!slash || slash == out)
        str_copy(out, PATH_MAX, "/");
    else
        *slash = '\0';
}

/* Whether `path` is `dir` or lies beneath it. */
static bool beneath(const char *path, const char *dir)
{
    size_t n = strlen(dir);
    if (strncmp(path, dir, n) != 0)
        return false;
    return path[n] == '\0' || path[n] == '/' || (n == 1 && dir[0] == '/');
}

void sandbox_policy_add(sandbox_policy *p, const char *path, uint32_t access, bool required)
{
    if (!path || !*path)
        return;
    char abs[PATH_MAX];
    if (!absolute(path, abs)) {
        p->overflow = true;
        return;
    }
    for (unsigned i = 0; i < p->count; i++) {
        if (strcmp(p->rules[i].path, abs) == 0) {
            p->rules[i].access |= access;
            p->rules[i].required = p->rules[i].required || required;
            return;
        }
    }
    char *copy = p->count < SANDBOX_MAX_RULES ? strdup(abs) : nullptr;
    if (!copy) {
        p->overflow = true;
        return;
    }
    p->rules[p->count++] = (sandbox_rule){ .path = copy, .access = access, .required = required };
}

/* Whether a symlink's text names one of the names kubelet's atomic writer
 * keeps beside a Secret's or ConfigMap's items: "..data", or the timestamped
 * directory it leads to. Not "..", which is a way up. */
static bool kubelet_link(const char *text)
{
    return text[0] == '.' && text[1] == '.' && text[2] != '\0' && text[2] != '/';
}

bool sandbox_lasting_dir(const char *file, char out[PATH_MAX])
{
    char abs[PATH_MAX];
    if (!file || !*file || !absolute(file, abs))
        return false;
    parent_of(abs, out);
    /* From the root down, the first directory that is one of the writer's
     * links: an item with a path of its own, es/password, is named through
     * es -> ..data/es, and what that leads to is replaced on every update.
     * The directory the link is in is the mount, which stays. */
    char prefix[PATH_MAX];
    for (size_t i = 1; out[i - 1] != '\0'; i++) {
        if (out[i] != '/' && out[i] != '\0')
            continue;
        memcpy(prefix, out, i);
        prefix[i] = '\0';
        struct stat st;
        if (lstat(prefix, &st) != 0 || !S_ISLNK(st.st_mode))
            continue;
        char    text[PATH_MAX];
        ssize_t n = readlink(prefix, text, sizeof(text) - 1);
        if (n <= 0)
            continue;
        text[n] = '\0';
        if (kubelet_link(text)) {
            parent_of(prefix, out);
            break;
        }
    }
    return true;
}

/* The directory a resolved name lasts in. Kubelet's atomic writer keeps a
 * Secret's or ConfigMap's items in a timestamped directory, `..2026_12_06_...`,
 * and replaces it on every update; a resolved name goes through that one and
 * never through the links. The mount it is in is what stays. */
static void lasting_real_dir(const char *real, char out[PATH_MAX])
{
    parent_of(real, out);
    for (char *c = out; (c = strstr(c, "/..")) != nullptr; c++) {
        if (kubelet_link(c + 1)) {
            if (c == out)
                str_copy(out, PATH_MAX, "/");
            else
                *c = '\0';
            break;
        }
    }
}

/* Read access to `file` by way of its directory -- or to the file alone when
 * that directory is the root, which would otherwise grant everything. */
static void add_read_via(sandbox_policy *p, const char *file, const char *dir)
{
    sandbox_policy_add(p, strcmp(dir, "/") == 0 ? file : dir, SANDBOX_READ, false);
}

void sandbox_policy_add_file(sandbox_policy *p, const char *file)
{
    if (!file || !*file)
        return;
    char abs[PATH_MAX], dir[PATH_MAX];
    if (!absolute(file, abs) || !sandbox_lasting_dir(abs, dir)) {
        p->overflow = true;
        return;
    }
    add_read_via(p, abs, dir);

    /* Where the name leads now, when that is outside the directory: a CA
     * bundle that is a symlink into /usr/share, say, or into a mounted
     * Secret -- whose rule is on the mount, not on the directory of the
     * moment that the next update removes. A Secret's own swap stays beneath
     * its mount and needs nothing more. A name at the root has a rule on
     * itself alone, which Landlock takes to the inode it leads to at
     * startup: where it leads needs its own. */
    char real[PATH_MAX], real_dir[PATH_MAX], dir_real[PATH_MAX];
    if (!realpath(abs, real))
        return;
    lasting_real_dir(real, real_dir);
    /* Compared resolved, since the directory's own name may go through a
     * link: /var/run is /run. */
    if (strcmp(dir, "/") == 0 || !beneath(real_dir, realpath(dir, dir_real) ? dir_real : dir))
        add_read_via(p, real, real_dir);
}

/* What the apiserver clients read again at run time: the trust anchors on
 * every connection, the projected token whenever it may have rotated. */
static void add_apiserver_files(sandbox_policy *p, const enrich_config *e)
{
    if (!e->plaintext)
        sandbox_policy_add_file(p, e->ca_file ? e->ca_file : SA_DIR "/ca.crt");
    sandbox_policy_add_file(p, e->token_file ? e->token_file : SA_DIR "/token");
}

/* The resolver's files, read again on lookups: musl reads resolv.conf and
 * hosts on every one, glibc when they have changed, and glibc also reads the
 * NSS and address-sorting configuration. Rules on the files themselves,
 * since their directory is the whole of /etc. */
static const char *const RESOLVER_FILES[] = {
    "/etc/resolv.conf", "/etc/hosts",    "/etc/services",
    "/etc/nsswitch.conf", "/etc/host.conf", "/etc/gai.conf",
};

void sandbox_policy_from_config(sandbox_policy *p, const config *c, const char *config_path,
                                bool control_plane)
{
    *p = (sandbox_policy){ .landlock = c->security.landlock, .seccomp = c->security.seccomp };

    /* Reloads read the file again, and a ConfigMap replaces it by a swap. */
    sandbox_policy_add_file(p, config_path);
    for (size_t i = 0; i < _Countof(RESOLVER_FILES); i++)
        sandbox_policy_add(p, RESOLVER_FILES[i], SANDBOX_READ, false);

    if (control_plane) {
        /* The pod watch, the LogConfig watch and both ConfigMap stores. It
         * writes nothing locally: what it keeps, it keeps in the apiserver.
         * And the shared secret, read again for each subscription. */
        add_apiserver_files(p, &c->enrich);
        sandbox_policy_add_file(p, c->control_plane.token_file);
        return;
    }

    /* Every log file is opened from here, the checkpoint's GC lists it, and
     * the watcher adopts files as they appear. */
    sandbox_policy_add(p, c->input.pods_dir, SANDBOX_READ | SANDBOX_LIST, false);

    /* The position file and the documents remembered beside it are written
     * to a temporary and renamed over, and the directory is opened to be
     * fsync'd. It exists: the agent does not start without it
     * (checkpoint_dir_usable). */
    if (c->checkpoint.path && *c->checkpoint.path) {
        char abs[PATH_MAX], dir[PATH_MAX];
        if (absolute(c->checkpoint.path, abs)) {
            parent_of(abs, dir);
            sandbox_policy_add(p, dir, SANDBOX_READ | SANDBOX_LIST | SANDBOX_WRITE, true);
        } else {
            p->overflow = true;
        }
    }

    /* The apiserver's pod watch -- or the control plane's subscription,
     * whose shared secret is read again before each one. */
    if (c->enrich.kubernetes && c->enrich.source == POD_SOURCE_APISERVER)
        add_apiserver_files(p, &c->enrich);
    if (c->enrich.kubernetes && c->enrich.source == POD_SOURCE_CONTROL_PLANE)
        sandbox_policy_add_file(p, c->enrich.control_plane.token_file);

    /* Trust anchors are loaded for each connection, credentials and headers
     * re-read so that a rotated Secret is picked up. A stdout sink's file was
     * opened when the sink was made and needs no rule. */
    for (uint32_t i = 0; i < c->sink_count; i++) {
        const sink_config *s = &c->sinks[i];
        sandbox_policy_add_file(p, s->ca_file);
        sandbox_policy_add_file(p, s->password_file);
        sandbox_policy_add_file(p, s->api_key_file);
        sandbox_policy_add_file(p, s->header_file);
    }
}

void sandbox_policy_free(sandbox_policy *p)
{
    for (unsigned i = 0; i < p->count; i++)
        free(p->rules[i].path);
    p->count = 0;
}

bool sandbox_policy_covers(const sandbox_policy *p, const char *file, uint32_t access)
{
    if (!file || !*file)
        return true;
    sandbox_policy want = { 0 };
    if (access & SANDBOX_WRITE) {
        char abs[PATH_MAX], dir[PATH_MAX];
        if (!absolute(file, abs))
            return false;
        parent_of(abs, dir);
        sandbox_policy_add(&want, dir, access, false);
    } else {
        sandbox_policy_add_file(&want, file);
    }
    bool ok = !want.overflow;
    for (unsigned i = 0; ok && i < want.count; i++) {
        bool covered = false;
        for (unsigned k = 0; k < p->count && !covered; k++)
            covered = !p->rules[k].absent &&
                      (p->rules[k].access & want.rules[i].access) == want.rules[i].access &&
                      beneath(want.rules[i].path, p->rules[k].path);
        ok = covered;
    }
    sandbox_policy_free(&want);
    return ok;
}

/* ---------------------------------------------------------------- filter -- */

#if defined(__linux__) && defined(__x86_64__)
#define SANDBOX_AUDIT_ARCH 0xC000003Eu /* AUDIT_ARCH_X86_64 */
#define SANDBOX_DENY_X32   1
#elif defined(__linux__) && defined(__aarch64__)
#define SANDBOX_AUDIT_ARCH 0xC00000B7u /* AUDIT_ARCH_AARCH64 */
#define SANDBOX_DENY_X32   0
#else
#define SANDBOX_AUDIT_ARCH 0u
#define SANDBOX_DENY_X32   0
#endif

uint32_t sandbox_audit_arch(void)
{
    return SANDBOX_AUDIT_ARCH;
}

#if SANDBOX_AUDIT_ARCH
/* Classic BPF, from linux/filter.h and linux/seccomp.h: stable kernel ABI,
 * spelled out because the release sysroots carry no kernel headers. */
static constexpr uint16_t BPF_LD_W_ABS  = 0x20; /* BPF_LD | BPF_W | BPF_ABS */
static constexpr uint16_t BPF_JEQ_K     = 0x15; /* BPF_JMP | BPF_JEQ | BPF_K */
static constexpr uint16_t BPF_JSET_K    = 0x45; /* BPF_JMP | BPF_JSET | BPF_K */
static constexpr uint16_t BPF_RET_K     = 0x06; /* BPF_RET | BPF_K */
static constexpr uint32_t RET_ALLOW     = 0x7fff0000u; /* SECCOMP_RET_ALLOW */
static constexpr uint32_t RET_EPERM     = 0x00050000u | 1u; /* SECCOMP_RET_ERRNO | EPERM */
static constexpr uint32_t X32_BIT       = 0x40000000u; /* __X32_SYSCALL_BIT */
static constexpr uint32_t IPPROTO_MPTCP_ = 262u;

/* struct seccomp_data: int nr; __u32 arch; __u64 instruction_pointer;
 * __u64 args[6]. The protocol, socket's third argument, is an int: the low
 * half of args[2]. */
static constexpr uint32_t OFF_NR   = 0u;
static constexpr uint32_t OFF_ARCH = 4u;
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
static constexpr uint32_t OFF_ARG2_LOW = 16u + 2u * 8u + 4u;
#else
static constexpr uint32_t OFF_ARG2_LOW = 16u + 2u * 8u;
#endif

/* What the agent never calls once it runs. Each is either a way to run other
 * code -- a program, a process, a thread, a namespace with capabilities of its
 * own -- or a way to reach something it has no business with, or a kernel
 * interface with a history of exploits and no use here. */
static const uint32_t DENIED[] = {
#if !SANDBOX_RELAXED
    SYS_execve,
    SYS_execveat,
#ifdef SYS_fork
    SYS_fork,
#endif
#ifdef SYS_vfork
    SYS_vfork,
#endif
    SYS_clone,
#ifdef SYS_clone3
    SYS_clone3,
#endif
    SYS_ptrace,
#endif
    SYS_process_vm_readv,
    SYS_process_vm_writev,
    SYS_unshare,
    SYS_setns,
    /* Every listener is bound and listening before; listen() on an unbound
     * socket would bind it to a port of the kernel's choosing, which the
     * Landlock bind rule does not see. */
    SYS_listen,
    /* IORING_OP_SOCKET and friends act without a system call seccomp sees. */
    SYS_io_uring_setup,
    SYS_bpf,
    /* The instruction counter is opened before. */
    SYS_perf_event_open,
    SYS_userfaultfd,
    SYS_add_key,
    SYS_request_key,
    SYS_keyctl,
};
#endif

/* The program:
 *   - a call made through another architecture's convention (i386 int 0x80 on
 *     amd64, AArch32 on arm64; on amd64 the whole x32 ABI) fails: its numbers
 *     are not ours, so nothing below could judge it, and the agent never makes
 *     one;
 *   - a call in DENIED fails;
 *   - socket and socketpair fail for IPPROTO_MPTCP, which Landlock's TCP rules
 *     do not cover;
 *   - everything else is allowed.
 * Every refusal is EPERM. */
unsigned sandbox_filter(sandbox_insn *out, unsigned cap)
{
#if SANDBOX_AUDIT_ARCH
    const unsigned ndeny = (unsigned)_Countof(DENIED);
    const unsigned base  = 3u + (SANDBOX_DENY_X32 ? 1u : 0u);
    const unsigned sock  = base + ndeny; /* socket, socketpair */
    const unsigned proto = sock + 3u;    /* after the allow */
    const unsigned deny  = proto + 3u;
    const unsigned len   = deny + 1u;
    if (len > cap || deny > 255u)
        return 0;

#define JUMP(at, to) (uint8_t)((to) - (at) - 1u)
    unsigned i = 0;
    out[i++] = (sandbox_insn){ BPF_LD_W_ABS, 0, 0, OFF_ARCH };
    out[i]   = (sandbox_insn){ BPF_JEQ_K, 0, JUMP(i, deny), SANDBOX_AUDIT_ARCH };
    i++;
    out[i++] = (sandbox_insn){ BPF_LD_W_ABS, 0, 0, OFF_NR };
    if (SANDBOX_DENY_X32) {
        out[i] = (sandbox_insn){ BPF_JSET_K, JUMP(i, deny), 0, X32_BIT };
        i++;
    }
    for (unsigned d = 0; d < ndeny; d++, i++)
        out[i] = (sandbox_insn){ BPF_JEQ_K, JUMP(i, deny), 0, DENIED[d] };
    out[i] = (sandbox_insn){ BPF_JEQ_K, JUMP(i, proto), 0, SYS_socket };
    i++;
    out[i] = (sandbox_insn){ BPF_JEQ_K, JUMP(i, proto), 0, SYS_socketpair };
    i++;
    out[i++] = (sandbox_insn){ BPF_RET_K, 0, 0, RET_ALLOW };
    out[i++] = (sandbox_insn){ BPF_LD_W_ABS, 0, 0, OFF_ARG2_LOW };
    out[i]   = (sandbox_insn){ BPF_JEQ_K, JUMP(i, deny), 0, IPPROTO_MPTCP_ };
    i++;
    out[i++] = (sandbox_insn){ BPF_RET_K, 0, 0, RET_ALLOW };
    out[i++] = (sandbox_insn){ BPF_RET_K, 0, 0, RET_EPERM };
#undef JUMP
    return i;
#else
    (void)out;
    (void)cap;
    return 0;
#endif
}

/* ----------------------------------------------------------------- apply -- */

void sandbox_describe(const sandbox_result *r, char *out, size_t cap)
{
    if (r->landlock_abi > 0 && r->seccomp)
        snprintf(out, cap, "landlock:v%d+seccomp", r->landlock_abi);
    else if (r->landlock_abi > 0)
        snprintf(out, cap, "landlock:v%d", r->landlock_abi);
    else if (r->seccomp)
        snprintf(out, cap, "seccomp");
    else
        snprintf(out, cap, "off");
}

#if defined(__linux__)

/* linux/landlock.h, for the same reason as the filter's constants. */
#ifndef SYS_landlock_create_ruleset
#define SYS_landlock_create_ruleset 444
#endif
#ifndef SYS_landlock_add_rule
#define SYS_landlock_add_rule 445
#endif
#ifndef SYS_landlock_restrict_self
#define SYS_landlock_restrict_self 446
#endif

static constexpr uint32_t LL_CREATE_RULESET_VERSION = 1u << 0;
static constexpr uint32_t LL_CREATE_RULESET_ERRATA  = 1u << 1;
static constexpr int      LL_RULE_PATH_BENEATH      = 1;

static constexpr uint64_t LL_FS_EXECUTE     = 1ull << 0;
static constexpr uint64_t LL_FS_WRITE_FILE  = 1ull << 1;
static constexpr uint64_t LL_FS_READ_FILE   = 1ull << 2;
static constexpr uint64_t LL_FS_READ_DIR    = 1ull << 3;
static constexpr uint64_t LL_FS_REMOVE_FILE = 1ull << 5;
static constexpr uint64_t LL_FS_MAKE_REG    = 1ull << 8;
static constexpr uint64_t LL_FS_TRUNCATE    = 1ull << 14;
static constexpr uint64_t LL_FS_IOCTL_DEV   = 1ull << 15;
static constexpr uint64_t LL_NET_BIND_TCP   = 1ull << 0;
static constexpr uint64_t LL_SCOPE_ALL      = (1ull << 0) | (1ull << 1); /* abstract unix, signal */

/* The rights a rule on something other than a directory may carry. */
static constexpr uint64_t LL_FILE_RIGHTS =
    LL_FS_EXECUTE | LL_FS_WRITE_FILE | LL_FS_READ_FILE | LL_FS_TRUNCATE | LL_FS_IOCTL_DEV;

/* The newest ABI whose rights are known here. Beyond it the kernel's extra
 * rights are simply not handled. */
static constexpr int LL_NEWEST_ABI = 11;

/* Every file system right the ABI has: handled, so refused unless granted.
 * 1: execute .. make_sym; 2: refer; 3: truncate; 5: ioctl_dev;
 * 9: resolve_unix. */
static uint64_t ll_handled_fs(int abi)
{
    if (abi >= 9)
        return (1ull << 17) - 1;
    if (abi >= 5)
        return (1ull << 16) - 1;
    if (abi >= 3)
        return (1ull << 15) - 1;
    if (abi == 2)
        return (1ull << 14) - 1;
    return (1ull << 13) - 1;
}

/* Never granted: execute, refer (renames between directories), making
 * directories, links, devices, sockets and fifos, removing directories,
 * device ioctls, connecting to pathname sockets. */
static uint64_t ll_grant(uint32_t access)
{
    uint64_t g = 0;
    if (access & SANDBOX_READ)
        g |= LL_FS_READ_FILE;
    if (access & SANDBOX_LIST)
        g |= LL_FS_READ_DIR;
    if (access & SANDBOX_WRITE)
        g |= LL_FS_WRITE_FILE | LL_FS_TRUNCATE | LL_FS_MAKE_REG | LL_FS_REMOVE_FILE;
    return g;
}

struct ll_ruleset_attr {
    uint64_t handled_access_fs;
    uint64_t handled_access_net;
    uint64_t scoped;
};

struct [[gnu::packed]] ll_path_beneath_attr {
    uint64_t allowed_access;
    int32_t  parent_fd;
};

LA_PRINTF(3, 4) static bool fail(char *err, size_t errcap, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errcap, fmt, ap);
    va_end(ap);
    return false;
}

/* Adds the rule for path; *added says whether there was one to add, and
 * *absent whether that was for want of anything at the path. */
static bool ll_add(int rfd, const char *path, uint64_t allowed, uint64_t handled, bool required,
                   bool *added, bool *absent, char *err, size_t errcap)
{
    *added  = false;
    *absent = false;
    int fd  = open(path, O_PATH | O_CLOEXEC);
    if (fd < 0) {
        if (!required) {
            log_debug("sandbox: %s: %s; no rule for it", path, strerror(errno));
            *absent = true;
            return true;
        }
        return fail(err, errcap, "landlock: %s: %s", path, strerror(errno));
    }
    struct stat st;
    if (fstat(fd, &st) != 0) {
        int e = errno;
        close(fd);
        return fail(err, errcap, "landlock: %s: %s", path, strerror(e));
    }
    allowed &= handled;
    if (!S_ISDIR(st.st_mode))
        allowed &= LL_FILE_RIGHTS;
    if (allowed) {
        struct ll_path_beneath_attr pb = { .allowed_access = allowed, .parent_fd = fd };
        if (syscall(SYS_landlock_add_rule, rfd, LL_RULE_PATH_BENEATH, &pb, 0) != 0) {
            int e = errno;
            close(fd);
            return fail(err, errcap, "landlock: rule for %s: %s", path, strerror(e));
        }
        *added = true;
    }
    close(fd);
    return true;
}

/* "a, b, c" of the rules in force that grant `bit`. */
static void list_rules(const sandbox_policy *p, const bool *added, uint32_t bit, char *out,
                       size_t cap)
{
    size_t at = 0;
    out[0]    = '\0';
    for (unsigned i = 0; i < p->count && at < cap; i++) {
        if (!added[i] || !(p->rules[i].access & bit))
            continue;
        int n = snprintf(out + at, cap - at, "%s%s", at ? ", " : "", p->rules[i].path);
        if (n < 0)
            break;
        at += (size_t)n;
    }
    if (!out[0])
        snprintf(out, cap, "nothing");
}

static bool apply_landlock(sandbox_policy *p, sandbox_result *out, char *err, size_t errcap)
{
    long kernel = syscall(SYS_landlock_create_ruleset, nullptr, 0, LL_CREATE_RULESET_VERSION);
    if (kernel < 1) {
        log_warn("sandbox: Landlock is not available (%s); the file system restrictions are "
                 "not applied. It needs Linux 5.13 or later with landlock in the lsm= boot "
                 "list, and a container runtime whose seccomp profile lets its calls through",
                 strerror(errno));
        return true;
    }
    out->landlock_kernel_abi = (int)kernel;
    int abi                  = kernel > LL_NEWEST_ABI ? LL_NEWEST_ABI : (int)kernel;
    /* The scopes of ABI 6 are used only where the kernel says the signal
     * scoping erratum is fixed, as go-landlock does. */
    if (abi >= 6) {
        long errata = syscall(SYS_landlock_create_ruleset, nullptr, 0, LL_CREATE_RULESET_ERRATA);
        if (errata < 0 || !(errata & 0x2))
            abi = 5;
    }

    struct ll_ruleset_attr attr = {
        .handled_access_fs  = ll_handled_fs(abi),
        .handled_access_net = abi >= 4 ? LL_NET_BIND_TCP : 0,
        .scoped             = abi >= 6 ? LL_SCOPE_ALL : 0,
    };
    int rfd = (int)syscall(SYS_landlock_create_ruleset, &attr, sizeof(attr), 0);
    if (rfd < 0)
        return fail(err, errcap, "landlock: create a ruleset (ABI %d): %s", abi, strerror(errno));

    bool ok                       = true;
    bool added[SANDBOX_MAX_RULES] = { 0 };
    for (unsigned i = 0; ok && i < p->count; i++)
        ok = ll_add(rfd, p->rules[i].path, ll_grant(p->rules[i].access), attr.handled_access_fs,
                    p->rules[i].required, &added[i], &p->rules[i].absent, err, errcap);
    bool root = false, nothing = false;
    if (ok && SANDBOX_RELAXED)
        ok = ll_add(rfd, "/", LL_FS_READ_FILE | LL_FS_READ_DIR | LL_FS_EXECUTE,
                    attr.handled_access_fs, true, &root, &nothing, err, errcap);
    if (ok && syscall(SYS_landlock_restrict_self, rfd, 0) != 0)
        ok = fail(err, errcap, "landlock: restrict: %s", strerror(errno));
    close(rfd);
    if (!ok)
        return false;

    out->landlock_abi = abi;
    char reads[1024], writes[512];
    list_rules(p, added, SANDBOX_READ, reads, sizeof(reads));
    list_rules(p, added, SANDBOX_WRITE, writes, sizeof(writes));
    log_info("sandbox: Landlock ABI %d in force (the kernel's is %ld): read %s; write %s; "
             "execute nothing%s%s",
             abi, kernel, reads, writes, abi >= 4 ? "; bind no TCP port" : "",
             abi >= 6 ? "; abstract unix sockets and signals scoped to the process" : "");
    return true;
}

static bool apply_seccomp(sandbox_result *out, char *err, size_t errcap)
{
    sandbox_insn prog[SANDBOX_FILTER_MAX];
    unsigned     n = sandbox_filter(prog, SANDBOX_FILTER_MAX);
    if (!n) {
        log_warn("sandbox: there is no seccomp filter for this architecture; not applied");
        return true;
    }
    struct {
        unsigned short len;
        sandbox_insn  *filter;
    } fprog = { .len = (unsigned short)n, .filter = prog }; /* struct sock_fprog */

    /* SECCOMP_SET_MODE_FILTER with SECCOMP_FILTER_FLAG_TSYNC: every thread,
     * the one host names are looked up on too (sandbox_on_confined). */
    long rc = syscall(SYS_seccomp, 1, 1, &fprog);
    if (rc == 0) {
        out->seccomp = true;
        log_info("sandbox: seccomp filter in force: no programs, processes, new threads, "
                 "listeners, ptrace, namespaces, io_uring, BPF, perf events, userfaultfd, "
                 "keyrings or MPTCP sockets");
        return true;
    }
    if (rc > 0)
        return fail(err, errcap, "seccomp: thread %ld could not be synchronised", rc);
    if (errno == EINVAL || errno == ENOSYS || errno == EACCES || errno == EPERM) {
        /* EPERM: a container runtime's own profile refusing seccomp(2). */
        log_warn("sandbox: seccomp is not available (%s); the filter is not applied",
                 strerror(errno));
        return true;
    }
    return fail(err, errcap, "seccomp: %s", strerror(errno));
}

#endif /* __linux__ */

static void (*g_confined)(void *ud);
static void *g_confined_ud;

void sandbox_on_confined(void (*fn)(void *ud), void *ud)
{
    g_confined    = fn;
    g_confined_ud = ud;
}

static void confined(void)
{
    void (*fn)(void *) = g_confined;
    g_confined         = nullptr;
    if (fn)
        fn(g_confined_ud);
}

bool sandbox_apply(sandbox_policy *p, sandbox_result *out, char *err, size_t errcap)
{
    *out = (sandbox_result){ 0 };
    if (!p->landlock)
        log_warn("sandbox: security.landlock is off: the file system and bind restrictions "
                 "are not applied");
    if (!p->seccomp)
        log_warn("sandbox: security.seccomp is off: the process may start programs");
    if (!p->landlock && !p->seccomp) {
        confined();
        return true;
    }

#if defined(__linux__)
    if (p->overflow)
        return fail(err, errcap, "the sandbox needs more than %u paths, or a path that is too "
                                 "long", SANDBOX_MAX_RULES);
    /* Landlock needs it without CAP_SYS_ADMIN, seccomp without
     * CAP_SYS_ADMIN too; and nothing here ever gains privileges. */
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
        return fail(err, errcap, "prctl(PR_SET_NO_NEW_PRIVS): %s", strerror(errno));
    if (p->landlock && !apply_landlock(p, out, err, errcap))
        return false;
    confined();
    if (p->seccomp && !apply_seccomp(out, err, errcap))
        return false;
    if (SANDBOX_RELAXED)
        log_warn("sandbox: a sanitizer build: anything may be read and programs started, "
                 "for the sanitizer's reports");
    return true;
#else
    (void)err;
    (void)errcap;
    confined();
    log_debug("sandbox: not supported on this system; nothing applied");
    return true;
#endif
}
