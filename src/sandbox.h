/* sandbox.h -- what the process may still do once it has started.
 *
 * Applied once, after startup set everything up (configuration read,
 * position file open, sinks built, listeners bound, files under the pods
 * directory adopted) and before the event loop runs. Neither layer can be
 * undone. Both cover every thread: the one started later
 * (sandbox_on_confined) inherits Landlock, and the seccomp filter is synced
 * to all threads.
 *
 *   - Landlock (as far as the kernel's ABI goes). Every file system right is
 *     handled, so only what a rule grants is allowed: the pods directory is
 *     read-only, the checkpoint's directory is the only place written, files
 *     read again at run time (configuration, secrets, trust anchors, resolver
 *     files) are readable, and nothing may be executed. TCP bind is handled
 *     with no port granted (ABI >= 4): listeners are bound before. Abstract
 *     unix sockets and signals are scoped to the process (ABI >= 6).
 *   - seccomp: refuses with EPERM what the agent never calls once running
 *     (starting a program, process or thread, listen, ptrace and relatives,
 *     new namespaces, io_uring, BPF, perf events, userfaultfd, the keyring,
 *     MPTCP sockets) and any call through another architecture's convention.
 *
 * A layer the kernel or runtime does not offer is skipped with a warning;
 * any other failure stops the process. docs/config.md, "Sandbox", lists the
 * rules. A new kind of file opened after startup needs a rule in
 * sandbox_policy_from_config and a line in that list.
 */
#ifndef LOGAGENT_SANDBOX_H
#define LOGAGENT_SANDBOX_H

#include <limits.h>
#include <stddef.h>
#include <stdint.h>

#include "config.h"

/* What a rule grants beneath its path. */
enum {
    SANDBOX_READ  = 1u << 0, /* read files */
    SANDBOX_LIST  = 1u << 1, /* list directories */
    SANDBOX_WRITE = 1u << 2, /* write, truncate, create and delete regular files */
};

static constexpr unsigned SANDBOX_MAX_RULES = 96u;

typedef struct {
    char    *path;     /* absolute */
    uint32_t access;   /* SANDBOX_* */
    bool     required; /* missing stops startup, rather than skipping the rule */
    bool     absent;   /* sandbox_apply found nothing there, so made no rule */
} sandbox_rule;

typedef struct {
    bool         landlock;
    bool         seccomp;
    sandbox_rule rules[SANDBOX_MAX_RULES];
    unsigned     count;
    bool         overflow; /* a rule did not fit; the policy is unusable */
} sandbox_policy;

/* Adds a rule, or widens the one already there for the same path. A relative
 * path is taken from the working directory. */
void sandbox_policy_add(sandbox_policy *p, const char *path, uint32_t access, bool required);

/* The directory on `file`'s path that survives updates of a mounted Secret
 * or ConfigMap. Kubelet updates them by swapping a "..data" symlink to a new
 * directory, so this is the file's directory, or for an item with its own
 * path (es/password via es -> ..data/es) the mount holding the link. A
 * relative path is taken from the working directory; false if too long. */
bool sandbox_lasting_dir(const char *file, char out[PATH_MAX]);

/* Adds what rereading `file` later needs: a rule on its lasting directory,
 * and on its current target's directory when that is elsewhere. */
void sandbox_policy_add_file(sandbox_policy *p, const char *file);

/* The policy for the configuration, agent or control plane. config_path is
 * the file reread on a reload. */
void sandbox_policy_from_config(sandbox_policy *p, const config *c, const char *config_path,
                                bool control_plane);

void sandbox_policy_free(sandbox_policy *p);

/* Whether the policy already grants rereading `file` (SANDBOX_READ, as
 * sandbox_policy_add_file would) or creating and writing it (SANDBOX_WRITE,
 * on its directory). For a reload: Landlock rules never widen. Judged by
 * path names; a rule whose path was missing at apply time grants nothing. */
bool sandbox_policy_covers(const sandbox_policy *p, const char *file, uint32_t access);

typedef struct {
    int  landlock_abi;        /* the ABI enforced; 0 without Landlock */
    int  landlock_kernel_abi; /* what the kernel reported */
    bool seccomp;
} sandbox_result;

/* What sandbox_apply runs after Landlock and before seccomp, which forbids
 * new threads: the place to start a needed thread. The thread inherits
 * Landlock, and the filter is synced to it. Runs whatever is applied, even
 * nothing. */
void sandbox_on_confined(void (*fn)(void *ud), void *ud);

/* Applies p to this process. False, with a message in err, when a layer the
 * kernel offers could not be applied: the caller must not run. */
[[nodiscard]] bool sandbox_apply(sandbox_policy *p, sandbox_result *out, char *err,
                                 size_t errcap);

/* "landlock:v6+seccomp", "landlock:v6", "seccomp" or "off". */
void sandbox_describe(const sandbox_result *r, char *out, size_t cap);

/* True in a sanitizer build, where the sandbox lets the sanitizer read
 * anything and start the symbolizer for its reports. */
bool sandbox_relaxed(void);

/* ------------------------------------------------------------ the filter --
 *
 * Exposed for the tests, which run it in an interpreter. */

typedef struct {
    uint16_t code;
    uint8_t  jt;
    uint8_t  jf;
    uint32_t k;
} sandbox_insn; /* struct sock_filter */

static constexpr unsigned SANDBOX_FILTER_MAX = 64u;

/* The AUDIT_ARCH_* value of this build's native system calls, or 0 where
 * there is no filter for the architecture. */
uint32_t sandbox_audit_arch(void);

/* Writes the program for this architecture; returns its length, or 0. */
unsigned sandbox_filter(sandbox_insn *out, unsigned cap);

#endif /* LOGAGENT_SANDBOX_H */
