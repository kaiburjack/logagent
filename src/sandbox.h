/* sandbox.h -- what the process may still do once it has started.
 *
 * Applied once, after everything the process sets up at startup exists --
 * the configuration read, the position file open, every sink built, every
 * listener bound, the files under the pods directory adopted -- and before
 * the event loop runs. Neither layer can be undone, and both cover the whole
 * process: it is single-threaded and never starts another.
 *
 *   - **Landlock** (best effort: what the kernel's ABI offers). Every file
 *     system right is handled, so anything no rule grants is refused: the
 *     pods directory is read-only, the checkpoint's directory is the one
 *     place files are written, the files read again at run time (the
 *     configuration, secrets and trust anchors, the resolver's files) are
 *     readable where they live, and nothing anywhere may be executed. TCP
 *     bind is handled with no port granted (ABI >= 4): every listener is
 *     bound before. Abstract unix sockets and signals are scoped to the
 *     process (ABI >= 6).
 *   - **seccomp**: a filter that refuses, with EPERM, the calls the agent
 *     never makes once it runs -- starting a program, a process or a thread,
 *     listening, ptrace and its relatives, new namespaces, io_uring, BPF,
 *     perf events, userfaultfd, the kernel keyring, MPTCP sockets -- and any
 *     call made through another architecture's calling convention.
 *
 * A layer the kernel or the container runtime does not offer is skipped with
 * a warning; anything else that goes wrong stops the process before it runs.
 * docs/config.md, "Sandbox", lists the rules. When the agent starts opening a
 * new kind of file after startup, add it to sandbox_policy_from_config and to
 * that list.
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

/* The directory reading `file` again at any later time goes through that
 * outlasts a mounted Secret's or ConfigMap's updates. Kubelet replaces their
 * files by swapping a "..data" symlink to a new directory beside them, so
 * this is the directory the file is named in -- or, for an item with a path
 * of its own (es/password, named through es -> ..data/es), the mount the
 * link is in. A relative path is taken from the working directory; false if
 * it does not fit. */
bool sandbox_lasting_dir(const char *file, char out[PATH_MAX]);

/* Adds what reading `file` again at any later time needs: a rule on its
 * lasting directory, and also on the one its current target is in when that
 * is somewhere else. */
void sandbox_policy_add_file(sandbox_policy *p, const char *file);

/* The policy the effective configuration needs: the agent's, or the control
 * plane's. config_path is the file read on a reload. */
void sandbox_policy_from_config(sandbox_policy *p, const config *c, const char *config_path,
                                bool control_plane);

void sandbox_policy_free(sandbox_policy *p);

/* Whether a policy already grants what using `file` needs: reading it again
 * at any later time (SANDBOX_READ, as sandbox_policy_add_file would add it),
 * or creating and writing it (SANDBOX_WRITE, on the directory it is named
 * in). For a reload, which can only use what the policy in force allows:
 * Landlock rules narrow and never widen. Judged by the names, the way the
 * rules were made; a rule whose path did not exist when the policy was
 * applied grants nothing. */
bool sandbox_policy_covers(const sandbox_policy *p, const char *file, uint32_t access);

typedef struct {
    int  landlock_abi;        /* the ABI enforced; 0 without Landlock */
    int  landlock_kernel_abi; /* what the kernel reported */
    bool seccomp;
} sandbox_result;

/* What sandbox_apply runs once the file system rules are in force and before
 * the seccomp filter, which forbids starting a thread: where a thread the
 * agent needs is started, held to both -- Landlock's rules go to the threads
 * a restricted one starts, and the filter is put on every thread there is.
 * Run whatever is applied, nothing included. */
void sandbox_on_confined(void (*fn)(void *ud), void *ud);

/* Puts p in force on this process. False, with a message in err, when a layer
 * the kernel offers could not be applied: the caller must not run. */
[[nodiscard]] bool sandbox_apply(sandbox_policy *p, sandbox_result *out, char *err,
                                 size_t errcap);

/* "landlock:v6+seccomp", "landlock:v6", "seccomp" or "off". */
void sandbox_describe(const sandbox_result *r, char *out, size_t cap);

/* True in a sanitizer build, where the sandbox leaves the sanitizer what its
 * reports need: reading anything, and starting the symbolizer. */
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
