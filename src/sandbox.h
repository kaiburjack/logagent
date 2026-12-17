#ifndef LOGAGENT_SANDBOX_H
#define LOGAGENT_SANDBOX_H

#include <limits.h>
#include <stddef.h>
#include <stdint.h>

#include "config.h"

enum {
    SANDBOX_READ  = 1u << 0,
    SANDBOX_LIST  = 1u << 1,
    SANDBOX_WRITE = 1u << 2,
};

static constexpr unsigned SANDBOX_MAX_RULES = 96u;

typedef struct {
    char    *path;
    uint32_t access;
    bool     required;
    bool     absent;
} sandbox_rule;

typedef struct {
    bool         landlock;
    bool         seccomp;
    sandbox_rule rules[SANDBOX_MAX_RULES];
    unsigned     count;
    bool         overflow;
} sandbox_policy;

void sandbox_policy_add(sandbox_policy *p, const char *path, uint32_t access, bool required);

bool sandbox_lasting_dir(const char *file, char out[PATH_MAX]);

void sandbox_policy_add_file(sandbox_policy *p, const char *file);

void sandbox_policy_from_config(sandbox_policy *p, const config *c, const char *config_path,
                                bool control_plane);

void sandbox_policy_free(sandbox_policy *p);

bool sandbox_policy_covers(const sandbox_policy *p, const char *file, uint32_t access);

typedef struct {
    int  landlock_abi;
    int  landlock_kernel_abi;
    bool seccomp;
} sandbox_result;

void sandbox_on_confined(void (*fn)(void *ud), void *ud);

[[nodiscard]] bool sandbox_apply(sandbox_policy *p, sandbox_result *out, char *err,
                                 size_t errcap);

void sandbox_describe(const sandbox_result *r, char *out, size_t cap);

bool sandbox_relaxed(void);

typedef struct {
    uint16_t code;
    uint8_t  jt;
    uint8_t  jf;
    uint32_t k;
} sandbox_insn;

static constexpr unsigned SANDBOX_FILTER_MAX = 64u;

uint32_t sandbox_audit_arch(void);

unsigned sandbox_filter(sandbox_insn *out, unsigned cap);

#endif
