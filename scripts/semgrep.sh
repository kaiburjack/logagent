#!/bin/sh
# Runs Semgrep over the tree, with the version that tools/images.Dockerfile
# pins:
#
#   scripts/semgrep.sh
#   CONTAINER_ENGINE=podman scripts/semgrep.sh
#
# The rules are the Semgrep registry sets named below. Semgrep downloads them
# from semgrep.dev at startup, because they are not in the image. So a run
# needs the network, and a set can gain a rule between two runs. No data
# about the tree is sent (--metrics=off). .semgrepignore lists the files that
# are skipped.
#
# The sets are the registry's audited sets for the languages in this tree (C,
# the workflows, the Containerfiles, shell and Python), plus two shell rules
# by name. The registry's secret detectors are not used, because gitleaks
# scans the whole history for secrets, with its exceptions in .gitleaks.toml.
# One rule is excluded. double-free reports every variable that is freed
# twice without `= NULL` or `= malloc(...)` in between. The integration tests
# do that when they read one file after another into the same variable.
# AddressSanitizer and valgrind find real double frees, and both run those
# tests.
#
# For C, the analyzers of `make analyze` are the real check, because the
# registry has only about ten C rules. Semgrep reads a source file without
# preprocessing it. It cannot parse src/sandbox.c at all (conditionals nested
# inside an initializer), and skips single lines elsewhere (a string joined
# with a macro, a computed goto).
#
# Exits with 1 if there is a finding, and with 2 or more if Semgrep could not
# run.
set -e
cd "$(dirname "$0")/.."
engine=${CONTAINER_ENGINE:-docker}
image=$(sed -nE 's/^FROM ([^ ]+) AS semgrep$/\1/p' tools/images.Dockerfile)
[ -n "$image" ] || {
    echo "semgrep.sh: tools/images.Dockerfile names no semgrep image" >&2
    exit 2
}
# The tree is mounted read-only and is owned by a different user than the
# container's. Setting safe.directory makes git accept that, so that Semgrep
# can get the list of tracked files from git.
exec "$engine" run --rm -v "$PWD:/src:ro" -w /src \
    -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0=/src \
    "$image" semgrep scan --metrics=off --disable-version-check --error \
    --max-target-bytes 5000000 \
    --config p/security-audit --config p/owasp-top-ten --config p/command-injection \
    --config p/c --config p/python --config p/github-actions --config p/dockerfile \
    --config r/bash.curl.security.curl-pipe-bash.curl-pipe-bash \
    --config r/bash.lang.security.ifs-tampering.ifs-tampering \
    --exclude-rule c.lang.security.double-free.double-free "$@"
