#!/bin/sh
# Semgrep over the tree, at the version tools/images.Dockerfile pins:
#
#   scripts/semgrep.sh
#   CONTAINER_ENGINE=podman scripts/semgrep.sh
#
# The rules are the sets of Semgrep's registry named below, read from
# semgrep.dev as it starts: they are not in the image, so a run needs the
# network and a set can gain a rule between two runs. Nothing about the tree
# is sent (--metrics=off). .semgrepignore says what is not read.
#
# The sets are the registry's audited ones for what this tree holds -- C, the
# workflows, the Containerfiles, shell and Python -- and two shell rules by
# name. Not its secret detectors: gitleaks reads the whole history for those,
# with its exceptions written down (.gitleaks.toml). And one rule less:
# double-free reports every variable freed twice with anything but `= NULL`
# or `= malloc(...)` between, which is how the integration tests read one
# file after another into the same variable; a double free that happens is
# AddressSanitizer's and valgrind's to find, and both run those tests.
#
# For the C the analyzers of `make analyze` are the check: the registry has
# about ten rules for it. Semgrep reads a source file without
# preprocessing it, cannot read src/sandbox.c at all (conditionals nested
# inside an initializer) and skips single lines elsewhere (a string joined
# with a macro, a computed goto).
#
# Exit status 1 with a finding, 2 or more when Semgrep could not run.
set -e
cd "$(dirname "$0")/.."
engine=${CONTAINER_ENGINE:-docker}
image=$(sed -nE 's/^FROM ([^ ]+) AS semgrep$/\1/p' tools/images.Dockerfile)
[ -n "$image" ] || {
    echo "semgrep.sh: tools/images.Dockerfile names no semgrep image" >&2
    exit 2
}
# The tree is mounted read-only and belongs to another user than the
# container's: git is told that this is expected, so that Semgrep can ask it
# which files are tracked.
exec "$engine" run --rm -v "$PWD:/src:ro" -w /src \
    -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0=/src \
    "$image" semgrep scan --metrics=off --disable-version-check --error \
    --max-target-bytes 5000000 \
    --config p/security-audit --config p/owasp-top-ten --config p/command-injection \
    --config p/c --config p/python --config p/github-actions --config p/dockerfile \
    --config r/bash.curl.security.curl-pipe-bash.curl-pipe-bash \
    --config r/bash.lang.security.ifs-tampering.ifs-tampering \
    --exclude-rule c.lang.security.double-free.double-free "$@"
