#!/bin/sh
# The Lint workflow (.github/workflows/lint.yml) on the workstation, at the
# versions it pins: actionlint and gitleaks from tools/go.mod (scripts/tool),
# the shellcheck, hadolint, pint and Semgrep images of tools/images.Dockerfile
# under podman, yamllint from tools/python/requirements.txt in a venv of its
# own, the version-sync check, and the metrics reference against the source
# and the dashboards (scripts/metrics-doc.py). zizmor is left to CI. And
# Grype over the libraries compiled into the binary, which CI asks in its
# image job and nightly.
#
#   sh tools/perf/lint.sh
#
# tools/perf/verify.sh runs in the builder and has no container runtime or
# Go, so this is its companion for the jobs that need them. One line per
# check; the whole output of each is in build/lint/<check>.log.
cd "$(dirname "$0")/../.." || exit 1
out=build/lint
mkdir -p "$out"

pin() {
    sed -nE "s/^FROM ([^ ]+) AS $1\$/\\1/p" tools/images.Dockerfile
}

failed=""
check() {
    name=$1
    shift
    "$@" > "$out/$name.log" 2>&1
    rc=$?
    [ "$rc" -eq 0 ] || failed="$failed $name"
    echo "$name: exit $rc $(grep -v '^$' "$out/$name.log" | tail -2 | tr '\n' ' ' | cut -c1-200)"
}

yamllint_bin() {
    venv=build/tools/yamllint-venv
    stamp=$(cksum < tools/python/requirements.txt)
    if [ "$(cat "$venv/stamp" 2>/dev/null)" != "$stamp" ]; then
        rm -rf "$venv"
        python3 -m venv "$venv" &&
            "$venv/bin/pip" install --quiet --disable-pip-version-check --require-hashes \
                --no-deps -r tools/python/requirements.txt &&
            echo "$stamp" > "$venv/stamp"
    fi
    echo "$venv/bin/yamllint"
}

shellcheck_all() {
    git ls-files -z --cached --others --exclude-standard -- '*.sh' scripts/tool |
        xargs -0 podman run --rm --network none -v "$PWD:/src:ro" -w /src "$(pin shellcheck)" \
            --severity=warning
}

hadolint_all() {
    git ls-files -z --cached --others --exclude-standard -- '*Containerfile*' '*Dockerfile' |
        xargs -0 podman run --rm --network none -v "$PWD:/src:ro" -w /src "$(pin hadolint)" hadolint
}

check actionlint scripts/tool actionlint
check shellcheck shellcheck_all
check hadolint hadolint_all
check yamllint "$(yamllint_bin)" --strict .
check version-sync scripts/check-version-sync.sh
check metrics-doc python3 scripts/metrics-doc.py --check
check gitleaks scripts/tool gitleaks git --no-banner --redact .
check pint env CONTAINER_ENGINE=podman scripts/pint.sh
check semgrep env CONTAINER_ENGINE=podman scripts/semgrep.sh
# Not of the Lint workflow but of CI, and here because it needs a container
# engine, which the builder has none of: the bounded proofs. The image is
# amd64 only, so on this machine it runs emulated and takes minutes.
check cbmc env CONTAINER_ENGINE=podman scripts/cbmc.sh
check grype env CONTAINER_ENGINE=podman scripts/grype.sh vendored

if [ -n "$failed" ]; then
    echo "lint: failed:$failed"
    exit 1
fi
echo "lint: every check succeeded"
