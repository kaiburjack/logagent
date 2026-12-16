#!/bin/sh
# Grype, at the version tools/images.Dockerfile pins, asked what is known
# against what a release is made of:
#
#   scripts/grype.sh vendored       the libraries compiled into the binary
#                                   (scripts/vendored-sbom.sh), by version
#   scripts/grype.sh image REF      a local image, by the packages in it
#   CONTAINER_ENGINE=podman scripts/grype.sh vendored
#
# vendored fails on anything rated high or critical, fixed or not: the
# version of a vendored library is this tree's to move, and what cannot be
# moved past is judged and written into .grype.yaml with its reason. image
# fails on high or critical with a fix available, as the Trivy scan of the
# same image does: the packages are the base image's, and what its
# distribution has not fixed is not there to pull.
#
# The vulnerability database is fetched when the copy in
# $GRYPE_DB_CACHE_DIR (default build/tools/grype-db) is missing or old.
set -e
cd "$(dirname "$0")/.."
engine=${CONTAINER_ENGINE:-docker}
image=$(sed -nE 's/^FROM ([^ ]+) AS grype$/\1/p' tools/images.Dockerfile)
[ -n "$image" ] || {
    echo "grype.sh: tools/images.Dockerfile names no grype image" >&2
    exit 2
}
db=${GRYPE_DB_CACHE_DIR:-$PWD/build/tools/grype-db}
mkdir -p "$db"
work=$(mktemp -d "${TMPDIR:-/tmp}/grype.XXXXXX")
trap 'rm -rf "$work"' EXIT

grype() {
    "$engine" run --rm --user 0:0 -v "$PWD/.grype.yaml:/grype.yaml:ro" -v "$work:/in:ro" \
        -v "$db:/db" -e GRYPE_DB_CACHE_DIR=/db -e GRYPE_CHECK_FOR_APP_UPDATE=false \
        "$image" -c /grype.yaml "$@"
}

case "${1:-}" in
vendored)
    scripts/vendored-sbom.sh > "$work/vendored.cdx.json"
    grype sbom:/in/vendored.cdx.json --fail-on high
    ;;
image)
    [ -n "${2:-}" ] || {
        echo "usage: scripts/grype.sh image REF" >&2
        exit 2
    }
    "$engine" save -o "$work/image.tar" "$2"
    grype docker-archive:/in/image.tar --only-fixed --fail-on high
    ;;
*)
    echo "usage: scripts/grype.sh vendored | image REF" >&2
    exit 2
    ;;
esac
