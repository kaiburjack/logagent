# Never built. Container images and tool versions that CI uses outside a
# Containerfile, kept here so Dependabot (docker ecosystem) updates them. CI
# reads a line by its stage name through .github/actions/pins; the Go-based
# tools live in tools/go.mod instead (scripts/tool runs them).
#
# Images that CI runs, or copies a binary out of (shellcheck), are pinned by
# digest. For the others only the tag matters: it is the version an action
# downloads (Trivy, zizmor).
FROM docker.io/moby/buildkit:v0.35.1@sha256:baf6138eb8c37644800c7c913fba051e840ebb9ba13eaf92d92ef9a1712d0b4c AS buildkit
FROM docker.io/tonistiigi/binfmt:qemu-v10.2.3@sha256:400a4873b838d1b89194d982c45e5fb3cda4593fbfd7e08a02e76b03b21166f0 AS binfmt
FROM ghcr.io/hadolint/hadolint:v2.16.1@sha256:e34c5043282e5d76212d5aff8e0cf002fb9348d6ccf19bd487b4a4675a16ff6d AS hadolint
FROM docker.io/koalaman/shellcheck:v0.12.0@sha256:58f379f5dc85dd049c9795f66706745f7cf9c8638f5149f4a5b87c0d42de4149 AS shellcheck
FROM docker.io/aquasec/trivy:0.77.0 AS trivy
FROM ghcr.io/zizmorcore/zizmor:1.33.1 AS zizmor
