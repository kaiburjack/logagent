# Never built. Container images and tool versions that CI uses outside a
# Containerfile, kept here so Dependabot (docker ecosystem) updates them. CI
# reads a line by its stage name through .github/actions/pins; the Go-based
# tools live in tools/go.mod instead (scripts/tool runs them).
#
# Every image is pinned by digest, and Dependabot moves tag and digest
# together. CI runs the image or copies a binary out of it (shellcheck), except
# for Trivy and zizmor: of those it reads the tag, the version their action
# downloads.
FROM docker.io/moby/buildkit:v0.35.1@sha256:baf6138eb8c37644800c7c913fba051e840ebb9ba13eaf92d92ef9a1712d0b4c AS buildkit
FROM docker.io/tonistiigi/binfmt:qemu-v10.2.3@sha256:400a4873b838d1b89194d982c45e5fb3cda4593fbfd7e08a02e76b03b21166f0 AS binfmt
FROM ghcr.io/hadolint/hadolint:v2.16.1@sha256:e34c5043282e5d76212d5aff8e0cf002fb9348d6ccf19bd487b4a4675a16ff6d AS hadolint
FROM docker.io/koalaman/shellcheck:v0.12.0@sha256:58f379f5dc85dd049c9795f66706745f7cf9c8638f5149f4a5b87c0d42de4149 AS shellcheck
FROM docker.io/aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36 AS trivy
FROM ghcr.io/zizmorcore/zizmor:1.33.1@sha256:ecd3ffe6158de1322e05a044ed43749bee12b1dccb7e1a7859bc6ac4b2a1c516 AS zizmor
