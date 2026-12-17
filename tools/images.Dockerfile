# This file is never built. It lists the container images and tool versions
# that CI uses outside a Containerfile, so that Dependabot (docker ecosystem)
# updates them. CI finds a line by its stage name through
# .github/actions/pins. The Go-based tools are in tools/go.mod instead
# (scripts/tool runs them).
#
# Every image is pinned by digest, and Dependabot updates tag and digest
# together. CI runs each image or copies a binary out of it (shellcheck),
# except for Trivy and zizmor. For those two, CI reads only the tag, which is
# the version that their action downloads. The scripts that run a scanner
# (scripts/semgrep.sh, grype.sh, pint.sh, cbmc.sh) read their line here
# themselves, so that a workstation runs the same version as CI.
FROM docker.io/moby/buildkit:v0.35.1@sha256:baf6138eb8c37644800c7c913fba051e840ebb9ba13eaf92d92ef9a1712d0b4c AS buildkit
FROM docker.io/tonistiigi/binfmt:qemu-v10.2.3@sha256:400a4873b838d1b89194d982c45e5fb3cda4593fbfd7e08a02e76b03b21166f0 AS binfmt
FROM ghcr.io/hadolint/hadolint:v2.16.1@sha256:e34c5043282e5d76212d5aff8e0cf002fb9348d6ccf19bd487b4a4675a16ff6d AS hadolint
FROM docker.io/koalaman/shellcheck:v0.12.0@sha256:58f379f5dc85dd049c9795f66706745f7cf9c8638f5149f4a5b87c0d42de4149 AS shellcheck
FROM docker.io/aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36 AS trivy
FROM ghcr.io/zizmorcore/zizmor:1.33.1@sha256:ecd3ffe6158de1322e05a044ed43749bee12b1dccb7e1a7859bc6ac4b2a1c516 AS zizmor
FROM docker.io/semgrep/semgrep:1.189.0@sha256:2408c330d17e5454690bb878ecbe48161ca20dca131c763128f0dc4b01e27d40 AS semgrep
FROM docker.io/anchore/grype:v0.122.1@sha256:661583704a253c0448ed63998b5ea2cd9d5a76ee71eedc4aed439b8ce3e93a1c AS grype
FROM ghcr.io/cloudflare/pint:0.90.0@sha256:deb5fafba283f9c0cd3882de5936b8aacba03734c3d39088b5d0d16c2f1fa5cc AS pint
FROM docker.io/diffblue/cbmc:6.10.0@sha256:5289f91abddb700d2e4c614018032d078b15aff297328b1a3ae14f73a53efa28 AS cbmc
